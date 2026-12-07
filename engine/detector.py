"""
Hybrid detector: turns a finished flow into a verdict with an explanation.

    flow features ─┬─> XGBoost (supervised)        -> "which KNOWN attack is this?"  + SHAP reasons
                   └─> Autoencoder (unsupervised)   -> "how UNUSUAL is this?"         + unusual features

Decision rule (chosen in notebooks 04 / 07):
    XGBoost predicts an attack class            -> alert of that class
    else autoencoder error > threshold          -> alert "Unknown anomaly" (lower severity)
    else                                        -> Benign

Two model variants exist (notebook 06):
    "behaviour" (default, for live traffic): 37 features, no port / TCP-window fingerprints
    "full"      (benchmark): all 40 features, best score on CIC-IDS2017 itself
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import xgboost as xgb

from .autoencoder import FlowAutoencoder, Standardiser, feature_errors
from .flow import Flow

MODEL_DIR = Path(__file__).resolve().parent.parent / "models"

VARIANTS = {
    "behaviour": {"xgb": "xgb_behaviour.ubj", "xgb_meta": "model_behaviour_meta.json",
                  "ae": "autoencoder_behaviour.pt", "ae_meta": "autoencoder_behaviour_meta.json"},
    "full": {"xgb": "xgb_classifier.ubj", "xgb_meta": "model_meta.json",
             "ae": "autoencoder.pt", "ae_meta": "autoencoder_meta.json"},
}

SEVERITIES = ["none", "low", "medium", "high", "critical"]
# Base severity of each attack family (impact if real):
BASE_SEVERITY = {
    "DDoS": "critical",      # many sources, can take a service offline
    "DoS": "high",
    "BruteForce": "high",    # password guessing: account compromise risk
    "WebAttack": "high",     # SQL injection / XSS against a web application
    "Bot": "high",           # an internal host may already be infected
    "PortScan": "medium",    # reconnaissance: often precedes an attack, harmless on its own
}
LOW_CONFIDENCE = 0.70        # below this, the classifier's alert is downgraded one level


def _shift(severity: str, steps: int) -> str:
    i = min(max(SEVERITIES.index(severity) + steps, 1), len(SEVERITIES) - 1)
    return SEVERITIES[i]


@dataclass
class Reason:
    feature: str
    value: float
    contribution: float      # SHAP value (classifier alerts) or share of reconstruction error (anomalies)


@dataclass
class Verdict:
    label: str               # "Benign", an attack class, "Unknown anomaly", or "Unscored"
    is_alert: bool
    severity: str            # none / low / medium / high / critical
    source: str              # which detector fired: classifier / autoencoder / both / none
    confidence: float | None  # classifier probability of `label` (None for unknown anomalies)
    anomaly_score: float | None
    anomaly_threshold: float | None
    class_probs: dict[str, float] = field(default_factory=dict)
    reasons: list[Reason] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


UNSCORED = Verdict("Unscored", False, "none", "none", None, None, None)


class Detector:
    def __init__(self, variant: str = "behaviour", model_dir: Path = MODEL_DIR,
                 threshold: float | None = None, top_k: int = 5):
        files = VARIANTS[variant]
        self.variant, self.top_k = variant, top_k

        xgb_meta = json.loads((model_dir / files["xgb_meta"]).read_text())
        self.features: list[str] = xgb_meta["features"]
        self.classes: list[str] = xgb_meta["classes"]
        self.benign = self.classes.index("Benign")
        self.n_trees = xgb_meta["best_iteration"] + 1          # trees chosen by early stopping
        self.booster = xgb.Booster()
        self.booster.load_model(model_dir / files["xgb"])

        ae_meta = json.loads((model_dir / files["ae_meta"]).read_text())
        if ae_meta["features"] != self.features:
            raise ValueError("classifier and autoencoder were trained on different features")
        self.ae = FlowAutoencoder(**ae_meta["architecture"])
        self.ae.load_state_dict(torch.load(model_dir / files["ae"], weights_only=True))
        self.ae.eval()
        self.scaler = Standardiser.from_dict(ae_meta["scaler"])
        self.default_threshold = float(ae_meta["threshold"])
        self.threshold = float(threshold) if threshold is not None else self.default_threshold

    # ------------------------------------------------------------------ public API
    def score_flow(self, flow: Flow) -> Verdict:
        return self.score_flows([flow])[0]

    def score_flows(self, flows: list[Flow]) -> list[Verdict]:
        """Score many flows at once (much faster than one by one). Unscorable flows get UNSCORED."""
        out: list[Verdict] = [UNSCORED] * len(flows)
        idx = [i for i, f in enumerate(flows) if f.is_scorable]
        if idx:
            for i, v in zip(idx, self.score_features([flows[i].features() for i in idx])):
                out[i] = v
        return out

    def score_features(self, rows: list[dict[str, float]]) -> list[Verdict]:
        X = pd.DataFrame(rows)[self.features].astype("float32")
        dm = xgb.DMatrix(X)
        probs = self.booster.predict(dm, iteration_range=(0, self.n_trees))        # (n, classes)
        errs = feature_errors(self.ae, self.scaler.transform(X))                  # (n, features)
        scores = errs.mean(axis=1)

        pred = probs.argmax(axis=1)
        xgb_alert = pred != self.benign
        ae_alert = scores > self.threshold

        # SHAP values only for classifier alerts (the costly part)
        shap = {}
        alert_rows = np.flatnonzero(xgb_alert)
        if len(alert_rows):
            contrib = self.booster.predict(xgb.DMatrix(X.iloc[alert_rows]), pred_contribs=True,
                                           iteration_range=(0, self.n_trees))     # (k, classes, features+1)
            shap = {r: contrib[j, pred[r], :-1] for j, r in enumerate(alert_rows)}

        verdicts = []
        values = X.to_numpy()
        for r in range(len(X)):
            p = {c: float(probs[r, i]) for i, c in enumerate(self.classes)}
            score = float(scores[r])
            if xgb_alert[r]:
                label = self.classes[pred[r]]
                conf = float(probs[r, pred[r]])
                severity = BASE_SEVERITY[label]
                if conf < LOW_CONFIDENCE:
                    severity = _shift(severity, -1)
                if ae_alert[r]:
                    severity = _shift(severity, +1)       # both detectors agree: more certain
                source = "both" if ae_alert[r] else "classifier"
                reasons = self._top(values[r], shap[r], by_abs=True)
                verdicts.append(Verdict(label, True, severity, source, conf, score, self.threshold, p, reasons))
            elif ae_alert[r]:
                severity = "medium" if score > 3 * self.threshold else "low"
                share = errs[r] / errs[r].sum()
                reasons = self._top(values[r], share, by_abs=False)
                verdicts.append(Verdict("Unknown anomaly", True, severity, "autoencoder", None, score,
                                        self.threshold, p, reasons))
            else:
                verdicts.append(Verdict("Benign", False, "none", "none", p["Benign"], score, self.threshold, p))
        return verdicts

    # ------------------------------------------------------------------ helpers
    def _top(self, values: np.ndarray, weights: np.ndarray, by_abs: bool) -> list[Reason]:
        order = np.argsort(-(np.abs(weights) if by_abs else weights))[: self.top_k]
        return [Reason(self.features[i], float(values[i]), float(weights[i])) for i in order]
