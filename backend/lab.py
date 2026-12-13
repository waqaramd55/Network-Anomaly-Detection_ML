"""
Test bench for the Model Lab: real, labelled flows from the TEST set (never used in training),
scored on demand by the deployed models. The dashboard can also change feature values and score
the result again ("what if this flow had lasted 10 seconds?").

The samples come from data/processed/ (created by notebook 02, not in git). A random draw is
kept honest: nothing is filtered by whether the model gets it right.
"""
from __future__ import annotations

import math
import threading
from pathlib import Path

import pandas as pd

from engine.detector import Detector

PER_CLASS = 2000
ZERO_DAY = "Zero-day"          # Heartbleed + Infiltration: attack types the classifier never saw


class TestBench:
    __test__ = False            # not a pytest class, despite the name

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self._frame: pd.DataFrame | None = None
        self._lock = threading.Lock()

    def _samples(self) -> pd.DataFrame:
        with self._lock:
            if self._frame is None:
                test, rare = self.data_dir / "test.parquet", self.data_dir / "rare_holdout.parquet"
                if not test.exists():
                    raise FileNotFoundError("the processed test set is not on this computer (run notebook 02)")
                df = pd.read_parquet(test)
                parts = [g.sample(min(len(g), PER_CLASS), random_state=0) for _, g in df.groupby("Class", observed=True)]
                if rare.exists():
                    parts.append(pd.read_parquet(rare).assign(Class=ZERO_DAY))
                self._frame = pd.concat([p.astype({"Class": str, "Label": str, "Day": str}) for p in parts],
                                        ignore_index=True)
            return self._frame

    def classes(self) -> dict[str, int]:
        return {str(k): int(v) for k, v in self._samples()["Class"].value_counts().items()}

    def draw(self, detector: Detector, cls: str) -> dict:
        df = self._samples()
        pool = df[df["Class"] == cls]
        if pool.empty:
            raise KeyError(cls)
        row = pool.sample(1).iloc[0]
        features = {f: float(row[f]) for f in df.columns if f not in ("Class", "Label", "Day")}
        return {"truth": {"class": cls, "label": row["Label"], "day": row["Day"]},
                "features": features, "verdict": detector.score_features([features])[0].to_dict()}


def score(detector: Detector, features: dict[str, float]) -> dict:
    missing = [f for f in detector.features if f not in features]
    if missing:
        raise ValueError(f"missing features: {', '.join(missing[:5])}")
    if any(not math.isfinite(features[f]) or features[f] < -1 or features[f] > 1e15 for f in detector.features):
        raise ValueError("feature values must be finite and not negative")
    return detector.score_features([features])[0].to_dict()
