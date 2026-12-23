"""
The detection pipeline: connects every layer of the engine.

    packets ──> FlowTable ──(finished flow)──┬──> FlowCorrelator ──> scan / sweep / flood alerts
                                              └──> Detector (XGBoost + autoencoder) ──> flow verdicts + alerts

Flows are scored in small batches (scoring 100 flows at once is far faster than 100 times one).
The same pipeline serves live capture, PCAP files and, later, the web dashboard; it only
emits events through callbacks and does not care where packets come from.
"""
from __future__ import annotations

import itertools
import threading
import time
from collections import Counter
from collections.abc import Callable

from .correlator import CorrelatedAlert, FlowCorrelator
from .detector import Detector, Verdict
from .flow import IDLE_TIMEOUT, Flow, FlowTable
from .packet import PacketInfo, TCP_PROTO


class Pipeline:
    def __init__(self, detector: Detector, correlator: FlowCorrelator | None = None,
                 on_flow: Callable[[dict], None] | None = None,
                 on_alert: Callable[[dict], None] | None = None,
                 idle_timeout: float = IDLE_TIMEOUT, batch_size: int = 128):
        self.detector = detector
        self.correlator = correlator or FlowCorrelator()
        self.on_flow, self.on_alert = on_flow or (lambda e: None), on_alert or (lambda e: None)
        self.batch_size = batch_size
        self.table = FlowTable(self._flow_ended, idle_timeout=idle_timeout)
        self._pending: list[Flow] = []
        self._lock = threading.RLock()        # live capture runs in another thread
        self._ids = itertools.count(1)
        self._last_expire = 0.0
        self.stats = {"packets": 0, "ip_bytes": 0, "tcp_packets": 0, "udp_packets": 0,
                      "flows": 0, "alerts": 0, "first_ts": None, "last_ts": None}
        self.flow_labels: Counter = Counter()
        self.alert_labels: Counter = Counter()

    # ------------------------------------------------------------------ input
    def process(self, p: PacketInfo) -> None:
        with self._lock:
            s = self.stats
            s["packets"] += 1
            s["ip_bytes"] += p.ip_len
            s["tcp_packets" if p.proto == TCP_PROTO else "udp_packets"] += 1
            s["first_ts"] = s["first_ts"] or p.ts
            s["last_ts"] = p.ts
            self.table.process(p)
            if p.ts - self._last_expire >= 1.0:          # check timeouts once per second of traffic
                self.table.expire(p.ts)
                self._last_expire = p.ts
            if len(self._pending) >= self.batch_size:
                self._score()

    def tick(self, now: float | None = None) -> None:
        """Call regularly during live capture: expires quiet flows even when no packets arrive."""
        with self._lock:
            self.table.expire(now if now is not None else time.time())
            self._score()

    def finish(self) -> None:
        """End of input: close all open flows and score everything left."""
        with self._lock:
            self.table.flush()
            self._score()

    def report(self, alert: dict) -> None:
        """An alert from outside the flow engine (the lab's honeypot), counted like all the others."""
        with self._lock:
            self._emit_alert(alert)

    def snapshot(self) -> dict:
        """Consistent copy of the counters, safe to call from another thread (e.g. the web server)."""
        with self._lock:
            return {**self.stats, "flow_labels": dict(self.flow_labels), "alert_labels": dict(self.alert_labels)}

    # ------------------------------------------------------------------ internals
    def _flow_ended(self, flow: Flow) -> None:
        self._pending.append(flow)
        for a in self.correlator.observe(flow):
            self._emit_alert(self._correlated_alert(a))

    def _score(self) -> None:
        if not self._pending:
            return
        flows, self._pending = self._pending, []
        for flow, verdict in zip(flows, self.detector.score_flows(flows)):
            event = self._flow_event(flow, verdict)
            self.stats["flows"] += 1
            self.flow_labels[verdict.label] += 1
            self.on_flow(event)
            if verdict.is_alert:
                self._emit_alert(self._flow_alert(event, verdict))

    def _emit_alert(self, alert: dict) -> None:
        self.stats["alerts"] += 1
        self.alert_labels[alert["label"]] += 1
        self.on_alert(alert)

    def _flow_event(self, flow: Flow, verdict: Verdict) -> dict:
        return {"id": next(self._ids), **flow.summary(), "verdict": verdict.to_dict(),
                "features": flow.features() if flow.is_scorable else None}

    @staticmethod
    def _flow_alert(event: dict, v: Verdict) -> dict:
        return {
            "time": event["end"], "label": v.label, "severity": v.severity,
            "detector": "autoencoder" if v.source == "autoencoder" else "classifier",
            "src_ip": event["src_ip"], "src_port": event["src_port"],
            "dst_ip": event["dst_ip"], "dst_port": event["dst_port"], "protocol": event["protocol"],
            "confidence": v.confidence, "anomaly_score": v.anomaly_score,
            "description": (f"{v.label} ({v.confidence:.0%} confidence)" if v.confidence is not None and v.label != "Unknown anomaly"
                            else f"Unusual flow: anomaly score {v.anomaly_score:.3f} > threshold {v.anomaly_threshold:.3f}"),
            "reasons": [r.__dict__ for r in v.reasons], "flow_id": event["id"],
        }

    @staticmethod
    def _correlated_alert(a: CorrelatedAlert) -> dict:
        return {
            "time": a.time, "label": a.label, "severity": a.severity, "detector": "correlator",
            "src_ip": a.src_ip, "src_port": None, "dst_ip": a.dst_ip, "dst_port": None, "protocol": "TCP",
            "confidence": None, "anomaly_score": None, "description": a.description,
            "reasons": [{"feature": k, "value": v, "contribution": None} for k, v in a.evidence.items()],
            "flow_id": None,
        }
