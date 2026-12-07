"""
End-to-end tests: packets -> flow -> features -> hybrid detector -> verdict.

They need the trained model files in models/ and are skipped if those are missing.
"""
import pytest

from engine.detector import MODEL_DIR, VARIANTS, Detector
from engine.flow import FlowTable
from tests.test_flow import HANDSHAKE, pkt
from engine.packet import ACK, RST, SYN

needed = [MODEL_DIR / f for f in VARIANTS["behaviour"].values()]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in needed), reason="trained models not found in models/")


@pytest.fixture(scope="module")
def detector():
    return Detector("behaviour")


def flows_from(packets):
    finished = []
    table = FlowTable(finished.append)
    for p in packets:
        table.process(p)
    table.flush()
    return finished


def port_scan(n_ports=50):
    """nmap-style SYN scan: one SYN per closed port, answered by RST+ACK ~47 µs later."""
    packets = []
    for i in range(n_ports):
        t = i * 1000
        server = ("10.0.0.5", 1000 + i)
        packets += [pkt(t, "c2s", 0, SYN, 1024, server=server), pkt(t + 47, "s2c", 0, RST | ACK, 0, server=server)]
    return packets


def test_detector_loads_behaviour_variant(detector):
    assert len(detector.features) == 37
    assert "Destination Port" not in detector.features
    assert "Init_Win_bytes_backward" not in detector.features
    assert detector.threshold > 0


def test_verdict_structure(detector):
    v = detector.score_flow(flows_from(HANDSHAKE)[0])
    assert v.label in detector.classes + ["Unknown anomaly"]
    assert abs(sum(v.class_probs.values()) - 1) < 1e-4
    assert v.anomaly_score is not None and v.anomaly_score >= 0
    assert v.severity in ("none", "low", "medium", "high", "critical")
    assert isinstance(v.to_dict(), dict)


def test_alert_has_shap_reasons(detector):
    # A DDoS-like flow (values based on the DDoS example explained in 05_evaluate)
    row = {f: 0.0 for f in detector.features}
    row.update({"Flow Duration": 1878978, "Total Fwd Packets": 4, "Total Backward Packets": 4,
                "Total Length of Fwd Packets": 26, "Total Length of Bwd Packets": 11607,
                "Fwd Packet Length Max": 20, "Fwd Packet Length Mean": 6.5, "Bwd Packet Length Max": 5840,
                "Bwd Packet Length Mean": 2901.75, "Bwd Packet Length Std": 3291.3, "Max Packet Length": 5840,
                "Packet Length Mean": 1292.6, "Packet Length Std": 2400.0, "Flow Bytes/s": 6191.0,
                "Flow Packets/s": 4.26, "Fwd Packets/s": 2.13, "Bwd Packets/s": 2.13, "Down/Up Ratio": 1,
                "Flow IAT Mean": 268425, "Flow IAT Std": 700000, "Flow IAT Max": 1860000, "Flow IAT Min": 3,
                "Fwd IAT Total": 1878978, "Fwd IAT Mean": 626326, "Fwd IAT Std": 1080000,
                "Fwd IAT Max": 1870000, "Fwd IAT Min": 3, "Bwd IAT Total": 10000, "Bwd IAT Mean": 3333,
                "Bwd IAT Std": 5000, "Bwd IAT Max": 9000, "Bwd IAT Min": 1, "act_data_pkt_fwd": 2})
    v = detector.score_features([row])[0]
    assert v.is_alert and v.source in ("classifier", "both"), v.label
    assert len(v.reasons) == detector.top_k
    assert all(r.feature in detector.features for r in v.reasons)


def test_single_probe_flow_alone_is_not_flagged_by_the_flow_model(detector):
    # Documented limitation (notebook 07): a lone SYN->RST flow looks exactly like ~94,000 benign
    # flows in CIC-IDS2017. Port scans are caught by the correlator instead (tests/test_correlator.py).
    v = detector.score_flows(flows_from(port_scan(1)))[0]
    assert v.label != "PortScan"


def test_single_packet_flow_is_unscored(detector):
    v = detector.score_flows(flows_from([pkt(0, "c2s", 0, SYN, 1024)]))[0]
    assert v.label == "Unscored" and not v.is_alert


def test_threshold_controls_unknown_anomalies(detector):
    flow = flows_from(HANDSHAKE)[0]
    strict = Detector("behaviour", threshold=1e9).score_flow(flow)     # nothing is unusual enough
    assert strict.label != "Unknown anomaly"
    loose = Detector("behaviour", threshold=0.0).score_flow(flow)      # everything is unusual
    assert loose.is_alert and loose.source in ("autoencoder", "both")
