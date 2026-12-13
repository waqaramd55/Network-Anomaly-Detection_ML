"""API tests: the FastAPI app in-process (TestClient), with a temporary database."""
import time

import pytest
from fastapi.testclient import TestClient
from scapy.utils import wrpcap

from backend.main import ROOT, create_app
from backend.service import clean
from engine.detector import MODEL_DIR, VARIANTS
from tests.test_pipeline import ATTACKER, WEB, build_demo_packets

needed = [MODEL_DIR / f for f in VARIANTS["behaviour"].values()]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in needed), reason="trained models not found")


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "test.db", stats_interval=0.2)) as c:
        yield c


def wait_done(client, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = client.get("/api/session").json()
        if not s["busy"]:
            return s
        time.sleep(0.2)
    raise TimeoutError("session did not finish")


def test_health_and_model(client):
    assert client.get("/api/health").json()["status"] == "ok"
    m = client.get("/api/model").json()
    assert m["variant"] == "behaviour" and len(m["features"]) == 37 and "Benign" in m["classes"]


def test_demo_session_end_to_end(client):
    r = client.post("/api/session/demo")
    assert r.status_code == 200 and r.json()["busy"]
    s = wait_done(client)
    assert s["session"]["state"] == "finished" and s["session"]["progress"] == 1.0

    stats = client.get("/api/stats").json()
    assert stats["flows"] > 800 and stats["alert_labels"] == {"PortScan": 1, "SYN flood": 1}
    assert stats["timeline"]["points"] and stats["severities"]["critical"] == 1

    alerts = client.get("/api/alerts").json()
    assert alerts["total"] == 2
    scan = client.get("/api/alerts", params={"label": "PortScan"}).json()["items"][0]
    assert (scan["src_ip"], scan["dst_ip"]) == (ATTACKER, WEB) and scan["status"] == "new"

    # the analyst marks it as handled
    r = client.patch(f"/api/alerts/{scan['id']}", json={"status": "acknowledged"})
    assert r.json()["status"] == "acknowledged"
    assert client.patch(f"/api/alerts/{scan['id']}", json={"status": "bogus"}).status_code == 422

    flows = client.get("/api/flows", params={"limit": 5}).json()
    assert flows["total"] > 800 and len(flows["items"]) == 5
    assert "features" not in flows["items"][0]                 # list view stays small
    benign = client.get("/api/flows", params={"label": "Benign", "limit": 1}).json()["items"][0]
    detail = client.get(f"/api/flows/{benign['id']}").json()
    assert len(detail["features"]) == 40 and "class_probs" in detail["verdict"]

    history = client.get("/api/sessions").json()
    assert history[0]["kind"] == "demo" and history[0]["alerts"] == 2


def test_websocket_streams_events(client):
    with client.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "status"
        client.post("/api/session/demo")
        seen = set()
        for _ in range(5000):
            msg = ws.receive_json()
            seen.add(msg["type"])
            if msg["type"] == "status" and msg["data"]["session"]["state"] == "finished":
                break
        assert {"flow", "alert", "status"} <= seen


def test_pcap_upload(client, tmp_path):
    path = tmp_path / "small.pcap"
    wrpcap(str(path), build_demo_packets(scan_ports=30, flood_syns=0))
    with open(path, "rb") as fh:
        r = client.post("/api/session/pcap", files={"file": ("small.pcap", fh, "application/octet-stream")})
    assert r.status_code == 200, r.text
    s = wait_done(client)
    assert s["session"]["kind"] == "pcap" and s["session"]["source"] == "small.pcap"
    assert s["session"]["state"] == "finished"
    assert client.get("/api/stats").json()["alert_labels"].get("PortScan") == 1


def test_upload_rejects_non_pcap(client):
    r = client.post("/api/session/pcap", files={"file": ("notes.pcap", b"hello, not a capture", "text/plain")})
    assert r.status_code == 400 and "pcap" in r.json()["detail"]


def test_one_session_at_a_time(client):
    client.post("/api/session/demo")
    r = client.post("/api/session/demo")
    assert r.status_code == 409
    wait_done(client)
    assert client.post("/api/session/stop").status_code == 409     # nothing running anymore


def test_live_needs_capture_rights_and_a_known_iface(client):
    problem = client.get("/api/session").json()["capture_problem"]
    r = client.post("/api/session/live", json={"iface": "no-such-interface"})
    assert r.status_code == (403 if problem else 404)


def test_live_is_refused_with_the_reason(client, monkeypatch):
    monkeypatch.setattr("backend.service.capture_problem", lambda: "no driver")
    for path, body in (("live", {"iface": "Wi-Fi"}), ("lab", None)):
        r = client.post(f"/api/session/{path}", json=body)
        assert r.status_code == 403 and r.json()["detail"] == "no driver"


def test_settings_threshold(client):
    s = client.get("/api/settings").json()
    r = client.put("/api/settings", json={"threshold": 0.5}).json()
    assert r["effective_threshold"] == 0.5
    r = client.put("/api/settings", json={"reset_threshold": True}).json()
    assert r["effective_threshold"] == s["default_threshold"]
    assert client.put("/api/settings", json={"threshold": -1}).status_code == 422


def test_reports_allow_list(client):
    assert client.get("/api/reports/deployed").status_code == 200
    assert client.get("/api/reports/..%2F..%2Fsecret").status_code == 404


def test_clean_makes_json_safe():
    import numpy as np
    assert clean({"a": float("nan"), "b": [np.float32(1.5), np.int64(3)], "c": float("inf")}) == \
        {"a": None, "b": [1.5, 3], "c": None}


def test_graph_shows_attacks_and_folds_spoofed_sources(client):
    client.post("/api/session/demo")
    wait_done(client)
    links = client.get("/api/graph").json()["links"]
    by_attack = {x["attack"]: x for x in links if x["attack"]}
    assert by_attack["PortScan"]["source_ip"] == ATTACKER and by_attack["PortScan"]["target_ip"] == WEB
    assert by_attack["SYN flood"]["source_hosts"] > 500 and by_attack["SYN flood"]["target_ip"] == WEB
    assert sum(x["flows"] for x in links) == client.get("/api/stats").json()["flows"]
    assert len(links) < 60                                      # readable, whatever the traffic


def test_old_alert_never_shows_a_flow_of_another_session(client):
    engine = client.app.state.engine
    old = engine.store.create_session("pcap", "old.pcap", "behaviour", 0.1, 0.0)
    aid = engine.store.add_alert(old, {"time": 1.0, "label": "DoS", "severity": "high", "detector": "classifier",
                                       "description": "x", "flow_id": 1})
    client.post("/api/session/demo")
    wait_done(client)
    assert client.get("/api/flows/1").status_code == 200
    assert client.get(f"/api/alerts/{aid}").json()["flow"] is None


def test_lab_what_if_scoring(client):
    typical = client.get("/api/model").json()["typical_benign"]
    v = client.post("/api/lab/score", json={"features": typical}).json()
    assert {"label", "class_probs", "reasons", "anomaly_score"} <= set(v)
    assert client.post("/api/lab/score", json={"features": {"Flow Duration": 1}}).status_code == 422


def test_lab_draws_labelled_test_flows(client):
    r = client.get("/api/lab/classes")
    if r.status_code == 404:
        pytest.skip("processed dataset not on this computer")
    d = client.post("/api/lab/draw/DDoS").json()
    assert d["truth"]["class"] == "DDoS" and len(d["features"]) == 40 and d["verdict"]["label"]
    assert client.post("/api/lab/draw/Nope").status_code == 404


def test_graph_keeps_real_attackers_when_many_hosts_look_unusual():
    from backend.service import SessionData
    d = SessionData()
    flow = {"end": 1.0, "dst_ip": "10.0.0.1", "dst_port": 80, "protocol": "TCP", "payload_bytes": 9}
    for i in range(40):                                        # 40 busy hosts, all flagged as unusual
        d.add_flow({**flow, "id": i, "src_ip": f"10.0.1.{i}", "ip_bytes": 10**8})
        d.add_alert({"time": 1.0, "severity": "low", "label": "Unknown anomaly", "src_ip": f"10.0.1.{i}", "dst_ip": "10.0.0.1"})
    d.add_flow({**flow, "id": 99, "src_ip": "10.0.9.9", "ip_bytes": 60})
    d.add_alert({"time": 1.0, "severity": "medium", "label": "PortScan", "src_ip": "10.0.9.9", "dst_ip": "10.0.0.1"})
    links = d.graph()["links"]
    assert [x["attack"] for x in links if x["source_ip"] == "10.0.9.9"] == ["PortScan"]

@pytest.mark.skipif(not (ROOT / "frontend" / "dist" / "index.html").exists(), reason="dashboard not built")
@pytest.mark.parametrize("path", ["/", "/alerts", "/index.html"])
def test_dashboard_page_is_never_served_stale(client, path):
    r = client.get(path)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-cache"
