"""The attack lab: safety limits, book-keeping, and real attacks captured on loopback."""
import threading
import time

import pytest

from backend import attack_lab
from backend.attack_lab import ATTACKS, USERS, AttackLab
from engine.sniffer import capture_problem, loopback_interface
from tests.test_api import client, pytestmark  # noqa: F401  (fixture; skip rule)

no_capture = capture_problem() or (None if loopback_interface() else "no loopback interface")


def test_lab_refuses_addresses_outside_loopback(monkeypatch):
    with pytest.raises(RuntimeError, match="127.0.0.0/8"):
        attack_lab.connect("192.168.1.5", 80)
    monkeypatch.setattr(attack_lab, "VICTIM", "8.8.8.8")
    with pytest.raises(RuntimeError, match="127.0.0.0/8"):
        attack_lab.connect("127.0.0.61", 80)


def test_alerts_are_matched_to_the_attack_that_caused_them(monkeypatch):
    monkeypatch.setitem(ATTACKS, "port_scan", lambda source, stop: "done")
    lab = AttackLab()
    first, second = lab.launch("port_scan"), None
    time.sleep(0.2)
    second = lab.launch("port_scan")
    assert first["source"] != second["source"]
    alert = {"id": 7, "label": "PortScan", "detector": "correlator"}
    lab.observe({**alert, "src_ip": second["source"]})
    lab.observe({**alert, "src_ip": USERS[0]})
    lab.observe({**alert, "src_ip": None})
    s = lab.state()
    assert [r["state"] for r in s["runs"]] == ["detected", "watching"] and s["false_alarms"] == 1
    lab.GRACE = 0
    time.sleep(0.2)
    assert lab.state()["runs"][1]["state"] == "missed"
    with pytest.raises(KeyError):
        lab.launch("rm -rf")


def test_attack_needs_a_running_lab(client):  # noqa: F811
    assert client.post("/api/attacks/port_scan").status_code == 409
    assert client.get("/api/attacks").json() is None


@pytest.mark.skipif(bool(no_capture), reason=str(no_capture))
def test_real_attacks_are_detected(client):  # noqa: F811
    assert client.post("/api/session/lab").status_code == 200
    try:
        time.sleep(3)
        assert client.post("/api/attacks/nonsense").status_code == 404
        for name in ATTACKS:
            assert client.post(f"/api/attacks/{name}").status_code == 200
        assert client.post("/api/attacks/slow_connections").status_code == 409        # still running
        end = time.time() + 45
        while time.time() < end and any(r["state"] == "watching" for r in client.get("/api/attacks").json()["runs"]):
            time.sleep(0.5)
    finally:
        assert client.post("/api/session/stop").json()["session"]["state"] == "stopped"
    s = client.get("/api/attacks").json()
    assert {r["attack"]: r["state"] for r in s["runs"]} == dict.fromkeys(ATTACKS, "detected"), s
    # Not "== 0": the classifier flags about 1 in 300 ordinary page visits (README, "Attack lab")
    assert s["visits"] > 0 and s["false_alarms"] <= 2
    assert client.post("/api/session/lab").status_code == 200                           # the ports are free again
    client.post("/api/session/stop")


def test_honeypot_keeps_what_the_attacker_typed_and_alerts_once():
    touched = []
    trap = attack_lab.Honeypot(touched.append)
    trap.start()
    try:
        if trap.ports != [22, 23]:
            pytest.skip("port 22 or 23 is taken by a real service on this computer")
        assert attack_lab.telnet_bot("127.0.0.99", threading.Event()) == "Tried 12 factory-default logins on Telnet, none worked"
        with attack_lab.connect("127.0.0.99", 22) as s:
            attack_lab.read_until(s, b"\r\n")
            s.sendall(b"SSH-2.0-libssh2_1.9.0\r\n")
        time.sleep(0.3)
    finally:
        trap.stop()
    state = trap.state()
    assert state["touches"] == 4 and state["attackers"] == 1 and state["from_users"] == 0
    assert len(touched) == 1                                    # four connections, one alert
    tried = sorted(tuple(x) for s in state["sessions"] for x in s["logins"])
    assert tried == sorted(attack_lab.DEFAULT_LOGINS)
    assert state["sessions"][0]["client"] == "SSH-2.0-libssh2_1.9.0"
    alert = attack_lab.trap_alert(touched[0])
    assert alert["detector"] == "honeypot" and alert["src_ip"] == "127.0.0.99" and alert["dst_port"] == 23
