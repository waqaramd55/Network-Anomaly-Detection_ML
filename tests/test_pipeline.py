"""End-to-end: synthetic PCAP file -> sniffer.read_pcap -> Pipeline -> flows and alerts."""
import sys
from pathlib import Path

import pytest
from scapy.utils import wrpcap

from engine.correlator import FlowCorrelator
from engine.detector import MODEL_DIR, VARIANTS, Detector
from engine.pipeline import Pipeline
from engine.sniffer import read_pcap

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab"))
from make_demo_pcap import ATTACKER, WEB, build_demo_packets  # noqa: E402

needed = [MODEL_DIR / f for f in VARIANTS["behaviour"].values()]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in needed), reason="trained models not found")


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    path = tmp_path_factory.mktemp("pcap") / "demo.pcap"
    wrpcap(str(path), build_demo_packets())
    flows, alerts = [], []
    p = Pipeline(Detector("behaviour"), FlowCorrelator(), on_flow=flows.append, on_alert=alerts.append)
    for pkt in read_pcap(path):
        p.process(pkt)
    p.finish()
    return p, flows, alerts


def test_every_packet_is_counted(result):
    p, flows, _ = result
    assert p.stats["packets"] == len(build_demo_packets())
    assert p.stats["flows"] == len(flows) > 0


def test_port_scan_found_by_correlator(result):
    _, _, alerts = result
    scans = [a for a in alerts if a["label"] == "PortScan" and a["detector"] == "correlator"]
    assert len(scans) == 1                                    # one alert for 200 probes (cooldown)
    assert (scans[0]["src_ip"], scans[0]["dst_ip"]) == (ATTACKER, WEB)


def test_syn_flood_found_by_correlator(result):
    _, _, alerts = result
    floods = [a for a in alerts if a["label"] == "SYN flood"]
    assert len(floods) == 1 and floods[0]["dst_ip"] == WEB and floods[0]["severity"] == "critical"
    evidence = {r["feature"]: r["value"] for r in floods[0]["reasons"]}
    assert evidence["port"] == 80 and evidence["distinct_sources"] >= 150   # the spoofed flood, not the scan


def test_spoofed_syns_are_single_packet_unscored_flows(result):
    _, flows, _ = result
    flood_flows = [f for f in flows if f["dst_ip"] == WEB and f["dst_port"] == 80 and f["packets_bwd"] == 0]
    assert len(flood_flows) >= 600
    assert all(f["verdict"]["label"] == "Unscored" for f in flood_flows)


def test_events_are_complete(result):
    _, flows, alerts = result
    for e in flows[:50]:
        assert {"id", "src_ip", "dst_ip", "protocol", "verdict", "end_reason"} <= set(e)
    for a in alerts:
        assert {"time", "label", "severity", "detector", "description", "reasons"} <= set(a)


def test_cli_in_fresh_process(tmp_path):
    # A separate interpreter, exactly as a user runs it: catches missing imports that the test
    # process would otherwise hide (e.g. Scapy's Ethernet decoder being loaded by another test).
    import subprocess
    path = tmp_path / "demo.pcap"
    wrpcap(str(path), build_demo_packets(scan_ports=30, flood_syns=0))
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run([sys.executable, "-m", "engine", "pcap", str(path)], cwd=root,
                         capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr
    assert "unknown LL type" not in out.stdout + out.stderr
    assert "packets 0 " not in out.stdout
    assert "PortScan" in out.stdout


def test_cli_pcap_command_runs(tmp_path, capsys):
    from engine.cli import main
    path = tmp_path / "demo.pcap"
    wrpcap(str(path), build_demo_packets(scan_ports=30, flood_syns=0))
    out_csv = tmp_path / "flows.csv"
    main(["pcap", str(path), "--csv", str(out_csv)])
    text = capsys.readouterr().out
    assert "Summary" in text and "PortScan" in text
    assert out_csv.exists() and out_csv.read_text().count("\n") > 10
