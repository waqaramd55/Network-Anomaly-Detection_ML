"""Tests for cross-flow correlation (port scans, host sweeps, SYN floods)."""
from engine.correlator import FlowCorrelator
from engine.flow import FlowTable
from engine.packet import ACK, RST, SYN
from tests.test_flow import HANDSHAKE, pkt


def run(packets, correlator):
    alerts = []
    table = FlowTable(lambda f: alerts.extend(correlator.observe(f)))
    for p in packets:
        table.process(p)
    table.flush()
    return alerts


def scan(n_ports, target="10.0.0.5", start_us=0, gap_us=1000):
    out = []
    for i in range(n_ports):
        t, server = start_us + i * gap_us, (target, 1000 + i)
        out += [pkt(t, "c2s", 0, SYN, 1024, server=server), pkt(t + 47, "s2c", 0, RST | ACK, 0, server=server)]
    return out


def test_vertical_port_scan_detected_once():
    alerts = run(scan(50), FlowCorrelator(port_threshold=20))
    assert [a.label for a in alerts] == ["PortScan"]           # one alert, not 31 (cooldown)
    a = alerts[0]
    assert (a.src_ip, a.dst_ip) == ("192.168.1.10", "10.0.0.5")
    assert a.evidence["distinct_ports"] == 20                  # fired as soon as the 20th port was probed


def test_few_ports_is_not_a_scan():
    assert run(scan(5), FlowCorrelator(port_threshold=20)) == []


def test_slow_scan_outside_window_is_not_flagged():
    # 50 ports, one every 2 s: never 20 inside a 10 s window
    assert run(scan(50, gap_us=2_000_000), FlowCorrelator(window=10, port_threshold=20)) == []


def test_normal_connection_is_not_a_probe():
    assert run(HANDSHAKE, FlowCorrelator(port_threshold=1)) == []   # carries data -> never counted


def test_host_sweep_detected():
    packets = []
    for i in range(25):
        server = (f"10.0.0.{i + 1}", 22)
        packets += [pkt(i * 1000, "c2s", 0, SYN, 1024, server=server),
                    pkt(i * 1000 + 50, "s2c", 0, RST | ACK, 0, server=server)]
    alerts = run(packets, FlowCorrelator(host_threshold=20))
    assert [a.label for a in alerts] == ["HostSweep"]
    assert alerts[0].evidence["port"] == 22


def test_syn_flood_from_spoofed_sources():
    # 300 single SYNs from different (spoofed) sources to one web server, no replies
    packets = [pkt(i * 100, "c2s", 0, SYN, 512, client=(f"172.16.{i // 250}.{i % 250 + 1}", 40000 + i))
               for i in range(300)]
    alerts = run(packets, FlowCorrelator(syn_flood_threshold=200))
    assert [a.label for a in alerts] == ["SYN flood"]
    assert alerts[0].dst_ip == "10.0.0.5" and alerts[0].severity == "critical"
    assert alerts[0].evidence["distinct_sources"] >= 200          # spoofed: (almost) every SYN from a new IP


def test_syn_flood_with_server_replies():
    # Classic SYN flood: the server DOES answer SYN+ACK, the spoofed client never completes the handshake
    packets = []
    for i in range(250):
        client = (f"172.16.{i // 250}.{i % 250 + 1}", 40000 + i)
        packets += [pkt(i * 100, "c2s", 0, SYN, 512, client=client),
                    pkt(i * 100 + 30, "s2c", 0, SYN | ACK, 64240, client=client)]
    assert [a.label for a in run(packets, FlowCorrelator(syn_flood_threshold=200))] == ["SYN flood"]


def test_port_scan_refusals_are_not_a_syn_flood():
    # 300 probes answered by RST: refused connections, NOT half-open ones
    alerts = run(scan(300), FlowCorrelator(port_threshold=20, syn_flood_threshold=200))
    assert [a.label for a in alerts] == ["PortScan"]
