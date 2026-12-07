"""
Unit tests for the flow engine.

Every expected value below was calculated BY HAND from the packet list (the working is
in the comments), not by running the code. If the extractor computed any feature
differently from engine/feature_spec.py, these tests would fail.

Run:  pytest -v
"""
import math

import pytest

from engine.feature_spec import FEATURE_NAMES
from engine.flow import ACTIVE_TIMEOUT, FlowTable, flow_key
from engine.packet import ACK, FIN, PSH, RST, SYN, TCP_PROTO, UDP_PROTO, PacketInfo

T0 = 1_700_000_000.0                     # a realistic epoch timestamp (Nov 2023)
CLIENT, SERVER = ("192.168.1.10", 51000), ("10.0.0.5", 80)


def pkt(t_us, direction, payload=0, flags=0, window=None, proto=TCP_PROTO, client=CLIENT, server=SERVER):
    """Build a packet at T0 + t_us microseconds. direction: 'c2s' or 's2c'."""
    (sip, sport), (dip, dport) = (client, server) if direction == "c2s" else (server, client)
    return PacketInfo(T0 + t_us / 1e6, sip, dip, sport, dport, proto, payload, flags, window, 40 + payload)


def run(packets, **kw):
    finished = []
    table = FlowTable(finished.append, **kw)
    for p in packets:
        table.process(p)
    return table, finished


# --------------------------------------------------------------------------- full TCP connection
# A complete HTTP-like connection: 3-way handshake, request, response, FIN teardown.
#
#   time(µs)  dir   flags      payload  window
#   0         c2s   SYN        0        64240
#   100       s2c   SYN+ACK    0        28960
#   200       c2s   ACK        0
#   1200      c2s   PSH+ACK    100
#   3200      s2c   PSH+ACK    300
#   3400      c2s   FIN+ACK    0
#   3500      s2c   FIN+ACK    0        <- FIN seen in both directions: flow ends here
#   3600      c2s   ACK        0        <- final ACK of the teardown: must be ignored
HANDSHAKE = [
    pkt(0, "c2s", 0, SYN, 64240),
    pkt(100, "s2c", 0, SYN | ACK, 28960),
    pkt(200, "c2s", 0, ACK, 502),
    pkt(1200, "c2s", 100, PSH | ACK, 502),
    pkt(3200, "s2c", 300, PSH | ACK, 227),
    pkt(3400, "c2s", 0, FIN | ACK, 502),
    pkt(3500, "s2c", 0, FIN | ACK, 227),
    pkt(3600, "c2s", 0, ACK, 502),
]


@pytest.fixture
def tcp_features():
    table, finished = run(HANDSHAKE)
    assert len(finished) == 1, "exactly one flow, the trailing ACK must not create a second one"
    assert not table.flows
    return finished[0], finished[0].features()


def test_flow_ends_on_fin_from_both_sides(tcp_features):
    flow, _ = tcp_features
    assert flow.end_reason == "FIN"
    assert (flow.src_ip, flow.dst_port) == ("192.168.1.10", 80)   # forward = first packet's direction


def test_feature_names_and_order(tcp_features):
    _, f = tcp_features
    assert list(f) == FEATURE_NAMES


def test_counts_and_volume(tcp_features):
    _, f = tcp_features
    assert f["Destination Port"] == 80
    assert f["Flow Duration"] == 3500                      # 3500 - 0 µs
    assert f["Total Fwd Packets"] == 4                     # at 0, 200, 1200, 3400
    assert f["Total Backward Packets"] == 3                # at 100, 3200, 3500
    assert f["Total Length of Fwd Packets"] == 100
    assert f["Total Length of Bwd Packets"] == 300
    assert f["act_data_pkt_fwd"] == 1                      # only the 100-byte request carries data
    assert f["Down/Up Ratio"] == 0                         # 3 // 4


def test_packet_lengths(tcp_features):
    _, f = tcp_features
    # forward payloads [0, 0, 100, 0]: mean 25; sample var = (3*25^2 + 75^2)/3 = 2500 -> std 50
    assert f["Fwd Packet Length Max"] == 100
    assert f["Fwd Packet Length Min"] == 0
    assert f["Fwd Packet Length Mean"] == 25
    assert f["Fwd Packet Length Std"] == pytest.approx(50)
    # backward payloads [0, 300, 0]: mean 100; sample var = (100^2 + 200^2 + 100^2)/2 = 30000
    assert f["Bwd Packet Length Max"] == 300
    assert f["Bwd Packet Length Min"] == 0
    assert f["Bwd Packet Length Mean"] == 100
    assert f["Bwd Packet Length Std"] == pytest.approx(math.sqrt(30000))      # 173.205
    # all payloads [0,0,0,100,300,0,0]: mean 400/7; sample var = (5*(400/7)^2 + (300/7)^2 + (1700/7)^2)/6
    mean_all = 400 / 7
    var_all = (5 * mean_all**2 + (100 - mean_all) ** 2 + (300 - mean_all) ** 2) / 6     # 12857.14
    assert f["Min Packet Length"] == 0
    assert f["Max Packet Length"] == 300
    assert f["Packet Length Mean"] == pytest.approx(mean_all)
    assert f["Packet Length Std"] == pytest.approx(math.sqrt(var_all))          # 113.389


def test_rates(tcp_features):
    _, f = tcp_features
    # duration 3500 µs = 0.0035 s
    assert f["Flow Bytes/s"] == pytest.approx(400 / 0.0035)        # 114,285.7
    assert f["Flow Packets/s"] == pytest.approx(7 / 0.0035)        # 2,000
    assert f["Fwd Packets/s"] == pytest.approx(4 / 0.0035)         # 1,142.9
    assert f["Bwd Packets/s"] == pytest.approx(3 / 0.0035)         # 857.1


def test_inter_arrival_times(tcp_features):
    _, f = tcp_features
    # all gaps: 100, 100, 1000, 2000, 200, 100 -> mean 3500/6
    gaps = [100, 100, 1000, 2000, 200, 100]
    m = 3500 / 6
    assert f["Flow IAT Mean"] == pytest.approx(m)                  # 583.33
    assert f["Flow IAT Std"] == pytest.approx(math.sqrt(sum((g - m) ** 2 for g in gaps) / 5))   # 778.25
    assert f["Flow IAT Max"] == 2000
    assert f["Flow IAT Min"] == 100
    # forward packets at 0, 200, 1200, 3400 -> gaps 200, 1000, 2200
    assert f["Fwd IAT Total"] == 3400
    assert f["Fwd IAT Mean"] == pytest.approx(3400 / 3)
    assert f["Fwd IAT Std"] == pytest.approx(math.sqrt(2026666.6667 / 2), rel=1e-6)          # 1006.65
    assert f["Fwd IAT Max"] == 2200
    assert f["Fwd IAT Min"] == 200
    # backward packets at 100, 3200, 3500 -> gaps 3100, 300
    assert f["Bwd IAT Total"] == 3400
    assert f["Bwd IAT Mean"] == 1700
    assert f["Bwd IAT Std"] == pytest.approx(math.sqrt(1400**2 * 2))                         # 1979.90
    assert f["Bwd IAT Max"] == 3100
    assert f["Bwd IAT Min"] == 300


def test_tcp_window_and_flags(tcp_features):
    flow, f = tcp_features
    assert f["Init_Win_bytes_forward"] == 64240      # window of the client's SYN
    assert f["Init_Win_bytes_backward"] == 28960     # window of the server's SYN+ACK
    assert flow.flag_counts["SYN"] == 2
    assert flow.flag_counts["FIN"] == 2
    assert flow.flag_counts["PSH"] == 2
    assert flow.flag_counts["ACK"] == 6              # every packet except the first SYN (trailing ACK ignored)
    assert flow.flag_counts["RST"] == 0


# --------------------------------------------------------------------------- port-scan probe
def test_port_scan_probe_ends_on_rst():
    # nmap SYN probe to a closed port: SYN, then the target answers RST+ACK after 47 µs.
    _, finished = run([pkt(0, "c2s", 0, SYN, 1024, server=("10.0.0.5", 3690)),
                       pkt(47, "s2c", 0, RST | ACK, 0, server=("10.0.0.5", 3690))])
    assert len(finished) == 1
    flow = finished[0]
    f = flow.features()
    assert flow.end_reason == "RST"
    assert f["Flow Duration"] == 47
    assert (f["Total Fwd Packets"], f["Total Backward Packets"]) == (1, 1)
    assert f["Total Length of Fwd Packets"] == 0          # probes carry no data
    # 2 packets / 47 µs = 42,553.19 packets/s: exactly the PortScan MEDIAN found in 01_eda
    assert f["Flow Packets/s"] == pytest.approx(42553.19149, rel=1e-9)


def test_new_syn_after_close_starts_new_flow():
    # Same 5-tuple reused right after the first connection closed (port reuse)
    reconnect = [pkt(4000, "c2s", 0, SYN, 64240), pkt(4100, "s2c", 0, RST | ACK, 0)]
    _, finished = run(HANDSHAKE + reconnect)
    assert len(finished) == 2
    assert finished[1].features()["Flow Duration"] == 100


# --------------------------------------------------------------------------- timeouts
def test_active_timeout_splits_long_flow():
    t_split = (ACTIVE_TIMEOUT + 1) * 1e6
    table, finished = run([pkt(0, "c2s", 10, PSH | ACK, 500), pkt(1_000_000, "s2c", 10, PSH | ACK, 500),
                           pkt(t_split, "c2s", 10, PSH | ACK, 500)])
    assert len(finished) == 1 and finished[0].end_reason == "active_timeout"
    assert finished[0].features()["Flow Duration"] == 1_000_000
    assert len(table.flows) == 1                       # the third packet started a new flow


def test_idle_flow_expires():
    table, finished = run([pkt(0, "c2s", 10, PSH | ACK, 500), pkt(500, "s2c", 20, PSH | ACK, 500)],
                          idle_timeout=30)
    table.expire(now=T0 + 10)
    assert not finished                                # idle for 10 s < 30 s
    table.expire(now=T0 + 31)
    assert len(finished) == 1 and finished[0].end_reason == "idle_timeout"


def test_unanswered_syn_closes_after_handshake_timeout():
    # SYN + one retransmission 1 s later, never answered (SYN flood / filtered port)
    table, finished = run([pkt(0, "c2s", 0, SYN, 1024), pkt(1_000_000, "c2s", 0, SYN, 1024)])
    table.expire(now=T0 + 4)            # 3 s since the last SYN: still waiting
    assert not finished
    table.expire(now=T0 + 6.5)          # 5.5 s since the last SYN: give up
    assert len(finished) == 1 and finished[0].end_reason == "no_reply"


def test_answered_connection_is_not_closed_by_handshake_timeout():
    table, finished = run(HANDSHAKE[:3])        # SYN, SYN+ACK, ACK: handshake complete, then quiet
    table.expire(now=T0 + 10)
    assert not finished                          # only the normal idle timeout applies


# --------------------------------------------------------------------------- UDP
def test_udp_dns_exchange():
    client, dns = ("192.168.1.10", 53000), ("8.8.8.8", 53)
    table, finished = run([pkt(0, "c2s", 40, proto=UDP_PROTO, client=client, server=dns),
                           pkt(15_000, "s2c", 120, proto=UDP_PROTO, client=client, server=dns)])
    assert not finished                                # UDP has no FIN/RST: only timeouts end it
    table.flush()
    f = finished[0].features()
    assert finished[0].end_reason == "flush"
    assert f["Destination Port"] == 53
    assert f["Flow Duration"] == 15_000
    assert (f["Init_Win_bytes_forward"], f["Init_Win_bytes_backward"]) == (-1, -1)   # no TCP window
    assert f["Flow Bytes/s"] == pytest.approx(160 / 0.015)


def test_single_packet_flow_is_not_scorable():
    table, finished = run([pkt(0, "c2s", 0, SYN, 1024)])
    table.flush()
    assert finished[0].features()["Flow Duration"] == 0
    assert finished[0].features()["Flow Packets/s"] == 0      # no division by zero
    assert finished[0].is_scorable is False


def test_flow_key_is_direction_independent():
    a, b = pkt(0, "c2s"), pkt(1, "s2c")
    assert flow_key(a) == flow_key(b)
