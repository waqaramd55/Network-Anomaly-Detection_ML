"""Tests for engine/packet.py using packets built with Scapy (no network access needed)."""
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from engine.packet import ACK, PSH, SYN, TCP_PROTO, UDP_PROTO, parse_packet


def rebuild(p, t=1_700_000_000.5):
    """Serialise to bytes and parse back, exactly as packets arrive from the network card."""
    q = Ether(bytes(p))
    q.time = t
    return q


def test_tcp_payload_and_header_fields():
    p = rebuild(Ether() / IP(src="192.168.1.10", dst="10.0.0.5") /
                TCP(sport=51000, dport=80, flags="PA", window=502) / Raw(b"x" * 100))
    info = parse_packet(p)
    assert (info.src_ip, info.dst_ip, info.src_port, info.dst_port) == ("192.168.1.10", "10.0.0.5", 51000, 80)
    assert info.proto == TCP_PROTO
    assert info.payload_len == 100
    assert info.tcp_window == 502
    assert info.has(PSH) and info.has(ACK) and not info.has(SYN)
    assert info.ip_len == 20 + 20 + 100           # IP header + TCP header + payload
    assert info.ts == 1_700_000_000.5


def test_ethernet_padding_is_not_counted_as_payload():
    # A bare SYN is 54 bytes; Ethernet pads it to 60. The 6 padding bytes are NOT payload.
    raw = bytes(Ether() / IP() / TCP(flags="S")) + b"\x00" * 6
    info = parse_packet(rebuild(Ether(raw)))
    assert info.payload_len == 0


def test_tcp_options_are_header_not_payload():
    # SYN with MSS + timestamp options: TCP header grows to 32+ bytes, payload is still 0
    p = rebuild(Ether() / IP() / TCP(flags="S", options=[("MSS", 1460), ("Timestamp", (1, 0)), ("NOP", None)]))
    assert parse_packet(p).payload_len == 0


def test_udp_payload():
    p = rebuild(Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(b"q" * 40))
    info = parse_packet(p)
    assert info.proto == UDP_PROTO
    assert info.payload_len == 40
    assert info.tcp_window is None and info.tcp_flags == 0


def test_ipv6_tcp():
    p = rebuild(Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(dport=443, flags="S") / Raw(b"y" * 10))
    info = parse_packet(p)
    assert info.src_ip == "2001:db8::1" and info.dst_port == 443
    assert info.payload_len == 10


def test_non_ip_packet_is_ignored():
    from scapy.layers.l2 import ARP
    assert parse_packet(rebuild(Ether() / ARP())) is None
