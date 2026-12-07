"""
Generates a SYNTHETIC demo capture (no real network traffic is sent):

  0-20 s   normal traffic: web page loads (TCP handshake, request, response, FIN) and DNS lookups
  20-22 s  port scan: 192.168.56.66 probes 200 ports of 192.168.56.10 (SYN -> RST)
  25-27 s  SYN flood: 600 SYNs from spoofed random sources to 192.168.56.10:80, never answered
  30-35 s  more normal traffic

Used by the tests and as a safe demo input for the dashboard's PCAP analyser.

    python lab/make_demo_pcap.py            -> lab/pcaps/demo_synthetic.pcap
"""
from __future__ import annotations

import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

T0 = 1_765_000_000.0
CLIENTS = [f"192.168.56.{i}" for i in range(20, 30)]
WEB, DNS_SERVER = "192.168.56.10", "192.168.56.1"
ATTACKER = "192.168.56.66"


def _mac(ip: str) -> str:
    """Deterministic fake MAC per IP. Explicit MACs matter: with a bare Ether(), Scapy tries to resolve
    every destination MAC with ARP on the real network while writing the file (slow, and pointless here)."""
    a, b, c, d = (int(x) for x in ip.split("."))
    return f"02:00:{a:02x}:{b:02x}:{c:02x}:{d:02x}"     # 02:... = locally administered address


def _p(t, src, dst, l4, payload=b""):
    pkt = Ether(src=_mac(src), dst=_mac(dst)) / IP(src=src, dst=dst) / l4
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = T0 + t
    return pkt


def web_session(t, client, sport, rng):
    """Complete HTTP exchange: 3-way handshake, GET, response in MSS-sized segments, FIN teardown."""
    seq_c, seq_s = rng.randint(1, 2**31), rng.randint(1, 2**31)
    out, rtt = [], rng.uniform(0.0004, 0.002)
    out.append(_p(t, client, WEB, TCP(sport=sport, dport=80, flags="S", seq=seq_c, window=64240)))
    out.append(_p(t + rtt, WEB, client, TCP(sport=80, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1, window=65160)))
    t += rtt * 1.5
    out.append(_p(t, client, WEB, TCP(sport=sport, dport=80, flags="A", seq=seq_c + 1, ack=seq_s + 1, window=502)))
    req = b"GET /index.html HTTP/1.1\r\nHost: lab.local\r\nUser-Agent: demo\r\n\r\n"
    t += rng.uniform(0.0005, 0.003)
    out.append(_p(t, client, WEB, TCP(sport=sport, dport=80, flags="PA", seq=seq_c + 1, ack=seq_s + 1, window=502), req))
    size, sent = rng.randint(2_000, 40_000), 0
    t += rng.uniform(0.002, 0.02)                     # server think time
    while sent < size:
        seg = min(1448, size - sent)
        out.append(_p(t, WEB, client, TCP(sport=80, dport=sport, flags="PA" if sent + seg >= size else "A",
                                          seq=seq_s + 1 + sent, ack=seq_c + 1 + len(req), window=509), b"x" * seg))
        sent += seg
        t += rng.uniform(0.00005, 0.0004)
        if sent % (1448 * 4) == 0:                    # delayed ACK every few segments
            out.append(_p(t, client, WEB, TCP(sport=sport, dport=80, flags="A", seq=seq_c + 1 + len(req),
                                              ack=seq_s + 1 + sent, window=502)))
    t += rng.uniform(0.05, 0.5)
    out.append(_p(t, client, WEB, TCP(sport=sport, dport=80, flags="FA", seq=seq_c + 1 + len(req), ack=seq_s + 1 + sent, window=502)))
    out.append(_p(t + rtt, WEB, client, TCP(sport=80, dport=sport, flags="FA", seq=seq_s + 1 + sent, ack=seq_c + 2 + len(req), window=509)))
    out.append(_p(t + rtt * 2, client, WEB, TCP(sport=sport, dport=80, flags="A", seq=seq_c + 2 + len(req), ack=seq_s + 2 + sent, window=502)))
    return out


def dns_lookup(t, client, sport, rng, name):
    q = DNS(id=rng.randint(0, 65535), rd=1, qd=DNSQR(qname=name))
    return [_p(t, client, DNS_SERVER, UDP(sport=sport, dport=53), bytes(q)),
            _p(t + rng.uniform(0.005, 0.03), DNS_SERVER, client, UDP(sport=53, dport=sport), bytes(q) + b"\x00" * 32)]


def build_demo_packets(seed: int = 7, scan_ports: int = 200, flood_syns: int = 600) -> list:
    rng = random.Random(seed)
    pkts = []
    for phase_start, phase_end in [(0, 20), (30, 35)]:
        t = phase_start
        while t < phase_end:
            c = rng.choice(CLIENTS)
            pkts += dns_lookup(t, c, rng.randint(49152, 65535), rng, rng.choice(["lab.local", "example.org", "updates.local"]))
            pkts += web_session(t + 0.05, c, rng.randint(49152, 65535), rng)
            t += rng.uniform(0.2, 0.8)
    for i in range(scan_ports):                        # nmap -sS style port scan
        t, port = 20 + i * 0.01, 1 + i
        sport = 40000 + rng.randint(0, 20000)
        pkts.append(_p(t, ATTACKER, WEB, TCP(sport=sport, dport=port, flags="S", window=1024)))
        pkts.append(_p(t + 0.000047, WEB, ATTACKER, TCP(sport=port, dport=sport, flags="RA", window=0)))
    for i in range(flood_syns):                        # spoofed SYN flood
        src = f"{rng.randint(11, 200)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        pkts.append(_p(25 + i * 0.003, src, WEB, TCP(sport=rng.randint(1024, 65535), dport=80, flags="S", window=512)))
    return sorted(pkts, key=lambda p: p.time)


def main(out: Path = Path(__file__).resolve().parent / "pcaps" / "demo_synthetic.pcap") -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    pkts = build_demo_packets()
    wrpcap(str(out), pkts)
    print(f"wrote {len(pkts):,} packets to {out}")
    return out


if __name__ == "__main__":
    main()
