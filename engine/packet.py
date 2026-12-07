"""
Packet parsing: turns a raw captured packet (Scapy object) into the few header fields
the flow engine needs.

Layers involved (OSI model):
  Layer 2  Ethernet   - ignored (only carries the IP packet across one link)
  Layer 3  IPv4/IPv6  - source / destination IP address, total length
  Layer 4  TCP / UDP  - source / destination port, TCP flags, TCP window, header length
  Payload             - application data (HTTP, SSH, DNS ...); only its LENGTH is used

Privacy by design: payload CONTENT is never read or stored, only sizes and header fields.
"""
from __future__ import annotations

from dataclasses import dataclass

# TCP flag bits (from the TCP header, RFC 793 / RFC 3168)
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

TCP_PROTO, UDP_PROTO = 6, 17


@dataclass(slots=True)
class PacketInfo:
    ts: float                    # capture time, seconds since the Unix epoch
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: int                   # 6 = TCP, 17 = UDP (IP "protocol" field)
    payload_len: int             # transport-layer payload bytes (what CICFlowMeter calls packet length)
    tcp_flags: int = 0           # bit mask of FIN/SYN/RST/PSH/ACK/URG/ECE/CWR (0 for UDP)
    tcp_window: int | None = None  # TCP receive window field (None for UDP)
    ip_len: int = 0              # whole IP packet size in bytes (for throughput statistics)

    def has(self, flag: int) -> bool:
        return bool(self.tcp_flags & flag)


def parse_packet(pkt) -> PacketInfo | None:
    """Extract a PacketInfo from a Scapy packet. Returns None for anything that is not TCP/UDP over IP."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    if IP in pkt:
        ip = pkt[IP]
        ip_len = int(ip.len) if ip.len else len(ip)
        l4_bytes = ip_len - ip.ihl * 4                 # IP total length minus the IP header
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        ip_len = int(ip.plen) + 40 if ip.plen else len(ip)
        l4_bytes = ip_len - 40                         # fixed 40-byte IPv6 header (extension headers ignored)
    else:
        return None

    if TCP in pkt:
        tcp = pkt[TCP]
        # Payload = L4 bytes - TCP header (data offset is in 32-bit words).
        # Computed from the length fields, NOT len(payload): short Ethernet frames are padded
        # to 60 bytes, and Scapy would otherwise count that padding as data.
        payload = l4_bytes - (tcp.dataofs or 5) * 4
        return PacketInfo(float(pkt.time), ip.src, ip.dst, int(tcp.sport), int(tcp.dport), TCP_PROTO,
                          max(payload, 0), int(tcp.flags), int(tcp.window), ip_len)
    if UDP in pkt:
        udp = pkt[UDP]
        payload = (int(udp.len) if udp.len else l4_bytes) - 8   # 8-byte UDP header
        return PacketInfo(float(pkt.time), ip.src, ip.dst, int(udp.sport), int(udp.dport), UDP_PROTO,
                          max(payload, 0), 0, None, ip_len)
    return None
