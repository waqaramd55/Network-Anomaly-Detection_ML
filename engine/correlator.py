"""
Cross-flow correlation: attacks that are invisible in ONE flow but obvious across MANY.

The per-flow ML models judge each conversation on its own. Some attacks are only visible
when flows are grouped by host over a short time window:

  Port scan (vertical)  one source -> one target, many different ports, almost no data
                        (nmap -sS: SYN to each port, RST back from closed ports)
  Host sweep (horizontal) one source -> many targets, same port (searching for e.g. SSH servers)
  SYN flood             many half-open connections to one target (SYN sent, never completed);
                        often spoofed sources, so every flow is a single packet that the ML
                        models cannot even score

This is how classic IDS tools work too (Snort's port-scan preprocessor, Zeek's scan
detection): count distinct ports / hosts per source inside a sliding time window.

Why it is needed here (notebook 07, findings): in CIC-IDS2017 a lone SYN->RST probe has
exactly the same features as ~94,000 benign flows, so no per-flow model can flag it.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field

from .flow import Flow
from .packet import TCP_PROTO


@dataclass
class CorrelatedAlert:
    label: str               # PortScan / HostSweep / SYN flood
    severity: str
    src_ip: str | None
    dst_ip: str | None
    time: float
    description: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def is_probe(flow: Flow) -> bool:
    """A connection attempt that carried no data from the initiator: a probe, a failed or a refused connection."""
    return sum(flow.fwd_lens) == 0 and len(flow.fwd_lens) <= 3


def is_half_open(flow: Flow) -> bool:
    """Handshake abandoned by the initiator: it sent SYN but never the final ACK, and the target did
    NOT refuse. (SYN answered by RST is a *refused* connection, e.g. a scan probe to a closed port,
    not a half-open one.)"""
    return (flow.proto == TCP_PROTO and flow.flag_counts["SYN"] > 0
            and not flow.fwd_ack and flow.end_reason != "RST")


class FlowCorrelator:
    def __init__(self, window: float = 10.0, port_threshold: int = 20, host_threshold: int = 20,
                 syn_flood_threshold: int = 200, cooldown: float = 30.0):
        self.window = window
        self.port_threshold, self.host_threshold = port_threshold, host_threshold
        self.syn_flood_threshold, self.cooldown = syn_flood_threshold, cooldown
        self.by_src: dict[str, deque] = defaultdict(deque)      # src -> (time, dst_ip, dst_port)
        self.half_open_to: dict[tuple, deque] = defaultdict(deque)  # (dst ip, dst port) -> (time, src_ip)
        self.last_alert: dict[tuple, float] = {}

    def _prune(self, q: deque, now: float) -> None:
        while q and now - q[0][0] > self.window:
            q.popleft()

    def _fire(self, key: tuple, now: float) -> bool:
        """Rate-limit: at most one alert per key per cooldown period (prevents alert storms)."""
        if now - self.last_alert.get(key, -1e18) < self.cooldown:
            return False
        self.last_alert[key] = now
        return True

    def observe(self, flow: Flow) -> list[CorrelatedAlert]:
        """Feed every finished flow (including unscorable ones). Returns new alerts, if any."""
        now, alerts = flow.last_seen, []

        if is_probe(flow):
            q = self.by_src[flow.src_ip]
            q.append((now, flow.dst_ip, flow.dst_port))
            self._prune(q, now)

            # vertical scan: many ports on one target
            ports = {p for _, d, p in q if d == flow.dst_ip}
            if len(ports) >= self.port_threshold and self._fire(("scan", flow.src_ip, flow.dst_ip), now):
                alerts.append(CorrelatedAlert(
                    "PortScan", "medium", flow.src_ip, flow.dst_ip, now,
                    f"{flow.src_ip} probed {len(ports)} ports on {flow.dst_ip} within {self.window:.0f} s",
                    {"distinct_ports": len(ports), "sample_ports": sorted(ports)[:20], "window_s": self.window}))

            # horizontal sweep: one port on many targets
            hosts = {d for _, d, p in q if p == flow.dst_port}
            if len(hosts) >= self.host_threshold and self._fire(("sweep", flow.src_ip, flow.dst_port), now):
                alerts.append(CorrelatedAlert(
                    "HostSweep", "medium", flow.src_ip, None, now,
                    f"{flow.src_ip} probed port {flow.dst_port} on {len(hosts)} hosts within {self.window:.0f} s",
                    {"distinct_hosts": len(hosts), "port": flow.dst_port, "window_s": self.window}))

        if is_half_open(flow):
            target = (flow.dst_ip, flow.dst_port)          # a flood hits one service; a scan spreads over many
            q = self.half_open_to[target]
            q.append((now, flow.src_ip))
            self._prune(q, now)
            if len(q) >= self.syn_flood_threshold and self._fire(("synflood", *target), now):
                sources = {s for _, s in q}
                alerts.append(CorrelatedAlert(
                    "SYN flood", "critical", None, flow.dst_ip, now,
                    f"{len(q)} half-open TCP connections to {flow.dst_ip}:{flow.dst_port} within "
                    f"{self.window:.0f} s from {len(sources)} source(s)"
                    + (" (likely spoofed)" if len(sources) > len(q) / 2 else ""),
                    {"half_open": len(q), "distinct_sources": len(sources), "port": flow.dst_port,
                     "window_s": self.window}))
        return alerts
