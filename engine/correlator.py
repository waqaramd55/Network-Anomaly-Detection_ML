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
  Password guessing     one source -> one service, many short question-and-answer conversations
  Connection flood      one source -> one service, hundreds of complete requests in seconds
  Slow connections      many long conversations in which the client dribbles data and the server
                        never gets to answer (Slowloris)

This is how classic IDS tools work too (Snort's port-scan preprocessor, Zeek's scan
detection): count distinct ports / hosts per source inside a sliding time window.

Why it is needed here (notebook 07, findings): in CIC-IDS2017 a lone SYN->RST probe has
exactly the same features as ~94,000 benign flows, so no per-flow model can flag it.

The last three rules were added after the attack lab (backend/attack_lab.py): against real traffic
the per-flow models called nearly all of those flows normal. One login attempt or one page request
IS normal; only the repetition is not. The thresholds are limits chosen by hand, not learned.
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


def is_dialogue(flow: Flow) -> bool:
    """A short question-and-answer conversation with little data each way: what a login attempt looks like."""
    return (flow.proto == TCP_PROTO and sum(flow.all_lens) <= 6000
            and sum(1 for n in flow.fwd_lens if n) >= 3 and sum(1 for n in flow.bwd_lens if n) >= 3)


def is_served(flow: Flow) -> bool:
    """A TCP conversation in which the client sent something and got an answer."""
    return flow.proto == TCP_PROTO and sum(flow.fwd_lens) > 0 and sum(flow.bwd_lens) > 0


def is_stalled(flow: Flow) -> bool:
    """The client kept the connection busy for 10 s or more, yet the server never had a full request to answer."""
    return (flow.proto == TCP_PROTO and flow.duration_us >= 10e6
            and sum(1 for n in flow.fwd_lens if n) >= 2 and sum(flow.bwd_lens) == 0)


class FlowCorrelator:
    def __init__(self, window: float = 10.0, port_threshold: int = 20, host_threshold: int = 20,
                 syn_flood_threshold: int = 200, cooldown: float = 30.0,
                 login_threshold: int = 20, login_window: float = 60.0,
                 request_threshold: int = 200, stalled_threshold: int = 20):
        self.window = window
        self.port_threshold, self.host_threshold = port_threshold, host_threshold
        self.syn_flood_threshold, self.cooldown = syn_flood_threshold, cooldown
        self.by_src: dict[str, deque] = defaultdict(deque)      # src -> (time, dst_ip, dst_port)
        self.half_open_to: dict[tuple, deque] = defaultdict(deque)  # (dst ip, dst port) -> (time, src_ip)
        # (rule, test for one flow, how many, within how many seconds, label, what to say)
        self.repeat_rules = (
            ("login", is_dialogue, login_threshold, login_window, "BruteForce",
             "{src} held {n} short question-and-answer conversations with {dst}:{port} within {w:.0f} s, like repeated login attempts"),
            ("requests", is_served, request_threshold, window, "DoS",
             "{src} made {n} separate connections to {dst}:{port} within {w:.0f} s"),
            ("stalled", is_stalled, stalled_threshold, window, "DoS",
             "{src} held {n} connections to {dst}:{port} open without ever finishing a request"),
        )
        self.repeats: dict[tuple, deque] = defaultdict(deque)   # (rule, src, dst, port) -> (time,)
        self.last_alert: dict[tuple, float] = {}
        self._last_sweep = 0.0

    def _prune(self, q: deque, now: float, window: float | None = None) -> None:
        while q and now - q[0][0] > (window or self.window):
            q.popleft()

    def _forget(self, now: float) -> None:
        """Once a minute, drop hosts not heard from lately, so a long capture does not fill the memory."""
        if abs(now - self._last_sweep) < 60:
            return
        self._last_sweep = now
        for table in (self.by_src, self.half_open_to, self.repeats):
            for key in [k for k, q in table.items() if not q or now - q[-1][0] > 60]:
                del table[key]

    def _fire(self, key: tuple, now: float) -> bool:
        """Rate-limit: at most one alert per key per cooldown period (prevents alert storms)."""
        if now - self.last_alert.get(key, -1e18) < self.cooldown:
            return False
        self.last_alert[key] = now
        return True

    def observe(self, flow: Flow) -> list[CorrelatedAlert]:
        """Feed every finished flow (including unscorable ones). Returns new alerts, if any."""
        now, alerts = flow.last_seen, []
        self._forget(now)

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

        for rule, matches, threshold, window, label, text in self.repeat_rules:
            if not matches(flow):
                continue
            key = (rule, flow.src_ip, flow.dst_ip, flow.dst_port)
            q = self.repeats[key]
            q.append((now,))
            self._prune(q, now, window)
            if len(q) >= threshold and self._fire(key, now):
                alerts.append(CorrelatedAlert(
                    label, "high", flow.src_ip, flow.dst_ip, now,
                    text.format(src=flow.src_ip, dst=flow.dst_ip, port=flow.dst_port, n=len(q), w=window),
                    {"conversations": len(q), "port": flow.dst_port, "window_s": window}))
        return alerts
