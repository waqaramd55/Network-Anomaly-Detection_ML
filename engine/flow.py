"""
Flow assembly and feature extraction.

A FLOW is one conversation between two endpoints: all packets with the same
5-tuple (IP A, port A, IP B, port B, protocol), in BOTH directions. This is the idea
behind NetFlow / IPFIX on real routers, and behind CICFlowMeter, which produced the
CIC-IDS2017 training data.

    "forward"  = direction of the flow's first packet (normally client -> server)
    "backward" = the reply direction

A flow ends when:
  1. TCP RST is seen            -> connection aborted (e.g. port-scan probe to a closed port)
  2. TCP FIN seen in BOTH directions -> normal connection teardown
  3. It has lasted longer than the ACTIVE timeout (120 s, as CICFlowMeter) -> split into a new flow
  4. No packet for longer than the IDLE timeout -> considered finished

When a flow ends, its 40 features (engine/feature_spec.py) are computed and handed
to a callback (the detector).
"""
from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, field

from .feature_spec import FEATURE_NAMES
from .packet import ACK, FIN, PSH, RST, SYN, URG, ECE, TCP_PROTO, PacketInfo

ACTIVE_TIMEOUT = 120.0     # seconds, same as CICFlowMeter's default flow timeout
IDLE_TIMEOUT = 120.0       # seconds; lower it for faster reporting at the cost of training fidelity
CLOSED_GRACE = 2.0         # seconds to swallow the last ACKs after a FIN/RST close
HANDSHAKE_TIMEOUT = 5.0    # seconds: a TCP flow that only sent SYNs and got NO reply is closed ("no_reply").
                           # Without this, half-open connections (SYN flood, scans of filtered ports) would
                           # wait for the 120 s idle timeout before anyone sees them. These flows have no
                           # reply packets, so they never match the training data's scorable flows anyway.

Endpoint = tuple[str, int]
FlowKey = tuple[Endpoint, Endpoint, int]


def flow_key(p: PacketInfo) -> FlowKey:
    """Direction-independent key: A->B and B->A packets map to the same flow."""
    a, b = (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
    return (a, b, p.proto) if a <= b else (b, a, p.proto)


# ---------- small statistics helpers (CICFlowMeter uses the SAMPLE standard deviation, n-1) ----------
def _mean(v: list[float]) -> float:
    return sum(v) / len(v) if v else 0.0


def _std(v: list[float]) -> float:
    if len(v) < 2:
        return 0.0
    m = _mean(v)
    return math.sqrt(sum((x - m) ** 2 for x in v) / (len(v) - 1))


def _gaps(times: list[float]) -> list[float]:
    return [b - a for a, b in zip(times, times[1:])]


@dataclass
class Flow:
    first: PacketInfo
    end_reason: str = ""
    fwd_times: list[float] = field(default_factory=list)      # microseconds
    bwd_times: list[float] = field(default_factory=list)
    all_times: list[float] = field(default_factory=list)
    fwd_lens: list[int] = field(default_factory=list)          # payload bytes
    bwd_lens: list[int] = field(default_factory=list)
    all_lens: list[int] = field(default_factory=list)
    fwd_win: int = -1
    bwd_win: int = -1
    fin_fwd: bool = False
    fin_bwd: bool = False
    fwd_ack: bool = False        # did the initiator ever send an ACK? (no -> handshake never completed)
    ip_bytes: int = 0
    flag_counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(
        ["SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE"], 0))

    def __post_init__(self) -> None:
        self.src_ip, self.src_port = self.first.src_ip, self.first.src_port
        self.dst_ip, self.dst_port = self.first.dst_ip, self.first.dst_port
        self.proto = self.first.proto
        self.add(self.first)

    # ---------------------------------------------------------------- packet intake
    def is_forward(self, p: PacketInfo) -> bool:
        return (p.src_ip, p.src_port) == (self.src_ip, self.src_port)

    def add(self, p: PacketInfo) -> None:
        # Whole microseconds: capture timestamps have µs resolution, and integers up to 2^53 are exact
        # in a float, while epoch-seconds x 1e6 (~1.7e15) would otherwise carry rounding noise.
        t = float(round(p.ts * 1e6))
        fwd = self.is_forward(p)
        (self.fwd_times if fwd else self.bwd_times).append(t)
        (self.fwd_lens if fwd else self.bwd_lens).append(p.payload_len)
        self.all_times.append(t)
        self.all_lens.append(p.payload_len)
        self.ip_bytes += p.ip_len

        if p.proto == TCP_PROTO:
            if fwd and self.fwd_win == -1:
                self.fwd_win = p.tcp_window if p.tcp_window is not None else -1
            if not fwd and self.bwd_win == -1:
                self.bwd_win = p.tcp_window if p.tcp_window is not None else -1
            for name, bit in (("SYN", SYN), ("ACK", ACK), ("FIN", FIN), ("RST", RST),
                              ("PSH", PSH), ("URG", URG), ("ECE", ECE)):
                if p.has(bit):
                    self.flag_counts[name] += 1
            if fwd and p.has(ACK):
                self.fwd_ack = True
            if p.has(FIN):
                if fwd:
                    self.fin_fwd = True
                else:
                    self.fin_bwd = True

    # ---------------------------------------------------------------- state
    @property
    def start(self) -> float:
        return self.all_times[0] / 1e6

    @property
    def last_seen(self) -> float:
        return self.all_times[-1] / 1e6

    @property
    def duration_us(self) -> float:
        return self.all_times[-1] - self.all_times[0]

    @property
    def is_unanswered_syn(self) -> bool:
        """TCP connection attempt with no reply at all: every packet so far is a forward SYN."""
        return (self.proto == TCP_PROTO and not self.bwd_lens
                and self.flag_counts["SYN"] == len(self.fwd_lens))

    @property
    def is_scorable(self) -> bool:
        """Flows lasting 0 µs (e.g. a single packet) have undefined rates (division by zero).
        Such rows were removed from the training data, so the model cannot score them."""
        return self.duration_us > 0

    # ---------------------------------------------------------------- features
    def features(self) -> dict[str, float]:
        """The 40 features of engine/feature_spec.py, in the same order and units."""
        dur_s = self.duration_us / 1e6
        n_fwd, n_bwd = len(self.fwd_lens), len(self.bwd_lens)
        rate = (lambda x: x / dur_s) if dur_s > 0 else (lambda x: 0.0)
        flow_iat, fwd_iat, bwd_iat = _gaps(self.all_times), _gaps(self.fwd_times), _gaps(self.bwd_times)

        f = {
            "Destination Port": self.dst_port,
            "Flow Duration": self.duration_us,
            "Total Fwd Packets": n_fwd,
            "Total Backward Packets": n_bwd,
            "Total Length of Fwd Packets": sum(self.fwd_lens),
            "Total Length of Bwd Packets": sum(self.bwd_lens),
            "Fwd Packet Length Max": max(self.fwd_lens, default=0),
            "Fwd Packet Length Min": min(self.fwd_lens, default=0),
            "Fwd Packet Length Mean": _mean(self.fwd_lens),
            "Fwd Packet Length Std": _std(self.fwd_lens),
            "Bwd Packet Length Max": max(self.bwd_lens, default=0),
            "Bwd Packet Length Min": min(self.bwd_lens, default=0),
            "Bwd Packet Length Mean": _mean(self.bwd_lens),
            "Bwd Packet Length Std": _std(self.bwd_lens),
            "Min Packet Length": min(self.all_lens),
            "Max Packet Length": max(self.all_lens),
            "Packet Length Mean": _mean(self.all_lens),
            "Packet Length Std": _std(self.all_lens),
            "Flow Bytes/s": rate(sum(self.all_lens)),
            "Flow Packets/s": rate(n_fwd + n_bwd),
            "Fwd Packets/s": rate(n_fwd),
            "Bwd Packets/s": rate(n_bwd),
            "Down/Up Ratio": n_bwd // n_fwd if n_fwd else 0,
            "Flow IAT Mean": _mean(flow_iat),
            "Flow IAT Std": _std(flow_iat),
            "Flow IAT Max": max(flow_iat, default=0),
            "Flow IAT Min": min(flow_iat, default=0),
            "Fwd IAT Total": sum(fwd_iat),
            "Fwd IAT Mean": _mean(fwd_iat),
            "Fwd IAT Std": _std(fwd_iat),
            "Fwd IAT Max": max(fwd_iat, default=0),
            "Fwd IAT Min": min(fwd_iat, default=0),
            "Bwd IAT Total": sum(bwd_iat),
            "Bwd IAT Mean": _mean(bwd_iat),
            "Bwd IAT Std": _std(bwd_iat),
            "Bwd IAT Max": max(bwd_iat, default=0),
            "Bwd IAT Min": min(bwd_iat, default=0),
            "Init_Win_bytes_forward": self.fwd_win,
            "Init_Win_bytes_backward": self.bwd_win,
            "act_data_pkt_fwd": sum(1 for x in self.fwd_lens if x > 0),
        }
        assert list(f) == FEATURE_NAMES, "feature order must match engine/feature_spec.py"
        return {k: float(v) for k, v in f.items()}

    def summary(self) -> dict:
        """Human-readable metadata for the dashboard (not model input)."""
        return {
            "src_ip": self.src_ip, "src_port": self.src_port,
            "dst_ip": self.dst_ip, "dst_port": self.dst_port,
            "protocol": "TCP" if self.proto == TCP_PROTO else "UDP",
            "start": self.start, "end": self.last_seen,
            "duration_s": self.duration_us / 1e6,
            "packets_fwd": len(self.fwd_lens), "packets_bwd": len(self.bwd_lens),
            "payload_bytes": sum(self.all_lens), "ip_bytes": self.ip_bytes,
            "tcp_flags": dict(self.flag_counts),
            "end_reason": self.end_reason,
            "scorable": self.is_scorable,
        }


class FlowTable:
    """Keeps all active flows and decides when each one is finished."""

    def __init__(self, on_flow_end: Callable[[Flow], None],
                 active_timeout: float = ACTIVE_TIMEOUT, idle_timeout: float = IDLE_TIMEOUT):
        self.on_flow_end = on_flow_end
        self.active_timeout, self.idle_timeout = active_timeout, idle_timeout
        self.flows: dict[FlowKey, Flow] = {}
        self.recently_closed: dict[FlowKey, float] = {}
        self.packets_seen = 0
        self.flows_finished = 0

    def _finish(self, key: FlowKey, reason: str) -> None:
        flow = self.flows.pop(key)
        flow.end_reason = reason
        if reason in ("FIN", "RST"):
            self.recently_closed[key] = flow.last_seen
        self.flows_finished += 1
        self.on_flow_end(flow)

    def process(self, p: PacketInfo) -> None:
        self.packets_seen += 1
        key = flow_key(p)
        flow = self.flows.get(key)

        if flow is None:
            closed_at = self.recently_closed.get(key)
            if closed_at is not None and p.ts - closed_at <= CLOSED_GRACE and not p.has(SYN):
                return              # trailing ACK / retransmission of a connection that already ended
            self.recently_closed.pop(key, None)
            self.flows[key] = flow = Flow(p)
        elif p.ts - flow.start > self.active_timeout:
            self._finish(key, "active_timeout")    # long flow: close it and start a new one with this packet
            self.flows[key] = flow = Flow(p)
        else:
            flow.add(p)

        if p.proto == TCP_PROTO:
            if p.has(RST):
                self._finish(key, "RST")
            elif flow.fin_fwd and flow.fin_bwd:
                self._finish(key, "FIN")

    def expire(self, now: float) -> None:
        """Close flows that have been idle or alive too long. Call periodically (e.g. every second)."""
        for key, flow in list(self.flows.items()):
            if flow.is_unanswered_syn and now - flow.last_seen > HANDSHAKE_TIMEOUT:
                self._finish(key, "no_reply")
            elif now - flow.last_seen > self.idle_timeout:
                self._finish(key, "idle_timeout")
            elif now - flow.start > self.active_timeout:
                self._finish(key, "active_timeout")
        for key, t in list(self.recently_closed.items()):
            if now - t > CLOSED_GRACE:
                del self.recently_closed[key]

    def flush(self) -> None:
        """Close every open flow (end of a PCAP file or capture stopped)."""
        for key in list(self.flows):
            self._finish(key, "flush")
