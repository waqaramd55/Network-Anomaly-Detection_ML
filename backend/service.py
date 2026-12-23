"""
The engine service: runs ONE analysis session at a time and keeps what the dashboard shows.

    session = live capture on an interface
            | the attack lab                  (real attacks, inside this computer only)
            | a PCAP file uploaded by the user
            | the synthetic demo capture      (safe, works without a capture driver)

Threads
    The packets are processed in a background thread (Scapy's sniffer thread, or a worker thread
    reading the PCAP), while the web server answers requests in its own threads and event loop.
    Shared state is protected by locks, and events cross into the asyncio event loop with
    loop.call_soon_threadsafe, the one thread-safe way to hand work to an asyncio loop.

Back-pressure
    Every WebSocket client has a bounded queue. If a client cannot keep up (a 50 MB PCAP produces
    flows much faster than a browser can draw them), new events for that client are dropped and
    counted, instead of letting memory grow without limit. The dashboard can always re-read the
    full state through the REST API.
"""
from __future__ import annotations

import asyncio
import importlib.util
import math
import threading
import time
from collections import Counter, OrderedDict
from pathlib import Path

from engine.correlator import FlowCorrelator
from engine.detector import MODEL_DIR, VARIANTS, Detector
from engine.flow import IDLE_TIMEOUT
from engine.packet import PacketInfo
from engine.pipeline import Pipeline
from engine.sniffer import DEFAULT_BPF, LiveCapture, capture_problem, list_interfaces, loopback_interface, read_pcap

from . import attack_lab
from .store import AlertStore

ROOT = Path(__file__).resolve().parent.parent
MAX_FLOWS = 5000                 # most recent flows kept in memory for the flow explorer
MAX_EDGES = 20_000              # host pairs remembered for the network map
MAX_TIMELINE_KEYS = 86_400       # one bucket per second of traffic: at most one day
ANOMALY = "Unknown anomaly"
TRAP = "Honeypot"               # says THAT someone attacked; another label usually says what they did
QUEUE_SIZE = 2000                # per WebSocket client
SEVERITIES = ("none", "low", "medium", "high", "critical")


class EngineError(Exception):
    """An error the API reports to the client, with an HTTP status code."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def clean(o):
    """Make a value JSON-safe: numpy scalars -> Python numbers, NaN / infinity -> None."""
    if isinstance(o, float):
        return o if math.isfinite(o) else None
    if isinstance(o, dict):
        return {k: clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [clean(v) for v in o]
    if hasattr(o, "item") and not isinstance(o, (str, bytes)):
        return clean(o.item())
    return o


def compact(flow_event: dict) -> dict:
    """A flow without its 40 features and class probabilities: what the live table needs."""
    v = flow_event["verdict"]
    return {**{k: x for k, x in flow_event.items() if k != "features"},
            "verdict": {k: v[k] for k in ("label", "is_alert", "severity", "source", "confidence", "anomaly_score")}}


class SessionData:
    """In-memory view of the current session: recent flows, traffic timeline, top talkers."""

    def __init__(self):
        self.lock = threading.Lock()
        self.flows: OrderedDict[int, dict] = OrderedDict()
        self.timeline: dict[int, list[int]] = {}          # second -> [packets, ip bytes, flows, alerts]
        self.src_bytes: Counter = Counter()               # who sends the most traffic
        self.dst_ports: Counter = Counter()               # which services are used
        self.protocols: Counter = Counter()
        self.severities: Counter = Counter()
        self.edges: dict[tuple[str, str], dict] = {}      # (src ip, dst ip) -> totals, for the network map
        self.flooded: set[str] = set()                    # targets of a SYN flood

    def _edge(self, src: str, dst: str) -> dict | None:
        e = self.edges.get((src, dst))
        if e is None and len(self.edges) < MAX_EDGES:
            e = self.edges[(src, dst)] = {"flows": 0, "bytes": 0, "payload": 0, "attacks": Counter()}
        return e

    def _bucket(self, ts: float) -> list[int]:
        s = int(ts)
        b = self.timeline.get(s)
        if b is None:
            b = self.timeline[s] = [0, 0, 0, 0]
            while len(self.timeline) > MAX_TIMELINE_KEYS:
                self.timeline.pop(next(iter(self.timeline)))
        return b

    def add_packet(self, p: PacketInfo) -> None:
        with self.lock:
            b = self._bucket(p.ts)
            b[0] += 1
            b[1] += p.ip_len

    def add_flow(self, e: dict) -> None:
        with self.lock:
            self.flows[e["id"]] = e
            if len(self.flows) > MAX_FLOWS:
                self.flows.popitem(last=False)
            self._bucket(e["end"])[2] += 1
            self.src_bytes[e["src_ip"]] += e["ip_bytes"]
            self.dst_ports[f"{e['protocol']}/{e['dst_port']}"] += 1
            self.protocols[e["protocol"]] += 1
            edge = self._edge(e["src_ip"], e["dst_ip"])
            if edge is not None:
                edge["flows"] += 1
                edge["bytes"] += e["ip_bytes"]
                edge["payload"] += e["payload_bytes"]

    def add_alert(self, a: dict) -> None:
        with self.lock:
            self._bucket(a["time"])[3] += 1
            self.severities[a["severity"]] += 1
            if a["label"] == "SYN flood":
                self.flooded.add(a["dst_ip"])              # many (spoofed) sources: the target is what matters
            elif a["src_ip"] and a["dst_ip"]:
                edge = self._edge(a["src_ip"], a["dst_ip"])
                if edge is not None:
                    edge["attacks"][a["label"]] += 1

    def graph(self, sources: int = 10, targets: int = 8) -> dict:
        """Who talks to whom, reduced to something readable: the busiest hosts by name, attackers
        always, everything else folded into groups ("600 one-packet sources")."""
        with self.lock:
            # a known attack names the link; the honeypot or "Unknown anomaly" only if there is nothing more specific
            edges = [(s, d, e["flows"], e["bytes"], e["payload"],
                      max(e["attacks"], key=lambda a: ({ANOMALY: 0, TRAP: 1}.get(a, 2), e["attacks"][a]), default=None))
                     for (s, d), e in self.edges.items()]
            flooded = set(self.flooded)
        weight_s, weight_d = Counter(), Counter()
        rank = {None: 0, ANOMALY: 1 << 50}                        # confirmed attackers are never folded away
        for s, d, flows, size, payload, attack in edges:
            anonymous = d in flooded and payload == 0 and flows <= 2 and not attack
            if not anonymous:
                weight_s[s] += size + rank.get(attack, 1 << 70)
            weight_d[d] += size + (1 << 70 if d in flooded else rank.get(attack, 1 << 70))
        keep_s = {s for s, _ in weight_s.most_common(sources)}
        keep_d = {d for d, _ in weight_d.most_common(targets)}
        links: dict[tuple, dict] = {}
        for s, d, flows, size, payload, attack in edges:
            flood = d in flooded and payload == 0 and flows <= 2 and not attack and s not in keep_s
            src = ("flood", d) if flood else ("host", s) if s in keep_s else ("others", "")
            dst = ("host", d) if d in keep_d else ("others", "")
            link = links.setdefault((src, dst), {"flows": 0, "bytes": 0, "attack": None, "hosts": set(), "dsts": set()})
            link["flows"] += flows
            link["bytes"] += size
            link["hosts"].add(s)
            link["dsts"].add(d)
            if flood:
                link["attack"] = "SYN flood"
            elif attack and link["attack"] in (None, ANOMALY, TRAP):
                link["attack"] = attack
        return {"links": [{"source": ":".join(s), "target": ":".join(d), "source_kind": s[0], "target_kind": d[0],
                           "source_ip": s[1] if s[0] == "host" else None, "target_ip": d[1] if d[0] == "host" else None,
                           "source_hosts": len(v["hosts"]), "target_hosts": len(v["dsts"]),
                           "flows": v["flows"], "bytes": v["bytes"], "attack": v["attack"]}
                          for (s, d), v in links.items()],
                "hosts": len({s for s, *_ in edges} | {e[1] for e in edges})}

    def timeline_points(self, points: int) -> dict:
        """Timeline resampled to at most `points` buckets, gaps filled with zeros (for charts)."""
        with self.lock:
            if not self.timeline:
                return {"bucket_s": 1, "points": []}
            keys = sorted(self.timeline)
            start, end = keys[0], keys[-1]
            width = max(1, math.ceil((end - start + 1) / points))
            out: dict[int, list[int]] = {}
            for k in keys:
                slot = start + (k - start) // width * width
                acc = out.setdefault(slot, [0, 0, 0, 0])
                for i, v in enumerate(self.timeline[k]):
                    acc[i] += v
        series = []
        for slot in range(start, end + 1, width):
            pk, by, fl, al = out.get(slot, (0, 0, 0, 0))
            series.append({"t": slot, "packets": pk, "bytes": by, "flows": fl, "alerts": al})
        return {"bucket_s": width, "points": series}

    def top(self, n: int = 10) -> dict:
        with self.lock:
            return {"sources": [{"ip": ip, "bytes": b} for ip, b in self.src_bytes.most_common(n)],
                    "ports": [{"service": s, "flows": c} for s, c in self.dst_ports.most_common(n)],
                    "port_count": len(self.dst_ports),
                    # a port scan leaves many ports with one or two conversations each
                    "one_off_ports": sum(1 for c in self.dst_ports.values() if c <= 2),
                    "protocols": dict(self.protocols),
                    "severities": {s: self.severities.get(s, 0) for s in SEVERITIES[1:]}}

    def list_flows(self, *, label=None, alerts_only=False, ip=None, protocol=None, limit=100, offset=0):
        with self.lock:
            items = list(reversed(self.flows.values()))             # newest first
        if label:
            items = [e for e in items if e["verdict"]["label"] == label]
        if alerts_only:
            items = [e for e in items if e["verdict"]["is_alert"]]
        if ip:
            items = [e for e in items if ip in (e["src_ip"], e["dst_ip"])]
        if protocol:
            items = [e for e in items if e["protocol"] == protocol.upper()]
        return len(items), [compact(e) for e in items[offset:offset + limit]]

    def get_flow(self, flow_id: int) -> dict | None:
        with self.lock:
            return self.flows.get(flow_id)


class Engine:
    def __init__(self, db_path: str | Path, model_dir: Path = MODEL_DIR):
        self.store = AlertStore(db_path)
        self.model_dir = model_dir
        self.settings = {"model": "behaviour", "threshold": None, "live_idle_timeout": 30.0}
        self._detectors: dict[str, Detector] = {}
        self._lock = threading.RLock()
        self.session: dict | None = None
        self.data = SessionData()
        self.pipeline: Pipeline | None = None
        self._capture: LiveCapture | None = None
        self._worker: threading.Thread | None = None
        self.lab: attack_lab.AttackLab | None = None      # kept after the session ends, to show its results
        self._stop = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: set[asyncio.Queue] = set()
        self.dropped_events = 0
        self._last_progress = 0.0

    # ------------------------------------------------------------------ models
    def detector(self, variant: str) -> Detector:
        """Loading a model takes ~1 s, so each variant is loaded once and then reused."""
        if variant not in VARIANTS:
            raise EngineError(f"unknown model {variant!r}")
        with self._lock:
            if variant not in self._detectors:
                self._detectors[variant] = Detector(variant, self.model_dir)
            return self._detectors[variant]

    def update_settings(self, model: str | None = None, threshold: float | None = None,
                        reset_threshold: bool = False, live_idle_timeout: float | None = None) -> dict:
        with self._lock:
            if model is not None:
                if self.running:
                    raise EngineError("stop the running session before switching the model", 409)
                self.detector(model)                                 # validates and preloads
                if model != self.settings["model"]:
                    self.settings["threshold"] = None                # thresholds belong to one model
                self.settings["model"] = model
            if reset_threshold:
                self.settings["threshold"] = None
            elif threshold is not None:
                self.settings["threshold"] = float(threshold)
            if live_idle_timeout is not None:
                self.settings["live_idle_timeout"] = float(live_idle_timeout)
            # the threshold takes effect immediately, even during a running session
            d = self.detector(self.settings["model"])
            d.threshold = self.settings["threshold"] if self.settings["threshold"] is not None else d.default_threshold
            return self.get_settings()

    def get_settings(self) -> dict:
        d = self.detector(self.settings["model"])
        return {**self.settings, "effective_threshold": d.threshold, "default_threshold": d.default_threshold}

    def model_info(self) -> dict:
        d = self.detector(self.settings["model"])
        return {"variant": d.variant, "available": list(VARIANTS), "features": d.features, "classes": d.classes,
                "n_trees": d.n_trees, "threshold": d.threshold, "default_threshold": d.default_threshold,
                "autoencoder": d.ae.config,
                # centre of the benign training data per feature (undoing log1p(x + 1)): "what is normal?"
                "typical_benign": {f: max(0.0, math.exp(float(m)) - 2) for f, m in
                                   zip(d.features, d.scaler.to_dict()["mean"])}}

    # ------------------------------------------------------------------ status
    @property
    def running(self) -> bool:
        return self.session is not None and self.session["state"] in ("starting", "running", "stopping")

    def status(self) -> dict:
        with self._lock:
            return {"session": dict(self.session) if self.session else None, "busy": self.running,
                    "capture_problem": capture_problem(), "settings": dict(self.settings), "dropped_events": self.dropped_events}

    def stats(self, points: int = 120) -> dict:
        p = self.pipeline
        snap = p.snapshot() if p else {"packets": 0, "ip_bytes": 0, "tcp_packets": 0, "udp_packets": 0,
                                        "flows": 0, "alerts": 0, "first_ts": None, "last_ts": None,
                                        "flow_labels": {}, "alert_labels": {}}
        span = (snap["last_ts"] - snap["first_ts"]) if snap["first_ts"] is not None else 0.0
        return clean({**snap, "span_s": span,
                      "bits_per_s": snap["ip_bytes"] * 8 / span if span > 0 else 0.0,
                      "packets_per_s": snap["packets"] / span if span > 0 else 0.0,
                      "session": dict(self.session) if self.session else None,
                      "timeline": self.data.timeline_points(points), **self.data.top()})

    # ------------------------------------------------------------------ sessions
    def _begin(self, kind: str, source: str, idle: float) -> None:
        """Prepare a new session. Caller holds self._lock."""
        if self.running:
            raise EngineError(f"a {self.session['kind']} session is already running: stop it first", 409)
        variant = self.settings["model"]
        d = self.detector(variant)
        d.threshold = self.settings["threshold"] if self.settings["threshold"] is not None else d.default_threshold
        now = time.time()
        sid = self.store.create_session(kind, source, variant, d.threshold, now)
        self.session = {"id": sid, "kind": kind, "source": source, "model": variant, "threshold": d.threshold,
                        "idle_timeout": idle, "started": now, "ended": None, "state": "starting",
                        "progress": None, "error": None}
        self.data = SessionData()
        self.pipeline = Pipeline(d, FlowCorrelator(), on_flow=self._on_flow, on_alert=self._on_alert,
                                 idle_timeout=idle)
        self._stop.clear()

    def _end(self, state: str, error: str | None = None) -> None:
        with self._lock:
            s = self.session
            snap = self.pipeline.snapshot()
            s.update(state=state, ended=time.time(), error=error)
            if state == "finished":
                s["progress"] = 1.0
            self.store.end_session(s["id"], s["ended"], state, snap["packets"], snap["flows"], snap["alerts"], error)
        self.publish({"type": "status", "data": self.status()})

    def start_live(self, iface: str) -> dict:
        self._need_capture()
        names = {i["name"] for i in list_interfaces()}
        if iface not in names:
            raise EngineError(f"unknown interface {iface!r}", 404)
        with self._lock:
            self._begin("live", iface, self.settings["live_idle_timeout"])
            self.lab = None
            return self._start_capture(iface, DEFAULT_BPF)

    def start_lab(self) -> dict:
        """Real users and real attacks on the loopback network, watched like any other interface."""
        self._need_capture()
        iface = loopback_interface()
        if iface is None:
            raise EngineError("the loopback network cannot be captured: reinstall Npcap with loopback support", 503)
        with self._lock:
            self._begin("lab", "Attack lab", 10.0)
            self.lab = attack_lab.AttackLab(on_trap=self._on_trap)
            return self._start_capture(iface, attack_lab.BPF, self.lab)

    def launch_attack(self, name: str) -> dict:
        with self._lock:
            if not self.running or self.session["kind"] != "lab":
                raise EngineError("start the attack lab first", 409)
            try:
                return self.lab.launch(name)
            except KeyError:
                raise EngineError(f"unknown attack {name!r}", 404) from None
            except RuntimeError as exc:
                raise EngineError(str(exc), 409) from exc

    @staticmethod
    def _need_capture() -> None:
        if problem := capture_problem():
            raise EngineError(problem, 403)

    def _start_capture(self, iface: str, bpf: str, lab: attack_lab.AttackLab | None = None) -> dict:
        """Open the capture, then start the lab's traffic if there is one. Caller holds self._lock."""
        self._capture = LiveCapture(iface, self._on_packet, bpf)
        try:
            self._capture.start()
            if lab is not None:
                lab.start()
        except Exception as exc:                         # e.g. no rights, or the lab's port is taken
            self._capture.stop()
            self._end("failed", f"capture could not start: {exc}")
            raise EngineError(f"capture could not start: {exc}", 500) from exc
        self.session["state"] = "running"
        self._worker = threading.Thread(target=self._live_loop, name="live-ticker", daemon=True)
        self._worker.start()
        self.publish({"type": "status", "data": self.status()})
        return self.status()

    def _live_loop(self) -> None:
        # flows end on timeouts too, so the clock must advance even when no packets arrive
        lab = self.lab if self.session["kind"] == "lab" else None
        while not self._stop.wait(1.0):
            self.pipeline.tick()
        try:
            if lab is not None:
                lab.stop()
                time.sleep(0.3)                              # let the last packets arrive
            self._capture.stop()
            self.pipeline.finish()
            self._end("stopped")
        except Exception as exc:
            self._end("failed", str(exc))

    def start_pcap(self, path: str | Path, name: str, kind: str = "pcap", delete_after: bool = False) -> dict:
        path = Path(path)
        with self._lock:
            try:
                self._begin(kind, name, IDLE_TIMEOUT)     # same timeouts as CICFlowMeter used for training
            except Exception:
                if delete_after:
                    path.unlink(missing_ok=True)
                raise
            self.session.update(state="running", progress=0.0)
            self._worker = threading.Thread(target=self._pcap_loop, args=(path, delete_after),
                                            name="pcap-reader", daemon=True)
            self._worker.start()
        self.publish({"type": "status", "data": self.status()})
        return self.status()

    def _pcap_loop(self, path: Path, delete_after: bool) -> None:
        total = max(path.stat().st_size, 1)

        def progress(done: int) -> None:
            self.session["progress"] = min(done / total, 0.99)
            now = time.monotonic()
            if now - self._last_progress > 0.5:            # at most two progress messages per second
                self._last_progress = now
                self.publish({"type": "status", "data": self.status()})

        try:
            for pkt in read_pcap(path, progress=progress):
                if self._stop.is_set():
                    break
                self._on_packet(pkt)
            self.pipeline.finish()
            self._end("stopped" if self._stop.is_set() else "finished")
        except Exception as exc:                            # corrupt or truncated capture file
            self._end("failed", f"could not read the capture: {exc}")
        finally:
            if delete_after:
                path.unlink(missing_ok=True)

    def start_demo(self) -> dict:
        """Analyse the synthetic demo capture (normal traffic + port scan + spoofed SYN flood)."""
        path = ROOT / "lab" / "pcaps" / "demo_synthetic.pcap"
        if not path.exists():
            spec = importlib.util.spec_from_file_location("make_demo_pcap", ROOT / "lab" / "make_demo_pcap.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            mod.main(path)
        return self.start_pcap(path, path.name, kind="demo")

    def stop(self, timeout: float = 15.0) -> dict:
        with self._lock:
            if not self.running:
                raise EngineError("no session is running", 409)
            self.session["state"] = "stopping"
            self._stop.set()
            worker = self._worker
        if worker is not None:
            worker.join(timeout)
        return self.status()

    def shutdown(self) -> None:
        if self.running:
            self.stop()
        self.store.close()

    # ------------------------------------------------------------------ pipeline callbacks (worker thread)
    def _on_packet(self, p: PacketInfo) -> None:
        self.data.add_packet(p)
        self.pipeline.process(p)

    def _on_flow(self, event: dict) -> None:
        event = clean(event)
        self.data.add_flow(event)
        self.publish({"type": "flow", "data": compact(event)})

    def _on_alert(self, alert: dict) -> None:
        alert = clean(alert)
        sid = self.session["id"]
        alert.update(id=self.store.add_alert(sid, alert), session_id=sid, status="new")
        self.data.add_alert(alert)
        if self.lab is not None and self.session["kind"] == "lab":
            self.lab.observe(alert)
        self.publish({"type": "alert", "data": alert})

    def _on_trap(self, touch: dict) -> None:
        """Someone connected to the lab's honeypot (its own thread): an alert at once, no model involved."""
        with self._lock:
            pipeline = self.pipeline if self.running and self.session["kind"] == "lab" else None
        if pipeline is not None:
            pipeline.report(attack_lab.trap_alert(touch))

    # ------------------------------------------------------------------ WebSocket fan-out
    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_SIZE)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    @property
    def subscribers(self) -> int:
        return len(self._subscribers)

    def publish(self, message: dict) -> None:
        """Callable from ANY thread: hands the message to the event loop, which queues it per client."""
        loop = self._loop
        if loop is None or not self._subscribers:
            return
        try:
            loop.call_soon_threadsafe(self._fanout, message)
        except RuntimeError:                                 # event loop already closed (shutdown)
            pass

    def _fanout(self, message: dict) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                self.dropped_events += 1

