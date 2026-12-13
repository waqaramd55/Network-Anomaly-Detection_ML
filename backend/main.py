"""
REST + WebSocket API for the dashboard (FastAPI).

    REST       request -> response. The dashboard asks for a page of flows, an alert, the model
               metrics... Each endpoint is one URL + HTTP method (GET reads, POST starts an
               action, PATCH changes part of a resource, PUT replaces settings).
    WebSocket  one long-lived TCP connection on which the SERVER pushes events (new flow, new
               alert, statistics every second) the moment they happen, so the dashboard updates
               live without asking again and again (polling).

Run (from the project root):
    .venv\\Scripts\\python.exe -m backend              http://127.0.0.1:8000  (docs: /docs)

Live capture and the attack lab need the Npcap driver (it comes with Wireshark). The server listens on
127.0.0.1 only: it controls packet capture, so it must not be reachable from the network.
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from engine.sniffer import list_interfaces

from . import lab
from .service import ROOT, Engine, EngineError, clean
from .store import ALERT_STATUSES

API_VERSION = "1.0.0"
DEFAULT_DB = ROOT / "data" / "app.db"
MAX_UPLOAD = 500 * 1024 * 1024                    # 500 MB
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",     # pcap, microsecond timestamps (little / big endian)
    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",     # pcap, nanosecond timestamps
    b"\x0a\x0d\x0d\x0a",                          # pcapng (Section Header Block)
}
REPORTS = {"train": "train_metrics.json", "test": "test_metrics.json", "autoencoder": "autoencoder_metrics.json",
           "ablation": "ablation_metrics.json", "deployed": "deployed_metrics.json",
           "preprocessing": "preprocessing_summary.json"}
DEV_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]      # the React dev server (Vite)


# ---------------------------------------------------------------- request bodies (validated by Pydantic)
class LiveRequest(BaseModel):
    iface: str = Field(min_length=1, max_length=200)


class SettingsUpdate(BaseModel):
    model: Literal["behaviour", "full"] | None = None
    threshold: float | None = Field(None, gt=0, lt=1000)
    reset_threshold: bool = False
    live_idle_timeout: float | None = Field(None, ge=5, le=600)


class ScoreRequest(BaseModel):
    features: dict[str, float] = Field(max_length=100)


class AlertUpdate(BaseModel):
    status: Literal[ALERT_STATUSES]  # type: ignore[valid-type]


def create_app(db_path: str | Path = DEFAULT_DB, preload: bool = True, stats_interval: float = 1.0) -> FastAPI:
    engine = Engine(db_path)
    bench = lab.TestBench(ROOT / "data" / "processed")

    async def stats_loop():
        # push a statistics snapshot to every connected dashboard once per second
        while True:
            await asyncio.sleep(stats_interval)
            if engine.subscribers:
                engine.publish({"type": "stats", "data": await asyncio.to_thread(engine.stats, 60)})

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        engine.attach_loop(asyncio.get_running_loop())
        if preload:                                       # load the models before the first request
            await asyncio.to_thread(engine.detector, engine.settings["model"])
        task = asyncio.create_task(stats_loop())
        yield
        task.cancel()
        await asyncio.to_thread(engine.shutdown)

    app = FastAPI(title="Network Anomaly Detection API", version=API_VERSION, lifespan=lifespan,
                  description="Flow-based intrusion detection: XGBoost + autoencoder + cross-flow correlation.")
    app.state.engine = engine
    app.add_middleware(CORSMiddleware, allow_origins=DEV_ORIGINS, allow_methods=["*"], allow_headers=["*"])

    @app.exception_handler(EngineError)
    async def engine_error(_req: Request, exc: EngineError):
        return JSONResponse({"detail": str(exc)}, status_code=exc.status)

    # ------------------------------------------------------------ system
    @app.get("/api/health", tags=["system"])
    def health():
        return {"status": "ok", "version": API_VERSION}

    @app.get("/api/interfaces", tags=["system"])
    def interfaces():
        return {"capture_problem": engine.status()["capture_problem"], "interfaces": list_interfaces()}

    # ------------------------------------------------------------ sessions
    @app.get("/api/session", tags=["session"])
    def session_status():
        return engine.status()

    @app.get("/api/sessions", tags=["session"])
    def session_history(limit: int = Query(50, ge=1, le=500)):
        return engine.store.list_sessions(limit)

    @app.post("/api/session/live", tags=["session"])
    def start_live(body: LiveRequest):
        return engine.start_live(body.iface)

    @app.post("/api/session/demo", tags=["session"])
    def start_demo():
        return engine.start_demo()

    @app.post("/api/session/lab", tags=["session"])
    def start_attack_lab():
        """Start the attack lab: a victim, ordinary users and a capture, all on 127.0.0.0/8."""
        return engine.start_lab()

    @app.get("/api/attacks", tags=["session"])
    def attacks():
        """The attacks launched in the latest lab session, and whether each one was detected."""
        return engine.lab.state() if engine.lab else None

    @app.post("/api/attacks/{name}", tags=["session"])
    def launch_attack(name: str):
        return engine.launch_attack(name)                # a name from a fixed list: no target can be given

    @app.post("/api/session/pcap", tags=["session"])
    async def upload_pcap(file: UploadFile = File(...)):
        if engine.running:
            raise EngineError("a session is already running: stop it first", 409)
        name = Path(file.filename or "capture.pcap").name
        fd, tmp = tempfile.mkstemp(prefix="nad_upload_", suffix=Path(name).suffix or ".pcap")
        size = 0
        try:
            with os.fdopen(fd, "wb") as out:
                while chunk := await file.read(1 << 20):                 # 1 MB at a time, never all in RAM
                    if size == 0 and chunk[:4] not in PCAP_MAGIC:
                        raise HTTPException(400, "This file is not a pcap or pcapng capture, whatever its name says.")
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        raise HTTPException(413, f"file larger than {MAX_UPLOAD // 2**20} MB")
                    out.write(chunk)
            if size == 0:
                raise HTTPException(400, "empty file")
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return await asyncio.to_thread(engine.start_pcap, tmp, name, "pcap", True)

    @app.post("/api/session/stop", tags=["session"])
    def stop_session():
        return engine.stop()

    # ------------------------------------------------------------ results
    @app.get("/api/stats", tags=["results"])
    def stats(points: int = Query(120, ge=10, le=1000)):
        return engine.stats(points)

    @app.get("/api/graph", tags=["results"])
    def graph():
        return engine.data.graph()

    @app.get("/api/flows", tags=["results"])
    def flows(label: str | None = None, alerts_only: bool = False, ip: str | None = None,
              protocol: Literal["TCP", "UDP", "tcp", "udp"] | None = None,
              limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        total, items = engine.data.list_flows(label=label, alerts_only=alerts_only, ip=ip, protocol=protocol,
                                              limit=limit, offset=offset)
        return {"total": total, "items": items}

    @app.get("/api/flows/{flow_id}", tags=["results"])
    def flow_detail(flow_id: int):
        flow = engine.data.get_flow(flow_id)
        if flow is None:
            raise HTTPException(404, "flow not found (only the most recent flows are kept in memory)")
        return flow

    @app.get("/api/alerts", tags=["results"])
    def alerts(session_id: int | None = None, severity: str | None = None, label: str | None = None,
               status: str | None = None, ip: str | None = None,
               limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        total, items = engine.store.list_alerts(session_id=session_id, severity=severity, label=label,
                                                status=status, ip=ip, limit=limit, offset=offset)
        return {"total": total, "items": items}

    @app.get("/api/alerts/{alert_id}", tags=["results"])
    def alert_detail(alert_id: int):
        alert = engine.store.get_alert(alert_id)
        if alert is None:
            raise HTTPException(404, "alert not found")
        # flow ids restart at 1 in every session, so only the current session's flows may be matched
        current = engine.session is not None and engine.session["id"] == alert["session_id"]
        flow = engine.data.get_flow(alert["flow_id"]) if current and alert["flow_id"] else None
        return {**alert, "flow": flow}

    @app.patch("/api/alerts/{alert_id}", tags=["results"])
    def update_alert(alert_id: int, body: AlertUpdate):
        if not engine.store.set_status(alert_id, body.status):
            raise HTTPException(404, "alert not found")
        return engine.store.get_alert(alert_id)

    # ------------------------------------------------------------ model
    @app.get("/api/settings", tags=["model"])
    def get_settings():
        return engine.get_settings()

    @app.put("/api/settings", tags=["model"])
    def put_settings(body: SettingsUpdate):
        return engine.update_settings(body.model, body.threshold, body.reset_threshold, body.live_idle_timeout)

    @app.get("/api/model", tags=["model"])
    def model():
        return engine.model_info()

    @app.get("/api/lab/classes", tags=["model"])
    def lab_classes():
        try:
            return bench.classes()
        except FileNotFoundError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/api/lab/draw/{cls}", tags=["model"])
    def lab_draw(cls: str):
        """A random labelled flow from the test set, scored by the current model."""
        try:
            return clean(bench.draw(engine.detector(engine.settings["model"]), cls))
        except (FileNotFoundError, KeyError) as exc:
            raise HTTPException(404, f"no test flows available: {exc}") from exc

    @app.post("/api/lab/score", tags=["model"])
    def lab_score(body: ScoreRequest):
        try:
            return clean(lab.score(engine.detector(engine.settings["model"]), body.features))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/api/reports/{name}", tags=["model"])
    def report(name: str):
        if name not in REPORTS:                       # allow-list: never open a path the client chose
            raise HTTPException(404, f"unknown report; available: {', '.join(REPORTS)}")
        path = ROOT / "reports" / REPORTS[name]
        if not path.exists():
            raise HTTPException(404, "report not generated yet (run the notebooks)")
        return clean(json.loads(path.read_text()))

    # ------------------------------------------------------------ live events
    @app.websocket("/ws")
    async def events(ws: WebSocket):
        await ws.accept()
        q = engine.subscribe()
        try:
            await ws.send_json({"type": "status", "data": engine.status()})
            while True:
                await ws.send_json(await q.get())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            engine.unsubscribe(q)

    # ------------------------------------------------------------ the built dashboard (Step 15+)
    # The dashboard is a single-page app: the browser asks for /alerts, /traffic... and React's
    # router draws the page. So every unknown non-API path returns index.html.
    dist = ROOT / "frontend" / "dist"
    if (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        # no-cache = "ask me before reusing your copy". Without it a browser may keep showing an
        # old dashboard after a rebuild. (Files in /assets have a new name in every build.)
        fresh = {"Cache-Control": "no-cache"}

        @app.get("/{path:path}", include_in_schema=False)
        def dashboard(path: str):
            if path.startswith(("api/", "ws")):
                raise HTTPException(404, "not found")
            file = (dist / path).resolve()
            if path and file.is_file() and file.is_relative_to(dist.resolve()):   # e.g. favicon.svg
                return FileResponse(file, headers=fresh)
            return FileResponse(dist / "index.html", headers=fresh)

    return app
