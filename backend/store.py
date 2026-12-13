"""
Persistent storage (SQLite) for analysis sessions and alerts.

Flows are NOT stored here: a busy network produces thousands per minute, so the service keeps
only the most recent ones in memory. Alerts are rare and valuable (an analyst investigates them,
marks them acknowledged / resolved / false positive), so they survive a restart.

sqlite3 is in Python's standard library: one file, no database server to install.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

ALERT_STATUSES = ("new", "acknowledged", "resolved", "false_positive")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,              -- live / lab / pcap / demo
    source     TEXT NOT NULL,              -- interface name or file name
    model      TEXT NOT NULL,
    threshold  REAL NOT NULL,
    started    REAL NOT NULL,              -- wall-clock time (Unix seconds)
    ended      REAL,
    state      TEXT NOT NULL,              -- running / finished / stopped / failed
    packets    INTEGER DEFAULT 0,
    flows      INTEGER DEFAULT 0,
    alerts     INTEGER DEFAULT 0,
    error      TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    INTEGER NOT NULL REFERENCES sessions(id),
    time          REAL NOT NULL,           -- traffic time of the alert (Unix seconds)
    label         TEXT NOT NULL,
    severity      TEXT NOT NULL,
    detector      TEXT NOT NULL,           -- classifier / autoencoder / correlator
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, protocol TEXT,
    confidence    REAL,
    anomaly_score REAL,
    description   TEXT NOT NULL,
    reasons       TEXT NOT NULL,           -- JSON list of {feature, value, contribution}
    flow_id       INTEGER,
    status        TEXT NOT NULL DEFAULT 'new'
);
CREATE INDEX IF NOT EXISTS ix_alerts_session ON alerts(session_id);
CREATE INDEX IF NOT EXISTS ix_alerts_time ON alerts(time);
"""

_ALERT_COLS = ("session_id", "time", "label", "severity", "detector", "src_ip", "src_port", "dst_ip",
               "dst_port", "protocol", "confidence", "anomaly_score", "description", "reasons", "flow_id")


class AlertStore:
    def __init__(self, path: str | Path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        # one connection shared by the web threads and the capture thread, guarded by a lock
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")       # readers never block the writer
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            # a session still "running" in the file means the server was killed mid-capture
            self.db.execute("UPDATE sessions SET state='stopped' WHERE state='running'")
            self.db.commit()

    def close(self) -> None:
        with self.lock:
            self.db.close()

    # ------------------------------------------------------------------ sessions
    def create_session(self, kind: str, source: str, model: str, threshold: float, started: float) -> int:
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO sessions (kind, source, model, threshold, started, state) VALUES (?,?,?,?,?,'running')",
                (kind, source, model, threshold, started))
            self.db.commit()
            return cur.lastrowid

    def end_session(self, session_id: int, ended: float, state: str, packets: int, flows: int,
                    alerts: int, error: str | None = None) -> None:
        with self.lock:
            self.db.execute("UPDATE sessions SET ended=?, state=?, packets=?, flows=?, alerts=?, error=? WHERE id=?",
                            (ended, state, packets, flows, alerts, error, session_id))
            self.db.commit()

    def list_sessions(self, limit: int = 50) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM sessions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ alerts
    def add_alert(self, session_id: int, alert: dict) -> int:
        values = {**alert, "session_id": session_id, "reasons": json.dumps(alert.get("reasons", []))}
        with self.lock:
            cur = self.db.execute(
                f"INSERT INTO alerts ({', '.join(_ALERT_COLS)}) VALUES ({', '.join('?' * len(_ALERT_COLS))})",
                [values.get(c) for c in _ALERT_COLS])
            self.db.commit()
            return cur.lastrowid

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["reasons"] = json.loads(d["reasons"])
        return d

    def get_alert(self, alert_id: int) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._row(r) if r else None

    def list_alerts(self, *, session_id: int | None = None, severity: str | None = None,
                    label: str | None = None, status: str | None = None, ip: str | None = None,
                    limit: int = 100, offset: int = 0) -> tuple[int, list[dict]]:
        """Newest first. Returns (number of matching alerts, one page of them)."""
        where, args = [], []
        for col, val in (("session_id", session_id), ("severity", severity), ("label", label), ("status", status)):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        if ip:
            where.append("(src_ip = ? OR dst_ip = ?)")
            args += [ip, ip]
        sql_where = (" WHERE " + " AND ".join(where)) if where else ""     # values are always bound, never pasted
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM alerts{sql_where}", args).fetchone()[0]
            rows = self.db.execute(f"SELECT * FROM alerts{sql_where} ORDER BY id DESC LIMIT ? OFFSET ?",
                                   [*args, limit, offset]).fetchall()
        return total, [self._row(r) for r in rows]

    def set_status(self, alert_id: int, status: str) -> bool:
        if status not in ALERT_STATUSES:
            raise ValueError(f"unknown status {status!r}")
        with self.lock:
            cur = self.db.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
            self.db.commit()
            return cur.rowcount == 1
