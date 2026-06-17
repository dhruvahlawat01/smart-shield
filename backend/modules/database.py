"""
SmartShield – Risk Database Module
=====================================
Lightweight SQLite-backed persistence layer for:
  • Scan summaries (process counts, timestamps)
  • Threat cycle records (scores, levels, details)
  • Alert log (severity, title, message, read status)

All data is local-only. No telemetry or remote transmission.
"""

import sqlite3
import json
import logging
import os
from datetime import datetime
from typing import List, Dict, Optional

from app_paths import data_dir

logger = logging.getLogger("SmartShield.Database")

DB_PATH = os.path.join(data_dir(), "smartshield.db")


class RiskDatabase:
    """Thread-safe SQLite wrapper for SmartShield persistence."""

    def __init__(self, db_path: str = DB_PATH):
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._path = db_path
        self._init_schema()

    # ── Schema initialisation ──────────────────────────────────

    def _init_schema(self):
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    total_processes INTEGER,
                    suspicious_count INTEGER,
                    scan_time       TEXT,
                    created_at      TEXT DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS threat_cycles (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id         INTEGER,
                    threat_score    REAL,
                    threat_level    TEXT,
                    threat_details  TEXT,   -- JSON array
                    suspicious_procs INTEGER,
                    anomaly_count   INTEGER,
                    secure_mode     INTEGER,
                    ts              TEXT,
                    created_at      TEXT DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id          TEXT PRIMARY KEY,
                    type        TEXT,
                    severity    TEXT,
                    title       TEXT,
                    message     TEXT,
                    meta        TEXT,       -- JSON object
                    ts          TEXT,
                    read        INTEGER DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_ts     ON alerts(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_threats_ts    ON threat_cycles(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_scans_ts      ON scan_history(scan_time DESC);
            """)
        logger.info(f"Database initialised at {self._path}")

    # ── Connection helper ──────────────────────────────────────

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    # ── Scan history ───────────────────────────────────────────

    def record_scan(self, scan_result: dict):
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO scan_history (total_processes, suspicious_count, scan_time) VALUES (?,?,?)",
                (
                    scan_result.get("total_processes", 0),
                    scan_result.get("suspicious_count", 0),
                    scan_result.get("scan_time", datetime.utcnow().isoformat()),
                ),
            )

    def get_scan_history(self, limit: int = 50) -> List[Dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Threat cycles ──────────────────────────────────────────

    def record_threat_cycle(self, cycle: dict):
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO threat_cycles
                   (scan_id, threat_score, threat_level, threat_details,
                    suspicious_procs, anomaly_count, secure_mode, ts)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    cycle.get("scan_id"),
                    cycle.get("threat_score", 0),
                    cycle.get("threat_level", "SAFE"),
                    json.dumps(cycle.get("threat_details", [])),
                    cycle.get("suspicious_processes", 0),
                    cycle.get("anomalies", 0),
                    int(cycle.get("secure_mode", False)),
                    cycle.get("ts", datetime.utcnow().isoformat()),
                ),
            )

    def get_latest_threat_cycle(self) -> Optional[Dict]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM threat_cycles ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if row:
            d = dict(row)
            d["threat_details"] = json.loads(d.get("threat_details") or "[]")
            return d
        return None

    # ── Alerts ─────────────────────────────────────────────────

    def insert_alert(self, alert: dict):
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO alerts
                   (id, type, severity, title, message, meta, ts, read)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    alert["id"],
                    alert.get("type"),
                    alert.get("severity", "INFO"),
                    alert.get("title", ""),
                    alert.get("message", ""),
                    json.dumps(alert.get("meta", {})),
                    alert.get("ts", datetime.utcnow().isoformat()),
                    int(alert.get("read", False)),
                ),
            )

    def get_recent_alerts(self, limit: int = 20) -> List[Dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["meta"] = json.loads(d.get("meta") or "{}")
            d["read"] = bool(d["read"])
            result.append(d)
        return result

    def clear_alerts(self):
        with self._conn() as conn:
            conn.execute("DELETE FROM alerts")
        logger.info("Alert log cleared.")
