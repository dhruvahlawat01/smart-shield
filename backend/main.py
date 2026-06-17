"""
SmartShield – Anti-Keylogger Protection System
===============================================
Main entry point for the SmartShield backend engine.
Orchestrates all monitoring modules and exposes a REST API
for the frontend dashboard.

ETHICS NOTE: This system NEVER records, stores, or transmits
any user keystrokes. It only analyses OS-level process and
behavioural metadata for privacy protection purposes.
"""

import threading
import time
import json
import logging
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from datetime import datetime

from modules.process_scanner import ProcessScanner
from modules.behaviour_analyser import BehaviourAnalyser
from modules.threat_engine import ThreatEngine
from modules.alert_manager import AlertManager
from modules.analytics_dashboard import AnalyticsDashboard
from modules.database import RiskDatabase
from app_paths import log_dir

# Ensure logging file path exists before FileHandler initializes.
os.makedirs(log_dir(), exist_ok=True)
_log_file = os.path.join(log_dir(), "smartshield.log")

# ── Logging setup ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(_log_file),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("SmartShield.Main")

# ── Shared state ───────────────────────────────────────────────
db = RiskDatabase()
alert_mgr = AlertManager(db)
scanner = ProcessScanner(db)
analyser = BehaviourAnalyser(db)
engine = ThreatEngine(scanner, analyser, alert_mgr, db)
dashboard = AnalyticsDashboard(db)

# Secure Typing Mode flag (toggled by user via API)
secure_typing_mode = {"active": False}


def monitoring_loop():
    """
    Core monitoring loop. Runs every 3 seconds in a background thread.
    In Secure Typing Mode, interval drops to 1 second for heightened sensitivity.
    """
    logger.info("SmartShield monitoring engine started.")
    while True:
        interval = 1 if secure_typing_mode["active"] else 3
        try:
            engine.run_scan(secure_mode=secure_typing_mode["active"])
        except Exception as exc:
            logger.error(f"Monitoring loop error: {exc}")
        time.sleep(interval)


# ── HTTP API handler ───────────────────────────────────────────
class APIHandler(BaseHTTPRequestHandler):
    """
    Lightweight REST API consumed by the frontend React dashboard.
    All responses are JSON with CORS headers so the browser UI can
    connect from any local origin.
    """

    def _send_json(self, data: dict, status: int = 200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/dashboard":
            self._send_json(dashboard.get_summary())

        elif path == "/api/alerts":
            limit = int(parse_qs(parsed.query).get("limit", [20])[0])
            self._send_json({"alerts": db.get_recent_alerts(limit)})

        elif path == "/api/processes":
            self._send_json({"processes": scanner.get_last_snapshot()})

        elif path == "/api/secure-mode":
            self._send_json({"active": secure_typing_mode["active"]})

        elif path == "/api/scan-history":
            self._send_json({"history": db.get_scan_history(50)})

        elif path == "/api/health":
            self._send_json({"status": "ok", "ts": datetime.utcnow().isoformat()})

        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/secure-mode/toggle":
            secure_typing_mode["active"] = not secure_typing_mode["active"]
            state = "ENABLED" if secure_typing_mode["active"] else "DISABLED"
            logger.info(f"Secure Typing Mode {state} by user.")
            engine.on_secure_mode_change(secure_typing_mode["active"])
            self._send_json({"active": secure_typing_mode["active"], "message": f"Secure Typing Mode {state}"})

        elif path == "/api/scan/force":
            engine.run_scan(secure_mode=secure_typing_mode["active"], forced=True)
            self._send_json({"message": "Forced scan completed", "ts": datetime.utcnow().isoformat()})

        elif path == "/api/alerts/clear":
            db.clear_alerts()
            self._send_json({"message": "Alert log cleared"})

        else:
            self._send_json({"error": "Not found"}, 404)

    def log_message(self, fmt, *args):  # silence default stdout logging
        pass


def start_api_server(port: int = 8765):
    server = HTTPServer(("127.0.0.1", port), APIHandler)
    logger.info(f"SmartShield API server listening on http://127.0.0.1:{port}")
    server.serve_forever()


if __name__ == "__main__":
    # Start background monitoring thread
    monitor_thread = threading.Thread(target=monitoring_loop, daemon=True)
    monitor_thread.start()

    # Start API server (blocks main thread)
    try:
        start_api_server()
    except KeyboardInterrupt:
        logger.info("SmartShield shutting down.")
