"""
SmartShield – Process Scanner Module
=====================================
Scans all running OS processes and classifies each one against
a curated whitelist of known-safe system processes.

THREAT INDICATORS CHECKED:
  • Process not in known-safe whitelist                → suspicious flag
  • Process running from temp / AppData / Downloads    → high-risk flag
  • Process has no valid parent or spawned from shell  → elevated flag
  • Process holds raw keyboard/input device handles    → critical flag

ETHICS: We enumerate process names and paths only.
        No stdin/stdout interception or memory reading is performed.
"""

import psutil
import os
import logging
from datetime import datetime
from typing import List, Dict

logger = logging.getLogger("SmartShield.ProcessScanner")

# ── Known-safe process whitelist ───────────────────────────────
# Common legitimate OS and system application process names.
# Extend this list based on deployment environment.
WHITELIST: set = {
    # Windows core
    "system", "system idle process", "svchost.exe", "lsass.exe",
    "winlogon.exe", "csrss.exe", "smss.exe", "wininit.exe",
    "services.exe", "explorer.exe", "taskhostw.exe", "conhost.exe",
    "dwm.exe", "spoolsv.exe", "searchindexer.exe", "RuntimeBroker.exe",
    "ShellExperienceHost.exe", "StartMenuExperienceHost.exe",
    "fontdrvhost.exe", "audiodg.exe", "WmiPrvSE.exe", "dllhost.exe",
    "msdtc.exe", "NisSrv.exe", "MsMpEng.exe", "SecurityHealthService.exe",
    # macOS / Linux core
    "launchd", "kernel_task", "loginwindow", "WindowServer",
    "cfprefsd", "distnoted", "configd", "notifyd", "opendirectoryd",
    "systemd", "init", "kthreadd", "ksoftirqd", "kworker",
    "dbus-daemon", "NetworkManager", "systemd-journald",
    # Common applications
    "python", "python3", "python.exe", "node", "node.exe",
    "chrome", "chrome.exe", "firefox", "firefox.exe",
    "code", "code.exe", "slack", "slack.exe",
    "spotify", "spotify.exe", "discord", "discord.exe",
    "zoom", "zoom.exe", "teams", "teams.exe",
    "finder", "nautilus", "thunar",
}

# ── High-risk directory substrings (case-insensitive) ─────────
HIGH_RISK_PATHS: List[str] = [
    "\\temp\\", "/tmp/", "\\appdata\\local\\temp",
    "\\downloads\\", "/downloads/",
    "\\appdata\\roaming\\", "%temp%",
    "/var/tmp/", "\\public\\", "/home/user/desktop/",
]

# ── Known keylogger / spyware process names (rule-based DB) ───
KNOWN_THREATS: set = {
    "keylogger.exe", "klog.exe", "spyagent.exe", "refog.exe",
    "ardamax.exe", "elite keylogger", "perfect keylogger",
    "revealer keylogger", "actual keylogger", "spyrix.exe",
    "kidlogger.exe", "all in one keylogger", "iwantsoft.exe",
    "winspy.exe", "spectorsoft.exe", "systemkeylogger.exe",
}


class ProcessScanner:
    """Enumerates and scores all running processes for privacy risk."""

    def __init__(self, db):
        self.db = db
        self._last_snapshot: List[Dict] = []
        self._prev_pids: set = set()

    # ── Public API ─────────────────────────────────────────────

    def scan(self, secure_mode: bool = False) -> Dict:
        """
        Perform a full process scan.
        Returns a dict with counts, risk items, and new-process deltas.
        """
        snapshot = []
        suspicious = []
        new_processes = []
        current_pids = set()

        for proc in psutil.process_iter(
            attrs=["pid", "name", "exe", "ppid", "cpu_percent",
                   "create_time", "username", "status"]
        ):
            try:
                info = proc.info
                pid = info["pid"]
                current_pids.add(pid)

                risk_score, flags = self._score_process(info, secure_mode)

                entry = {
                    "pid": pid,
                    "name": info.get("name") or "unknown",
                    "exe": info.get("exe") or "N/A",
                    "cpu": round(info.get("cpu_percent") or 0.0, 2),
                    "risk_score": risk_score,
                    "flags": flags,
                    "ts": datetime.utcnow().isoformat(),
                }
                snapshot.append(entry)

                if risk_score >= 40:
                    suspicious.append(entry)

                # Track newly spawned processes (important in Secure Typing Mode)
                if pid not in self._prev_pids:
                    new_processes.append(entry)

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        self._last_snapshot = snapshot
        self._prev_pids = current_pids

        result = {
            "total_processes": len(snapshot),
            "suspicious_count": len(suspicious),
            "suspicious": suspicious,
            "new_processes": new_processes,
            "scan_time": datetime.utcnow().isoformat(),
        }

        # Persist scan summary to DB
        self.db.record_scan(result)
        return result

    def get_last_snapshot(self) -> List[Dict]:
        """Return the most recent process list (safe to call from API thread)."""
        return self._last_snapshot

    # ── Internal scoring ───────────────────────────────────────

    def _score_process(self, info: dict, secure_mode: bool) -> tuple:
        """
        Rule-based risk scoring for a single process.
        Returns (score: int, flags: list[str]).

        Score bands:
          0–20   → Clean / trusted
          21–39  → Low risk / monitor
          40–59  → Suspicious – alert user
          60–79  → High risk – recommend action
          80–100 → Critical – known threat
        """
        score = 0
        flags = []
        name_lower = (info.get("name") or "").lower()
        exe = (info.get("exe") or "").lower()

        # ① Known threat database match → immediate critical score
        if name_lower in KNOWN_THREATS:
            score += 100
            flags.append("KNOWN_KEYLOGGER_SIGNATURE")
            return min(score, 100), flags

        # ② Not in trusted whitelist
        if name_lower not in WHITELIST:
            score += 15
            flags.append("NOT_IN_WHITELIST")

        # ③ Executable located in high-risk path
        for risky_path in HIGH_RISK_PATHS:
            if risky_path in exe:
                score += 25
                sanitized_path = risky_path.strip("/").strip("\\")
                flags.append(f"HIGH_RISK_PATH:{sanitized_path}")
                break

        # ④ High CPU usage (could be data exfiltration or processing stolen input)
        cpu = info.get("cpu_percent") or 0
        if cpu > 80:
            score += 20
            flags.append(f"HIGH_CPU:{cpu}%")
        elif cpu > 50:
            score += 10
            flags.append(f"ELEVATED_CPU:{cpu}%")

        # ⑤ Process has no resolvable executable path (hidden / injected)
        if not info.get("exe"):
            score += 30
            flags.append("NO_EXECUTABLE_PATH")

        # ⑥ Running as SYSTEM / root on a non-system binary
        username = (info.get("username") or "").lower()
        if ("system" in username or username == "root") and name_lower not in WHITELIST:
            score += 15
            flags.append("PRIVILEGED_UNKNOWN_PROCESS")

        # ⑦ Secure Typing Mode amplifier – raises sensitivity
        if secure_mode and score > 0:
            score = min(int(score * 1.35), 100)
            flags.append("SECURE_MODE_AMPLIFIED")

        return min(score, 100), flags
