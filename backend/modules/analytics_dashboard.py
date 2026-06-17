"""
SmartShield – Privacy Analytics Dashboard Module
=================================================
Aggregates scan history, alert records, and threat cycles into
a single dashboard summary payload consumed by the React frontend.

Dashboard metrics:
  • Privacy Safety Score (0–100%)
  • Total suspicious applications count
  • Last scan timestamp
  • Active alert count by severity
  • Recommended security actions
  • 24-hour threat score trend (sparkline data)
"""

import logging
from datetime import datetime, timezone
from typing import Dict, List

logger = logging.getLogger("SmartShield.Analytics")

# ── Recommended actions per threat level ──────────────────────
RECOMMENDATIONS = {
    "CRITICAL": [
        "Immediately terminate the flagged process(es) via Task Manager / Activity Monitor.",
        "Run a full scan with a reputable antivirus or anti-malware tool.",
        "Change passwords from a trusted, clean device.",
        "Check your network firewall logs for recent outbound connections.",
        "Consider enabling Windows Defender Credential Guard or similar.",
    ],
    "HIGH": [
        "Investigate unfamiliar processes listed in the Suspicious Processes panel.",
        "Review recently installed software for unrecognised applications.",
        "Verify your antivirus definitions are up to date.",
        "Enable two-factor authentication on sensitive accounts.",
    ],
    "MEDIUM": [
        "Monitor the flagged processes over the next few scans.",
        "Check startup programs (msconfig / systemd) for new entries.",
        "Keep your operating system and applications patched.",
    ],
    "LOW": [
        "System appears mostly safe. Continue routine monitoring.",
        "Ensure SmartShield remains running in the background.",
    ],
    "SAFE": [
        "No threats detected. Your system looks clean.",
        "Continue using SmartShield for ongoing protection.",
    ],
}


class AnalyticsDashboard:
    """Builds the dashboard JSON payload for the frontend."""

    def __init__(self, db):
        self.db = db

    def get_summary(self) -> Dict:
        """Return full dashboard state as a serialisable dict."""
        latest_cycle = self.db.get_latest_threat_cycle()
        recent_alerts = self.db.get_recent_alerts(50)
        scan_history = self.db.get_scan_history(24)   # last 24 scans for trend

        # ── Privacy Safety Score ──────────────────────────────
        # Inverted from threat score; baseline 100 minus weighted penalties
        threat_score = (latest_cycle or {}).get("threat_score", 0)
        safety_score = max(0, round(100 - threat_score, 1))

        threat_level = (latest_cycle or {}).get("threat_level", "SAFE")

        # ── Alert counts ──────────────────────────────────────
        unread = [a for a in recent_alerts if not a.get("read", False)]
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for alert in unread:
            sev = alert.get("severity", "INFO")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # ── Suspicious process count ──────────────────────────
        suspicious_count = (latest_cycle or {}).get("suspicious_processes", 0)

        # ── Last scan timestamp ───────────────────────────────
        last_scan = (latest_cycle or {}).get("ts", "Never")

        # ── 24-hour trend for sparkline chart ─────────────────
        trend = [
            {
                "scan": entry.get("scan_id"),
                "score": entry.get("threat_score", 0),
                "ts": entry.get("ts"),
            }
            for entry in scan_history
        ]

        # ── Recommendations ───────────────────────────────────
        recommendations = RECOMMENDATIONS.get(threat_level, RECOMMENDATIONS["SAFE"])

        return {
            "safety_score": safety_score,
            "threat_score": threat_score,
            "threat_level": threat_level,
            "suspicious_count": suspicious_count,
            "last_scan": last_scan,
            "alert_counts": severity_counts,
            "unread_alert_count": len(unread),
            "recommendations": recommendations,
            "trend": trend,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
