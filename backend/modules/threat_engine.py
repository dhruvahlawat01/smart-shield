"""
SmartShield – Threat Detection Engine
=======================================
Combines process scanner results + behavioural analysis output
into a unified threat assessment per scan cycle.

Uses a hybrid rule-based + weighted anomaly scoring model:
  • Rule-based layer: deterministic whitelist / signature matching
  • Weighted scoring: multi-signal risk aggregation with decay
  • Secure Mode modifier: raises sensitivity multiplier to 1.35×

MACHINE LEARNING HOOK (future):
  The _ml_score() method is a stub ready to receive a trained
  sklearn IsolationForest or similar anomaly detector. Training
  data would be feature vectors from historical scan snapshots.
  Replace the stub with model.decision_function(features) output.
"""

import logging
from datetime import datetime
from typing import Dict, List

logger = logging.getLogger("SmartShield.ThreatEngine")

# ── Threat level thresholds ───────────────────────────────────
THREAT_THRESHOLDS = {
    "CRITICAL": 85,
    "HIGH":     65,
    "MEDIUM":   40,
    "LOW":      20,
    "SAFE":     0,
}


class ThreatEngine:
    """
    Orchestrates a full scan-and-assess cycle.
    Called by the main monitoring loop every N seconds.
    """

    def __init__(self, scanner, analyser, alert_mgr, db):
        self.scanner = scanner
        self.analyser = analyser
        self.alert_mgr = alert_mgr
        self.db = db
        self._scan_counter = 0

    # ── Core scan cycle ────────────────────────────────────────

    def run_scan(self, secure_mode: bool = False, forced: bool = False) -> Dict:
        """
        Execute one full detection cycle:
          1. Scan all processes
          2. Analyse system behaviour
          3. Aggregate threat score
          4. Fire alerts if warranted
          5. Persist results
        """
        self._scan_counter += 1
        logger.debug(f"Scan #{self._scan_counter} | secure={secure_mode} | forced={forced}")

        # Step 1: process scan
        scan_result = self.scanner.scan(secure_mode=secure_mode)

        # Step 2: behavioural analysis
        behaviour = self.analyser.analyse(scan_result, secure_mode=secure_mode)

        # Step 3: aggregate threat score
        threat_score, threat_level, threat_details = self._aggregate_threat(
            scan_result, behaviour, secure_mode
        )

        # Step 4: alert if threshold crossed
        self.alert_mgr.evaluate_and_alert(
            threat_score=threat_score,
            threat_level=threat_level,
            scan_result=scan_result,
            behaviour=behaviour,
            secure_mode=secure_mode,
        )

        # Step 5: persist full cycle result
        cycle_result = {
            "scan_id": self._scan_counter,
            "threat_score": threat_score,
            "threat_level": threat_level,
            "threat_details": threat_details,
            "suspicious_processes": scan_result["suspicious_count"],
            "anomalies": behaviour["anomaly_count"],
            "secure_mode": secure_mode,
            "ts": datetime.utcnow().isoformat(),
        }
        self.db.record_threat_cycle(cycle_result)
        return cycle_result

    # ── Aggregation logic ──────────────────────────────────────

    def _aggregate_threat(
        self, scan_result: dict, behaviour: dict, secure_mode: bool
    ) -> tuple:
        """
        Weighted aggregation of multiple threat signals into a 0–100 score.

        Weight distribution:
          Process risk signals       : 50%
          Behavioural anomaly signals: 35%
          ML anomaly hook (stub)     : 15%
        """
        details = []

        # ① Process risk component (0–100 normalised to weight 50)
        suspicious = scan_result.get("suspicious", [])
        if suspicious:
            avg_proc_risk = sum(p["risk_score"] for p in suspicious) / len(suspicious)
            # Scale by count: more suspicious procs = higher base risk
            proc_component = min(avg_proc_risk * (1 + len(suspicious) * 0.05), 100)
            details.append(f"{len(suspicious)} suspicious process(es) avg risk {avg_proc_risk:.0f}")
        else:
            proc_component = 0.0

        # ② Behavioural anomaly component (0–100 normalised to weight 35)
        beh_severity = behaviour.get("severity", "LOW")
        beh_map = {"LOW": 5, "MEDIUM": 35, "HIGH": 65, "CRITICAL": 90}
        beh_component = beh_map.get(beh_severity, 5)
        if behaviour.get("anomaly_count", 0) > 0:
            details.append(f"{behaviour['anomaly_count']} behavioural anomaly/anomalies ({beh_severity})")

        # ③ ML stub component (always 0 until a model is trained and loaded)
        ml_component = self._ml_score(scan_result, behaviour)

        # Weighted sum
        raw_score = (
            proc_component * 0.50 +
            beh_component  * 0.35 +
            ml_component   * 0.15
        )

        # Secure Mode amplifier
        if secure_mode:
            raw_score = min(raw_score * 1.35, 100)
            details.append("Secure Mode active (+35% sensitivity)")

        threat_score = round(raw_score, 1)
        threat_level = self._score_to_level(threat_score)

        logger.info(
            f"Threat Assessment → score={threat_score} level={threat_level} | "
            f"proc={proc_component:.1f} beh={beh_component:.1f} ml={ml_component:.1f}"
        )
        return threat_score, threat_level, details

    @staticmethod
    def _ml_score(scan_result: dict, behaviour: dict) -> float:
        """
        MACHINE LEARNING STUB
        ─────────────────────
        Replace this method body with a real anomaly detection model:

        Example (sklearn IsolationForest):
            features = [
                scan_result["suspicious_count"],
                scan_result["total_processes"],
                behaviour["anomaly_count"],
                behaviour["cpu_trend"][-1] if behaviour["cpu_trend"] else 0,
            ]
            raw = model.decision_function([features])[0]
            # Map decision_function output (-1…1) to 0–100
            return max(0, min(100, (1 - raw) * 50))

        For now returns 0 so the engine is purely rule-based.
        """
        return 0.0

    @staticmethod
    def _score_to_level(score: float) -> str:
        for level, threshold in THREAT_THRESHOLDS.items():
            if score >= threshold:
                return level
        return "SAFE"

    def on_secure_mode_change(self, active: bool):
        """Hook called when the user toggles Secure Typing Mode."""
        if active:
            logger.info("Secure Typing Mode ACTIVATED – sensitivity amplified 1.35×")
        else:
            logger.info("Secure Typing Mode DEACTIVATED – normal sensitivity restored")
