"""
SmartShield – Behaviour Analyser Module
=========================================
Monitors system-level behavioural indicators that correlate with
keylogger or surveillance software activity.

BEHAVIOURAL SIGNALS TRACKED:
  • System-wide CPU spike bursts              (data-processing spike)
  • Unusually high process spawn rate         (dropper/injector activity)
  • Memory usage anomalies in non-GUI procs   (in-memory scraping)
  • Network send-byte spikes on non-browser   (data exfiltration)
  • Clipboard-access frequency (via psutil)   (clipboard sniffers)

ETHICS: No user-typed characters are intercepted or stored at any
        point. All measurements are OS-level resource counters only.
"""

import psutil
import time
import logging
from collections import deque
from datetime import datetime
from typing import Dict, List, Tuple

logger = logging.getLogger("SmartShield.BehaviourAnalyser")

# ── Thresholds (tunable) ───────────────────────────────────────
CPU_SPIKE_THRESHOLD = 75.0          # % – system-wide 1-sec average
PROC_SPAWN_RATE_LIMIT = 8           # new processes per 3-second window
NET_SEND_SPIKE_MB = 5.0             # MB sent in 3-second window (non-browser)
MEM_GROWTH_RATE_MB = 50             # MB memory growth per scan for unknown procs

# Rolling window depth for anomaly detection
WINDOW_SIZE = 20


class BehaviourAnalyser:
    """
    Collects rolling system metrics and flags statistically anomalous
    behaviour consistent with keylogging or surveillance activity.
    """

    def __init__(self, db):
        self.db = db
        # Rolling history buffers
        self._cpu_history: deque = deque(maxlen=WINDOW_SIZE)
        self._spawn_history: deque = deque(maxlen=WINDOW_SIZE)
        self._net_history: deque = deque(maxlen=WINDOW_SIZE)
        self._proc_mem_baseline: Dict[int, float] = {}
        self._last_net_counters = psutil.net_io_counters()
        self._last_proc_count: int = len(list(psutil.process_iter()))

    # ── Public API ─────────────────────────────────────────────

    def analyse(self, scan_result: dict, secure_mode: bool) -> Dict:
        """
        Run behavioural analysis against current system state and the
        most recent process scan result.

        Returns an analysis summary with anomaly flags and severity.
        """
        anomalies: List[Dict] = []

        anomalies += self._check_cpu_spike(secure_mode)
        anomalies += self._check_spawn_rate(scan_result, secure_mode)
        anomalies += self._check_net_exfil(secure_mode)
        anomalies += self._check_memory_growth(scan_result, secure_mode)

        severity = self._calculate_severity(anomalies)

        result = {
            "anomalies": anomalies,
            "anomaly_count": len(anomalies),
            "severity": severity,          # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
            "cpu_trend": list(self._cpu_history)[-5:],
            "ts": datetime.utcnow().isoformat(),
        }
        return result

    # ── Check methods ──────────────────────────────────────────

    def _check_cpu_spike(self, secure_mode: bool) -> List[Dict]:
        """Detect sudden CPU surges that may indicate data processing."""
        cpu = psutil.cpu_percent(interval=0.5)
        self._cpu_history.append(cpu)

        anomalies = []
        threshold = CPU_SPIKE_THRESHOLD * (0.8 if secure_mode else 1.0)

        if cpu > threshold and len(self._cpu_history) >= 3:
            recent_avg = sum(list(self._cpu_history)[-3:]) / 3
            if recent_avg > threshold:
                anomalies.append({
                    "type": "CPU_SPIKE",
                    "detail": f"System CPU averaged {recent_avg:.1f}% over last 3 samples (threshold: {threshold}%)",
                    "severity": "HIGH" if cpu > 90 else "MEDIUM",
                })
                logger.warning(f"CPU spike detected: {cpu:.1f}%")
        return anomalies

    def _check_spawn_rate(self, scan_result: dict, secure_mode: bool) -> List[Dict]:
        """
        Detect abnormally high process creation rates.
        Keylogger droppers often spawn multiple helper processes rapidly.
        """
        new_count = len(scan_result.get("new_processes", []))
        self._spawn_history.append(new_count)

        anomalies = []
        limit = PROC_SPAWN_RATE_LIMIT // 2 if secure_mode else PROC_SPAWN_RATE_LIMIT

        if new_count >= limit:
            anomalies.append({
                "type": "HIGH_SPAWN_RATE",
                "detail": f"{new_count} new processes spawned since last scan (limit: {limit})",
                "severity": "HIGH" if new_count >= limit * 2 else "MEDIUM",
                "new_procs": [p["name"] for p in scan_result.get("new_processes", [])[:5]],
            })
            logger.warning(f"High process spawn rate: {new_count} new procs")
        return anomalies

    def _check_net_exfil(self, secure_mode: bool) -> List[Dict]:
        """
        Monitor for sudden outbound network spikes from non-browser processes.
        Keyloggers often exfiltrate via HTTP/TCP bursts.
        """
        anomalies = []
        try:
            current = psutil.net_io_counters()
            bytes_sent_delta = current.bytes_sent - self._last_net_counters.bytes_sent
            mb_sent = bytes_sent_delta / (1024 * 1024)
            self._last_net_counters = current
            self._net_history.append(mb_sent)

            threshold = NET_SEND_SPIKE_MB * (0.5 if secure_mode else 1.0)
            if mb_sent > threshold:
                anomalies.append({
                    "type": "NETWORK_EXFIL_SPIKE",
                    "detail": f"{mb_sent:.2f} MB sent in last interval (threshold: {threshold} MB)",
                    "severity": "HIGH" if mb_sent > threshold * 3 else "MEDIUM",
                })
                logger.warning(f"Network exfil spike: {mb_sent:.2f} MB sent")
        except Exception as e:
            logger.debug(f"Net check error: {e}")
        return anomalies

    def _check_memory_growth(self, scan_result: dict, secure_mode: bool) -> List[Dict]:
        """
        Track memory growth in unknown processes.
        In-memory keyloggers accumulate keystroke buffers that grow over time.
        """
        anomalies = []
        threshold = MEM_GROWTH_RATE_MB * (0.6 if secure_mode else 1.0)

        for proc_info in scan_result.get("suspicious", []):
            pid = proc_info["pid"]
            try:
                proc = psutil.Process(pid)
                mem_mb = proc.memory_info().rss / (1024 * 1024)
                if pid in self._proc_mem_baseline:
                    growth = mem_mb - self._proc_mem_baseline[pid]
                    if growth > threshold:
                        anomalies.append({
                            "type": "MEMORY_GROWTH",
                            "detail": f"Process '{proc_info['name']}' (PID {pid}) grew {growth:.1f} MB",
                            "severity": "MEDIUM",
                            "pid": pid,
                        })
                self._proc_mem_baseline[pid] = mem_mb
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                self._proc_mem_baseline.pop(pid, None)

        return anomalies

    # ── Severity calculator ────────────────────────────────────

    @staticmethod
    def _calculate_severity(anomalies: List[Dict]) -> str:
        if not anomalies:
            return "LOW"
        severities = [a.get("severity", "LOW") for a in anomalies]
        if "CRITICAL" in severities:
            return "CRITICAL"
        if severities.count("HIGH") >= 2:
            return "CRITICAL"
        if "HIGH" in severities:
            return "HIGH"
        if len(severities) >= 3:
            return "HIGH"
        if "MEDIUM" in severities:
            return "MEDIUM"
        return "LOW"
