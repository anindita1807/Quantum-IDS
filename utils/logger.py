"""
Alert Logger

Writes all IDS security alerts to a persistent log file (alerts.log) and
maintains a capped in-memory list of recent alerts for dashboard retrieval.

Log format per entry:
  YYYY-MM-DD HH:MM:SS | LEVEL    | [THREAT_LEVEL] ALERT_TYPE: details
"""

import logging
import time
from datetime import datetime
from typing import Any, Dict, List


class AlertLogger:
    """
    Dual-sink logger: structured file logging + in-memory ring buffer.

    File output uses Python's standard logging module so it survives
    process restarts (appends to existing alerts.log).
    """

    def __init__(self, log_file: str = "alerts.log", max_memory: int = 100):
        """
        Args:
            log_file:   Path to the persistent log file.
            max_memory: Maximum number of alerts kept in RAM.
        """
        self.log_file       = log_file
        self.max_memory     = max_memory
        self.recent_alerts: List[Dict[str, Any]] = []
        self._setup_file_logger()

    # ------------------------------------------------------------------
    # Internal setup
    # ------------------------------------------------------------------

    def _setup_file_logger(self) -> None:
        """Configure a dedicated file handler on a named logger."""
        self._logger = logging.getLogger("quantum_ids.alerts")
        self._logger.setLevel(logging.DEBUG)
        self._logger.propagate = False   # Don't bubble up to root logger

        # Guard against duplicate handlers if the class is re-instantiated
        if self._logger.handlers:
            return

        handler = logging.FileHandler(self.log_file, mode="a", encoding="utf-8")
        handler.setLevel(logging.DEBUG)
        handler.setFormatter(logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        self._logger.addHandler(handler)

        self._logger.info("=== Quantum IDS Session Started ===")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def log_alert(self, alert_type: str, threat_level: str, details: str) -> None:
        """
        Record a security alert.

        Args:
            alert_type:   Short category string, e.g. 'QUANTUM_INTRUSION'.
            threat_level: Severity string: LOW / MEDIUM / HIGH / CRITICAL.
            details:      Human-readable description of the finding.
        """
        ts   = time.time()
        msg  = f"[{threat_level}] {alert_type}: {details}"

        # Route to appropriate log level so grep-by-level works in the file
        log_fn = {
            "CRITICAL": self._logger.critical,
            "HIGH":     self._logger.error,
            "MEDIUM":   self._logger.warning,
        }.get(threat_level, self._logger.info)

        log_fn(msg)

        # Append to in-memory ring buffer
        self.recent_alerts.append({
            "timestamp":     ts,
            "timestamp_str": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
            "alert_type":    alert_type,
            "threat_level":  threat_level,
            "details":       details,
        })
        if len(self.recent_alerts) > self.max_memory:
            self.recent_alerts = self.recent_alerts[-self.max_memory:]

    def log_qber(self, qber: float, iteration: int) -> None:
        """Append a QBER measurement to the audit trail (DEBUG level)."""
        self._logger.debug(
            f"Iteration {iteration:04d}: QBER = {qber:.4f} ({qber * 100:.2f}%)"
        )

    def get_recent_alerts(self, n: int = 10) -> List[Dict[str, Any]]:
        """Return up to *n* most recent alerts from the in-memory buffer."""
        return self.recent_alerts[-n:]

    def log_session_end(self) -> None:
        """Write a session-end marker to the log file."""
        self._logger.info("=== Quantum IDS Session Ended ===\n")
