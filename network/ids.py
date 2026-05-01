"""
Intrusion Detection System (IDS)

Combines two independent detection channels into a unified threat assessment:

  1. Quantum channel monitoring
     Tracks the Quantum Bit Error Rate (QBER) from each BB84 round.
     QBER > 11% indicates that an eavesdropper (Eve) is intercepting qubits
     and re-sending them, collapsing quantum states and introducing errors.

  2. Classical traffic analysis
     Inspects packet patterns using a sliding window to detect:
       - Port scanning    (many unique dest ports from one source)
       - DDoS flooding    (high packet volume to one destination)
       - Suspicious IPs   (traffic from known-bad address ranges)
       - MitM relaying    (suspicious IP acting as traffic relay)

The two signals are merged into one of four threat levels: LOW / MEDIUM / HIGH / CRITICAL.
"""

import time
from collections import Counter, defaultdict
from typing import Any, Dict, List

from network.traffic import Packet

# ---------------------------------------------------------------------------
# Detection thresholds
# ---------------------------------------------------------------------------

QBER_THRESHOLD        = 0.11   # 11% — exceeding this means eavesdropping likely
PORT_SCAN_THRESHOLD   = 15     # Unique dest ports from one source in the analysis window
DDOS_PACKET_THRESHOLD = 50     # Total packets to one dest IP in the analysis window

SUSPICIOUS_IP_PREFIXES = ("198.51.100", "203.0.113", "192.0.2")

# Threat level constants (ordered by severity)
THREAT_LOW      = "LOW"
THREAT_MEDIUM   = "MEDIUM"
THREAT_HIGH     = "HIGH"
THREAT_CRITICAL = "CRITICAL"

_LEVEL_RANK = {THREAT_LOW: 1, THREAT_MEDIUM: 2, THREAT_HIGH: 3, THREAT_CRITICAL: 4}
_RANK_LEVEL = {v: k for k, v in _LEVEL_RANK.items()}


# ---------------------------------------------------------------------------
# Alert model
# ---------------------------------------------------------------------------

class Alert:
    """A single security finding raised by the IDS."""

    def __init__(
        self,
        alert_type:   str,
        threat_level: str,
        details:      str,
        timestamp:    float = None,
    ):
        self.alert_type   = alert_type
        self.threat_level = threat_level
        self.details      = details
        self.timestamp    = timestamp or time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type":         self.alert_type,
            "threat_level": self.threat_level,
            "details":      self.details,
            "timestamp":    self.timestamp,
        }

    def __repr__(self) -> str:
        return f"Alert({self.threat_level}, {self.alert_type})"


# ---------------------------------------------------------------------------
# IDS engine
# ---------------------------------------------------------------------------

class IntrusionDetectionSystem:
    """
    Unified IDS that correlates quantum-channel anomalies with classical
    network-traffic anomalies to produce a single threat assessment.
    """

    def __init__(self, window_size: int = 120):
        """
        Args:
            window_size: Number of recent packets kept for statistical analysis.
        """
        self.window_size   = window_size
        self.packet_window: List[Packet] = []
        self.alert_history: List[Alert]  = []
        self.qber_history:  List[float]  = []

    # ------------------------------------------------------------------
    # Quantum channel analysis
    # ------------------------------------------------------------------

    def analyze_qber(self, qber: float) -> List[Alert]:
        """
        Compare QBER against the eavesdropping detection threshold.

        Theory: With no eavesdropping, QBER ≈ 0% (ideal channel).
                With full intercept-resend attack, QBER ≈ 25%.
                The 11% threshold is where information-theoretic security breaks down.
        """
        self.qber_history.append(qber)

        if qber <= QBER_THRESHOLD:
            return []

        # Scale the severity with how far QBER exceeds the threshold
        if qber > 0.20:
            level  = THREAT_CRITICAL
            detail = (f"QBER = {qber:.1%} — Active eavesdropping confirmed. "
                      "Quantum key exchange is compromised. Abort session.")
        elif qber > 0.15:
            level  = THREAT_HIGH
            detail = (f"QBER = {qber:.1%} — Strong eavesdropping signal. "
                      "Significant qubit interception detected.")
        else:
            level  = THREAT_MEDIUM
            detail = (f"QBER = {qber:.1%} — Above 11% threshold. "
                      "Possible quantum channel interception.")

        return [Alert(
            alert_type="QUANTUM_INTRUSION",
            threat_level=level,
            details=detail,
        )]

    # ------------------------------------------------------------------
    # Classical traffic analysis
    # ------------------------------------------------------------------

    def analyze_traffic(self, packets: List[Packet]) -> List[Alert]:
        """
        Scan current packets for classical attack signatures using a
        sliding-window approach.
        """
        # Update the sliding analysis window
        self.packet_window.extend(packets)
        if len(self.packet_window) > self.window_size:
            self.packet_window = self.packet_window[-self.window_size:]

        alerts: List[Alert] = []

        # ---- Port scan detection -----------------------------------------
        # A single source probing many unique ports in the analysis window
        source_dest_ports: Dict[str, set] = defaultdict(set)
        for pkt in self.packet_window:
            source_dest_ports[pkt.source_ip].add(pkt.dest_port)

        for src_ip, ports in source_dest_ports.items():
            if len(ports) > PORT_SCAN_THRESHOLD:
                alerts.append(Alert(
                    alert_type="PORT_SCAN",
                    threat_level=THREAT_HIGH,
                    details=(f"Port scan from {src_ip}: "
                             f"{len(ports)} unique ports probed in window."),
                ))

        # ---- DDoS detection ----------------------------------------------
        # One destination receiving an abnormally high packet count
        dest_counts = Counter(pkt.dest_ip for pkt in self.packet_window)
        for dest_ip, count in dest_counts.items():
            if count > DDOS_PACKET_THRESHOLD:
                alerts.append(Alert(
                    alert_type="DDOS",
                    threat_level=THREAT_HIGH,
                    details=(f"DDoS flood targeting {dest_ip}: "
                             f"{count} packets in analysis window."),
                ))

        # ---- Suspicious IP detection -------------------------------------
        # Any packet in the *current batch* (not window) from a known-bad range
        seen_suspicious: set = set()
        for pkt in packets:
            if pkt.source_ip.startswith(SUSPICIOUS_IP_PREFIXES):
                if pkt.source_ip not in seen_suspicious:
                    seen_suspicious.add(pkt.source_ip)
                    alerts.append(Alert(
                        alert_type="SUSPICIOUS_IP",
                        threat_level=THREAT_LOW,
                        details=(f"Traffic from known-suspicious IP "
                                 f"{pkt.source_ip} → {pkt.dest_ip} "
                                 f"({pkt.protocol}:{pkt.dest_port})."),
                    ))

        # ---- Man-in-the-Middle detection ---------------------------------
        # MITM packets whose relay IP is from a suspicious range
        mitm_relays = {
            pkt.source_ip
            for pkt in packets
            if pkt.packet_type == "MITM"
            and pkt.source_ip.startswith(SUSPICIOUS_IP_PREFIXES)
        }
        if mitm_relays:
            alerts.append(Alert(
                alert_type="MITM_DETECTED",
                threat_level=THREAT_CRITICAL,
                details=(f"Man-in-the-Middle relay detected! "
                         f"Traffic routed through {', '.join(mitm_relays)}."),
            ))

        return alerts

    # ------------------------------------------------------------------
    # Threat aggregation
    # ------------------------------------------------------------------

    def _highest_level(self, alerts: List[Alert]) -> str:
        """Return the most severe threat level across all alerts."""
        if not alerts:
            return THREAT_LOW
        max_rank = max(_LEVEL_RANK.get(a.threat_level, 1) for a in alerts)
        return _RANK_LEVEL[max_rank]

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def run_analysis(self, qber: float, packets: List[Packet]) -> Dict[str, Any]:
        """
        Execute a full IDS analysis pass.

        Args:
            qber:    QBER value from the latest BB84 round.
            packets: Network packets captured in the current cycle.

        Returns:
            Dict with: alerts (list of dicts), threat_level, qber,
                       packet_count, quantum_alerts, classical_alerts.
        """
        quantum_alerts   = self.analyze_qber(qber)
        classical_alerts = self.analyze_traffic(packets)
        all_alerts       = quantum_alerts + classical_alerts

        threat_level = self._highest_level(all_alerts)

        # Persist recent alert history (last 50 entries)
        self.alert_history.extend(all_alerts)
        if len(self.alert_history) > 50:
            self.alert_history = self.alert_history[-50:]

        return {
            "alerts":           [a.to_dict() for a in all_alerts],
            "threat_level":     threat_level,
            "qber":             qber,
            "packet_count":     len(packets),
            "quantum_alerts":   len(quantum_alerts),
            "classical_alerts": len(classical_alerts),
        }
