"""
Network Traffic Simulator

Generates realistic network traffic for IDS testing.
Supports normal traffic patterns as well as three attack simulations:
  - Port scanning       (one source probes many ports on a target)
  - DDoS flooding       (many sources overwhelm one destination)
  - Man-in-the-middle   (traffic relayed through an attacker's host)
"""

import random
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import List


# ---------------------------------------------------------------------------
# Address pools
# ---------------------------------------------------------------------------

# Simulated internal corporate network
_INTERNAL_IPS: List[str] = [f"192.168.{subnet}.{host}"
                             for subnet in range(1, 4)
                             for host in range(2, 30)]

# Simulated legitimate external peers
_EXTERNAL_IPS: List[str] = [f"10.{a}.{b}.{c}"
                             for a in range(0, 4)
                             for b in range(1, 6)
                             for c in range(1, 10)]

# RFC 5737 documentation ranges repurposed as "suspicious" IPs
_SUSPICIOUS_PREFIXES = ["198.51.100", "203.0.113", "192.0.2"]

# Common protocols and their typical packet-size ranges (bytes)
_PROTOCOL_SIZES = {
    "TCP":   (64, 1500),
    "UDP":   (64, 512),
    "ICMP":  (64, 128),
    "HTTP":  (200, 1460),
    "HTTPS": (200, 1460),
    "DNS":   (64, 256),
    "SSH":   (64, 512),
    "FTP":   (64, 1024),
}

# Well-known destination ports for normal traffic
_COMMON_PORTS = [80, 443, 22, 53, 25, 8080, 3306, 5432, 8443, 21]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Packet:
    """Represents a single network packet captured on the wire."""

    source_ip:   str
    dest_ip:     str
    protocol:    str
    packet_size: int          # bytes
    dest_port:   int
    source_port: int
    packet_type: str  = "NORMAL"   # NORMAL | PORT_SCAN | DDOS | MITM | SUSPICIOUS
    flags:       str  = ""         # TCP flags, e.g. SYN, ACK, FLOOD
    timestamp:   float = field(default_factory=time.time)

    @property
    def timestamp_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S")


# ---------------------------------------------------------------------------
# Simulator class
# ---------------------------------------------------------------------------

class NetworkTrafficSimulator:
    """
    Generates network traffic batches on demand.

    In normal mode only legitimate traffic is produced, with a small random
    chance of a suspicious-IP connection to keep the IDS alert.
    In malicious mode one of three attack patterns is injected per batch.
    """

    def __init__(self):
        self.internal_ips   = list(_INTERNAL_IPS)
        self.external_ips   = list(_EXTERNAL_IPS)
        self.packet_history: List[Packet] = []

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _rand_internal(self) -> str:
        return random.choice(self.internal_ips)

    def _rand_external(self) -> str:
        return random.choice(self.external_ips)

    def _rand_suspicious(self) -> str:
        prefix = random.choice(_SUSPICIOUS_PREFIXES)
        return f"{prefix}.{random.randint(1, 254)}"

    def _rand_routable(self) -> str:
        """Return any random routable IPv4 address (attacker spoofing)."""
        return (f"{random.randint(1, 223)}."
                f"{random.randint(0, 254)}."
                f"{random.randint(0, 254)}."
                f"{random.randint(1, 254)}")

    # ------------------------------------------------------------------
    # Traffic generators
    # ------------------------------------------------------------------

    def generate_normal_packet(self) -> Packet:
        """Generate one packet that looks like ordinary business traffic."""
        protocol = random.choice(list(_PROTOCOL_SIZES.keys()))
        lo, hi = _PROTOCOL_SIZES[protocol]

        return Packet(
            source_ip=self._rand_internal(),
            dest_ip=self._rand_external(),
            protocol=protocol,
            packet_size=random.randint(lo, hi),
            source_port=random.randint(1024, 65535),
            dest_port=random.choice(_COMMON_PORTS),
            packet_type="NORMAL",
        )

    def generate_port_scan(self) -> List[Packet]:
        """
        Port scan: one attacker IP sends tiny SYN packets to many ports
        on a single target, trying to discover open services.
        """
        attacker = self._rand_suspicious()
        target   = self._rand_internal()
        ports    = random.sample(range(1, 65536), random.randint(25, 60))

        return [
            Packet(
                source_ip=attacker,
                dest_ip=target,
                protocol="TCP",
                packet_size=random.randint(40, 64),   # Minimal SYN packets
                source_port=random.randint(1024, 65535),
                dest_port=port,
                packet_type="PORT_SCAN",
                flags="SYN",
            )
            for port in ports
        ]

    def generate_ddos(self) -> List[Packet]:
        """
        DDoS flood: a large number of spoofed sources hammer one target
        with small, high-rate UDP packets.
        """
        target      = self._rand_internal()
        num_sources = random.randint(15, 40)
        packets: List[Packet] = []

        for _ in range(num_sources):
            source = self._rand_routable()
            for _ in range(random.randint(3, 8)):
                packets.append(Packet(
                    source_ip=source,
                    dest_ip=target,
                    protocol="UDP",
                    packet_size=random.randint(64, 128),
                    source_port=random.randint(1024, 65535),
                    dest_port=80,
                    packet_type="DDOS",
                    flags="FLOOD",
                ))

        return packets

    def generate_mitm(self) -> List[Packet]:
        """
        Man-in-the-Middle: legitimate traffic between two hosts is relayed
        through an attacker's machine, allowing inspection/modification.
        The tell-tale sign is traffic flowing through an unexpected relay IP.
        """
        victim_a = self._rand_internal()
        victim_b = self._rand_internal()
        attacker = self._rand_suspicious()
        packets: List[Packet] = []

        for _ in range(random.randint(6, 16)):
            # Victim A sends to attacker (should have gone straight to victim B)
            packets.append(Packet(
                source_ip=victim_a,
                dest_ip=attacker,
                protocol="TCP",
                packet_size=random.randint(200, 1400),
                source_port=random.randint(1024, 65535),
                dest_port=443,
                packet_type="MITM",
                flags="ACK",
            ))
            # Attacker relays to victim B (after inspecting/modifying content)
            packets.append(Packet(
                source_ip=attacker,
                dest_ip=victim_b,
                protocol="TCP",
                packet_size=random.randint(200, 1400),
                source_port=random.randint(1024, 65535),
                dest_port=443,
                packet_type="MITM",
                flags="ACK",
            ))

        return packets

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def generate_traffic(
        self,
        malicious: bool = False,
        num_normal: int = 15,
    ) -> List[Packet]:
        """
        Generate one batch of network packets.

        Args:
            malicious:  If True, inject one attack pattern per batch.
            num_normal: Number of normal background packets to include.

        Returns:
            List of Packet objects (mix of normal + possibly malicious).
        """
        packets: List[Packet] = [self.generate_normal_packet()
                                  for _ in range(num_normal)]

        if malicious:
            attack = random.choice(["port_scan", "ddos", "mitm"])
            if attack == "port_scan":
                packets.extend(self.generate_port_scan())
            elif attack == "ddos":
                packets.extend(self.generate_ddos())
            else:
                packets.extend(self.generate_mitm())
        else:
            # Low-level anomaly: suspicious IP occasionally contacts internal host
            if random.random() < 0.15:
                packets.append(Packet(
                    source_ip=self._rand_suspicious(),
                    dest_ip=self._rand_internal(),
                    protocol="TCP",
                    packet_size=random.randint(40, 64),
                    source_port=random.randint(1024, 65535),
                    dest_port=22,
                    packet_type="SUSPICIOUS",
                    flags="SYN",
                ))

        # Maintain a sliding history for statistical analysis
        self.packet_history.extend(packets)
        if len(self.packet_history) > 1000:
            self.packet_history = self.packet_history[-1000:]

        return packets
