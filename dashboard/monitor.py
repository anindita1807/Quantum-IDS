"""
Live Terminal Dashboard

Full-screen Rich-based display that refreshes every 2 seconds showing:
  - Quantum channel QBER with color-coded status bar (green / red)
  - Overall threat level with severity color
  - Scrolling network traffic table (last 12 packets)
  - Active alerts panel (last 8 alerts)
"""

from datetime import datetime
from typing import Any, Dict, List

from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


# ---------------------------------------------------------------------------
# Color / style maps
# ---------------------------------------------------------------------------

THREAT_COLORS = {
    "LOW":      "bright_green",
    "MEDIUM":   "yellow",
    "HIGH":     "orange1",
    "CRITICAL": "bold red",
}

THREAT_ICONS = {
    "LOW":      "●",
    "MEDIUM":   "◆",
    "HIGH":     "▲",
    "CRITICAL": "■",
}

PACKET_TYPE_STYLES = {
    "NORMAL":     ("bright_white", ""),
    "SUSPICIOUS": ("yellow",       ""),
    "PORT_SCAN":  ("red",          "on dark_red"),
    "DDOS":       ("red",          "on dark_red"),
    "MITM":       ("red",          "on dark_red"),
}


# ---------------------------------------------------------------------------
# Dashboard class
# ---------------------------------------------------------------------------

class Dashboard:
    """
    Manages the full-screen live terminal dashboard.

    Usage:
        dashboard = Dashboard()
        with dashboard.start():
            while True:
                dashboard.update(packets, qber, alerts, threat_level)
                time.sleep(2)
    """

    def __init__(self):
        self.console = Console()
        self.live: Live = None
        self._state: Dict[str, Any] = {
            "packets":      [],
            "qber":         0.0,
            "alerts":       [],
            "threat_level": "LOW",
            "iteration":    0,
        }

    # ------------------------------------------------------------------
    # Panel builders
    # ------------------------------------------------------------------

    def _header(self) -> Panel:
        title = Text(
            "⚛   Quantum-Secured Network Intrusion Detection System   ⚛",
            style="bold cyan",
            justify="center",
        )
        ts = Text(
            f"Last updated: {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')} "
            f"  |  Iteration: {self._state['iteration']}",
            style="dim",
            justify="center",
        )
        return Panel(Text.assemble(title, "\n", ts), style="cyan", padding=(0, 2))

    def _progress_bar(self, value: float, max_val: float, width: int, color: str) -> Text:
        """Text-art progress bar."""
        filled = int(min(value / max_val, 1.0) * width) if max_val > 0 else 0
        bar = "█" * filled + "░" * (width - filled)
        return Text(f"[{bar}]", style=color)

    def _qber_panel(self) -> Panel:
        qber  = self._state["qber"]
        pct   = qber * 100
        secure = qber <= 0.11
        color  = "bright_green" if secure else "red"
        status = "SECURE" if secure else "⚠  COMPROMISED"
        status_style = "bold bright_green" if secure else "bold red blink"
        border = "bright_green" if secure else "red"

        bar = self._progress_bar(qber, max_val=0.35, width=32, color=color)

        content = Text.assemble(
            ("  QBER:  ", "white"),
            (f"{pct:.2f}%\n", f"bold {color}"),
            ("  Threshold: 11.00%\n\n  ", "dim"),
            bar,
            ("\n\n  Status:  ", "white"),
            (status, status_style),
        )
        return Panel(
            content,
            title="[bold white]Quantum Channel[/bold white]",
            border_style=border,
            padding=(0, 1),
        )

    def _threat_panel(self) -> Panel:
        level  = self._state["threat_level"]
        color  = THREAT_COLORS.get(level, "white")
        icon   = THREAT_ICONS.get(level, "?")

        content = Text.assemble(
            ("\n  ", ""),
            (f"{icon}  {level}  {icon}", f"bold {color}"),
            ("\n", ""),
        )
        return Panel(
            content,
            title="[bold white]Threat Level[/bold white]",
            border_style=color,
            padding=(0, 1),
        )

    def _traffic_table(self) -> Panel:
        table = Table(
            show_header=True,
            header_style="bold magenta",
            box=box.SIMPLE_HEAVY,
            expand=True,
            show_lines=False,
            padding=(0, 1),
        )
        table.add_column("Time",       width=10, no_wrap=True, style="dim")
        table.add_column("Source IP",  width=16, no_wrap=True)
        table.add_column("Dest IP",    width=16, no_wrap=True)
        table.add_column("Proto",      width=7,  justify="center")
        table.add_column("Size",       width=6,  justify="right")
        table.add_column("Type",       width=12, justify="center")

        for pkt in self._state["packets"][-12:]:
            ptype = pkt.get("packet_type", "NORMAL")
            fg, bg = PACKET_TYPE_STYLES.get(ptype, ("white", ""))
            row_style = bg

            table.add_row(
                pkt.get("timestamp_str", "--:--:--"),
                pkt.get("source_ip",     "?"),
                pkt.get("dest_ip",       "?"),
                pkt.get("protocol",      "?"),
                str(pkt.get("packet_size", "")),
                Text(ptype, style=fg),
                style=row_style,
            )

        return Panel(
            table,
            title="[bold white]Network Traffic[/bold white]",
            border_style="blue",
            padding=(0, 0),
        )

    def _alerts_panel(self) -> Panel:
        alerts = self._state["alerts"]

        if not alerts:
            content = Text("  No active alerts — system nominal.", style="bright_green")
        else:
            lines: List[Text] = []
            for alert in alerts[-8:]:
                level   = alert.get("threat_level", "LOW")
                color   = THREAT_COLORS.get(level, "white")
                icon    = THREAT_ICONS.get(level, "?")
                atype   = alert.get("type", "UNKNOWN")
                details = alert.get("details", "")[:90]

                line = Text.assemble(
                    (f"  [{icon} {level}] ", f"bold {color}"),
                    (f"{atype}: ",           "bold white"),
                    (details,                "dim"),
                    "\n",
                )
                lines.append(line)

            content = Text()
            for ln in lines:
                content.append_text(ln)

        return Panel(
            content,
            title="[bold white]Active Alerts[/bold white]",
            border_style="yellow",
            padding=(0, 0),
        )

    # ------------------------------------------------------------------
    # Layout assembly
    # ------------------------------------------------------------------

    def build_display(self) -> Layout:
        """Assemble the complete dashboard layout from current state."""
        root = Layout()

        root.split_column(
            Layout(name="header",  size=4),
            Layout(name="status",  size=8),
            Layout(name="traffic", size=16),
            Layout(name="alerts",  size=11),
        )
        root["status"].split_row(
            Layout(name="qber",   ratio=2),
            Layout(name="threat", ratio=1),
        )

        root["header"].update(self._header())
        root["qber"].update(self._qber_panel())
        root["threat"].update(self._threat_panel())
        root["traffic"].update(self._traffic_table())
        root["alerts"].update(self._alerts_panel())

        return root

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def update(
        self,
        packets:      list,
        qber:         float,
        alerts:       List[Dict],
        threat_level: str,
    ) -> None:
        """
        Update internal state and redraw the live dashboard.

        Args:
            packets:      Latest batch of Packet objects (or dicts).
            qber:         QBER from the most recent BB84 round.
            alerts:       List of alert dicts from the IDS.
            threat_level: Overall threat level string.
        """
        # Normalise packets to plain dicts for rendering
        packet_dicts = []
        for pkt in packets:
            if hasattr(pkt, "source_ip"):
                packet_dicts.append({
                    "source_ip":   pkt.source_ip,
                    "dest_ip":     pkt.dest_ip,
                    "protocol":    pkt.protocol,
                    "packet_size": pkt.packet_size,
                    "packet_type": pkt.packet_type,
                    "timestamp_str": pkt.timestamp_str,
                })
            else:
                packet_dicts.append(pkt)

        self._state["packets"]      = packet_dicts
        self._state["qber"]         = qber
        self._state["alerts"]       = alerts
        self._state["threat_level"] = threat_level
        self._state["iteration"]   += 1

        if self.live is not None:
            self.live.update(self.build_display(), refresh=True)

    def start(self) -> Live:
        """
        Create and return the Rich Live context manager.

        Use as:
            with dashboard.start():
                ...
        """
        self.live = Live(
            self.build_display(),
            console=self.console,
            refresh_per_second=2,
            screen=True,
        )
        return self.live
