"""
Quantum-Secured Network Intrusion Detection System
===================================================
Entry point and simulation orchestrator.

Each iteration of the main loop:
  1. Generates a batch of network traffic (normal or with attack patterns).
  2. Runs one round of the BB84 Quantum Key Distribution protocol.
  3. Passes results through the IDS engine (quantum + classical analysis).
  4. Updates the live Rich dashboard.
  5. Logs all alerts to alerts.log.

CLI flags
---------
  --eavesdrop          Enable Eve's intercept-resend attack on the quantum channel.
                       QBER spikes to ~25%, triggering CRITICAL quantum alerts.
  --qubits N           Number of qubits per BB84 round (default 100).
  --interval SECS      Dashboard refresh interval in seconds (default 2.0).
  --log-file PATH      Path for the alert log file (default alerts.log).

Examples
--------
  Normal monitoring:
      python main.py

  Eavesdropping demonstration:
      python main.py --eavesdrop

  Fast mode with fewer qubits:
      python main.py --qubits 50 --interval 1
"""

import argparse
import sys
import time

# Force UTF-8 output on Windows so Unicode box/symbol characters render correctly
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from quantum.bb84 import BB84Protocol
from quantum.channel import QuantumChannel
from network.traffic import NetworkTrafficSimulator
from network.ids import IntrusionDetectionSystem
from dashboard.monitor import Dashboard
from utils.logger import AlertLogger


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="quantum-ids",
        description="Quantum-Secured Network Intrusion Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  Normal mode (QBER ~0%, occasional LOW alerts):\n"
            "      python main.py\n\n"
            "  Eavesdropping demo (QBER ~25%, CRITICAL alerts):\n"
            "      python main.py --eavesdrop\n\n"
            "  Custom qubit count and refresh rate:\n"
            "      python main.py --qubits 50 --interval 1\n"
        ),
    )
    parser.add_argument(
        "--eavesdrop",
        action="store_true",
        help=(
            "Activate Eve's intercept-resend attack on the quantum channel. "
            "QBER rises to ~25%%, triggering CRITICAL alerts."
        ),
    )
    parser.add_argument(
        "--qubits",
        type=int,
        default=100,
        metavar="N",
        help="Number of qubits exchanged per BB84 round (default: 100).",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        metavar="SECS",
        help="Seconds between simulation iterations (default: 2.0).",
    )
    parser.add_argument(
        "--log-file",
        default="alerts.log",
        metavar="PATH",
        help="Alert log file path (default: alerts.log).",
    )
    return parser


# ---------------------------------------------------------------------------
# Main simulation loop
# ---------------------------------------------------------------------------

def run_simulation(args: argparse.Namespace) -> None:
    """Initialise all components and run the continuous simulation loop."""

    # ---- Startup banner ----
    print()
    print("  +----------------------------------------------------------+")
    print("  |   Quantum-Secured Network Intrusion Detection System     |")
    print("  +----------------------------------------------------------+")
    print()
    print(f"  Mode      : {'[!] EAVESDROPPING DEMO (Eve active)' if args.eavesdrop else '[OK] Normal monitoring'}")
    print(f"  Qubits    : {args.qubits} per BB84 round")
    print(f"  Interval  : {args.interval}s")
    print(f"  Log file  : {args.log_file}")
    print()
    print("  Initialising Qiskit simulator and loading subsystems...")

    # ---- Component initialisation ----
    eavesdrop_prob = 1.0 if args.eavesdrop else 0.0
    channel        = QuantumChannel(eavesdrop_probability=eavesdrop_prob)
    bb84           = BB84Protocol(num_qubits=args.qubits, channel=channel)
    traffic_sim    = NetworkTrafficSimulator()
    ids_engine     = IntrusionDetectionSystem()
    alert_logger   = AlertLogger(log_file=args.log_file)
    dashboard      = Dashboard()

    print("  Ready. Starting dashboard in 1 second... (Ctrl-C to stop)")
    time.sleep(1)

    iteration = 0

    try:
        with dashboard.start():
            while True:
                iteration += 1

                # Step 1: Generate network traffic
                packets = traffic_sim.generate_traffic(
                    malicious=args.eavesdrop,
                    num_normal=15,
                )

                # Step 2: Run BB84 quantum key exchange
                #         The channel may intercept qubits if Eve is active.
                bb84_result = bb84.run()
                qber        = bb84_result["qber"]

                # Step 3: IDS analysis (quantum QBER + classical traffic)
                analysis = ids_engine.run_analysis(qber, packets)

                # Step 4: Update live dashboard
                dashboard.update(
                    packets=packets,
                    qber=qber,
                    alerts=analysis["alerts"],
                    threat_level=analysis["threat_level"],
                )

                # Step 5: Log everything
                alert_logger.log_qber(qber, iteration)
                for alert in analysis["alerts"]:
                    alert_logger.log_alert(
                        alert_type=alert["type"],
                        threat_level=alert["threat_level"],
                        details=alert["details"],
                    )

                time.sleep(args.interval)

    except KeyboardInterrupt:
        pass    # Clean shutdown — live display exits the context, restoring terminal

    finally:
        alert_logger.log_session_end()
        print(f"\n  Simulation stopped after {iteration} iteration(s).")
        print(f"  Alert log saved to: {args.log_file}\n")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    if args.qubits < 10:
        parser.error("--qubits must be at least 10 for a meaningful QBER estimate.")
    if args.interval < 0.5:
        parser.error("--interval must be at least 0.5 seconds.")

    run_simulation(args)
    sys.exit(0)


if __name__ == "__main__":
    main()
