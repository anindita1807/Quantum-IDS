# Quantum-Secured Network Intrusion Detection System

A Python simulation that combines **Quantum Key Distribution (QKD)** with classical network intrusion detection to demonstrate how quantum cryptography can detect eavesdroppers in real time.

---

## What It Does

The system runs a continuous simulation loop that:

1. Exchanges cryptographic keys using the **BB84 QKD protocol** (simulated with Qiskit quantum circuits).
2. Monitors the **Quantum Bit Error Rate (QBER)** — a spike above 11% means someone is intercepting qubits.
3. Generates realistic network traffic and runs classical **anomaly detection** (port scans, DDoS, MitM).
4. Displays everything on a **live Rich terminal dashboard** that refreshes every 2 seconds.
5. Logs all alerts to `alerts.log`.

---

## Quantum Concepts Used

| Concept | Role in this project |
|---|---|
| **Qubit** | The fundamental unit of quantum information. Alice encodes bits as qubit states. |
| **Superposition** | A qubit in the X basis (|+⟩ or |−⟩) is in a superposition of |0⟩ and |1⟩. Measuring in the wrong basis gives a random result. |
| **No-Cloning Theorem** | It is physically impossible to copy an unknown quantum state. Eve cannot silently tap the channel. |
| **Quantum Measurement** | Measuring a qubit in the wrong basis collapses its state irreversibly, introducing detectable errors. |
| **BB84 Protocol** | The first and most widely studied QKD scheme (Bennett & Brassard, 1984). |
| **QBER** | Quantum Bit Error Rate — the fraction of sifted key bits that disagree between Alice and Bob. |

---

## How BB84 Works (Step by Step)

```
Alice                           Channel                          Bob
─────                           ───────                          ───

1. Generate random bits      ──── qubits ────────────────▶   2. Choose random bases
   and random bases                                              and measure

                        ◀──── classical channel ────────────
3. Compare bases (public)    keep only matching positions    3. Compare bases (public)

4. Sifted key = bits where Alice's basis == Bob's basis

5. QBER = fraction of sifted key bits that differ
          QBER ≈ 0%   → channel is secure
          QBER > 11%  → eavesdropper detected, abort!
```

**Encoding table:**

| Alice's bit | Alice's basis | Quantum state sent |
|:-----------:|:-------------:|:------------------:|
| 0 | Z (computational) | \|0⟩ |
| 1 | Z (computational) | \|1⟩ |
| 0 | X (Hadamard) | \|+⟩ = (|0⟩+|1⟩)/√2 |
| 1 | X (Hadamard) | \|−⟩ = (|0⟩−|1⟩)/√2 |

Bob applies a Hadamard gate before measuring if he chose the X basis, effectively rotating back to the Z basis.

---

## How Eavesdropping Detection Works

Eve performs an **intercept-resend attack**:

1. She intercepts each qubit on its way from Alice to Bob.
2. She measures it in a **randomly chosen basis** (she doesn't know Alice's basis).
3. She prepares a fresh qubit based on her measurement and forwards it to Bob.

**The problem for Eve:**  
When Eve's basis doesn't match Alice's (which happens ~50% of the time), measuring the qubit collapses it to the wrong state. Bob then gets a corrupted qubit. After basis sifting, this shows up as an error.

**Error rate math:**

```
P(Eve's basis ≠ Alice's basis)        = 50%
P(error when bases don't match)       = 50%
Expected QBER with 100% interception  = 50% × 50% = 25%
```

Since 25% >> 11% threshold, the system detects Eve with high confidence every iteration.

---

## Project Structure

```
quantum-ids/
├── quantum/
│   ├── bb84.py        — BB84 protocol: Alice prep, Bob measure, sift, QBER
│   └── channel.py     — QuantumChannel + Eve intercept-resend attack
├── network/
│   ├── traffic.py     — Packet dataclass, traffic generator (normal + attacks)
│   └── ids.py         — IDS engine: quantum + classical analysis, threat levels
├── dashboard/
│   └── monitor.py     — Rich live full-screen dashboard
├── utils/
│   └── logger.py      — File + in-memory alert logger
└── main.py            — Entry point, argparse CLI, simulation loop
```

---

## Installation

```bash
# 1. Create a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Linux / macOS
venv\Scripts\activate           # Windows

# 2. Install dependencies
pip install qiskit qiskit-aer rich numpy

# 3. Navigate to the project directory
cd quantum-ids
```

---

## Running the System

### Normal Mode (no eavesdropping)

```bash
python main.py
```

**Expected behaviour:**
- QBER stays near **0%** (green indicator, "SECURE")
- Mostly normal traffic; occasional LOW alerts from suspicious IPs
- Threat level stays at **LOW**

### Eavesdropping Demo

```bash
python main.py --eavesdrop
```

**Expected behaviour:**
- QBER spikes to **~25%** (red indicator, "COMPROMISED")
- `QUANTUM_INTRUSION` **CRITICAL** alerts appear immediately
- Attack traffic patterns (port scan / DDoS / MitM) also trigger **HIGH / CRITICAL** classical alerts
- Overall threat level: **CRITICAL**

### Additional Options

```bash
# Fewer qubits (faster iterations, noisier QBER)
python main.py --qubits 50 --eavesdrop

# Faster refresh
python main.py --interval 1

# Custom log file
python main.py --log-file /tmp/my_ids.log --eavesdrop

# Show all options
python main.py --help
```

---

## Dashboard Layout

```
┌─────────────────────────────── Quantum-Secured IDS ───────────────────────────────┐
│ Last updated: 2026-04-30 14:22:01  |  Iteration: 7                                │
├──────────────────────────────────────────────┬────────────────────────────────────┤
│  Quantum Channel                             │  Threat Level                      │
│  QBER: 24.80%   ← red if > 11%              │  ■ CRITICAL ■  ← color-coded       │
│  [████████████████░░░░░░░░░░░░░░]            │                                    │
│  Status: ⚠ COMPROMISED                      │                                    │
├──────────────────────────────────────────────┴────────────────────────────────────┤
│  Network Traffic                                                                   │
│  Time      Source IP        Dest IP          Proto  Size  Type                    │
│  14:22:01  192.168.1.5      10.0.1.3         HTTPS  1240  NORMAL                 │
│  14:22:01  198.51.100.42    192.168.2.8      TCP    44    PORT_SCAN               │
│  ...                                                                               │
├───────────────────────────────────────────────────────────────────────────────────┤
│  Active Alerts                                                                     │
│  [■ CRITICAL] QUANTUM_INTRUSION: QBER = 24.8% — Active eavesdropping confirmed.  │
│  [▲ HIGH]     PORT_SCAN: Port scan from 198.51.100.42: 38 unique ports probed.   │
└───────────────────────────────────────────────────────────────────────────────────┘
```

---

## Alert Log Format

All alerts are appended to `alerts.log`:

```
2026-04-30 14:22:01 | DEBUG    | Iteration 0007: QBER = 0.2480 (24.80%)
2026-04-30 14:22:01 | CRITICAL | [CRITICAL] QUANTUM_INTRUSION: QBER = 24.8% — Active eavesdropping confirmed.
2026-04-30 14:22:01 | ERROR    | [HIGH] PORT_SCAN: Port scan from 198.51.100.42: 38 unique ports probed.
```

---

## Dependencies

| Package | Purpose |
|---|---|
| `qiskit` | Quantum circuit construction and transpilation |
| `qiskit-aer` | High-performance quantum circuit simulator (AerSimulator) |
| `rich` | Live terminal dashboard, tables, panels, colour output |
| `numpy` | Random bit/basis arrays, QBER arithmetic |

Python 3.9+ required.
