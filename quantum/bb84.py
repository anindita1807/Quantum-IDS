"""
BB84 Quantum Key Distribution Protocol

Implements the original Bennett-Brassard 1984 protocol using Qiskit quantum circuits.
Alice and Bob exchange quantum bits (qubits) and use a classical channel to compare
measurement bases, discarding mismatched ones to build a shared secret key.
"""

import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator


class BB84Protocol:
    """
    Implements the BB84 QKD protocol.

    Encoding convention:
      Z basis (basis=0):  bit 0 → |0⟩,  bit 1 → |1⟩
      X basis (basis=1):  bit 0 → |+⟩,  bit 1 → |−⟩
    """

    def __init__(self, num_qubits: int = 100, channel=None):
        """
        Args:
            num_qubits: Number of qubits Alice sends per round.
            channel:    Optional QuantumChannel that qubits travel through.
                        If None, qubits travel noiselessly with no eavesdropping.
        """
        self.num_qubits = num_qubits
        self.channel = channel
        self.simulator = AerSimulator()

    # ------------------------------------------------------------------
    # Alice's side
    # ------------------------------------------------------------------

    def alice_prepare(self, bits: np.ndarray, bases: np.ndarray) -> list:
        """
        Alice encodes each classical bit into a quantum state.

        Returns a list of QuantumCircuit objects (no measurements yet —
        the circuits represent the quantum states being sent to Bob).
        """
        circuits = []
        for bit, basis in zip(bits, bases):
            qc = QuantumCircuit(1, 1)          # 1 qubit, 1 classical bit
            if bit == 1:
                qc.x(0)                        # Flip |0⟩ → |1⟩ for bit=1
            if basis == 1:
                qc.h(0)                        # Rotate to X basis: |0⟩→|+⟩ or |1⟩→|−⟩
            circuits.append(qc)
        return circuits

    # ------------------------------------------------------------------
    # Bob's side
    # ------------------------------------------------------------------

    def bob_measure(self, circuits: list, bob_bases: np.ndarray) -> np.ndarray:
        """
        Bob measures each received qubit in his randomly chosen basis.

        All circuits are batched into a single AerSimulator job for efficiency.
        """
        if not circuits:
            return np.array([], dtype=int)

        measure_circuits = []
        for qc, basis in zip(circuits, bob_bases):
            meas_qc = qc.copy()               # Never mutate Alice's original circuit
            if basis == 1:
                meas_qc.h(0)                  # Rotate back: X basis → Z before measuring
            meas_qc.measure(0, 0)
            measure_circuits.append(meas_qc)

        # Batch execution — much faster than one job per qubit
        transpiled = transpile(measure_circuits, self.simulator)
        job = self.simulator.run(transpiled, shots=1)
        result = job.result()

        bob_bits = []
        for i in range(len(circuits)):
            counts = result.get_counts(i)
            # With shots=1, exactly one key exists: '0' or '1'
            measured_bit = int(list(counts.keys())[0])
            bob_bits.append(measured_bit)

        return np.array(bob_bits, dtype=int)

    # ------------------------------------------------------------------
    # Classical post-processing
    # ------------------------------------------------------------------

    def sift_key(
        self,
        alice_bases: np.ndarray,
        bob_bases: np.ndarray,
        alice_bits: np.ndarray,
        bob_bits: np.ndarray,
    ):
        """
        Basis reconciliation: keep only positions where Alice and Bob
        chose the same basis.  This is done over an authenticated
        classical channel in real QKD.
        """
        matching = alice_bases == bob_bases
        return alice_bits[matching], bob_bits[matching]

    def calculate_qber(self, alice_key: np.ndarray, bob_key: np.ndarray) -> float:
        """
        Quantum Bit Error Rate = fraction of sifted-key bits that disagree.

        QBER > 11% is the standard signal that the channel has been compromised.
        """
        if len(alice_key) == 0:
            return 0.0
        errors = np.sum(alice_key != bob_key)
        return float(errors) / len(alice_key)

    # ------------------------------------------------------------------
    # Full protocol run
    # ------------------------------------------------------------------

    def run(self) -> dict:
        """
        Execute one complete round of the BB84 protocol.

        1. Alice generates random bits and bases.
        2. Alice prepares quantum states.
        3. Qubits travel through self.channel (Eve may intercept).
        4. Bob chooses random bases and measures.
        5. Sift key on matching bases.
        6. Estimate QBER.

        Returns a dict with keys: qber, key_length, alice_key, bob_key, num_qubits.
        """
        # Step 1: Alice's random choices
        alice_bits = np.random.randint(0, 2, self.num_qubits)
        alice_bases = np.random.randint(0, 2, self.num_qubits)

        # Step 2: Alice prepares quantum states
        circuits = self.alice_prepare(alice_bits, alice_bases)

        # Step 3: Transmit through quantum channel (Eve may intercept & resend)
        if self.channel is not None:
            circuits = self.channel.transmit(circuits)

        # Step 4: Bob measures with his random bases
        bob_bases = np.random.randint(0, 2, self.num_qubits)
        bob_bits = self.bob_measure(circuits, bob_bases)

        # Step 5 & 6: Sift and estimate error rate
        alice_key, bob_key = self.sift_key(alice_bases, bob_bases, alice_bits, bob_bits)
        qber = self.calculate_qber(alice_key, bob_key)

        return {
            "qber": qber,
            "key_length": len(alice_key),
            "alice_key": alice_key,
            "bob_key": bob_key,
            "num_qubits": self.num_qubits,
        }
