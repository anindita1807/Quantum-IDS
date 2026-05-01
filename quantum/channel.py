"""
Quantum Channel Simulation

Models the quantum transmission medium between Alice and Bob.
Includes an Eve class that performs an intercept-resend attack,
collapsing quantum states and introducing detectable errors.

Theoretical background:
  When Eve intercepts a qubit and measures it in the wrong basis,
  she destroys the original quantum state (no-cloning theorem).
  Re-preparing based on her measurement result introduces a 25% QBER
  when she intercepts 100% of qubits, easily detected above the 11% threshold.
"""

import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator


class Eve:
    """
    Eavesdropper performing the intercept-resend attack.

    For each intercepted qubit Eve:
      1. Measures in a randomly chosen basis (collapses the quantum state).
      2. Prepares a fresh qubit based on her measurement result.
      3. Forwards the re-prepared qubit toward Bob.

    When Eve's basis doesn't match Alice's, she has a 50% chance of
    introducing an error that Alice and Bob will detect during QBER estimation.
    """

    def __init__(self, simulator: AerSimulator):
        self.simulator = simulator
        self.total_intercepted = 0

    def intercept(self, circuits: list, eve_bases: np.ndarray) -> list:
        """
        Intercept a batch of qubits, measure, and re-prepare.

        Args:
            circuits:  Alice's original quantum circuits (no measurements).
            eve_bases: Eve's randomly chosen measurement basis for each qubit.

        Returns:
            List of fresh circuits prepared by Eve to send onward to Bob.
        """
        if not circuits:
            return []

        # Phase 1: Eve measures each intercepted qubit in her chosen basis
        eve_measure_circuits = []
        for qc, basis in zip(circuits, eve_bases):
            meas_qc = qc.copy()               # Copy so we don't mutate Alice's circuit
            if basis == 1:
                meas_qc.h(0)                  # Rotate to X basis before measuring
            meas_qc.measure(0, 0)
            eve_measure_circuits.append(meas_qc)

        # Batch all of Eve's measurements into one job
        transpiled = transpile(eve_measure_circuits, self.simulator)
        job = self.simulator.run(transpiled, shots=1)
        result = job.result()

        # Phase 2: Eve re-prepares qubits based on what she measured
        new_circuits = []
        for i, basis in enumerate(eve_bases):
            counts = result.get_counts(i)
            measured_bit = int(list(counts.keys())[0])

            # Build a fresh qubit encoding Eve's measurement result in her basis
            new_qc = QuantumCircuit(1, 1)
            if measured_bit == 1:
                new_qc.x(0)                   # |0⟩ → |1⟩
            if basis == 1:
                new_qc.h(0)                   # Z-basis result → X-basis qubit

            new_circuits.append(new_qc)

        self.total_intercepted += len(circuits)
        return new_circuits


class QuantumChannel:
    """
    Simulates the quantum transmission channel between Alice and Bob.

    eavesdrop_probability controls the fraction of qubits Eve intercepts.
    Setting it to 1.0 means Eve intercepts every qubit, producing a
    theoretical QBER of ~25% — well above the 11% security threshold.
    """

    def __init__(self, eavesdrop_probability: float = 0.0):
        """
        Args:
            eavesdrop_probability: Fraction of qubits Eve intercepts [0.0, 1.0].
                                   0.0 = secure channel, 1.0 = fully compromised.
        """
        if not 0.0 <= eavesdrop_probability <= 1.0:
            raise ValueError("eavesdrop_probability must be between 0.0 and 1.0")

        self.eavesdrop_probability = eavesdrop_probability
        self.simulator = AerSimulator()
        self.eve = Eve(self.simulator)
        self.is_compromised = eavesdrop_probability > 0.0

    def transmit(self, circuits: list) -> list:
        """
        Transmit qubits through the channel.

        If Eve is active, she probabilistically intercepts qubits,
        collapses their quantum states, and re-sends spoofed versions.

        Args:
            circuits: List of QuantumCircuit objects from Alice (no measurements).

        Returns:
            List of circuits that Bob will measure — either Alice's originals
            or Eve's re-prepared replacements.
        """
        if not self.is_compromised or not circuits:
            return circuits

        # Randomly decide which qubits Eve intercepts
        intercept_mask = np.random.random(len(circuits)) < self.eavesdrop_probability

        if not np.any(intercept_mask):
            return circuits

        # Indices of qubits Eve will intercept
        intercept_indices = np.where(intercept_mask)[0]
        circuits_to_intercept = [circuits[i] for i in intercept_indices]

        # Eve picks random bases (independent of Alice or Bob)
        eve_bases = np.random.randint(0, 2, len(intercept_indices))

        # Eve performs intercept-resend attack
        intercepted_circuits = self.eve.intercept(circuits_to_intercept, eve_bases)

        # Splice Eve's re-prepared qubits back into the channel
        result_circuits = list(circuits)
        for idx, new_qc in zip(intercept_indices, intercepted_circuits):
            result_circuits[idx] = new_qc

        return result_circuits
