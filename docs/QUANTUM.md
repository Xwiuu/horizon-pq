# Quantum simulation (`quantum`)

**Experimental research capability, added after the v0.1.0 release.** The
published v0.1.0 binary does not include it; build from `main` to use it.

`horizon-pq quantum` computes the state vector of a small quantum circuit on a
classical computer. It is for studying and checking textbook circuits. It is
**not** quantum hardware or an accelerator, **not** a cryptographic provider and
**not** a source of randomness: its report lists complex amplitudes (real and
imaginary parts) and probabilities, all computed deterministically, not physical
quantum entropy. It shares no simulation or
cryptographic code with the cryptographic commands (only the argument escaping
helper used in error messages), and nothing it prints should be used as a key, seed or
security result.

The mathematics below is established; the project claims no novelty. Items
marked *project choice* are conventions and limits of this implementation.

## Usage

```text
horizon-pq quantum --help
horizon-pq quantum simulate --qubits N [--gate SPEC]...
horizon-pq quantum bell
```

```bash
HPQ="$PWD/target/release/horizon-pq"   # after cargo build --locked --release
"$HPQ" quantum simulate --qubits 1 --gate H:0
"$HPQ" quantum simulate --qubits 3 --gate X:0 --gate CNOT:0:2
"$HPQ" quantum simulate --qubits 2 --gate H:0 --gate CNOT:0:1 --gate Z:0
"$HPQ" quantum bell
```

The command reads no file and no environment variable, starts no process,
opens no socket and keeps no state.

## Mathematical model

A register of `n` qubits has the state

```text
|psi> = sum_x a_x |x>,   x in [0, 2^n),   sum_x |a_x|^2 = 1
```

where each amplitude `a_x` is a complex number, held as two `f64` values. The
initial state is `a_0 = 1`, all other amplitudes `0`. By the Born rule, a
measurement in the computational basis yields `x` with probability
`P(x) = |a_x|^2`. A gate is a unitary matrix, and the gates are applied in the
order given: `|psi> <- G_k |psi>`.

### Indexing and basis order (*project choice*)

Qubit `q` is bit `q` of `x`, so qubit 0 is the least significant bit. Basis
labels are written `|q[n-1] ... q[0]>`, with qubit 0 rightmost. In tensor
notation `|x> = |b_{n-1}> (x) ... (x) |b_0>`, and a single-qubit gate `U` on
qubit `q` is `I^(x)(n-1-q) (x) U (x) I^(x)q`.

This matches the little-endian convention of IBM Quantum and Qiskit. Nielsen
and Chuang write the first qubit leftmost and most significant, so their
printed vectors list the same states in a different order.

## Gates

| SPEC | Matrix or action |
|---|---|
| `I:<q>` | `[[1, 0], [0, 1]]` |
| `X:<q>` | `[[0, 1], [1, 0]]` |
| `Y:<q>` | `[[0, -i], [i, 0]]` |
| `Z:<q>` | `diag(1, -1)` |
| `H:<q>` | `(1/sqrt 2) [[1, 1], [1, -1]]` |
| `S:<q>` | `diag(1, i)` |
| `T:<q>` | `diag(1, e^(i pi/4))` |
| `CNOT:<c>:<t>` | flips qubit `t` in the basis states where qubit `c` is 1; `c != t` |

## Gate syntax (*project choice*)

- Gate names are uppercase and case-sensitive.
- `--qubits` is required exactly once, in any position. `--gate` may be
  repeated; gates execute in argument order.
- Numbers are ASCII digits only: no sign, no spaces. A value that overflows is
  invalid. The `--option=value` form is not accepted.
- Only the first problem is reported: argument, value and gate syntax errors in
  argument order, then a missing `--qubits`, then qubit indices outside the
  register.
- `bell` takes no arguments and is the circuit
  `--qubits 2 --gate H:0 --gate CNOT:0:1`.

## Output and probability semantics

The report shows probabilities only. Nothing is sampled, no measurement
collapses the state and no random number is drawn, so identical arguments give
identical output.

- `Norm` is the sum of all `|a_x|^2`.
- A basis state is counted and listed when `P(x) > 1e-12` (*project choice*).
- At most 32 states are listed, in ascending basis index; `Shown probability`
  is the sum over the listed rows.
- `Marginal probability of measuring 1` is, for each qubit, the sum of `P(x)`
  over the states in which that qubit is 1.
- `Norm`, the count and the marginals cover the whole state, not only the
  listed rows.
- Values are printed with 12 decimals; magnitudes below `5e-13` print as
  `+0.000000000000`.

## Bell-state experiment

```text
$ horizon-pq quantum bell
HORIZON-PQ quantum simulation
Mode: classical state-vector simulation; not quantum hardware or a source of randomness
Qubits: 2
Gate operations: 2
Basis order: |q[n-1] ... q[0]>; qubit 0 is the rightmost bit
Norm: 1.000000000000
Basis states above threshold: 2 of 4
States shown: 2 (ascending basis index, at most 32)
  BASIS  REAL             IMAGINARY        PROBABILITY
  |00>   +0.707106781187  +0.000000000000  0.500000000000
  |11>   +0.707106781187  +0.000000000000  0.500000000000
Shown probability: 1.000000000000
Marginal probability of measuring 1:
  q0  0.500000000000
  q1  0.500000000000
```

`H:0` gives `(|00> + |01>)/sqrt 2`; `CNOT:0:1` turns it into
`|Phi+> = (|00> + |11>)/sqrt 2`. Adding `--gate Z:0` produces
`|Phi-> = (|00> - |11>)/sqrt 2`: only the sign of the `|11>` amplitude changes,
and every probability and marginal stays the same. Phase is therefore visible
in the amplitude columns, not in the probabilities.

## Resource limits and complexity

| Limit (*project choice*) | Value |
|---|---|
| Qubits | 1 to 20 |
| Gate operations | 0 to 100 |
| Listed basis states | at most 32 |

All arguments are validated before the state vector is allocated. The vector
takes `16 * 2^n` bytes (16 MiB at 20 qubits). Each gate updates the amplitudes
in place, without building a circuit matrix, so `G` gates cost `O(G * 2^n)`
time; the report costs `O(n * 2^n)`. Memory and time double with each added
qubit, and nothing here scales to large circuits.

| Exit status | Meaning |
|---|---|
| 0 | simulation completed |
| 1 | allocation failure, norm outside the tolerance, or output write failure |
| 2 | invalid arguments or unsupported operation; usage on stderr, nothing on stdout |

## Floating-point limitations

Amplitudes are IEEE 754 binary64 values. `1/sqrt 2` is not exact, and rounding
errors accumulate with each gate, so results are approximations: an amplitude
that is zero analytically may be a tiny non-zero number. The tests compare the
engine with analytic and reference amplitudes to `1e-12`, and the printed text
to `2e-12`. A run whose norm differs from 1 by more than `1e-9` fails with exit
status 1 instead of printing a report.

## Verification

`tests/quantum.rs` checks analytic amplitudes, including signs and imaginary
parts, and compares fixed circuits of up to 4 qubits with a separate dense
Kronecker-product construction that exists only in the test. Agreement on these
cases is evidence for the implementation, not a proof for all circuits.

## Not included

Measurement sampling, noise, error correction, arbitrary unitary matrices,
circuit optimization, OpenQASM or other framework integration, GPU or
distributed execution and any quantum algorithm library are not implemented.

## References

Bibliographic records checked on 2026-12-14.

- M. A. Nielsen and I. L. Chuang, *Quantum Computation and Quantum
  Information*, Cambridge University Press,
  [doi:10.1017/CBO9780511976667](https://doi.org/10.1017/CBO9780511976667)
  (chapters 1, 2 and 4; chapter numbers not re-checked against a copy).
- A. Barenco et al., "Elementary gates for quantum computation", *Phys. Rev. A*
  52, 3457 (1995),
  [doi:10.1103/PhysRevA.52.3457](https://doi.org/10.1103/PhysRevA.52.3457),
  [arXiv:quant-ph/9503016](https://arxiv.org/abs/quant-ph/9503016).
- D. Goldberg, "What every computer scientist should know about floating-point
  arithmetic", *ACM Computing Surveys* (1991),
  [doi:10.1145/103162.103163](https://doi.org/10.1145/103162.103163).
- IBM Quantum,
  [Basics of quantum information](https://quantum.cloud.ibm.com/learning/en/courses/basics-of-quantum-information).
- IBM Quantum,
  [Bit-ordering in Qiskit](https://quantum.cloud.ibm.com/docs/en/qiskit/bit-ordering).
