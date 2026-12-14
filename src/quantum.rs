//! `quantum`: experimental classical state-vector simulation of small quantum
//! circuits (spec HPQ-S16, see docs/QUANTUM.md). Pure arithmetic: it starts no
//! process, reads nothing, uses no randomness and is unrelated to the
//! cryptographic commands.
//!
//! Qubit `q` is bit `q` of the basis-state index, so qubit 0 is the rightmost
//! bit of a printed label.

use std::f64::consts::FRAC_1_SQRT_2;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;

use crate::escape;

const MAX_QUBITS: u32 = 20;
const MAX_GATES: usize = 100;
const MAX_SHOWN: usize = 32;
/// A basis state is counted and listed when its probability exceeds this.
const THRESHOLD: f64 = 1e-12;
const NORM_TOLERANCE: f64 = 1e-9;
/// Smaller magnitudes print as zero, so that no "-0.000000000000" appears.
const PRINTED_ZERO: f64 = 5e-13;

/// A complex amplitude.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Complex {
    re: f64,
    im: f64,
}

impl Complex {
    const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    fn add(self, other: Self) -> Self {
        Self::new(self.re + other.re, self.im + other.im)
    }

    fn mul(self, other: Self) -> Self {
        Self::new(
            self.re * other.re - self.im * other.im,
            self.re * other.im + self.im * other.re,
        )
    }

    /// Born rule: the squared magnitude.
    fn probability(self) -> f64 {
        self.re * self.re + self.im * self.im
    }
}

const ZERO: Complex = Complex::new(0.0, 0.0);
const ONE: Complex = Complex::new(1.0, 0.0);

/// A single-qubit gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    I,
    X,
    Y,
    Z,
    H,
    S,
    T,
}

impl Op {
    fn matrix(self) -> [[Complex; 2]; 2] {
        let phase = |d| [[ONE, ZERO], [ZERO, d]];
        let h = Complex::new(FRAC_1_SQRT_2, 0.0);
        match self {
            Self::I => phase(ONE),
            Self::X => [[ZERO, ONE], [ONE, ZERO]],
            Self::Y => [
                [ZERO, Complex::new(0.0, -1.0)],
                [Complex::new(0.0, 1.0), ZERO],
            ],
            Self::Z => phase(Complex::new(-1.0, 0.0)),
            Self::H => [[h, h], [h, Complex::new(-FRAC_1_SQRT_2, 0.0)]],
            Self::S => phase(Complex::new(0.0, 1.0)),
            Self::T => phase(Complex::new(FRAC_1_SQRT_2, FRAC_1_SQRT_2)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Single(Op, u32),
    /// Control, then target; they differ.
    Cnot(u32, u32),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    /// A validated circuit: qubit count and gates in execution order.
    Run(u32, Vec<Gate>),
}

/// Parses the arguments after `quantum`; `Err` holds the first line of the
/// usage error. Token problems are reported in argument order, then a missing
/// `--qubits`, then qubit indices that do not fit it.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let rejected = |what: &str, arg: &OsString| format!("{what} '{}'", escape(arg.as_bytes()));
    let Some((command, rest)) = args.split_first() else {
        return Err("error: missing quantum command".to_owned());
    };
    let fixed = |parsed: Command| match rest.first() {
        Some(extra) => Err(rejected("error: unexpected argument", extra)),
        None => Ok(parsed),
    };
    match command.as_bytes() {
        b"--help" => return fixed(Command::Help),
        b"bell" => {
            return fixed(Command::Run(
                2,
                vec![Gate::Single(Op::H, 0), Gate::Cnot(0, 1)],
            ));
        }
        b"simulate" => {}
        _ => return Err(rejected("error: unrecognized quantum command", command)),
    }

    let mut qubits = None;
    let mut gates: Vec<(Gate, &OsString)> = Vec::new();
    let mut tokens = rest.iter();
    while let Some(token) = tokens.next() {
        let name = match token.as_bytes() {
            b"--qubits" => "--qubits",
            b"--gate" => "--gate",
            other if other.starts_with(b"-") => {
                return Err(rejected("error: unrecognized option", token));
            }
            _ => return Err(rejected("error: unexpected argument", token)),
        };
        if name == "--qubits" && qubits.is_some() {
            return Err(format!("error: duplicate option '{name}'"));
        }
        let Some(value) = tokens.next() else {
            return Err(format!("error: missing value for '{name}'"));
        };
        if name == "--qubits" {
            qubits = Some(
                number(value.as_bytes())
                    .filter(|n| (1..=MAX_QUBITS).contains(n))
                    .ok_or_else(|| rejected("error: invalid number of qubits", value))?,
            );
            continue;
        }
        if gates.len() == MAX_GATES {
            return Err(format!(
                "error: too many gate operations, at most {MAX_GATES}"
            ));
        }
        let gate =
            parse_gate(value.as_bytes()).ok_or_else(|| rejected("error: invalid gate", value))?;
        if matches!(gate, Gate::Cnot(control, target) if control == target) {
            return Err(rejected(
                "error: control and target must differ in gate",
                value,
            ));
        }
        gates.push((gate, value));
    }

    let qubits = qubits.ok_or_else(|| "error: missing required option '--qubits'".to_owned())?;
    let out_of_range = |gate: &Gate| match *gate {
        Gate::Single(_, q) => q >= qubits,
        Gate::Cnot(control, target) => control >= qubits || target >= qubits,
    };
    if let Some((_, value)) = gates.iter().find(|(gate, _)| out_of_range(gate)) {
        return Err(rejected("error: qubit index out of range in gate", value));
    }
    Ok(Command::Run(
        qubits,
        gates.into_iter().map(|(gate, _)| gate).collect(),
    ))
}

/// ASCII digits only: no sign, no spaces; overflow is invalid.
fn number(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u32, |value, byte| {
        let digit = byte.checked_sub(b'0').filter(|d| *d <= 9)?;
        value.checked_mul(10)?.checked_add(u32::from(digit))
    })
}

/// `NAME:<q>` or `CNOT:<control>:<target>`; indices are not range-checked.
fn parse_gate(spec: &[u8]) -> Option<Gate> {
    let mut parts = spec.split(|&byte| byte == b':');
    let name = parts.next()?;
    let first = number(parts.next()?)?;
    let gate = if name == b"CNOT" {
        Gate::Cnot(first, number(parts.next()?)?)
    } else {
        let op = match name {
            b"I" => Op::I,
            b"X" => Op::X,
            b"Y" => Op::Y,
            b"Z" => Op::Z,
            b"H" => Op::H,
            b"S" => Op::S,
            b"T" => Op::T,
            _ => return None,
        };
        Gate::Single(op, first)
    };
    parts.next().is_none().then_some(gate)
}

/// Runs the circuit from the all-zero basis state. `qubits` and every gate
/// index must already be validated, as `parse` does.
pub fn simulate(qubits: u32, gates: &[Gate]) -> Result<Vec<Complex>, String> {
    let allocation = || "cannot allocate the state vector".to_owned();
    let size = 1usize.checked_shl(qubits).ok_or_else(allocation)?;
    let mut state = Vec::new();
    state.try_reserve_exact(size).map_err(|_| allocation())?;
    state.resize(size, ZERO);
    state[0] = ONE;
    for &gate in gates {
        apply(&mut state, gate);
    }
    Ok(state)
}

/// Updates the amplitudes in place; no circuit matrix is built.
fn apply(state: &mut [Complex], gate: Gate) {
    match gate {
        Gate::Single(op, q) => {
            let [[a, b], [c, d]] = op.matrix();
            let half = 1usize << q;
            for block in state.chunks_exact_mut(2 * half) {
                let (zeros, ones) = block.split_at_mut(half);
                for (zero, one) in zeros.iter_mut().zip(ones) {
                    let (x, y) = (*zero, *one);
                    *zero = a.mul(x).add(b.mul(y));
                    *one = c.mul(x).add(d.mul(y));
                }
            }
        }
        Gate::Cnot(control, target) => {
            let (control, target) = (1usize << control, 1usize << target);
            for i in 0..state.len() {
                if i & control != 0 && i & target == 0 {
                    state.swap(i, i | target);
                }
            }
        }
    }
}

fn signed(value: f64) -> String {
    let value = if value.abs() < PRINTED_ZERO {
        0.0
    } else {
        value
    };
    format!("{value:+.12}")
}

/// The bounded report: at most `MAX_SHOWN` states, with totals over the whole
/// state. `Err` when the state is not normalized.
pub fn render(qubits: u32, gate_count: usize, state: &[Complex]) -> Result<String, String> {
    let mut norm = 0.0;
    let mut marginals = [0.0; MAX_QUBITS as usize];
    let mut above = 0usize;
    let mut shown = Vec::with_capacity(MAX_SHOWN);
    for (x, amplitude) in state.iter().enumerate() {
        let probability = amplitude.probability();
        norm += probability;
        for (q, marginal) in marginals.iter_mut().take(qubits as usize).enumerate() {
            if x >> q & 1 == 1 {
                *marginal += probability;
            }
        }
        if probability > THRESHOLD {
            above += 1;
            if shown.len() < MAX_SHOWN {
                shown.push((x, *amplitude));
            }
        }
    }
    // Written so that a NaN norm also fails.
    let normalized = (norm - 1.0).abs() <= NORM_TOLERANCE;
    if !normalized {
        return Err("state vector norm is outside the tolerance".to_owned());
    }

    let width = (qubits as usize + 2).max(5);
    let mut out = format!(
        "HORIZON-PQ quantum simulation\n\
         Mode: classical state-vector simulation; not quantum hardware or a source of randomness\n\
         Qubits: {qubits}\n\
         Gate operations: {gate_count}\n\
         Basis order: |q[n-1] ... q[0]>; qubit 0 is the rightmost bit\n\
         Norm: {norm:.12}\n\
         Basis states above threshold: {above} of {}\n\
         States shown: {} (ascending basis index, at most {MAX_SHOWN})\n",
        state.len(),
        shown.len(),
    );
    let _ = writeln!(
        out,
        "  {:<width$}  {:<15}  {:<15}  PROBABILITY",
        "BASIS", "REAL", "IMAGINARY"
    );
    let mut shown_probability = 0.0;
    for (x, amplitude) in shown {
        let probability = amplitude.probability();
        shown_probability += probability;
        let label = format!("|{x:0bits$b}>", bits = qubits as usize);
        let _ = writeln!(
            out,
            "  {label:<width$}  {}  {}  {probability:.12}",
            signed(amplitude.re),
            signed(amplitude.im),
        );
    }
    let _ = writeln!(out, "Shown probability: {shown_probability:.12}");
    out.push_str("Marginal probability of measuring 1:\n");
    for (q, marginal) in marginals.iter().take(qubits as usize).enumerate() {
        let _ = writeln!(out, "  q{q}  {marginal:.12}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::FRAC_1_SQRT_2 as R;

    /// Engine against analytic amplitudes.
    const TOLERANCE: f64 = 1e-12;

    fn assert_amplitudes(qubits: u32, gates: &[Gate], expected: &[(f64, f64)]) {
        let state = simulate(qubits, gates).expect("simulation");
        assert_eq!(state.len(), expected.len());
        for (x, (a, &(re, im))) in state.iter().zip(expected).enumerate() {
            assert!(
                (a.re - re).abs() <= TOLERANCE && (a.im - im).abs() <= TOLERANCE,
                "state {x}: ({}, {}) != ({re}, {im})",
                a.re,
                a.im
            );
        }
    }

    #[test]
    fn single_qubit_gates_produce_analytic_amplitudes() {
        use Gate::Single;
        use Op::{H, S, T, X, Y, Z};
        assert_amplitudes(1, &[], &[(1.0, 0.0), (0.0, 0.0)]);
        assert_amplitudes(1, &[Single(H, 0), Single(T, 0)], &[(R, 0.0), (0.5, 0.5)]);
        assert_amplitudes(1, &[Single(H, 0), Single(S, 0)], &[(R, 0.0), (0.0, R)]);
        assert_amplitudes(1, &[Single(H, 0), Single(Z, 0)], &[(R, 0.0), (-R, 0.0)]);
        assert_amplitudes(1, &[Single(Y, 0)], &[(0.0, 0.0), (0.0, 1.0)]);
        assert_amplitudes(1, &[Single(X, 0), Single(Y, 0)], &[(0.0, -1.0), (0.0, 0.0)]);
    }

    #[test]
    fn cnot_and_qubit_indexing_follow_the_little_endian_convention() {
        let zero = (0.0, 0.0);
        let mut expected = [zero; 8];
        expected[0b101] = (1.0, 0.0);
        assert_amplitudes(3, &[Gate::Single(Op::X, 0), Gate::Cnot(0, 2)], &expected);
        assert_amplitudes(3, &[Gate::Single(Op::X, 2), Gate::Cnot(2, 0)], &expected);
    }

    #[test]
    fn norm_stays_within_tolerance_after_one_hundred_gates() {
        let gates: Vec<Gate> = (0..100)
            .map(|i| match i % 4 {
                0 => Gate::Single(Op::H, i % 7),
                1 => Gate::Single(Op::T, i % 5),
                2 => Gate::Cnot(i % 7, (i + 1) % 7),
                _ => Gate::Single(Op::Y, i % 3),
            })
            .collect();
        let state = simulate(8, &gates).expect("simulation");
        let norm: f64 = state.iter().map(|a| a.re * a.re + a.im * a.im).sum();
        assert!((norm - 1.0).abs() <= 1e-9, "norm {norm}");
    }

    #[test]
    fn a_state_that_is_not_normalized_is_reported_as_a_failure() {
        let state = [Complex::new(0.5, 0.0), Complex::new(0.0, 0.0)];
        assert!(render(1, 0, &state).is_err());
        let state = [Complex::new(f64::NAN, 0.0), Complex::new(0.0, 0.0)];
        assert!(render(1, 0, &state).is_err());
    }
}
