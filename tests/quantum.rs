//! Black-box tests for `horizon-pq quantum`: analytic expected amplitudes,
//! a small dense reference built only here, the output contract, negative
//! cases and resource limits.

use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Output, Stdio};

const USAGE: &str = "\
Usage: horizon-pq quantum --help
       horizon-pq quantum simulate --qubits N [--gate SPEC]...
       horizon-pq quantum bell
";

const BELL: &str = "\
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
";

/// 1/sqrt(2).
const R: f64 = std::f64::consts::FRAC_1_SQRT_2;
/// CLI text against a reference amplitude (12-decimal rounding).
const TOLERANCE: f64 = 2e-12;

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .arg("quantum")
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn stdout_of(args: &[&str]) -> String {
    let output = run(args);
    assert_eq!(output.status.code(), Some(0), "exit code for {args:?}");
    assert!(output.stderr.is_empty(), "stderr for {args:?}");
    String::from_utf8(output.stdout).expect("stdout is UTF-8")
}

fn simulate_args(qubits: usize, gates: &[&str]) -> Vec<String> {
    let mut args = vec![
        "simulate".to_owned(),
        "--qubits".to_owned(),
        qubits.to_string(),
    ];
    for gate in gates {
        args.push("--gate".to_owned());
        args.push((*gate).to_owned());
    }
    args
}

fn simulate(qubits: usize, gates: &[&str]) -> String {
    let args = simulate_args(qubits, gates);
    stdout_of(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

struct Row {
    basis: usize,
    re: f64,
    im: f64,
    probability: f64,
}

fn rows(report: &str) -> Vec<Row> {
    report
        .lines()
        .filter_map(|line| line.strip_prefix("  |"))
        .map(|line| {
            let mut fields = line.split_whitespace();
            let label = fields.next().expect("label").trim_end_matches('>');
            let mut number = || -> f64 {
                fields
                    .next()
                    .expect("field")
                    .parse()
                    .expect("decimal number")
            };
            Row {
                basis: usize::from_str_radix(label, 2).expect("binary label"),
                re: number(),
                im: number(),
                probability: number(),
            }
        })
        .collect()
}

fn value_after(report: &str, prefix: &str) -> f64 {
    report
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no line starting with {prefix:?}"))
        .trim()
        .parse()
        .expect("decimal number")
}

fn close(actual: f64, expected: f64, what: &str) {
    assert!(
        (actual - expected).abs() <= TOLERANCE,
        "{what}: {actual} != {expected}"
    );
}

/// Compares the whole report with a complete amplitude vector: listed rows,
/// unlisted states, probabilities, norm, counts and marginals.
fn assert_state(qubits: usize, gates: &[&str], expected: &[(f64, f64)]) {
    assert_eq!(expected.len(), 1 << qubits);
    let report = simulate(qubits, gates);
    let listed = rows(&report);
    let probability = |&(re, im): &(f64, f64)| re * re + im * im;
    let above: Vec<usize> = (0..expected.len())
        .filter(|&x| probability(&expected[x]) > 1e-12)
        .collect();
    assert_eq!(
        listed.iter().map(|row| row.basis).collect::<Vec<_>>(),
        above,
        "listed basis states for {gates:?}"
    );
    for row in &listed {
        let what = format!("{gates:?} state {}", row.basis);
        close(row.re, expected[row.basis].0, &what);
        close(row.im, expected[row.basis].1, &what);
        close(row.probability, probability(&expected[row.basis]), &what);
    }
    assert!(report.contains(&format!(
        "\nBasis states above threshold: {} of {}\n",
        above.len(),
        expected.len()
    )));
    close(value_after(&report, "Norm: "), 1.0, "norm");
    for q in 0..qubits {
        let marginal: f64 = (0..expected.len())
            .filter(|x| x >> q & 1 == 1)
            .map(|x| probability(&expected[x]))
            .sum();
        close(
            value_after(&report, &format!("  q{q}  ")),
            marginal,
            &format!("{gates:?} marginal q{q}"),
        );
    }
}

const ZERO: (f64, f64) = (0.0, 0.0);
const ONE: (f64, f64) = (1.0, 0.0);

#[test]
fn initial_state_is_all_zero_basis_state() {
    assert_state(1, &[], &[ONE, ZERO]);
    let mut three = [ZERO; 8];
    three[0] = ONE;
    assert_state(3, &[], &three);
}

#[test]
fn identity_leaves_the_state_unchanged() {
    assert_state(1, &["I:0"], &[ONE, ZERO]);
    assert_state(1, &["H:0", "I:0"], &[(R, 0.0), (R, 0.0)]);
}

#[test]
fn x_maps_zero_to_one_and_one_to_zero() {
    assert_state(1, &["X:0"], &[ZERO, ONE]);
    assert_state(1, &["X:0", "X:0"], &[ONE, ZERO]);
}

#[test]
fn hadamard_gives_equal_probabilities_and_is_its_own_inverse() {
    assert_state(1, &["H:0"], &[(R, 0.0), (R, 0.0)]);
    assert_state(1, &["X:0", "H:0"], &[(R, 0.0), (-R, 0.0)]);
    assert_state(1, &["H:0", "H:0"], &[ONE, ZERO]);
}

#[test]
fn y_z_s_t_phases_are_correct() {
    assert_state(1, &["Y:0"], &[ZERO, (0.0, 1.0)]);
    assert_state(1, &["X:0", "Y:0"], &[(0.0, -1.0), ZERO]);
    assert_state(1, &["Z:0"], &[ONE, ZERO]);
    assert_state(1, &["X:0", "Z:0"], &[ZERO, (-1.0, 0.0)]);
    assert_state(1, &["X:0", "S:0"], &[ZERO, (0.0, 1.0)]);
    assert_state(1, &["X:0", "T:0"], &[ZERO, (R, R)]);
    assert_state(1, &["H:0", "S:0"], &[(R, 0.0), (0.0, R)]);
    assert_state(1, &["H:0", "T:0"], &[(R, 0.0), (0.5, 0.5)]);
}

#[test]
fn self_inverse_gates_restore_a_complex_state() {
    let state = [(R, 0.0), (0.5, 0.5)];
    for gate in ["X:0", "Y:0", "Z:0"] {
        assert_state(1, &["H:0", "T:0", gate, gate], &state);
    }
}

#[test]
fn s_squared_is_z_and_t_squared_is_s() {
    let minus = [(R, 0.0), (-R, 0.0)];
    assert_state(1, &["H:0", "Z:0"], &minus);
    assert_state(1, &["H:0", "S:0", "S:0"], &minus);
    let plus_i = [(R, 0.0), (0.0, R)];
    assert_state(1, &["H:0", "S:0"], &plus_i);
    assert_state(1, &["H:0", "T:0", "T:0"], &plus_i);
}

#[test]
fn cnot_flips_the_target_only_when_the_control_is_one() {
    // |00> and |10>: control q0 is 0.
    assert_state(2, &["CNOT:0:1"], &[ONE, ZERO, ZERO, ZERO]);
    assert_state(2, &["X:1", "CNOT:0:1"], &[ZERO, ZERO, ONE, ZERO]);
    // |01> -> |11> and |10> -> |11> in the other direction.
    assert_state(2, &["X:0", "CNOT:0:1"], &[ZERO, ZERO, ZERO, ONE]);
    assert_state(2, &["X:1", "CNOT:1:0"], &[ZERO, ZERO, ZERO, ONE]);
    // Non-adjacent qubits.
    let mut expected = [ZERO; 8];
    expected[0b101] = ONE;
    assert_state(3, &["X:0", "CNOT:0:2"], &expected);
    assert_state(3, &["X:2", "CNOT:2:0"], &expected);
}

#[test]
fn cnot_squared_restores_the_state() {
    let state = [(R, 0.0), (0.5, 0.5), ZERO, ZERO];
    assert_state(2, &["H:0", "T:0", "CNOT:0:1", "CNOT:0:1"], &state);
    assert_state(2, &["H:0", "T:0", "CNOT:1:0", "CNOT:1:0"], &state);
}

#[test]
fn qubit_zero_is_the_rightmost_bit() {
    for (gate, basis) in [("X:0", 0b001), ("X:1", 0b010), ("X:2", 0b100)] {
        let mut expected = [ZERO; 8];
        expected[basis] = ONE;
        assert_state(3, &[gate], &expected);
    }
    assert!(simulate(3, &["X:0"]).contains("\n  |001>  +1.000000000000"));
}

#[test]
fn gate_order_is_observable() {
    assert_state(1, &["H:0", "Z:0"], &[(R, 0.0), (-R, 0.0)]);
    assert_state(1, &["Z:0", "H:0"], &[(R, 0.0), (R, 0.0)]);
    assert_state(1, &["X:0", "H:0"], &[(R, 0.0), (-R, 0.0)]);
    assert_state(1, &["H:0", "X:0"], &[(R, 0.0), (R, 0.0)]);
}

#[test]
fn bell_prints_the_exact_contract_output() {
    assert_eq!(stdout_of(&["bell"]), BELL);
    assert_eq!(simulate(2, &["H:0", "CNOT:0:1"]), BELL);
    assert_state(2, &["H:0", "CNOT:0:1"], &[(R, 0.0), ZERO, ZERO, (R, 0.0)]);
}

#[test]
fn bell_phase_is_visible_in_amplitudes_not_probabilities() {
    let minus = simulate(2, &["H:0", "CNOT:0:1", "Z:0"]);
    let expected = BELL
        .replace("Gate operations: 2", "Gate operations: 3")
        .replace("|11>   +0.707106781187", "|11>   -0.707106781187");
    assert_eq!(minus, expected);
}

#[test]
fn zero_components_never_print_a_negative_sign() {
    // Y H |0> leaves -0.0 components; the text must not contain "-0.000000000000".
    for gates in [&["H:0", "Y:0"][..], &["X:0", "Z:0", "Z:0"], &["Y:0", "Y:0"]] {
        assert!(!simulate(1, gates).contains("-0.000000000000"), "{gates:?}");
    }
}

#[test]
fn listing_is_bounded_to_32_states_while_totals_cover_everything() {
    let report = simulate(6, &["H:0", "H:1", "H:2", "H:3", "H:4", "H:5"]);
    let listed = rows(&report);
    assert_eq!(
        listed.iter().map(|row| row.basis).collect::<Vec<_>>(),
        (0..32).collect::<Vec<_>>()
    );
    assert!(report.contains("\nBasis states above threshold: 64 of 64\n"));
    assert!(report.contains("\nStates shown: 32 (ascending basis index, at most 32)\n"));
    assert!(report.contains("\nShown probability: 0.500000000000\n"));
    assert!(report.contains("\nNorm: 1.000000000000\n"));
    // q5 is 1 only in states that are not listed.
    assert!(report.contains("\n  q5  0.500000000000\n"));
    assert!(report.contains("\n  BASIS     REAL             IMAGINARY        PROBABILITY\n"));
    assert!(report.contains("\n  |000000>  +0.125000000000  +0.000000000000  0.015625000000\n"));
}

#[test]
fn qubits_may_follow_the_gates_and_output_is_deterministic() {
    let reordered = stdout_of(&[
        "simulate", "--gate", "H:0", "--gate", "CNOT:0:1", "--qubits", "2",
    ]);
    assert_eq!(reordered, BELL);
    let gates = ["H:0", "T:0", "CNOT:0:2", "Y:1", "H:2"];
    assert_eq!(simulate(3, &gates), simulate(3, &gates));
}

// ---- Independent reference: dense Kronecker construction ---------------

type C = (f64, f64);
type Matrix = Vec<Vec<C>>;

fn add(a: C, b: C) -> C {
    (a.0 + b.0, a.1 + b.1)
}

fn mul(a: C, b: C) -> C {
    (a.0 * b.0 - a.1 * b.1, a.0 * b.1 + a.1 * b.0)
}

fn two(m: [[C; 2]; 2]) -> Matrix {
    m.iter().map(|row| row.to_vec()).collect()
}

fn gate_matrix(name: &str) -> Matrix {
    let phase = |re, im| two([[ONE, ZERO], [ZERO, (re, im)]]);
    match name {
        "I" => phase(1.0, 0.0),
        "X" => two([[ZERO, ONE], [ONE, ZERO]]),
        "Y" => two([[ZERO, (0.0, -1.0)], [(0.0, 1.0), ZERO]]),
        "Z" => phase(-1.0, 0.0),
        "H" => two([[(R, 0.0), (R, 0.0)], [(R, 0.0), (-R, 0.0)]]),
        "S" => phase(0.0, 1.0),
        "T" => phase(R, R),
        _ => panic!("unknown gate {name}"),
    }
}

fn kron(a: &Matrix, b: &Matrix) -> Matrix {
    let (da, db) = (a.len(), b.len());
    (0..da * db)
        .map(|i| {
            (0..da * db)
                .map(|j| mul(a[i / db][j / db], b[i % db][j % db]))
                .collect()
        })
        .collect()
}

/// Tensor product with the factor of qubit n-1 leftmost; `factor(q)` is the
/// 2x2 matrix acting on qubit q.
fn product(qubits: usize, factor: impl Fn(usize) -> Matrix) -> Matrix {
    (0..qubits)
        .rev()
        .fold(vec![vec![ONE]], |acc, q| kron(&acc, &factor(q)))
}

fn full_matrix(qubits: usize, spec: &str) -> Matrix {
    let parts: Vec<&str> = spec.split(':').collect();
    let index = |i: usize| parts[i].parse::<usize>().expect("qubit index");
    if parts[0] != "CNOT" {
        return product(qubits, |q| {
            gate_matrix(if q == index(1) { parts[0] } else { "I" })
        });
    }
    // |0><0| on the control, plus |1><1| on the control with X on the target.
    let (control, target) = (index(1), index(2));
    let off = product(qubits, |q| {
        if q == control {
            two([[ONE, ZERO], [ZERO, ZERO]])
        } else {
            gate_matrix("I")
        }
    });
    let on = product(qubits, |q| {
        if q == control {
            two([[ZERO, ZERO], [ZERO, ONE]])
        } else {
            gate_matrix(if q == target { "X" } else { "I" })
        }
    });
    off.iter()
        .zip(&on)
        .map(|(a, b)| a.iter().zip(b).map(|(&a, &b)| add(a, b)).collect())
        .collect()
}

fn reference(qubits: usize, gates: &[&str]) -> Vec<C> {
    let mut state = vec![ZERO; 1 << qubits];
    state[0] = ONE;
    for spec in gates {
        state = full_matrix(qubits, spec)
            .iter()
            .map(|row| {
                row.iter()
                    .zip(&state)
                    .fold(ZERO, |sum, (&m, &a)| add(sum, mul(m, a)))
            })
            .collect();
    }
    state
}

#[test]
fn engine_agrees_with_the_dense_reference() {
    let circuits: [(usize, &[&str]); 5] = [
        (
            1,
            &[
                "H:0", "T:0", "H:0", "S:0", "Y:0", "H:0", "Z:0", "X:0", "I:0",
            ],
        ),
        (2, &["H:0", "H:1", "T:1", "CNOT:1:0", "Y:0", "S:1", "H:0"]),
        (
            3,
            &[
                "H:0", "T:0", "H:2", "S:2", "CNOT:0:2", "Y:1", "H:1", "CNOT:2:0", "T:2", "X:0",
                "H:0", "Z:1", "CNOT:1:2",
            ],
        ),
        (
            4,
            &[
                "H:0", "H:1", "H:2", "H:3", "T:0", "S:1", "T:2", "T:2", "CNOT:0:3", "CNOT:3:1",
                "H:3", "Y:2", "CNOT:2:0", "H:0", "T:3", "Z:2", "X:1", "H:2", "CNOT:1:3", "I:2",
            ],
        ),
        (
            4,
            &[
                "X:0", "H:3", "T:3", "CNOT:3:0", "H:1", "CNOT:1:2", "Y:3", "H:3",
            ],
        ),
    ];
    for (qubits, gates) in circuits {
        assert_state(qubits, gates, &reference(qubits, gates));
    }
}

// ---- Resource limits ---------------------------------------------------

#[test]
fn twenty_qubits_and_one_hundred_gates_are_accepted() {
    let gates: Vec<String> = (0..100).map(|i| format!("H:{}", i % 20)).collect();
    let gates: Vec<&str> = gates.iter().map(String::as_str).collect();
    let report = simulate(20, &gates);
    // Five Hadamards on every qubit: the uniform superposition.
    assert!(report.contains("\nGate operations: 100\n"));
    assert!(report.contains("\nBasis states above threshold: 1048576 of 1048576\n"));
    assert!(report.contains("\nNorm: 1.000000000000\n"));
    assert!(report.contains("\n  BASIS                   REAL "));
    assert!(report.contains("\n  q19  0.500000000000\n"));
    assert_eq!(rows(&report).len(), 32);
    assert!(report.len() < 8192, "output is bounded");
}

fn assert_usage_error<S: AsRef<OsStr>>(args: &[S], first_line: &str) {
    let output = run(args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "exit code; stderr: {stderr}");
    assert!(output.stdout.is_empty(), "stdout must be empty");
    assert_eq!(stderr, format!("{first_line}\n{USAGE}"));
}

#[test]
fn twenty_one_qubits_and_one_hundred_and_one_gates_are_rejected() {
    assert_usage_error(
        &simulate_args(21, &[]),
        "error: invalid number of qubits '21'",
    );
    assert_usage_error(
        &simulate_args(1, &["X:0"; 101]),
        "error: too many gate operations, at most 100",
    );
}

// ---- Negative cases ----------------------------------------------------

#[test]
fn invalid_qubit_counts_are_rejected() {
    for value in [
        "0",
        "21",
        "",
        "+2",
        "-1",
        " 2",
        "2 ",
        "2.0",
        "0x2",
        "two",
        "\u{0662}",
        "4294967297",
        "18446744073709551617",
        "99999999999999999999999999",
    ] {
        let output = run(&["simulate", "--qubits", value]);
        assert_eq!(output.status.code(), Some(2), "{value:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .starts_with("error: invalid number of qubits '"),
            "{value:?}"
        );
    }
}

#[test]
fn invalid_gate_specifications_are_rejected() {
    for spec in [
        "",
        "H",
        "H:",
        ":0",
        "h:0",
        "cnot:0:1",
        "Q:0",
        "HH:0",
        "H:0:1",
        "H:0:",
        "H: 0",
        "H:+0",
        "H:-1",
        "H:0x0",
        "CNOT",
        "CNOT:0",
        "CNOT:0:",
        "CNOT::1",
        "CNOT:0:1:2",
        "CNOT:0:x",
        "H:4294967296",
        "H:99999999999999999999",
    ] {
        assert_usage_error(
            &simulate_args(2, &[spec]),
            &format!("error: invalid gate '{spec}'"),
        );
    }
}

#[test]
fn out_of_range_and_equal_cnot_indices_are_rejected() {
    for spec in ["H:2", "X:20", "CNOT:0:2", "CNOT:2:0", "H:4294967295"] {
        assert_usage_error(
            &simulate_args(2, &[spec]),
            &format!("error: qubit index out of range in gate '{spec}'"),
        );
    }
    assert_usage_error(
        &simulate_args(2, &["CNOT:1:1"]),
        "error: control and target must differ in gate 'CNOT:1:1'",
    );
}

#[test]
fn argument_shape_errors_are_rejected() {
    let cases: [(&[&str], &str); 12] = [
        (&[], "error: missing quantum command"),
        (
            &["measure"],
            "error: unrecognized quantum command 'measure'",
        ),
        (&["--help", "x"], "error: unexpected argument 'x'"),
        (
            &["bell", "--qubits"],
            "error: unexpected argument '--qubits'",
        ),
        (&["simulate"], "error: missing required option '--qubits'"),
        (
            &["simulate", "--gate", "H:0"],
            "error: missing required option '--qubits'",
        ),
        (
            &["simulate", "--qubits"],
            "error: missing value for '--qubits'",
        ),
        (
            &["simulate", "--qubits", "1", "--gate"],
            "error: missing value for '--gate'",
        ),
        (
            &["simulate", "--qubits", "1", "--qubits", "1"],
            "error: duplicate option '--qubits'",
        ),
        (
            &["simulate", "--qubits=2"],
            "error: unrecognized option '--qubits=2'",
        ),
        (
            &["simulate", "--qubits", "1", "H:0"],
            "error: unexpected argument 'H:0'",
        ),
        // Only the first problem is reported.
        (
            &["simulate", "--bogus", "--qubits", "0"],
            "error: unrecognized option '--bogus'",
        ),
    ];
    for (args, first_line) in cases {
        assert_usage_error(args, first_line);
    }
}

#[test]
fn hostile_and_non_utf8_arguments_are_escaped_without_panic() {
    assert_usage_error(
        &["simulate", "--qubits", "1", "--gate", "H:\u{1b}[31m\n"],
        "error: invalid gate 'H:\\u{1b}[31m\\u{a}'",
    );
    let bad = OsStr::from_bytes(b"H:\xff");
    assert_usage_error(
        &[
            OsStr::new("simulate"),
            OsStr::new("--qubits"),
            OsStr::new("1"),
            OsStr::new("--gate"),
            bad,
        ],
        "error: invalid gate 'H:\\xff'",
    );
    assert_usage_error(&[bad], "error: unrecognized quantum command 'H:\\xff'");
}

#[test]
fn help_describes_the_contract() {
    let help = stdout_of(&["--help"]);
    assert!(help.contains(USAGE), "{help}");
    for needle in [
        "not quantum hardware",
        "I, X, Y, Z, H, S, T",
        "CNOT:<control>:<target>",
        "1 to 20",
        "at most 100",
        "Exit status:",
        "docs/QUANTUM.md",
    ] {
        assert!(help.contains(needle), "missing {needle:?} in {help}");
    }
}

#[test]
fn stdout_write_failure_exits_1_without_panic() {
    for args in [&["bell"][..], &["--help"]] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .arg("quantum")
            .args(args)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    }
}

#[test]
fn help_says_the_report_lists_amplitudes_and_probabilities() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(["quantum", "--help"])
        .output()
        .expect("run");
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(
        help.contains(
            "The report lists at most 32 basis states with their complex amplitudes and\n\
             probabilities, not measurements.\n"
        ),
        "{help}"
    );
}
