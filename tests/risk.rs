//! Integration tests for `horizon-pq risk`, run against the compiled binary.
//!
//! Expected outputs are literals taken from the frozen HPQ-S03 spec. Every
//! directory fixture is synthetic, created under `CARGO_TARGET_TMPDIR` with
//! a unique name and removed afterwards (permissions are restored first).

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};

const RISK_USAGE: &str = "\
Usage: horizon-pq risk assess <ALGORITHM> <SCENARIO>
       horizon-pq risk scan <DIRECTORY> <SCENARIO>
       horizon-pq risk --help
";

const RISK_HELP: &str = "\
Assess harvest-now-decrypt-later (HNDL) migration-planning indicators for an
operator-declared scenario. Offline and informational: not a prediction,
risk score, exploitability finding or compliance judgment.

Usage: horizon-pq risk assess <ALGORITHM> <SCENARIO>
       horizon-pq risk scan <DIRECTORY> <SCENARIO>
       horizon-pq risk --help

SCENARIO (all required, each exactly once, whole years):
  --confidentiality-years <0-100>  Remaining confidentiality lifetime (X)
  --migration-years <0-100>        Estimated migration duration (Y)
  --horizon-years <1-100>          Hypothetical quantum-threat horizon (Z)
  --exposure <possible|not-identified|unknown>
  --usage <confidentiality|signature|unknown>

Exit status:
  0  Assessment complete, whatever the outcome
  1  Directory scan incomplete, directory unreadable, or output write failure
  2  Usage error, invalid or missing option, unknown algorithm, invalid DIRECTORY
";

const ROOT_HELP: &str = "\
horizon-pq 0.1.0
Post-quantum security engineering toolkit (experimental, pre-alpha)

Usage: horizon-pq [--help | --version]
       horizon-pq registry <COMMAND>
       horizon-pq scan <DIRECTORY>
       horizon-pq risk <COMMAND>
       horizon-pq migrate <COMMAND>
       horizon-pq policy <COMMAND>
       horizon-pq radar <COMMAND>
       horizon-pq lab <COMMAND>
       horizon-pq kem --help
       horizon-pq kem keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq kem encaps --public-key <FILE> --out-dir <DIRECTORY>
       horizon-pq kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>
       horizon-pq sig --help
       horizon-pq sig keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq sig verify --public-key <FILE> --input <FILE> --signature <FILE>
       horizon-pq secure --help
       horizon-pq secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq proof --help
       horizon-pq proof create <DIRECTORY> --policy <PROFILE> --usage <USAGE> --out-dir <DIRECTORY> [--confidentiality-years <N> --migration-years <N> --horizon-years <N> --exposure <EXPOSURE>]
       horizon-pq proof sign <BUNDLE> --private-key <FILE> --out-dir <DIRECTORY>
       horizon-pq proof verify <BUNDLE> --public-key <FILE>
       horizon-pq ci --help
       horizon-pq ci gate <DIRECTORY> --policy <PROFILE> --usage <USAGE> --mode <MODE> [--fail-on <OUTCOME>]...
       horizon-pq quantum <COMMAND>
       horizon-pq entropy <COMMAND>
       horizon-pq resilience <COMMAND>

Commands:
  registry   Query the built-in cryptographic algorithm registry
  scan       Find textual algorithm references in local source files
  risk       Assess HNDL migration-planning indicators for a scenario
  migrate    Explain post-quantum migration guidance for algorithms
  policy     Evaluate algorithms against HORIZON-PQ experimental internal policies
  radar      Observe the TLS 1.3 key agreement negotiated with one endpoint
  lab        Compare TLS 1.3 key agreement experiments on local loopback
  kem        Run experimental ML-KEM key operations through OpenSSL
  sig        Run experimental ML-DSA signing and verification through OpenSSL
  secure     Encrypt and decrypt files with CMS AuthEnvelopedData and ML-KEM through OpenSSL
  proof      Create, sign and verify offline migration evidence bundles through OpenSSL
  ci         Gate a pipeline on policy outcomes through exit statuses
  quantum    Simulate small quantum circuits classically (experimental)
  entropy    Observe statistics of binary samples (experimental, no certification)
  resilience Check expected rejections of the cryptographic commands (experimental)

Options:
  --help     Print help and exit
  --version  Print version and exit
";

const LIMITATIONS: &str = "\
Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
";

/// The spec's `risk assess` example, verbatim.
const RSA_R7_REPORT: &str = "\
HORIZON-PQ HNDL risk assessment
Mode: offline informational assessment of an operator-declared scenario

Algorithm: RSA
Quantum class: quantum-vulnerable
Registry purposes: public-key-encryption, digital-signature
Relevant purpose: public-key-encryption
Evidence: operator-declared

Scenario (operator-declared assumptions, whole years):
  Confidentiality lifetime (X): 15
  Migration duration (Y): 3
  Quantum-threat horizon (Z): 12 (hypothetical, not a prediction)
  Exposure: possible
  Usage: confidentiality

Planning window (X + Y): 18
Planning gap (X + Y - Z): 6 (positive planning gap)

Outcome: PRIORITY_REVIEW
Rule: R7
Rationale:
  Under the supplied scenario X + Y exceeds Z: data protected today could
  still need confidentiality after the assumed threat horizon, before
  migration completes. Migration planning deserves attention.

Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
";

const R1_TEXT: &str = "\
The declared usage is digital signature. HNDL concerns data captured today
and decrypted later; signatures are not vulnerable to HNDL attacks (NIST IR
8547, Sec. 3). Signature migration may still be needed and is not assessed.
";
const R2_TEXT: &str = "\
The registry lists no confidentiality-related purpose for this algorithm,
so the HNDL confidentiality model does not apply to it. This is not a
statement that the algorithm or any system using it is secure.
";
const R3_MARGIN_TEXT: &str = "\
The registry does not classify this algorithm as quantum-vulnerable. This
describes the algorithm only, not the protocol, key establishment,
implementation or system using it: data encrypted under a key established
with a quantum-vulnerable scheme remains exposed to HNDL.
";
const R4_TEXT: &str = "\
The algorithm is quantum-vulnerable and has a confidentiality-related
purpose, but the declared usage is unknown. A multi-purpose or family
algorithm is not assumed to protect confidentiality. Declare the usage.
";
const R5_TEXT: &str = "\
Capture exposure is unknown. Unknown exposure is not treated as low risk.
The planning figures apply if capture of protected data is possible.
";
const R6_TEXT: &str = "\
The operator has not identified a capture exposure. This is not proof that
capture is impossible. The planning figures apply if capture is possible.
";
const R7_PRIORITY_TEXT: &str = "\
Under the supplied scenario X + Y exceeds Z: data protected today could
still need confidentiality after the assumed threat horizon, before
migration completes. Migration planning deserves attention.
";
const R7_NO_MARGIN_TEXT: &str = "\
Under the supplied scenario X + Y equals Z: no planning margin remains.
Any longer lifetime or migration, or shorter horizon, creates a gap.
";
const R7_MARGIN_TEXT: &str = "\
Under the supplied scenario X + Y is below Z. The margin holds only for
the supplied hypothetical horizon; it does not prove security.
";

const NOT_APPLICABLE: &str = "not applicable";

/// The spec's normative scenario: X15 Y3 Z12, exposure possible, usage
/// confidentiality.
const NORMATIVE: [&str; 10] = [
    "--confidentiality-years",
    "15",
    "--migration-years",
    "3",
    "--horizon-years",
    "12",
    "--exposure",
    "possible",
    "--usage",
    "confidentiality",
];

const SCAN_WARNINGS: &str = "\
Warnings:
  One shared hypothetical scenario was applied to every finding; it is not
  verified per-file or per-data-flow context. Findings are textual matches
  only, not confirmed cryptographic use: each outcome holds only if the
  match reflects real use under the declared scenario.
";

const NORMATIVE_SCENARIO_BLOCK: &str = "\
Scenario (operator-declared assumptions, whole years, shared by all findings):
  Confidentiality lifetime (X): 15
  Migration duration (Y): 3
  Quantum-threat horizon (Z): 12 (hypothetical, not a prediction)
  Exposure: possible
  Usage: confidentiality
  Planning window (X + Y): 18
  Planning gap (X + Y - Z): 6 (positive planning gap)
";

const NO_SKIPS: &str = "0 (hidden 0, symbolic link 0, excluded directory 0, unsupported extension 0, special file 0, oversized 0)";

const ROW_HEADER: &str =
    "  OUTCOME                                    RULE  ALGORITHM    LOCATION\n";

fn scenario(x: &str, y: &str, z: &str, exposure: &str, usage: &str) -> Vec<String> {
    [
        "--confidentiality-years",
        x,
        "--migration-years",
        y,
        "--horizon-years",
        z,
        "--exposure",
        exposure,
        "--usage",
        usage,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn risk<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .arg("risk")
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn assess(id: &str, scenario: &[String]) -> Output {
    let mut args = vec!["assess".to_owned(), id.to_owned()];
    args.extend_from_slice(scenario);
    risk(&args)
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

fn assert_success(output: &Output, expected_stdout: &str) {
    assert_eq!(stdout(output), expected_stdout);
    assert_eq!(stderr(output), "");
    assert_eq!(output.status.code(), Some(0), "exit code");
}

/// Asserts empty stdout, the exact stderr and the exit code.
fn assert_error(output: &Output, expected_stderr: &str, code: i32) {
    assert_eq!(stderr(output), expected_stderr);
    assert!(output.stdout.is_empty(), "stdout must be empty");
    assert_eq!(output.status.code(), Some(code), "exit code");
}

fn assert_risk_usage_error(output: &Output, expected_first_line: &str) {
    assert_error(output, &format!("{expected_first_line}\n{RISK_USAGE}"), 2);
}

fn unknown_algorithm(rendered: &str) -> String {
    format!(
        "error: unknown algorithm '{rendered}'\n\
         Run 'horizon-pq registry list' to see supported identifiers.\n"
    )
}

fn indent(text: &str) -> String {
    text.lines().map(|line| format!("  {line}\n")).collect()
}

/// Fields of one `risk assess` report, as literal strings from the spec.
struct Expected<'a> {
    algorithm: &'a str,
    quantum: &'a str,
    purposes: &'a str,
    relevant: &'a str,
    x: &'a str,
    y: &'a str,
    z: &'a str,
    exposure: &'a str,
    usage: &'a str,
    window: &'a str,
    gap: &'a str,
    outcome: &'a str,
    rule: &'a str,
    rationale: &'a str,
}

/// Lays out the spec's `risk assess` report around the given fields.
fn assess_report(e: &Expected) -> String {
    format!(
        "HORIZON-PQ HNDL risk assessment\n\
         Mode: offline informational assessment of an operator-declared scenario\n\
         \n\
         Algorithm: {}\n\
         Quantum class: {}\n\
         Registry purposes: {}\n\
         Relevant purpose: {}\n\
         Evidence: operator-declared\n\
         \n\
         Scenario (operator-declared assumptions, whole years):\n\
         \x20 Confidentiality lifetime (X): {}\n\
         \x20 Migration duration (Y): {}\n\
         \x20 Quantum-threat horizon (Z): {} (hypothetical, not a prediction)\n\
         \x20 Exposure: {}\n\
         \x20 Usage: {}\n\
         \n\
         Planning window (X + Y): {}\n\
         Planning gap (X + Y - Z): {}\n\
         \n\
         Outcome: {}\n\
         Rule: {}\n\
         Rationale:\n\
         {}\n\
         {LIMITATIONS}",
        e.algorithm,
        e.quantum,
        e.purposes,
        e.relevant,
        e.x,
        e.y,
        e.z,
        e.exposure,
        e.usage,
        e.window,
        e.gap,
        e.outcome,
        e.rule,
        indent(e.rationale),
    )
}

/// The normative scenario with the given algorithm fields; callers
/// override what differs.
fn normative<'a>(algorithm: &'a str, quantum: &'a str, purposes: &'a str) -> Expected<'a> {
    Expected {
        algorithm,
        quantum,
        purposes,
        relevant: "none",
        x: "15",
        y: "3",
        z: "12",
        exposure: "possible",
        usage: "confidentiality",
        window: NOT_APPLICABLE,
        gap: NOT_APPLICABLE,
        outcome: "",
        rule: "",
        rationale: "",
    }
}

fn normative_args() -> Vec<String> {
    NORMATIVE.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------- help

#[test]
fn risk_help_is_exact() {
    assert_success(&risk(&["--help"]), RISK_HELP);
}

#[test]
fn root_help_lists_risk_command() {
    assert_success(&run(&["--help"]), ROOT_HELP);
    assert_success(&run::<&str>(&[]), ROOT_HELP);
}

// ---------------------------------------------------------------- assess

#[test]
fn assess_rsa_spec_example_is_byte_exact() {
    assert_success(&assess("RSA", &normative_args()), RSA_R7_REPORT);
}

#[test]
fn assess_rsa_report_matches_layout_helper() {
    // Guards the helper used by the other report tests.
    let expected = Expected {
        relevant: "public-key-encryption",
        window: "18",
        gap: "6 (positive planning gap)",
        outcome: "PRIORITY_REVIEW",
        rule: "R7",
        rationale: R7_PRIORITY_TEXT,
        ..normative(
            "RSA",
            "quantum-vulnerable",
            "public-key-encryption, digital-signature",
        )
    };
    assert_eq!(assess_report(&expected), RSA_R7_REPORT);
}

#[test]
fn assess_id_is_ascii_case_insensitive() {
    for id in ["rsa", "Rsa", "rSA"] {
        assert_success(&assess(id, &normative_args()), RSA_R7_REPORT);
    }
}

#[test]
fn assess_x25519_key_agreement_r7() {
    let expected = Expected {
        relevant: "key-agreement",
        window: "18",
        gap: "6 (positive planning gap)",
        outcome: "PRIORITY_REVIEW",
        rule: "R7",
        rationale: R7_PRIORITY_TEXT,
        ..normative("X25519", "quantum-vulnerable", "key-agreement")
    };
    assert_success(
        &assess("X25519", &normative_args()),
        &assess_report(&expected),
    );
}

#[test]
fn assess_aes_256_r3() {
    let expected = Expected {
        relevant: "symmetric-block-encryption",
        outcome: "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE",
        rule: "R3",
        rationale: R3_MARGIN_TEXT,
        ..normative("AES-256", "quantum-margin", "symmetric-block-encryption")
    };
    assert_success(
        &assess("AES-256", &normative_args()),
        &assess_report(&expected),
    );
}

#[test]
fn assess_sha_256_r2() {
    let expected = Expected {
        outcome: "OUTSIDE_HNDL_SCOPE",
        rule: "R2",
        rationale: R2_TEXT,
        ..normative("SHA-256", "quantum-margin", "hashing")
    };
    assert_success(
        &assess("SHA-256", &normative_args()),
        &assess_report(&expected),
    );
}

#[test]
fn assess_ml_kem_768_r3() {
    let expected = Expected {
        relevant: "key-encapsulation",
        outcome: "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE",
        rule: "R3",
        rationale: R3_MARGIN_TEXT,
        ..normative("ML-KEM-768", "post-quantum-design", "key-encapsulation")
    };
    assert_success(
        &assess("ML-KEM-768", &normative_args()),
        &assess_report(&expected),
    );
}

#[test]
fn assess_ml_dsa_65_r2() {
    let expected = Expected {
        outcome: "OUTSIDE_HNDL_SCOPE",
        rule: "R2",
        rationale: R2_TEXT,
        ..normative("ML-DSA-65", "post-quantum-design", "digital-signature")
    };
    assert_success(
        &assess("ML-DSA-65", &normative_args()),
        &assess_report(&expected),
    );
}

#[test]
fn assess_ed25519_with_confidentiality_usage_is_r2() {
    let expected = Expected {
        outcome: "OUTSIDE_HNDL_SCOPE",
        rule: "R2",
        rationale: R2_TEXT,
        ..normative("Ed25519", "quantum-vulnerable", "digital-signature")
    };
    assert_success(
        &assess("Ed25519", &normative_args()),
        &assess_report(&expected),
    );
}

#[test]
fn assess_rsa_signature_usage_is_r1() {
    let expected = Expected {
        relevant: "public-key-encryption",
        usage: "signature",
        outcome: "OUTSIDE_HNDL_SCOPE",
        rule: "R1",
        rationale: R1_TEXT,
        ..normative(
            "RSA",
            "quantum-vulnerable",
            "public-key-encryption, digital-signature",
        )
    };
    assert_success(
        &assess("RSA", &scenario("15", "3", "12", "possible", "signature")),
        &assess_report(&expected),
    );
}

#[test]
fn assess_rsa_unknown_usage_is_r4() {
    let expected = Expected {
        relevant: "public-key-encryption",
        usage: "unknown",
        outcome: "INSUFFICIENT_CONTEXT",
        rule: "R4",
        rationale: R4_TEXT,
        ..normative(
            "RSA",
            "quantum-vulnerable",
            "public-key-encryption, digital-signature",
        )
    };
    assert_success(
        &assess("RSA", &scenario("15", "3", "12", "possible", "unknown")),
        &assess_report(&expected),
    );
}

#[test]
fn assess_x25519_unknown_exposure_is_r5() {
    let expected = Expected {
        relevant: "key-agreement",
        exposure: "unknown",
        window: "18",
        gap: "6 (positive planning gap)",
        outcome: "INSUFFICIENT_CONTEXT",
        rule: "R5",
        rationale: R5_TEXT,
        ..normative("X25519", "quantum-vulnerable", "key-agreement")
    };
    assert_success(
        &assess(
            "X25519",
            &scenario("15", "3", "12", "unknown", "confidentiality"),
        ),
        &assess_report(&expected),
    );
}

#[test]
fn assess_rsa_not_identified_exposure_is_r6() {
    let expected = Expected {
        relevant: "public-key-encryption",
        exposure: "not-identified",
        window: "18",
        gap: "6 (positive planning gap)",
        outcome: "EXPOSURE_NOT_IDENTIFIED",
        rule: "R6",
        rationale: R6_TEXT,
        ..normative(
            "RSA",
            "quantum-vulnerable",
            "public-key-encryption, digital-signature",
        )
    };
    assert_success(
        &assess(
            "RSA",
            &scenario("15", "3", "12", "not-identified", "confidentiality"),
        ),
        &assess_report(&expected),
    );
}

#[test]
fn assess_no_margin() {
    let expected = Expected {
        relevant: "key-agreement",
        y: "0",
        z: "15",
        window: "15",
        gap: "0 (zero planning margin)",
        outcome: "NO_MARGIN",
        rule: "R7",
        rationale: R7_NO_MARGIN_TEXT,
        ..normative("ECDH", "quantum-vulnerable", "key-agreement")
    };
    assert_success(
        &assess(
            "ECDH",
            &scenario("15", "0", "15", "possible", "confidentiality"),
        ),
        &assess_report(&expected),
    );
}

#[test]
fn assess_scenario_margin_with_negative_gap() {
    let expected = Expected {
        relevant: "public-key-encryption",
        x: "0",
        y: "0",
        z: "100",
        window: "0",
        gap: "-100 (positive remaining margin)",
        outcome: "SCENARIO_MARGIN",
        rule: "R7",
        rationale: R7_MARGIN_TEXT,
        ..normative(
            "RSA",
            "quantum-vulnerable",
            "public-key-encryption, digital-signature",
        )
    };
    assert_success(
        &assess(
            "RSA",
            &scenario("0", "0", "100", "possible", "confidentiality"),
        ),
        &assess_report(&expected),
    );
}

#[test]
fn assess_leading_zeros_and_maximum_gap() {
    let expected = Expected {
        relevant: "public-key-encryption",
        x: "100",
        y: "100",
        z: "1",
        window: "200",
        gap: "199 (positive planning gap)",
        outcome: "PRIORITY_REVIEW",
        rule: "R7",
        rationale: R7_PRIORITY_TEXT,
        ..normative(
            "RSA",
            "quantum-vulnerable",
            "public-key-encryption, digital-signature",
        )
    };
    assert_success(
        &assess(
            "RSA",
            &scenario("100", "100", "001", "possible", "confidentiality"),
        ),
        &assess_report(&expected),
    );
}

#[test]
fn assess_options_in_any_order() {
    let args = [
        "assess",
        "RSA",
        "--usage",
        "confidentiality",
        "--horizon-years",
        "12",
        "--exposure",
        "possible",
        "--migration-years",
        "003",
        "--confidentiality-years",
        "15",
    ];
    assert_success(&risk(&args), RSA_R7_REPORT);
}

// ---------------------------------------------------------------- errors

#[test]
fn missing_risk_command() {
    assert_risk_usage_error(&risk::<&str>(&[]), "error: missing risk command");
}

#[test]
fn help_with_extra_argument_rejected() {
    assert_risk_usage_error(
        &risk(&["--help", "assess"]),
        "error: unexpected argument 'assess'",
    );
    assert_risk_usage_error(
        &risk(&[OsStr::new("--help"), OsStr::from_bytes(b"\xff\x1b")]),
        "error: unexpected argument '\\xff\\u{1b}'",
    );
}

#[test]
fn unrecognized_risk_command() {
    for command in ["ASSESS", "Scan", "list", "-h", "--version", ""] {
        assert_risk_usage_error(
            &risk(&[command]),
            &format!("error: unrecognized risk command '{command}'"),
        );
    }
    assert_risk_usage_error(
        &risk(&[OsStr::from_bytes(b"as\rsess\xfe")]),
        "error: unrecognized risk command 'as\\u{d}sess\\xfe'",
    );
}

#[test]
fn missing_positional_argument() {
    assert_risk_usage_error(&risk(&["assess"]), "error: missing algorithm identifier");
    assert_risk_usage_error(&risk(&["scan"]), "error: missing directory argument");
}

#[test]
fn option_in_positional_place_rejected() {
    for command in ["assess", "scan"] {
        for option in ["--usage", "--help", "-", "--", "-x"] {
            assert_risk_usage_error(
                &risk(&[command, option, "confidentiality"]),
                &format!("error: unrecognized option '{option}'"),
            );
        }
        assert_risk_usage_error(
            &risk(&[OsStr::new(command), OsStr::from_bytes(b"-\x1b[2J\xfe")]),
            "error: unrecognized option '-\\u{1b}[2J\\xfe'",
        );
    }
}

#[test]
fn missing_required_option_in_table_order() {
    let names = [
        "--confidentiality-years",
        "--migration-years",
        "--horizon-years",
        "--exposure",
        "--usage",
    ];
    for command in [["assess", "RSA"], ["scan", "."]] {
        assert_risk_usage_error(
            &risk(&command),
            "error: missing required option '--confidentiality-years'",
        );
        for (index, name) in names.iter().enumerate() {
            // Drop option `index` (name and value) from the normative scenario.
            let mut args: Vec<&str> = command.to_vec();
            for (pair, chunk) in NORMATIVE.chunks(2).enumerate() {
                if pair != index {
                    args.extend_from_slice(chunk);
                }
            }
            assert_risk_usage_error(
                &risk(&args),
                &format!("error: missing required option '{name}'"),
            );
        }
        let mut args: Vec<&str> = command.to_vec();
        args.extend_from_slice(&NORMATIVE[..6]);
        assert_risk_usage_error(&risk(&args), "error: missing required option '--exposure'");
    }
}

#[test]
fn missing_option_value() {
    for name in NORMATIVE.iter().step_by(2) {
        let mut args = vec!["assess", "RSA"];
        args.push(name);
        assert_risk_usage_error(&risk(&args), &format!("error: missing value for '{name}'"));
    }
    let mut args = vec!["scan", "."];
    args.extend_from_slice(&NORMATIVE[..9]);
    assert_risk_usage_error(&risk(&args), "error: missing value for '--usage'");
}

#[test]
fn duplicate_option_rejected_before_value_validation() {
    for command in [["assess", "RSA"], ["scan", "."]] {
        for name in NORMATIVE.iter().step_by(2) {
            let mut args: Vec<&str> = command.to_vec();
            args.extend_from_slice(&NORMATIVE);
            args.push(name);
            args.push("bogus");
            assert_risk_usage_error(&risk(&args), &format!("error: duplicate option '{name}'"));
        }
    }
    assert_risk_usage_error(
        &risk(&["assess", "RSA", "--usage", "signature", "--usage"]),
        "error: duplicate option '--usage'",
    );
}

#[test]
fn unknown_options_rejected() {
    for option in [
        "--usage=confidentiality",
        "--confidentiality-years=15",
        "--help",
        "--version",
        "-h",
        "--bogus",
        "--Usage",
        "-",
        "--",
    ] {
        let mut args = vec!["assess", "RSA"];
        args.push(option);
        args.extend_from_slice(&NORMATIVE);
        assert_risk_usage_error(
            &risk(&args),
            &format!("error: unrecognized option '{option}'"),
        );
    }
    assert_risk_usage_error(
        &risk(&[
            OsStr::new("scan"),
            OsStr::new("."),
            OsStr::from_bytes(b"--\xff\x1b"),
        ]),
        "error: unrecognized option '--\\xff\\u{1b}'",
    );
}

#[test]
fn extra_positional_rejected() {
    let mut args = vec!["assess", "RSA", "extra"];
    args.extend_from_slice(&NORMATIVE);
    assert_risk_usage_error(&risk(&args), "error: unexpected argument 'extra'");
    let mut args = vec!["scan", ".", "other"];
    args.extend_from_slice(&NORMATIVE);
    assert_risk_usage_error(&risk(&args), "error: unexpected argument 'other'");
    let mut args = vec!["assess", "RSA"];
    args.extend_from_slice(&NORMATIVE);
    args.push("ECDH");
    assert_risk_usage_error(&risk(&args), "error: unexpected argument 'ECDH'");
    // First error wins: the stray argument precedes the unknown option.
    assert_risk_usage_error(
        &risk(&["assess", "RSA", "x\ty", "--bogus"]),
        "error: unexpected argument 'x\\u{9}y'",
    );
}

#[test]
fn invalid_integer_values_rejected() {
    let invalid = [
        "-1",
        "+1",
        "1.5",
        "101",
        "1000",
        "99999999999999999999",
        "",
        "0x1",
        " 1",
        "1 ",
        "1e2",
        "0007",
        "--usage",
    ];
    for (index, (name, lo)) in [
        ("--confidentiality-years", 0),
        ("--migration-years", 0),
        ("--horizon-years", 1),
    ]
    .into_iter()
    .enumerate()
    {
        for value in invalid {
            let mut args: Vec<&str> = vec!["assess", "RSA"];
            args.extend_from_slice(&NORMATIVE[..index * 2]);
            args.push(name);
            args.push(value);
            assert_risk_usage_error(
                &risk(&args),
                &format!(
                    "error: invalid value '{value}' for '{name}': expected an integer from {lo} to 100"
                ),
            );
        }
    }
    assert_risk_usage_error(
        &risk(&["scan", ".", "--horizon-years", "0"]),
        "error: invalid value '0' for '--horizon-years': expected an integer from 1 to 100",
    );
    assert_risk_usage_error(
        &risk(&["assess", "RSA", "--horizon-years", "000"]),
        "error: invalid value '000' for '--horizon-years': expected an integer from 1 to 100",
    );
    assert_risk_usage_error(
        &risk(&[
            OsStr::new("assess"),
            OsStr::new("RSA"),
            OsStr::new("--migration-years"),
            OsStr::from_bytes(b"1\xff"),
        ]),
        "error: invalid value '1\\xff' for '--migration-years': expected an integer from 0 to 100",
    );
    assert_risk_usage_error(
        &risk(&["assess", "RSA", "--migration-years", "\u{661}"]),
        "error: invalid value '\\u{661}' for '--migration-years': expected an integer from 0 to 100",
    );
}

#[test]
fn invalid_enum_values_rejected() {
    for value in [
        "Possible",
        "POSSIBLE",
        "not_identified",
        "none",
        "",
        " possible",
    ] {
        assert_risk_usage_error(
            &risk(&["assess", "RSA", "--exposure", value]),
            &format!(
                "error: invalid value '{value}' for '--exposure': expected possible, not-identified or unknown"
            ),
        );
    }
    for value in ["Confidentiality", "sign", "signatures", "", "unknown\n"] {
        let shown = value.replace('\n', "\\u{a}");
        assert_risk_usage_error(
            &risk(&["scan", ".", "--usage", value]),
            &format!(
                "error: invalid value '{shown}' for '--usage': expected confidentiality, signature or unknown"
            ),
        );
    }
    assert_risk_usage_error(
        &risk(&[
            OsStr::new("assess"),
            OsStr::new("RSA"),
            OsStr::new("--usage"),
            OsStr::from_bytes(b"\xe2\x80\xaeunknown\\"),
        ]),
        "error: invalid value '\\u{202e}unknown\\\\' for '--usage': expected confidentiality, signature or unknown",
    );
}

#[test]
fn unknown_algorithm_exit_2_without_usage() {
    for id in ["NOPE", "ML-KEM", "SHA-1", "", "RSA "] {
        assert_error(&assess(id, &normative_args()), &unknown_algorithm(id), 2);
    }
    for (raw, shown) in [
        (&b"\xff"[..], "\\xff"),
        (b"RSA\x1b[2J", "RSA\\u{1b}[2J"),
        (b"R\rSA", "R\\u{d}SA"),
        ("\u{202e}ASR".as_bytes(), "\\u{202e}ASR"),
        ("\u{FF32}SA".as_bytes(), "\\u{ff32}SA"),
        (b"a\\b", "a\\\\b"),
    ] {
        let mut args = vec![OsStr::new("assess"), OsStr::from_bytes(raw)];
        args.extend(NORMATIVE.iter().map(OsStr::new));
        assert_error(&risk(&args), &unknown_algorithm(shown), 2);
    }
}

#[test]
fn options_are_validated_before_algorithm_lookup() {
    assert_risk_usage_error(
        &risk(&["assess", "NOPE"]),
        "error: missing required option '--confidentiality-years'",
    );
}

#[test]
fn stdout_write_failure_exits_1_without_panic() {
    let fixture = Fixture::new("devfull");
    fixture.file("a.rs", b"RSA\n");
    let mut assess_args = vec!["assess", "RSA"];
    assess_args.extend_from_slice(&NORMATIVE);
    let mut scan_args = vec!["scan", "."];
    scan_args.extend_from_slice(&NORMATIVE);
    for args in [&assess_args[..], &scan_args[..], &["--help"][..]] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .arg("risk")
            .args(args)
            .current_dir(&fixture.root)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        assert!(!stderr.contains("panicked"), "args {args:?}: {stderr}");
    }
}

// ---------------------------------------------------------------- scan

/// A synthetic directory tree, removed (after restoring permissions) on drop.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("r-{}-{name}", process::id()));
        if fs::symlink_metadata(&root).is_ok() {
            restore_permissions(&root);
            fs::remove_dir_all(&root).expect("remove stale fixture");
        }
        fs::create_dir_all(&root).expect("create fixture root");
        Self { root }
    }

    fn path<P: AsRef<Path>>(&self, relative: P) -> PathBuf {
        self.root.join(relative)
    }

    fn file<P: AsRef<Path>>(&self, relative: P, content: &[u8]) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        fs::write(path, content).expect("write fixture file");
    }

    fn chmod<P: AsRef<Path>>(&self, relative: P, mode: u32) {
        fs::set_permissions(self.path(relative), fs::Permissions::from_mode(mode))
            .expect("set permissions");
    }

    /// Runs `horizon-pq risk scan <directory> <scenario>` from the fixture root.
    fn risk_scan<S: AsRef<OsStr>>(&self, directory: S, scenario: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .arg("risk")
            .arg("scan")
            .arg(directory)
            .args(scenario)
            .current_dir(&self.root)
            .output()
            .expect("failed to execute horizon-pq")
    }

    /// True when file permissions are not enforced (e.g. running as root).
    fn permissions_bypassed(&self) -> bool {
        self.file("probe", b"x");
        self.chmod("probe", 0o000);
        let readable = File::open(self.path("probe")).is_ok();
        self.chmod("probe", 0o644);
        fs::remove_file(self.path("probe")).expect("remove probe");
        if readable {
            eprintln!(
                "SKIP: a mode-000 file is readable (running as root?); permission test skipped"
            );
        }
        readable
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        restore_permissions(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn restore_permissions(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                restore_permissions(&entry.path());
            }
        }
    } else if metadata.is_file() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
}

/// The spec's `risk scan` fixture: line 2 of `src/a.rs` names AES-256 and
/// RSA (RSA three times: one finding per line and identifier), `src/b.py`
/// names Ed25519 and `README.md` has an unsupported extension.
fn build_spec_fixture(fixture: &Fixture) {
    fixture.file(
        "src/a.rs",
        b"// HPQ_CANARY_91c2 header\nlet k = AES-256 + RSA; // rsa Rsa\n",
    );
    fixture.file("src/b.py", b"Ed25519\n");
    fixture.file("README.md", b"RSA ECDH\n");
}

const SPEC_SCAN_REPORT: &str = "\
HORIZON-PQ HNDL risk assessment (directory)
Mode: offline read-only static text scan with one operator-declared scenario
Scan status: COMPLETE
Files scanned: 2
Entries skipped: 1 (hidden 0, symbolic link 0, excluded directory 0, unsupported extension 1, special file 0, oversized 0)
Errors: 0
Findings: 3

Scenario (operator-declared assumptions, whole years, shared by all findings):
  Confidentiality lifetime (X): 15
  Migration duration (Y): 3
  Quantum-threat horizon (Z): 12 (hypothetical, not a prediction)
  Exposure: possible
  Usage: confidentiality
  Planning window (X + Y): 18
  Planning gap (X + Y - Z): 6 (positive planning gap)

Findings by outcome:
  PRIORITY_REVIEW                            1
  NO_MARGIN                                  0
  SCENARIO_MARGIN                            0
  EXPOSURE_NOT_IDENTIFIED                    0
  INSUFFICIENT_CONTEXT                       0
  OUTSIDE_HNDL_SCOPE                         1
  ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE  1

Findings:
  OUTCOME                                    RULE  ALGORITHM    LOCATION
  ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE  R3    AES-256      src/a.rs:2
  PRIORITY_REVIEW                            R7    RSA          src/a.rs:2
  OUTSIDE_HNDL_SCOPE                         R2    Ed25519      src/b.py:1

Warnings:
  One shared hypothetical scenario was applied to every finding; it is not
  verified per-file or per-data-flow context. Findings are textual matches
  only, not confirmed cryptographic use: each outcome holds only if the
  match reflects real use under the declared scenario.

Limitations:
  A planning indicator under the supplied assumptions, not a prediction of
  when a cryptographically relevant quantum computer will exist, a risk
  score, an exploitability finding or a compliance judgment. Algorithm
  properties only: protocols, implementations, key management and data
  flows are not assessed. HORIZON-PQ provides no production-qualified
  cryptographic protection.
  Details: docs/RISK.md
";

fn outcome_counts(counts: [u32; 7]) -> String {
    let labels = [
        "PRIORITY_REVIEW",
        "NO_MARGIN",
        "SCENARIO_MARGIN",
        "EXPOSURE_NOT_IDENTIFIED",
        "INSUFFICIENT_CONTEXT",
        "OUTSIDE_HNDL_SCOPE",
        "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE",
    ];
    let mut out = String::from("Findings by outcome:\n");
    for (label, n) in labels.iter().zip(counts) {
        out += &format!("  {label:<43}{n}\n");
    }
    out
}

fn row(outcome: &str, rule: &str, id: &str, location: &str) -> String {
    format!("  {outcome:<43}{rule:<6}{id:<13}{location}\n")
}

fn scan_head(status: &str, files: u64, skipped: &str, errors: u64, findings: u64) -> String {
    format!(
        "HORIZON-PQ HNDL risk assessment (directory)\n\
         Mode: offline read-only static text scan with one operator-declared scenario\n\
         {status}\
         Files scanned: {files}\n\
         Entries skipped: {skipped}\n\
         Errors: {errors}\n\
         Findings: {findings}\n\n"
    )
}

#[test]
fn scan_spec_example_is_byte_exact() {
    let fixture = Fixture::new("spec");
    build_spec_fixture(&fixture);
    let output = fixture.risk_scan(".", &NORMATIVE);
    assert_success(&output, SPEC_SCAN_REPORT);
}

#[test]
fn scan_layout_helpers_match_spec_example() {
    let expected = scan_head(
        "Scan status: COMPLETE\n",
        2,
        "1 (hidden 0, symbolic link 0, excluded directory 0, unsupported extension 1, special file 0, oversized 0)",
        0,
        3,
    ) + NORMATIVE_SCENARIO_BLOCK
        + "\n"
        + &outcome_counts([1, 0, 0, 0, 0, 1, 1])
        + "\nFindings:\n"
        + ROW_HEADER
        + &row(
            "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE",
            "R3",
            "AES-256",
            "src/a.rs:2",
        )
        + &row("PRIORITY_REVIEW", "R7", "RSA", "src/a.rs:2")
        + &row("OUTSIDE_HNDL_SCOPE", "R2", "Ed25519", "src/b.py:1")
        + "\n"
        + SCAN_WARNINGS
        + "\n"
        + LIMITATIONS;
    assert_eq!(expected, SPEC_SCAN_REPORT);
}

#[test]
fn scan_several_outcomes_under_another_scenario() {
    let fixture = Fixture::new("outcomes");
    fixture.file("k.go", b"ECDH X25519 ML-KEM-1024\nSHA-512\n");
    fixture.file("sub dir/s.c", b"ECDSA\n\nRSA\n");
    let scenario = [
        "--confidentiality-years",
        "10",
        "--migration-years",
        "0",
        "--horizon-years",
        "10",
        "--exposure",
        "not-identified",
        "--usage",
        "confidentiality",
    ];
    let expected = scan_head("Scan status: COMPLETE\n", 2, NO_SKIPS, 0, 6)
        + "Scenario (operator-declared assumptions, whole years, shared by all findings):\n"
        + "  Confidentiality lifetime (X): 10\n"
        + "  Migration duration (Y): 0\n"
        + "  Quantum-threat horizon (Z): 10 (hypothetical, not a prediction)\n"
        + "  Exposure: not-identified\n"
        + "  Usage: confidentiality\n"
        + "  Planning window (X + Y): 10\n"
        + "  Planning gap (X + Y - Z): 0 (zero planning margin)\n\n"
        + &outcome_counts([0, 0, 0, 3, 0, 2, 1])
        + "\nFindings:\n"
        + ROW_HEADER
        + &row("EXPOSURE_NOT_IDENTIFIED", "R6", "ECDH", "k.go:1")
        + &row(
            "ALGORITHM_NOT_DIRECTLY_QUANTUM_VULNERABLE",
            "R3",
            "ML-KEM-1024",
            "k.go:1",
        )
        + &row("EXPOSURE_NOT_IDENTIFIED", "R6", "X25519", "k.go:1")
        + &row("OUTSIDE_HNDL_SCOPE", "R2", "SHA-512", "k.go:2")
        + &row("OUTSIDE_HNDL_SCOPE", "R2", "ECDSA", "sub dir/s.c:1")
        + &row("EXPOSURE_NOT_IDENTIFIED", "R6", "RSA", "sub dir/s.c:3")
        + "\n"
        + SCAN_WARNINGS
        + "\n"
        + LIMITATIONS;
    assert_success(&fixture.risk_scan(".", &scenario), &expected);
}

#[test]
fn scan_with_signature_usage_is_r1_everywhere() {
    let fixture = Fixture::new("signature");
    fixture.file("a.rs", b"RSA ML-KEM-512\n");
    let scenario = [
        "--confidentiality-years",
        "0",
        "--migration-years",
        "0",
        "--horizon-years",
        "100",
        "--exposure",
        "unknown",
        "--usage",
        "signature",
    ];
    let expected = scan_head("Scan status: COMPLETE\n", 1, NO_SKIPS, 0, 2)
        + "Scenario (operator-declared assumptions, whole years, shared by all findings):\n"
        + "  Confidentiality lifetime (X): 0\n"
        + "  Migration duration (Y): 0\n"
        + "  Quantum-threat horizon (Z): 100 (hypothetical, not a prediction)\n"
        + "  Exposure: unknown\n"
        + "  Usage: signature\n"
        + "  Planning window (X + Y): 0\n"
        + "  Planning gap (X + Y - Z): -100 (positive remaining margin)\n\n"
        + &outcome_counts([0, 0, 0, 0, 0, 2, 0])
        + "\nFindings:\n"
        + ROW_HEADER
        + &row("OUTSIDE_HNDL_SCOPE", "R1", "ML-KEM-512", "a.rs:1")
        + &row("OUTSIDE_HNDL_SCOPE", "R1", "RSA", "a.rs:1")
        + "\n"
        + SCAN_WARNINGS
        + "\n"
        + LIMITATIONS;
    assert_success(&fixture.risk_scan(".", &scenario), &expected);
}

#[test]
fn scan_zero_findings() {
    let fixture = Fixture::new("empty");
    fixture.file("main.rs", b"fn main() { println!(\"XRSA SHA-1\"); }\n");
    let expected = scan_head("Scan status: COMPLETE\n", 1, NO_SKIPS, 0, 0)
        + NORMATIVE_SCENARIO_BLOCK
        + "\n"
        + &outcome_counts([0; 7])
        + "\nFindings:\n  (none)\n\n"
        + SCAN_WARNINGS
        + "\n"
        + LIMITATIONS;
    assert_success(&fixture.risk_scan(".", &NORMATIVE), &expected);
}

#[test]
fn scan_incomplete_unreadable_subdirectory() {
    let fixture = Fixture::new("unreadable");
    if fixture.permissions_bypassed() {
        return;
    }
    fixture.file("a.rs", b"RSA\n");
    fixture.file("lock\x1bed/x.rs", b"RSA\n");
    fixture.chmod("lock\x1bed", 0o000);
    let expected = scan_head("Scan status: INCOMPLETE\n", 1, NO_SKIPS, 1, 1)
        + NORMATIVE_SCENARIO_BLOCK
        + "\n"
        + &outcome_counts([1, 0, 0, 0, 0, 0, 0])
        + "\nFindings:\n"
        + ROW_HEADER
        + &row("PRIORITY_REVIEW", "R7", "RSA", "a.rs:1")
        + "\nErrors:\n  lock\\u{1b}ed: permission denied\n"
        + "\n"
        + SCAN_WARNINGS
        + "\n"
        + LIMITATIONS;
    let output = fixture.risk_scan(".", &NORMATIVE);
    assert_eq!(stdout(&output), expected);
    assert_eq!(stderr(&output), "error: scan incomplete\n");
    assert_eq!(output.status.code(), Some(1), "exit code");
}

#[test]
fn scan_incomplete_depth_limit() {
    let fixture = Fixture::new("depth65");
    let nested: PathBuf = (0..65).map(|_| "d").collect();
    fixture.file(nested.join("f.rs"), b"RSA\n");
    let expected = scan_head(
        "Scan status: INCOMPLETE\nLimit reached: maximum directory depth (64)\n",
        0,
        NO_SKIPS,
        0,
        0,
    ) + NORMATIVE_SCENARIO_BLOCK
        + "\n"
        + &outcome_counts([0; 7])
        + "\nFindings:\n  (none)\n\n"
        + SCAN_WARNINGS
        + "\n"
        + LIMITATIONS;
    let output = fixture.risk_scan(".", &NORMATIVE);
    assert_eq!(stdout(&output), expected);
    assert_eq!(stderr(&output), "error: scan incomplete\n");
    assert_eq!(output.status.code(), Some(1), "exit code");
}

#[test]
fn scan_root_validation_matches_scan() {
    let fixture = Fixture::new("roots");
    fixture.file("file.rs", b"RSA\n");
    fixture.file("real/a.rs", b"RSA\n");
    symlink("real", fixture.path("link")).expect("create symlink");
    symlink("nowhere", fixture.path("dangling")).expect("create symlink");
    assert_error(
        &fixture.risk_scan("missing", &NORMATIVE),
        "error: directory not found 'missing'\n",
        2,
    );
    assert_error(
        &fixture.risk_scan("", &NORMATIVE),
        "error: directory not found ''\n",
        2,
    );
    assert_error(
        &fixture.risk_scan(OsStr::from_bytes(b"missing/\xffd\x1b"), &NORMATIVE),
        "error: directory not found 'missing/\\xffd\\u{1b}'\n",
        2,
    );
    assert_error(
        &fixture.risk_scan("file.rs", &NORMATIVE),
        "error: not a directory 'file.rs'\n",
        2,
    );
    for arg in ["link", "link/", "./link/", "dangling"] {
        assert_error(
            &fixture.risk_scan(arg, &NORMATIVE),
            &format!("error: symbolic link not followed '{arg}'\n"),
            2,
        );
    }
}

#[test]
fn scan_unreadable_root_exit_1() {
    let fixture = Fixture::new("unreadableroot");
    if fixture.permissions_bypassed() {
        return;
    }
    fixture.file("locked/inner/a.rs", b"RSA\n");
    fixture.chmod("locked", 0o000);
    assert_error(
        &fixture.risk_scan("locked", &NORMATIVE),
        "error: cannot read directory 'locked': permission denied\n",
        1,
    );
    assert_error(
        &fixture.risk_scan("locked/inner", &NORMATIVE),
        "error: cannot access 'locked/inner': permission denied\n",
        1,
    );
}

#[test]
fn scan_fixture_is_unchanged() {
    let fixture = Fixture::new("readonly");
    build_spec_fixture(&fixture);
    let names = ["src/a.rs", "src/b.py", "README.md"];
    let snapshot = |fixture: &Fixture| -> Vec<_> {
        names
            .iter()
            .map(|name| {
                let path = fixture.path(name);
                let metadata = fs::metadata(&path).expect("metadata");
                (
                    fs::read(&path).expect("read"),
                    metadata.modified().expect("mtime"),
                    metadata.permissions().mode(),
                )
            })
            .collect()
    };
    let before = snapshot(&fixture);
    assert_eq!(fixture.risk_scan(".", &NORMATIVE).status.code(), Some(0));
    assert_eq!(snapshot(&fixture), before);
    let mut entries: Vec<_> = fs::read_dir(&fixture.root)
        .expect("read fixture")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    entries.sort();
    assert_eq!(entries, ["README.md", "src"]);
}

#[test]
fn scan_is_deterministic() {
    let fixture = Fixture::new("determinism");
    build_spec_fixture(&fixture);
    let first = fixture.risk_scan(".", &NORMATIVE);
    let second = fixture.risk_scan(".", &NORMATIVE);
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
    assert_eq!(first.status.code(), second.status.code());
    assert_success(&first, SPEC_SCAN_REPORT);
}

#[test]
fn assess_is_deterministic() {
    let first = assess("X25519", &normative_args());
    let second = assess("X25519", &normative_args());
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
    assert_eq!(first.status.code(), Some(0));
}

#[test]
fn scan_output_contains_no_snippets() {
    let fixture = Fixture::new("canary");
    build_spec_fixture(&fixture);
    fixture.file("leak.rs", b"ECDH secret=HPQ_CANARY_7f3a\n");
    let output = fixture.risk_scan(".", &NORMATIVE);
    assert_eq!(output.status.code(), Some(0));
    let all = format!("{}{}", stdout(&output), stderr(&output));
    assert!(!all.contains("HPQ_CANARY"), "{all}");
    assert!(!all.contains("secret"), "{all}");
    assert!(!all.contains("header"), "{all}");
    assert!(!all.contains(&*fixture.root.to_string_lossy()), "{all}");
    assert!(all.contains(&row("PRIORITY_REVIEW", "R7", "ECDH", "leak.rs:1")));
}
