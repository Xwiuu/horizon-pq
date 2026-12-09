//! Black-box tests of `horizon-pq migrate`, derived from the frozen HPQ-S06
//! specification (expected texts are typed from the spec, not generated).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const BIN: &str = env!("CARGO_BIN_EXE_horizon-pq");

const MIGRATE_USAGE: &str = "\
Usage: horizon-pq migrate assess <ALGORITHM> --usage <USAGE> [HNDL]
       horizon-pq migrate analyze <DIRECTORY> [--usage <USAGE>] [HNDL]
       horizon-pq migrate --help
";

const MIGRATE_HELP: &str = "\
Explain post-quantum migration guidance for registry algorithms, from an
operator-declared usage or a static text scan. Offline and read-only:
investigation guidance, not a migration plan, certification or security
guarantee.

Usage: horizon-pq migrate assess <ALGORITHM> --usage <USAGE> [HNDL]
       horizon-pq migrate analyze <DIRECTORY> [--usage <USAGE>] [HNDL]
       horizon-pq migrate --help

USAGE: signature | key-establishment | encryption | hashing | unknown
  (required for assess; analyze defaults to unknown for every finding)

HNDL (optional; all four or none, each once, whole years, as in `risk`):
  --confidentiality-years <0-100>  Remaining confidentiality lifetime (X)
  --migration-years <0-100>        Estimated migration duration (Y)
  --horizon-years <1-100>          Hypothetical quantum-threat horizon (Z)
  --exposure <possible|not-identified|unknown>

Exit status:
  0  Analysis complete, whatever the outcome
  1  Directory scan incomplete, directory unreadable, or output write failure
  2  Usage error, invalid, missing or duplicate option, incomplete HNDL
     scenario, unknown algorithm, invalid DIRECTORY
";

const LIMITATIONS: &str = "\
Limitations:
  Investigation guidance only: not a migration plan, automated migration,
  certification, compliance judgment or security guarantee. Candidates are
  not drop-in replacements and need engineering review. Standardization of
  an algorithm does not validate any implementation. Declared usages and
  textual findings are not verified system-level evidence. HORIZON-PQ
  provides no production-qualified cryptographic protection.
  Details: docs/MIGRATION.md
";

const WARNINGS: &str = "\
Warnings:
  Findings are textual matches only, not confirmed cryptographic use. One
  shared usage (and HNDL scenario, if supplied) was applied to every finding;
  each outcome holds only if the match reflects real use in that context.
";

const CAVEAT: &str = "\
Candidates are not drop-in replacements: parameter set, security category,
sizes, performance and interoperability must be chosen and tested. No
parameter set is preferred because of its numeric suffix.
";

const HNDL_ARGS: [&str; 8] = [
    "--confidentiality-years",
    "10",
    "--migration-years",
    "5",
    "--horizon-years",
    "8",
    "--exposure",
    "possible",
];

const ALGORITHMS: [&str; 16] = [
    "RSA",
    "ECDSA",
    "ECDH",
    "X25519",
    "Ed25519",
    "AES-128",
    "AES-256",
    "SHA-256",
    "SHA-512",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA",
];

const USAGES: [&str; 5] = [
    "signature",
    "key-establishment",
    "encryption",
    "hashing",
    "unknown",
];

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn out(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

fn err(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("exit code")
}

fn assess(algorithm: &str, usage: &str) -> Output {
    run(&["migrate", "assess", algorithm, "--usage", usage])
}

fn assess_hndl(algorithm: &str, usage: &str) -> Output {
    let mut args = vec!["migrate", "assess", algorithm, "--usage", usage];
    args.extend(HNDL_ARGS);
    run(&args)
}

fn assert_usage_error(output: &Output, first_line: &str) {
    assert_eq!(code(output), 2, "{first_line}");
    assert_eq!(out(output), "", "{first_line}");
    assert_eq!(
        err(output),
        format!("{first_line}\n{MIGRATE_USAGE}"),
        "{first_line}"
    );
}

fn line_value(text: &str, label: &str) -> String {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no line {label:?} in:\n{text}"))
        .trim()
        .to_owned()
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("hpq-s06-{}-{serial}-{name}", process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create fixture");
        Self { root }
    }

    fn file(&self, relative: &str, content: &[u8]) {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn arg(&self) -> &OsStr {
        self.root.as_os_str()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        restore(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn restore(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    if metadata.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            restore(&entry.path());
        }
    }
}

/// a.py: RSA, SHA-256; sub/b.rs: ML-KEM-768 and X25519, RSA.
fn synthetic() -> Fixture {
    let fixture = Fixture::new("synthetic");
    fixture.file("a.py", b"use RSA;\nlet h = \"SHA-256\";\n");
    fixture.file("sub/b.rs", b"X25519 and ml-kem-768\nRSA\n");
    fixture
}

fn analyze(fixture: &Fixture, extra: &[&str]) -> Output {
    Command::new(BIN)
        .arg("migrate")
        .arg("analyze")
        .arg(fixture.arg())
        .args(extra)
        .output()
        .expect("failed to execute horizon-pq")
}

// ---------------------------------------------------------------- help

#[test]
fn migrate_help_is_exact() {
    let output = run(&["migrate", "--help"]);
    assert_eq!(code(&output), 0);
    assert_eq!(out(&output), MIGRATE_HELP);
    assert_eq!(err(&output), "");
}

#[test]
fn root_help_lists_migrate() {
    let output = run(&["--help"]);
    let text = out(&output);
    assert!(
        text.contains("       horizon-pq risk <COMMAND>\n       horizon-pq migrate <COMMAND>\n")
    );
    assert!(text.contains(
        "  risk       Assess HNDL migration-planning indicators for a scenario\n  migrate    Explain post-quantum migration guidance for algorithms\n"
    ));
}

// -------------------------------------------------------------- errors

#[test]
fn error_order_of_the_command_line() {
    assert_usage_error(&run(&["migrate"]), "error: missing migrate command");
    assert_usage_error(
        &run(&["migrate", "--help", "assess"]),
        "error: unexpected argument 'assess'",
    );
    assert_usage_error(
        &run(&["migrate", "scan"]),
        "error: unrecognized migrate command 'scan'",
    );
    assert_usage_error(
        &run(&["migrate", "assess"]),
        "error: missing algorithm identifier",
    );
    assert_usage_error(
        &run(&["migrate", "analyze"]),
        "error: missing directory argument",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "--usage", "signature"]),
        "error: unrecognized option '--usage'",
    );
    assert_usage_error(
        &run(&["migrate", "analyze", "-x"]),
        "error: unrecognized option '-x'",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "extra"]),
        "error: unexpected argument 'extra'",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--bogus"]),
        "error: unrecognized option '--bogus'",
    );
}

#[test]
fn token_errors_are_reported_left_to_right() {
    assert_usage_error(
        &run(&[
            "migrate",
            "assess",
            "RSA",
            "--usage",
            "signature",
            "--usage",
            "hashing",
        ]),
        "error: duplicate option '--usage'",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--usage"]),
        "error: missing value for '--usage'",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--usage", "bogus"]),
        "error: invalid value 'bogus' for '--usage': expected signature, key-establishment, encryption, hashing or unknown",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--migration-years", "101"]),
        "error: invalid value '101' for '--migration-years': expected an integer from 0 to 100",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--horizon-years", "0"]),
        "error: invalid value '0' for '--horizon-years': expected an integer from 1 to 100",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--exposure", "maybe"]),
        "error: invalid value 'maybe' for '--exposure': expected possible, not-identified or unknown",
    );
    assert_usage_error(
        &run(&[
            "migrate",
            "assess",
            "RSA",
            "--exposure",
            "unknown",
            "--exposure",
            "unknown",
        ]),
        "error: duplicate option '--exposure'",
    );
    // A token error precedes the missing --usage and the HNDL checks.
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--confidentiality-years", "x"]),
        "error: invalid value 'x' for '--confidentiality-years': expected an integer from 0 to 100",
    );
    assert_usage_error(
        &run(&["migrate", "analyze", "/nonexistent", "--usage", "nope"]),
        "error: invalid value 'nope' for '--usage': expected signature, key-establishment, encryption, hashing or unknown",
    );
}

#[test]
fn missing_usage_precedes_incomplete_hndl() {
    assert_usage_error(
        &run(&["migrate", "assess", "RSA"]),
        "error: missing required option '--usage'",
    );
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--exposure", "unknown"]),
        "error: missing required option '--usage'",
    );
}

#[test]
fn partial_hndl_scenarios_name_the_first_missing_option() {
    let names = [
        "--confidentiality-years",
        "--migration-years",
        "--horizon-years",
        "--exposure",
    ];
    let pairs = [
        ("--confidentiality-years", "10"),
        ("--migration-years", "5"),
        ("--horizon-years", "8"),
        ("--exposure", "possible"),
    ];
    // Every proper non-empty subset of the four options.
    for mask in 1_u32..15 {
        let mut args = vec!["migrate", "assess", "RSA", "--usage", "signature"];
        let mut first_missing = None;
        for (index, (name, value)) in pairs.iter().enumerate() {
            if mask & (1 << index) != 0 {
                args.extend([*name, *value]);
            } else if first_missing.is_none() {
                first_missing = Some(names[index]);
            }
        }
        assert_usage_error(
            &run(&args),
            &format!(
                "error: incomplete HNDL scenario: missing required option '{}'",
                first_missing.unwrap()
            ),
        );
    }
    // The same rule applies to analyze.
    let fixture = synthetic();
    let output = analyze(&fixture, &["--horizon-years", "8"]);
    assert_usage_error(
        &output,
        "error: incomplete HNDL scenario: missing required option '--confidentiality-years'",
    );
}

#[test]
fn hndl_usage_option_does_not_exist() {
    // `--usage` is the migration usage; risk usage values are not accepted.
    assert_usage_error(
        &run(&["migrate", "assess", "RSA", "--usage", "confidentiality"]),
        "error: invalid value 'confidentiality' for '--usage': expected signature, key-establishment, encryption, hashing or unknown",
    );
}

#[test]
fn unknown_algorithm_is_exit_2_without_usage_block() {
    let output = assess("NOPE", "signature");
    assert_eq!(code(&output), 2);
    assert_eq!(out(&output), "");
    assert_eq!(
        err(&output),
        "error: unknown algorithm 'NOPE'\nRun 'horizon-pq registry list' to see supported identifiers.\n"
    );
    let hostile = run(&[
        OsStr::new("migrate"),
        OsStr::new("assess"),
        OsStr::from_bytes(b"\x1b[31mX\xff"),
        OsStr::new("--usage"),
        OsStr::new("signature"),
    ]);
    assert_eq!(code(&hostile), 2);
    assert_eq!(
        err(&hostile),
        "error: unknown algorithm '\\u{1b}[31mX\\xff'\nRun 'horizon-pq registry list' to see supported identifiers.\n"
    );
}

#[test]
fn hostile_arguments_are_escaped_in_usage_errors() {
    let output = run(&[
        OsStr::new("migrate"),
        OsStr::new("assess"),
        OsStr::new("RSA"),
        OsStr::from_bytes(b"\x1b[2J\xff"),
    ]);
    assert_eq!(code(&output), 2);
    assert!(err(&output).starts_with("error: unexpected argument '\\u{1b}[2J\\xff'\n"));
    assert!(!output.stderr.contains(&0x1b));
}

#[test]
fn algorithm_lookup_is_ascii_case_insensitive_like_risk() {
    let output = assess("rsa", "signature");
    assert_eq!(code(&output), 0);
    assert!(out(&output).contains("Algorithm: RSA\n"));
}

// -------------------------------------------------------- assess texts

#[test]
fn assess_rsa_key_establishment_report_is_byte_exact() {
    let output = assess("RSA", "key-establishment");
    assert_eq!(code(&output), 0);
    assert_eq!(err(&output), "");
    let expected = format!(
        "\
HORIZON-PQ migration analysis
Mode: offline read-only guidance for one operator-declared algorithm and usage

Algorithm: RSA
Quantum class: quantum-vulnerable
Registry purposes: public-key-encryption, digital-signature
Declared usage: key-establishment
Assessed purpose: public-key-encryption
Evidence: operator-declared

Outcome: REVIEW_MIGRATION
Rule: M4
Rationale:
  The registry classifies this algorithm as quantum-vulnerable and the
  declared usage is key establishment (key transport). Keys established today
  may protect data that is captured now and decrypted later (NIST IR 8547).
  Key transport encrypts a chosen key to the recipient's public key; with a
  KEM, encapsulation produces the shared secret key (NIST SP 800-227 notes
  that a KEM may be viewed as key agreement or key transport): an
  architectural change, not a substitution.
Candidate paths:
  - ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; FIPS 203): key encapsulation
    in a redesigned key-establishment step.
  Candidates are not drop-in replacements: parameter set, security category,
  sizes, performance and interoperability must be chosen and tested. No
  parameter set is preferred because of its numeric suffix.
Next steps:
  - Confirm that each match is real use and record where and how it is used.
  - Determine the required security category and how long the protected data
    or signatures must remain trustworthy.
  - Check candidate support in libraries, protocols and peers; plan, test and
    stage the transition.

HNDL context: not assessed (no scenario supplied; no lifetime,
  migration duration or threat horizon was assumed)

{LIMITATIONS}"
    );
    assert_eq!(out(&output), expected);
}

#[test]
fn assess_rsa_key_establishment_with_scenario_is_byte_exact() {
    let output = assess_hndl("RSA", "key-establishment");
    assert_eq!(code(&output), 0);
    let text = out(&output);
    let risk = run(&[
        "risk",
        "assess",
        "RSA",
        "--confidentiality-years",
        "10",
        "--migration-years",
        "5",
        "--horizon-years",
        "8",
        "--exposure",
        "possible",
        "--usage",
        "confidentiality",
    ]);
    let risk = out(&risk);
    assert_eq!(line_value(&risk, "Outcome:"), "PRIORITY_REVIEW");
    let tail = format!(
        "\
HNDL context (operator-declared scenario, existing risk rules):
  Confidentiality lifetime (X): 10
  Migration duration (Y): 5
  Quantum-threat horizon (Z): 8 (hypothetical, not a prediction)
  Exposure: possible
  HNDL usage: confidentiality (derived from declared usage key-establishment)
  Planning window (X + Y): 15
  Planning gap (X + Y - Z): 7 ({})
  HNDL outcome: PRIORITY_REVIEW
  HNDL rule: {}
  HNDL urgency and migration relevance are assessed separately: the HNDL
  outcome does not change the migration outcome.

{LIMITATIONS}",
        line_value(&risk, "Planning gap (X + Y - Z):")
            .split_once('(')
            .unwrap()
            .1
            .trim_end_matches(')'),
        line_value(&risk, "Rule:"),
    );
    assert!(
        text.ends_with(&tail),
        "got:\n{text}\nexpected tail:\n{tail}"
    );
    assert!(text.contains("Outcome: REVIEW_MIGRATION\nRule: M4\n"));
}

#[test]
fn every_algorithm_and_usage_yields_the_documented_outcome() {
    // Spec section 4 matrix, typed independently: usage order is
    // signature, key-establishment, encryption, hashing, unknown.
    let rows: [(&str, [&str; 5]); 16] = [
        ("RSA", ["M4", "M4", "M4", "M1", "M3"]),
        ("ECDSA", ["M4", "M1", "M1", "M1", "M4"]),
        ("Ed25519", ["M4", "M1", "M1", "M1", "M4"]),
        ("ECDH", ["M1", "M4", "M1", "M1", "M4"]),
        ("X25519", ["M1", "M4", "M1", "M1", "M4"]),
        ("AES-128", ["M1", "M1", "M5", "M1", "M5"]),
        ("AES-256", ["M1", "M1", "M5", "M1", "M5"]),
        ("SHA-256", ["M1", "M1", "M1", "M5", "M5"]),
        ("SHA-512", ["M1", "M1", "M1", "M5", "M5"]),
        ("ML-KEM-512", ["M1", "M6", "M1", "M1", "M6"]),
        ("ML-KEM-768", ["M1", "M6", "M1", "M1", "M6"]),
        ("ML-KEM-1024", ["M1", "M6", "M1", "M1", "M6"]),
        ("ML-DSA-44", ["M6", "M1", "M1", "M1", "M6"]),
        ("ML-DSA-65", ["M6", "M1", "M1", "M1", "M6"]),
        ("ML-DSA-87", ["M6", "M1", "M1", "M1", "M6"]),
        ("SLH-DSA", ["M6", "M1", "M1", "M1", "M6"]),
    ];
    let outcome = |rule: &str| match rule {
        "M1" => "INCOMPATIBLE_USAGE",
        "M3" => "CONFIRM_USAGE",
        "M4" => "REVIEW_MIGRATION",
        "M5" => "REVIEW_SECURITY_MARGIN",
        "M6" => "VALIDATE_PQ_INTEGRATION",
        _ => unreachable!(),
    };
    for (algorithm, row) in rows {
        assert!(ALGORITHMS.contains(&algorithm));
        for (usage, rule) in USAGES.iter().zip(row) {
            let output = assess(algorithm, usage);
            assert_eq!(code(&output), 0, "{algorithm} {usage}");
            assert_eq!(err(&output), "", "{algorithm} {usage}");
            let text = out(&output);
            assert_eq!(line_value(&text, "Rule:"), rule, "{algorithm} {usage}");
            assert_eq!(
                line_value(&text, "Outcome:"),
                outcome(rule),
                "{algorithm} {usage}"
            );
            assert_eq!(line_value(&text, "Declared usage:"), *usage);
            assert!(text.contains(LIMITATIONS));
        }
    }
}

#[test]
fn fixed_texts_per_rule() {
    let m1 = out(&assess("ML-KEM-768", "signature"));
    assert!(m1.contains(
        "Rationale:\n  The declared usage is not one of this algorithm's registry purposes, so\n  no migration path is derived from a contradictory context. Confirm how the\n  algorithm is actually used, or whether the match refers to something else.\nCandidate paths:\n  none\nNext steps:\n  - Confirm the actual usage at each location.\n  - Re-run with a usage that matches a registry purpose, or treat the match\n    as unrelated.\n"
    ));
    assert!(m1.contains("Assessed purpose: none\n"));

    let m3 = out(&assess("RSA", "unknown"));
    assert!(m3.contains(
        "  The algorithm has several registry purposes and the usage is unknown, or\n  its assessed purpose has no migration path. No single purpose is assumed,\n  and the migration path differs per purpose. Declare the actual usage.\nCandidate paths:\n  none\nNext steps:\n  - Determine the actual usage at each location.\n  - Re-run with an explicit --usage.\n"
    ));
    assert!(m3.contains("Assessed purpose: none\n"));

    let sig = out(&assess("ECDSA", "signature"));
    assert!(sig.contains("Assessed purpose: digital-signature\n"));
    assert!(sig.contains(
        "Candidate paths:\n  - ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87; FIPS 204): post-quantum\n    digital signatures.\n  - SLH-DSA (FIPS 205): stateless hash-based digital signatures.\n"
    ));
    assert!(sig.contains("(NIST IR 8547, Sec. 3).\n"));
    assert!(!sig.contains("ML-KEM"));
    assert!(!sig.contains("radar"));

    let ka = out(&assess("X25519", "key-establishment"));
    assert!(ka.contains("Assessed purpose: key-agreement\n"));
    assert!(ka.contains(
        "  - Only if TLS 1.3 key exchange is confirmed: the hybrid groups of RFC 10024\n    (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are a\n    protocol-specific investigation path.\n"
    ));
    assert!(ka.contains(
        "  - If TLS 1.3 is confirmed, observe endpoints manually with 'horizon-pq radar'\n    and compare groups locally with 'horizon-pq lab' (not run by this command).\n"
    ));
    assert!(ka.contains("A KEM does\n  not have a Diffie-Hellman interface"));

    let pke = out(&assess("RSA", "encryption"));
    assert!(pke.contains("Assessed purpose: public-key-encryption\n"));
    assert!(pke.contains(
        "  - ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; FIPS 203) combined with\n    symmetric authenticated encryption (KEM-DEM); not a direct replacement.\n"
    ));
    assert!(pke.contains("(KEM-DEM, NIST SP 800-227,\n  Sec. 5.2.1)"));
    assert!(!pke.contains("radar"));

    let rsa_sig = out(&assess("RSA", "signature"));
    assert!(rsa_sig.contains("Assessed purpose: digital-signature\n"));
    assert!(rsa_sig.contains("Signatures are not vulnerable to\n"));

    let m5 = out(&assess("AES-256", "encryption"));
    assert!(m5.contains(
        "Candidate paths:\n  none\nNext steps:\n  - Confirm the required security level against the registry notes\n    ('horizon-pq registry show AES-256').\n  - Review the key establishment and signatures protecting this use\n    separately.\n"
    ));
    assert!(m5.contains("(NIST IR 8547, Sec. 2.1.3 and 4.1.3)"));
    assert!(m5.contains("Assessed purpose: symmetric-block-encryption\n"));

    let m6 = out(&assess("ML-DSA-65", "signature"));
    assert!(m6.contains(
        "Candidate paths:\n  none (already a post-quantum design; validate it instead)\nNext steps:\n  - Confirm the parameter set meets the required security category.\n  - Confirm the implementation is validated and correctly integrated.\n"
    ));
    assert!(!m6.contains("800-227"));
    let kem = out(&assess("ML-KEM-512", "key-establishment"));
    assert!(kem.contains(
        "  - Follow NIST SP 800-227 for KEM use; if TLS 1.3 is confirmed, check\n    negotiation manually with 'horizon-pq radar' or 'horizon-pq lab'.\n"
    ));
    assert!(kem.contains(
        "resistance (published NIST FIPS). Standardization does not validate any\n  implementation, parameter choice or system using it: validate the\n  integration.\n"
    ));
    let m4_caveat: String = CAVEAT.lines().map(|l| format!("  {l}\n")).collect();
    assert!(sig.contains(&m4_caveat));
    assert!(ka.contains(&m4_caveat));
    assert!(pke.contains(&m4_caveat));
}

// ----------------------------------------------------------------- HNDL

fn risk_labels(algorithm: &str, risk_usage: &str) -> (String, String) {
    let mut args = vec!["risk", "assess", algorithm];
    args.extend(HNDL_ARGS);
    args.extend(["--usage", risk_usage]);
    let text = out(&run(&args));
    (line_value(&text, "Outcome:"), line_value(&text, "Rule:"))
}

#[test]
fn hndl_outcome_equals_risk_assess_for_the_derived_usage() {
    let derived = [
        "signature",
        "confidentiality",
        "confidentiality",
        "unknown",
        "unknown",
    ];
    for algorithm in ALGORITHMS {
        for (usage, risk_usage) in USAGES.iter().zip(derived) {
            let text = out(&assess_hndl(algorithm, usage));
            let migration_rule = line_value(&text, "Rule:");
            if migration_rule == "M1" {
                assert!(
                    text.contains("HNDL context: not assessed (declared usage is incompatible)\n"),
                    "{algorithm} {usage}"
                );
                assert!(!text.contains("HNDL outcome:"));
                assert!(!text.contains("Planning window"));
                continue;
            }
            let (outcome, rule) = risk_labels(algorithm, risk_usage);
            assert_eq!(
                line_value(&text, "HNDL outcome:"),
                outcome,
                "{algorithm} {usage}"
            );
            assert_eq!(line_value(&text, "HNDL rule:"), rule, "{algorithm} {usage}");
            assert_eq!(
                line_value(&text, "HNDL usage:"),
                format!("{risk_usage} (derived from declared usage {usage})")
            );
        }
    }
}

#[test]
fn hndl_outcome_never_changes_the_migration_outcome() {
    for algorithm in ALGORITHMS {
        for usage in USAGES {
            let plain = out(&assess(algorithm, usage));
            let scenario = out(&assess_hndl(algorithm, usage));
            for label in ["Outcome:", "Rule:", "Assessed purpose:"] {
                assert_eq!(
                    line_value(&plain, label),
                    line_value(&scenario, label),
                    "{algorithm} {usage} {label}"
                );
            }
        }
    }
}

#[test]
fn hndl_not_applicable_timeline_follows_risk() {
    // Signature usage is outside the HNDL scope: no planning window.
    let text = out(&assess_hndl("ECDSA", "signature"));
    assert!(text.contains("  Planning window (X + Y): not applicable\n"));
    assert!(text.contains("  Planning gap (X + Y - Z): not applicable\n"));
    assert_eq!(line_value(&text, "HNDL outcome:"), "OUTSIDE_HNDL_SCOPE");
    assert_eq!(line_value(&text, "HNDL rule:"), "R1");
}

// -------------------------------------------------------------- analyze

#[test]
fn analyze_default_usage_report_is_byte_exact() {
    let fixture = synthetic();
    let output = analyze(&fixture, &[]);
    assert_eq!(code(&output), 0);
    assert_eq!(err(&output), "");
    let expected = format!(
        "\
HORIZON-PQ migration analysis (directory)
Mode: offline read-only static text scan with operator-declared context
Scan status: COMPLETE
Files scanned: 2
Entries skipped: 0 (hidden 0, symbolic link 0, excluded directory 0, unsupported extension 0, special file 0, oversized 0)
Errors: 0
Findings: 5
Usage: unknown (default; not inferred from files)

HNDL context: not assessed (no scenario supplied; no lifetime,
  migration duration or threat horizon was assumed)

Findings by outcome:
  REVIEW_MIGRATION           1
  CONFIRM_USAGE              2
  REVIEW_SECURITY_MARGIN     1
  VALIDATE_PQ_INTEGRATION    1
  INCOMPATIBLE_USAGE         0
  INSUFFICIENT_CONTEXT       0

Findings:
  OUTCOME                  RULE  ALGORITHM    LOCATION
  CONFIRM_USAGE            M3    RSA          a.py:1
  REVIEW_SECURITY_MARGIN   M5    SHA-256      a.py:2
  VALIDATE_PQ_INTEGRATION  M6    ML-KEM-768   sub/b.rs:1
  REVIEW_MIGRATION         M4    X25519       sub/b.rs:1
  CONFIRM_USAGE            M3    RSA          sub/b.rs:2

Guidance by algorithm:
  RSA: CONFIRM_USAGE (M3)
    Rationale:
      The algorithm has several registry purposes and the usage is unknown, or
      its assessed purpose has no migration path. No single purpose is assumed,
      and the migration path differs per purpose. Declare the actual usage.
    Candidate paths:
      none
    Next steps:
      - Determine the actual usage at each location.
      - Re-run with an explicit --usage.

  X25519: REVIEW_MIGRATION (M4)
    Rationale:
      The registry classifies this algorithm as quantum-vulnerable and the
      assessed purpose is key establishment. Keys established today may protect
      data that is captured now and decrypted later (NIST IR 8547). A KEM does
      not have a Diffie-Hellman interface: one party encapsulates to the other
      party's encapsulation key (NIST SP 800-227), so protocol changes are needed.
    Candidate paths:
      - ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; FIPS 203): key encapsulation
        for a KEM-based key-establishment design.
      - Only if TLS 1.3 key exchange is confirmed: the hybrid groups of RFC 10024
        (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are a
        protocol-specific investigation path.
      Candidates are not drop-in replacements: parameter set, security category,
      sizes, performance and interoperability must be chosen and tested. No
      parameter set is preferred because of its numeric suffix.
    Next steps:
      - Confirm that each match is real use and record where and how it is used.
      - Determine the required security category and how long the protected data
        or signatures must remain trustworthy.
      - Check candidate support in libraries, protocols and peers; plan, test and
        stage the transition.
      - If TLS 1.3 is confirmed, observe endpoints manually with 'horizon-pq radar'
        and compare groups locally with 'horizon-pq lab' (not run by this command).

  SHA-256: REVIEW_SECURITY_MARGIN (M5)
    Rationale:
      The registry classifies this algorithm as subject to quantum
      security-margin considerations, not as quantum-vulnerable. NIST does not
      expect to transition away from approved symmetric primitives of at least
      128-bit classical security (NIST IR 8547, Sec. 2.1.3 and 4.1.3). Whether the
      margin fits depends on the required security level. Keys or signatures
      protecting this use are assessed separately and may be quantum-vulnerable.
    Candidate paths:
      none
    Next steps:
      - Confirm the required security level against the registry notes
        ('horizon-pq registry show SHA-256').
      - Review the key establishment and signatures protecting this use
        separately.

  ML-KEM-768: VALIDATE_PQ_INTEGRATION (M6)
    Rationale:
      The registry classifies this algorithm as designed for post-quantum
      resistance (published NIST FIPS). Standardization does not validate any
      implementation, parameter choice or system using it: validate the
      integration.
    Candidate paths:
      none (already a post-quantum design; validate it instead)
    Next steps:
      - Confirm the parameter set meets the required security category.
      - Confirm the implementation is validated and correctly integrated.
      - Follow NIST SP 800-227 for KEM use; if TLS 1.3 is confirmed, check
        negotiation manually with 'horizon-pq radar' or 'horizon-pq lab'.

{WARNINGS}
{LIMITATIONS}"
    );
    assert_eq!(out(&output), expected);
}

#[test]
fn analyze_declared_usage_applies_to_every_finding() {
    let fixture = synthetic();
    let output = analyze(&fixture, &["--usage", "key-establishment"]);
    assert_eq!(code(&output), 0);
    let text = out(&output);
    assert!(
        text.contains("Usage: key-establishment (operator-declared, shared by all findings)\n")
    );
    assert!(!text.contains("(default; not inferred"));
    // RSA key-transport, SHA-256 incompatible, ML-KEM-768 validate, X25519 path.
    assert!(text.contains(
        "  REVIEW_MIGRATION           3\n  CONFIRM_USAGE              0\n  REVIEW_SECURITY_MARGIN     0\n  VALIDATE_PQ_INTEGRATION    1\n  INCOMPATIBLE_USAGE         1\n  INSUFFICIENT_CONTEXT       0\n"
    ));
    assert!(text.contains("  INCOMPATIBLE_USAGE       M1    SHA-256      a.py:2\n"));
    assert!(text.contains("  RSA: REVIEW_MIGRATION (M4)\n"));
    assert!(text.contains("  SHA-256: INCOMPATIBLE_USAGE (M1)\n"));
}

#[test]
fn usage_is_never_inferred_from_names_or_content() {
    let fixture = Fixture::new("noinfer");
    fixture.file(
        "signature/key-establishment.py",
        b"# signature signing verify\nRSA\n",
    );
    let text = out(&analyze(&fixture, &[]));
    assert!(text.contains("Usage: unknown (default; not inferred from files)\n"));
    assert!(text.contains(
        "  CONFIRM_USAGE            M3    RSA          signature/key-establishment.py:2\n"
    ));
}

#[test]
fn analyze_with_hndl_scenario_adds_columns_and_counts() {
    let fixture = synthetic();
    let mut extra = vec!["--usage", "signature"];
    extra.extend(HNDL_ARGS);
    let output = analyze(&fixture, &extra);
    assert_eq!(code(&output), 0);
    let text = out(&output);
    let scenario_block = "\
HNDL scenario (operator-declared assumptions, whole years, shared by all findings):
  Confidentiality lifetime (X): 10
  Migration duration (Y): 5
  Quantum-threat horizon (Z): 8 (hypothetical, not a prediction)
  Exposure: possible
  HNDL usage: signature (derived from declared usage signature)
  Planning window (X + Y): 15
";
    assert!(
        text.contains(&format!(
            "Usage: signature (operator-declared, shared by all findings)\n\n{scenario_block}"
        )),
        "{text}"
    );
    assert!(
        text.contains(
            "\nFindings by HNDL outcome:\n  PRIORITY_REVIEW                            0\n"
        )
    );
    // Signature usage: RSA M4 (R1 outside scope), the others are M1.
    assert!(text.contains("  OUTSIDE_HNDL_SCOPE                         2\n"));
    assert!(text.contains("  NOT_ASSESSED (incompatible usage)          3\n"));
    assert!(text.contains(&format!(
        "  {:<25}{:<6}{:<43}{:<13}{}\n",
        "OUTCOME", "RULE", "HNDL", "ALGORITHM", "LOCATION"
    )));
    assert!(text.contains(&format!(
        "  {:<25}{:<6}{:<43}{:<13}{}\n",
        "REVIEW_MIGRATION", "M4", "OUTSIDE_HNDL_SCOPE", "RSA", "a.py:1"
    )));
    assert!(text.contains(&format!(
        "  {:<25}{:<6}{:<43}{:<13}{}\n",
        "INCOMPATIBLE_USAGE", "M1", "NOT_ASSESSED", "SHA-256", "a.py:2"
    )));
    assert!(text.contains(WARNINGS));
}

#[test]
fn analyze_hndl_matches_risk_scan_per_finding() {
    let fixture = synthetic();
    let mut extra = vec!["--usage", "key-establishment"];
    extra.extend(HNDL_ARGS);
    let text = out(&analyze(&fixture, &extra));
    let risk = out(&Command::new(BIN)
        .args(["risk", "scan"])
        .arg(fixture.arg())
        .args(HNDL_ARGS)
        .args(["--usage", "confidentiality"])
        .output()
        .unwrap());
    // Every non-M1 finding row carries the risk outcome of the same finding.
    for (algorithm, location) in [
        ("RSA", "a.py:1"),
        ("X25519", "sub/b.rs:1"),
        ("ML-KEM-768", "sub/b.rs:1"),
    ] {
        let risk_row = risk
            .lines()
            .find(|l| l.contains(algorithm) && l.ends_with(location))
            .expect("risk row");
        let outcome = risk_row.split_whitespace().next().unwrap();
        let row = text
            .lines()
            .find(|l| l.contains(algorithm) && l.ends_with(location))
            .expect("migrate row");
        assert!(
            row.split_whitespace().any(|w| w == outcome),
            "{row} vs {risk_row}"
        );
    }
    assert!(text.contains("  NOT_ASSESSED (incompatible usage)          1\n"));
}

#[test]
fn zero_findings_print_no_verdict() {
    let fixture = Fixture::new("empty");
    let output = analyze(&fixture, &[]);
    assert_eq!(code(&output), 0);
    let text = out(&output);
    assert!(text.contains(
        "Findings:\n  (none)\n  No registry identifier was found. This is not evidence that the directory is\n  migration-complete, quantum-safe or free of quantum-vulnerable cryptography.\n"
    ));
    assert!(!text.contains("Guidance by algorithm"));
    assert!(text.contains("Findings: 0\n"));
    assert!(text.contains(WARNINGS));
    assert!(text.ends_with(LIMITATIONS));
    assert!(text.contains("  REVIEW_MIGRATION           0\n"));
}

#[test]
fn unreadable_file_makes_the_analysis_incomplete_exit_1() {
    let fixture = synthetic();
    fixture.file("locked.py", b"RSA\n");
    fs::set_permissions(
        fixture.root.join("locked.py"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    if fs::File::open(fixture.root.join("locked.py")).is_ok() {
        eprintln!("SKIP: permissions not enforced (root?)");
        return;
    }
    let output = analyze(&fixture, &[]);
    assert_eq!(code(&output), 1);
    assert_eq!(err(&output), "error: scan incomplete\n");
    let text = out(&output);
    assert!(text.contains("Scan status: INCOMPLETE\n"));
    assert!(text.contains("Errors: 1\n"));
    assert!(text.contains("\nErrors:\n  locked.py: permission denied\n"));
    assert!(text.contains("Findings by outcome:"));
    assert!(text.ends_with(LIMITATIONS));
}

#[test]
fn directory_errors_are_the_existing_scan_errors() {
    let missing = run(&["migrate", "analyze", "/nonexistent-hpq-s06"]);
    assert_eq!(code(&missing), 2);
    assert_eq!(
        err(&missing),
        "error: directory not found '/nonexistent-hpq-s06'\n"
    );
    let fixture = synthetic();
    let file = analyze_path(&fixture.root.join("a.py"));
    assert_eq!(code(&file), 2);
    assert!(err(&file).starts_with("error: not a directory '"));
    let link = fixture.root.join("link");
    symlink(&fixture.root, &link).unwrap();
    let output = analyze_path(&link);
    assert_eq!(code(&output), 2);
    assert!(err(&output).starts_with("error: symbolic link not followed '"));
    assert_eq!(out(&output), "");
}

fn analyze_path(path: &Path) -> Output {
    run(&[
        OsStr::new("migrate"),
        OsStr::new("analyze"),
        path.as_os_str(),
    ])
}

#[test]
fn hostile_file_names_are_escaped_and_no_snippets_are_printed() {
    let fixture = Fixture::new("escape");
    fixture.file("e\u{1b}[31mX\nnl.py", b"SECRET_TOKEN_abc123 RSA\n");
    let text = out(&analyze(&fixture, &[]));
    assert!(text.contains("e\\u{1b}[31mX\\u{a}nl.py:1\n"));
    assert!(!text.contains("SECRET_TOKEN"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.lines().all(|l| !l.contains('\r')));
    assert_eq!(text.matches('\n').count(), text.lines().count());
}

#[test]
fn output_is_deterministic() {
    let fixture = synthetic();
    let first = analyze(&fixture, &HNDL_ARGS);
    let second = analyze(&fixture, &HNDL_ARGS);
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(
        assess_hndl("RSA", "unknown").stdout,
        assess_hndl("RSA", "unknown").stdout
    );
}

#[test]
fn the_scanned_directory_is_not_modified() {
    let fixture = synthetic();
    let snapshot = |root: &Path| -> Vec<(PathBuf, Vec<u8>)> {
        let mut entries = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    entries.push((path.clone(), fs::read(&path).unwrap()));
                }
            }
        }
        entries.sort();
        entries
    };
    let before = snapshot(&fixture.root);
    let _ = analyze(&fixture, &HNDL_ARGS);
    assert_eq!(before, snapshot(&fixture.root));
}

#[test]
fn stdout_write_failure_exits_1() {
    let full = fs::OpenOptions::new().write(true).open("/dev/full");
    let Ok(full) = full else {
        eprintln!("SKIP: /dev/full unavailable");
        return;
    };
    let output = Command::new(BIN)
        .args(["migrate", "assess", "RSA", "--usage", "signature"])
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(code(&output), 1);
    let fixture = synthetic();
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = Command::new(BIN)
        .arg("migrate")
        .arg("analyze")
        .arg(fixture.arg())
        .stdout(Stdio::from(full))
        .output()
        .unwrap();
    assert_eq!(code(&output), 1);
}

#[test]
fn migrate_works_without_openssl_or_network_tools_on_path() {
    let empty = Fixture::new("emptypath");
    let output = Command::new(BIN)
        .args([
            "migrate",
            "assess",
            "X25519",
            "--usage",
            "key-establishment",
        ])
        .env("PATH", &empty.root)
        .output()
        .unwrap();
    assert_eq!(code(&output), 0);
    let fixture = synthetic();
    let output = Command::new(BIN)
        .arg("migrate")
        .arg("analyze")
        .arg(fixture.arg())
        .env("PATH", &empty.root)
        .output()
        .unwrap();
    assert_eq!(code(&output), 0);
}

#[test]
fn old_commands_are_unchanged() {
    let output = run(&["risk", "assess", "RSA", "--confidentiality-years", "1"]);
    assert_eq!(code(&output), 2);
    assert!(err(&output).starts_with("error: missing required option '--migration-years'\n"));
    let output = run(&["risk", "--help"]);
    assert_eq!(code(&output), 0);
}
