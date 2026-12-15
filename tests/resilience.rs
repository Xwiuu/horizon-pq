//! Integration tests for `horizon-pq resilience`, run against the compiled
//! binary.
//!
//! Scenario outcomes use the real provider (OpenSSL >= 3.6 on PATH). Shell
//! scripts named `openssl`, alone on PATH, are used only to inject
//! infrastructure failures and forced observations: they delegate every other
//! call to the real provider and are not evidence of cryptographic behaviour.
//! Every run gets a private TMPDIR that must be empty afterwards.

use std::env;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const USAGE: &str = "\
Usage: horizon-pq resilience --help
       horizon-pq resilience run --suite SUITE
";

const HELP: &str = "\
Run bounded local experiments that compare the expected with the observed
behaviour of the cryptographic commands under controlled input changes, on
throwaway synthetic data through the OpenSSL provider found on PATH (OpenSSL
3.6.0 or later for the secure suite). Experimental: not cryptanalysis and not a
security certification. Offline; takes no key, ciphertext or file of yours.

Usage: horizon-pq resilience --help
       horizon-pq resilience run --suite SUITE

SUITE: kem        ML-KEM-768 decapsulation                  4 scenarios
       signature  ML-DSA-65 verification                    5 scenarios
       secure     CMS AuthEnvelopedData decryption          4 scenarios
       proof      ML-DSA-65 signed evidence bundle          5 scenarios
       all        the four suites in this order            18 scenarios

Temporary files are created in one private directory under TMPDIR (absolute),
which is removed afterwards; they are not securely erased.

Exit status:
  0  Every scenario completed with the expected observation
  1  Provider, timeout, output limit, filesystem, cleanup or output failure,
     incomplete experiment or failed control
  2  Usage error or unknown suite
  3  Completed with at least one unexpected observation
Details: docs/RESILIENCE.md
";

const LIMITATIONS: &str = "Limitations:
  Bounded experiments on throwaway data with this provider only; not proof of
  security or of resistance to attacks, and not a certification.
  IMPLICIT_REJECTION is a different shared secret, not an error.
  REFUSED_BY_PROVIDER means the provider refused; it may include an internal
  provider error and alone does not prove tampering.
  REJECTED_BY_PROFILE_CHECK does not exercise authenticated decryption.
  Results vary with the provider; cryptographic artifacts are random.
  Temporary files are deleted, not securely erased.
";

type Row = (&'static str, &'static str, &'static str);

const KEM: (&str, &[Row]) = (
    "[kem] ML-KEM-768",
    &[
        ("K1", "valid round trip", "ACCEPTED"),
        (
            "K2",
            "ciphertext modified, same length",
            "IMPLICIT_REJECTION",
        ),
        ("K3", "different private key", "IMPLICIT_REJECTION"),
        (
            "K4",
            "ciphertext truncated by one byte",
            "REJECTED_BY_LENGTH_CHECK",
        ),
    ],
);

const SIGNATURE: (&str, &[Row]) = (
    "[signature] ML-DSA-65",
    &[
        ("S1", "valid signature and message", "ACCEPTED"),
        ("S2", "message modified", "REFUSED_BY_PROVIDER"),
        (
            "S3",
            "signature modified, same length",
            "REFUSED_BY_PROVIDER",
        ),
        ("S4", "different public key", "REFUSED_BY_PROVIDER"),
        (
            "S5",
            "signature truncated by one byte",
            "REJECTED_BY_LENGTH_CHECK",
        ),
    ],
);

const SECURE: (&str, &[Row]) = (
    "[secure] CMS AuthEnvelopedData, ML-KEM-768, AES-256-GCM",
    &[
        ("C1", "valid encryption and decryption", "ACCEPTED"),
        ("C2", "encrypted content modified", "REFUSED_BY_PROVIDER"),
        (
            "C3",
            "envelope truncated by one byte",
            "REJECTED_BY_PROFILE_CHECK",
        ),
        ("C4", "different recipient", "REFUSED_BY_PROVIDER"),
    ],
);

const PROOF: (&str, &[Row]) = (
    "[proof] ML-DSA-65 signed evidence bundle",
    &[
        ("P1", "signed bundle verifies", "ACCEPTED"),
        (
            "P2",
            "report modified, same size",
            "REJECTED_BY_DIGEST_CHECK",
        ),
        (
            "P3",
            "manifest modified, still well-formed",
            "REFUSED_BY_PROVIDER",
        ),
        (
            "P4",
            "signature modified, same length",
            "REFUSED_BY_PROVIDER",
        ),
        ("P5", "different public key", "REFUSED_BY_PROVIDER"),
    ],
);

const ALL: [(&str, &[Row]); 4] = [KEM, SIGNATURE, SECURE, PROOF];

// ---------------------------------------------------------------- helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-resilience-test-{}-{}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create temp dir");
        Self(path)
    }

    fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn real_openssl() -> PathBuf {
    env::split_paths(&env::var_os("PATH").expect("PATH"))
        .map(|directory| directory.join("openssl"))
        .find(|candidate| candidate.is_file())
        .expect("openssl on PATH")
}

fn provider_line() -> String {
    let output = Command::new(real_openssl())
        .arg("version")
        .output()
        .expect("openssl version");
    String::from_utf8(output.stdout)
        .expect("UTF-8")
        .trim_end()
        .to_owned()
}

/// A directory holding an `openssl` shell script, to be alone on PATH. The
/// script runs without an environment, so it uses builtins and full paths.
/// `$out` is the value after `-out`, `$secret` the value after `-secret`.
/// `body` runs first; when it does not exit, the real provider takes over.
fn fake(body: &str) -> TempDir {
    let directory = TempDir::new();
    let path = directory.join("openssl");
    let script = format!(
        "#!/bin/sh\nprev=; out=; secret=\nfor a in \"$@\"; do\n\
         [ \"$prev\" = -out ] && out=$a\n[ \"$prev\" = -secret ] && secret=$a\n\
         prev=$a\ndone\n{body}\nexec {} \"$@\"\n",
        text(&real_openssl())
    )
    .replace("{here}", text(&directory.0));
    fs::write(&path, script).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    directory
}

/// A provider that runs `action` when its arguments match the shell `pattern`.
fn intercept(pattern: &str, action: &str) -> TempDir {
    fake(&format!("case \"$*\" in\n{pattern}) {action} ;;\nesac"))
}

fn command(args: &[&str], tmp: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_horizon-pq"));
    command.args(args).env("TMPDIR", tmp);
    command
}

/// Runs `resilience run --suite <suite>` with a private TMPDIR, which must be
/// empty afterwards, and optionally a fake provider directory as PATH.
#[track_caller]
fn run(suite: &str, provider: Option<&TempDir>) -> Output {
    let tmp = TempDir::new();
    let mut command = command(&["resilience", "run", "--suite", suite], &tmp.0);
    if let Some(provider) = provider {
        command.env("PATH", &provider.0);
    }
    let output = command.output().expect("failed to execute horizon-pq");
    assert_empty(&tmp.0);
    output
}

#[track_caller]
fn assert_empty(directory: &Path) {
    let left: Vec<_> = fs::read_dir(directory)
        .expect("read directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The report of `groups`, each scenario observed as expected except those in
/// `changed`; `completed` scenarios ran.
fn report(
    suite: &str,
    groups: &[(&str, &[Row])],
    changed: &[(&str, &str)],
    completed: usize,
    status: &str,
) -> String {
    let total: usize = groups.iter().map(|(_, rows)| rows.len()).sum();
    let mut out = format!(
        "HORIZON-PQ resilience report\n\
         Experimental local experiments on throwaway data; not cryptanalysis or a security certification.\n\
         Suite: {suite}\nProvider: {}\n",
        provider_line()
    );
    let mut left = completed;
    let mut unexpected = 0;
    for (title, rows) in groups {
        // A suite's heading appears once one of its scenarios completed.
        if left == 0 {
            break;
        }
        out.push_str(&format!("\n{title}\n"));
        for (id, name, expected) in rows.iter().take(left) {
            let observed = changed
                .iter()
                .find(|(changed, _)| changed == id)
                .map_or(*expected, |(_, token)| token);
            let result = if observed == *expected {
                "EXPECTED"
            } else {
                unexpected += 1;
                "UNEXPECTED"
            };
            out.push_str(&format!(
                "  {id}  {name:<40}  expected {expected}  observed {observed}  {result}\n"
            ));
        }
        left = left.saturating_sub(rows.len());
    }
    out.push_str(&format!(
        "\nScenarios completed: {completed} of {total}\n\
         Expected observations: {}\nUnexpected observations: {unexpected}\n\
         Status: {status}\n{LIMITATIONS}",
        completed - unexpected
    ));
    out
}

/// Exit 1 with a partial report of `completed` scenarios and one error line
/// containing `reason`.
#[track_caller]
fn assert_incomplete(
    output: &Output,
    suite: &str,
    groups: &[(&str, &[Row])],
    changed: &[(&str, &str)],
    completed: usize,
    reason: &str,
) {
    let error = stderr(output);
    assert!(
        error.starts_with("error: ") && error.contains(reason) && error.lines().count() == 1,
        "stderr: {error}"
    );
    assert_eq!(
        stdout(output),
        report(suite, groups, changed, completed, "INCOMPLETE")
    );
    assert_eq!(output.status.code(), Some(1), "exit code");
}

/// Exit 3 with a complete report holding the unexpected observations.
#[track_caller]
fn assert_unexpected(
    output: &Output,
    suite: &str,
    groups: &[(&str, &[Row])],
    changed: &[(&str, &str)],
) {
    assert!(output.stderr.is_empty(), "stderr: {}", stderr(output));
    let total = groups.iter().map(|(_, rows)| rows.len()).sum();
    assert_eq!(
        stdout(output),
        report(suite, groups, changed, total, "COMPLETE")
    );
    assert_eq!(output.status.code(), Some(3), "exit code");
}

#[track_caller]
fn assert_expected(output: &Output, suite: &str, groups: &[(&str, &[Row])]) {
    assert!(output.stderr.is_empty(), "stderr: {}", stderr(output));
    let total = groups.iter().map(|(_, rows)| rows.len()).sum();
    assert_eq!(
        stdout(output),
        report(suite, groups, &[], total, "COMPLETE")
    );
    assert_eq!(output.status.code(), Some(0), "exit code");
    assert!(output.stdout.len() <= 8192, "report size");
}

// -------------------------------------------------------------------- CLI

#[test]
fn help_is_printed() {
    let tmp = TempDir::new();
    let output = command(&["resilience", "--help"], &tmp.0)
        .output()
        .expect("run");
    assert_eq!(stdout(&output), HELP);
    assert!(output.stderr.is_empty());
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn usage_errors_are_rejected_before_anything_runs() {
    let cases: [(&[&str], &str); 11] = [
        (&[], "error: missing resilience command"),
        (&["--help", "x"], "error: unexpected argument 'x'"),
        (&["probe"], "error: unrecognized resilience command 'probe'"),
        (&["run"], "error: missing option '--suite'"),
        (&["run", "--suite"], "error: missing value for '--suite'"),
        (&["run", "--suite", "tls"], "error: unknown suite 'tls'"),
        (&["run", "--suite", "KEM"], "error: unknown suite 'KEM'"),
        (
            &["run", "--suite", "\u{1b}[31m"],
            "error: unknown suite '\\u{1b}[31m'",
        ),
        (
            &["run", "--suite", "kem", "--suite", "kem"],
            "error: duplicate option '--suite'",
        ),
        (&["run", "kem"], "error: unexpected argument 'kem'"),
        (
            &["run", "--suite", "bad", "--verbose"],
            "error: unknown suite 'bad'",
        ),
    ];
    // A provider that would leave a trace if anything ran.
    let provider = fake(": > {here}/ran");
    for (args, line) in cases {
        let tmp = TempDir::new();
        let mut all = vec!["resilience"];
        all.extend_from_slice(args);
        let output = command(&all, &tmp.0)
            .env("PATH", &provider.0)
            .output()
            .expect("run");
        assert_eq!(stderr(&output), format!("{line}\n{USAGE}"), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_empty(&tmp.0);
    }
    assert!(!provider.join("ran").exists());
}

// ---------------------------------------------------- real provider outcomes

#[test]
fn kem_suite_observes_the_expected_behaviour() {
    assert_expected(&run("kem", None), "kem", &[KEM]);
}

#[test]
fn signature_suite_observes_the_expected_behaviour() {
    assert_expected(&run("signature", None), "signature", &[SIGNATURE]);
}

#[test]
fn secure_suite_observes_the_expected_behaviour() {
    assert_expected(&run("secure", None), "secure", &[SECURE]);
}

#[test]
fn proof_suite_observes_the_expected_behaviour() {
    assert_expected(&run("proof", None), "proof", &[PROOF]);
}

#[test]
fn all_suites_run_in_the_fixed_order_and_leave_the_directory_untouched() {
    let tmp = TempDir::new();
    let cwd = TempDir::new();
    let output = command(&["resilience", "run", "--suite", "all"], &tmp.0)
        .current_dir(&cwd.0)
        .output()
        .expect("run");
    // The exact report: no path, secret or artifact can be in it.
    assert_expected(&output, "all", &ALL);
    assert_empty(&tmp.0);
    assert_empty(&cwd.0);
}

#[test]
fn all_suites_stay_within_the_provider_call_limit() {
    let provider = fake("echo call >> {here}/calls");
    assert_expected(&run("all", Some(&provider)), "all", &ALL);
    let calls = fs::read_to_string(provider.join("calls"))
        .expect("calls")
        .lines()
        .count();
    println!("provider calls for --suite all: {calls}");
    assert!((18..=200).contains(&calls), "{calls} provider calls");
}

// ------------------------------------------------------------ infrastructure

#[test]
fn a_provider_that_cannot_be_opened_gives_no_report() {
    let missing = TempDir::new();
    let unsupported = fake("echo 'OpenSSL 3.4.0 1 Jan 2024'; exit 0");
    for (provider, message) in [
        (
            &missing,
            "error: OpenSSL provider not found: no 'openssl' executable on PATH\n",
        ),
        (
            &unsupported,
            "error: unsupported OpenSSL provider: OpenSSL 3.5.0 or later is required\n",
        ),
    ] {
        let output = run("kem", Some(provider));
        assert_eq!(stderr(&output), message);
        assert!(output.stdout.is_empty());
        assert_eq!(output.status.code(), Some(1));
    }
}

#[test]
fn a_provider_failure_is_not_a_rejection() {
    for action in ["exit 1", "exit 7", "kill -9 $$"] {
        let provider = intercept("*-decap*/K2.out/*", action);
        assert_incomplete(
            &run("kem", Some(&provider)),
            "kem",
            &[KEM],
            &[],
            1,
            "K2: provider operation failed: decapsulation",
        );
    }
}

#[test]
fn a_provider_timeout_stops_the_run() {
    let provider = intercept("*-decap*/K2.out/*", "exec /usr/bin/sleep 30");
    assert_incomplete(
        &run("all", Some(&provider)),
        "all",
        &ALL,
        &[],
        1,
        "K2: provider did not finish within 10 seconds and was terminated",
    );
}

#[test]
fn an_output_overflow_stops_the_run() {
    let provider = intercept(
        "*-decap*/K1.out/*",
        "while :; do echo xxxxxxxxxxxxxxxx; done",
    );
    assert_incomplete(
        &run("kem", Some(&provider)),
        "kem",
        &[KEM],
        &[],
        0,
        "K1: provider output exceeded 262144 bytes",
    );
}

#[test]
fn a_verification_answer_that_is_not_recognized_is_not_a_refusal() {
    for action in [
        "exit 1",
        "echo 'Signature Verification Failure'; exit 2",
        "echo 'Signature Verified Successfully'; exit 1",
    ] {
        let provider = intercept("*-verify*S2.message*", action);
        assert_incomplete(
            &run("signature", Some(&provider)),
            "signature",
            &[SIGNATURE],
            &[],
            1,
            "S2: provider operation failed: verification",
        );
    }
}

#[test]
fn only_the_decryption_exit_status_4_is_a_refusal() {
    for action in ["exit 1", "exit 2", "kill -9 $$"] {
        let provider = intercept("*-decrypt*/C2.out/*", action);
        assert_incomplete(
            &run("secure", Some(&provider)),
            "secure",
            &[SECURE],
            &[],
            1,
            "C2: decryption failed",
        );
    }
}

#[test]
fn an_inspection_that_crashes_is_not_a_profile_rejection() {
    for action in ["exit 2", "kill -9 $$"] {
        let provider = intercept("asn1parse*/C3.out/*", action);
        assert_incomplete(
            &run("secure", Some(&provider)),
            "secure",
            &[SECURE],
            &[],
            2,
            "C3: envelope does not match the required CMS profile",
        );
    }
}

/// What a real OpenSSL 4.0.4 `asn1parse` prints for a truncated envelope.
const ASN1_PARSE_ERROR: &str = "00937239F37F0000:error:0680009B:asn1 encoding routines:\
                                ASN1_get_object:too long:crypto/asn1/asn1_lib.c:95:";

/// A provider whose C3 inspection prints `lines` to stderr and exits `code`.
fn failing_inspection(lines: &[&str], code: u8) -> TempDir {
    let prints: String = lines
        .iter()
        .map(|line| format!("printf '%s\\n' \"{line}\" >&2; "))
        .collect();
    intercept("asn1parse*/C3.out/*", &format!("{prints}exit {code}"))
}

#[test]
fn an_exit_1_inspection_without_a_parse_error_is_not_a_profile_rejection() {
    let open = "Can't open x for reading, Permission denied";
    let system = "0033B1E3797F0000:error:8000000D:system library:BIO_new_file:Permission denied:crypto/bio/bss_file.c:73:";
    let bio = "0033B1E3797F0000:error:10080002:BIO routines:file_read:system lib:crypto/bio/bss_file.c:157:";
    let cases: [&[&str]; 7] = [
        &[],
        &["Error: offset out of range"],
        &[open, system],
        &[bio],
        &[ASN1_PARSE_ERROR, system],
        &["Error: offset out of range", ASN1_PARSE_ERROR],
        &["something asn1 encoding routines: unrelated"],
    ];
    for lines in cases {
        assert_incomplete(
            &run("secure", Some(&failing_inspection(lines, 1))),
            "secure",
            &[SECURE],
            &[],
            2,
            "C3: envelope does not match the required CMS profile",
        );
    }
}

#[test]
fn a_demonstrated_parse_error_is_a_profile_rejection() {
    let provider = failing_inspection(&[ASN1_PARSE_ERROR], 1);
    assert_expected(&run("secure", Some(&provider)), "secure", &[SECURE]);
}

#[test]
fn a_parse_error_message_with_another_exit_status_is_not_a_profile_rejection() {
    let provider = failing_inspection(&[ASN1_PARSE_ERROR], 2);
    assert_incomplete(
        &run("secure", Some(&provider)),
        "secure",
        &[SECURE],
        &[],
        2,
        "C3: envelope does not match the required CMS profile",
    );
}

#[test]
fn a_digest_failure_stops_the_proof_suite() {
    let provider = intercept("dgst*/P2.snapshot/*", "exit 1");
    assert_incomplete(
        &run("proof", Some(&provider)),
        "proof",
        &[PROOF],
        &[],
        1,
        "P2: provider operation failed: digest",
    );
}

#[test]
fn a_failed_control_invalidates_the_suite() {
    let provider = intercept("*-decrypt*/C1.out/*", "exit 4");
    assert_incomplete(
        &run("secure", Some(&provider)),
        "secure",
        &[SECURE],
        &[("C1", "REFUSED_BY_PROVIDER")],
        1,
        "control C1 did not observe ACCEPTED",
    );
    let provider = intercept(
        "*-verify*/sig.signed/*",
        "echo 'Signature Verification Failure'; exit 1",
    );
    assert_incomplete(
        &run("signature", Some(&provider)),
        "signature",
        &[SIGNATURE],
        &[("S1", "REFUSED_BY_PROVIDER")],
        1,
        "control S1 did not observe ACCEPTED",
    );
}

#[test]
fn an_unrelated_secret_in_the_kem_control_invalidates_the_suite() {
    let provider = intercept(
        "*-decap*/K1.out/*",
        "printf '%032d' 0 > \"$secret\"; exit 0",
    );
    assert_incomplete(
        &run("kem", Some(&provider)),
        "kem",
        &[KEM],
        &[("K1", "IMPLICIT_REJECTION")],
        1,
        "control K1 did not observe ACCEPTED",
    );
}

// ---------------------------------------------------- unexpected observations

#[test]
fn an_unexpected_acceptance_exits_3() {
    let provider = intercept(
        "*-verify*S2.message*",
        "echo 'Signature Verified Successfully'; exit 0",
    );
    assert_unexpected(
        &run("signature", Some(&provider)),
        "signature",
        &[SIGNATURE],
        &[("S2", "ACCEPTED")],
    );
}

#[test]
fn an_equal_secret_where_implicit_rejection_is_expected_exits_3() {
    let provider = intercept(
        "*-decap*/K2.out/*",
        "/usr/bin/cp \"${secret%/*}/../kem.enc/shared-secret.bin\" \"$secret\"; exit 0",
    );
    assert_unexpected(
        &run("kem", Some(&provider)),
        "kem",
        &[KEM],
        &[("K2", "ACCEPTED")],
    );
}

#[test]
fn an_accepted_modified_envelope_exits_3() {
    let provider = intercept("*-decrypt*/C2.out/*", "printf '%064d' 0 > \"$out\"; exit 0");
    assert_unexpected(
        &run("secure", Some(&provider)),
        "secure",
        &[SECURE],
        &[("C2", "ACCEPTED")],
    );
}

#[test]
fn plaintext_left_by_a_rejected_operation_is_reported() {
    let provider = intercept(
        "*-decrypt*/C2.out/*",
        "echo leak > \"${out%/*}/plaintext.bin\"; exit 4",
    );
    assert_unexpected(
        &run("secure", Some(&provider)),
        "secure",
        &[SECURE],
        &[("C2", "UNEXPECTED_ARTIFACT")],
    );
}

#[test]
fn a_file_left_by_an_unrecognized_failure_does_not_make_it_a_rejection() {
    let provider = intercept(
        "*-decrypt*/C2.out/*",
        "echo leak > \"${out%/*}/plaintext.bin\"; exit 1",
    );
    assert_incomplete(
        &run("secure", Some(&provider)),
        "secure",
        &[SECURE],
        &[],
        1,
        "C2: decryption failed",
    );
}

#[test]
fn an_unreadable_output_directory_is_not_read_as_empty() {
    let provider = intercept(
        "*-decrypt*/C2.out/*",
        "echo leak > \"${out%/*}/plaintext.bin\"; /usr/bin/chmod 000 \"${out%/*}\"; exit 4",
    );
    let tmp = TempDir::new();
    let output = command(&["resilience", "run", "--suite", "secure"], &tmp.0)
        .env("PATH", &provider.0)
        .output()
        .expect("run");
    let left: Vec<PathBuf> = fs::read_dir(&tmp.0)
        .expect("read")
        .map(|entry| entry.expect("entry").path())
        .collect();
    for workspace in &left {
        let _ = fs::set_permissions(workspace.join("C2.out"), fs::Permissions::from_mode(0o700));
    }
    assert_eq!(left.len(), 1, "the workspace stays");
    assert_eq!(
        stderr(&output),
        format!(
            "error: C2: cannot read the output directory '{}'\n\
             error: cannot remove the temporary workspace '{}'\n",
            text(&left[0].join("C2.out")),
            text(&left[0])
        )
    );
    assert_eq!(
        stdout(&output),
        report("secure", &[SECURE], &[], 1, "INCOMPLETE")
    );
    assert_eq!(output.status.code(), Some(1), "exit code");
}

#[test]
fn a_different_rejection_mechanism_is_unexpected() {
    let provider = intercept(
        "*-verify*-pubin*.snapshot/*",
        "echo 'Signature Verified Successfully'; exit 0",
    );
    assert_unexpected(
        &run("proof", Some(&provider)),
        "proof",
        &[PROOF],
        &[
            ("P3", "REJECTED_BY_DIGEST_CHECK"),
            ("P4", "ACCEPTED"),
            ("P5", "ACCEPTED"),
        ],
    );
}

#[test]
fn an_infrastructure_failure_takes_precedence_over_an_unexpected_observation() {
    let provider = fake(
        "case \"$*\" in\n\
         *-verify*S2.message*) echo 'Signature Verified Successfully'; exit 0 ;;\n\
         *-verify*S3.signature*) exit 7 ;;\nesac",
    );
    assert_incomplete(
        &run("signature", Some(&provider)),
        "signature",
        &[SIGNATURE],
        &[("S2", "ACCEPTED")],
        2,
        "S3: provider operation failed: verification",
    );
}

// --------------------------------------------------------- cleanup and output

#[test]
fn a_cleanup_failure_is_reported_and_exits_1() {
    let provider = intercept(
        "genpkey*/kem.key/private.pem",
        "d=${out%/*}/../stuck; /usr/bin/mkdir \"$d\"; : > \"$d/f\"; /usr/bin/chmod 500 \"$d\"",
    );
    let tmp = TempDir::new();
    let output = command(&["resilience", "run", "--suite", "kem"], &tmp.0)
        .env("PATH", &provider.0)
        .output()
        .expect("run");
    let left: Vec<PathBuf> = fs::read_dir(&tmp.0)
        .expect("read")
        .map(|entry| entry.expect("entry").path())
        .collect();
    for workspace in &left {
        let _ = fs::set_permissions(workspace.join("stuck"), fs::Permissions::from_mode(0o700));
    }
    assert_eq!(left.len(), 1, "the workspace stays");
    assert_eq!(
        stderr(&output),
        format!(
            "error: cannot remove the temporary workspace '{}'\n",
            text(&left[0])
        )
    );
    assert_eq!(stdout(&output), report("kem", &[KEM], &[], 4, "INCOMPLETE"));
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn the_workspace_is_private_and_files_are_owner_only() {
    // Lists every mode in the workspace when the last KEM scenario inspects
    // its key, then lets the real provider continue.
    let provider = intercept(
        "pkey*/kem.key/private.pem*-text_pub*",
        "/usr/bin/find {here}/tmp -mindepth 1 -printf '%y %m\\n' >> {here}/modes",
    );
    let tmp = provider.join("tmp");
    fs::create_dir(&tmp).expect("tmp");
    let output = command(&["resilience", "run", "--suite", "kem"], &tmp)
        .env("PATH", &provider.0)
        .output()
        .expect("run");
    assert_expected(&output, "kem", &[KEM]);
    assert_empty(&tmp);
    let modes = fs::read_to_string(provider.join("modes")).expect("modes");
    assert!(modes.lines().count() > 3, "{modes}");
    for line in modes.lines() {
        assert!(line == "d 700" || line == "f 600", "{modes}");
    }
}

#[test]
fn a_relative_temporary_directory_is_refused() {
    let cwd = TempDir::new();
    let output = command(&["resilience", "run", "--suite", "kem"], Path::new("."))
        .current_dir(&cwd.0)
        .output()
        .expect("run");
    assert_incomplete(
        &output,
        "kem",
        &[KEM],
        &[],
        0,
        "temporary directory is not an absolute path",
    );
    assert_empty(&cwd.0);
}

#[test]
fn a_failed_stdout_write_exits_1() {
    let tmp = TempDir::new();
    let output = command(&["resilience", "run", "--suite", "kem"], &tmp.0)
        .stdout(File::options().write(true).open("/dev/full").expect("full"))
        .output()
        .expect("run");
    assert_eq!(stderr(&output), "error: cannot write to standard output\n");
    assert_eq!(output.status.code(), Some(1));
    assert_empty(&tmp.0);
}
