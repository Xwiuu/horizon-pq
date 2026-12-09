//! Integration tests for `horizon-pq sig`, run against the compiled binary.
//!
//! Real operations need OpenSSL >= 3.5 on PATH. Provider failures use an
//! `openssl` shell script alone on PATH. Keys and signatures are generated at
//! test time in temporary directories and compared with `assert!(a == b)`
//! only, so a failure never prints their bytes.

use std::env;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

/// (algorithm, signature size)
const SETS: [(&str, u64); 3] = [
    ("ML-DSA-44", 2420),
    ("ML-DSA-65", 3309),
    ("ML-DSA-87", 4627),
];

const SIG_USAGE: &str = "\
Usage: horizon-pq sig --help
       horizon-pq sig keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq sig verify --public-key <FILE> --input <FILE> --signature <FILE>
";

const SIG_HELP: &str = "\
Generate ML-DSA keys, sign a file and verify a signature through the OpenSSL
provider found on PATH (OpenSSL 3.5.0 or later). HORIZON-PQ implements no
cryptography. Experimental: not qualified for production cryptographic
protection. Offline.

Usage: horizon-pq sig --help
       horizon-pq sig keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq sig verify --public-key <FILE> --input <FILE> --signature <FILE>

Arguments:
  ALGORITHM              ML-DSA-44, ML-DSA-65 or ML-DSA-87 (case-insensitive)
  --out-dir <DIRECTORY>  New directory to create with mode 0700; it must not
                         exist and its parent must exist
  --public-key <FILE>    ML-DSA public key, PEM SubjectPublicKeyInfo
  --private-key <FILE>   ML-DSA private key, unencrypted PKCS#8 PEM
  --input <FILE>         File to sign or verify, at most 16777216 bytes
  --signature <FILE>     Raw signature produced by sign

Signing mode: pure ML-DSA over the exact file bytes, empty context string,
hedged (randomized), so repeated signatures of one file differ.

Output files, mode 0600:
  keygen   private.pem, public.pem
  sign     signature.bin
  verify   none

Exit status:
  0  Operation completed, or the signature is VALID
  1  Provider missing or unsupported, provider failure, timeout, output limit,
     filesystem failure or invalid artifact
  2  Usage error
  3  Signature INVALID
";

// ---------------------------------------------------------------- helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-sig-test-{}-{}",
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
        // Test directories may hold chmod 000 entries.
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn hpq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn hpq_in(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("failed to execute horizon-pq")
}

fn hpq_with_path(path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .env("PATH", path)
        .output()
        .expect("failed to execute horizon-pq")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[track_caller]
fn assert_ok(output: &Output) {
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(output));
    assert!(output.stderr.is_empty(), "stderr: {}", stderr(output));
}

/// Exit 1 with exactly this stderr and nothing on stdout.
#[track_caller]
fn assert_failure(output: &Output, message: &str) {
    assert_eq!(stderr(output), format!("error: {message}\n"));
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert_eq!(output.status.code(), Some(1), "exit code");
}

#[track_caller]
fn assert_usage(output: &Output, first_line: &str) {
    assert_eq!(stderr(output), format!("{first_line}\n{SIG_USAGE}"));
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert_eq!(output.status.code(), Some(2), "exit code");
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn size(path: &Path) -> u64 {
    fs::metadata(path).expect("metadata").len()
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

/// Runs the real provider directly; the arguments never include secrets.
#[track_caller]
fn openssl(args: &[&str]) {
    let output = Command::new(real_openssl())
        .args(args)
        .output()
        .expect("run openssl");
    assert!(output.status.success(), "direct openssl {args:?} failed");
}

/// A directory holding an `openssl` shell script, to be alone on PATH. The
/// script runs without an environment, so it uses builtins and full paths.
/// `{real}` and `{here}` stand for the real provider and the directory.
fn fake(script: &str) -> TempDir {
    let directory = TempDir::new();
    let path = directory.join("openssl");
    let script = script
        .replace("{real}", text(&real_openssl()))
        .replace("{here}", text(&directory.0));
    fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    directory
}

/// Nothing but the expected entries remain in `directory`.
#[track_caller]
fn assert_entries(directory: &Path, expected: &[&str]) {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    names.sort();
    assert_eq!(names, expected);
}

const LIMITATIONS_VERIFY_ONLY: &str = "\
\x20 A VALID outcome means only that the signature verifies for this input under
  this public key; INVALID also covers a failure inside the provider's
  verification call.
";

const LIMITATIONS_COMMON: &str = "\
\x20 A signature does not establish the signer's real-world identity,
  certificate trust, authorization or confidentiality.
  The private key is stored unencrypted; file permissions alone do not
  provide comprehensive key protection. Files are not securely erased.
  The ML-DSA primitive is provided by OpenSSL; HORIZON-PQ implements no
  cryptography and claims no FIPS 140 module validation. Experimental: not
  qualified for production cryptographic protection.
";

fn limitations(verify: bool) -> String {
    let mut out = String::from("\nLimitations:\n");
    if verify {
        out.push_str(LIMITATIONS_VERIFY_ONLY);
    }
    out.push_str(LIMITATIONS_COMMON);
    out
}

fn header(title: &str, operation: &str, algorithm: &str) -> String {
    format!(
        "HORIZON-PQ ML-DSA {title}\nOperation: {operation}\nAlgorithm: {algorithm}\nProvider: {} ({})\n",
        provider_line(),
        real_openssl().display()
    )
}

fn keygen_report(algorithm: &str, out: &Path, public_len: u64) -> String {
    let d = out.display();
    header("key generation", "keygen", algorithm)
        + &format!(
            "Output directory: {d} (mode 0700)\n\
             Private key file: {d}/private.pem (PKCS#8 PEM, unencrypted, mode 0600)\n\
             Public key file: {d}/public.pem ({public_len} bytes, mode 0600)\n\
             Status: COMPLETE\n"
        )
        + &limitations(false)
}

fn sign_report(
    algorithm: &str,
    private: &Path,
    input: &Path,
    input_len: u64,
    out: &Path,
    sig_len: u64,
) -> String {
    let d = out.display();
    header("signing", "sign", algorithm)
        + &format!(
            "Private key: {}\n\
             Input: {} ({input_len} bytes)\n\
             Output directory: {d} (mode 0700)\n\
             Signature file: {d}/signature.bin ({sig_len} bytes, mode 0600)\n\
             Signing mode: pure ML-DSA, empty context, hedged (randomized)\n\
             Status: COMPLETE\n",
            private.display(),
            input.display()
        )
        + &limitations(false)
}

fn verify_report(
    algorithm: &str,
    public: &Path,
    input: &Path,
    signature: &Path,
    reason: Option<&str>,
) -> String {
    let outcome = match reason {
        None => "Outcome: VALID\n".to_owned(),
        Some(reason) => format!("Outcome: INVALID\nReason: {reason}\n"),
    };
    header("verification", "verify", algorithm)
        + &format!(
            "Public key: {}\nInput: {} ({} bytes)\nSignature: {} ({} bytes)\n",
            public.display(),
            input.display(),
            size(input),
            signature.display(),
            size(signature)
        )
        + &outcome
        + &limitations(true)
}

/// A generated ML-DSA key pair and a message, kept in a temporary directory.
struct Keys {
    dir: TempDir,
    private: PathBuf,
    public: PathBuf,
    message: PathBuf,
}

fn keys(algorithm: &str) -> Keys {
    let dir = TempDir::new();
    let out = dir.join("keys");
    assert_ok(&hpq(&["sig", "keygen", algorithm, "--out-dir", text(&out)]));
    let message = dir.join("message.txt");
    fs::write(&message, b"HORIZON-PQ test message\n").expect("write message");
    Keys {
        private: out.join("private.pem"),
        public: out.join("public.pem"),
        message,
        dir,
    }
}

fn sign_args(private: &Path, input: &Path, out: &Path) -> Output {
    hpq(&[
        "sig",
        "sign",
        "--private-key",
        text(private),
        "--input",
        text(input),
        "--out-dir",
        text(out),
    ])
}

fn verify_args(public: &Path, input: &Path, signature: &Path) -> Output {
    hpq(&[
        "sig",
        "verify",
        "--public-key",
        text(public),
        "--input",
        text(input),
        "--signature",
        text(signature),
    ])
}

/// Signs the key set's message into `<name>/signature.bin`.
fn sign(keys: &Keys, name: &str) -> PathBuf {
    let out = keys.dir.join(name);
    assert_ok(&sign_args(&keys.private, &keys.message, &out));
    out.join("signature.bin")
}

fn write(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write");
    path
}

#[track_caller]
fn assert_invalid(output: &Output, algorithm: &str, files: [&Path; 3], reason: &str) {
    assert_eq!(
        stdout(output),
        verify_report(algorithm, files[0], files[1], files[2], Some(reason))
    );
    assert!(output.stderr.is_empty(), "stderr: {}", stderr(output));
    assert_eq!(output.status.code(), Some(3), "exit code");
}

const REFUSED: &str = "the provider reported a verification failure";

// ------------------------------------------------------------------ usage

#[test]
fn sig_help_is_printed_on_stdout() {
    let output = hpq(&["sig", "--help"]);
    assert_eq!(stdout(&output), SIG_HELP);
    assert!(output.stderr.is_empty());
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn usage_errors_print_the_sig_usage_and_exit_2() {
    let cases: &[(&[&str], &str)] = &[
        (&["sig"], "error: missing sig command"),
        (&["sig", "bogus"], "error: unrecognized sig command 'bogus'"),
        (
            &["sig", "bogus\u{1b}[31m"],
            "error: unrecognized sig command 'bogus\\u{1b}[31m'",
        ),
        (
            &["sig", "--help", "extra"],
            "error: unexpected argument 'extra'",
        ),
        (
            &["sig", "keygen", "--help"],
            "error: unexpected argument '--help'",
        ),
        (
            &["sig", "keygen", "--out-dir", "x"],
            "error: missing algorithm",
        ),
        (&["sig", "keygen"], "error: missing algorithm"),
        (
            &["sig", "keygen", "ML-DSA-65"],
            "error: missing option '--out-dir'",
        ),
        (
            &["sig", "keygen", "ML-DSA-65", "--out-dir"],
            "error: missing value for '--out-dir'",
        ),
        (
            &[
                "sig",
                "keygen",
                "ML-DSA-65",
                "--out-dir",
                "x",
                "--out-dir",
                "y",
            ],
            "error: duplicate option '--out-dir'",
        ),
        (
            &["sig", "keygen", "ML-DSA-65", "--out-dir", ""],
            "error: empty value for '--out-dir'",
        ),
        (
            &["sig", "keygen", "ML-DSA-65", "extra", "--out-dir", "x"],
            "error: unexpected argument 'extra'",
        ),
        (
            &["sig", "keygen", "ML-DSA-65", "--out-dir=x"],
            "error: unexpected argument '--out-dir=x'",
        ),
        (
            &["sig", "keygen", "nope", "--out-dir", "x"],
            "error: unknown algorithm 'nope'",
        ),
        (
            &["sig", "keygen", "ml-kem-768", "--out-dir", "x"],
            "error: unsupported algorithm for sig: 'ML-KEM-768' (supported: ML-DSA-44, ML-DSA-65, ML-DSA-87)",
        ),
        (
            &["sig", "keygen", "x25519", "--out-dir", "x"],
            "error: unsupported algorithm for sig: 'X25519' (supported: ML-DSA-44, ML-DSA-65, ML-DSA-87)",
        ),
        (&["sig", "sign"], "error: missing option '--private-key'"),
        (
            &["sig", "sign", "--private-key", "k", "--out-dir", "d"],
            "error: missing option '--input'",
        ),
        (
            &["sig", "sign", "--input", "m", "--private-key", "k"],
            "error: missing option '--out-dir'",
        ),
        (
            &["sig", "sign", "--private-key", "k", "--input"],
            "error: missing value for '--input'",
        ),
        (
            &[
                "sig",
                "sign",
                "--private-key",
                "",
                "--input",
                "m",
                "--out-dir",
                "d",
            ],
            "error: empty value for '--private-key'",
        ),
        (
            &["sig", "sign", "--private-key", "k", "--private-key", "j"],
            "error: duplicate option '--private-key'",
        ),
        (
            &[
                "sig",
                "sign",
                "ML-DSA-65",
                "--private-key",
                "k",
                "--input",
                "m",
                "--out-dir",
                "d",
            ],
            "error: unexpected argument 'ML-DSA-65'",
        ),
        (
            &[
                "sig",
                "sign",
                "--private-key",
                "k",
                "--input",
                "m",
                "--out-dir",
                "d",
                "--signature",
                "s",
            ],
            "error: unexpected argument '--signature'",
        ),
        (&["sig", "verify"], "error: missing option '--public-key'"),
        (
            &["sig", "verify", "--public-key", "p", "--signature", "s"],
            "error: missing option '--input'",
        ),
        (
            &["sig", "verify", "--public-key", "p", "--input", "m"],
            "error: missing option '--signature'",
        ),
        (
            &[
                "sig",
                "verify",
                "--public-key",
                "p",
                "--input",
                "m",
                "--signature",
            ],
            "error: missing value for '--signature'",
        ),
        (
            &["sig", "verify", "--public-key", "p", "--public-key", "q"],
            "error: duplicate option '--public-key'",
        ),
        (
            &[
                "sig",
                "verify",
                "--public-key",
                "p",
                "--input",
                "m",
                "--signature",
                "s",
                "--out-dir",
                "d",
            ],
            "error: unexpected argument '--out-dir'",
        ),
    ];
    for (args, first_line) in cases {
        assert_usage(&hpq(args), first_line);
    }
}

#[test]
fn the_root_help_lists_the_sig_commands() {
    let output = hpq(&["--help"]);
    let text = stdout(&output);
    for line in [
        "       horizon-pq sig --help\n",
        "       horizon-pq sig keygen <ALGORITHM> --out-dir <DIRECTORY>\n",
        "       horizon-pq sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>\n",
        "       horizon-pq sig verify --public-key <FILE> --input <FILE> --signature <FILE>\n",
        "  sig        Run experimental ML-DSA signing and verification through OpenSSL\n",
    ] {
        assert!(text.contains(line), "missing: {line}");
    }
}

// ------------------------------------------------------- real operations

#[test]
fn keygen_creates_private_artifacts_for_every_parameter_set() {
    for (algorithm, _) in SETS {
        let tmp = TempDir::new();
        let out = tmp.join("keys");
        let output = hpq(&["sig", "keygen", algorithm, "--out-dir", text(&out)]);
        let public = out.join("public.pem");
        assert_eq!(
            stdout(&output),
            keygen_report(algorithm, &out, size(&public))
        );
        assert_ok(&output);
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join("private.pem")), 0o600);
        assert_eq!(mode(&public), 0o600);
        let head = fs::read(&public).expect("read");
        assert!(head.starts_with(b"-----BEGIN PUBLIC KEY-----\n"));
        let private = fs::read(out.join("private.pem")).expect("read");
        assert!(private.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
        let names: Vec<_> = fs::read_dir(&out).expect("dir").collect();
        assert_eq!(names.len(), 2);
    }
}

#[test]
fn algorithm_names_are_case_insensitive_and_reported_canonically() {
    let tmp = TempDir::new();
    let out = tmp.join("keys");
    let output = hpq(&["sig", "keygen", "ml-dsa-65", "--out-dir", text(&out)]);
    assert!(stdout(&output).contains("Algorithm: ML-DSA-65\n"));
    assert_ok(&output);
}

#[test]
fn sign_and_verify_round_trip_for_every_parameter_set() {
    for (algorithm, sig_len) in SETS {
        let keys = keys(algorithm);
        let out = keys.dir.join("signed");
        let output = sign_args(&keys.private, &keys.message, &out);
        assert_eq!(
            stdout(&output),
            sign_report(
                algorithm,
                &keys.private,
                &keys.message,
                size(&keys.message),
                &out,
                sig_len
            )
        );
        assert_ok(&output);
        let signature = out.join("signature.bin");
        assert_eq!(size(&signature), sig_len);
        assert_eq!(mode(&signature), 0o600);
        assert_eq!(mode(&out), 0o700);
        assert_entries(&out, &["signature.bin"]);
        let verdict = verify_args(&keys.public, &keys.message, &signature);
        assert_eq!(
            stdout(&verdict),
            verify_report(algorithm, &keys.public, &keys.message, &signature, None)
        );
        assert_ok(&verdict);
    }
}

#[test]
fn empty_and_binary_inputs_are_signed_and_verified() {
    let keys = keys("ML-DSA-44");
    let binary: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
    for (name, bytes) in [("empty", Vec::new()), ("binary", binary)] {
        let message = write(&keys.dir, name, &bytes);
        let out = keys.dir.join(format!("out-{name}"));
        let output = sign_args(&keys.private, &message, &out);
        assert!(
            stdout(&output).contains(&format!("({} bytes)\n", bytes.len())),
            "{name}"
        );
        assert_ok(&output);
        let signature = out.join("signature.bin");
        let verdict = verify_args(&keys.public, &message, &signature);
        assert_ok(&verdict);
        assert!(stdout(&verdict).contains("Outcome: VALID\n"));
    }
}

#[test]
fn an_input_of_exactly_16_mib_is_accepted() {
    let keys = keys("ML-DSA-44");
    let message = keys.dir.join("big.bin");
    File::create(&message)
        .expect("create")
        .set_len(16 * 1024 * 1024)
        .expect("set_len");
    let out = keys.dir.join("out");
    assert_ok(&sign_args(&keys.private, &message, &out));
    assert_ok(&verify_args(
        &keys.public,
        &message,
        &out.join("signature.bin"),
    ));
}

#[test]
fn repeated_signatures_of_one_message_differ_but_both_verify() {
    let keys = keys("ML-DSA-65");
    let first = sign(&keys, "one");
    let second = sign(&keys, "two");
    assert!(
        fs::read(&first).expect("read") != fs::read(&second).expect("read"),
        "hedged signing must be randomized"
    );
    assert_ok(&verify_args(&keys.public, &keys.message, &first));
    assert_ok(&verify_args(&keys.public, &keys.message, &second));
}

#[test]
fn a_modified_message_signature_or_key_is_invalid_with_exit_3() {
    for (algorithm, _) in SETS {
        let keys = keys(algorithm);
        let signature = sign(&keys, "s");
        let other = self::keys(algorithm);

        let message = write(&keys.dir, "other.txt", b"HORIZON-PQ test message!\n");
        let output = verify_args(&keys.public, &message, &signature);
        assert_invalid(
            &output,
            algorithm,
            [&keys.public, &message, &signature],
            REFUSED,
        );

        let mut bytes = fs::read(&signature).expect("read");
        bytes[10] ^= 0x01;
        let flipped = write(&keys.dir, "flipped.bin", &bytes);
        assert_invalid(
            &verify_args(&keys.public, &keys.message, &flipped),
            algorithm,
            [&keys.public, &keys.message, &flipped],
            REFUSED,
        );

        assert_invalid(
            &verify_args(&other.public, &keys.message, &signature),
            algorithm,
            [&other.public, &keys.message, &signature],
            REFUSED,
        );
    }
}

#[test]
fn a_signature_of_the_wrong_size_is_invalid_without_a_provider_verify_call() {
    let keys65 = keys("ML-DSA-65");
    let keys44 = keys("ML-DSA-44");
    let signature44 = sign(&keys44, "s");
    let signature65 = sign(&keys65, "s");
    let bytes = fs::read(&signature65).expect("read");
    let truncated = write(&keys65.dir, "truncated.bin", &bytes[..bytes.len() - 1]);
    let mut longer = bytes.clone();
    longer.push(0);
    let oversized = write(&keys65.dir, "oversized.bin", &longer);
    let empty = write(&keys65.dir, "empty.bin", b"");

    let provider = fake(
        "case \"$1\" in pkeyutl) echo called >> {here}/verify-calls;; esac\nexec {real} \"$@\"",
    );
    let check = |signature: &Path, found: u64| {
        let output = hpq_with_path(
            &provider.0,
            &[
                "sig",
                "verify",
                "--public-key",
                text(&keys65.public),
                "--input",
                text(&keys65.message),
                "--signature",
                text(signature),
            ],
        );
        // `hpq_with_path` leaves only the fake on PATH: the report names it.
        let report = stdout(&output);
        assert!(
            report.contains(&format!(
                "Reason: signature is {found} bytes; ML-DSA-65 signatures are 3309 bytes\n"
            )),
            "report: {report}"
        );
        assert!(report.contains("Outcome: INVALID\n"));
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stderr.is_empty());
    };
    check(&signature44, 2420);
    check(&truncated, 3308);
    check(&oversized, 3310);
    check(&empty, 0);
    assert!(
        !provider.join("verify-calls").exists(),
        "no provider verify call may be made"
    );
}

#[test]
fn a_signature_file_beyond_16384_bytes_is_an_input_error() {
    let keys = keys("ML-DSA-44");
    let big = write(&keys.dir, "big.bin", &vec![0u8; 16_385]);
    assert_failure(
        &verify_args(&keys.public, &keys.message, &big),
        &format!("signature '{}' exceeds 16384 bytes", big.display()),
    );
    let exact = write(&keys.dir, "exact.bin", &vec![0u8; 16_384]);
    let output = verify_args(&keys.public, &keys.message, &exact);
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn verify_creates_no_file_or_directory() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let work = TempDir::new();
    let before = fs::read_dir(&keys.dir.0).expect("dir").count();
    let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .current_dir(&work.0)
        .args([
            "sig",
            "verify",
            "--public-key",
            text(&keys.public),
            "--input",
            text(&keys.message),
            "--signature",
            text(&signature),
        ])
        .output()
        .expect("run");
    assert_ok(&output);
    assert_entries(&work.0, &[]);
    assert_eq!(fs::read_dir(&keys.dir.0).expect("dir").count(), before);
    // The INVALID path creates nothing either.
    let other = write(&keys.dir, "other.txt", b"x");
    let before = fs::read_dir(&keys.dir.0).expect("dir").count();
    let output = verify_args(&keys.public, &other, &signature);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(fs::read_dir(&keys.dir.0).expect("dir").count(), before);
}

#[test]
fn relative_paths_with_spaces_and_dashes_are_reported_absolute() {
    let keys = keys("ML-DSA-44");
    let work = TempDir::new();
    let sub = work.join("a dir");
    fs::create_dir(&sub).expect("mkdir");
    fs::copy(&keys.private, sub.join("-private.pem")).expect("copy");
    fs::copy(&keys.public, sub.join("-public.pem")).expect("copy");
    fs::copy(&keys.message, sub.join("-m.txt")).expect("copy");
    let output = hpq_in(
        &sub,
        &[
            "sig",
            "sign",
            "--private-key",
            "-private.pem",
            "--input",
            "-m.txt",
            "--out-dir",
            "-out",
        ],
    );
    assert_ok(&output);
    let report = stdout(&output);
    let base = fs::canonicalize(&sub).expect("canonical");
    assert!(report.contains(&format!("Private key: {}/-private.pem\n", base.display())));
    assert!(report.contains(&format!("Output directory: {}/-out ", base.display())));
    let output = hpq_in(
        &sub,
        &[
            "sig",
            "verify",
            "--public-key",
            "-public.pem",
            "--input",
            "-m.txt",
            "--signature",
            "-out/signature.bin",
        ],
    );
    assert_ok(&output);
    assert!(stdout(&output).contains(&format!(
        "Signature: {}/-out/signature.bin (",
        base.display()
    )));
}

// ------------------------------------------------------ key validation

/// Generates a non-ML-DSA key pair with the real provider.
fn foreign_pair(tmp: &TempDir, algorithm: &str) -> (PathBuf, PathBuf) {
    let private = tmp.join(format!("{algorithm}.pem"));
    let public = tmp.join(format!("{algorithm}.pub.pem"));
    let mut args = vec!["genpkey", "-algorithm", algorithm, "-out", text(&private)];
    if algorithm == "RSA" {
        args.extend(["-pkeyopt", "rsa_keygen_bits:2048"]);
    }
    openssl(&args);
    openssl(&[
        "pkey",
        "-in",
        text(&private),
        "-pubout",
        "-out",
        text(&public),
    ]);
    (private, public)
}

#[test]
fn non_ml_dsa_keys_are_rejected() {
    let keys = keys("ML-DSA-65");
    let signature = sign(&keys, "s");
    let tmp = TempDir::new();
    for algorithm in ["ED25519", "RSA", "ML-KEM-768"] {
        let (private, public) = foreign_pair(&tmp, algorithm);
        let out = tmp.join(format!("{algorithm}-out"));
        assert_failure(
            &sign_args(&private, &keys.message, &out),
            "private key is not an ML-DSA key",
        );
        assert!(!out.exists(), "{algorithm}");
        assert_failure(
            &verify_args(&public, &keys.message, &signature),
            "public key is not an ML-DSA key",
        );
    }
}

#[test]
fn invalid_key_files_are_rejected() {
    let keys = keys("ML-DSA-65");
    let signature = sign(&keys, "s");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    // A private key PEM in the public slot and non-PEM files are not PEM public keys.
    for file in [
        keys.private.clone(),
        write(&tmp, "garbage.pem", b"hello world\n"),
        write(&tmp, "empty.pem", b""),
        write(&tmp, "nolf.pem", b"-----BEGIN PUBLIC KEY-----"),
        write(&tmp, "der.pem", &[0x30, 0x82, 0x04, 0xa2, 0x30, 0x0b]),
    ] {
        assert_failure(
            &verify_args(&file, &keys.message, &signature),
            &format!("public key '{}' is not a PEM public key", file.display()),
        );
    }
    let broken = write(
        &tmp,
        "broken.pem",
        b"-----BEGIN PUBLIC KEY-----\nAAAAAAAA\n-----END PUBLIC KEY-----\n",
    );
    assert_failure(
        &verify_args(&broken, &keys.message, &signature),
        "provider operation failed: key type check",
    );
    let truncated = {
        let bytes = fs::read(&keys.private).expect("read");
        write(&tmp, "truncated.pem", &bytes[..bytes.len() / 2])
    };
    for file in [
        write(&tmp, "garbage-private.pem", b"hello\n"),
        keys.public.clone(),
        truncated,
    ] {
        assert_failure(
            &sign_args(&file, &keys.message, &out),
            "provider operation failed: key type check",
        );
    }
    assert!(!out.exists());
}

#[test]
fn encrypted_private_keys_fail_without_prompting() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let encrypted = tmp.join("enc.pem");
    // The throwaway passphrase protects a lab key, never a real secret.
    openssl(&[
        "genpkey",
        "-algorithm",
        "ML-DSA-44",
        "-aes256",
        "-pass",
        "pass:hpq-test",
        "-out",
        text(&encrypted),
    ]);
    assert_failure(
        &sign_args(&encrypted, &keys.message, &tmp.join("out")),
        "provider operation failed: key type check",
    );
    assert!(!tmp.join("out").exists());
}

// ------------------------------------------------- input file validation

#[test]
fn missing_and_unsafe_input_files_are_rejected() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let link = tmp.join("link");
    symlink(&keys.message, &link).expect("symlink");
    let fifo = tmp.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo")
            .success()
    );
    let dir = tmp.join("dir");
    fs::create_dir(&dir).expect("mkdir");
    let missing = tmp.join("missing");
    let cases: [(&Path, &str); 4] = [
        (&missing, "cannot access"),
        (&link, "is a symbolic link"),
        (&fifo, "is not a regular file"),
        (&dir, "is not a regular file"),
    ];
    for (file, what) in cases {
        let expect = |label: &str| {
            if what == "cannot access" {
                format!("cannot access {label} '{}'", file.display())
            } else {
                format!("{label} '{}' {what}", file.display())
            }
        };
        assert_failure(&sign_args(&keys.private, file, &out), &expect("input"));
        assert_failure(
            &sign_args(file, &keys.message, &out),
            &expect("private key"),
        );
        assert_failure(
            &verify_args(&keys.public, file, &signature),
            &expect("input"),
        );
        assert_failure(
            &verify_args(&keys.public, &keys.message, file),
            &expect("signature"),
        );
        if what != "is not a regular file" || file == &dir {
            assert_failure(
                &verify_args(file, &keys.message, &signature),
                &expect("public key"),
            );
        }
    }
    assert!(!out.exists());
}

#[test]
fn oversized_inputs_and_keys_are_rejected() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let huge = tmp.join("huge.bin");
    File::create(&huge)
        .expect("create")
        .set_len(16 * 1024 * 1024 + 1)
        .expect("set_len");
    let message = format!("input '{}' exceeds 16777216 bytes", huge.display());
    assert_failure(&sign_args(&keys.private, &huge, &out), &message);
    assert_failure(&verify_args(&keys.public, &huge, &signature), &message);
    let bigkey = write(&tmp, "bigkey.pem", &vec![b'a'; 16_385]);
    assert_failure(
        &sign_args(&bigkey, &keys.message, &out),
        &format!("private key '{}' exceeds 16384 bytes", bigkey.display()),
    );
    assert_failure(
        &verify_args(&bigkey, &keys.message, &signature),
        &format!("public key '{}' exceeds 16384 bytes", bigkey.display()),
    );
    assert!(!out.exists());
}

#[test]
fn unreadable_input_files_are_rejected() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let secret = write(&tmp, "unreadable.txt", b"x");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).expect("chmod");
    if File::open(&secret).is_ok() {
        return; // running as a user that ignores modes
    }
    assert_failure(
        &sign_args(&keys.private, &secret, &tmp.join("out")),
        &format!("cannot read input '{}'", secret.display()),
    );
}

#[test]
fn existing_output_paths_are_never_touched() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let existing = tmp.join("existing");
    fs::create_dir(&existing).expect("mkdir");
    fs::write(existing.join("signature.bin"), b"keep").expect("write");
    let file = write(&tmp, "file", b"keep");
    let dangling = tmp.join("dangling");
    symlink(tmp.join("nowhere"), &dangling).expect("symlink");
    for path in [&existing, &file, &dangling] {
        let message = format!("output directory '{}' already exists", path.display());
        assert_failure(&sign_args(&keys.private, &keys.message, path), &message);
        assert_failure(
            &hpq(&["sig", "keygen", "ML-DSA-44", "--out-dir", text(path)]),
            &message,
        );
    }
    assert_eq!(
        fs::read(existing.join("signature.bin")).expect("read"),
        b"keep"
    );
    assert_eq!(fs::read(&file).expect("read"), b"keep");
    assert_entries(&existing, &["signature.bin"]);
    let orphan = tmp.join("no/parent");
    assert_failure(
        &sign_args(&keys.private, &keys.message, &orphan),
        &format!(
            "parent of output directory '{}' is not an existing directory",
            orphan.display()
        ),
    );
}

#[test]
fn hostile_paths_are_escaped_in_reports_and_diagnostics() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let hostile = tmp.join("bad\u{1b}[31m\nname");
    fs::copy(&keys.message, &hostile).expect("copy");
    let out = tmp.join("out\u{7}dir");
    let output = sign_args(&keys.private, &hostile, &out);
    assert_ok(&output);
    let report = stdout(&output);
    assert!(!report.contains('\u{1b}') && !report.contains('\u{7}'));
    assert!(report.contains("bad\\u{1b}[31m\\u{a}name"));
    let missing = tmp.join("gone\u{1b}[0m");
    let output = sign_args(&keys.private, &missing, &tmp.join("o2"));
    assert!(!stderr(&output).contains('\u{1b}'));
    assert!(stderr(&output).contains("gone\\u{1b}[0m"));
}

// ------------------------------------------------------ provider failures

fn verify_with(provider: &TempDir, keys: &Keys, signature: &Path) -> Output {
    hpq_with_path(
        &provider.0,
        &[
            "sig",
            "verify",
            "--public-key",
            text(&keys.public),
            "--input",
            text(&keys.message),
            "--signature",
            text(signature),
        ],
    )
}

#[test]
fn provider_resolution_and_version_failures_are_exit_1() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let args = ["sig", "keygen", "ML-DSA-65", "--out-dir", text(&out)];
    let empty = TempDir::new();
    assert_failure(
        &hpq_with_path(&empty.0, &args),
        "KEM provider not found: no 'openssl' executable on PATH",
    );
    for script in [
        "echo 'OpenSSL 3.4.9 1 Jan 2025'",
        "echo 'LibreSSL 4.0.0'",
        "echo 'garbage'",
    ] {
        assert_failure(
            &hpq_with_path(&fake(script).0, &args),
            "unsupported KEM provider: OpenSSL 3.5.0 or later is required",
        );
    }
    assert_failure(
        &hpq_with_path(&fake("exit 3").0, &args),
        "provider operation failed: version check",
    );
    assert!(!out.exists());
}

#[test]
fn verification_succeeds_only_on_the_exact_provider_contract() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let failed = "provider operation failed: verification";
    let cases: [(&str, Option<&str>); 11] = [
        ("echo 'Signature Verified Successfully'; exit 0", None),
        (
            "printf 'Signature Verified Successfully'; exit 0",
            Some(failed),
        ),
        (
            "echo 'Signature Verified Successfully'; echo extra; exit 0",
            Some(failed),
        ),
        ("exit 0", Some(failed)),
        (
            "echo 'Signature Verification Failure'; exit 0",
            Some(failed),
        ),
        (
            "echo 'Signature Verified Successfully'; exit 1",
            Some(failed),
        ),
        ("exit 1", Some(failed)),
        (
            "echo 'Signature Verification Failure'; exit 2",
            Some(failed),
        ),
        (
            "printf 'Signature Verification Failure\\n\\n'; exit 1",
            Some(failed),
        ),
        (
            "echo 'Signature Verification Failure'; exit 127",
            Some(failed),
        ),
        (
            "echo 'Signature Verification Failure' >&2; exit 1",
            Some(failed),
        ),
    ];
    for (body, expected) in cases {
        let provider = fake(&format!(
            "case \"$1\" in pkeyutl) {body};; esac\nexec {{real}} \"$@\""
        ));
        let output = verify_with(&provider, &keys, &signature);
        match expected {
            None => {
                assert_eq!(output.status.code(), Some(0), "{body}");
                assert!(stdout(&output).contains("Outcome: VALID\n"));
            }
            Some(message) => {
                assert_failure(&output, message);
            }
        }
    }
    // The exact failure contract is INVALID.
    let provider = fake(
        "case \"$1\" in pkeyutl) echo 'Signature Verification Failure'; exit 1;; esac\nexec {real} \"$@\"",
    );
    let output = verify_with(&provider, &keys, &signature);
    assert_eq!(output.status.code(), Some(3));
    assert!(
        stdout(&output)
            .contains("Outcome: INVALID\nReason: the provider reported a verification failure\n")
    );
}

#[test]
fn a_verification_that_times_out_or_overflows_is_an_error_never_valid() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let provider = fake(
        "case \"$1\" in pkeyutl) while :; do echo 0123456789012345678901234567890; done;; esac\nexec {real} \"$@\"",
    );
    assert_failure(
        &verify_with(&provider, &keys, &signature),
        "provider output exceeded 262144 bytes and was terminated: verification",
    );
    let provider = fake(
        "case \"$1\" in pkeyutl) echo $$ > {here}/pid; exec /usr/bin/sleep 60;; esac\nexec {real} \"$@\"",
    );
    assert_failure(
        &verify_with(&provider, &keys, &signature),
        "provider did not finish within 10 seconds and was terminated: verification",
    );
    let pid = fs::read_to_string(provider.join("pid")).expect("pid");
    assert!(
        !Path::new(&format!("/proc/{}", pid.trim())).exists(),
        "provider still running"
    );
}

#[test]
fn signing_failures_remove_only_what_the_operation_created() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    for (script, message) in [
        (
            "case \"$1\" in pkeyutl) exit 1;; esac\nexec {real} \"$@\"",
            "provider operation failed: signing",
        ),
        (
            "case \"$1\" in pkeyutl) while :; do echo 0123456789012345678901234567890; done;; esac\nexec {real} \"$@\"",
            "provider output exceeded 262144 bytes and was terminated: signing",
        ),
    ] {
        let provider = fake(script);
        let output = hpq_with_path(
            &provider.0,
            &[
                "sig",
                "sign",
                "--private-key",
                text(&keys.private),
                "--input",
                text(&keys.message),
                "--out-dir",
                text(&out),
            ],
        );
        assert_failure(&output, message);
        assert!(!out.exists());
    }
}

#[test]
fn key_generation_failures_remove_only_what_the_operation_created() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    for (step, message) in [
        ("genpkey", "provider operation failed: key generation"),
        ("pkey", "provider operation failed: public key extraction"),
    ] {
        let provider = fake(&format!(
            "case \"$1\" in {step}) exit 1;; esac\nexec {{real}} \"$@\""
        ));
        assert_failure(
            &hpq_with_path(
                &provider.0,
                &["sig", "keygen", "ML-DSA-44", "--out-dir", text(&out)],
            ),
            message,
        );
        assert!(!out.exists(), "{step}");
    }
}

#[test]
fn a_signature_file_of_the_wrong_size_is_invalid_and_cleaned_up() {
    let keys = keys("ML-DSA-65");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    for body in [
        "printf x > \"$t\"",
        "head -c 2420 /dev/zero > \"$t\"",
        ": > \"$t\"",
    ] {
        let provider = fake(&format!(
            "if [ \"$1\" = pkeyutl ]; then p=; for a; do [ \"$p\" = -out ] && t=$a; p=$a; done\n\
             {body}; exit 0; fi\nexec {{real}} \"$@\""
        ));
        let output = hpq_with_path(
            &provider.0,
            &[
                "sig",
                "sign",
                "--private-key",
                text(&keys.private),
                "--input",
                text(&keys.message),
                "--out-dir",
                text(&out),
            ],
        );
        assert_failure(&output, "provider produced an invalid signature.bin");
        assert!(!out.exists(), "{body}");
    }
}

#[test]
fn a_signature_file_with_a_loose_mode_is_invalid_and_cleaned_up() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "if [ \"$1\" = pkeyutl ]; then p=; for a; do [ \"$p\" = -out ] && t=$a; p=$a; done\n\
         {real} \"$@\" || exit 1\n/usr/bin/chmod 644 \"$t\"; exit 0; fi\nexec {real} \"$@\"",
    );
    let output = hpq_with_path(
        &provider.0,
        &[
            "sig",
            "sign",
            "--private-key",
            text(&keys.private),
            "--input",
            text(&keys.message),
            "--out-dir",
            text(&out),
        ],
    );
    assert_failure(&output, "provider produced an invalid signature.bin");
    assert!(!out.exists());
}

#[test]
fn a_type_line_that_does_not_match_is_rejected() {
    let keys = keys("ML-DSA-65");
    let signature = sign(&keys, "s");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    for line in [
        "ED25519 Public-Key:",
        "ML-DSA-65 Public-Key: x",
        "",
        "ml-dsa-65 Public-Key:",
        "ML-KEM-768 Public-Key:",
    ] {
        let provider = fake(&format!(
            "case \"$1\" in pkey) echo '{line}'; exit 0;; esac\nexec {{real}} \"$@\""
        ));
        assert_failure(
            &verify_with(&provider, &keys, &signature),
            "public key is not an ML-DSA key",
        );
        let output = hpq_with_path(
            &provider.0,
            &[
                "sig",
                "sign",
                "--private-key",
                text(&keys.private),
                "--input",
                text(&keys.message),
                "--out-dir",
                text(&out),
            ],
        );
        assert_failure(&output, "private key is not an ML-DSA key");
        assert!(!out.exists());
    }
    // A generated public key whose type is not the requested set is an invalid artifact.
    let provider = fake(
        "if [ \"$1\" = pkey ] && [ \"$2\" = -pubin ]; then echo 'ML-DSA-44 Public-Key:'; exit 0; fi\nexec {real} \"$@\"",
    );
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &["sig", "keygen", "ML-DSA-65", "--out-dir", text(&out)],
        ),
        "provider produced an invalid public.pem",
    );
    assert!(!out.exists());
}

#[test]
fn a_report_that_cannot_be_written_is_exit_1() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let full = || {
        Stdio::from(
            File::options()
                .write(true)
                .open("/dev/full")
                .expect("/dev/full"),
        )
    };
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .args(args)
            .stdout(full())
            .output()
            .expect("run")
    };
    let valid = run(&[
        "sig",
        "verify",
        "--public-key",
        text(&keys.public),
        "--input",
        text(&keys.message),
        "--signature",
        text(&signature),
    ]);
    assert_eq!(valid.status.code(), Some(1));
    let other = write(&keys.dir, "other", b"x");
    let invalid = run(&[
        "sig",
        "verify",
        "--public-key",
        text(&keys.public),
        "--input",
        text(&other),
        "--signature",
        text(&signature),
    ]);
    assert_eq!(
        invalid.status.code(),
        Some(1),
        "INVALID plus a write failure"
    );
}

// ------------------------------------------------- frozen provider calls

#[test]
fn provider_arguments_are_exactly_the_frozen_ones() {
    let log = "for a in \"$@\"; do printf '%s\\n' \"$a\" >> {here}/log; done\n\
               printf '%s\\n' '--' >> {here}/log\nexec {real} \"$@\"";
    let calls = |provider: &TempDir| -> Vec<Vec<String>> {
        let text = fs::read_to_string(provider.join("log")).expect("log");
        text.split("--\n")
            .filter(|call| !call.is_empty())
            .map(|call| call.lines().map(str::to_owned).collect())
            .collect()
    };
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    let real = text(&real_openssl()).to_owned();
    let _ = real;
    let tmp = TempDir::new();

    let provider = fake(log);
    let dir = tmp.join("keys dir");
    let d = text(&dir).to_owned();
    assert_ok(&hpq_with_path(
        &provider.0,
        &["sig", "keygen", "ml-dsa-65", "--out-dir", &d],
    ));
    assert_eq!(
        calls(&provider),
        vec![
            words("version"),
            vec![
                "genpkey".into(),
                "-algorithm".into(),
                "ML-DSA-65".into(),
                "-outform".into(),
                "PEM".into(),
                "-out".into(),
                format!("{d}/private.pem"),
            ],
            vec![
                "pkey".into(),
                "-inform".into(),
                "PEM".into(),
                "-passin".into(),
                "pass:".into(),
                "-in".into(),
                format!("{d}/private.pem"),
                "-pubout".into(),
                "-outform".into(),
                "PEM".into(),
                "-out".into(),
                format!("{d}/public.pem"),
            ],
            vec![
                "pkey".into(),
                "-pubin".into(),
                "-inform".into(),
                "PEM".into(),
                "-in".into(),
                format!("{d}/public.pem"),
                "-text_pub".into(),
                "-noout".into(),
            ],
        ]
    );

    let message = tmp.join("m.txt");
    fs::write(&message, b"m").expect("write");
    let provider = fake(log);
    let out = tmp.join("signed dir");
    let o = text(&out).to_owned();
    let private = format!("{d}/private.pem");
    assert_ok(&hpq_with_path(
        &provider.0,
        &[
            "sig",
            "sign",
            "--private-key",
            &private,
            "--input",
            text(&message),
            "--out-dir",
            &o,
        ],
    ));
    assert_eq!(
        calls(&provider),
        vec![
            words("version"),
            vec![
                "pkey".into(),
                "-inform".into(),
                "PEM".into(),
                "-passin".into(),
                "pass:".into(),
                "-in".into(),
                private.clone(),
                "-text_pub".into(),
                "-noout".into(),
            ],
            vec![
                "pkeyutl".into(),
                "-sign".into(),
                "-rawin".into(),
                "-keyform".into(),
                "PEM".into(),
                "-passin".into(),
                "pass:".into(),
                "-inkey".into(),
                private.clone(),
                "-in".into(),
                text(&message).to_owned(),
                "-out".into(),
                format!("{o}/signature.bin"),
            ],
        ]
    );

    let provider = fake(log);
    let public = format!("{d}/public.pem");
    let signature = format!("{o}/signature.bin");
    let output = hpq_with_path(
        &provider.0,
        &[
            "sig",
            "verify",
            "--public-key",
            &public,
            "--input",
            text(&message),
            "--signature",
            &signature,
        ],
    );
    assert_ok(&output);
    assert_eq!(
        calls(&provider),
        vec![
            words("version"),
            vec![
                "pkey".into(),
                "-pubin".into(),
                "-inform".into(),
                "PEM".into(),
                "-in".into(),
                public.clone(),
                "-text_pub".into(),
                "-noout".into(),
            ],
            vec![
                "pkeyutl".into(),
                "-verify".into(),
                "-rawin".into(),
                "-pubin".into(),
                "-keyform".into(),
                "PEM".into(),
                "-inkey".into(),
                public.clone(),
                "-in".into(),
                text(&message).to_owned(),
                "-sigfile".into(),
                signature.clone(),
            ],
        ]
    );
}

#[test]
fn the_signature_file_exists_empty_with_mode_0600_before_the_provider_writes() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "if [ \"$1\" = pkeyutl ]; then p=; for a; do [ \"$p\" = -out ] && t=$a; p=$a; done\n\
         /usr/bin/stat -c '%a %s' \"$t\" > {here}/state\n\
         /usr/bin/stat -c '%a' \"$(/usr/bin/dirname \"$t\")\" > {here}/dirstate; fi\n\
         exec {real} \"$@\"",
    );
    let output = hpq_with_path(
        &provider.0,
        &[
            "sig",
            "sign",
            "--private-key",
            text(&keys.private),
            "--input",
            text(&keys.message),
            "--out-dir",
            text(&out),
        ],
    );
    assert_ok(&output);
    assert_eq!(
        fs::read_to_string(provider.join("state")).expect("state"),
        "600 0\n"
    );
    assert_eq!(
        fs::read_to_string(provider.join("dirstate")).expect("state"),
        "700\n"
    );
}

#[test]
fn the_child_environment_is_empty() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let provider = fake("/usr/bin/env > {here}/env\nexec {real} \"$@\"");
    let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args([
            "sig",
            "verify",
            "--public-key",
            text(&keys.public),
            "--input",
            text(&keys.message),
            "--signature",
            text(&signature),
        ])
        .env("PATH", &provider.0)
        .env("HPQ_CANARY", "1")
        .env("OPENSSL_CONF", "/nonexistent")
        .output()
        .expect("run");
    assert_ok(&output);
    let seen = fs::read_to_string(provider.join("env")).expect("env");
    assert!(
        !seen.contains("HPQ_CANARY") && !seen.contains("OPENSSL_CONF"),
        "env: {seen}"
    );
}

// ------------------------------------------------------------- hygiene

#[test]
fn reports_and_diagnostics_never_contain_key_or_signature_material() {
    let keys = keys("ML-DSA-65");
    let out = keys.dir.join("signed");
    let signed = sign_args(&keys.private, &keys.message, &out);
    let signature = out.join("signature.bin");
    let private = fs::read(&keys.private).expect("read");
    let body: Vec<u8> = private
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.starts_with(b"-----") && line.len() > 20)
        .flat_map(|line| line[..20].to_vec())
        .collect();
    let sig_bytes = fs::read(&signature).expect("read");
    let public = fs::read(&keys.public).expect("read");
    let fragments: Vec<&[u8]> = vec![&body[..20], &sig_bytes[..16], &public[28..48]];
    let other = write(&keys.dir, "other", b"x");
    let outputs = [
        signed,
        verify_args(&keys.public, &keys.message, &signature),
        verify_args(&keys.public, &other, &signature),
        sign_args(&keys.public, &keys.message, &keys.dir.join("o2")),
        verify_args(&keys.private, &keys.message, &signature),
    ];
    for output in &outputs {
        let all = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
        for fragment in &fragments {
            assert!(
                !all.windows(fragment.len())
                    .any(|window| window == *fragment),
                "key or signature bytes leaked"
            );
        }
        assert!(!String::from_utf8_lossy(&all).contains("BEGIN"));
    }
}

#[test]
fn the_message_is_never_echoed() {
    let keys = keys("ML-DSA-44");
    let message = write(&keys.dir, "secret-message", b"CANARY-MESSAGE-0123456789");
    let out = keys.dir.join("out");
    let signed = sign_args(&keys.private, &message, &out);
    let verified = verify_args(&keys.public, &message, &out.join("signature.bin"));
    for output in [signed, verified] {
        let all = [output.stdout, output.stderr].concat();
        assert!(!String::from_utf8_lossy(&all).contains("CANARY-MESSAGE"));
    }
}

#[test]
fn provider_text_is_never_echoed() {
    let keys = keys("ML-DSA-44");
    let signature = sign(&keys, "s");
    let provider = fake(
        "case \"$1\" in pkeyutl) echo 'PROVIDER-SECRET-TEXT'; echo 'PROVIDER-SECRET-TEXT' >&2; exit 2;; esac\nexec {real} \"$@\"",
    );
    let output = verify_with(&provider, &keys, &signature);
    assert!(!stdout(&output).contains("PROVIDER-SECRET"));
    assert!(!stderr(&output).contains("PROVIDER-SECRET"));
}

#[test]
fn the_signature_module_has_no_network_or_randomness_code() {
    let source = include_str!("../src/signature.rs");
    for forbidden in [
        "std::net",
        "TcpStream",
        "UdpSocket",
        "unsafe",
        "pkeyopt",
        "-rand",
        "-seed",
        "seed",
        "-engine",
        "-provider",
        "-digest",
        "deterministic",
        "context-string",
        "-sigopt",
    ] {
        assert!(
            !source.contains(forbidden),
            "signature.rs mentions {forbidden}"
        );
    }
}

#[test]
fn permissions_are_restrictive_even_with_a_permissive_umask() {
    let tmp = TempDir::new();
    let out = tmp.join("keys");
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "umask 000; exec '{}' sig keygen ML-DSA-44 --out-dir '{}'",
            env!("CARGO_BIN_EXE_horizon-pq"),
            out.display()
        ))
        .stdout(Stdio::null())
        .status()
        .expect("run");
    assert!(status.success());
    assert_eq!(mode(&out), 0o700);
    assert_eq!(mode(&out.join("private.pem")), 0o600);
    assert_eq!(mode(&out.join("public.pem")), 0o600);
}

#[test]
fn a_directory_that_is_not_exactly_0700_after_the_provider_ran_is_rejected() {
    let keys = keys("ML-DSA-44");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "if [ \"$1\" = pkeyutl ]; then {real} \"$@\" || exit 1\n\
         p=; for a; do [ \"$p\" = -out ] && t=$a; p=$a; done\n\
         /usr/bin/chmod 750 \"$(/usr/bin/dirname \"$t\")\"; exit 0; fi\nexec {real} \"$@\"",
    );
    let output = hpq_with_path(
        &provider.0,
        &[
            "sig",
            "sign",
            "--private-key",
            text(&keys.private),
            "--input",
            text(&keys.message),
            "--out-dir",
            text(&out),
        ],
    );
    assert_failure(
        &output,
        &format!("output directory '{}' is not private", out.display()),
    );
    assert!(!out.exists());
}
