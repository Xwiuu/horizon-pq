//! Integration tests for `horizon-pq proof`, run against the compiled binary.
//!
//! Real operations need OpenSSL >= 3.5 on PATH. Provider failures use an
//! `openssl` shell script alone on PATH. Keys, signatures and bundles are
//! generated at test time in temporary directories and compared with
//! `assert!(a == b)` only, so a failure never prints key bytes.

use std::env;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const ARTIFACTS: [&str; 3] = ["discovery.txt", "migration.txt", "policy.txt"];
const FOUR: [&str; 4] = [
    "discovery.txt",
    "manifest.txt",
    "migration.txt",
    "policy.txt",
];
const FIVE: [&str; 5] = [
    "discovery.txt",
    "manifest.sig",
    "manifest.txt",
    "migration.txt",
    "policy.txt",
];
const HNDL: [&str; 8] = [
    "--confidentiality-years",
    "10",
    "--migration-years",
    "3",
    "--horizon-years",
    "8",
    "--exposure",
    "possible",
];
const VERIFY_FAILED: &str = "error: verification failed: ";

// ---------------------------------------------------------------- helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-proof-test-{}-{}",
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

fn hpq_env(path: Option<&Path>, tmpdir: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_horizon-pq"));
    command.args(args);
    if let Some(path) = path {
        command.env("PATH", path);
    }
    if let Some(tmpdir) = tmpdir {
        command.env("TMPDIR", tmpdir);
    }
    command.output().expect("failed to execute horizon-pq")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn code(output: &Output) -> Option<i32> {
    output.status.code()
}

#[track_caller]
fn assert_ok(output: &Output) {
    assert_eq!(code(output), Some(0), "stderr: {}", stderr(output));
    assert!(output.stderr.is_empty(), "stderr: {}", stderr(output));
}

/// Exit 1, empty stdout, this exact stderr.
#[track_caller]
fn assert_failure(output: &Output, message: &str) {
    assert_eq!(stderr(output), format!("error: {message}\n"));
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert_eq!(code(output), Some(1), "exit code");
}

/// Exit 1, empty stdout, stderr starting with the verification prefix.
#[track_caller]
fn assert_rejected(output: &Output) -> String {
    let message = stderr(output);
    assert!(message.starts_with(VERIFY_FAILED), "stderr: {message}");
    assert!(message.ends_with('\n') && message.lines().count() == 1);
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert_eq!(code(output), Some(1), "exit code");
    message
}

#[track_caller]
fn assert_usage_error(output: &Output, first_line: &str) {
    let message = stderr(output);
    assert!(
        message.starts_with(&format!("{first_line}\nUsage: horizon-pq ")),
        "stderr: {message}"
    );
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert_eq!(code(output), Some(2), "exit code");
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn real_openssl() -> PathBuf {
    env::split_paths(&env::var_os("PATH").expect("PATH"))
        .map(|directory| directory.join("openssl"))
        .find(|candidate| candidate.is_file())
        .expect("openssl on PATH")
}

/// Runs the real provider directly; arguments never include secrets.
#[track_caller]
fn openssl(args: &[&str]) {
    let output = Command::new(real_openssl())
        .args(args)
        .output()
        .expect("run openssl");
    assert!(output.status.success(), "direct openssl {args:?} failed");
}

/// SHA-256 of a file by the real provider, lowercase hex.
fn sha256(path: &Path) -> String {
    let output = Command::new(real_openssl())
        .args(["dgst", "-sha256", "-binary", text(path)])
        .output()
        .expect("dgst");
    assert!(output.status.success() && output.stdout.len() == 32);
    output.stdout.iter().map(|b| format!("{b:02x}")).collect()
}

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

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("UTF-8"))
        .collect();
    names.sort();
    names
}

/// A source tree, a working directory and a key pair, all synthetic.
struct World {
    dir: TempDir,
    src: PathBuf,
    private: PathBuf,
    public: PathBuf,
}

impl World {
    fn new() -> Self {
        let dir = TempDir::new();
        let src = dir.join("src");
        fs::create_dir(&src).expect("src");
        fs::write(src.join("a.py"), "# RSA\nuse ML-DSA-65\n").expect("a.py");
        fs::write(src.join("b.rs"), "// ECDSA and SHA-1\n").expect("b.rs");
        let keys = dir.join("keys");
        assert_ok(&hpq(&[
            "sig",
            "keygen",
            "ML-DSA-65",
            "--out-dir",
            text(&keys),
        ]));
        Self {
            private: keys.join("private.pem"),
            public: keys.join("public.pem"),
            src,
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn create_args(&self, out: &Path, extra: &[&str]) -> Output {
        let mut args = vec![
            "proof",
            "create",
            text(&self.src),
            "--policy",
            "pq-transition",
            "--usage",
            "signature",
            "--out-dir",
            text(out),
        ];
        args.extend_from_slice(extra);
        hpq(&args)
    }

    fn unsigned(&self, name: &str) -> PathBuf {
        let out = self.path(name);
        assert_ok(&self.create_args(&out, &[]));
        out
    }

    fn sign(&self, bundle: &Path, out: &Path) -> Output {
        hpq(&[
            "proof",
            "sign",
            text(bundle),
            "--private-key",
            text(&self.private),
            "--out-dir",
            text(out),
        ])
    }

    fn signed(&self, name: &str) -> PathBuf {
        let unsigned = self.unsigned(&format!("u-{name}"));
        let out = self.path(name);
        assert_ok(&self.sign(&unsigned, &out));
        out
    }

    fn verify(&self, bundle: &Path) -> Output {
        hpq(&[
            "proof",
            "verify",
            text(bundle),
            "--public-key",
            text(&self.public),
        ])
    }

    /// A writable copy of `bundle` (regular files only).
    fn copy_of(&self, bundle: &Path, name: &str) -> PathBuf {
        let out = self.path(name);
        fs::create_dir(&out).expect("copy dir");
        for entry in names(bundle) {
            fs::copy(bundle.join(&entry), out.join(&entry)).expect("copy file");
        }
        out
    }

    /// Re-signs the (modified) `manifest.txt` of `bundle` with the test key so
    /// that verification proceeds past the signature check.
    fn resign(&self, bundle: &Path) {
        let _ = fs::remove_file(bundle.join("manifest.sig"));
        openssl(&[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            text(&self.private),
            "-in",
            text(&bundle.join("manifest.txt")),
            "-out",
            text(&bundle.join("manifest.sig")),
        ]);
    }
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).expect("read")
}

fn flip(path: &Path, offset: usize) {
    let mut bytes = read(path);
    bytes[offset] ^= 0x01;
    fs::write(path, bytes).expect("write");
}

/// Every file of `bundle` with its bytes, in name order.
fn snapshot(bundle: &Path) -> Vec<(String, Vec<u8>)> {
    names(bundle)
        .into_iter()
        .map(|name| {
            let bytes = read(&bundle.join(&name));
            (name, bytes)
        })
        .collect()
}

// -------------------------------------------------------------------- help

#[test]
fn proof_help_documents_the_contract_and_exits_0() {
    let output = hpq(&["proof", "--help"]);
    assert_ok(&output);
    let help = stdout(&output);
    for needle in [
        "proof create <DIRECTORY> --policy <PROFILE> --usage <USAGE> --out-dir <DIRECTORY>",
        "proof sign <BUNDLE> --private-key <FILE> --out-dir <DIRECTORY>",
        "proof verify <BUNDLE> --public-key <FILE>",
        "Signer identity: NOT ESTABLISHED",
        "Source tree state: NOT REVERIFIED",
        "Migration completeness: NOT PROVEN",
        "Experimental",
    ] {
        assert!(help.contains(needle), "missing {needle:?} in {help}");
    }
    assert!(!hpq(&["--help"]).stdout.is_empty());
    assert!(stdout(&hpq(&["--help"])).contains("  proof      "));
}

// ------------------------------------------------------------------ create

#[test]
fn create_writes_exactly_four_private_files() {
    let world = World::new();
    let out = world.path("bundle");
    let output = world.create_args(&out, &[]);
    assert_ok(&output);
    assert_eq!(names(&out), FOUR);
    assert_eq!(mode(&out), 0o700);
    for name in FOUR {
        assert_eq!(mode(&out.join(name)), 0o600, "{name}");
    }
    let report = stdout(&output);
    assert!(report.starts_with("Outcome: CREATED (unsigned)\n"));
    for line in [
        "Evidence completeness: COMPLETE\n",
        "Signer identity: NOT ESTABLISHED\n",
        "Source tree state: NOT REVERIFIED\n",
        "Migration completeness: NOT PROVEN\n",
        "\nLimitations:\n",
    ] {
        assert!(report.contains(line), "missing {line:?}");
    }
    assert!(!report.contains("PRIVATE KEY"));
}

#[test]
fn reports_are_byte_equal_to_the_existing_commands() {
    let world = World::new();
    let out = world.unsigned("bundle");
    let src = text(&world.src);
    let scan = hpq(&["scan", src]);
    let migrate = hpq(&["migrate", "analyze", src, "--usage", "signature"]);
    let policy = hpq(&[
        "policy",
        "scan",
        "pq-transition",
        src,
        "--usage",
        "signature",
    ]);
    assert!(read(&out.join("discovery.txt")) == scan.stdout);
    assert!(read(&out.join("migration.txt")) == migrate.stdout);
    assert!(read(&out.join("policy.txt")) == policy.stdout);
}

#[test]
fn the_manifest_is_the_frozen_template_with_openssl_digests() {
    let world = World::new();
    let out = world.unsigned("bundle");
    let mut expected = format!(
        "HORIZON-PQ proof manifest\nformat-version: 1\nproducer-version: {}\n\
         policy: pq-transition\nusage: signature\nhndl: none\nscan-status: COMPLETE\n",
        env!("CARGO_PKG_VERSION")
    );
    for name in ARTIFACTS {
        let path = out.join(name);
        expected.push_str(&format!(
            "artifact: {name} {} {}\n",
            fs::metadata(&path).expect("meta").len(),
            sha256(&path)
        ));
    }
    assert!(read(&out.join("manifest.txt")) == expected.as_bytes());
}

#[test]
fn create_is_deterministic_and_leaks_no_path() {
    let world = World::new();
    let one = world.unsigned("one");
    let two = world.unsigned("two");
    for name in FOUR {
        assert!(read(&one.join(name)) == read(&two.join(name)), "{name}");
        let bytes = String::from_utf8(read(&one.join(name))).expect("ASCII");
        assert!(!bytes.contains(text(&world.dir.0)), "{name} holds a path");
        assert!(bytes.is_ascii() && !bytes.contains('\r') && !bytes.contains('\t'));
    }
}

#[test]
fn a_complete_hndl_scenario_is_bound_and_rendered() {
    let world = World::new();
    let out = world.path("bundle");
    assert_ok(&world.create_args(&out, &HNDL));
    let manifest = String::from_utf8(read(&out.join("manifest.txt"))).expect("ASCII");
    assert!(manifest.contains(
        "\nhndl: confidentiality-years=10 migration-years=3 horizon-years=8 exposure=possible\n"
    ));
    let migrate = hpq(&[
        "migrate",
        "analyze",
        text(&world.src),
        "--usage",
        "signature",
        "--confidentiality-years",
        "10",
        "--migration-years",
        "3",
        "--horizon-years",
        "8",
        "--exposure",
        "possible",
    ]);
    assert!(read(&out.join("migration.txt")) == migrate.stdout);
}

#[test]
fn an_incomplete_hndl_scenario_is_a_usage_error() {
    let world = World::new();
    let out = world.path("bundle");
    let output = world.create_args(&out, &["--migration-years", "3"]);
    assert_usage_error(
        &output,
        "error: incomplete HNDL scenario: missing required option '--confidentiality-years'",
    );
    assert!(!out.exists());
}

#[test]
fn unknown_usage_and_zero_findings_are_accepted() {
    let world = World::new();
    let empty = world.path("empty-src");
    fs::create_dir(&empty).expect("empty");
    let out = world.path("bundle");
    let output = hpq(&[
        "proof",
        "create",
        text(&empty),
        "--policy",
        "compatibility",
        "--usage",
        "unknown",
        "--out-dir",
        text(&out),
    ]);
    assert_ok(&output);
    let manifest = String::from_utf8(read(&out.join("manifest.txt"))).expect("ASCII");
    assert!(manifest.contains("\npolicy: compatibility\nusage: unknown\nhndl: none\n"));
    assert!(String::from_utf8_lossy(&read(&out.join("discovery.txt"))).contains("(none)"));
}

#[test]
fn an_incomplete_scan_creates_nothing() {
    let world = World::new();
    let locked = world.src.join("locked.py");
    fs::write(&locked, "RSA\n").expect("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
    if File::open(&locked).is_ok() {
        eprintln!("SKIP: permissions not enforced (root?)");
        return;
    }
    let out = world.path("bundle");
    let output = world.create_args(&out, &[]);
    assert_failure(&output, "scan incomplete; no evidence bundle created");
    assert!(!out.exists());
}

#[test]
fn directory_errors_keep_the_scan_exit_codes() {
    let world = World::new();
    let out = world.path("bundle");
    let missing = world.path("nope");
    let output = hpq(&[
        "proof",
        "create",
        text(&missing),
        "--policy",
        "compatibility",
        "--usage",
        "unknown",
        "--out-dir",
        text(&out),
    ]);
    assert_eq!(code(&output), Some(2));
    assert!(stderr(&output).starts_with("error: directory not found '"));
    assert!(!out.exists());
}

#[test]
fn create_refuses_to_overwrite_and_leaves_the_target_alone() {
    let world = World::new();
    let out = world.path("bundle");
    fs::create_dir(&out).expect("existing");
    fs::write(out.join("keep"), "x").expect("keep");
    let output = world.create_args(&out, &[]);
    assert_failure(
        &output,
        &format!("output directory '{}' already exists", out.display()),
    );
    assert_eq!(names(&out), ["keep"]);
}

#[test]
fn usage_errors_exit_2() {
    let world = World::new();
    let src = text(&world.src);
    let never = world.path("never");
    let out = text(&never);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["proof"], "error: missing proof command"),
        (
            vec!["proof", "bogus"],
            "error: unrecognized proof command 'bogus'",
        ),
        (
            vec!["proof", "--help", "x"],
            "error: unexpected argument 'x'",
        ),
        (vec!["proof", "create"], "error: missing directory argument"),
        (
            vec!["proof", "create", "--policy", "compatibility"],
            "error: unrecognized option '--policy'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--usage",
                "unknown",
                "--out-dir",
                out,
            ],
            "error: missing required option '--policy'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--out-dir",
                out,
            ],
            "error: missing required option '--usage'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
            ],
            "error: missing required option '--out-dir'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
                "--out-dir",
                out,
            ],
            "error: duplicate option '--policy'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
                "--out-dir",
                out,
                "--out-dir",
                out,
            ],
            "error: duplicate option '--out-dir'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
                "--out-dir",
            ],
            "error: missing value for '--out-dir'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--usage",
                "unknown",
                "--out-dir",
                out,
                "--policy",
            ],
            "error: missing value for '--policy'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
                "--out-dir",
                out,
                "extra",
            ],
            "error: unexpected argument 'extra'",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--usage",
                "bogus",
                "--out-dir",
                out,
            ],
            "error: invalid value 'bogus' for '--usage': expected signature, key-establishment, encryption, hashing or unknown",
        ),
        (
            vec![
                "proof",
                "create",
                src,
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
                "--out-dir",
                out,
                "--bogus",
                "1",
            ],
            "error: unrecognized option '--bogus'",
        ),
        (vec!["proof", "sign"], "error: missing bundle argument"),
        (
            vec!["proof", "sign", "--private-key", "k", "--out-dir", out],
            "error: unrecognized option '--private-key'",
        ),
        (
            vec!["proof", "sign", src, "--out-dir", out],
            "error: missing required option '--private-key'",
        ),
        (
            vec!["proof", "sign", src, "--private-key", "k"],
            "error: missing required option '--out-dir'",
        ),
        (
            vec![
                "proof",
                "sign",
                src,
                "--private-key",
                "k",
                "--out-dir",
                out,
                "x",
            ],
            "error: unexpected argument 'x'",
        ),
        (vec!["proof", "verify"], "error: missing bundle argument"),
        (
            vec!["proof", "verify", src],
            "error: missing required option '--public-key'",
        ),
        (
            vec![
                "proof",
                "verify",
                src,
                "--public-key",
                "p",
                "--public-key",
                "p",
            ],
            "error: duplicate option '--public-key'",
        ),
        (
            vec!["proof", "verify", src, "--public-key"],
            "error: missing value for '--public-key'",
        ),
        (
            vec![
                "proof",
                "verify",
                src,
                "--public-key",
                "p",
                "--out-dir",
                out,
            ],
            "error: unrecognized option '--out-dir'",
        ),
    ];
    for (args, first_line) in cases {
        assert_usage_error(&hpq(&args), first_line);
    }
    let output = hpq(&[
        "proof",
        "create",
        src,
        "--policy",
        "bogus",
        "--usage",
        "unknown",
        "--out-dir",
        out,
    ]);
    assert_eq!(code(&output), Some(2));
    assert!(stderr(&output).starts_with("error: unknown policy profile 'bogus'"));
    assert!(!Path::new(out).exists());
}

// -------------------------------------------------------------- sign/verify

#[test]
fn sign_then_verify_succeeds_and_the_original_is_untouched() {
    let world = World::new();
    let unsigned = world.unsigned("unsigned");
    let before = snapshot(&unsigned);
    let out = world.path("signed");
    let output = world.sign(&unsigned, &out);
    assert_ok(&output);
    assert!(stdout(&output).starts_with("Outcome: SIGNED\n"));
    assert!(snapshot(&unsigned) == before);
    assert_eq!(names(&unsigned), FOUR);
    assert_eq!(names(&out), FIVE);
    assert_eq!(mode(&out), 0o700);
    for name in FIVE {
        assert_eq!(mode(&out.join(name)), 0o600, "{name}");
    }
    assert_eq!(
        fs::metadata(out.join("manifest.sig")).expect("sig").len(),
        3309
    );
    for name in FOUR {
        assert!(
            read(&out.join(name)) == read(&unsigned.join(name)),
            "{name}"
        );
    }

    let signed_before = snapshot(&out);
    let output = world.verify(&out);
    assert_ok(&output);
    let expected = format!(
        "Outcome: VERIFIED\nManifest format: 1\n\
         Producer version: {} (declared, not authenticated)\n\
         Policy: pq-transition\nUsage: signature\nHNDL: none\n\
         Evidence completeness: COMPLETE (declared by the signed manifest; discovery not rerun)\n\
         Signature: VALID (ML-DSA-65, exact manifest bytes, operator-supplied public key)\n\
         Report digests: VERIFIED (3 of 3)\n\
         Signer identity: NOT ESTABLISHED\nSource tree state: NOT REVERIFIED\n\
         Migration completeness: NOT PROVEN\n\nLimitations:\n",
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        stdout(&output).starts_with(&expected),
        "{}",
        stdout(&output)
    );
    assert!(snapshot(&out) == signed_before);
}

/// Verifies a real signed bundle from an earlier release (see the README next
/// to each fixture). The producer version is declared, not authenticated, and
/// no format changed, so the current binary must still verify it.
fn assert_earlier_release_bundle_verifies(fixture_name: &str, producer: &str, usage: &str) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture_name);
    let dir = TempDir::new();
    let bundle = dir.join("bundle");
    fs::create_dir(&bundle).expect("bundle");
    for name in FIVE {
        fs::copy(fixture.join("bundle").join(name), bundle.join(name)).expect("copy");
    }
    let public = fixture.join("public.pem");
    let output = hpq(&[
        "proof",
        "verify",
        text(&bundle),
        "--public-key",
        text(&public),
    ]);
    assert_ok(&output);
    let expected = format!(
        "Outcome: VERIFIED\nManifest format: 1\n\
         Producer version: {producer} (declared, not authenticated)\n\
         Policy: pq-transition\nUsage: {usage}\nHNDL: none\n\
         Evidence completeness: COMPLETE (declared by the signed manifest; discovery not rerun)\n\
         Signature: VALID (ML-DSA-65, exact manifest bytes, operator-supplied public key)\n\
         Report digests: VERIFIED (3 of 3)\n"
    );
    assert!(
        stdout(&output).starts_with(&expected),
        "{}",
        stdout(&output)
    );
    assert_ne!(env!("CARGO_PKG_VERSION"), producer);

    // The declared version is not what is trusted: a changed byte is refused.
    let mut report = read(&bundle.join("discovery.txt"));
    report[0] ^= 1;
    fs::write(bundle.join("discovery.txt"), report).expect("modify");
    let output = hpq(&[
        "proof",
        "verify",
        text(&bundle),
        "--public-key",
        text(&public),
    ]);
    assert!(!output.status.success(), "{}", stdout(&output));
}

/// A real bundle signed by the published v0.1.0 binary.
#[test]
fn a_bundle_signed_by_v0_1_0_still_verifies() {
    assert_earlier_release_bundle_verifies("proof-v0.1.0", "0.1.0", "unknown");
}

/// A real bundle created and signed by the v0.2.0 release code.
#[test]
fn a_bundle_signed_by_v0_2_0_still_verifies() {
    assert_earlier_release_bundle_verifies("proof-v0.2.0", "0.2.0", "signature");
}

#[test]
fn verify_reports_the_bound_hndl_scenario() {
    let world = World::new();
    let unsigned = world.path("u");
    assert_ok(&world.create_args(&unsigned, &HNDL));
    let signed = world.path("s");
    assert_ok(&world.sign(&unsigned, &signed));
    let output = world.verify(&signed);
    assert_ok(&output);
    assert!(stdout(&output).contains(
        "HNDL: confidentiality-years=10 migration-years=3 horizon-years=8 exposure=possible\n"
    ));
}

#[test]
fn every_tampered_file_is_rejected() {
    let world = World::new();
    let signed = world.signed("signed");
    for name in FIVE {
        let copy = world.copy_of(&signed, &format!("flip-{name}"));
        flip(&copy.join(name), 5);
        assert_rejected(&world.verify(&copy));
        let copy = world.copy_of(&signed, &format!("trunc-{name}"));
        let bytes = read(&copy.join(name));
        fs::write(copy.join(name), &bytes[..bytes.len() - 1]).expect("truncate");
        assert_rejected(&world.verify(&copy));
        let copy = world.copy_of(&signed, &format!("empty-{name}"));
        fs::write(copy.join(name), b"").expect("empty");
        assert_rejected(&world.verify(&copy));
    }
}

#[test]
fn a_changed_report_fails_on_its_digest_even_with_a_valid_signature() {
    let world = World::new();
    let signed = world.signed("signed");
    let copy = world.copy_of(&signed, "copy");
    flip(&copy.join("policy.txt"), 3);
    let message = assert_rejected(&world.verify(&copy));
    assert!(message.contains("policy.txt"), "{message}");
}

#[test]
fn the_signature_failure_reason_keeps_the_provider_error_caveat() {
    let world = World::new();
    let signed = world.signed("signed");
    let copy = world.copy_of(&signed, "copy");
    flip(&copy.join("manifest.sig"), 100);
    assert_eq!(
        assert_rejected(&world.verify(&copy)),
        "error: verification failed: signature verification failed (provider reported a \
         failure; this may include an internal provider error and alone does not prove \
         tampering)\n"
    );
}

#[test]
fn a_wrong_public_key_and_a_private_key_are_rejected() {
    let world = World::new();
    let signed = world.signed("signed");
    let other = world.path("other");
    assert_ok(&hpq(&[
        "sig",
        "keygen",
        "ML-DSA-65",
        "--out-dir",
        text(&other),
    ]));
    let wrong = hpq(&[
        "proof",
        "verify",
        text(&signed),
        "--public-key",
        text(&other.join("public.pem")),
    ]);
    assert_rejected(&wrong);
    let private = hpq(&[
        "proof",
        "verify",
        text(&signed),
        "--public-key",
        text(&world.private),
    ]);
    assert_rejected(&private);
    let other44 = world.path("other44");
    assert_ok(&hpq(&[
        "sig",
        "keygen",
        "ML-DSA-44",
        "--out-dir",
        text(&other44),
    ]));
    let size_mismatch = hpq(&[
        "proof",
        "verify",
        text(&signed),
        "--public-key",
        text(&other44.join("public.pem")),
    ]);
    assert_eq!(
        assert_rejected(&size_mismatch),
        "error: verification failed: signature is 3309 bytes; ML-DSA-44 signatures are 2420 bytes\n"
    );
}

#[test]
fn a_non_mldsa_public_key_is_rejected() {
    let world = World::new();
    let signed = world.signed("signed");
    let ed = world.path("ed.pem");
    openssl(&["genpkey", "-algorithm", "ED25519", "-out", text(&ed)]);
    let ed_pub = world.path("ed-pub.pem");
    openssl(&["pkey", "-in", text(&ed), "-pubout", "-out", text(&ed_pub)]);
    assert_rejected(&hpq(&[
        "proof",
        "verify",
        text(&signed),
        "--public-key",
        text(&ed_pub),
    ]));
}

#[test]
fn sign_rejects_a_non_mldsa_private_key_and_creates_nothing() {
    let world = World::new();
    let unsigned = world.unsigned("unsigned");
    let ed = world.path("ed.pem");
    openssl(&["genpkey", "-algorithm", "ED25519", "-out", text(&ed)]);
    let out = world.path("signed");
    let output = hpq(&[
        "proof",
        "sign",
        text(&unsigned),
        "--private-key",
        text(&ed),
        "--out-dir",
        text(&out),
    ]);
    assert_failure(&output, "private key is not an ML-DSA key");
    assert!(!out.exists());
}

#[test]
fn sign_rejects_a_bad_unsigned_bundle_and_creates_nothing() {
    let world = World::new();
    let unsigned = world.unsigned("unsigned");
    let signed = world.signed("signed");
    // A signed bundle is not an unsigned bundle.
    let out = world.path("out1");
    assert_failure(
        &world.sign(&signed, &out),
        &format!(
            "bundle '{}' is not an unsigned evidence bundle",
            signed.display()
        ),
    );
    assert!(!out.exists());
    // A report that no longer matches the manifest digest.
    let copy = world.copy_of(&unsigned, "tampered");
    flip(&copy.join("migration.txt"), 2);
    let out = world.path("out2");
    let output = world.sign(&copy, &out);
    assert_eq!(code(&output), Some(1));
    assert!(
        stderr(&output).starts_with("error: "),
        "{}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("migration.txt"));
    assert!(output.stdout.is_empty());
    assert!(!out.exists());
}

#[test]
fn sign_refuses_an_output_directory_inside_the_bundle() {
    let world = World::new();
    let unsigned = world.unsigned("unsigned");
    let before = snapshot(&unsigned);
    let inside = unsigned.join("signed");
    let output = world.sign(&unsigned, &inside);
    assert_eq!(code(&output), Some(1));
    assert!(stderr(&output).starts_with("error: "));
    assert!(output.stdout.is_empty());
    assert!(!inside.exists());
    assert!(snapshot(&unsigned) == before);
    // Through a symlinked parent, too.
    let alias = world.path("alias");
    symlink(&unsigned, &alias).expect("alias");
    let output = world.sign(&unsigned, &alias.join("signed2"));
    assert_eq!(code(&output), Some(1));
    assert!(!unsigned.join("signed2").exists());
}

#[test]
fn sign_never_overwrites() {
    let world = World::new();
    let unsigned = world.unsigned("unsigned");
    let out = world.path("exists");
    fs::create_dir(&out).expect("existing");
    assert_failure(
        &world.sign(&unsigned, &out),
        &format!("output directory '{}' already exists", out.display()),
    );
    assert!(names(&out).is_empty());
}

// ------------------------------------------------------- structural checks

#[test]
fn missing_extra_and_hidden_artifacts_are_rejected() {
    let world = World::new();
    let signed = world.signed("signed");
    for name in FIVE {
        let copy = world.copy_of(&signed, &format!("missing-{name}"));
        fs::remove_file(copy.join(name)).expect("remove");
        assert_rejected(&world.verify(&copy));
    }
    for extra in ["extra.txt", ".hidden", "manifest.txt~"] {
        let copy = world.copy_of(&signed, &format!("extra-{extra}"));
        fs::write(copy.join(extra), "x").expect("extra");
        assert_rejected(&world.verify(&copy));
    }
    let copy = world.copy_of(&signed, "many");
    for index in 0..10 {
        fs::write(copy.join(format!("f{index}")), "x").expect("many");
    }
    assert_rejected(&world.verify(&copy));
    // Unsigned bundle given to verify; unsigned bundle with a stray file to sign.
    let unsigned = world.unsigned("unsigned");
    assert_rejected(&world.verify(&unsigned));
    let copy = world.copy_of(&unsigned, "unsigned-extra");
    fs::write(copy.join(".hidden"), "x").expect("hidden");
    let out = world.path("never");
    assert_eq!(code(&world.sign(&copy, &out)), Some(1));
    assert!(!out.exists());
}

#[test]
fn symlinks_fifos_directories_and_a_symlinked_bundle_are_rejected() {
    let world = World::new();
    let signed = world.signed("signed");
    for name in FIVE {
        let target = world.path("target");
        fs::write(&target, read(&signed.join(name))).expect("target");
        let copy = world.copy_of(&signed, &format!("link-{name}"));
        fs::remove_file(copy.join(name)).expect("remove");
        symlink(&target, copy.join(name)).expect("symlink");
        assert_rejected(&world.verify(&copy));

        let copy = world.copy_of(&signed, &format!("fifo-{name}"));
        fs::remove_file(copy.join(name)).expect("remove");
        assert!(
            Command::new("mkfifo")
                .arg(copy.join(name))
                .status()
                .expect("mkfifo")
                .success()
        );
        assert_rejected(&world.verify(&copy));

        let copy = world.copy_of(&signed, &format!("dir-{name}"));
        fs::remove_file(copy.join(name)).expect("remove");
        fs::create_dir(copy.join(name)).expect("dir");
        assert_rejected(&world.verify(&copy));
    }
    let link = world.path("bundle-link");
    symlink(&signed, &link).expect("bundle link");
    assert_rejected(&world.verify(&link));
    let unsigned = world.unsigned("unsigned");
    let link = world.path("unsigned-link");
    symlink(&unsigned, &link).expect("bundle link");
    let out = world.path("never");
    assert_eq!(code(&world.sign(&link, &out)), Some(1));
    assert!(!out.exists());
    assert_rejected(&world.verify(&world.path("does-not-exist")));
    assert_rejected(&world.verify(&world.private));
}

#[test]
fn oversized_files_are_rejected_without_being_read_as_valid() {
    let world = World::new();
    let signed = world.signed("signed");
    let copy = world.copy_of(&signed, "big-manifest");
    let mut manifest = read(&copy.join("manifest.txt"));
    manifest.resize(4097, b'\n');
    fs::write(copy.join("manifest.txt"), manifest).expect("big manifest");
    world.resign(&copy);
    assert_rejected(&world.verify(&copy));

    let copy = world.copy_of(&signed, "big-report");
    let file = File::options()
        .write(true)
        .open(copy.join("discovery.txt"))
        .expect("open");
    file.set_len(16_777_217).expect("sparse");
    assert_rejected(&world.verify(&copy));

    let copy = world.copy_of(&signed, "big-signature");
    let file = File::options()
        .write(true)
        .open(copy.join("manifest.sig"))
        .expect("open");
    file.set_len(16_385).expect("sparse");
    assert_rejected(&world.verify(&copy));
}

// -------------------------------------------------------- manifest variants

type Edit = Box<dyn FnOnce(String) -> String>;

/// A copy of the signed bundle whose manifest was edited by `edit` and
/// re-signed, so only the manifest rules can reject it.
fn variant(
    world: &World,
    signed: &Path,
    name: &str,
    edit: impl FnOnce(String) -> String,
) -> Output {
    let copy = world.copy_of(signed, name);
    let manifest = String::from_utf8(read(&copy.join("manifest.txt"))).expect("ASCII");
    fs::write(copy.join("manifest.txt"), edit(manifest)).expect("write");
    world.resign(&copy);
    world.verify(&copy)
}

#[test]
fn an_unmodified_resigned_manifest_still_verifies() {
    // Guards the variant helper: the rejections below are due to the edits.
    let world = World::new();
    let signed = world.signed("signed");
    assert_ok(&variant(&world, &signed, "same", |m| m));
}

#[test]
fn malformed_manifests_are_rejected_after_a_valid_signature() {
    let world = World::new();
    let signed = world.signed("signed");
    let lines = |m: &str| m.lines().map(str::to_owned).collect::<Vec<_>>();
    let joined = |l: Vec<String>| l.join("\n") + "\n";
    let cases: Vec<(&str, Edit)> = vec![
        (
            "dup",
            Box::new(move |m| {
                let mut l = lines(&m);
                let extra = l[8].clone();
                l.insert(9, extra);
                joined(l)
            }),
        ),
        (
            "reorder",
            Box::new(move |m| {
                let mut l = lines(&m);
                l.swap(7, 8);
                joined(l)
            }),
        ),
        ("crlf", Box::new(|m| m.replace('\n', "\r\n"))),
        ("nofinal", Box::new(|m| m.trim_end_matches('\n').to_owned())),
        (
            "trailing-space",
            Box::new(|m| m.replacen("COMPLETE", "COMPLETE ", 1)),
        ),
        ("tab", Box::new(|m| m.replacen("usage: ", "usage:\t", 1))),
        (
            "nul",
            Box::new(|m| m.replacen("hndl: none", "hndl: none\0", 1)),
        ),
        (
            "status",
            Box::new(|m| m.replace("scan-status: COMPLETE", "scan-status: INCOMPLETE")),
        ),
        (
            "traversal",
            Box::new(|m| m.replacen("artifact: discovery.txt", "artifact: ../discovery.txt", 1)),
        ),
        (
            "absolute",
            Box::new(|m| m.replacen("artifact: policy.txt", "artifact: /etc/passwd", 1)),
        ),
        (
            "renamed",
            Box::new(|m| m.replacen("artifact: migration.txt", "artifact: other.txt", 1)),
        ),
        (
            "uppercase",
            Box::new(|m| {
                let at = m.rfind(' ').expect("space") + 1;
                m[..at].to_owned() + &m[at..].to_uppercase()
            }),
        ),
        (
            "short-digest",
            Box::new(|m| m.trim_end_matches('\n')[..m.len() - 2].to_owned() + "\n"),
        ),
        (
            "plus-size",
            Box::new(|m| m.replacen("artifact: discovery.txt ", "artifact: discovery.txt +", 1)),
        ),
        ("zero-size", Box::new(|m| zero_size(&m))),
        (
            "producer",
            Box::new(|m| m.replacen("producer-version: ", "producer-version: v", 1)),
        ),
        (
            "policy",
            Box::new(|m| m.replace("policy: pq-transition", "policy: other")),
        ),
        (
            "usage",
            Box::new(|m| m.replace("usage: signature", "usage: Signature")),
        ),
        (
            "hndl-partial",
            Box::new(|m| m.replace("hndl: none", "hndl: confidentiality-years=1")),
        ),
        ("title", Box::new(|m| m.replacen("manifest", "Manifest", 1))),
        ("leading-blank", Box::new(|m| format!("\n{m}"))),
    ];
    for (name, edit) in cases {
        let message = assert_rejected(&variant(&world, &signed, name, edit));
        assert!(
            message.contains("manifest") || message.contains("artifact"),
            "{name}: {message}"
        );
    }
}

/// Replaces the first artifact size by `0`.
fn zero_size(manifest: &str) -> String {
    let start = manifest.find("artifact: discovery.txt ").expect("line") + 24;
    let end = start + manifest[start..].find(' ').expect("space");
    format!("{}0{}", &manifest[..start], &manifest[end..])
}

#[test]
fn leading_zero_and_hndl_range_violations_are_malformed() {
    let world = World::new();
    let signed = world.signed("signed");
    let unsigned = world.path("u");
    assert_ok(&world.create_args(&unsigned, &HNDL));
    let hndl_signed = world.path("hs");
    assert_ok(&world.sign(&unsigned, &hndl_signed));
    assert_ok(&variant(&world, &hndl_signed, "hndl-same", |m| m));
    for (name, from, to) in [
        (
            "lz-size",
            "artifact: discovery.txt ",
            "artifact: discovery.txt 0",
        ),
        ("lz-version", "format-version: 1", "format-version: 01"),
    ] {
        assert_rejected(&variant(&world, &signed, name, |m| m.replacen(from, to, 1)));
    }
    for (name, to) in [
        ("lz-years", "confidentiality-years=010"),
        ("big-years", "confidentiality-years=101"),
        ("zero-horizon", "horizon-years=0"),
        ("bad-exposure", "exposure=maybe"),
    ] {
        let message = assert_rejected(&variant(&world, &hndl_signed, name, |m| {
            if to.starts_with("confidentiality") {
                m.replace("confidentiality-years=10", to)
            } else if to.starts_with("horizon") {
                m.replace("horizon-years=8", to)
            } else {
                m.replace("exposure=possible", to)
            }
        }));
        assert!(message.contains("manifest"), "{name}: {message}");
    }
}

#[test]
fn an_unsupported_format_version_is_named() {
    let world = World::new();
    let signed = world.signed("signed");
    let message = assert_rejected(&variant(&world, &signed, "v2", |m| {
        m.replace("format-version: 1", "format-version: 2")
    }));
    assert_eq!(
        message,
        "error: verification failed: unsupported manifest format version\n"
    );
    let message = assert_rejected(&variant(&world, &signed, "swap", |m| {
        m.replace("proof manifest", "proof manifestx")
    }));
    assert_eq!(
        message,
        "error: verification failed: malformed manifest (line 1)\n"
    );
}

#[test]
fn a_size_mismatch_is_rejected_before_any_digest() {
    let world = World::new();
    let signed = world.signed("signed");
    let copy = world.copy_of(&signed, "grown");
    let mut bytes = read(&copy.join("migration.txt"));
    bytes.push(b'\n');
    fs::write(copy.join("migration.txt"), bytes).expect("grow");
    let message = assert_rejected(&world.verify(&copy));
    assert!(
        message.contains("migration.txt") && message.contains("size"),
        "{message}"
    );
}

// ------------------------------------------------- permissions and cleanup

#[test]
fn permissions_are_private_even_under_umask_000() {
    let world = World::new();
    let out = world.path("bundle");
    let signed = world.path("signed");
    let run = |args: &[&str]| {
        Command::new("sh")
            .arg("-c")
            .arg("umask 000; exec \"$0\" \"$@\"")
            .arg(env!("CARGO_BIN_EXE_horizon-pq"))
            .args(args)
            .output()
            .expect("run")
    };
    assert_ok(&run(&[
        "proof",
        "create",
        text(&world.src),
        "--policy",
        "compatibility",
        "--usage",
        "unknown",
        "--out-dir",
        text(&out),
    ]));
    assert_ok(&run(&[
        "proof",
        "sign",
        text(&out),
        "--private-key",
        text(&world.private),
        "--out-dir",
        text(&signed),
    ]));
    for dir in [&out, &signed] {
        assert_eq!(mode(dir), 0o700);
        for name in names(dir) {
            assert_eq!(mode(&dir.join(&name)), 0o600, "{name}");
        }
    }
}

#[test]
fn verify_leaves_nothing_in_the_temp_dir_on_success_or_failure() {
    let world = World::new();
    let signed = world.signed("signed");
    let tmp = world.path("tmp");
    fs::create_dir(&tmp).expect("tmp");
    let run = |bundle: &Path| {
        hpq_env(
            None,
            Some(&tmp),
            &[
                "proof",
                "verify",
                text(bundle),
                "--public-key",
                text(&world.public),
            ],
        )
    };
    assert_ok(&run(&signed));
    assert!(names(&tmp).is_empty(), "{:?}", names(&tmp));
    let copy = world.copy_of(&signed, "bad");
    flip(&copy.join("policy.txt"), 1);
    assert_rejected(&run(&copy));
    assert!(names(&tmp).is_empty(), "{:?}", names(&tmp));
    flip(&copy.join("manifest.sig"), 1);
    assert_rejected(&run(&copy));
    assert!(names(&tmp).is_empty(), "{:?}", names(&tmp));
}

#[test]
fn an_unusable_temp_dir_fails_verification_closed() {
    let world = World::new();
    let signed = world.signed("signed");
    let missing = world.path("no-such-tmp");
    let output = hpq_env(
        None,
        Some(&missing),
        &[
            "proof",
            "verify",
            text(&signed),
            "--public-key",
            text(&world.public),
        ],
    );
    assert_eq!(code(&output), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).starts_with("error: "));
}

// ----------------------------------------------------------- fake provider

#[test]
fn create_fails_closed_on_a_malformed_digest() {
    let world = World::new();
    let scripts = [
        "case \"$1\" in dgst) printf '%031d' 0; exit 0;; esac\nexec {real} \"$@\"",
        "case \"$1\" in dgst) printf '%033d' 0; exit 0;; esac\nexec {real} \"$@\"",
        "case \"$1\" in dgst) echo abc; exit 0;; esac\nexec {real} \"$@\"",
        "case \"$1\" in dgst) printf '%032d' 0; exit 1;; esac\nexec {real} \"$@\"",
        "case \"$1\" in dgst) exit 0;; esac\nexec {real} \"$@\"",
    ];
    for (index, script) in scripts.into_iter().enumerate() {
        let provider = fake(script);
        let out = world.path(&format!("bundle-{index}"));
        let output = hpq_env(
            Some(&provider.0),
            None,
            &[
                "proof",
                "create",
                text(&world.src),
                "--policy",
                "compatibility",
                "--usage",
                "unknown",
                "--out-dir",
                text(&out),
            ],
        );
        assert_failure(&output, "provider operation failed: digest");
        assert!(!out.exists(), "case {index} left an output directory");
    }
}

#[test]
fn a_provider_digest_timeout_is_terminated_and_cleaned_up() {
    let world = World::new();
    let provider = fake("case \"$1\" in dgst) exec /usr/bin/sleep 60;; esac\nexec {real} \"$@\"");
    let out = world.path("bundle");
    let output = hpq_env(
        Some(&provider.0),
        None,
        &[
            "proof",
            "create",
            text(&world.src),
            "--policy",
            "compatibility",
            "--usage",
            "unknown",
            "--out-dir",
            text(&out),
        ],
    );
    assert_failure(
        &output,
        "provider did not finish within 10 seconds and was terminated: digest",
    );
    assert!(!out.exists());
}

#[test]
fn a_provider_that_says_verified_cannot_rescue_a_changed_report() {
    let world = World::new();
    let signed = world.signed("signed");
    let copy = world.copy_of(&signed, "bad");
    flip(&copy.join("discovery.txt"), 1);
    let provider = fake(
        "case \"$1\" in pkeyutl) printf 'Signature Verified Successfully\\n'; exit 0;; esac\nexec {real} \"$@\"",
    );
    let output = hpq_env(
        Some(&provider.0),
        None,
        &[
            "proof",
            "verify",
            text(&copy),
            "--public-key",
            text(&world.public),
        ],
    );
    assert_rejected(&output);
}

#[test]
fn a_wrong_digest_from_the_provider_is_a_mismatch_not_a_success() {
    let world = World::new();
    let signed = world.signed("signed");
    let provider = fake("case \"$1\" in dgst) printf '%032d' 0; exit 0;; esac\nexec {real} \"$@\"");
    let output = hpq_env(
        Some(&provider.0),
        None,
        &[
            "proof",
            "verify",
            text(&signed),
            "--public-key",
            text(&world.public),
        ],
    );
    assert_rejected(&output);
}

#[test]
fn ambiguous_provider_verification_output_is_a_provider_failure() {
    let world = World::new();
    let signed = world.signed("signed");
    for script in [
        "case \"$1\" in pkeyutl) printf 'Signature Verified Successfully\\n'; exit 1;; esac\nexec {real} \"$@\"",
        "case \"$1\" in pkeyutl) printf 'Signature Verification Failure\\n'; exit 0;; esac\nexec {real} \"$@\"",
        "case \"$1\" in pkeyutl) printf 'Signature Verified Successfully\\nextra\\n'; exit 0;; esac\nexec {real} \"$@\"",
        "case \"$1\" in pkeyutl) exit 2;; esac\nexec {real} \"$@\"",
    ] {
        let provider = fake(script);
        let output = hpq_env(
            Some(&provider.0),
            None,
            &[
                "proof",
                "verify",
                text(&signed),
                "--public-key",
                text(&world.public),
            ],
        );
        assert_eq!(
            assert_rejected(&output),
            "error: verification failed: provider operation failed: verification\n"
        );
    }
}

#[test]
fn provider_calls_use_private_copies_and_stay_within_the_frozen_counts() {
    let world = World::new();
    let log = "echo \"$@\" >> {here}/log\nexec {real} \"$@\"";

    let provider = fake(log);
    let out = world.path("created");
    assert_ok(&hpq_env(
        Some(&provider.0),
        None,
        &[
            "proof",
            "create",
            text(&world.src),
            "--policy",
            "compatibility",
            "--usage",
            "unknown",
            "--out-dir",
            text(&out),
        ],
    ));
    let calls = fs::read_to_string(provider.join("log")).expect("log");
    assert!(calls.lines().count() == 4, "create: {calls}");

    let provider = fake(log);
    let unsigned = world.unsigned("unsigned");
    let signed = world.path("signed");
    assert_ok(&hpq_env(
        Some(&provider.0),
        None,
        &[
            "proof",
            "sign",
            text(&unsigned),
            "--private-key",
            text(&world.private),
            "--out-dir",
            text(&signed),
        ],
    ));
    let calls = fs::read_to_string(provider.join("log")).expect("log");
    assert!(calls.lines().count() == 7, "sign: {calls}");
    assert!(
        !calls.contains(text(&unsigned)),
        "sign touched the original: {calls}"
    );
    assert_eq!(
        calls
            .lines()
            .filter(|l| l.starts_with("dgst -sha256 -binary "))
            .count(),
        3
    );

    let provider = fake(log);
    assert_ok(&hpq_env(
        Some(&provider.0),
        None,
        &[
            "proof",
            "verify",
            text(&signed),
            "--public-key",
            text(&world.public),
        ],
    ));
    let calls = fs::read_to_string(provider.join("log")).expect("log");
    assert!(calls.lines().count() == 6, "verify: {calls}");
    assert!(
        !calls.contains(text(&signed)),
        "verify touched the original: {calls}"
    );
    assert_eq!(
        calls
            .lines()
            .filter(|l| l.starts_with("dgst -sha256 -binary "))
            .count(),
        3
    );
    assert!(
        calls
            .lines()
            .any(|l| l.starts_with("pkeyutl -verify -rawin -pubin "))
    );
}

// ------------------------------------------------------------ secrets

#[test]
fn no_output_or_bundle_file_contains_key_material() {
    let world = World::new();
    let unsigned = world.unsigned("unsigned");
    let signed = world.path("signed");
    let mut outputs = vec![world.sign(&unsigned, &signed), world.verify(&signed)];
    outputs.push(hpq(&[
        "proof",
        "verify",
        text(&signed),
        "--public-key",
        text(&world.private),
    ]));
    outputs.push(world.sign(&signed, &world.path("again")));
    for output in &outputs {
        for stream in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains("PRIVATE KEY"));
        }
    }
    let private = String::from_utf8(read(&world.private)).expect("PEM");
    let body: String = private
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .take(1)
        .collect();
    for dir in [&unsigned, &signed] {
        for (name, bytes) in snapshot(dir) {
            let haystack = String::from_utf8_lossy(&bytes);
            assert!(!haystack.contains("PRIVATE KEY"), "{name}");
            assert!(!haystack.contains(&body), "{name}");
        }
    }
}
