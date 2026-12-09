//! Integration tests for `horizon-pq kem`, run against the compiled binary.
//!
//! Real operations need OpenSSL >= 3.5 on PATH. Provider failures use an
//! `openssl` shell script alone on PATH. Secrets and keys are compared with
//! `assert!(a == b)` only, so a failure never prints their bytes.

use std::env;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const SETS: [(&str, u64); 3] = [
    ("ML-KEM-512", 768),
    ("ML-KEM-768", 1088),
    ("ML-KEM-1024", 1568),
];

const KEM_USAGE: &str = "\
Usage: horizon-pq kem --help
       horizon-pq kem keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq kem encaps --public-key <FILE> --out-dir <DIRECTORY>
       horizon-pq kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>
";

const KEM_HELP: &str = "\
Generate ML-KEM keys, encapsulate to a public key and decapsulate a ciphertext
through the OpenSSL provider found on PATH (OpenSSL 3.5.0 or later). HORIZON-PQ
implements no cryptography. Experimental: not qualified for production
cryptographic protection. Offline.

Usage: horizon-pq kem --help
       horizon-pq kem keygen <ALGORITHM> --out-dir <DIRECTORY>
       horizon-pq kem encaps --public-key <FILE> --out-dir <DIRECTORY>
       horizon-pq kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>

Arguments:
  ALGORITHM              ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (case-insensitive)
  --out-dir <DIRECTORY>  New directory to create with mode 0700; it must not
                         exist and its parent must exist
  --public-key <FILE>    ML-KEM public key, PEM SubjectPublicKeyInfo
  --private-key <FILE>   ML-KEM private key, unencrypted PKCS#8 PEM
  --ciphertext <FILE>    Raw ciphertext produced by encaps

Output files, mode 0600:
  keygen   private.pem, public.pem
  encaps   ciphertext.bin, shared-secret.bin
  decaps   shared-secret.bin

Exit status:
  0  Requested operation completed
  1  Provider missing or unsupported, provider failure, timeout, output limit,
     filesystem failure or invalid artifact
  2  Usage error
";

// ---------------------------------------------------------------- helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-kem-test-{}-{}",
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
    assert_eq!(stderr(output), format!("{first_line}\n{KEM_USAGE}"));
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

const LIMITATIONS_DECAPS_ONLY: &str = "\
\x20 ML-KEM decapsulation uses implicit rejection: a modified ciphertext or a
  different private key may yield a different shared secret without an error.
  Completion does not prove ciphertext authenticity, recipient identity or
  agreement with the sender.
";

const LIMITATIONS_COMMON: &str = "\
\x20 No authentication, key confirmation or authenticated key exchange is
  performed. The private key is stored unencrypted; file permissions alone do
  not provide comprehensive key protection. Files are not securely erased.
  The ML-KEM primitive is provided by OpenSSL; HORIZON-PQ implements no
  cryptography and claims no FIPS 140 module validation. Experimental: not
  qualified for production cryptographic protection.
";

fn limitations(decaps: bool) -> String {
    let mut out = String::from("\nLimitations:\n");
    if decaps {
        out.push_str(LIMITATIONS_DECAPS_ONLY);
    }
    out.push_str(LIMITATIONS_COMMON);
    out
}

fn header(title: &str, operation: &str, algorithm: &str) -> String {
    format!(
        "HORIZON-PQ ML-KEM {title}\nOperation: {operation}\nAlgorithm: {algorithm}\nProvider: {} ({})\n",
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

fn encaps_report(algorithm: &str, public: &Path, out: &Path, ct_len: u64) -> String {
    let d = out.display();
    header("encapsulation", "encaps", algorithm)
        + &format!(
            "Public key: {}\n\
             Output directory: {d} (mode 0700)\n\
             Ciphertext file: {d}/ciphertext.bin ({ct_len} bytes, mode 0600)\n\
             Shared secret file: {d}/shared-secret.bin (32 bytes, mode 0600)\n\
             Status: COMPLETE\n",
            public.display()
        )
        + &limitations(false)
}

fn decaps_report(algorithm: &str, private: &Path, ct: &Path, ct_len: u64, out: &Path) -> String {
    let d = out.display();
    header("decapsulation", "decaps", algorithm)
        + &format!(
            "Private key: {}\n\
             Ciphertext: {} ({ct_len} bytes)\n\
             Output directory: {d} (mode 0700)\n\
             Shared secret file: {d}/shared-secret.bin (32 bytes, mode 0600)\n\
             Status: COMPLETE\n\
             Agreement: NOT VERIFIED\n",
            private.display(),
            ct.display()
        )
        + &limitations(true)
}

/// A generated ML-KEM key pair, kept in a temporary directory.
struct Pair {
    dir: TempDir,
    private: PathBuf,
    public: PathBuf,
}

fn pair(algorithm: &str) -> Pair {
    let dir = TempDir::new();
    let out = dir.join("keys");
    assert_ok(&hpq(&["kem", "keygen", algorithm, "--out-dir", text(&out)]));
    Pair {
        private: out.join("private.pem"),
        public: out.join("public.pem"),
        dir,
    }
}

struct Encapsulation {
    ciphertext: PathBuf,
    secret: PathBuf,
}

fn encaps(pair: &Pair, name: &str) -> Encapsulation {
    let out = pair.dir.join(name);
    assert_ok(&hpq(&[
        "kem",
        "encaps",
        "--public-key",
        text(&pair.public),
        "--out-dir",
        text(&out),
    ]));
    Encapsulation {
        ciphertext: out.join("ciphertext.bin"),
        secret: out.join("shared-secret.bin"),
    }
}

fn decaps(private: &Path, ciphertext: &Path, out: &Path) -> Output {
    hpq(&[
        "kem",
        "decaps",
        "--private-key",
        text(private),
        "--ciphertext",
        text(ciphertext),
        "--out-dir",
        text(out),
    ])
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

// ------------------------------------------------------------------ usage

#[test]
fn kem_help_is_printed_on_stdout() {
    let output = hpq(&["kem", "--help"]);
    assert_eq!(stdout(&output), KEM_HELP);
    assert!(output.stderr.is_empty());
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn usage_errors_print_the_kem_usage_and_exit_2() {
    let cases: &[(&[&str], &str)] = &[
        (&["kem"], "error: missing kem command"),
        (&["kem", "bogus"], "error: unrecognized kem command 'bogus'"),
        (
            &["kem", "bogus\u{1b}[31m"],
            "error: unrecognized kem command 'bogus\\u{1b}[31m'",
        ),
        (
            &["kem", "--help", "extra"],
            "error: unexpected argument 'extra'",
        ),
        (
            &["kem", "keygen", "--help"],
            "error: unexpected argument '--help'",
        ),
        (
            &["kem", "keygen", "--out-dir", "x"],
            "error: missing algorithm",
        ),
        (&["kem", "keygen"], "error: missing algorithm"),
        (
            &["kem", "keygen", "ML-KEM-768"],
            "error: missing option '--out-dir'",
        ),
        (
            &["kem", "keygen", "ML-KEM-768", "--out-dir"],
            "error: missing value for '--out-dir'",
        ),
        (
            &[
                "kem",
                "keygen",
                "ML-KEM-768",
                "--out-dir",
                "x",
                "--out-dir",
                "y",
            ],
            "error: duplicate option '--out-dir'",
        ),
        (
            &["kem", "keygen", "ML-KEM-768", "--out-dir", ""],
            "error: empty value for '--out-dir'",
        ),
        (
            &["kem", "keygen", "ML-KEM-768", "extra", "--out-dir", "x"],
            "error: unexpected argument 'extra'",
        ),
        (
            &["kem", "keygen", "ML-KEM-768", "--out-dir=x"],
            "error: unexpected argument '--out-dir=x'",
        ),
        (
            &["kem", "keygen", "ML-KEM-768", "--out-dir", "x", "--force"],
            "error: unexpected argument '--force'",
        ),
        (
            &["kem", "keygen", "nope", "--out-dir", "x"],
            "error: unknown algorithm 'nope'",
        ),
        (
            &["kem", "keygen", "x25519", "--out-dir", "x"],
            "error: unsupported algorithm for kem: 'X25519' (supported: ML-KEM-512, ML-KEM-768, ML-KEM-1024)",
        ),
        (
            &["kem", "keygen", "RSA", "--out-dir", "x"],
            "error: unsupported algorithm for kem: 'RSA' (supported: ML-KEM-512, ML-KEM-768, ML-KEM-1024)",
        ),
        (&["kem", "encaps"], "error: missing option '--public-key'"),
        (
            &["kem", "encaps", "--public-key", "a"],
            "error: missing option '--out-dir'",
        ),
        (
            &[
                "kem",
                "encaps",
                "ML-KEM-768",
                "--public-key",
                "a",
                "--out-dir",
                "d",
            ],
            "error: unexpected argument 'ML-KEM-768'",
        ),
        (
            &["kem", "encaps", "--public-key", "a", "--public-key", "b"],
            "error: duplicate option '--public-key'",
        ),
        (
            &["kem", "encaps", "--public-key", "", "--out-dir", "d"],
            "error: empty value for '--public-key'",
        ),
        (&["kem", "decaps"], "error: missing option '--private-key'"),
        (
            &["kem", "decaps", "--private-key", "a", "--out-dir", "d"],
            "error: missing option '--ciphertext'",
        ),
        (
            &["kem", "decaps", "--ciphertext", "c", "--private-key", "a"],
            "error: missing option '--out-dir'",
        ),
        (
            &["kem", "decaps", "--ciphertext"],
            "error: missing value for '--ciphertext'",
        ),
        (
            &[
                "kem",
                "decaps",
                "--private-key",
                "a",
                "--ciphertext",
                "c",
                "--out-dir",
                "d",
                "--public-key",
                "p",
            ],
            "error: unexpected argument '--public-key'",
        ),
    ];
    for (args, first_line) in cases {
        assert_usage(&hpq(args), first_line);
    }
}

// ------------------------------------------------------- real operations

#[test]
fn keygen_creates_private_artifacts_for_every_parameter_set() {
    for (algorithm, _) in SETS {
        let tmp = TempDir::new();
        let out = tmp.join("keys");
        let output = hpq(&["kem", "keygen", algorithm, "--out-dir", text(&out)]);
        let public_len = size(&out.join("public.pem"));
        assert_eq!(stdout(&output), keygen_report(algorithm, &out, public_len));
        assert!(output.stderr.is_empty());
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join("private.pem")), 0o600);
        assert_eq!(mode(&out.join("public.pem")), 0o600);
        assert_entries(&out, &["private.pem", "public.pem"]);
        let private = fs::read(out.join("private.pem")).expect("read");
        assert!(private.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
        let public = fs::read(out.join("public.pem")).expect("read");
        assert!(public.starts_with(b"-----BEGIN PUBLIC KEY-----\n"));
    }
}

#[test]
fn algorithm_names_are_case_insensitive_and_reported_canonically() {
    let tmp = TempDir::new();
    let out = tmp.join("keys");
    let output = hpq(&["kem", "keygen", "ml-kem-512", "--out-dir", text(&out)]);
    assert_ok(&output);
    assert!(stdout(&output).contains("\nAlgorithm: ML-KEM-512\n"));
}

#[test]
fn reports_and_diagnostics_never_contain_key_material() {
    let tmp = TempDir::new();
    let out = tmp.join("keys");
    let output = hpq(&["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)]);
    assert_ok(&output);
    let private = String::from_utf8(fs::read(out.join("private.pem")).expect("read")).expect("PEM");
    let body_line = private.lines().nth(1).expect("body line");
    let public = String::from_utf8(fs::read(out.join("public.pem")).expect("read")).expect("PEM");
    let public_line = public.lines().nth(1).expect("body line");
    for line in [body_line, public_line] {
        assert!(!stdout(&output).contains(line));
        assert!(!stderr(&output).contains(line));
    }
    assert!(!stdout(&output).contains("BEGIN"));
    // A failing decapsulation must not echo key material either.
    let bad = tmp.join("bad.bin");
    fs::write(&bad, [0_u8; 10]).expect("write");
    let failed = decaps(&out.join("private.pem"), &bad, &tmp.join("o2"));
    assert!(!stderr(&failed).contains(body_line));
    assert!(!stdout(&failed).contains(body_line));
}

#[test]
fn round_trip_agrees_for_every_parameter_set() {
    for (algorithm, ct_len) in SETS {
        let keys = pair(algorithm);
        let out = keys.dir.join("enc");
        let output = hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&keys.public),
            "--out-dir",
            text(&out),
        ]);
        assert_eq!(
            stdout(&output),
            encaps_report(algorithm, &keys.public, &out, ct_len)
        );
        assert!(output.stderr.is_empty());
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join("ciphertext.bin")), 0o600);
        assert_eq!(mode(&out.join("shared-secret.bin")), 0o600);
        assert_eq!(size(&out.join("ciphertext.bin")), ct_len);
        assert_eq!(size(&out.join("shared-secret.bin")), 32);
        assert_entries(&out, &["ciphertext.bin", "shared-secret.bin"]);

        let dec = keys.dir.join("dec");
        let output = decaps(&keys.private, &out.join("ciphertext.bin"), &dec);
        assert_eq!(
            stdout(&output),
            decaps_report(
                algorithm,
                &keys.private,
                &out.join("ciphertext.bin"),
                ct_len,
                &dec
            )
        );
        assert!(output.stderr.is_empty());
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(mode(&dec), 0o700);
        assert_eq!(mode(&dec.join("shared-secret.bin")), 0o600);
        assert_eq!(size(&dec.join("shared-secret.bin")), 32);
        assert_entries(&dec, &["shared-secret.bin"]);
        let sender = fs::read(out.join("shared-secret.bin")).expect("read");
        let receiver = fs::read(dec.join("shared-secret.bin")).expect("read");
        assert!(sender == receiver, "round trip secrets differ");
    }
}

#[test]
fn permissions_are_restrictive_even_with_a_permissive_umask() {
    let tmp = TempDir::new();
    let out = tmp.join("keys");
    let output = Command::new("/bin/sh")
        .args(["-c", "umask 0; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)])
        .output()
        .expect("run");
    assert_ok(&output);
    assert_eq!(mode(&out), 0o700);
    assert_eq!(mode(&out.join("private.pem")), 0o600);
    assert_eq!(mode(&out.join("public.pem")), 0o600);
}

#[test]
fn repeated_encapsulations_differ() {
    let keys = pair("ML-KEM-768");
    let first = encaps(&keys, "e1");
    let second = encaps(&keys, "e2");
    let ct1 = fs::read(&first.ciphertext).expect("read");
    let ct2 = fs::read(&second.ciphertext).expect("read");
    let ss1 = fs::read(&first.secret).expect("read");
    let ss2 = fs::read(&second.secret).expect("read");
    assert!(ct1 != ct2, "ciphertexts repeated");
    assert!(ss1 != ss2, "secrets repeated");
}

#[test]
fn independent_key_pairs_differ() {
    for (algorithm, _) in SETS {
        let a = pair(algorithm);
        let b = pair(algorithm);
        let ka = fs::read(&a.private).expect("read");
        let kb = fs::read(&b.private).expect("read");
        assert!(ka != kb, "{algorithm}: private keys repeated");
    }
}

#[test]
fn interoperates_with_direct_provider_operations() {
    for (algorithm, _) in SETS {
        // A: HORIZON-PQ keys, direct encapsulation, HORIZON-PQ decapsulation.
        let keys = pair(algorithm);
        let ct = keys.dir.join("a-ct.bin");
        let sender = keys.dir.join("a-ss.bin");
        openssl(&[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            text(&keys.public),
            "-out",
            text(&ct),
            "-secret",
            text(&sender),
        ]);
        let dec = keys.dir.join("a-dec");
        assert_ok(&decaps(&keys.private, &ct, &dec));
        let received = fs::read(dec.join("shared-secret.bin")).expect("read");
        assert!(fs::read(&sender).expect("read") == received, "A differs");

        // B: direct keys, HORIZON-PQ encapsulation, direct decapsulation.
        let tmp = TempDir::new();
        let private = tmp.join("k.pem");
        let public = tmp.join("p.pem");
        openssl(&["genpkey", "-algorithm", algorithm, "-out", text(&private)]);
        openssl(&[
            "pkey",
            "-in",
            text(&private),
            "-pubout",
            "-out",
            text(&public),
        ]);
        let enc = tmp.join("b-enc");
        assert_ok(&hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&public),
            "--out-dir",
            text(&enc),
        ]));
        let direct = tmp.join("b-ss.bin");
        openssl(&[
            "pkeyutl",
            "-decap",
            "-inkey",
            text(&private),
            "-in",
            text(&enc.join("ciphertext.bin")),
            "-secret",
            text(&direct),
        ]);
        assert!(
            fs::read(&direct).expect("read")
                == fs::read(enc.join("shared-secret.bin")).expect("read"),
            "B differs"
        );
    }
}

// --------------------------------------------------- implicit rejection

#[test]
fn modified_ciphertext_yields_a_different_secret_without_error() {
    for (algorithm, ct_len) in SETS {
        let keys = pair(algorithm);
        let enc = encaps(&keys, "enc");
        let mut bytes = fs::read(&enc.ciphertext).expect("read");
        bytes[0] ^= 0x01;
        let last = bytes.len() - 1;
        bytes[last] ^= 0x80;
        let modified = keys.dir.join("modified.bin");
        fs::write(&modified, &bytes).expect("write");
        let dec = keys.dir.join("dec");
        let output = decaps(&keys.private, &modified, &dec);
        assert_eq!(
            stdout(&output),
            decaps_report(algorithm, &keys.private, &modified, ct_len, &dec)
        );
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert_eq!(size(&dec.join("shared-secret.bin")), 32);
        let received = fs::read(dec.join("shared-secret.bin")).expect("read");
        assert!(
            fs::read(&enc.secret).expect("read") != received,
            "implicit rejection should differ"
        );
    }
}

#[test]
fn a_different_valid_private_key_yields_a_different_secret_without_error() {
    for (algorithm, _) in SETS {
        let keys = pair(algorithm);
        let other = pair(algorithm);
        let enc = encaps(&keys, "enc");
        let dec = keys.dir.join("dec");
        let output = decaps(&other.private, &enc.ciphertext, &dec);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert!(stdout(&output).contains("\nAgreement: NOT VERIFIED\n"));
        let received = fs::read(dec.join("shared-secret.bin")).expect("read");
        assert!(fs::read(&enc.secret).expect("read") != received);
    }
}

#[test]
fn a_ciphertext_of_the_wrong_size_is_rejected_before_any_output() {
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    let good = fs::read(&enc.ciphertext).expect("read");
    for (name, bytes, found) in [
        ("short.bin", &good[..1087], 1087),
        ("empty.bin", &good[..0], 0),
        ("long.bin", &[good.clone(), vec![0]].concat()[..], 1089),
    ] {
        let path = keys.dir.join(name);
        fs::write(&path, bytes).expect("write");
        let dec = keys.dir.join(format!("dec-{name}"));
        assert_failure(
            &decaps(&keys.private, &path, &dec),
            &format!("ciphertext is {found} bytes; ML-KEM-768 requires 1088 bytes"),
        );
        assert!(!dec.exists());
    }
    // A ciphertext for another parameter set has the wrong size too.
    let other = pair("ML-KEM-512");
    let enc512 = encaps(&other, "enc");
    let dec = keys.dir.join("dec-512");
    assert_failure(
        &decaps(&keys.private, &enc512.ciphertext, &dec),
        "ciphertext is 768 bytes; ML-KEM-768 requires 1088 bytes",
    );
    assert!(!dec.exists());
}

// ------------------------------------------------- key validation (real)

#[test]
fn non_ml_kem_keys_are_rejected() {
    let tmp = TempDir::new();
    let ct = tmp.join("ct.bin");
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    fs::copy(&enc.ciphertext, &ct).expect("copy");
    for (algorithm, extra) in [
        ("X25519", None),
        ("RSA", Some(["-pkeyopt", "rsa_keygen_bits:2048"])),
    ] {
        let private = tmp.join(format!("{algorithm}.pem"));
        let public = tmp.join(format!("{algorithm}.pub.pem"));
        let mut args = vec!["genpkey", "-algorithm", algorithm, "-out", text(&private)];
        if let Some(extra) = &extra {
            args.extend(extra);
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
        let out = tmp.join(format!("{algorithm}-out"));
        assert_failure(
            &hpq(&[
                "kem",
                "encaps",
                "--public-key",
                text(&public),
                "--out-dir",
                text(&out),
            ]),
            "public key is not an ML-KEM key",
        );
        assert!(!out.exists());
        assert_failure(
            &decaps(&private, &ct, &out),
            "private key is not an ML-KEM key",
        );
        assert!(!out.exists());
    }
}

#[test]
fn invalid_key_files_are_rejected() {
    let tmp = TempDir::new();
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    let out = tmp.join("out");
    let path = |name: &str, bytes: &[u8]| {
        let path = tmp.join(name);
        fs::write(&path, bytes).expect("write");
        path
    };
    let encaps_args = |public: &Path| {
        hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(public),
            "--out-dir",
            text(&out),
        ])
    };

    // A private key PEM in the public slot, garbage and DER are not PEM public keys.
    for file in [
        keys.private.clone(),
        path("garbage.pem", b"hello world\n"),
        path("empty.pem", b""),
        path("nolf.pem", b"-----BEGIN PUBLIC KEY-----"),
        path("der.pem", &[0x30, 0x82, 0x04, 0xa2, 0x30, 0x0b]),
    ] {
        assert_failure(
            &encaps_args(&file),
            &format!("public key '{}' is not a PEM public key", file.display()),
        );
    }
    // A PEM public key header over garbage fails in the provider type check.
    let broken = path(
        "broken.pem",
        b"-----BEGIN PUBLIC KEY-----\nAAAAAAAA\n-----END PUBLIC KEY-----\n",
    );
    assert_failure(
        &encaps_args(&broken),
        "provider operation failed: key type check",
    );
    // Private slot: garbage, a public key and a truncated key fail the type check.
    let truncated = {
        let bytes = fs::read(&keys.private).expect("read");
        path("truncated.pem", &bytes[..bytes.len() / 2])
    };
    for file in [
        path("garbage-private.pem", b"hello\n"),
        keys.public.clone(),
        truncated,
    ] {
        assert_failure(
            &decaps(&file, &enc.ciphertext, &out),
            "provider operation failed: key type check",
        );
    }
    assert!(!out.exists());
}

#[test]
fn encrypted_private_keys_fail_without_prompting() {
    let tmp = TempDir::new();
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    let encrypted = tmp.join("enc.pem");
    // The throwaway passphrase protects an empty lab key, never a real secret.
    openssl(&[
        "genpkey",
        "-algorithm",
        "ML-KEM-768",
        "-aes256",
        "-pass",
        "pass:hpq-test",
        "-out",
        text(&encrypted),
    ]);
    assert_failure(
        &decaps(&encrypted, &enc.ciphertext, &tmp.join("out")),
        "provider operation failed: key type check",
    );
    assert!(!tmp.join("out").exists());
}

// ------------------------------------------------- input file validation

#[test]
fn missing_and_unsafe_input_files_are_rejected() {
    let tmp = TempDir::new();
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    let out = tmp.join("out");

    let missing = tmp.join("missing.pem");
    assert_failure(
        &hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&missing),
            "--out-dir",
            text(&out),
        ]),
        &format!("cannot access public key '{}'", missing.display()),
    );
    assert_failure(
        &decaps(&missing, &enc.ciphertext, &out),
        &format!("cannot access private key '{}'", missing.display()),
    );
    assert_failure(
        &decaps(&keys.private, &missing, &out),
        &format!("cannot access ciphertext '{}'", missing.display()),
    );

    let link = tmp.join("link.pem");
    symlink(&keys.public, &link).expect("symlink");
    assert_failure(
        &hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&link),
            "--out-dir",
            text(&out),
        ]),
        &format!("public key '{}' is a symbolic link", link.display()),
    );
    let private_link = tmp.join("private-link.pem");
    symlink(&keys.private, &private_link).expect("symlink");
    assert_failure(
        &decaps(&private_link, &enc.ciphertext, &out),
        &format!(
            "private key '{}' is a symbolic link",
            private_link.display()
        ),
    );
    let ct_link = tmp.join("ct-link.bin");
    symlink(&enc.ciphertext, &ct_link).expect("symlink");
    assert_failure(
        &decaps(&keys.private, &ct_link, &out),
        &format!("ciphertext '{}' is a symbolic link", ct_link.display()),
    );

    let fifo = tmp.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo")
            .success()
    );
    assert_failure(
        &hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&fifo),
            "--out-dir",
            text(&out),
        ]),
        &format!("public key '{}' is not a regular file", fifo.display()),
    );
    assert_failure(
        &decaps(&keys.private, &fifo, &out),
        &format!("ciphertext '{}' is not a regular file", fifo.display()),
    );
    assert_failure(
        &decaps(&tmp.0, &enc.ciphertext, &out),
        &format!("private key '{}' is not a regular file", tmp.0.display()),
    );
    assert!(!out.exists());
}

#[test]
fn oversized_input_files_are_rejected() {
    let tmp = TempDir::new();
    let keys = pair("ML-KEM-768");
    let out = tmp.join("out");
    let big = tmp.join("big");
    fs::write(&big, vec![b'A'; 16_385]).expect("write");
    assert_failure(
        &hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&big),
            "--out-dir",
            text(&out),
        ]),
        &format!("public key '{}' exceeds 16384 bytes", big.display()),
    );
    assert_failure(
        &decaps(&big, &big, &out),
        &format!("private key '{}' exceeds 16384 bytes", big.display()),
    );
    assert_failure(
        &decaps(&keys.private, &big, &out),
        &format!("ciphertext '{}' exceeds 16384 bytes", big.display()),
    );
    assert!(!out.exists());
}

#[test]
fn unreadable_input_files_are_rejected() {
    let tmp = TempDir::new();
    let keys = pair("ML-KEM-768");
    let out = tmp.join("out");
    let locked = tmp.join("locked.pem");
    fs::copy(&keys.public, &locked).expect("copy");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
    if File::open(&locked).is_ok() {
        return; // running as a user that ignores permissions (root)
    }
    assert_failure(
        &hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&locked),
            "--out-dir",
            text(&out),
        ]),
        &format!("cannot read public key '{}'", locked.display()),
    );
    assert!(!out.exists());
}

// ----------------------------------------------------- output directory

#[test]
fn existing_output_paths_are_never_touched() {
    let tmp = TempDir::new();
    let existing = tmp.join("existing");
    fs::create_dir(&existing).expect("mkdir");
    fs::write(existing.join("keep"), b"keep").expect("write");
    let file = tmp.join("file");
    fs::write(&file, b"keep").expect("write");
    let dangling = tmp.join("dangling");
    symlink(tmp.join("nowhere"), &dangling).expect("symlink");
    let to_dir = tmp.join("to-dir");
    symlink(&existing, &to_dir).expect("symlink");
    for path in [&existing, &file, &dangling, &to_dir] {
        assert_failure(
            &hpq(&["kem", "keygen", "ML-KEM-768", "--out-dir", text(path)]),
            &format!("output directory '{}' already exists", path.display()),
        );
    }
    assert_entries(&existing, &["keep"]);
    assert_eq!(fs::read(&file).expect("read"), b"keep");
    assert!(
        fs::symlink_metadata(&dangling)
            .expect("lstat")
            .file_type()
            .is_symlink()
    );
    assert!(!tmp.join("nowhere").exists());
    assert_entries(&tmp.0, &["dangling", "existing", "file", "to-dir"]);

    // Encaps and decaps reject an existing directory too, before any provider work.
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    assert_failure(
        &hpq(&[
            "kem",
            "encaps",
            "--public-key",
            text(&keys.public),
            "--out-dir",
            text(&existing),
        ]),
        &format!("output directory '{}' already exists", existing.display()),
    );
    assert_failure(
        &decaps(&keys.private, &enc.ciphertext, &existing),
        &format!("output directory '{}' already exists", existing.display()),
    );
    assert_entries(&existing, &["keep"]);
}

#[test]
fn the_parent_of_the_output_directory_must_exist() {
    let tmp = TempDir::new();
    let out = tmp.join("missing-parent").join("out");
    assert_failure(
        &hpq(&["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)]),
        &format!(
            "parent of output directory '{}' is not an existing directory",
            out.display()
        ),
    );
    let file = tmp.join("file");
    fs::write(&file, b"x").expect("write");
    let under_file = file.join("out");
    assert_failure(
        &hpq(&[
            "kem",
            "keygen",
            "ML-KEM-768",
            "--out-dir",
            text(&under_file),
        ]),
        &format!(
            "parent of output directory '{}' is not an existing directory",
            under_file.display()
        ),
    );
    assert_entries(&tmp.0, &["file"]);
}

#[test]
fn relative_paths_with_spaces_and_dashes_are_handled_and_reported_absolute() {
    let tmp = TempDir::new();
    let output = hpq_in(
        &tmp.0,
        &["kem", "keygen", "ML-KEM-768", "--out-dir", "-my keys"],
    );
    assert_ok(&output);
    let out = tmp.join("-my keys");
    assert!(stdout(&output).contains(&format!(
        "Output directory: {} (mode 0700)\n",
        out.display()
    )));
    assert_eq!(mode(&out), 0o700);

    // A value that looks like an option is taken as the value.
    let output = hpq_in(
        &tmp.0,
        &["kem", "keygen", "ML-KEM-512", "--out-dir", "--public-key"],
    );
    assert_ok(&output);
    assert_eq!(mode(&tmp.join("--public-key")), 0o700);

    let output = hpq_in(
        &tmp.0,
        &[
            "kem",
            "encaps",
            "--public-key",
            "-my keys/public.pem",
            "--out-dir",
            "enc out",
        ],
    );
    assert_ok(&output);
    assert_eq!(mode(&tmp.join("enc out/ciphertext.bin")), 0o600);
    let output = hpq_in(
        &tmp.0,
        &[
            "kem",
            "decaps",
            "--private-key",
            "-my keys/private.pem",
            "--ciphertext",
            "enc out/ciphertext.bin",
            "--out-dir",
            "dec out",
        ],
    );
    assert_ok(&output);
    assert!(
        fs::read(tmp.join("dec out/shared-secret.bin")).expect("read")
            == fs::read(tmp.join("enc out/shared-secret.bin")).expect("read")
    );
}

#[test]
fn hostile_paths_are_escaped_in_reports_and_diagnostics() {
    let tmp = TempDir::new();
    let hostile = tmp.join("a\u{1b}[31mb\nc");
    let output = hpq(&["kem", "keygen", "ML-KEM-768", "--out-dir", text(&hostile)]);
    assert_ok(&output);
    let shown = format!("{}/a\\u{{1b}}[31mb\\u{{a}}c", tmp.0.display());
    assert!(stdout(&output).contains(&format!("Output directory: {shown} (mode 0700)\n")));
    assert!(!stdout(&output).contains('\u{1b}'));

    let again = hpq(&["kem", "keygen", "ML-KEM-768", "--out-dir", text(&hostile)]);
    assert_failure(
        &again,
        &format!("output directory '{shown}' already exists"),
    );
    let missing = tmp.join("m\u{7}x");
    let out = tmp.join("out");
    let failed = hpq(&[
        "kem",
        "encaps",
        "--public-key",
        text(&missing),
        "--out-dir",
        text(&out),
    ]);
    assert_failure(
        &failed,
        &format!("cannot access public key '{}/m\\u{{7}}x'", tmp.0.display()),
    );
}

// ------------------------------------------------------ fake providers

#[test]
fn provider_resolution_and_version_failures_are_exit_1() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let empty = TempDir::new();
    assert_failure(
        &hpq_with_path(
            &empty.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        "OpenSSL provider not found: no 'openssl' executable on PATH",
    );
    for script in [
        "echo 'OpenSSL 3.4.9 1 Jan 2025'",
        "echo 'LibreSSL 4.0.0'",
        "echo 'garbage'",
        "echo 'OpenSSL 3.5.0 x'; echo extra",
    ] {
        assert_failure(
            &hpq_with_path(
                &fake(script).0,
                &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
            ),
            "unsupported OpenSSL provider: OpenSSL 3.5.0 or later is required",
        );
    }
    assert_failure(
        &hpq_with_path(
            &fake("exit 3").0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        "provider operation failed: version check",
    );
    let broken = fake("exit 0");
    fs::write(broken.join("openssl"), "#!/nonexistent/interpreter\n").expect("write");
    assert_failure(
        &hpq_with_path(
            &broken.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        &format!(
            "cannot run OpenSSL provider '{}/openssl'",
            broken.0.display()
        ),
    );
    assert!(!out.exists());
}

#[test]
fn provider_failures_remove_only_what_the_operation_created() {
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    let tmp = TempDir::new();
    fs::write(tmp.join("unrelated"), b"keep").expect("write");
    let out = tmp.join("out");
    let step = |name: &str, step: &str| -> (String, String) {
        (
            format!(
                "case \"$1\" in {name}) echo SECRET-MARKER; echo SECRET-MARKER >&2; exit 1;; esac\nexec {{real}} \"$@\""
            ),
            step.to_owned(),
        )
    };
    // genpkey, then pkey (extraction), then pkey -text_pub (type check) are all `pkey`.
    let keygen_cases = [
        step("genpkey", "key generation"),
        step("pkey", "public key extraction"),
    ];
    for (script, label) in keygen_cases {
        let provider = fake(&script);
        let output = hpq_with_path(
            &provider.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        );
        assert_failure(&output, &format!("provider operation failed: {label}"));
        assert!(!out.exists(), "{label}: output directory left behind");
        assert_entries(&tmp.0, &["unrelated"]);
    }
    // Encaps: the type check (pkey) fails first; then the encapsulation itself.
    let provider = fake(&step("pkey", "").0);
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &[
                "kem",
                "encaps",
                "--public-key",
                text(&keys.public),
                "--out-dir",
                text(&out),
            ],
        ),
        "provider operation failed: key type check",
    );
    let provider = fake(&step("pkeyutl", "").0);
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &[
                "kem",
                "encaps",
                "--public-key",
                text(&keys.public),
                "--out-dir",
                text(&out),
            ],
        ),
        "provider operation failed: encapsulation",
    );
    assert!(!out.exists());
    let provider = fake(&step("pkeyutl", "").0);
    let output = hpq_with_path(
        &provider.0,
        &[
            "kem",
            "decaps",
            "--private-key",
            text(&keys.private),
            "--ciphertext",
            text(&enc.ciphertext),
            "--out-dir",
            text(&out),
        ],
    );
    assert_failure(&output, "provider operation failed: decapsulation");
    assert!(!out.exists());
    assert_entries(&tmp.0, &["unrelated"]);
}

#[test]
fn provider_text_is_never_echoed() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "case \"$1\" in genpkey) echo SECRET-MARKER; echo SECRET-MARKER >&2; exit 1;; esac\nexec {real} \"$@\"",
    );
    let output = hpq_with_path(
        &provider.0,
        &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
    );
    assert!(!stdout(&output).contains("SECRET-MARKER"));
    assert!(!stderr(&output).contains("SECRET-MARKER"));
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn a_type_line_that_does_not_match_is_rejected() {
    let keys = pair("ML-KEM-768");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    for line in [
        "X25519 Public-Key:",
        "ML-KEM-768 Public-Key: x",
        "",
        "ml-kem-768 Public-Key:",
    ] {
        let provider = fake(&format!(
            "case \"$1\" in pkey) echo '{line}'; exit 0;; esac\nexec {{real}} \"$@\""
        ));
        assert_failure(
            &hpq_with_path(
                &provider.0,
                &[
                    "kem",
                    "encaps",
                    "--public-key",
                    text(&keys.public),
                    "--out-dir",
                    text(&out),
                ],
            ),
            "public key is not an ML-KEM key",
        );
        assert!(!out.exists());
    }
    // A generated public key whose type is not the requested set is an invalid artifact.
    let provider = fake(
        "if [ \"$1\" = pkey ] && [ \"$2\" = -pubin ]; then echo 'ML-KEM-512 Public-Key:'; exit 0; fi\nexec {real} \"$@\"",
    );
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        "provider produced an invalid public.pem",
    );
    assert!(!out.exists());
}

#[test]
fn artifacts_of_the_wrong_size_are_invalid_and_cleaned_up() {
    let keys = pair("ML-KEM-768");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let cases = [("-secret", "shared-secret.bin"), ("-out", "ciphertext.bin")];
    for (option, artifact) in cases {
        let provider = fake(&format!(
            "if [ \"$1\" = pkeyutl ]; then {{real}} \"$@\" || exit 1\n\
             p=; for a; do [ \"$p\" = {option} ] && t=$a; p=$a; done\n\
             printf x > \"$t\"; exit 0; fi\nexec {{real}} \"$@\""
        ));
        assert_failure(
            &hpq_with_path(
                &provider.0,
                &[
                    "kem",
                    "encaps",
                    "--public-key",
                    text(&keys.public),
                    "--out-dir",
                    text(&out),
                ],
            ),
            &format!("provider produced an invalid {artifact}"),
        );
        assert!(!out.exists(), "{artifact}: output directory left behind");
    }
    // An empty private key file produced by a provider that wrote nothing.
    let provider = fake("case \"$1\" in genpkey) exit 0;; esac\nexec {real} \"$@\"");
    let output = hpq_with_path(
        &provider.0,
        &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(!out.exists());
}

#[test]
fn provider_output_beyond_the_limit_is_terminated() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "case \"$1\" in genpkey) while :; do echo 0123456789012345678901234567890; done;; esac\nexec {real} \"$@\"",
    );
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        "provider output exceeded 262144 bytes and was terminated: key generation",
    );
    assert!(!out.exists());
}

#[test]
fn a_provider_that_does_not_finish_is_terminated_after_10_seconds() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "case \"$1\" in genpkey) echo $$ > {here}/pid; exec /usr/bin/sleep 60;; esac\nexec {real} \"$@\"",
    );
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        "provider did not finish within 10 seconds and was terminated: key generation",
    );
    assert!(!out.exists());
    let pid = fs::read_to_string(provider.join("pid")).expect("pid");
    assert!(
        !Path::new(&format!("/proc/{}", pid.trim())).exists(),
        "provider still running"
    );
}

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
    let tmp = TempDir::new();
    let real = real_openssl();

    let provider = fake(log);
    let keys = tmp.join("keys dir");
    assert_ok(&hpq_with_path(
        &provider.0,
        &["kem", "keygen", "ml-kem-768", "--out-dir", text(&keys)],
    ));
    // Paths contain a space, so compare element by element.
    let d = text(&keys);
    assert_eq!(
        calls(&provider),
        vec![
            words("version"),
            vec![
                "genpkey",
                "-algorithm",
                "ML-KEM-768",
                "-outform",
                "PEM",
                "-out",
                &format!("{d}/private.pem")
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
            vec![
                "pkey",
                "-inform",
                "PEM",
                "-passin",
                "pass:",
                "-in",
                &format!("{d}/private.pem"),
                "-pubout",
                "-outform",
                "PEM",
                "-out",
                &format!("{d}/public.pem")
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
            vec![
                "pkey",
                "-pubin",
                "-inform",
                "PEM",
                "-in",
                &format!("{d}/public.pem"),
                "-text_pub",
                "-noout"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        ]
    );

    let provider = fake(log);
    let enc = tmp.join("enc");
    let public = format!("{d}/public.pem");
    assert_ok(&hpq_with_path(
        &provider.0,
        &[
            "kem",
            "encaps",
            "--public-key",
            &public,
            "--out-dir",
            text(&enc),
        ],
    ));
    let e = text(&enc);
    let owned = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_owned()).collect() };
    assert_eq!(
        calls(&provider),
        vec![
            owned(&["version"]),
            owned(&[
                "pkey",
                "-pubin",
                "-inform",
                "PEM",
                "-in",
                &public,
                "-text_pub",
                "-noout"
            ]),
            owned(&[
                "pkeyutl",
                "-encap",
                "-pubin",
                "-keyform",
                "PEM",
                "-inkey",
                &public,
                "-out",
                &format!("{e}/ciphertext.bin"),
                "-secret",
                &format!("{e}/shared-secret.bin")
            ]),
        ]
    );

    let provider = fake(log);
    let dec = tmp.join("dec");
    let private = format!("{d}/private.pem");
    let ct = format!("{e}/ciphertext.bin");
    assert_ok(&hpq_with_path(
        &provider.0,
        &[
            "kem",
            "decaps",
            "--private-key",
            &private,
            "--ciphertext",
            &ct,
            "--out-dir",
            text(&dec),
        ],
    ));
    assert_eq!(
        calls(&provider),
        vec![
            owned(&["version"]),
            owned(&[
                "pkey",
                "-inform",
                "PEM",
                "-passin",
                "pass:",
                "-in",
                &private,
                "-text_pub",
                "-noout"
            ]),
            owned(&[
                "pkeyutl",
                "-decap",
                "-keyform",
                "PEM",
                "-passin",
                "pass:",
                "-inkey",
                &private,
                "-in",
                &ct,
                "-secret",
                &format!("{}/shared-secret.bin", text(&dec))
            ]),
        ]
    );
    let _ = real;
}

#[test]
fn outputs_exist_empty_with_private_modes_before_the_provider_writes() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider = fake(
        "if [ \"$1\" = genpkey ]; then p=; for a; do [ \"$p\" = -out ] && o=$a; p=$a; done\n\
         /usr/bin/stat -c '%a %s' \"$o\" >> {here}/pre\n\
         /usr/bin/stat -c '%a' \"${o%/*}\" >> {here}/pre; fi\n\
         if [ \"$1\" = pkey ] && [ \"$2\" = -inform ]; then p=; for a; do [ \"$p\" = -out ] && o=$a; p=$a; done\n\
         /usr/bin/stat -c '%a %s' \"$o\" >> {here}/pre; fi\n\
         exec {real} \"$@\"",
    );
    assert_ok(&hpq_with_path(
        &provider.0,
        &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
    ));
    assert_eq!(
        fs::read_to_string(provider.join("pre")).expect("pre"),
        "600 0\n700\n600 0\n"
    );

    let keys = pair("ML-KEM-768");
    let provider = fake(
        "if [ \"$1\" = pkeyutl ]; then p=; for a; do [ \"$p\" = -out ] && o=$a; [ \"$p\" = -secret ] && s=$a; p=$a; done\n\
         /usr/bin/stat -c '%a %s' \"$o\" \"$s\" >> {here}/pre; fi\n\
         exec {real} \"$@\"",
    );
    let enc = tmp.join("enc");
    assert_ok(&hpq_with_path(
        &provider.0,
        &[
            "kem",
            "encaps",
            "--public-key",
            text(&keys.public),
            "--out-dir",
            text(&enc),
        ],
    ));
    assert_eq!(
        fs::read_to_string(provider.join("pre")).expect("pre"),
        "600 0\n600 0\n"
    );
}

#[test]
fn the_child_environment_is_empty() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider =
        fake("if [ \"$1\" = genpkey ]; then /usr/bin/env > {here}/env; fi\nexec {real} \"$@\"");
    let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)])
        .env("PATH", &provider.0)
        .env("OPENSSL_CONF", "/nonexistent")
        .env("HPQ_CANARY", "1")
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
fn the_kem_module_has_no_network_code() {
    let source = include_str!("../src/kem.rs");
    for forbidden in ["std::net", "TcpStream", "UdpSocket", "unsafe"] {
        assert!(!source.contains(forbidden), "kem.rs mentions {forbidden}");
    }
}

#[test]
fn no_randomness_parameters_are_ever_passed_to_the_provider() {
    let source = include_str!("../src/kem.rs");
    for forbidden in ["pkeyopt", "-rand", "-seed", "seed", "-engine", "-provider"] {
        assert!(!source.contains(forbidden), "kem.rs mentions {forbidden}");
    }
}

/// A fake provider that makes the output directory group-readable during the
/// call named by `step`, as a hostile or buggy provider could.
fn loosening(step: &str) -> TempDir {
    fake(&format!(
        "if [ \"$1\" = {step} ]; then p=; for a; do [ \"$p\" = -out ] && o=$a; [ \"$p\" = -secret ] && o=$a; p=$a; done\n\
         /usr/bin/chmod 755 \"${{o%/*}}\"; fi\nexec {{real}} \"$@\""
    ))
}

#[test]
fn a_directory_that_is_not_exactly_0700_after_the_provider_ran_is_rejected() {
    let keys = pair("ML-KEM-768");
    let enc = encaps(&keys, "enc");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let message = format!("output directory '{}' is not private", out.display());
    let provider = loosening("pkeyutl");
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &[
                "kem",
                "encaps",
                "--public-key",
                text(&keys.public),
                "--out-dir",
                text(&out),
            ],
        ),
        &message,
    );
    assert!(!out.exists());
    let output = hpq_with_path(
        &provider.0,
        &[
            "kem",
            "decaps",
            "--private-key",
            text(&keys.private),
            "--ciphertext",
            text(&enc.ciphertext),
            "--out-dir",
            text(&out),
        ],
    );
    assert_failure(&output, &message);
    assert!(!out.exists());
    let provider = loosening("genpkey");
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        ),
        &message,
    );
    assert!(!out.exists());
    assert_entries(&tmp.0, &[]);
}

#[test]
fn a_directory_created_with_a_restrictive_umask_is_not_exactly_0700() {
    // umask 0200 turns the requested mode 0700 into 0500.
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let output = Command::new("/bin/sh")
        .args(["-c", "umask 0200; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)])
        .output()
        .expect("run");
    assert_failure(
        &output,
        &format!("output directory '{}' is not private", out.display()),
    );
    assert!(!out.exists());
}

#[test]
fn an_incomplete_cleanup_is_reported_and_removes_nothing_else() {
    let keys = pair("ML-KEM-768");
    let tmp = TempDir::new();
    let out = tmp.join("out");
    // The provider drops an unexpected file into the directory, then fails.
    let provider = fake(
        "if [ \"$1\" = pkeyutl ]; then p=; for a; do [ \"$p\" = -out ] && o=$a; p=$a; done\n\
         echo x > \"${o%/*}/unexpected\"; exit 1; fi\nexec {real} \"$@\"",
    );
    let output = hpq_with_path(
        &provider.0,
        &[
            "kem",
            "encaps",
            "--public-key",
            text(&keys.public),
            "--out-dir",
            text(&out),
        ],
    );
    assert_eq!(
        stderr(&output),
        format!(
            "error: provider operation failed: encapsulation\n\
             error: incomplete output left at '{}'\n",
            out.display()
        )
    );
    assert!(output.stdout.is_empty());
    assert_eq!(output.status.code(), Some(1));
    // Only the files this operation created were removed; never recursively.
    assert_entries(&out, &["unexpected"]);
}
