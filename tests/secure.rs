//! Integration tests for `horizon-pq secure`, run against the compiled binary.
//!
//! Real operations need OpenSSL >= 3.5 on PATH. Certificates, keys and
//! envelopes are generated at test time with the real provider and never
//! committed. Provider failures use an `openssl` shell script alone on PATH.
//! Keys and plaintext are compared with `assert!(a == b)` only, so a failure
//! never prints their bytes.

use std::env;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const SECURE_USAGE: &str = "\
Usage: horizon-pq secure --help
       horizon-pq secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
";

const SECURE_HELP: &str = "\
Encrypt a file to one recipient certificate and decrypt it with the private key,
as one fixed CMS profile (AuthEnvelopedData, ML-KEM-768 KEMRecipientInfo,
HKDF-SHA256, AES-256 key wrap, AES-256-GCM) through the OpenSSL provider found
on PATH: OpenSSL 3.6.0 or later (qualified with 4.0.3; behaviour requalified
with 4.0.4, the audit was not repeated). HORIZON-PQ implements no cryptography.
Experimental: not qualified for production cryptographic protection. Offline.

Usage: horizon-pq secure --help
       horizon-pq secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>
       horizon-pq secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>

Arguments:
  --recipient <CERTIFICATE>  Recipient X.509 certificate, PEM, holding an
                             ML-KEM-768 public key
  --private-key <FILE>       Recipient ML-KEM-768 private key, unencrypted
                             PKCS#8 PEM
  --input <FILE>             encrypt: file to encrypt, at most 16777216 bytes
                             decrypt: DER envelope, at most 17825792 bytes
  --out-dir <DIRECTORY>      New directory to create with mode 0700; it must not
                             exist and its parent must exist

Output files, mode 0600:
  encrypt  envelope.der
  decrypt  plaintext.bin (published only after authentication succeeds)

Exit status:
  0  Requested operation completed
  1  Provider missing or unsupported, provider failure, timeout, output limit,
     filesystem, certificate, profile, decryption or publication failure
  2  Usage error
";

const PROFILE_TEXT: &str = "CMS AuthEnvelopedData; KEMRecipientInfo ML-KEM-768; HKDF-SHA256; AES-256 key wrap; AES-256-GCM";
const PROFILE_FAILURE: &str = "envelope does not match the required CMS profile";
const DECRYPT_FAILURE: &str =
    "decryption failed: the envelope could not be authenticated or decrypted with this key";
const MIB16: usize = 16 * 1024 * 1024;

const LIMITATIONS: &str = "\nLimitations:\n\
\x20 Authenticated decryption proves the content was not modified after
  encryption to this recipient; it does not identify the sender: anyone
  holding the recipient certificate can create a valid envelope.
  The recipient certificate is not validated against any trust anchor,
  chain or revocation source; obtain and authenticate it independently.
  No forward secrecy. The private key is stored unencrypted; files are
  not securely erased and an abrupt termination may leave private staging
  files in the new output directory.
  The cryptography is provided by OpenSSL; HORIZON-PQ implements none and
  claims no FIPS 140 module validation. Experimental: not qualified for
  production cryptographic protection.
";

// ---------------------------------------------------------------- helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-secure-test-{}-{}",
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
    assert_eq!(stderr(output), format!("{first_line}\n{SECURE_USAGE}"));
    assert!(output.stdout.is_empty(), "stdout: {}", stdout(output));
    assert_eq!(output.status.code(), Some(2), "exit code");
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

/// Runs the real provider directly; arguments never include secrets.
#[track_caller]
fn openssl(args: &[&str]) {
    let output = Command::new(real_openssl())
        .args(args)
        .stdin(Stdio::null())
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

/// Deterministic binary content of `len` bytes that contains `marker`.
fn content(len: usize, marker: &[u8]) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ len as u64;
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    if len >= marker.len() + 8 {
        bytes[8..8 + marker.len()].copy_from_slice(marker);
    }
    bytes
}

const MARKER: &[u8] = b"PLAINTEXT-CANARY-0xC0FFEE";

// --------------------------------------------------------------- fixtures

/// A synthetic signing CA, generated for this test only.
struct Ca {
    dir: TempDir,
}

impl Ca {
    fn new() -> Self {
        let dir = TempDir::new();
        let key = dir.join("ca.key");
        let crt = dir.join("ca.crt");
        openssl(&["genpkey", "-algorithm", "ML-DSA-65", "-out", text(&key)]);
        openssl(&[
            "req",
            "-x509",
            "-new",
            "-key",
            text(&key),
            "-subj",
            "/CN=HPQ synthetic CA",
            "-days",
            "1",
            "-out",
            text(&crt),
        ]);
        Self { dir }
    }
}

struct Recipient {
    _dir: TempDir,
    key: PathBuf,
    cert: PathBuf,
}

/// A certificate for a fresh key of `algorithm` (genpkey arguments), with the
/// extension line `ext` and extra `x509` arguments `window`.
fn recipient_with(ca: &Ca, algorithm: &[&str], ext: &str, window: &[&str]) -> Recipient {
    let dir = TempDir::new();
    let (key, public, config, cert) = (
        dir.join("r.key"),
        dir.join("r.pub"),
        dir.join("r.cnf"),
        dir.join("r.crt"),
    );
    let mut generate = vec!["genpkey", "-algorithm"];
    generate.extend_from_slice(algorithm);
    generate.extend_from_slice(&["-out", text(&key)]);
    openssl(&generate);
    openssl(&["pkey", "-in", text(&key), "-pubout", "-out", text(&public)]);
    fs::write(&config, format!("[v3]\n{ext}\n")).expect("config");
    let ca_crt = ca.dir.join("ca.crt");
    let ca_key = ca.dir.join("ca.key");
    let mut args = vec![
        "x509",
        "-new",
        "-subj",
        "/CN=HPQ synthetic recipient",
        "-force_pubkey",
        text(&public),
        "-CA",
        text(&ca_crt),
        "-CAkey",
        text(&ca_key),
        "-extfile",
        text(&config),
        "-extensions",
        "v3",
        "-out",
        text(&cert),
    ];
    if window.is_empty() {
        args.extend_from_slice(&["-days", "1"]);
    } else {
        args.extend_from_slice(window);
    }
    openssl(&args);
    Recipient {
        _dir: dir,
        key,
        cert,
    }
}

const KEY_ENCIPHERMENT: &str = "keyUsage=critical,keyEncipherment";

fn recipient(ca: &Ca) -> Recipient {
    recipient_with(ca, &["ML-KEM-768"], KEY_ENCIPHERMENT, &[])
}

/// CA plus a standard ML-KEM-768 recipient, and a work directory.
struct World {
    ca: Ca,
    r: Recipient,
    tmp: TempDir,
}

fn world() -> World {
    let ca = Ca::new();
    let r = recipient(&ca);
    World {
        ca,
        r,
        tmp: TempDir::new(),
    }
}

impl World {
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.tmp.join(name);
        fs::write(&path, bytes).expect("write file");
        path
    }

    fn encrypt(&self, input: &Path, out: &Path) -> Output {
        encrypt(&self.r.cert, input, out)
    }

    fn decrypt(&self, envelope: &Path, out: &Path) -> Output {
        decrypt(&self.r.cert, &self.r.key, envelope, out)
    }

    /// An envelope of `bytes`, produced by HORIZON-PQ.
    fn envelope(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let input = self.file(&format!("{name}.in"), bytes);
        let out = self.tmp.join(format!("{name}.dir"));
        assert_ok(&self.encrypt(&input, &out));
        let envelope = self.tmp.join(format!("{name}.der"));
        fs::copy(out.join("envelope.der"), &envelope).expect("copy envelope");
        envelope
    }
}

fn encrypt(cert: &Path, input: &Path, out: &Path) -> Output {
    hpq(&[
        "secure",
        "encrypt",
        "--recipient",
        text(cert),
        "--input",
        text(input),
        "--out-dir",
        text(out),
    ])
}

fn decrypt(cert: &Path, key: &Path, envelope: &Path, out: &Path) -> Output {
    hpq(&[
        "secure",
        "decrypt",
        "--recipient",
        text(cert),
        "--private-key",
        text(key),
        "--input",
        text(envelope),
        "--out-dir",
        text(out),
    ])
}

fn encrypt_args<'a>(cert: &'a Path, input: &'a Path, out: &'a Path) -> [&'a str; 8] {
    [
        "secure",
        "encrypt",
        "--recipient",
        text(cert),
        "--input",
        text(input),
        "--out-dir",
        text(out),
    ]
}

fn decrypt_args<'a>(
    cert: &'a Path,
    key: &'a Path,
    envelope: &'a Path,
    out: &'a Path,
) -> [&'a str; 10] {
    [
        "secure",
        "decrypt",
        "--recipient",
        text(cert),
        "--private-key",
        text(key),
        "--input",
        text(envelope),
        "--out-dir",
        text(out),
    ]
}

fn header(title: &str, operation: &str, profile_note: &str) -> String {
    format!(
        "HORIZON-PQ secure {title}\nOperation: {operation}\nProfile: {PROFILE_TEXT} ({profile_note})\n\
         Provider: {} ({})\n",
        provider_line(),
        real_openssl().display()
    )
}

fn encrypt_report(
    cert: &Path,
    usage: &str,
    input: &Path,
    input_len: u64,
    out: &Path,
    envelope_len: u64,
) -> String {
    let d = out.display();
    header("encryption", "encrypt", "verified from the envelope")
        + &format!(
            "Recipient certificate: {} (ML-KEM-768, key usage {usage}, expiry checked; chain, trust and revocation NOT checked)\n\
             Input: {} ({input_len} bytes)\n\
             Output directory: {d} (mode 0700)\n\
             Envelope file: {d}/envelope.der ({envelope_len} bytes, DER, mode 0600)\n\
             Status: COMPLETE\n",
            cert.display(),
            input.display()
        )
        + LIMITATIONS
}

fn decrypt_report(
    cert: &Path,
    key: &Path,
    envelope: &Path,
    envelope_len: u64,
    out: &Path,
    plain_len: u64,
) -> String {
    let d = out.display();
    header("decryption", "decrypt", "verified before decryption")
        + &format!(
            "Recipient certificate: {} (ML-KEM-768; matches the private key)\n\
             Private key: {}\n\
             Input: {} ({envelope_len} bytes)\n\
             Output directory: {d} (mode 0700)\n\
             Plaintext file: {d}/plaintext.bin ({plain_len} bytes, mode 0600)\n\
             Content authentication: PASSED (AES-256-GCM tag verified by the provider)\n\
             Status: COMPLETE\n",
            cert.display(),
            key.display(),
            envelope.display()
        )
        + LIMITATIONS
}

/// Nothing was published and nothing was left behind.
#[track_caller]
fn assert_nothing_left(out: &Path) {
    assert!(!out.exists(), "output directory left behind");
}

// ------------------------------------------------------------------ usage

#[test]
fn secure_help_is_printed_on_stdout() {
    let output = hpq(&["secure", "--help"]);
    assert_eq!(stdout(&output), SECURE_HELP);
    assert!(output.stderr.is_empty());
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn usage_errors_print_the_secure_usage_and_exit_2() {
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["secure"], "error: missing secure command"),
        (
            vec!["secure", "bogus"],
            "error: unrecognized secure command 'bogus'",
        ),
        (
            vec!["secure", "--help", "x"],
            "error: unexpected argument 'x'",
        ),
        (
            vec!["secure", "encrypt", "--input", "a", "--out-dir", "b"],
            "error: missing option '--recipient'",
        ),
        (
            vec!["secure", "encrypt", "--recipient", "c", "--out-dir", "b"],
            "error: missing option '--input'",
        ),
        (
            vec!["secure", "encrypt", "--recipient", "c", "--input", "a"],
            "error: missing option '--out-dir'",
        ),
        (
            vec![
                "secure",
                "encrypt",
                "--recipient",
                "c",
                "--input",
                "a",
                "--input",
                "b",
                "--out-dir",
                "d",
            ],
            "error: duplicate option '--input'",
        ),
        (
            vec![
                "secure",
                "encrypt",
                "--recipient",
                "c",
                "--input",
                "a",
                "--out-dir",
                "d",
                "--private-key",
                "k",
            ],
            "error: unexpected argument '--private-key'",
        ),
        (
            vec!["secure", "encrypt", "--recipient"],
            "error: missing value for '--recipient'",
        ),
        (
            vec![
                "secure",
                "encrypt",
                "--recipient",
                "",
                "--input",
                "a",
                "--out-dir",
                "d",
            ],
            "error: empty value for '--recipient'",
        ),
        (
            vec!["secure", "encrypt", "stray"],
            "error: unexpected argument 'stray'",
        ),
        (
            vec![
                "secure",
                "decrypt",
                "--recipient",
                "c",
                "--input",
                "a",
                "--out-dir",
                "d",
            ],
            "error: missing option '--private-key'",
        ),
        (
            vec![
                "secure",
                "decrypt",
                "--recipient",
                "c",
                "--private-key",
                "k",
                "--input",
                "a",
                "--out-dir",
                "d",
                "--out-dir",
                "e",
            ],
            "error: duplicate option '--out-dir'",
        ),
    ];
    for (args, first_line) in cases {
        assert_usage(&hpq(&args), first_line);
    }
}

#[test]
fn the_root_help_lists_the_secure_commands() {
    let output = hpq(&["--help"]);
    let help = stdout(&output);
    for line in [
        "       horizon-pq secure --help\n",
        "       horizon-pq secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>\n",
        "       horizon-pq secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>\n",
        "  secure     Encrypt and decrypt files with CMS AuthEnvelopedData and ML-KEM through OpenSSL\n",
    ] {
        assert!(help.contains(line), "root help lacks {line:?}");
    }
}

// ------------------------------------------------------ real round trips

#[test]
fn round_trips_preserve_binary_empty_and_maximum_size_files() {
    let w = world();
    for (name, len) in [("binary", 4099_usize), ("empty", 0), ("maximum", MIB16)] {
        let plain = content(len, MARKER);
        let input = w.file(name, &plain);
        let enc = w.tmp.join(format!("{name}-enc"));
        let output = w.encrypt(&input, &enc);
        assert_ok(&output);
        assert_entries(&enc, &["envelope.der"]);
        let envelope = enc.join("envelope.der");
        let env_len = fs::metadata(&envelope).expect("meta").len();
        assert!(env_len > len as u64, "{name}: envelope not larger");
        assert_eq!(
            stdout(&output),
            encrypt_report(
                &w.r.cert,
                "keyEncipherment",
                &input,
                len as u64,
                &enc,
                env_len
            )
        );
        let dec = w.tmp.join(format!("{name}-dec"));
        let output = w.decrypt(&envelope, &dec);
        assert_ok(&output);
        assert_eq!(
            stdout(&output),
            decrypt_report(&w.r.cert, &w.r.key, &envelope, env_len, &dec, len as u64)
        );
        assert_entries(&dec, &["plaintext.bin"]);
        let recovered = fs::read(dec.join("plaintext.bin")).expect("read");
        assert!(recovered == plain, "{name}: recovered content differs");
    }
}

#[test]
fn input_above_16_mib_is_rejected_before_any_output() {
    let w = world();
    let input = w.tmp.join("big");
    File::create(&input)
        .expect("create")
        .set_len(MIB16 as u64 + 1)
        .expect("set_len");
    let out = w.tmp.join("out");
    assert_failure(
        &w.encrypt(&input, &out),
        &format!("input '{}' exceeds 16777216 bytes", input.display()),
    );
    assert_nothing_left(&out);
}

#[test]
fn two_encryptions_of_one_file_differ() {
    let w = world();
    let input = w.file("in", &content(1000, MARKER));
    let (a, b) = (w.tmp.join("a"), w.tmp.join("b"));
    assert_ok(&w.encrypt(&input, &a));
    assert_ok(&w.encrypt(&input, &b));
    let first = fs::read(a.join("envelope.der")).expect("read");
    let second = fs::read(b.join("envelope.der")).expect("read");
    assert!(first != second, "envelopes are identical");
}

#[test]
fn a_certificate_without_key_usage_and_with_non_critical_usage_is_accepted() {
    let w = world();
    let input = w.file("in", &content(64, MARKER));
    for (ext, label) in [
        ("basicConstraints=CA:FALSE", "not restricted"),
        ("keyUsage=keyEncipherment", "keyEncipherment"),
    ] {
        let r = recipient_with(&w.ca, &["ML-KEM-768"], ext, &[]);
        let out = w.tmp.join("o");
        let output = encrypt(&r.cert, &input, &out);
        assert_ok(&output);
        assert!(
            stdout(&output).contains(&format!("key usage {label},")),
            "{label}"
        );
        let env = out.join("envelope.der");
        let dec = w.tmp.join("d");
        assert_ok(&decrypt(&r.cert, &r.key, &env, &dec));
        fs::remove_dir_all(&out).expect("cleanup");
        fs::remove_dir_all(&dec).expect("cleanup");
    }
}

#[test]
fn the_envelope_has_the_frozen_profile_and_interoperates_with_direct_openssl() {
    let w = world();
    let plain = content(777, MARKER);
    let envelope = w.envelope("e", &plain);
    let dump = Command::new(real_openssl())
        .args(["asn1parse", "-inform", "DER", "-in", text(&envelope), "-i"])
        .output()
        .expect("asn1parse");
    let dump = stdout(&dump);
    for oid in [
        "id-smime-ct-authEnvelopedData",
        "id-smime-ori-kem",
        "ML-KEM-768",
        "HKDF-SHA256",
        "id-aes256-wrap",
        "aes-256-gcm",
    ] {
        assert!(dump.contains(oid), "profile lacks {oid}");
    }
    assert!(!dump.contains("aes-128") && !dump.contains("cbc"));
    // A. HORIZON-PQ encrypts, direct OpenSSL decrypts.
    let direct = w.tmp.join("direct.bin");
    openssl(&[
        "cms",
        "-decrypt",
        "-binary",
        "-inform",
        "DER",
        "-in",
        text(&envelope),
        "-recip",
        text(&w.r.cert),
        "-inkey",
        text(&w.r.key),
        "-passin",
        "pass:",
        "-out",
        text(&direct),
    ]);
    assert!(fs::read(&direct).expect("read") == plain);
    // B. Direct OpenSSL encrypts the approved profile, HORIZON-PQ decrypts.
    let input = w.file("direct.in", &plain);
    let made = w.tmp.join("made.der");
    openssl(&[
        "cms",
        "-encrypt",
        "-binary",
        "-in",
        text(&input),
        "-outform",
        "DER",
        "-out",
        text(&made),
        "-aes-256-gcm",
        "-recip",
        text(&w.r.cert),
        "-wrap",
        "aes256-wrap",
        "-recip_kdf",
        "HKDF-SHA256",
    ]);
    let dec = w.tmp.join("dec");
    assert_ok(&w.decrypt(&made, &dec));
    assert!(fs::read(dec.join("plaintext.bin")).expect("read") == plain);
}

#[test]
fn permissions_are_restrictive_even_with_a_permissive_umask() {
    let w = world();
    let input = w.file("in", &content(100, MARKER));
    let enc = w.tmp.join("enc");
    let dec = w.tmp.join("dec");
    let run = |args: &[&str]| {
        Command::new("/bin/sh")
            .arg("-c")
            .arg("umask 000; exec \"$0\" \"$@\"")
            .arg(env!("CARGO_BIN_EXE_horizon-pq"))
            .args(args)
            .output()
            .expect("run")
    };
    assert_ok(&run(&encrypt_args(&w.r.cert, &input, &enc)));
    assert_eq!(mode(&enc), 0o700);
    assert_eq!(mode(&enc.join("envelope.der")), 0o600);
    let envelope = enc.join("envelope.der");
    assert_ok(&run(&decrypt_args(&w.r.cert, &w.r.key, &envelope, &dec)));
    assert_eq!(mode(&dec), 0o700);
    assert_eq!(mode(&dec.join("plaintext.bin")), 0o600);
}

#[test]
fn reports_and_diagnostics_never_contain_secrets_or_plaintext() {
    let w = world();
    let input = w.file("in", &content(2048, MARKER));
    let enc = w.tmp.join("enc");
    let mut seen = Vec::new();
    let output = w.encrypt(&input, &enc);
    seen.push(output);
    let envelope = enc.join("envelope.der");
    let dec = w.tmp.join("dec");
    seen.push(w.decrypt(&envelope, &dec));
    let mut tampered = fs::read(&envelope).expect("read");
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let bad = w.file("bad.der", &tampered);
    seen.push(w.decrypt(&bad, &w.tmp.join("dec2")));
    for output in seen {
        let all = [output.stdout, output.stderr].concat();
        let all = String::from_utf8_lossy(&all).into_owned();
        assert!(!all.contains("-----BEGIN"), "PEM in output");
        assert!(!all.contains("PLAINTEXT-CANARY"), "plaintext in output");
    }
}

// --------------------------------------------- off-profile envelopes

/// Envelopes built with direct OpenSSL that are not the frozen profile.
fn off_profile(w: &World) -> Vec<(&'static str, PathBuf)> {
    let input = w.file("off.in", &content(300, MARKER));
    let mut made = Vec::new();
    let mut build = |name: &'static str, args: Vec<String>| {
        let path = w.tmp.join(format!("{name}.der"));
        let mut full: Vec<String> = [
            "cms",
            "-encrypt",
            "-binary",
            "-in",
            text(&input),
            "-outform",
            "DER",
            "-out",
            text(&path),
        ]
        .map(str::to_owned)
        .to_vec();
        full.extend(args);
        let refs: Vec<&str> = full.iter().map(String::as_str).collect();
        openssl(&refs);
        made.push((name, path));
    };
    let cert = text(&w.r.cert).to_owned();
    build("cbc", vec!["-recip".into(), cert.clone()]);
    let k512 = recipient_with(&w.ca, &["ML-KEM-512"], KEY_ENCIPHERMENT, &[]);
    build(
        "ml-kem-512",
        vec![
            "-aes-256-gcm".into(),
            "-recip".into(),
            text(&k512.cert).to_owned(),
        ],
    );
    let second = recipient(&w.ca);
    build(
        "two-recipients",
        vec![
            "-aes-256-gcm".into(),
            "-recip".into(),
            cert.clone(),
            "-recip".into(),
            text(&second.cert).to_owned(),
        ],
    );
    build(
        "aes-128-gcm",
        vec!["-aes-128-gcm".into(), "-recip".into(), cert.clone()],
    );
    build(
        "stream",
        vec![
            "-stream".into(),
            "-aes-256-gcm".into(),
            "-recip".into(),
            cert.clone(),
        ],
    );
    let rsa = recipient_with(&w.ca, &["RSA"], "keyUsage=critical,keyEncipherment", &[]);
    build(
        "rsa-ktri",
        vec![
            "-aes-256-gcm".into(),
            "-recip".into(),
            text(&rsa.cert).to_owned(),
        ],
    );
    let good = w.envelope("good", &content(300, MARKER));
    let bytes = fs::read(&good).expect("read");
    let trailing = w.file("trailing.der", &[bytes.clone(), b"x".to_vec()].concat());
    made.push(("trailing", trailing));
    let truncated = w.file("truncated.der", &bytes[..bytes.len() - 5]);
    made.push(("truncated", truncated));
    made.push(("garbage", w.file("garbage.der", &content(500, b"garbage"))));
    made.push(("empty", w.file("empty.der", b"")));
    made
}

#[test]
fn off_profile_envelopes_are_rejected_before_decryption() {
    let w = world();
    for (name, envelope) in off_profile(&w) {
        let out = w.tmp.join(format!("out-{name}"));
        assert_failure(&w.decrypt(&envelope, &out), PROFILE_FAILURE);
        assert_nothing_left(&out);
    }
}

#[test]
fn a_provider_producing_an_off_profile_envelope_is_rejected_on_encrypt() {
    let w = world();
    let input = w.file("in", &content(300, MARKER));
    let provider = fake(
        "case \"$1\" in cms) n=$#; i=0; while [ $i -lt $n ]; do a=$1; shift; \
         [ \"$a\" = -aes-256-gcm ] && a=-aes-128-gcm; set -- \"$@\" \"$a\"; i=$((i+1)); done;; esac\n\
         exec {real} \"$@\"",
    );
    let out = w.tmp.join("out");
    assert_failure(
        &hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out)),
        "provider produced an envelope that does not match the required CMS profile",
    );
    assert_nothing_left(&out);
}

// -------------------------------------------- tampering and wrong keys

#[test]
fn tampered_envelopes_wrong_keys_and_wrong_certificates_publish_nothing() {
    let w = world();
    let plain = content(4096, MARKER);
    let envelope = w.envelope("e", &plain);
    let bytes = fs::read(&envelope).expect("read");
    // Inside the encrypted content, in the tag, and just before the content
    // (the content-encryption algorithm identifier and nonce).
    let positions = [bytes.len() - 100, bytes.len() - 1, bytes.len() - 4096 - 60];
    for (index, position) in positions.into_iter().enumerate() {
        let mut copy = bytes.clone();
        copy[position] ^= 0x01;
        let bad = w.file(&format!("bad{index}.der"), &copy);
        let out = w.tmp.join(format!("tamper{index}"));
        let output = w.decrypt(&bad, &out);
        let message = stderr(&output);
        assert!(
            message == format!("error: {DECRYPT_FAILURE}\n")
                || message == format!("error: {PROFILE_FAILURE}\n"),
            "tamper {index}: {message}"
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_nothing_left(&out);
    }
    // Both the tag and the content flips must reach the provider and fail
    // authentication, not the profile check.
    for position in [bytes.len() - 100, bytes.len() - 1] {
        let mut copy = bytes.clone();
        copy[position] ^= 0x01;
        let bad = w.file("bad.der", &copy);
        assert_failure(&w.decrypt(&bad, &w.tmp.join("t")), DECRYPT_FAILURE);
    }
    // A different valid key pair matching its own certificate.
    let other = recipient(&w.ca);
    let out = w.tmp.join("wrongkey");
    assert_failure(
        &decrypt(&w.r.cert, &other.key, &envelope, &out),
        "private key does not match the recipient certificate",
    );
    assert_nothing_left(&out);
    // A different recipient (certificate and key match each other).
    let out = w.tmp.join("wrongcert");
    assert_failure(
        &decrypt(&other.cert, &other.key, &envelope, &out),
        DECRYPT_FAILURE,
    );
    assert_nothing_left(&out);
}

// ------------------------------------------------------------ certificates

#[test]
fn unsuitable_certificates_are_rejected_on_encrypt() {
    let w = world();
    let input = w.file("in", &content(64, MARKER));
    let key_type = "recipient certificate does not hold an ML-KEM-768 key";
    let usage = "recipient certificate key usage does not permit key encipherment only";
    let expired = [
        "-not_before",
        "20200101000000Z",
        "-not_after",
        "20200102000000Z",
    ];
    let cases: Vec<(&str, Recipient, String)> = vec![
        (
            "digitalSignature only",
            recipient_with(
                &w.ca,
                &["ML-KEM-768"],
                "keyUsage=critical,digitalSignature",
                &[],
            ),
            usage.to_owned(),
        ),
        (
            "multiple usages",
            recipient_with(
                &w.ca,
                &["ML-KEM-768"],
                "keyUsage=critical,keyEncipherment,digitalSignature",
                &[],
            ),
            usage.to_owned(),
        ),
        (
            "expired",
            recipient_with(&w.ca, &["ML-KEM-768"], KEY_ENCIPHERMENT, &expired),
            "recipient certificate has expired".to_owned(),
        ),
        (
            "RSA",
            recipient_with(&w.ca, &["RSA"], KEY_ENCIPHERMENT, &[]),
            key_type.to_owned(),
        ),
        (
            "X25519",
            recipient_with(&w.ca, &["X25519"], KEY_ENCIPHERMENT, &[]),
            key_type.to_owned(),
        ),
        (
            "ML-KEM-512",
            recipient_with(&w.ca, &["ML-KEM-512"], KEY_ENCIPHERMENT, &[]),
            key_type.to_owned(),
        ),
        (
            "ML-DSA",
            recipient_with(
                &w.ca,
                &["ML-DSA-65"],
                "keyUsage=critical,digitalSignature",
                &[],
            ),
            key_type.to_owned(),
        ),
    ];
    for (label, r, message) in cases {
        let out = w.tmp.join("out");
        assert_failure(&encrypt(&r.cert, &input, &out), &message);
        assert_nothing_left(&out);
        // The decrypt side applies the same certificate checks (except expiry).
        if label != "expired" {
            let envelope = w.envelope(&format!("e-{label}").replace(' ', "-"), b"x");
            let output = decrypt(&r.cert, &r.key, &envelope, &out);
            assert_failure(&output, &message);
            assert_nothing_left(&out);
        }
    }
    // DER and garbage certificates are not PEM.
    let der = w.tmp.join("cert.der");
    openssl(&[
        "x509",
        "-in",
        text(&w.r.cert),
        "-outform",
        "DER",
        "-out",
        text(&der),
    ]);
    let garbage = w.file("garbage.crt", &content(300, b"garbage"));
    let out = w.tmp.join("out");
    for path in [der, garbage] {
        assert_failure(
            &encrypt(&path, &input, &out),
            &format!(
                "recipient certificate '{}' is not a PEM certificate",
                path.display()
            ),
        );
        assert_nothing_left(&out);
    }
}

// ----------------------------------------------------------- filesystem

#[test]
fn missing_and_unsafe_input_files_are_rejected() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    let missing = w.tmp.join("missing");
    assert_failure(
        &encrypt(&missing, &input, &out),
        &format!(
            "cannot access recipient certificate '{}'",
            missing.display()
        ),
    );
    assert_failure(
        &w.encrypt(&missing, &out),
        &format!("cannot access input '{}'", missing.display()),
    );
    let directory = w.tmp.join("dir");
    fs::create_dir(&directory).expect("mkdir");
    assert_failure(
        &w.encrypt(&directory, &out),
        &format!("input '{}' is not a regular file", directory.display()),
    );
    let link = w.tmp.join("link");
    symlink(&input, &link).expect("symlink");
    assert_failure(
        &w.encrypt(&link, &out),
        &format!("input '{}' is a symbolic link", link.display()),
    );
    let cert_link = w.tmp.join("certlink");
    symlink(&w.r.cert, &cert_link).expect("symlink");
    assert_failure(
        &encrypt(&cert_link, &input, &out),
        &format!(
            "recipient certificate '{}' is a symbolic link",
            cert_link.display()
        ),
    );
    let fifo = w.tmp.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo")
            .success()
    );
    assert_failure(
        &w.encrypt(&fifo, &out),
        &format!("input '{}' is not a regular file", fifo.display()),
    );
    // Decrypt: key and envelope.
    let key_link = w.tmp.join("keylink");
    symlink(&w.r.key, &key_link).expect("symlink");
    assert_failure(
        &decrypt(&w.r.cert, &key_link, &input, &out),
        &format!("private key '{}' is a symbolic link", key_link.display()),
    );
    assert_nothing_left(&out);
}

#[test]
fn oversized_inputs_are_rejected() {
    let w = world();
    let out = w.tmp.join("out");
    let big_cert = w.tmp.join("big.crt");
    File::create(&big_cert)
        .expect("create")
        .set_len(65_537)
        .expect("len");
    assert_failure(
        &encrypt(&big_cert, &w.file("in", b"x"), &out),
        &format!(
            "recipient certificate '{}' exceeds 65536 bytes",
            big_cert.display()
        ),
    );
    let big_key = w.tmp.join("big.key");
    File::create(&big_key)
        .expect("create")
        .set_len(16_385)
        .expect("len");
    let envelope = w.file("e.der", b"x");
    assert_failure(
        &decrypt(&w.r.cert, &big_key, &envelope, &out),
        &format!("private key '{}' exceeds 16384 bytes", big_key.display()),
    );
    let big_env = w.tmp.join("big.der");
    File::create(&big_env)
        .expect("create")
        .set_len(17_825_793)
        .expect("len");
    assert_failure(
        &w.decrypt(&big_env, &out),
        &format!("input '{}' exceeds 17825792 bytes", big_env.display()),
    );
    assert_nothing_left(&out);
}

#[test]
fn existing_output_paths_are_never_touched() {
    let w = world();
    let input = w.file("in", b"data");
    let existing = w.tmp.join("existing");
    fs::create_dir(&existing).expect("mkdir");
    fs::write(existing.join("keep"), b"keep").expect("write");
    assert_failure(
        &w.encrypt(&input, &existing),
        &format!("output directory '{}' already exists", existing.display()),
    );
    assert_entries(&existing, &["keep"]);
    let dangling = w.tmp.join("dangling");
    symlink(w.tmp.join("nowhere"), &dangling).expect("symlink");
    assert_failure(
        &w.encrypt(&input, &dangling),
        &format!("output directory '{}' already exists", dangling.display()),
    );
    let envelope = w.envelope("e", b"data");
    assert_failure(
        &w.decrypt(&envelope, &existing),
        &format!("output directory '{}' already exists", existing.display()),
    );
    assert_entries(&existing, &["keep"]);
    let orphan = w.tmp.join("no-parent/out");
    assert_failure(
        &w.encrypt(&input, &orphan),
        &format!(
            "parent of output directory '{}' is not an existing directory",
            orphan.display()
        ),
    );
}

#[test]
fn relative_paths_with_spaces_and_dashes_are_handled() {
    let w = world();
    let work = w.tmp.join("work dir");
    fs::create_dir(&work).expect("mkdir");
    fs::write(work.join("-in file"), content(10, b"")).expect("write");
    fs::copy(&w.r.cert, work.join("-r.crt")).expect("copy");
    let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args([
            "secure",
            "encrypt",
            "--recipient",
            "-r.crt",
            "--input",
            "-in file",
            "--out-dir",
            "-out dir",
        ])
        .current_dir(&work)
        .output()
        .expect("run");
    assert_ok(&output);
    assert!(stdout(&output).contains(&format!(
        "Output directory: {}/-out dir (mode 0700)",
        work.display()
    )));
    assert!(work.join("-out dir/envelope.der").is_file());
}

#[test]
fn hostile_paths_are_escaped() {
    let w = world();
    let hostile = w.tmp.join("m\u{7}x");
    let out = w.tmp.join("out");
    assert_failure(
        &w.encrypt(&hostile, &out),
        &format!("cannot access input '{}/m\\u{{7}}x'", w.tmp.0.display()),
    );
}

#[test]
fn a_failed_stdout_write_exits_1() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    let full = File::options()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(encrypt_args(&w.r.cert, &input, &out))
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    assert!(!stderr(&output).contains("panicked"));
}

// ------------------------------------------------------- fake providers

#[test]
fn provider_resolution_and_version_failures_are_exit_1() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    let args = encrypt_args(&w.r.cert, &input, &out);
    let empty = TempDir::new();
    assert_failure(
        &hpq_with_path(&empty.0, &args),
        "OpenSSL provider not found: no 'openssl' executable on PATH",
    );
    assert_failure(
        &hpq_with_path(&fake("echo 'OpenSSL 3.4.9 1 Jan 2025'").0, &args),
        "unsupported OpenSSL provider: OpenSSL 3.5.0 or later is required",
    );
    assert_failure(
        &hpq_with_path(&fake("exit 3").0, &args),
        "provider operation failed: version check",
    );
    let broken = fake("exit 0");
    fs::write(broken.join("openssl"), "#!/nonexistent/interpreter\n").expect("write");
    assert_failure(
        &hpq_with_path(&broken.0, &args),
        &format!(
            "cannot run OpenSSL provider '{}/openssl'",
            broken.0.display()
        ),
    );
    assert_nothing_left(&out);
}

#[test]
fn provider_failures_clean_up_and_never_echo_provider_text() {
    let w = world();
    let input = w.file("in", b"data");
    let envelope = w.envelope("e", b"data");
    let out = w.tmp.join("out");
    let steps = [
        (
            "x509 pubkey",
            "case \"$*\" in *-pubkey*) echo SECRET-MARKER; echo SECRET-MARKER >&2; exit 1;; esac\nexec {real} \"$@\"",
        ),
        (
            "cms",
            "case \"$1\" in cms) echo SECRET-MARKER; echo SECRET-MARKER >&2; exit 1;; esac\nexec {real} \"$@\"",
        ),
        (
            "asn1parse",
            "case \"$1\" in asn1parse) echo SECRET-MARKER; echo SECRET-MARKER >&2; exit 1;; esac\nexec {real} \"$@\"",
        ),
    ];
    for (label, script) in steps {
        let provider = fake(script);
        let output = hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out));
        assert_eq!(output.status.code(), Some(1), "{label}");
        assert!(!stderr(&output).contains("SECRET-MARKER"), "{label}");
        assert!(output.stdout.is_empty(), "{label}");
        assert_nothing_left(&out);
        let output = hpq_with_path(
            &provider.0,
            &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
        );
        assert_eq!(output.status.code(), Some(1), "{label}");
        assert!(!stderr(&output).contains("SECRET-MARKER"), "{label}");
        assert_nothing_left(&out);
    }
    // Wrong C1 output: not a public key.
    let provider =
        fake("case \"$*\" in *-pubkey*) echo not-a-key; exit 0;; esac\nexec {real} \"$@\"");
    let output = hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out));
    assert_eq!(output.status.code(), Some(1));
    assert_nothing_left(&out);
}

#[test]
fn the_expiry_check_accepts_only_its_two_exact_outcomes() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    for (script, message) in [
        (
            "echo 'Certificate will expire'; exit 1",
            "recipient certificate has expired",
        ),
        (
            "echo 'Certificate will not expire'; exit 1",
            "provider operation failed: certificate expiry check",
        ),
        (
            "echo 'Certificate will expire'; exit 0",
            "provider operation failed: certificate expiry check",
        ),
        (
            "echo garbage; exit 0",
            "provider operation failed: certificate expiry check",
        ),
        (
            "exit 2",
            "provider operation failed: certificate expiry check",
        ),
    ] {
        let provider = fake(&format!(
            "case \"$*\" in *-checkend*) {script};; esac\nexec {{real}} \"$@\""
        ));
        assert_failure(
            &hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out)),
            message,
        );
        assert_nothing_left(&out);
    }
}

#[test]
fn the_key_usage_check_accepts_only_the_exact_outputs() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    let usage = "recipient certificate key usage does not permit key encipherment only";
    for body in [
        "printf 'X509v3 Key Usage: critical\\n    Key Encipherment, Data Encipherment\\n'",
        "printf 'X509v3 Key Usage: critical\\n    Digital Signature\\n'",
        "printf 'X509v3 Key Usage: critical\\n    Key Encipherment\\n    extra\\n'",
        "printf 'junk'",
    ] {
        let provider = fake(&format!(
            "case \"$*\" in *keyUsage*) {body}; exit 0;; esac\nexec {{real}} \"$@\""
        ));
        assert_failure(
            &hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out)),
            usage,
        );
        assert_nothing_left(&out);
    }
}

#[test]
fn profile_inspection_must_match_the_contract_exactly() {
    let w = world();
    let envelope = w.envelope("e", &content(200, MARKER));
    let out = w.tmp.join("out");
    // Each script post-processes the real asn1parse output.
    let filter = |body: &str| {
        fake(&format!(
            "case \"$1\" in asn1parse) {{real}} \"$@\" | {{ {body}; }}; exit 0;; esac\nexec {{real}} \"$@\""
        ))
    };
    let scripts = [
        // An extra, plausible line at the end.
        "while IFS= read -r l; do echo \"$l\"; done; echo '  999:d=1 hl=2 l=   1 prim: INTEGER           :00'",
        // The first line with an indefinite length.
        "n=0; while IFS= read -r l; do n=$((n+1)); if [ $n = 1 ]; then echo '    0:d=0  hl=2 l=inf  cons: SEQUENCE'; else echo \"$l\"; fi; done",
        // A different parameter set name.
        "while IFS= read -r l; do case \"$l\" in *ML-KEM-768*) echo \"${l%%ML-KEM-768*}ML-KEM-512\";; *) echo \"$l\";; esac; done",
        // A different content cipher.
        "while IFS= read -r l; do case \"$l\" in *aes-256-gcm*) echo \"${l%%aes-256-gcm*}aes-128-gcm\";; *) echo \"$l\";; esac; done",
        // A prefix of the expected value.
        "while IFS= read -r l; do case \"$l\" in *HKDF-SHA256*) echo \"${l%%HKDF-SHA256*}HKDF-SHA256-X\";; *) echo \"$l\";; esac; done",
        // A line that does not parse.
        "while IFS= read -r l; do echo \"$l\"; done; echo 'garbage'",
        // No trailing newline structure: empty output.
        "cat >/dev/null",
        // A missing line.
        "n=0; while IFS= read -r l; do n=$((n+1)); [ $n = 3 ] || echo \"$l\"; done",
    ];
    for (index, body) in scripts.into_iter().enumerate() {
        let provider = filter(body);
        let output = hpq_with_path(
            &provider.0,
            &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
        );
        assert_eq!(
            stderr(&output),
            format!("error: {PROFILE_FAILURE}\n"),
            "script {index}"
        );
        assert_eq!(output.status.code(), Some(1), "script {index}");
        assert_nothing_left(&out);
    }
}

#[test]
fn unauthenticated_plaintext_is_never_published() {
    let w = world();
    let envelope = w.envelope("e", &content(200, MARKER));
    let out = w.tmp.join("out");
    let last = "for a; do last=$a; done";
    let cases = [
        // rc 0 but a staging file of the wrong size.
        (
            format!("{last}; printf xx > \"$last\"; exit 0"),
            "provider produced an invalid plaintext",
        ),
        // Plaintext written, then a failure.
        (
            format!("{last}; printf PLAINTEXT-CANARY-0xC0FFEE > \"$last\"; exit 4"),
            DECRYPT_FAILURE,
        ),
        // Right size, but the staging mode was loosened.
        (
            format!(
                "{last}; /usr/bin/head -c 200 /dev/zero > \"$last\"; /usr/bin/chmod 644 \"$last\"; exit 0"
            ),
            "provider produced an invalid plaintext",
        ),
        // Staging replaced by a symbolic link.
        (
            format!(
                "{last}; /usr/bin/head -c 200 /dev/zero > {{here}}/real; /usr/bin/rm \"$last\"; /usr/bin/ln -s {{here}}/real \"$last\"; exit 0"
            ),
            "provider produced an invalid plaintext",
        ),
    ];
    for (index, (body, message)) in cases.into_iter().enumerate() {
        let provider = fake(&format!(
            "case \"$*\" in *-decrypt*) {body};; esac\nexec {{real}} \"$@\""
        ));
        let output = hpq_with_path(
            &provider.0,
            &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
        );
        assert_eq!(
            stderr(&output),
            format!("error: {message}\n"),
            "case {index}"
        );
        assert_eq!(output.status.code(), Some(1), "case {index}");
        assert!(output.stdout.is_empty(), "case {index}");
        assert_nothing_left(&out);
    }
}

#[test]
fn publication_never_overwrites_an_existing_plaintext_file() {
    let w = world();
    let envelope = w.envelope("e", &content(200, MARKER));
    let out = w.tmp.join("out");
    let provider = fake(
        "case \"$*\" in *-decrypt*) for a; do last=$a; done; d=${last%/*}; \
         printf foreign > \"$d/plaintext.bin\"; exec {real} \"$@\";; esac\nexec {real} \"$@\"",
    );
    let output = hpq_with_path(
        &provider.0,
        &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
    );
    assert_eq!(
        stderr(&output),
        format!(
            "error: cannot publish plaintext file '{0}/plaintext.bin'\nerror: incomplete output left at '{0}'\n",
            out.display()
        )
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        fs::read(out.join("plaintext.bin")).expect("read"),
        b"foreign"
    );
}

#[test]
fn provider_output_beyond_the_limit_is_terminated() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    let provider = fake(
        "case \"$1\" in cms) while :; do echo 0123456789012345678901234567890; done;; esac\nexec {real} \"$@\"",
    );
    assert_failure(
        &hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out)),
        "provider output exceeded 262144 bytes and was terminated: encryption",
    );
    assert_nothing_left(&out);
}

#[test]
fn a_provider_that_does_not_finish_is_terminated_after_10_seconds() {
    let w = world();
    let envelope = w.envelope("e", b"data");
    let out = w.tmp.join("out");
    let provider = fake(
        "case \"$*\" in *-decrypt*) echo $$ > {here}/pid; exec /usr/bin/sleep 60;; esac\nexec {real} \"$@\"",
    );
    assert_failure(
        &hpq_with_path(
            &provider.0,
            &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
        ),
        "provider did not finish within 10 seconds and was terminated: decryption",
    );
    assert_nothing_left(&out);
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
    let strings =
        |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() };
    let w = world();
    let work = w.tmp.join("a dir");
    fs::create_dir(&work).expect("mkdir");
    let input = work.join("in file");
    fs::write(&input, content(100, MARKER)).expect("write");
    let cert = text(&w.r.cert);

    let provider = fake(log);
    let enc = work.join("enc");
    assert_ok(&hpq_with_path(
        &provider.0,
        &encrypt_args(&w.r.cert, &input, &enc),
    ));
    let d = text(&enc);
    let public = format!("{d}/.recipient-public.pem");
    let envelope = format!("{d}/envelope.der");
    let expected = vec![
        strings(&["version"]),
        strings(&["x509", "-in", cert, "-noout", "-pubkey"]),
        strings(&[
            "pkey",
            "-pubin",
            "-inform",
            "PEM",
            "-in",
            &public,
            "-text_pub",
            "-noout",
        ]),
        strings(&["x509", "-in", cert, "-noout", "-ext", "keyUsage"]),
        strings(&["x509", "-in", cert, "-noout", "-checkend", "0"]),
        strings(&[
            "cms",
            "-encrypt",
            "-binary",
            "-in",
            text(&input),
            "-outform",
            "DER",
            "-out",
            &envelope,
            "-aes-256-gcm",
            "-recip",
            cert,
            "-wrap",
            "aes256-wrap",
            "-recip_kdf",
            "HKDF-SHA256",
        ]),
        strings(&["asn1parse", "-inform", "DER", "-in", &envelope, "-i"]),
    ];
    assert_eq!(calls(&provider), expected);

    let provider = fake(log);
    let dec = work.join("dec");
    let envelope_in = enc.join("envelope.der");
    assert_ok(&hpq_with_path(
        &provider.0,
        &decrypt_args(&w.r.cert, &w.r.key, &envelope_in, &dec),
    ));
    let d = text(&dec);
    let public = format!("{d}/.recipient-public.pem");
    let copy = format!("{d}/.envelope.der");
    let staging = format!("{d}/.plaintext.staging");
    let key = text(&w.r.key);
    let expected = vec![
        strings(&["version"]),
        strings(&["x509", "-in", cert, "-noout", "-pubkey"]),
        strings(&[
            "pkey",
            "-pubin",
            "-inform",
            "PEM",
            "-in",
            &public,
            "-text_pub",
            "-noout",
        ]),
        strings(&["x509", "-in", cert, "-noout", "-ext", "keyUsage"]),
        strings(&[
            "pkey", "-inform", "PEM", "-passin", "pass:", "-in", key, "-pubout",
        ]),
        strings(&["asn1parse", "-inform", "DER", "-in", &copy, "-i"]),
        strings(&[
            "cms", "-decrypt", "-binary", "-inform", "DER", "-in", &copy, "-recip", cert, "-inkey",
            key, "-passin", "pass:", "-out", &staging,
        ]),
    ];
    assert_eq!(calls(&provider), expected);
}

#[test]
fn private_files_exist_with_private_modes_before_the_provider_writes() {
    let w = world();
    let envelope = w.envelope("e", &content(100, MARKER));
    let provider = fake(
        "case \"$*\" in *-encrypt*|*-decrypt*) for a; do last=$a; done\n\
         /usr/bin/stat -c '%a %s' \"$last\" >> {here}/pre\n\
         /usr/bin/stat -c '%a' \"${last%/*}\" >> {here}/pre;; esac\nexec {real} \"$@\"",
    );
    let input = w.file("in", &content(100, MARKER));
    let enc = w.tmp.join("enc");
    assert_ok(&hpq_with_path(
        &provider.0,
        &encrypt_args(&w.r.cert, &input, &enc),
    ));
    // cms -encrypt: its last argument is HKDF-SHA256 (not a path), so only
    // the decrypt call records the staging file.
    let dec = w.tmp.join("dec");
    assert_ok(&hpq_with_path(
        &provider.0,
        &decrypt_args(&w.r.cert, &w.r.key, &envelope, &dec),
    ));
    let pre = fs::read_to_string(provider.join("pre")).expect("pre");
    assert!(pre.ends_with("600 0\n700\n"), "pre: {pre}");
}

#[test]
fn the_child_environment_is_empty() {
    let w = world();
    let input = w.file("in", b"data");
    let out = w.tmp.join("out");
    let provider = fake("case \"$1\" in cms) /usr/bin/env > {here}/env;; esac\nexec {real} \"$@\"");
    let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(encrypt_args(&w.r.cert, &input, &out))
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

#[test]
fn the_envelope_copy_not_the_user_file_is_what_the_provider_reads() {
    let w = world();
    let envelope = w.envelope("e", &content(100, MARKER));
    let out = w.tmp.join("out");
    // The provider swaps the user's file at the moment of decryption; the
    // result must still come from the checked copy.
    let provider = fake(&format!(
        "case \"$*\" in *-decrypt*) printf junk > {}; esac\nexec {{real}} \"$@\"",
        envelope.display()
    ));
    let output = hpq_with_path(
        &provider.0,
        &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
    );
    assert_ok(&output);
    assert!(fs::read(out.join("plaintext.bin")).expect("read") == content(100, MARKER));
}

// ------------------------------------------------------------- hygiene

#[test]
fn the_secure_module_has_no_network_code_and_no_forbidden_provider_options() {
    let source = include_str!("../src/secure.rs");
    for forbidden in [
        "std::net",
        "TcpStream",
        "UdpSocket",
        "unsafe",
        "-stream",
        "-debug_decrypt",
        "-keyid",
        "-pwri_password",
        "-secretkey",
        "-aes-256-cbc",
        "-aes-128-cbc",
    ] {
        assert!(
            !source.contains(forbidden),
            "secure.rs mentions {forbidden}"
        );
    }
}

// ---------------------------------------------------- inherited fixes

#[test]
fn the_provider_diagnostics_are_shared_and_not_kem_specific() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let empty = TempDir::new();
    for args in [
        vec!["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        vec!["sig", "keygen", "ML-DSA-65", "--out-dir", text(&out)],
    ] {
        assert_failure(
            &hpq_with_path(&empty.0, &args),
            "OpenSSL provider not found: no 'openssl' executable on PATH",
        );
        assert_failure(
            &hpq_with_path(&fake("echo 'OpenSSL 3.4.9 1 Jan 2025'").0, &args),
            "unsupported OpenSSL provider: OpenSSL 3.5.0 or later is required",
        );
    }
}

// ------------------------------------------------- amendment A1: 3.6 gate

#[test]
fn secure_requires_openssl_3_6_before_creating_anything() {
    let w = world();
    let input = w.file("in", b"data");
    let envelope = w.envelope("e", b"data");
    let out = w.tmp.join("out");
    let message = "unsupported OpenSSL provider: OpenSSL 3.6.0 or later is required for secure";
    for version in ["OpenSSL 3.5.4 30 Sep 2025", "OpenSSL 3.5.0 1 Jan 2025"] {
        let provider = fake(&format!("echo '{version}'"));
        assert_failure(
            &hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out)),
            message,
        );
        assert_nothing_left(&out);
        assert_failure(
            &hpq_with_path(
                &provider.0,
                &decrypt_args(&w.r.cert, &w.r.key, &envelope, &out),
            ),
            message,
        );
        assert_nothing_left(&out);
    }
    // 3.6.0 passes the version step: the next provider call is the one that fails.
    let provider =
        fake("case \"$1\" in version) echo 'OpenSSL 3.6.0 1 Jan 2026';; *) exit 3;; esac");
    assert_failure(
        &hpq_with_path(&provider.0, &encrypt_args(&w.r.cert, &input, &out)),
        "provider operation failed: recipient public key extraction",
    );
    assert_nothing_left(&out);
}

#[test]
fn kem_and_sig_still_accept_openssl_3_5() {
    let tmp = TempDir::new();
    let out = tmp.join("out");
    let provider =
        fake("case \"$1\" in version) echo 'OpenSSL 3.5.4 30 Sep 2025';; *) exit 3;; esac");
    for args in [
        vec!["kem", "keygen", "ML-KEM-768", "--out-dir", text(&out)],
        vec!["sig", "keygen", "ML-DSA-65", "--out-dir", text(&out)],
    ] {
        assert_failure(
            &hpq_with_path(&provider.0, &args),
            "provider operation failed: key generation",
        );
    }
}
