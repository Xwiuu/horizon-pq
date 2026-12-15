//! Integration tests for `horizon-pq radar`, run against the compiled binary.
//!
//! Two kinds of endpoint, both synthetic:
//! - a real loopback lab: `openssl s_server` on 127.0.0.1 with an ephemeral
//!   CA and leaf generated per test (requires OpenSSL >= 3.5 on PATH);
//! - a fake provider: an `openssl` shell script that is alone on PATH.
//!
//! Fixtures live under the system temporary directory (the build directory
//! may be on a filesystem without non-UTF-8 names or execute permissions)
//! and are removed afterwards.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Write as _;
use std::net::TcpListener;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const RADAR_USAGE: &str = "\
Usage: horizon-pq radar probe <HOST> --port <PORT> [--ca-file <FILE>]
       horizon-pq radar --help
";

const RADAR_HELP: &str = "\
Observe the TLS 1.3 key agreement group negotiated with one explicit endpoint,
using the local OpenSSL executable. Active network probe: one connection, no
retries. Informational: not a vulnerability scan or a security verdict.

Usage: horizon-pq radar probe <HOST> --port <PORT> [--ca-file <FILE>]
       horizon-pq radar --help

Arguments:
  <HOST>            DNS hostname or IPv4 address (no lists, ranges or wildcards)
  --port <PORT>     TCP port from 1 to 65535 (required)
  --ca-file <FILE>  Trust only the PEM CA certificates in FILE instead of the
                    provider's default trust store

Exit status:
  0  Verified TLS 1.3 observation completed, whatever the group classification
  1  Provider missing or unsupported, connection, handshake or verification
     failure, timeout, output limit, incomplete provider evidence, or output
     write failure
  2  Usage error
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

const GROUPS: &str =
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:x25519:secp256r1:secp384r1";

// ------------------------------------------------------------ helpers

/// A fresh directory under the system temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-radar-{}-{}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create temp dir");
        Self(path)
    }

    fn path<P: AsRef<Path>>(&self, relative: P) -> PathBuf {
        self.0.join(relative)
    }

    fn is_empty(&self) -> bool {
        fs::read_dir(&self.0)
            .expect("read temp dir")
            .next()
            .is_none()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
}

fn radar<S: AsRef<OsStr>>(args: &[S]) -> Output {
    binary()
        .arg("radar")
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn assert_success(output: &Output, expected_stdout: &str) {
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected_stdout);
    assert_eq!(output.status.code(), Some(0), "exit code");
}

fn assert_error(output: &Output, expected_stderr: &str, code: i32) {
    assert_eq!(String::from_utf8_lossy(&output.stderr), expected_stderr);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    assert_eq!(output.status.code(), Some(code), "exit code");
}

/// A runtime failure: one diagnostic line, exit 1, empty stdout.
fn assert_failure(output: &Output, message: &str) {
    assert_error(output, &format!("error: {message}\n"), 1);
}

fn assert_incomplete_evidence(output: &Output, reason: &str) {
    assert_failure(output, &format!("incomplete provider evidence: {reason}"));
}

/// The parts of a report that vary between observations.
struct Report<'a> {
    target: &'a str,
    port: u16,
    ipv4: bool,
    ca_file: Option<&'a str>,
    provider: &'a str,
    peer_name: &'a str,
    cipher: &'a str,
    group: &'a str,
    evidence: &'a str,
    classification: &'a str,
    classical: &'a str,
    post_quantum: &'a str,
}

impl Report<'_> {
    /// The layout of specification §8.
    fn text(&self) -> String {
        let target_type = if self.ipv4 {
            "IPv4 address"
        } else {
            "DNS name"
        };
        let trust = match self.ca_file {
            Some(path) => format!("CA file '{path}' only"),
            None => "provider default trust store".to_owned(),
        };
        let verification = if self.ipv4 {
            "VERIFIED (certificate chain and IPv4 address)".to_owned()
        } else {
            format!(
                "VERIFIED (certificate chain and DNS name)\nMatched certificate name: {}",
                self.peer_name
            )
        };
        let Report {
            target,
            port,
            provider,
            cipher,
            group,
            evidence,
            classification,
            classical,
            post_quantum,
            ..
        } = self;
        format!(
            "\
HORIZON-PQ radar probe
Mode: active single-endpoint TLS 1.3 observation (one connection, no retries)

Target: {target}
Port: {port}
Target type: {target_type}
Trust anchors: {trust}
Provider: {provider}
Groups offered (client preference order): X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, secp384r1

Probe status: COMPLETED
Peer verification: {verification}
Protocol: TLSv1.3
Cipher suite (record protection): {cipher}

Key agreement:
  Negotiated group: {group}
  Provider evidence: {evidence}
  Classification: {classification}
  Classical component: {classical}
  Post-quantum component: {post_quantum}

Peer authentication:
  Certificate chain and peer identity were verified by the provider.
  Authentication algorithms are not assessed; no post-quantum authentication is claimed.

Limitations:
  - One handshake with one client offer; other clients, offers or server instances may negotiate differently.
  - Does not show that the server rejects classical-only clients or resists every downgrade.
  - Classifies key agreement only; certificates, record protection and application security are not assessed.
  - Relies on the local OpenSSL executable and its output format (see docs/RADAR.md).
"
        )
    }
}

// ------------------------------------------------------------ usage

fn assert_usage_error<S: AsRef<OsStr>>(args: &[S], first_line: &str) {
    assert_error(&radar(args), &format!("{first_line}\n{RADAR_USAGE}"), 2);
}

#[test]
fn radar_help_is_exact() {
    assert_success(&radar(&["--help"]), RADAR_HELP);
}

#[test]
fn root_help_lists_radar_command() {
    let help = binary().arg("--help").output().expect("run");
    assert_success(&help, ROOT_HELP);
    assert_success(&binary().output().expect("run"), ROOT_HELP);
}

#[test]
fn missing_and_unknown_radar_commands() {
    assert_usage_error::<&str>(&[], "error: missing radar command");
    assert_usage_error(&["--help", "extra"], "error: unexpected argument 'extra'");
    assert_usage_error(&["--help", "--help"], "error: unexpected argument '--help'");
    for command in ["scan", "-h", "Probe", ""] {
        assert_usage_error(
            &[command],
            &format!("error: unrecognized radar command '{command}'"),
        );
    }
    assert_usage_error(
        &[OsStr::from_bytes(b"\x1b\xff")],
        "error: unrecognized radar command '\\u{1b}\\xff'",
    );
}

#[test]
fn host_argument_errors() {
    assert_usage_error(&["probe"], "error: missing host argument");
    for option in ["--help", "--port", "-x", "-"] {
        assert_usage_error(
            &["probe", option, "443"],
            &format!("error: unrecognized option '{option}'"),
        );
    }
    for (host, shown) in [
        (&b""[..], ""),
        (b"*.example.com", "*.example.com"),
        (b"host:443", "host:443"),
        (b"10.0.0.0/8", "10.0.0.0/8"),
        (b"a,b", "a,b"),
        (b"::1", "::1"),
        (b"0.0.0.0", "0.0.0.0"),
        (b"a;rm -rf x", "a;rm -rf x"),
        (b"$(id)", "$(id)"),
        (b"a\nb\\\xff", "a\\u{a}b\\\\\\xff"),
    ] {
        // The host is validated before any option is looked at.
        assert_usage_error(
            &[
                OsStr::new("probe"),
                OsStr::from_bytes(host),
                OsStr::new("--bogus"),
            ],
            &format!(
                "error: invalid host '{shown}': expected a DNS hostname or an IPv4 unicast address"
            ),
        );
    }
}

#[test]
fn option_errors_first_one_wins() {
    let probe = |options: &[&str], first_line: &str| {
        let mut args = vec!["probe", "localhost"];
        args.extend(options);
        assert_usage_error(&args, first_line);
    };
    probe(&[], "error: missing required option '--port'");
    probe(
        &["--ca-file", "ca.pem"],
        "error: missing required option '--port'",
    );
    probe(&["--port"], "error: missing value for '--port'");
    probe(
        &["--port", "1", "--ca-file"],
        "error: missing value for '--ca-file'",
    );
    probe(
        &["--port", "1", "--port", "2"],
        "error: duplicate option '--port'",
    );
    probe(
        &["--port", "1", "--port"],
        "error: duplicate option '--port'",
    );
    probe(
        &["--ca-file", "a", "--ca-file", "b"],
        "error: duplicate option '--ca-file'",
    );
    for value in [
        "", "0", "065", "65536", "123456", "-1", "+1", "443x", "--help",
    ] {
        probe(
            &["--port", value, "--bogus"],
            &format!(
                "error: invalid value '{value}' for '--port': expected an integer from 1 to 65535"
            ),
        );
    }
    for value in ["", "-", "--port", "-ca.pem"] {
        probe(
            &["--ca-file", value],
            &format!("error: invalid value '{value}' for '--ca-file': expected a file path"),
        );
    }
    for option in ["--port=443", "--help", "-p", "--ca-file=x", "--insecure"] {
        probe(&[option], &format!("error: unrecognized option '{option}'"));
    }
    probe(
        &["--port", "443", "extra"],
        "error: unexpected argument 'extra'",
    );
    probe(
        &["other.example", "--port", "443"],
        "error: unexpected argument 'other.example'",
    );
    probe(&["a\tb"], "error: unexpected argument 'a\\u{9}b'");
    assert_usage_error(
        &[
            OsStr::new("probe"),
            OsStr::new("localhost"),
            OsStr::new("--port"),
            OsStr::from_bytes(b"\xff"),
        ],
        "error: invalid value '\\xff' for '--port': expected an integer from 1 to 65535",
    );
}

#[test]
fn usage_errors_run_no_provider() {
    let fake = Fake::new("");
    for args in [
        &["probe", "localhost"][..],
        &["probe", "localhost", "--port", "0"],
        &["probe", "a;b", "--port", "443"],
        &["probe", "localhost", "--port", "443", "extra"],
    ] {
        assert_eq!(fake.radar(args).status.code(), Some(2), "{args:?}");
    }
    assert!(!fake.dir.path("ran").exists(), "provider must not run");
}

#[test]
fn offline_commands_work_without_a_provider() {
    let empty = TempDir::new();
    for args in [
        &["registry", "list"][..],
        &["scan", "."],
        &["risk", "--help"],
    ] {
        let output = binary()
            .args(args)
            .env_clear()
            .env("PATH", &empty.0)
            .current_dir(&empty.0)
            .output()
            .expect("run");
        assert_eq!(output.status.code(), Some(0), "{args:?}");
    }
}

// ------------------------------------------------------------ fake provider

/// Writes an executable file through a child process, so that no write
/// descriptor can be inherited by a concurrent test's fork (`ETXTBSY`).
fn write_executable(path: &Path, content: &str) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn writer");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(content.as_bytes())
        .expect("write script");
    assert!(child.wait().expect("wait writer").success());
}

const VERSION_LINE: &str = "OpenSSL 3.5.0 8 Apr 2025";

/// A directory holding only a fake `openssl` script. `{dir}` in the script
/// parts is replaced by that directory; commands need absolute paths because
/// the script runs with an empty environment.
struct Fake {
    dir: TempDir,
}

impl Fake {
    /// `probe` is the script run for `s_client`; `version` reports 3.5.0.
    fn new(probe: &str) -> Self {
        Self::with_version(&format!("echo '{VERSION_LINE}'"), probe)
    }

    fn with_version(version: &str, probe: &str) -> Self {
        let dir = TempDir::new();
        let script = format!(
            "#!/bin/sh\n: > '{{dir}}/ran'\nif [ \"$1\" = version ]; then\n{version}\nexit $?\nfi\n{probe}\n"
        )
        .replace("{dir}", dir.0.to_str().expect("UTF-8 temp dir"));
        write_executable(&dir.path("openssl"), &script);
        Self { dir }
    }

    fn command<S: AsRef<OsStr>>(&self, args: &[S]) -> Command {
        let mut command = binary();
        command.arg("radar").args(args).env("PATH", &self.dir.0);
        command
    }

    fn radar<S: AsRef<OsStr>>(&self, args: &[S]) -> Output {
        self.command(args).output().expect("run")
    }

    fn probe_localhost(&self) -> Output {
        self.radar(&["probe", "localhost", "--port", "443"])
    }
}

const EVIDENCE: [&str; 6] = [
    "CONNECTION ESTABLISHED",
    "Protocol version: TLSv1.3",
    "Ciphersuite: TLS_AES_256_GCM_SHA384",
    "Verification: OK",
    "Verified peername: localhost",
    "Negotiated TLS1.3 group: X25519MLKEM768",
];

/// A script that writes `lines` (no single quotes) to stderr.
fn emit(lines: &[&str]) -> String {
    let mut script = String::new();
    for line in lines {
        script.push_str(&format!("printf '%s\\n' '{line}' >&2\n"));
    }
    script
}

/// `EVIDENCE` with the line at `index` replaced (or removed).
fn evidence_with(index: usize, line: Option<&str>) -> String {
    let mut lines = EVIDENCE.to_vec();
    match line {
        Some(line) => lines[index] = line,
        None => {
            lines.remove(index);
        }
    }
    emit(&lines)
}

fn fake_report() -> Report<'static> {
    Report {
        target: "localhost",
        port: 443,
        ipv4: false,
        ca_file: None,
        provider: VERSION_LINE,
        peer_name: "localhost",
        cipher: "TLS_AES_256_GCM_SHA384",
        group: "X25519MLKEM768 (IANA 0x11EC)",
        evidence: "Negotiated TLS1.3 group: X25519MLKEM768",
        classification: "HYBRID_PQ_KEY_AGREEMENT",
        classical: "X25519 (registry: X25519)",
        post_quantum: "ML-KEM-768 (registry: ML-KEM-768)",
    }
}

#[test]
fn fake_provider_evidence_gives_the_report_and_ignores_stdout() {
    let fake = Fake::new(&format!(
        "echo 'Negotiated TLS1.3 group: x25519'\necho 'Verification: failed'\n{}",
        emit(&EVIDENCE)
    ));
    assert_success(&fake.probe_localhost(), &fake_report().text());
}

#[test]
fn missing_provider() {
    let empty = TempDir::new();
    let output = binary()
        .args(["radar", "probe", "localhost", "--port", "443"])
        .env("PATH", &empty.0)
        .output()
        .expect("run");
    assert_failure(
        &output,
        "TLS provider not found: no 'openssl' executable on PATH",
    );
    let unset = binary()
        .args(["radar", "probe", "localhost", "--port", "443"])
        .env_remove("PATH")
        .output()
        .expect("run");
    assert_failure(
        &unset,
        "TLS provider not found: no 'openssl' executable on PATH",
    );
}

#[test]
fn provider_resolution_uses_only_executable_files_in_absolute_path_entries() {
    let good = Fake::new(&emit(&EVIDENCE));
    let bad = Fake::with_version("echo 'LibreSSL 3.9.2'", "");
    // `<dir>/openssl` that is a directory, or not executable, is skipped.
    let directory = TempDir::new();
    fs::create_dir(directory.path("openssl")).expect("mkdir");
    let plain = TempDir::new();
    fs::write(plain.path("openssl"), "#!/bin/sh\nexit 1\n").expect("write");
    fs::set_permissions(plain.path("openssl"), fs::Permissions::from_mode(0o644)).expect("chmod");

    let run = |entries: &[&Path]| {
        let path = env::join_paths(entries).expect("join PATH");
        binary()
            .args(["radar", "probe", "localhost", "--port", "443"])
            .env("PATH", path)
            // Makes the relative and empty entries point at the bad fake.
            .current_dir(&bad.dir.0)
            .output()
            .expect("run")
    };
    let skipped: [&Path; 5] = [
        Path::new(""),
        Path::new("."),
        &directory.0,
        &plain.0,
        &good.dir.0,
    ];
    assert_success(&run(&skipped), &fake_report().text());
    // The first match wins.
    assert_failure(
        &run(&[&bad.dir.0, &good.dir.0]),
        "unsupported TLS provider: OpenSSL 3.5.0 or later is required",
    );
    assert_failure(
        &run(&[Path::new("."), Path::new("")]),
        "TLS provider not found: no 'openssl' executable on PATH",
    );
}

#[test]
fn provider_that_cannot_be_spawned() {
    let dir = TempDir::new();
    write_executable(&dir.path("openssl"), "#!/nonexistent/interpreter\n");
    let output = binary()
        .args(["radar", "probe", "localhost", "--port", "443"])
        .env("PATH", &dir.0)
        .output()
        .expect("run");
    assert_failure(
        &output,
        &format!(
            "cannot run TLS provider '{}'",
            dir.path("openssl").display()
        ),
    );
}

#[test]
fn unsupported_provider_versions_never_reach_the_probe() {
    for version in [
        "echo 'LibreSSL 3.9.2'",
        "echo 'OpenSSL 3.4.0'",
        "echo 'OpenSSL 3.5'",
        "printf 'OpenSSL 3.5.0\\nOpenSSL 3.5.0\\n'",
        "true",
        "echo 'OpenSSL 3.5.0'; false",
        "echo 'OpenSSL 3.5.0' >&2",
    ] {
        let probe = format!(": > '{{dir}}/probed'\n{}", emit(&EVIDENCE));
        let fake = Fake::with_version(version, &probe);
        assert_failure(
            &fake.probe_localhost(),
            "unsupported TLS provider: OpenSSL 3.5.0 or later is required",
        );
        assert!(!fake.dir.path("probed").exists(), "{version}");
    }
}

#[test]
fn unknown_and_draft_groups_complete_as_unknown() {
    for line in [
        "Negotiated TLS1.3 group: FutureGroup",
        "Negotiated TLS1.3 group: X25519Kyber768Draft00",
        "Negotiated TLS1.3 group: MLKEM768",
        "Negotiated TLS1.3 group: x25519mlkem768",
        "Peer Temp Key: X448, 448 bits",
    ] {
        let fake = Fake::new(&evidence_with(5, Some(line)));
        let report = Report {
            group: "not identified",
            evidence: line,
            classification: "UNKNOWN_GROUP",
            classical: "not identified",
            post_quantum: "not identified",
            ..fake_report()
        };
        assert_success(&fake.probe_localhost(), &report.text());
    }
}

#[test]
fn incomplete_evidence_is_rejected() {
    let duplicate = format!(
        "{}{}",
        emit(&EVIDENCE),
        emit(&["Negotiated TLS1.3 group: X25519MLKEM768"])
    );
    let conflicting = format!(
        "{}{}",
        emit(&EVIDENCE),
        emit(&["Peer Temp Key: X25519, 253 bits"])
    );
    for (script, reason) in [
        (String::new(), "missing connection confirmation"),
        (evidence_with(0, None), "missing connection confirmation"),
        (duplicate, "duplicate field 'Negotiated TLS1.3 group'"),
        (conflicting, "conflicting group fields"),
        (
            evidence_with(1, Some("Protocol version: TLSv1.2")),
            "protocol is not TLS 1.3",
        ),
        (evidence_with(2, None), "missing or malformed cipher suite"),
        (evidence_with(3, None), "peer verification not confirmed"),
        (evidence_with(4, None), "verified peer name not reported"),
        (evidence_with(5, None), "missing negotiated group"),
    ] {
        let fake = Fake::new(&script);
        assert_incomplete_evidence(&fake.probe_localhost(), reason);
    }
    let fake = Fake::new(&emit(&EVIDENCE));
    assert_incomplete_evidence(
        &fake.radar(&["probe", "127.0.0.1", "--port", "443"]),
        "unexpected verified peer name for an IPv4 target",
    );
}

#[test]
fn failed_probe_is_never_reported_as_success() {
    // Complete-looking evidence with a non-zero exit status.
    for (ending, message) in [
        (
            "exit 3",
            "TLS 1.3 handshake not completed (provider exit status 3)",
        ),
        (
            "kill -TERM $$",
            "TLS 1.3 handshake not completed (provider terminated by signal)",
        ),
    ] {
        let fake = Fake::new(&format!("{}{ending}", emit(&EVIDENCE)));
        assert_failure(&fake.probe_localhost(), message);
    }
}

#[test]
fn first_verify_error_line_is_reported() {
    let fake = Fake::new(&format!(
        "{}exit 1",
        emit(&[
            "depth=0 CN=localhost",
            "verify error:num=:no code",
            "verify error:num=12345:too many digits",
            "verify error:num=7:",
            "verify error:num=18:self-signed certificate",
            "verify error:num=21:unable to verify the first certificate",
        ])
    ));
    assert_failure(
        &fake.probe_localhost(),
        "peer verification failed: self-signed certificate (provider verify code 18)",
    );
}

#[test]
fn control_characters_from_the_provider_are_escaped() {
    let fake = Fake::new("printf 'verify error:num=20:bad\\033[31m\\ttext\\377\\n' >&2\nexit 1");
    assert_failure(
        &fake.probe_localhost(),
        "peer verification failed: bad\\u{1b}[31m\\u{9}text\\xff (provider verify code 20)",
    );

    let mut script = emit(&EVIDENCE[..4]);
    script.push_str("printf 'Verified peername: a\\033]0;x\\007\\n' >&2\n");
    script.push_str("printf 'Negotiated TLS1.3 group: G\\033[2J\\r\\r\\n' >&2\n");
    let fake = Fake::with_version("printf 'OpenSSL 3.5.0 \\033[1m\\n'", &script);
    let report = Report {
        provider: "OpenSSL 3.5.0 \\u{1b}[1m",
        peer_name: "a\\u{1b}]0;x\\u{7}",
        group: "not identified",
        evidence: "Negotiated TLS1.3 group: G\\u{1b}[2J\\u{d}",
        classification: "UNKNOWN_GROUP",
        classical: "not identified",
        post_quantum: "not identified",
        ..fake_report()
    };
    assert_success(&fake.probe_localhost(), &report.text());
}

const CLIENT_CERT_MESSAGE: &str = "TLS 1.3 handshake not completed: the server requested a client certificate, which radar does not provide";

const MARKER: &str = "Requested Signature Algorithms: ecdsa_secp256r1_sha256:ed25519";

#[test]
fn client_certificate_request_never_gives_a_report() {
    let duplicate = [&EVIDENCE[..], &EVIDENCE[..], &[MARKER]].concat();
    let complete = [&[MARKER], &EVIDENCE[..]].concat();
    let trailing = [&EVIDENCE[..], &[MARKER]].concat();
    for script in [
        // Forged or genuine complete hybrid evidence and exit status 0.
        emit(&complete),
        emit(&trailing),
        // Checked before the duplicate and completeness checks.
        emit(&duplicate),
        emit(&[MARKER]),
        emit(&["Requested Signature Algorithms:"]),
        format!("{}exit 1", emit(&complete)),
        format!("{}exit 3", emit(&[MARKER])),
        format!("{}kill -TERM $$", emit(&[MARKER])),
    ] {
        let fake = Fake::new(&script);
        assert_failure(&fake.probe_localhost(), CLIENT_CERT_MESSAGE);
    }
}

#[test]
fn verify_error_takes_precedence_over_client_certificate_request() {
    let fake = Fake::new(&format!(
        "{}exit 1",
        emit(&[MARKER, "verify error:num=62:hostname mismatch"])
    ));
    assert_failure(
        &fake.probe_localhost(),
        "peer verification failed: hostname mismatch (provider verify code 62)",
    );
}

#[test]
fn client_certificate_marker_is_an_exact_stderr_line_prefix() {
    let mut lines = EVIDENCE.to_vec();
    lines.extend([
        "  Requested Signature Algorithms: ed25519",
        "requested signature algorithms: ed25519",
        "Requested Signature Algorithms ed25519",
    ]);
    let fake = Fake::new(&format!("echo '{MARKER}'\n{}", emit(&lines)));
    assert_success(&fake.probe_localhost(), &fake_report().text());
}

const LIMIT_MESSAGE: &str = "TLS provider output exceeded 262144 bytes and was terminated";
const DEADLINE_MESSAGE: &str = "TLS provider did not finish within 10 seconds and was terminated";

/// Whether a process with this PID still exists (including as a zombie).
fn process_exists(pid_file: &Path) -> bool {
    let pid = fs::read_to_string(pid_file).expect("pid file");
    let pid: u32 = pid.trim().parse().expect("pid");
    Path::new(&format!("/proc/{pid}")).exists()
}

#[test]
fn output_over_the_limit_is_rejected() {
    for probe in [
        "exec /usr/bin/head -c 300000 /dev/zero >&2",
        "exec /usr/bin/head -c 300000 /dev/zero",
        // Each stream is under the limit; together they are over it.
        "/usr/bin/head -c 140000 /dev/zero\nexec /usr/bin/head -c 140000 /dev/zero >&2",
    ] {
        let fake = Fake::new(&format!("{}{probe}", emit(&EVIDENCE)));
        assert_failure(&fake.probe_localhost(), LIMIT_MESSAGE);
    }
    let fake = Fake::with_version("exec /usr/bin/head -c 300000 /dev/zero", "");
    assert_failure(&fake.probe_localhost(), LIMIT_MESSAGE);
}

#[test]
fn endless_output_is_terminated_and_reaped() {
    let fake = Fake::new("echo $$ > '{dir}/pid'\nexec /usr/bin/cat /dev/zero >&2");
    let start = Instant::now();
    assert_failure(&fake.probe_localhost(), LIMIT_MESSAGE);
    assert!(start.elapsed() < Duration::from_secs(8), "must not wait");
    assert!(!process_exists(&fake.dir.path("pid")));
}

#[test]
fn output_of_exactly_the_limit_is_accepted() {
    let evidence_bytes: usize = EVIDENCE.iter().map(|line| line.len() + 1).sum();
    for (extra, accepted) in [(0, true), (1, false)] {
        let padding = 262_144 - evidence_bytes + extra;
        let fake = Fake::new(&format!(
            "{}exec /usr/bin/head -c {padding} /dev/zero >&2",
            emit(&EVIDENCE)
        ));
        if accepted {
            assert_success(&fake.probe_localhost(), &fake_report().text());
        } else {
            assert_failure(&fake.probe_localhost(), LIMIT_MESSAGE);
        }
    }
}

#[test]
fn probe_deadline_kills_and_reaps_the_provider() {
    let fake = Fake::new(&format!(
        "{}echo $$ > '{{dir}}/pid'\nexec /usr/bin/sleep 30",
        emit(&EVIDENCE)
    ));
    let start = Instant::now();
    assert_failure(&fake.probe_localhost(), DEADLINE_MESSAGE);
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
    assert!(elapsed <= Duration::from_secs(12), "{elapsed:?}");
    assert!(!process_exists(&fake.dir.path("pid")));
}

#[test]
fn pipes_held_open_after_exit_do_not_block_past_the_deadline() {
    let fake = Fake::new(&format!(
        "{}/usr/bin/sleep 30 &\necho $! > '{{dir}}/pid'\nexit 0",
        emit(&EVIDENCE)
    ));
    let start = Instant::now();
    let output = fake.probe_localhost();
    let elapsed = start.elapsed();
    let pid = fs::read_to_string(fake.dir.path("pid")).expect("pid file");
    let _ = Command::new("kill").arg(pid.trim()).status();
    assert_failure(&output, DEADLINE_MESSAGE);
    assert!(elapsed <= Duration::from_secs(12), "{elapsed:?}");
}

/// Records every invocation's arguments, NUL-terminated, then succeeds.
fn recording_fake() -> Fake {
    Fake::with_version(
        &format!("printf '%s\\0' \"$@\" > '{{dir}}/version-argv'\necho '{VERSION_LINE}'"),
        "printf '%s\\0' \"$@\" > '{dir}/argv'\nexit 1",
    )
}

fn recorded(path: &Path) -> Vec<OsString> {
    let bytes = fs::read(path).expect("recorded argv");
    let bytes = bytes.strip_suffix(b"\0").expect("NUL-terminated");
    bytes
        .split(|byte| *byte == 0)
        .map(|arg| OsString::from_vec(arg.to_vec()))
        .collect()
}

#[test]
fn provider_argv_is_exact() {
    let work = TempDir::new();
    // Spaces, quotes and shell syntax must arrive as one argument.
    let ca = work.path("my ca;$(touch pwned) '\"*.pem");
    fs::write(&ca, "x").expect("write CA file");

    let dns: Vec<&str> = vec![
        "s_client",
        "-connect",
        "a-b.Example:8443",
        "-4",
        "-servername",
        "a-b.Example",
        "-verify_hostname",
        "a-b.Example",
        "-verify_return_error",
        "-tls1_3",
        "-groups",
        GROUPS,
        "-brief",
    ];
    let ipv4: Vec<&str> = vec![
        "s_client",
        "-connect",
        "192.0.2.7:1",
        "-4",
        "-noservername",
        "-verify_ip",
        "192.0.2.7",
        "-verify_return_error",
        "-tls1_3",
        "-groups",
        GROUPS,
        "-brief",
    ];
    for (host, port, base) in [("a-b.Example", "8443", dns), ("192.0.2.7", "1", ipv4)] {
        for with_ca in [false, true] {
            let fake = recording_fake();
            let mut args: Vec<&OsStr> = ["probe", host, "--port", port].map(OsStr::new).to_vec();
            let mut expected: Vec<OsString> = base.iter().map(OsString::from).collect();
            if with_ca {
                args.extend([OsStr::new("--ca-file"), ca.as_os_str()]);
                expected.push("-CAfile".into());
                expected.push(ca.clone().into_os_string());
                expected.extend(["-no-CApath".into(), "-no-CAstore".into()]);
            }
            let output = fake
                .command(&args)
                .current_dir(&work.0)
                .output()
                .expect("run");
            assert_failure(
                &output,
                "TLS 1.3 handshake not completed (provider exit status 1)",
            );
            assert_eq!(recorded(&fake.dir.path("argv")), expected);
            assert_eq!(recorded(&fake.dir.path("version-argv")), ["version"]);
        }
    }
    assert!(!work.path("pwned").exists());
}

#[test]
fn provider_runs_with_an_empty_environment_and_no_stdin() {
    let record = "/usr/bin/cat /proc/$$/environ > '{dir}/NAME-env'\n\
                  /usr/bin/readlink /proc/$$/fd/0 > '{dir}/NAME-stdin'\n";
    let fake = Fake::with_version(
        &format!("{}echo '{VERSION_LINE}'", record.replace("NAME", "version")),
        &format!("{}{}", record.replace("NAME", "probe"), emit(&EVIDENCE)),
    );
    let output = fake
        .command(&["probe", "localhost", "--port", "443"])
        .env("SSLKEYLOGFILE", fake.dir.path("keys"))
        .env("OPENSSL_CONF", "/nonexistent.cnf")
        .env("OPENSSL_MODULES", "/nonexistent")
        .env("HPQ_CANARY", "1")
        .stdin(Stdio::piped())
        .output()
        .expect("run");
    assert_success(&output, &fake_report().text());
    for name in ["version", "probe"] {
        let environment = fs::read(fake.dir.path(format!("{name}-env"))).expect("environ");
        assert_eq!(String::from_utf8_lossy(&environment), "", "{name}");
        let stdin = fs::read_to_string(fake.dir.path(format!("{name}-stdin"))).expect("stdin");
        assert_eq!(stdin, "/dev/null\n", "{name}");
    }
}

#[test]
fn unusable_ca_file_is_reported_before_the_provider() {
    let work = TempDir::new();
    let unreadable = work.path("unreadable.pem");
    fs::write(&unreadable, "x").expect("write");
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).expect("chmod");
    let mut files = vec![work.path("missing.pem"), work.0.clone()];
    if File::open(&unreadable).is_err() {
        files.push(unreadable);
    } else {
        eprintln!("SKIP: a mode-000 file is readable (running as root?)");
    }
    files.push(PathBuf::from("/dev/null"));
    let fake = Fake::new(&emit(&EVIDENCE));
    for file in &files {
        let args = [
            OsStr::new("probe"),
            OsStr::new("localhost"),
            OsStr::new("--port"),
            OsStr::new("443"),
            OsStr::new("--ca-file"),
            file.as_os_str(),
        ];
        let message = format!("cannot use CA file '{}'", file.display());
        assert_failure(&fake.radar(&args), &message);
        // The CA file is checked before the provider is resolved.
        let output = binary()
            .arg("radar")
            .args(args)
            .env("PATH", "")
            .output()
            .expect("run");
        assert_failure(&output, &message);
    }
    assert!(!fake.dir.path("ran").exists(), "provider must not run");
    let name = work.0.join(OsStr::from_bytes(b"\x1b\xff"));
    let output = fake.radar(&[
        OsStr::new("probe"),
        OsStr::new("localhost"),
        OsStr::new("--port"),
        OsStr::new("443"),
        OsStr::new("--ca-file"),
        name.as_os_str(),
    ]);
    assert_failure(
        &output,
        &format!("cannot use CA file '{}/\\u{{1b}}\\xff'", work.0.display()),
    );
}

#[test]
fn ca_file_path_is_escaped_in_the_report() {
    let work = TempDir::new();
    let ca = work.0.join(OsStr::from_bytes(b"\x1b\xff.pem"));
    fs::write(&ca, "x").expect("write");
    let fake = Fake::new(&emit(&EVIDENCE));
    let output = fake.radar(&[
        OsStr::new("probe"),
        OsStr::new("localhost"),
        OsStr::new("--ca-file"),
        ca.as_os_str(),
        OsStr::new("--port"),
        OsStr::new("443"),
    ]);
    let shown = format!("{}/\\u{{1b}}\\xff.pem", work.0.display());
    let report = Report {
        ca_file: Some(&shown),
        ..fake_report()
    };
    assert_success(&output, &report.text());
}

#[test]
fn stdout_write_failure_exits_1_without_panic() {
    let fake = Fake::new(&emit(&EVIDENCE));
    for args in [
        &["probe", "localhost", "--port", "443"][..],
        &["--help"][..],
    ] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = fake
            .command(args)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        assert!(!stderr.contains("panicked"), "args {args:?}: {stderr}");
    }
}

// ------------------------------------------------------------ real lab

/// Runs the real `openssl` (from PATH) inside the lab directory.
fn openssl(dir: &TempDir, args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(&dir.0)
        .stdin(Stdio::null())
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn provider_version() -> String {
    let output = Command::new("openssl")
        .arg("version")
        .output()
        .expect("openssl version");
    let line = String::from_utf8(output.stdout).expect("UTF-8");
    line.trim_end_matches('\n').to_owned()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind loopback")
        .local_addr()
        .expect("local address")
        .port()
}

const LAB_SAN: &str = "subjectAltName=DNS:localhost,IP:127.0.0.1";

/// An `openssl s_server` on 127.0.0.1 with an ephemeral CA and leaf; killed
/// and reaped on drop.
struct Lab {
    dir: TempDir,
    server: Child,
    port: u16,
}

impl Lab {
    fn start(protocol: &str, group: &str, san: &str) -> Self {
        Self::start_with(protocol, group, san, &[])
    }

    fn start_with(protocol: &str, group: &str, san: &str, extra: &[&str]) -> Self {
        let dir = TempDir::new();
        let key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
        let mut ca = vec!["req", "-x509", "-nodes", "-days", "1"];
        ca.extend(key);
        ca.extend([
            "-subj",
            "/CN=hpq-lab-ca",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ]);
        openssl(&dir, &ca);
        let mut leaf = vec!["req", "-x509", "-nodes", "-days", "1"];
        leaf.extend(key);
        leaf.extend([
            "-subj",
            "/CN=hpq-lab-leaf",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-addext",
            san,
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.pem",
        ]);
        openssl(&dir, &leaf);

        for _ in 0..5 {
            let port = free_port();
            let log = File::create(dir.path("server.log")).expect("server log");
            let mut server = Command::new("openssl")
                .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
                .args([protocol, "-groups", group])
                .args(["-cert", "leaf.pem", "-key", "leaf.key"])
                .args(extra)
                .current_dir(&dir.0)
                // Held open: s_server closes connections on stdin EOF.
                .stdin(Stdio::piped())
                .stdout(Stdio::from(log))
                .stderr(Stdio::null())
                .spawn()
                .expect("start s_server");
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline && server.try_wait().expect("poll").is_none() {
                let log = fs::read(dir.path("server.log")).unwrap_or_default();
                if log.windows(6).any(|window| window == b"ACCEPT") {
                    return Self { dir, server, port };
                }
                thread::sleep(Duration::from_millis(10));
            }
            let _ = server.kill();
            let _ = server.wait();
        }
        panic!("s_server did not start");
    }

    fn tls13(group: &str) -> Self {
        Self::start("-tls1_3", group, LAB_SAN)
    }

    fn ca(&self) -> String {
        self.dir.path("ca.pem").display().to_string()
    }

    fn probe(&self, host: &str) -> Output {
        let port = self.port.to_string();
        radar(&["probe", host, "--port", &port, "--ca-file", &self.ca()])
    }

    /// Probes `host` and expects a verified report for the given group.
    fn assert_observed(&self, host: &str, group: [&str; 5]) {
        let [name, evidence, classification, classical, post_quantum] = group;
        let ca = self.ca();
        let report = Report {
            target: host,
            port: self.port,
            ipv4: host == "127.0.0.1",
            ca_file: Some(&ca),
            provider: &provider_version(),
            peer_name: "localhost",
            cipher: "TLS_AES_256_GCM_SHA384",
            group: name,
            evidence,
            classification,
            classical,
            post_quantum,
        };
        assert_success(&self.probe(host), &report.text());
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

const HYBRID: &str = "HYBRID_PQ_KEY_AGREEMENT";
const CLASSICAL: &str = "CLASSICAL_KEY_AGREEMENT";
const X25519: &str = "X25519 (registry: X25519)";
const P256: &str = "ECDH over secp256r1 (registry: ECDH)";
const P384: &str = "ECDH over secp384r1 (registry: ECDH)";
const KEM768: &str = "ML-KEM-768 (registry: ML-KEM-768)";
const KEM1024: &str = "ML-KEM-1024 (registry: ML-KEM-1024)";

const X25519MLKEM768: [&str; 5] = [
    "X25519MLKEM768 (IANA 0x11EC)",
    "Negotiated TLS1.3 group: X25519MLKEM768",
    HYBRID,
    X25519,
    KEM768,
];

#[test]
fn lab_x25519_is_classical() {
    Lab::tls13("x25519").assert_observed(
        "localhost",
        [
            "x25519 (IANA 0x001D)",
            "Peer Temp Key: X25519, 253 bits",
            CLASSICAL,
            X25519,
            "none",
        ],
    );
}

#[test]
fn lab_secp256r1_is_classical() {
    Lab::tls13("secp256r1").assert_observed(
        "localhost",
        [
            "secp256r1 (IANA 0x0017)",
            "Peer Temp Key: ECDH, prime256v1, 256 bits",
            CLASSICAL,
            P256,
            "none",
        ],
    );
}

#[test]
fn lab_secp384r1_is_classical() {
    Lab::tls13("secp384r1").assert_observed(
        "localhost",
        [
            "secp384r1 (IANA 0x0018)",
            "Peer Temp Key: ECDH, secp384r1, 384 bits",
            CLASSICAL,
            P384,
            "none",
        ],
    );
}

#[test]
fn lab_x25519mlkem768_is_hybrid_by_name_and_by_address() {
    let lab = Lab::tls13("X25519MLKEM768");
    lab.assert_observed("localhost", X25519MLKEM768);
    lab.assert_observed("127.0.0.1", X25519MLKEM768);
}

#[test]
fn lab_secp256r1mlkem768_is_hybrid() {
    Lab::tls13("SecP256r1MLKEM768").assert_observed(
        "localhost",
        [
            "SecP256r1MLKEM768 (IANA 0x11EB)",
            "Negotiated TLS1.3 group: SecP256r1MLKEM768",
            HYBRID,
            P256,
            KEM768,
        ],
    );
}

#[test]
fn lab_secp384r1mlkem1024_is_hybrid() {
    Lab::tls13("SecP384r1MLKEM1024").assert_observed(
        "localhost",
        [
            "SecP384r1MLKEM1024 (IANA 0x11ED)",
            "Negotiated TLS1.3 group: SecP384r1MLKEM1024",
            HYBRID,
            P384,
            KEM1024,
        ],
    );
}

#[test]
fn lab_untrusted_certificate_is_rejected() {
    let lab = Lab::tls13("X25519MLKEM768");
    let port = lab.port.to_string();
    assert_failure(
        &radar(&["probe", "localhost", "--port", &port]),
        "peer verification failed: unable to get local issuer certificate (provider verify code 20)",
    );
}

#[test]
fn lab_hostname_mismatch_is_rejected() {
    let lab = Lab::start(
        "-tls1_3",
        "x25519",
        "subjectAltName=DNS:other.example,IP:127.0.0.1",
    );
    assert_failure(
        &lab.probe("localhost"),
        "peer verification failed: hostname mismatch (provider verify code 62)",
    );
}

#[test]
fn lab_ipv4_identity_mismatch_is_rejected() {
    let lab = Lab::start("-tls1_3", "x25519", "subjectAltName=DNS:localhost");
    assert_failure(
        &lab.probe("127.0.0.1"),
        "peer verification failed: IP address mismatch (provider verify code 64)",
    );
}

#[test]
fn lab_tls12_only_server_is_not_downgraded_to() {
    let lab = Lab::start("-tls1_2", "x25519", LAB_SAN);
    assert_failure(
        &lab.probe("localhost"),
        "TLS 1.3 handshake not completed (provider exit status 1)",
    );
}

#[test]
fn closed_port_fails() {
    let port = free_port().to_string();
    assert_failure(
        &radar(&["probe", "127.0.0.1", "--port", &port]),
        "TLS 1.3 handshake not completed (provider exit status 1)",
    );
}

#[test]
fn silent_server_hits_the_deadline() {
    // The kernel completes the TCP handshake; nothing ever answers.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("address").port().to_string();
    let start = Instant::now();
    assert_failure(
        &radar(&["probe", "127.0.0.1", "--port", &port]),
        DEADLINE_MESSAGE,
    );
    assert!(start.elapsed() <= Duration::from_secs(12));
}

#[test]
fn probe_writes_no_files() {
    let lab = Lab::tls13("X25519MLKEM768");
    let (cwd, home) = (TempDir::new(), TempDir::new());
    let output = binary()
        .args(["radar", "probe", "localhost", "--port"])
        .arg(lab.port.to_string())
        .arg("--ca-file")
        .arg(lab.ca())
        .env("HOME", &home.0)
        .current_dir(&cwd.0)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0));
    assert!(cwd.is_empty() && home.is_empty());
}

/// A server that asks for a client certificate: `-verify` makes it optional,
/// `-Verify` required.
fn client_certificate_lab(option: &str) -> Lab {
    let extra = [option, "1", "-CAfile", "ca.pem"];
    Lab::start_with("-tls1_3", "X25519MLKEM768", LAB_SAN, &extra)
}

#[test]
fn lab_required_client_certificate_never_completes() {
    // The server rejects only after the client has finished its side, so a
    // single run could pass by timing alone.
    let lab = client_certificate_lab("-Verify");
    for run in 1..=20 {
        let output = lab.probe("localhost");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("error: {CLIENT_CERT_MESSAGE}\n"),
            "run {run}"
        );
        assert_failure(&output, CLIENT_CERT_MESSAGE);
    }
}

#[test]
fn lab_optional_client_certificate_is_not_completed() {
    let lab = client_certificate_lab("-verify");
    assert_failure(&lab.probe("localhost"), CLIENT_CERT_MESSAGE);
}

#[test]
fn lab_dns_names_are_resolved_to_ipv4_only() {
    let lab = Lab::tls13("X25519MLKEM768");
    // Silent listener where `localhost` would be reached over IPv6.
    let ipv6 = TcpListener::bind(("::1", lab.port)).expect("bind IPv6 loopback");
    ipv6.set_nonblocking(true).expect("nonblocking");
    lab.assert_observed("localhost", X25519MLKEM768);
    let connection = ipv6.accept().map(|_| ()).map_err(|error| error.kind());
    assert_eq!(connection, Err(std::io::ErrorKind::WouldBlock));
}
