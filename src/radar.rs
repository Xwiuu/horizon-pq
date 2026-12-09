//! `radar`: one TLS 1.3 handshake observation through the local OpenSSL
//! executable (spec HPQ-S04). Input validation, evidence parsing,
//! classification and rendering are pure; provider resolution and the
//! bounded subprocess runner are the only parts that touch the system.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crate::escape;

/// Hard deadline for each provider invocation.
pub(crate) const DEADLINE: Duration = Duration::from_secs(10);
/// Maximum bytes captured from stdout and stderr together.
pub(crate) const OUTPUT_LIMIT: usize = 262_144;
/// How often the running provider is checked.
const POLL: Duration = Duration::from_millis(10);

/// Groups offered by the client, in preference order.
const OFFERED: &str =
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:x25519:secp256r1:secp384r1";

const LIMITATIONS: &str = "\
Peer authentication:
  Certificate chain and peer identity were verified by the provider.
  Authentication algorithms are not assessed; no post-quantum authentication is claimed.

Limitations:
  - One handshake with one client offer; other clients, offers or server instances may negotiate differently.
  - Does not show that the server rejects classical-only clients or resists every downgrade.
  - Classifies key agreement only; certificates, record protection and application security are not assessed.
  - Relies on the local OpenSSL executable and its output format (see docs/RADAR.md).
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dns,
    Ipv4,
}

/// A validated probe target, displayed and passed on as given.
#[derive(Debug, PartialEq, Eq)]
pub struct Host {
    name: String,
    kind: Kind,
}

/// An IPv4 unicast address, or a DNS name of ASCII letter-digit-hyphen
/// labels without a trailing dot whose last label is not all digits.
pub fn parse_host(value: &[u8]) -> Option<Host> {
    let name = std::str::from_utf8(value).ok()?;
    let kind = match name.parse::<Ipv4Addr>() {
        Ok(address) => {
            if address.is_unspecified() || address.is_broadcast() || address.is_multicast() {
                return None;
            }
            Kind::Ipv4
        }
        Err(_) => {
            if !is_dns_name(name) {
                return None;
            }
            Kind::Dns
        }
    };
    Some(Host {
        name: name.to_owned(),
        kind,
    })
}

fn is_dns_name(name: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    // An empty name fails as one empty label.
    name.len() <= 253
        && name.split('.').all(label)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|byte| byte.is_ascii_digit()))
}

/// 1 to 5 ASCII digits without a leading zero, from 1 to 65535.
pub fn parse_port(value: &[u8]) -> Option<u16> {
    if value.len() > 5 || value.first() == Some(&b'0') || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// The accepted `openssl version` line, without its newline.
pub(crate) fn parse_version(stdout: &[u8]) -> Option<&[u8]> {
    let line = stdout.strip_suffix(b"\n").unwrap_or(stdout);
    if line.contains(&b'\n') {
        return None;
    }
    let rest = line.strip_prefix(b"OpenSSL ")?;
    let version = rest.split(|byte| *byte == b' ').next()?;
    let mut parts = version.split(|byte| *byte == b'.');
    let mut number = || {
        let part = parts.next()?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse::<u64>().ok()
    };
    let (major, minor, _patch) = (number()?, number()?, number()?);
    (parts.next().is_none() && (major, minor) >= (3, 5)).then_some(line)
}

/// The two provider forms that report the negotiated group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    NegotiatedGroup,
    PeerTempKey,
}

impl Source {
    fn field(self) -> &'static str {
        match self {
            Self::NegotiatedGroup => FIELDS[5],
            Self::PeerTempKey => FIELDS[6],
        }
    }
}

/// Evidence lines, in the order duplicates are reported. The first is a
/// whole line; each of the others is followed by `: <value>`.
const FIELDS: [&str; 7] = [
    "CONNECTION ESTABLISHED",
    "Protocol version",
    "Ciphersuite",
    "Verification",
    "Verified peername",
    "Negotiated TLS1.3 group",
    "Peer Temp Key",
];

/// Complete, verified handshake evidence.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Evidence<'a> {
    pub(crate) cipher: &'a [u8],
    pub(crate) peer_name: Option<&'a [u8]>,
    pub(crate) source: Source,
    pub(crate) group: &'a [u8],
}

/// Lines of provider output, each without one trailing carriage return.
fn lines(output: &[u8]) -> impl Iterator<Item = &[u8]> {
    output
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// `Err` holds the reason the evidence is incomplete.
pub(crate) fn parse_evidence(kind: Kind, stderr: &[u8]) -> Result<Evidence<'_>, String> {
    let mut count = [0_usize; FIELDS.len()];
    let mut values: [Option<&[u8]>; FIELDS.len()] = [None; FIELDS.len()];
    for line in lines(stderr) {
        for (index, field) in FIELDS.iter().enumerate() {
            let Some(rest) = line.strip_prefix(field.as_bytes()) else {
                continue;
            };
            let value = if index == 0 {
                rest.is_empty().then_some(rest)
            } else {
                rest.strip_prefix(b": ")
            };
            if value.is_some() {
                count[index] += 1;
                values[index] = value;
            }
        }
    }
    if let Some(index) = count.iter().position(|count| *count > 1) {
        return Err(format!("duplicate field '{}'", FIELDS[index]));
    }
    let [
        connected,
        protocol,
        cipher,
        verification,
        peer_name,
        group,
        temp_key,
    ] = values;
    let fail = |reason: &str| Err(reason.to_owned());
    if connected.is_none() {
        return fail("missing connection confirmation");
    }
    if protocol != Some(b"TLSv1.3") {
        return fail("protocol is not TLS 1.3");
    }
    let well_formed = |cipher: &&[u8]| {
        (1..=64).contains(&cipher.len())
            && cipher
                .iter()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
    };
    let Some(cipher) = cipher.filter(well_formed) else {
        return fail("missing or malformed cipher suite");
    };
    if verification != Some(b"OK") {
        return fail("peer verification not confirmed");
    }
    match kind {
        Kind::Dns if peer_name.is_none_or(<[u8]>::is_empty) => {
            return fail("verified peer name not reported");
        }
        Kind::Ipv4 if peer_name.is_some() => {
            return fail("unexpected verified peer name for an IPv4 target");
        }
        _ => {}
    }
    let (source, group) = match (group, temp_key) {
        (Some(_), Some(_)) => return fail("conflicting group fields"),
        (Some(group), None) => (Source::NegotiatedGroup, group),
        (None, Some(group)) => (Source::PeerTempKey, group),
        (None, None) => return fail("missing negotiated group"),
    };
    if group.is_empty() {
        return fail("missing negotiated group");
    }
    Ok(Evidence {
        cipher,
        peer_name,
        source,
        group,
    })
}

const CLIENT_CERTIFICATE_REQUESTED: &str = "TLS 1.3 handshake not completed: the server requested a client certificate, which radar does not provide";

/// The provider prints this line only after a `CertificateRequest`. The
/// server may reject the missing certificate after the provider has already
/// exited successfully, so such a handshake is never reported as completed.
pub(crate) fn requests_client_certificate(stderr: &[u8]) -> bool {
    lines(stderr).any(|line| line.starts_with(b"Requested Signature Algorithms:"))
}

/// Number and text of the provider's first well-formed verify error line.
pub(crate) fn verify_error(stderr: &[u8]) -> Option<(&[u8], &[u8])> {
    lines(stderr).find_map(|line| {
        let rest = line.strip_prefix(b"verify error:num=")?;
        let colon = rest.iter().position(|byte| *byte == b':')?;
        let (number, text) = (&rest[..colon], &rest[colon + 1..]);
        let valid = (1..=4).contains(&number.len())
            && number.iter().all(u8::is_ascii_digit)
            && !text.is_empty();
        valid.then_some((number, text))
    })
}

/// The diagnostic for a probe that did not exit successfully; `code` is
/// `None` when the provider was terminated by a signal.
fn probe_failure(code: Option<i32>, stderr: &[u8]) -> String {
    if let Some((number, text)) = verify_error(stderr) {
        return format!(
            "peer verification failed: {} (provider verify code {})",
            escape(text),
            escape(number)
        );
    }
    if requests_client_certificate(stderr) {
        return CLIENT_CERTIFICATE_REQUESTED.to_owned();
    }
    match code {
        Some(code) => format!("TLS 1.3 handshake not completed (provider exit status {code})"),
        None => "TLS 1.3 handshake not completed (provider terminated by signal)".to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classification {
    Classical,
    Hybrid,
    Unknown,
}

impl Classification {
    fn label(self) -> &'static str {
        match self {
            Self::Classical => "CLASSICAL_KEY_AGREEMENT",
            Self::Hybrid => "HYBRID_PQ_KEY_AGREEMENT",
            Self::Unknown => "UNKNOWN_GROUP",
        }
    }
}

/// A recognized group: its name, IANA codepoint, classification and
/// components, each a description and a registry identifier.
#[derive(Debug)]
pub(crate) struct Group {
    source: Source,
    evidence: &'static str,
    pub(crate) name: &'static str,
    pub(crate) iana: &'static str,
    classification: Classification,
    classical: (&'static str, &'static str),
    post_quantum: Option<(&'static str, &'static str)>,
}

const X25519: (&str, &str) = ("X25519", "X25519");
const SECP256R1: (&str, &str) = ("ECDH over secp256r1", "ECDH");
const SECP384R1: (&str, &str) = ("ECDH over secp384r1", "ECDH");
const ML_KEM_768: (&str, &str) = ("ML-KEM-768", "ML-KEM-768");
const ML_KEM_1024: (&str, &str) = ("ML-KEM-1024", "ML-KEM-1024");

const fn hybrid(
    name: &'static str,
    iana: &'static str,
    classical: (&'static str, &'static str),
    post_quantum: (&'static str, &'static str),
) -> Group {
    Group {
        source: Source::NegotiatedGroup,
        evidence: name,
        name,
        iana,
        classification: Classification::Hybrid,
        classical,
        post_quantum: Some(post_quantum),
    }
}

const fn classical(
    evidence: &'static str,
    name: &'static str,
    iana: &'static str,
    component: (&'static str, &'static str),
) -> Group {
    Group {
        source: Source::PeerTempKey,
        evidence,
        name,
        iana,
        classification: Classification::Classical,
        classical: component,
        post_quantum: None,
    }
}

/// Every recognized group; anything else is unknown.
const GROUPS: [Group; 6] = [
    hybrid("X25519MLKEM768", "0x11EC", X25519, ML_KEM_768),
    hybrid("SecP256r1MLKEM768", "0x11EB", SECP256R1, ML_KEM_768),
    hybrid("SecP384r1MLKEM1024", "0x11ED", SECP384R1, ML_KEM_1024),
    classical("X25519, 253 bits", "x25519", "0x001D", X25519),
    classical(
        "ECDH, prime256v1, 256 bits",
        "secp256r1",
        "0x0017",
        SECP256R1,
    ),
    classical(
        "ECDH, secp384r1, 384 bits",
        "secp384r1",
        "0x0018",
        SECP384R1,
    ),
];

/// Exact match of the provider field and its whole value.
pub(crate) fn classify(source: Source, value: &[u8]) -> Option<&'static Group> {
    GROUPS
        .iter()
        .find(|group| group.source == source && group.evidence.as_bytes() == value)
}

fn render(
    host: &Host,
    port: u16,
    ca_file: Option<&OsStr>,
    version: &[u8],
    evidence: &Evidence<'_>,
) -> String {
    let mut out = String::from(
        "HORIZON-PQ radar probe\n\
         Mode: active single-endpoint TLS 1.3 observation (one connection, no retries)\n\n",
    );
    // Names both the target type and the identity that was verified.
    let target_type = match host.kind {
        Kind::Dns => "DNS name",
        Kind::Ipv4 => "IPv4 address",
    };
    let trust = match ca_file {
        Some(file) => format!("CA file '{}' only", escape(file.as_bytes())),
        None => "provider default trust store".to_owned(),
    };
    let _ = writeln!(out, "Target: {}", escape(host.name.as_bytes()));
    let _ = writeln!(out, "Port: {port}");
    let _ = writeln!(out, "Target type: {target_type}");
    let _ = writeln!(out, "Trust anchors: {trust}");
    let _ = writeln!(out, "Provider: {}", escape(version));
    let _ = writeln!(
        out,
        "Groups offered (client preference order): {}",
        OFFERED.replace(':', ", ")
    );
    out.push_str("\nProbe status: COMPLETED\n");
    let _ = writeln!(
        out,
        "Peer verification: VERIFIED (certificate chain and {target_type})"
    );
    if let Some(name) = evidence.peer_name {
        let _ = writeln!(out, "Matched certificate name: {}", escape(name));
    }
    // The evidence parser requires this protocol.
    out.push_str("Protocol: TLSv1.3\n");
    let _ = writeln!(
        out,
        "Cipher suite (record protection): {}",
        escape(evidence.cipher)
    );

    let group = classify(evidence.source, evidence.group);
    let component = |(label, id): (&str, &str)| format!("{label} (registry: {id})");
    let unidentified = || "not identified".to_owned();
    let (name, classification, first, second) = match group {
        Some(group) => (
            format!("{} (IANA {})", group.name, group.iana),
            group.classification,
            component(group.classical),
            group
                .post_quantum
                .map_or_else(|| "none".to_owned(), component),
        ),
        None => (
            unidentified(),
            Classification::Unknown,
            unidentified(),
            unidentified(),
        ),
    };
    out.push_str("\nKey agreement:\n");
    let _ = writeln!(out, "  Negotiated group: {name}");
    let _ = writeln!(
        out,
        "  Provider evidence: {}: {}",
        evidence.source.field(),
        escape(evidence.group)
    );
    let _ = writeln!(out, "  Classification: {}", classification.label());
    let _ = writeln!(out, "  Classical component: {first}");
    let _ = writeln!(out, "  Post-quantum component: {second}");
    out.push('\n');
    out.push_str(LIMITATIONS);
    out
}

/// The fixed `s_client` arguments; host and CA path stay single elements.
fn probe_args(host: &Host, port: u16, ca_file: Option<&OsStr>) -> Vec<OsString> {
    let connect = format!("{}:{port}", host.name);
    // `-4`: IPv6 is not supported, also for names that resolve to it.
    let mut args: Vec<&OsStr> = ["s_client", "-connect", &connect, "-4"]
        .map(OsStr::new)
        .to_vec();
    let name = OsStr::new(&host.name);
    match host.kind {
        Kind::Dns => args.extend([
            OsStr::new("-servername"),
            name,
            OsStr::new("-verify_hostname"),
            name,
        ]),
        Kind::Ipv4 => args.extend([OsStr::new("-noservername"), OsStr::new("-verify_ip"), name]),
    }
    args.extend(
        [
            "-verify_return_error",
            "-tls1_3",
            "-groups",
            OFFERED,
            "-brief",
        ]
        .map(OsStr::new),
    );
    if let Some(file) = ca_file {
        args.extend([OsStr::new("-CAfile"), file]);
        args.extend(["-no-CApath", "-no-CAstore"].map(OsStr::new));
    }
    args.into_iter().map(OsStr::to_owned).collect()
}

/// The first executable regular file named `openssl` in the absolute
/// directories of `path`.
pub(crate) fn resolve_provider(path: &OsStr) -> Option<PathBuf> {
    env::split_paths(path)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join("openssl"))
        .find(|candidate| {
            fs::metadata(candidate).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
}

/// A provider invocation that finished within its bounds.
pub(crate) struct Finished {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

pub(crate) enum Failure {
    Spawn,
    Deadline,
    OutputLimit,
}

/// Reads a pipe to its end on a new thread, giving up once the shared total
/// exceeds the output limit.
fn drain(
    pipe: Option<impl Read + Send + 'static>,
    total: Arc<AtomicUsize>,
) -> Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let read = move || {
            let mut captured = Vec::new();
            let Some(mut pipe) = pipe else {
                return Ok(captured);
            };
            let mut chunk = [0_u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => return Ok(captured),
                    Ok(length) => {
                        if total.fetch_add(length, Ordering::SeqCst) + length > OUTPUT_LIMIT {
                            return Ok(captured);
                        }
                        captured.extend_from_slice(&chunk[..length]);
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
        };
        // The receiver is gone only after a failure was already decided.
        let _ = sender.send(read());
    });
    receiver
}

/// Runs the provider with no environment and no input, within the deadline
/// and output limit. On a bound violation the child is killed and reaped,
/// and reader threads still blocked on an inherited pipe are left behind.
pub(crate) fn run_bounded(
    program: &Path,
    args: &[OsString],
    deadline: Duration,
) -> Result<Finished, Failure> {
    let start = Instant::now();
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Failure::Spawn)?;
    let total = Arc::new(AtomicUsize::new(0));
    let stdout_reader = drain(child.stdout.take(), Arc::clone(&total));
    let stderr_reader = drain(child.stderr.take(), Arc::clone(&total));
    let exceeded = || total.load(Ordering::SeqCst) > OUTPUT_LIMIT;
    let (mut status, mut stdout, mut stderr) = (None, None, None);
    let failure = loop {
        if status.is_none() {
            match child.try_wait() {
                Ok(exit) => status = exit,
                Err(_) => break Failure::Spawn,
            }
        }
        stdout = stdout.or_else(|| stdout_reader.try_recv().ok());
        stderr = stderr.or_else(|| stderr_reader.try_recv().ok());
        if exceeded() {
            break Failure::OutputLimit;
        }
        if let Some(exit) = status
            && stdout.is_some()
            && stderr.is_some()
        {
            match (stdout, stderr) {
                (Some(Ok(stdout)), Some(Ok(stderr))) => {
                    return Ok(Finished {
                        status: exit,
                        stdout,
                        stderr,
                    });
                }
                _ => return Err(Failure::Spawn),
            }
        }
        if start.elapsed() >= deadline {
            break Failure::Deadline;
        }
        thread::sleep(POLL);
    };
    // Both fail only if the child has already been reaped.
    let _ = child.kill();
    let _ = child.wait();
    Err(failure)
}

pub(crate) fn invoke(provider: &Path, args: &[OsString]) -> Result<Finished, String> {
    run_bounded(provider, args, DEADLINE).map_err(|failure| match failure {
        Failure::Spawn => format!(
            "cannot run TLS provider '{}'",
            escape(provider.as_os_str().as_bytes())
        ),
        Failure::Deadline => format!(
            "TLS provider did not finish within {} seconds and was terminated",
            DEADLINE.as_secs()
        ),
        Failure::OutputLimit => {
            format!("TLS provider output exceeded {OUTPUT_LIMIT} bytes and was terminated")
        }
    })
}

/// Runs one probe; `Ok` is the report, `Err` the diagnostic without the
/// `error: ` prefix.
pub fn probe(host: &Host, port: u16, ca_file: Option<&OsStr>) -> Result<String, String> {
    if let Some(file) = ca_file {
        // The type is checked first so that opening cannot block on a FIFO.
        let usable =
            fs::metadata(file).is_ok_and(|metadata| metadata.is_file()) && File::open(file).is_ok();
        if !usable {
            return Err(format!("cannot use CA file '{}'", escape(file.as_bytes())));
        }
    }
    let provider = env::var_os("PATH")
        .and_then(|path| resolve_provider(&path))
        .ok_or("TLS provider not found: no 'openssl' executable on PATH")?;

    let version = invoke(&provider, &["version".into()])?;
    let line = parse_version(&version.stdout)
        .filter(|_| version.status.success())
        .ok_or("unsupported TLS provider: OpenSSL 3.5.0 or later is required")?;

    let probe = invoke(&provider, &probe_args(host, port, ca_file))?;
    if !probe.status.success() {
        return Err(probe_failure(probe.status.code(), &probe.stderr));
    }
    if requests_client_certificate(&probe.stderr) {
        return Err(CLIENT_CERTIFICATE_REQUESTED.to_owned());
    }
    let evidence = parse_evidence(host.kind, &probe.stderr)
        .map_err(|reason| format!("incomplete provider evidence: {reason}"))?;
    Ok(render(host, port, ca_file, line, &evidence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;

    fn kind(value: &str) -> Option<Kind> {
        parse_host(value.as_bytes()).map(|host| {
            assert_eq!(host.name, value, "host is kept as given");
            host.kind
        })
    }

    /// A name of exactly `length` characters made of labels of at most 63.
    fn long_name(length: usize) -> String {
        let mut name = format!("{}.{}.{}.", "a".repeat(63), "b".repeat(63), "c".repeat(63));
        name.push_str(&"d".repeat(length - name.len()));
        name
    }

    #[test]
    fn valid_dns_names_are_accepted() {
        let label = "a".repeat(63);
        let name = long_name(253);
        assert_eq!(name.len(), 253);
        for value in [
            "localhost",
            "LOCALHOST",
            "a-b.example",
            "xn--bcher-kva.example",
            "123.example",
            "a",
            &label,
            &name,
        ] {
            assert_eq!(kind(value), Some(Kind::Dns), "{value}");
        }
    }

    #[test]
    fn ipv4_unicast_addresses_are_accepted() {
        for value in ["127.0.0.1", "10.0.0.1", "192.0.2.1", "223.255.255.255"] {
            assert_eq!(kind(value), Some(Kind::Ipv4), "{value}");
        }
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        let label = "a".repeat(64);
        let name = long_name(254);
        assert_eq!(name.len(), 254);
        for value in [
            "",
            "-x",
            "x-",
            "a..b",
            "a.",
            ".a",
            "*.example.com",
            "a_b.example",
            "10.0.0.0/8",
            "a,b",
            "a b",
            "host:443",
            "::1",
            "[::1]",
            "1.2.3",
            "999.1.1.1",
            "01.2.3.4",
            "example.123",
            "123",
            "b\u{fc}cher.example",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "a;b",
            "$(id)",
            &label,
            &name,
        ] {
            assert_eq!(kind(value), None, "{value}");
        }
        assert_eq!(parse_host(b"a\xff"), None);
        assert_eq!(parse_host(b"a\0"), None);
    }

    #[test]
    fn port_table() {
        for (value, port) in [("1", 1), ("443", 443), ("65535", 65535)] {
            assert_eq!(parse_port(value.as_bytes()), Some(port), "{value}");
        }
        for value in [
            "", "0", "01", "0443", "65536", "99999", "100000", "+1", "-1", " 1", "1 ", "0x1",
            "4a3", "\u{661}",
        ] {
            assert_eq!(parse_port(value.as_bytes()), None, "{value:?}");
        }
    }

    #[test]
    fn supported_version_lines_are_accepted() {
        for line in [
            "OpenSSL 3.5.0",
            "OpenSSL 3.5.0 8 Apr 2025",
            "OpenSSL 3.10.0",
            "OpenSSL 4.0.3 29 Sep 2026 (Library: OpenSSL 4.0.3 29 Sep 2026)",
            "OpenSSL 10.0.0",
        ] {
            assert_eq!(parse_version(line.as_bytes()), Some(line.as_bytes()));
            let terminated = format!("{line}\n");
            assert_eq!(parse_version(terminated.as_bytes()), Some(line.as_bytes()));
        }
    }

    #[test]
    fn unsupported_version_output_is_rejected() {
        for output in [
            "",
            "\n",
            "OpenSSL 3.4.9\n",
            "OpenSSL 3.0.13 30 Jan 2024\n",
            "OpenSSL 1.1.1w\n",
            "LibreSSL 3.9.2\n",
            "OpenSSL 3.5\n",
            "OpenSSL 3.5.\n",
            "OpenSSL 3.5.x\n",
            "OpenSSL 3.5.0-dev\n",
            "OpenSSL 3.5.0.1\n",
            "OpenSSL 3.5.0\nOpenSSL 3.5.0\n",
            "OpenSSL 3.5.0\n\n",
            "openssl 3.5.0\n",
            " OpenSSL 3.5.0\n",
            "OpenSSL  3.5.0\n",
        ] {
            assert_eq!(parse_version(output.as_bytes()), None, "{output:?}");
        }
    }

    const DNS: [&str; 6] = [
        "CONNECTION ESTABLISHED",
        "Protocol version: TLSv1.3",
        "Ciphersuite: TLS_AES_256_GCM_SHA384",
        "Verification: OK",
        "Verified peername: localhost",
        "Negotiated TLS1.3 group: X25519MLKEM768",
    ];

    fn lines(lines: &[&str]) -> Vec<u8> {
        let mut out = String::new();
        for line in lines {
            out.push_str(line);
            out.push('\n');
        }
        out.into_bytes()
    }

    /// `DNS` with the line starting with `prefix` replaced (or removed).
    fn with(prefix: &str, replacement: Option<&str>) -> Vec<u8> {
        let kept: Vec<&str> = DNS
            .iter()
            .filter_map(|line| {
                if line.starts_with(prefix) {
                    replacement
                } else {
                    Some(*line)
                }
            })
            .collect();
        lines(&kept)
    }

    fn reason(kind: Kind, stderr: &[u8]) -> String {
        parse_evidence(kind, stderr).expect_err("evidence must be rejected")
    }

    fn complete() -> Evidence<'static> {
        Evidence {
            cipher: b"TLS_AES_256_GCM_SHA384",
            peer_name: Some(b"localhost"),
            source: Source::NegotiatedGroup,
            group: b"X25519MLKEM768",
        }
    }

    #[test]
    fn complete_dns_evidence_is_parsed_and_other_lines_ignored() {
        let mut all = vec!["Connecting to 127.0.0.1", "Peer certificate: CN=localhost"];
        all.extend(DNS);
        all.extend(["Hash used: SHA256", "  Verification: failed", "DONE"]);
        assert_eq!(parse_evidence(Kind::Dns, &lines(&all)), Ok(complete()));
    }

    #[test]
    fn one_trailing_carriage_return_per_line_is_stripped() {
        let crlf = DNS.join("\r\n") + "\r\n";
        assert_eq!(parse_evidence(Kind::Dns, crlf.as_bytes()), Ok(complete()));
        let double = DNS.join("\r\r\n");
        assert_eq!(
            reason(Kind::Dns, double.as_bytes()),
            "missing connection confirmation"
        );
    }

    #[test]
    fn ipv4_temp_key_evidence_is_parsed() {
        let stderr = lines(&[
            "CONNECTION ESTABLISHED",
            "Protocol version: TLSv1.3",
            "Ciphersuite: TLS_CHACHA20_POLY1305_SHA256",
            "Verification: OK",
            "Peer Temp Key: X25519, 253 bits",
        ]);
        assert_eq!(
            parse_evidence(Kind::Ipv4, &stderr),
            Ok(Evidence {
                cipher: b"TLS_CHACHA20_POLY1305_SHA256",
                peer_name: None,
                source: Source::PeerTempKey,
                group: b"X25519, 253 bits",
            })
        );
    }

    #[test]
    fn duplicate_fields_are_rejected_in_table_order() {
        for (line, field) in [
            ("CONNECTION ESTABLISHED", "CONNECTION ESTABLISHED"),
            ("Protocol version: TLSv1.3", "Protocol version"),
            ("Ciphersuite: TLS_AES_128_GCM_SHA256", "Ciphersuite"),
            ("Verification: OK", "Verification"),
            ("Verified peername: localhost", "Verified peername"),
            (
                "Negotiated TLS1.3 group: X25519MLKEM768",
                "Negotiated TLS1.3 group",
            ),
        ] {
            let mut all = DNS.to_vec();
            all.push(line);
            assert_eq!(
                reason(Kind::Dns, &lines(&all)),
                format!("duplicate field '{field}'")
            );
        }
        let temp = "Peer Temp Key: X25519, 253 bits";
        let mut all = DNS.to_vec();
        all.extend([temp, temp]);
        assert_eq!(
            reason(Kind::Dns, &lines(&all)),
            "duplicate field 'Peer Temp Key'"
        );
        // Duplicates come first, and the earliest table entry wins.
        let stderr = lines(&["Verification: OK", "Verification: OK", temp, temp]);
        assert_eq!(reason(Kind::Dns, &stderr), "duplicate field 'Verification'");
    }

    #[test]
    fn missing_or_wrong_fields_give_their_reason() {
        for (prefix, replacement, expected) in [
            ("CONNECTION", None, "missing connection confirmation"),
            (
                "CONNECTION",
                Some("CONNECTION ESTABLISHED "),
                "missing connection confirmation",
            ),
            ("Protocol", None, "protocol is not TLS 1.3"),
            (
                "Protocol",
                Some("Protocol version: TLSv1.2"),
                "protocol is not TLS 1.3",
            ),
            (
                "Protocol",
                Some("Protocol version: TLSv1.3 "),
                "protocol is not TLS 1.3",
            ),
            ("Ciphersuite", None, "missing or malformed cipher suite"),
            (
                "Ciphersuite",
                Some("Ciphersuite: "),
                "missing or malformed cipher suite",
            ),
            (
                "Ciphersuite",
                Some("Ciphersuite: tls_aes"),
                "missing or malformed cipher suite",
            ),
            (
                "Ciphersuite",
                Some("Ciphersuite: TLS AES"),
                "missing or malformed cipher suite",
            ),
            ("Verification:", None, "peer verification not confirmed"),
            (
                "Verification:",
                Some("Verification: ok"),
                "peer verification not confirmed",
            ),
            (
                "Verification:",
                Some("Verification error: self-signed certificate"),
                "peer verification not confirmed",
            ),
            ("Verified", None, "verified peer name not reported"),
            (
                "Verified",
                Some("Verified peername: "),
                "verified peer name not reported",
            ),
            ("Negotiated", None, "missing negotiated group"),
            (
                "Negotiated",
                Some("Negotiated TLS1.3 group: "),
                "missing negotiated group",
            ),
            (
                "Negotiated",
                Some("Peer Temp Key: "),
                "missing negotiated group",
            ),
        ] {
            assert_eq!(
                reason(Kind::Dns, &with(prefix, replacement)),
                expected,
                "{prefix} -> {replacement:?}"
            );
        }
        assert_eq!(reason(Kind::Dns, b""), "missing connection confirmation");
    }

    #[test]
    fn cipher_suite_length_is_bounded_to_64() {
        let longest = format!("Ciphersuite: {}", "A".repeat(64));
        assert!(parse_evidence(Kind::Dns, &with("Ciphersuite", Some(&longest))).is_ok());
        let longer = format!("Ciphersuite: {}", "A".repeat(65));
        assert_eq!(
            reason(Kind::Dns, &with("Ciphersuite", Some(&longer))),
            "missing or malformed cipher suite"
        );
    }

    /// Amendment A1: a field line needs the colon and one space.
    #[test]
    fn a_line_without_the_space_is_not_a_field_line() {
        let mut all = DNS.to_vec();
        all.extend([
            "Negotiated TLS1.3 group:",
            "Negotiated TLS1.3 group:x25519",
            "Peer Temp Key:",
            "Verification:",
        ]);
        assert_eq!(parse_evidence(Kind::Dns, &lines(&all)), Ok(complete()));
        let only = with("Negotiated", Some("Negotiated TLS1.3 group:"));
        assert_eq!(reason(Kind::Dns, &only), "missing negotiated group");
        let empty = with("Negotiated", Some("Negotiated TLS1.3 group: "));
        assert_eq!(reason(Kind::Dns, &empty), "missing negotiated group");
        let peer = with("Verified", Some("Verified peername: "));
        assert_eq!(reason(Kind::Dns, &peer), "verified peer name not reported");
    }

    #[test]
    fn peer_name_is_unexpected_for_ipv4() {
        let expected = "unexpected verified peer name for an IPv4 target";
        assert_eq!(reason(Kind::Ipv4, &lines(&DNS)), expected);
        let empty = with("Verified", Some("Verified peername: "));
        assert_eq!(reason(Kind::Ipv4, &empty), expected);
    }

    #[test]
    fn both_group_fields_conflict() {
        for temp in ["Peer Temp Key: X25519, 253 bits", "Peer Temp Key: "] {
            let mut all = DNS.to_vec();
            all.push(temp);
            assert_eq!(reason(Kind::Dns, &lines(&all)), "conflicting group fields");
        }
    }

    use Source::{NegotiatedGroup, PeerTempKey};

    #[test]
    fn recognized_groups_match_the_specification_table() {
        let hybrid = "HYBRID_PQ_KEY_AGREEMENT";
        let classical = "CLASSICAL_KEY_AGREEMENT";
        let x25519 = ("X25519", "X25519");
        let p256 = ("ECDH over secp256r1", "ECDH");
        let p384 = ("ECDH over secp384r1", "ECDH");
        let kem768 = Some(("ML-KEM-768", "ML-KEM-768"));
        let kem1024 = Some(("ML-KEM-1024", "ML-KEM-1024"));
        #[rustfmt::skip]
        let table = [
            (NegotiatedGroup, "X25519MLKEM768", "X25519MLKEM768", "0x11EC", hybrid, x25519, kem768),
            (NegotiatedGroup, "SecP256r1MLKEM768", "SecP256r1MLKEM768", "0x11EB", hybrid, p256, kem768),
            (NegotiatedGroup, "SecP384r1MLKEM1024", "SecP384r1MLKEM1024", "0x11ED", hybrid, p384, kem1024),
            (PeerTempKey, "X25519, 253 bits", "x25519", "0x001D", classical, x25519, None),
            (PeerTempKey, "ECDH, prime256v1, 256 bits", "secp256r1", "0x0017", classical, p256, None),
            (PeerTempKey, "ECDH, secp384r1, 384 bits", "secp384r1", "0x0018", classical, p384, None),
        ];
        assert_eq!(GROUPS.len(), table.len());
        for (source, value, name, iana, classification, first, second) in table {
            let group = classify(source, value.as_bytes()).expect(value);
            assert_eq!(group.name, name);
            assert_eq!(group.iana, iana);
            assert_eq!(group.classification.label(), classification);
            assert_eq!(group.classical, first);
            assert_eq!(group.post_quantum, second);
        }
    }

    #[test]
    fn anything_else_is_unknown() {
        for value in [
            "MLKEM768",
            "MLKEM512",
            "MLKEM1024",
            "X25519Kyber768Draft00",
            "SecP256r1Kyber768Draft00",
            "x25519mlkem768",
            "X25519MLKEM768x",
            "xX25519MLKEM768",
            "X25519MLKEM768 ",
            "X25519MLKEM76",
            "X448MLKEM1024",
            "X448, 448 bits",
            "DH, 2048 bits",
            "ECDH, secp521r1, 521 bits",
            "x25519",
            "secp256r1",
            "X25519",
            "X25519, 253 bits ",
            "x25519, 253 bits",
            "FutureGroup",
            "",
        ] {
            for source in [NegotiatedGroup, PeerTempKey] {
                assert!(classify(source, value.as_bytes()).is_none(), "{value:?}");
            }
        }
    }

    #[test]
    fn a_value_only_matches_in_its_own_provider_field() {
        assert!(classify(PeerTempKey, b"X25519MLKEM768").is_none());
        assert!(classify(NegotiatedGroup, b"X25519, 253 bits").is_none());
    }

    #[test]
    fn component_registry_ids_resolve() {
        let mut ids = Vec::new();
        for group in &GROUPS {
            ids.push(group.classical.1);
            ids.extend(group.post_quantum.map(|component| component.1));
        }
        assert_eq!(ids.len(), 9);
        for id in ids {
            assert_eq!(registry::find(id).map(|entry| entry.id), Some(id), "{id}");
        }
    }
}
