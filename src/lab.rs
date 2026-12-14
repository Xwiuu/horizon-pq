//! `lab`: compares TLS 1.3 handshakes with two key agreement groups between a
//! local OpenSSL server and client on IPv4 loopback, through a relay that
//! applies one fixed stream scenario (spec HPQ-S05).

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::escape;
use crate::radar::{self, Failure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Baseline,
    Latency,
    Chunking,
    ByteBudget,
    Disconnect,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Compare(Scenario, u8),
}

const SCENARIOS: [Scenario; 5] = [
    Scenario::Baseline,
    Scenario::Latency,
    Scenario::Chunking,
    Scenario::ByteBudget,
    Scenario::Disconnect,
];

impl Scenario {
    pub fn name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Latency => "latency",
            Self::Chunking => "chunking",
            Self::ByteBudget => "byte-budget",
            Self::Disconnect => "disconnect",
        }
    }

    /// The rule as the report states it.
    fn description(self) -> &'static str {
        match self {
            Self::Baseline => "forward each relay read unchanged in one write",
            Self::Latency => "wait 50 ms before forwarding each relay read, in each direction",
            Self::Chunking => "forward each relay read in writes of at most 32 bytes",
            Self::ByteBudget => {
                "stop the connection when client-to-server forwarding would exceed 1024 bytes"
            }
            Self::Disconnect => {
                "stop the connection at the first server-to-client data, forwarding none of it"
            }
        }
    }
}

const NOTES: &str = "\
Measurement notes:
  - Duration: from the relay accepting the client connection until both directions ended; includes TCP connect, TLS handshake, certificate verification, injected delays and close; not handshake latency alone.
  - Forwarded bytes: TCP payload bytes written by the relay; not key sizes, TLS record sizes or IP packet sizes.
  - Relay writes are write calls; TCP may merge or split them, so they are not packets or IP fragments.
  - Loopback on one host with a small sample: no network latency, statistical significance or production compatibility is implied.
";

/// Limit on one `lab compare`, from its start.
const OVERALL_DEADLINE: Duration = Duration::from_secs(120);
const OVERALL_EXCEEDED: &str = "laboratory deadline of 120 seconds exceeded";
/// Limit on one attempt, and within it on server readiness.
const ATTEMPT_DEADLINE: Duration = Duration::from_secs(15);
const READY_DEADLINE: Duration = Duration::from_secs(5);
/// Limit on a certificate command and on the client.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

/// Relay buffer, one per direction.
const BUFFER: usize = 16_384;
/// Delay of the latency scenario before each forwarded read.
const LATENCY: Duration = Duration::from_millis(50);
/// Largest write of the chunking scenario.
const CHUNK: usize = 32;
/// Client-to-server bytes allowed by the byte-budget scenario.
const BYTE_BUDGET: usize = 1024;
/// Hard limit on forwarded bytes per direction.
const RELAY_LIMIT: usize = 65_536;
/// Limit on connecting to the laboratory server.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a relay read blocks before the deadline is checked again.
const READ_TIMEOUT: Duration = Duration::from_millis(50);
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// How often the relay listener is checked for its client.
const POLL: Duration = Duration::from_millis(10);

/// Largest accepted `--runs` value.
const MAX_RUNS: u8 = 20;

/// 1 or 2 ASCII digits without a leading zero, from 1 to `MAX_RUNS`.
fn parse_runs(value: &[u8]) -> Option<u8> {
    // The port rule is the same digit rule over a wider range.
    let number = radar::parse_port(value).filter(|_| value.len() <= 2)?;
    u8::try_from(number).ok().filter(|runs| *runs <= MAX_RUNS)
}

/// Parses the arguments after `lab`; `Err` holds the first line of the usage
/// error.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let rejected = |what: &str, arg: &OsString| format!("{what} '{}'", escape(arg.as_bytes()));
    let Some((command, options)) = args.split_first() else {
        return Err("error: missing lab command".to_owned());
    };
    match command.as_bytes() {
        b"--help" => {
            return match options.first() {
                Some(extra) => Err(rejected("error: unexpected argument", extra)),
                None => Ok(Command::Help),
            };
        }
        b"compare" => {}
        _ => return Err(rejected("error: unrecognized lab command", command)),
    }

    let mut scenario: Option<Scenario> = None;
    let mut runs: Option<u8> = None;
    let mut tokens = options.iter();
    while let Some(token) = tokens.next() {
        let (name, seen) = match token.as_bytes() {
            b"--scenario" => ("--scenario", scenario.is_some()),
            b"--runs" => ("--runs", runs.is_some()),
            other if other.starts_with(b"-") => {
                return Err(rejected("error: unrecognized option", token));
            }
            _ => return Err(rejected("error: unexpected argument", token)),
        };
        if seen {
            return Err(format!("error: duplicate option '{name}'"));
        }
        let Some(value) = tokens.next() else {
            return Err(format!("error: missing value for '{name}'"));
        };
        let invalid = |expected: &str| {
            format!(
                "error: invalid value '{}' for '{name}': expected {expected}",
                escape(value.as_bytes())
            )
        };
        if name == "--scenario" {
            scenario = Some(
                SCENARIOS
                    .into_iter()
                    .find(|scenario| scenario.name().as_bytes() == value.as_bytes())
                    .ok_or_else(|| {
                        invalid("baseline, latency, chunking, byte-budget or disconnect")
                    })?,
            );
        } else {
            runs = Some(
                parse_runs(value.as_bytes()).ok_or_else(|| invalid("an integer from 1 to 20"))?,
            );
        }
    }
    let scenario =
        scenario.ok_or_else(|| "error: missing required option '--scenario'".to_owned())?;
    let runs = runs.ok_or_else(|| "error: missing required option '--runs'".to_owned())?;
    Ok(Command::Compare(scenario, runs))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

/// What the relay does with the bytes of one successful read.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    /// Wait, then write in pieces of at most `chunk` bytes.
    Forward { delay: Duration, chunk: usize },
    /// Forward nothing and end the connection, for this reason.
    Inject(&'static str),
}

/// The scenario applied to `length` bytes read after `forwarded` bytes were
/// already forwarded in `direction`.
fn rule(scenario: Scenario, direction: Direction, forwarded: usize, length: usize) -> Action {
    let forward = |delay, chunk| Action::Forward { delay, chunk };
    match (scenario, direction) {
        (Scenario::ByteBudget, Direction::ClientToServer) if forwarded + length > BYTE_BUDGET => {
            Action::Inject("byte budget of 1024 bytes client to server exceeded")
        }
        (Scenario::Disconnect, Direction::ServerToClient) => {
            Action::Inject("disconnected at the first server data")
        }
        (Scenario::Latency, _) => forward(LATENCY, BUFFER),
        (Scenario::Chunking, _) => forward(Duration::ZERO, CHUNK),
        _ => forward(Duration::ZERO, BUFFER),
    }
}

/// Minimum, median (rounded down) and maximum; `None` without values.
fn spread(values: &[u128]) -> Option<(u128, u128, u128)> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let (min, max) = (*sorted.first()?, *sorted.last()?);
    let upper = sorted[sorted.len() / 2];
    let lower = sorted[(sorted.len() - 1) / 2];
    Some((min, lower + (upper - lower) / 2, max))
}

/// The port of the server's `ACCEPT 127.0.0.1:<port>` line. Other lines
/// before it are skipped; any other `ACCEPT` line, the end of the output or
/// `OUTPUT_LIMIT` bytes without one means there is no port.
fn accept_port(output: impl Read) -> Option<u16> {
    let mut output = BufReader::new(output.take(radar::OUTPUT_LIMIT as u64));
    let mut line = Vec::new();
    loop {
        line.clear();
        output.read_until(b'\n', &mut line).ok()?;
        // Without a newline the output ended, possibly inside the port.
        let complete = line.strip_suffix(b"\n")?;
        if complete.starts_with(b"ACCEPT") {
            return radar::parse_port(complete.strip_prefix(b"ACCEPT 127.0.0.1:")?);
        }
    }
}

/// One of the two compared key agreement groups.
struct Compared {
    name: &'static str,
    kind: &'static str,
    iana: &'static str,
}

/// In attempt order.
const COMPARED: [Compared; 2] = [
    Compared {
        name: "x25519",
        kind: "classical",
        iana: "0x001D",
    },
    Compared {
        name: "X25519MLKEM768",
        kind: "hybrid",
        iana: "0x11EC",
    },
];

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Verified,
    Injected(&'static str),
    VerificationFailed(String),
    ClientCertificate,
    /// Provider exit status; `None` when terminated by a signal.
    HandshakeFailed(Option<i32>),
    IncompleteEvidence(String),
    /// The negotiated group, ready for display.
    GroupMismatch(String),
}

/// The outcome of an attempt whose laboratory worked, in frozen precedence.
fn outcome(
    requested: &str,
    injected: Option<&'static str>,
    code: Option<i32>,
    stderr: &[u8],
) -> Outcome {
    if let Some(reason) = injected {
        return Outcome::Injected(reason);
    }
    if code != Some(0) {
        if let Some((number, text)) = radar::verify_error(stderr) {
            return Outcome::VerificationFailed(format!(
                "provider verify code {}: {}",
                escape(number),
                escape(text)
            ));
        }
        if radar::requests_client_certificate(stderr) {
            return Outcome::ClientCertificate;
        }
        return Outcome::HandshakeFailed(code);
    }
    if radar::requests_client_certificate(stderr) {
        return Outcome::ClientCertificate;
    }
    let evidence = match radar::parse_evidence(radar::Kind::Ipv4, stderr) {
        Ok(evidence) => evidence,
        Err(reason) => return Outcome::IncompleteEvidence(reason),
    };
    match radar::classify(evidence.source, evidence.group) {
        Some(group) if group.name == requested => Outcome::Verified,
        Some(group) => Outcome::GroupMismatch(group.name.to_owned()),
        None => Outcome::GroupMismatch(escape(evidence.group)),
    }
}

/// Bytes written to a destination and the write calls that wrote them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Traffic {
    bytes: usize,
    writes: usize,
}

/// What the relay observed on one connection.
#[derive(Debug)]
struct Relayed {
    client_to_server: Traffic,
    server_to_client: Traffic,
    injected: Option<&'static str>,
    /// From accepting the client until both directions ended.
    duration: Duration,
}

#[derive(Debug, PartialEq, Eq)]
enum RelayFailure {
    NoClient,
    Upstream,
    Limit,
    Deadline,
}

/// The relay listener: IPv4 loopback only, on a port the kernel chooses.
fn bind_relay() -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
}

/// Why a direction ended the whole connection.
enum Abort {
    Injected(&'static str),
    Limit,
    Deadline,
}

/// What both forwarding loops of one connection share.
struct Connection<'a> {
    client: TcpStream,
    server: TcpStream,
    scenario: Scenario,
    deadline: Instant,
    stop: &'a AtomicBool,
}

impl Connection<'_> {
    /// Forwards one direction until its stream ends or the connection is
    /// aborted; an abort shuts both sockets down.
    fn forward(&self, direction: Direction) -> (Traffic, Option<Abort>) {
        let (source, destination) = match direction {
            Direction::ClientToServer => (&self.client, &self.server),
            Direction::ServerToClient => (&self.server, &self.client),
        };
        let mut traffic = Traffic::default();
        let abort = self.pump(source, destination, direction, &mut traffic);
        if abort.is_some() {
            // Fails only for a socket that is already disconnected.
            let _ = self.client.shutdown(Shutdown::Both);
            let _ = self.server.shutdown(Shutdown::Both);
        }
        (traffic, abort)
    }

    /// Moves bytes as the scenario says, without looking at them.
    fn pump(
        &self,
        mut source: &TcpStream,
        mut destination: &TcpStream,
        direction: Direction,
        traffic: &mut Traffic,
    ) -> Option<Abort> {
        let mut buffer = [0_u8; BUFFER];
        loop {
            if self.stop.load(Ordering::SeqCst) || Instant::now() >= self.deadline {
                return Some(Abort::Deadline);
            }
            let length = match source.read(&mut buffer) {
                Ok(0) => {
                    // Fails only if the destination is already disconnected.
                    let _ = destination.shutdown(Shutdown::Write);
                    return None;
                }
                Ok(length) => length,
                Err(error) if retry(&error) => continue,
                Err(_) => return None,
            };
            let (delay, chunk) = match rule(self.scenario, direction, traffic.bytes, length) {
                Action::Forward { delay, chunk } => (delay, chunk),
                Action::Inject(reason) => return Some(Abort::Injected(reason)),
            };
            if traffic.bytes + length > RELAY_LIMIT {
                return Some(Abort::Limit);
            }
            thread::sleep(delay);
            for piece in buffer[..length].chunks(chunk) {
                let mut unwritten = piece;
                while !unwritten.is_empty() {
                    match destination.write(unwritten) {
                        Ok(0) => return None,
                        Ok(written) => {
                            traffic.bytes += written;
                            traffic.writes += 1;
                            unwritten = &unwritten[written..];
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => {}
                        // Including a write that timed out.
                        Err(_) => return None,
                    }
                }
            }
        }
    }
}

/// A read that only timed out or was interrupted.
fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

fn configure(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))
}

/// One connection from `listener`, polled until `deadline` or `stop`.
fn accept_one(listener: &TcpListener, deadline: Instant, stop: &AtomicBool) -> Option<TcpStream> {
    listener.set_nonblocking(true).ok()?;
    loop {
        match listener.accept() {
            Ok((client, _)) => return Some(client),
            Err(error) if retry(&error) => {}
            Err(_) => return None,
        }
        if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return None;
        }
        thread::sleep(POLL);
    }
}

/// Accepts one client on `listener`, never a second, and forwards the
/// byte stream to and from `server` under `scenario` until both directions
/// end, `stop` is set or `deadline` passes.
fn relay(
    listener: &TcpListener,
    server: SocketAddr,
    scenario: Scenario,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<Relayed, RelayFailure> {
    let client = accept_one(listener, deadline, stop).ok_or(RelayFailure::NoClient)?;
    let accepted = Instant::now();
    let timeout = CONNECT_TIMEOUT
        .min(deadline.saturating_duration_since(accepted))
        .max(Duration::from_millis(1));
    let server =
        TcpStream::connect_timeout(&server, timeout).map_err(|_| RelayFailure::Upstream)?;
    configure(&client)
        .and_then(|()| configure(&server))
        .map_err(|_| RelayFailure::Upstream)?;
    let connection = Connection {
        client,
        server,
        scenario,
        deadline,
        stop,
    };
    let (up, down) = thread::scope(|scope| {
        let up = scope.spawn(|| connection.forward(Direction::ClientToServer));
        let down = connection.forward(Direction::ServerToClient);
        // A forwarding loop has no panicking operation.
        (up.join().expect("relay thread panicked"), down)
    });
    let duration = accepted.elapsed();
    let mut injected = None;
    for abort in [up.1, down.1].into_iter().flatten() {
        match abort {
            Abort::Injected(reason) => injected = Some(reason),
            Abort::Limit => return Err(RelayFailure::Limit),
            Abort::Deadline => return Err(RelayFailure::Deadline),
        }
    }
    Ok(Relayed {
        client_to_server: up.0,
        server_to_client: down.0,
        injected,
        duration,
    })
}

/// One finished attempt as reported.
struct Attempt {
    outcome: Outcome,
    duration_us: u128,
    client_to_server: Traffic,
    server_to_client: Traffic,
}

/// Attempts per group, indexed like `COMPARED`, each in run order.
type Results = [Vec<Attempt>; 2];

/// Attempts that are neither verified nor ended by the scenario.
fn unexpected(results: &Results) -> usize {
    results
        .iter()
        .flatten()
        .filter(|attempt| !matches!(attempt.outcome, Outcome::Verified | Outcome::Injected(_)))
        .count()
}

fn render(
    scenario: Scenario,
    runs: u8,
    version: &[u8],
    results: &Results,
    duration_ms: u128,
) -> String {
    let mut out = format!(
        "HORIZON-PQ lab compare\n\
         Mode: local laboratory on IPv4 loopback (127.0.0.1 only), sequential attempts, no retries\n\
         \n\
         Scenario: {}\n\
         Scenario rule: {}\n\
         Runs per group: {runs}\n\
         Attempt order: per run, x25519 then X25519MLKEM768\n\
         Provider: {}\n\
         Server and client: OpenSSL s_server and s_client, new processes for every attempt\n\
         TLS: version 1.3 only; one group configured on both sides; session tickets and session cache disabled; no client certificate\n\
         Trust: ephemeral laboratory CA created for this command and deleted afterwards\n\
         Peer verification: certificate chain and IPv4 address 127.0.0.1\n\
         \n",
        scenario.name(),
        scenario.description(),
        escape(version),
    );
    for (group, attempts) in COMPARED.iter().zip(results) {
        render_group(&mut out, group, attempts);
    }
    let _ = writeln!(
        out,
        "\nExperiment duration: {duration_ms} ms (whole command, including certificate generation and process startup)"
    );
    out.push('\n');
    out.push_str(NOTES);
    out
}

fn render_group(out: &mut String, group: &Compared, attempts: &[Attempt]) {
    let count = |wanted: fn(&Outcome) -> bool| {
        attempts
            .iter()
            .filter(|attempt| wanted(&attempt.outcome))
            .count()
    };
    let verified = count(|outcome| *outcome == Outcome::Verified);
    let injected = count(|outcome| matches!(outcome, Outcome::Injected(_)));
    let _ = writeln!(
        out,
        "Group {} ({}, IANA {})",
        group.name, group.kind, group.iana
    );
    let _ = writeln!(out, "  Attempts: {}", attempts.len());
    let _ = writeln!(out, "  Verified: {verified}");
    let _ = writeln!(out, "  Ended by injected condition: {injected}");
    let _ = writeln!(
        out,
        "  Unexpected outcomes: {}",
        attempts.len() - verified - injected
    );
    for (index, attempt) in attempts.iter().enumerate() {
        let (label, detail) = match &attempt.outcome {
            Outcome::Verified => ("VERIFIED", None),
            Outcome::Injected(reason) => ("INJECTED_TERMINATION", Some((*reason).to_owned())),
            Outcome::VerificationFailed(detail) => ("VERIFICATION_FAILED", Some(detail.clone())),
            Outcome::ClientCertificate => ("CLIENT_CERTIFICATE_REQUESTED", None),
            Outcome::HandshakeFailed(code) => (
                "HANDSHAKE_FAILED",
                Some(code.map_or_else(
                    || "provider terminated by signal".to_owned(),
                    |code| format!("provider exit status {code}"),
                )),
            ),
            Outcome::IncompleteEvidence(reason) => ("INCOMPLETE_EVIDENCE", Some(reason.clone())),
            Outcome::GroupMismatch(_) => ("GROUP_MISMATCH", None),
        };
        let detail = detail.map_or_else(String::new, |detail| format!(" ({detail})"));
        let negotiated = match &attempt.outcome {
            Outcome::Verified => group.name,
            Outcome::GroupMismatch(other) => other,
            _ => "none",
        };
        let injected = match attempt.outcome {
            Outcome::Injected(_) => "yes",
            _ => "no",
        };
        let (up, down) = (attempt.client_to_server, attempt.server_to_client);
        let _ = writeln!(
            out,
            "  Attempt {}: {label}{detail}; negotiated {negotiated}; duration {} us; \
             forwarded client->server {} B, server->client {} B; relay writes {}/{}; \
             injected termination: {injected}",
            index + 1,
            attempt.duration_us,
            up.bytes,
            down.bytes,
            up.writes,
            down.writes,
        );
    }
    let aggregate = |value: fn(&Attempt) -> u128| {
        let values: Vec<u128> = attempts
            .iter()
            .filter(|attempt| attempt.outcome == Outcome::Verified)
            .map(value)
            .collect();
        spread(&values).map(|(min, median, max)| format!("min {min} median {median} max {max}"))
    };
    // `usize` always fits in `u128`.
    let aggregates = (
        aggregate(|attempt| attempt.duration_us),
        aggregate(|attempt| attempt.client_to_server.bytes as u128),
        aggregate(|attempt| attempt.server_to_client.bytes as u128),
    );
    let _ = match aggregates {
        (Some(duration), Some(up), Some(down)) => writeln!(
            out,
            "  Verified attempts (n={verified}): duration us {duration}; \
             client->server B {up}; server->client B {down}"
        ),
        _ => writeln!(out, "  Verified attempts (n=0): no aggregates"),
    };
}

/// A laboratory that ran to the end: its report and how many attempts were
/// neither verified nor ended by the scenario.
pub struct Comparison {
    pub report: String,
    pub unexpected: usize,
}

/// A private directory for the laboratory certificates, removed on drop.
struct LabDirectory(PathBuf);

impl LabDirectory {
    /// The first `horizon-pq-lab-<pid>-<k>` below `base` that does not exist.
    /// A relative `base` is refused: nothing is created in the working
    /// directory.
    fn create(base: &Path) -> Option<Self> {
        if !base.is_absolute() {
            return None;
        }
        (0..100)
            .map(|k| base.join(format!("horizon-pq-lab-{}-{k}", process::id())))
            // Not recursive: fails for anything already there, links included.
            .find(|path| DirBuilder::new().mode(0o700).create(path).is_ok())
            .map(Self)
    }

    fn file(&self, name: &str) -> OsString {
        self.0.join(name).into_os_string()
    }
}

impl Drop for LabDirectory {
    fn drop(&mut self) {
        // Nothing useful can be done about a failure while returning.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn arguments<const N: usize>(args: [&str; N]) -> Vec<OsString> {
    args.map(OsString::from).to_vec()
}

/// A CA and a server certificate for 127.0.0.1 in `directory`; `None` if the
/// provider did not produce them.
fn create_certificates(provider: &Path, directory: &LabDirectory, overall: Instant) -> Option<()> {
    let run = |args: Vec<OsString>| {
        let limit = STEP_DEADLINE.min(overall.saturating_duration_since(Instant::now()));
        radar::run_bounded(provider, &args, limit)
            .ok()
            .filter(|finished| finished.status.success())
            .map(drop)
    };
    let file = |name| directory.file(name);

    let mut ca = arguments(["req", "-x509", "-newkey", "ec"]);
    ca.extend(arguments(["-pkeyopt", "ec_paramgen_curve:P-256", "-noenc"]));
    ca.extend(["-keyout".into(), file("ca.key")]);
    ca.extend(["-out".into(), file("ca.pem")]);
    ca.extend(arguments([
        "-days",
        "1",
        "-subj",
        "/CN=HORIZON-PQ laboratory CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
    ]));
    run(ca)?;

    let mut request = arguments(["req", "-newkey", "ec"]);
    request.extend(arguments(["-pkeyopt", "ec_paramgen_curve:P-256", "-noenc"]));
    request.extend(["-keyout".into(), file("server.key")]);
    request.extend(["-out".into(), file("server.csr")]);
    request.extend(arguments([
        "-subj",
        "/CN=HORIZON-PQ laboratory server",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
        "-addext",
        "extendedKeyUsage=serverAuth",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
    ]));
    run(request)?;

    let mut sign = arguments(["x509", "-req"]);
    sign.extend(["-in".into(), file("server.csr")]);
    sign.extend(["-CA".into(), file("ca.pem")]);
    sign.extend(["-CAkey".into(), file("ca.key")]);
    sign.extend(arguments(["-set_serial", "1", "-days", "1"]));
    sign.extend(arguments(["-copy_extensions", "copyall"]));
    sign.extend(["-out".into(), file("server.pem")]);
    run(sign)?;

    // The CA key is never needed again.
    fs::remove_file(file("ca.key")).ok()?;
    fs::remove_file(file("server.csr")).ok()
}

/// A listening `s_server` for one connection, killed and reaped on drop.
struct Server {
    child: Child,
    /// Held open because `s_server` exits at the end of its input.
    stdin: Option<ChildStdin>,
    reader: Option<JoinHandle<()>>,
}

impl Server {
    /// The server and the port it announced before `deadline`.
    fn start(
        provider: &Path,
        directory: &LabDirectory,
        group: &str,
        deadline: Instant,
    ) -> Option<(Self, u16)> {
        let mut args = arguments(["s_server", "-accept", "127.0.0.1:0", "-naccept", "1"]);
        args.extend(["-cert".into(), directory.file("server.pem")]);
        args.extend(["-key".into(), directory.file("server.key")]);
        args.extend(arguments(["-tls1_3", "-groups", group]));
        args.extend(arguments(["-num_tickets", "0", "-no_cache"]));
        let mut child = process::Command::new(provider)
            .args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let (sender, receiver) = mpsc::channel();
        let reader = thread::spawn(move || {
            let Some(mut stdout) = stdout else {
                return;
            };
            // The receiver is gone only after readiness timed out.
            let _ = sender.send(accept_port(&mut stdout));
            // Keeps the server from blocking; a read error ends it too.
            let _ = io::copy(&mut stdout, &mut io::sink());
        });
        let server = Self {
            child,
            stdin,
            reader: Some(reader),
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        let port = receiver.recv_timeout(wait).ok()??;
        Some((server, port))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Both fail only if the child has already been reaped.
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.stdin.take());
        if let Some(reader) = self.reader.take() {
            // The reader has no panicking operation.
            let _ = reader.join();
        }
    }
}

/// Relays on a second thread while `client` runs; a failed client stops the
/// relay. Returns when both have finished.
///
/// The listener is closed only after `client` has returned: closing it
/// earlier would reset a client queued behind another peer's connection, and
/// that reset cannot be told apart from the scenario ending the connection.
fn relay_while<T, E>(
    listener: TcpListener,
    server: SocketAddr,
    scenario: Scenario,
    deadline: Instant,
    client: impl FnOnce() -> Result<T, E>,
) -> (Result<T, E>, Result<Relayed, RelayFailure>) {
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let relaying = scope.spawn(|| relay(&listener, server, scenario, deadline, &stop));
        let finished = client();
        if finished.is_err() {
            stop.store(true, Ordering::SeqCst);
        }
        // The relay has no panicking operation.
        (finished, relaying.join().expect("relay thread panicked"))
    })
}

/// One server, relay and client; `Err` is why the laboratory failed. No
/// process or thread outlives the call.
fn attempt(
    provider: &Path,
    directory: &LabDirectory,
    group: &str,
    scenario: Scenario,
    overall: Instant,
) -> Result<Attempt, String> {
    let start = Instant::now();
    let deadline = overall.min(start + ATTEMPT_DEADLINE);
    let (_server, port) = Server::start(
        provider,
        directory,
        group,
        deadline.min(start + READY_DEADLINE),
    )
    .ok_or("laboratory server did not start")?;
    let listener = bind_relay().map_err(|_| "cannot open the relay listener")?;
    let address = listener
        .local_addr()
        .map_err(|_| "cannot open the relay listener")?;

    let mut args = arguments(["s_client", "-connect", &address.to_string(), "-4"]);
    args.extend(arguments(["-noservername", "-verify_ip", "127.0.0.1"]));
    args.extend(arguments(["-verify_return_error", "-tls1_3"]));
    args.extend(arguments(["-groups", group, "-brief"]));
    args.extend(["-CAfile".into(), directory.file("ca.pem")]);
    args.extend(arguments(["-no-CApath", "-no-CAstore"]));

    let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let (client, relayed) = relay_while(listener, upstream, scenario, deadline, || {
        let limit = STEP_DEADLINE.min(deadline.saturating_duration_since(Instant::now()));
        radar::run_bounded(provider, &args, limit)
    });
    let client = client.map_err(|failure| match failure {
        Failure::Spawn => format!(
            "cannot run TLS client '{}'",
            escape(provider.as_os_str().as_bytes())
        ),
        Failure::Deadline => {
            "TLS client did not finish within its deadline and was terminated".to_owned()
        }
        Failure::OutputLimit => format!(
            "TLS client output exceeded {} bytes and was terminated",
            radar::OUTPUT_LIMIT
        ),
    })?;
    conclude(group, client.status.code(), &client.stderr, relayed)
}

/// Whether the client reported that its TCP connection was not established.
fn connect_failed(stderr: &[u8]) -> bool {
    stderr.split(|byte| *byte == b'\n').any(|line| {
        line.strip_prefix(b"connect:errno=").is_some_and(|number| {
            (1..=4).contains(&number.len()) && number.iter().all(u8::is_ascii_digit)
        })
    })
}

/// The attempt from what a client that finished within its bounds and the
/// relay saw; `Err` is why the laboratory failed.
fn conclude(
    group: &str,
    code: Option<i32>,
    stderr: &[u8],
    relayed: Result<Relayed, RelayFailure>,
) -> Result<Attempt, String> {
    // Whatever the relay saw then, it was not this client's connection.
    if connect_failed(stderr) {
        return Err("TLS client could not connect to the relay".to_owned());
    }
    let relayed = relayed.map_err(|failure| match failure {
        RelayFailure::NoClient => {
            "relay received no client connection before the attempt deadline".to_owned()
        }
        RelayFailure::Upstream => "relay cannot connect to the laboratory server".to_owned(),
        RelayFailure::Limit => {
            format!("relay forwarding limit of {RELAY_LIMIT} bytes exceeded")
        }
        RelayFailure::Deadline => {
            "laboratory connection did not finish within the attempt deadline".to_owned()
        }
    })?;
    Ok(Attempt {
        outcome: outcome(group, relayed.injected, code, stderr),
        duration_us: relayed.duration.as_micros(),
        client_to_server: relayed.client_to_server,
        server_to_client: relayed.server_to_client,
    })
}

/// Runs the experiment with the `openssl` found in `search`, within `budget`.
/// `Err` is the diagnostic without the `error: ` prefix.
fn compare_within(
    search: &OsStr,
    scenario: Scenario,
    runs: u8,
    budget: Duration,
) -> Result<Comparison, String> {
    let start = Instant::now();
    let overall = start + budget;
    let in_time = || {
        if Instant::now() < overall {
            Ok(())
        } else {
            Err(OVERALL_EXCEEDED.to_owned())
        }
    };
    // An expired budget explains whatever failed after it.
    let failed = |reason: String| in_time().err().unwrap_or(reason);

    let provider = radar::resolve_provider(search)
        .ok_or("TLS provider not found: no 'openssl' executable on PATH")?;
    in_time()?;
    // The first step: its own 10 second limit is within the budget.
    let version = radar::invoke(&provider, &["version".into()]).map_err(failed)?;
    let line = radar::parse_version(&version.stdout)
        .filter(|_| version.status.success())
        .ok_or("unsupported TLS provider: OpenSSL 3.5.0 or later is required")?;

    in_time()?;
    let directory = LabDirectory::create(&env::temp_dir())
        .ok_or_else(|| failed("cannot create laboratory directory".to_owned()))?;
    create_certificates(&provider, &directory, overall)
        .ok_or_else(|| failed("cannot create laboratory certificates".to_owned()))?;

    let mut results = Results::default();
    for run in 1..=runs {
        for (group, attempts) in COMPARED.iter().zip(&mut results) {
            in_time()?;
            let finished = attempt(&provider, &directory, group.name, scenario, overall).map_err(
                |reason| {
                    failed(format!(
                        "laboratory failure in {} attempt {run}: {reason}",
                        group.name
                    ))
                },
            )?;
            attempts.push(finished);
        }
    }
    let duration_ms = start.elapsed().as_millis();
    Ok(Comparison {
        report: render(scenario, runs, line, &results, duration_ms),
        unexpected: unexpected(&results),
    })
}

pub fn compare(scenario: Scenario, runs: u8) -> Result<Comparison, String> {
    let search = env::var_os("PATH").unwrap_or_default();
    compare_within(&search, scenario, runs, OVERALL_DEADLINE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn args(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn compare(options: &[&str]) -> Result<Command, String> {
        parse(&args(&[&["compare"], options].concat()))
    }

    #[track_caller]
    fn rejected(tokens: &[&str], message: &str) {
        assert_eq!(parse(&args(tokens)), Err(message.to_owned()), "{tokens:?}");
    }

    #[test]
    fn every_scenario_name_and_option_order_is_accepted() {
        use Scenario::*;
        for (name, scenario) in [
            ("baseline", Baseline),
            ("latency", Latency),
            ("chunking", Chunking),
            ("byte-budget", ByteBudget),
            ("disconnect", Disconnect),
        ] {
            let expected = Ok(Command::Compare(scenario, 3));
            assert_eq!(compare(&["--scenario", name, "--runs", "3"]), expected);
            assert_eq!(compare(&["--runs", "3", "--scenario", name]), expected);
        }
        assert_eq!(parse(&args(&["--help"])), Ok(Command::Help));
    }

    #[test]
    fn run_bounds_are_one_to_twenty_without_leading_zero_or_sign() {
        for (value, runs) in [("1", 1), ("9", 9), ("10", 10), ("20", 20)] {
            assert_eq!(
                compare(&["--scenario", "baseline", "--runs", value]),
                Ok(Command::Compare(Scenario::Baseline, runs))
            );
        }
        for value in [
            "0", "21", "99", "100", "01", "+1", "-1", " 1", "1 ", "", "x",
        ] {
            rejected(
                &["compare", "--runs", value],
                &format!(
                    "error: invalid value '{value}' for '--runs': expected an integer from 1 to 20"
                ),
            );
        }
    }

    #[test]
    fn scenario_names_are_exact() {
        for value in ["Baseline", "LATENCY", "byte_budget", "loss", ""] {
            rejected(
                &["compare", "--scenario", value],
                &format!(
                    "error: invalid value '{value}' for '--scenario': expected baseline, latency, chunking, byte-budget or disconnect"
                ),
            );
        }
    }

    #[test]
    fn command_and_option_errors_first_failure_wins() {
        rejected(&[], "error: missing lab command");
        rejected(&["--help", "x"], "error: unexpected argument 'x'");
        rejected(&["--help", "--help"], "error: unexpected argument '--help'");
        for command in ["run", "Compare", "-h", ""] {
            rejected(
                &[command],
                &format!("error: unrecognized lab command '{command}'"),
            );
        }
        rejected(
            &["compare", "--port", "1"],
            "error: unrecognized option '--port'",
        );
        rejected(
            &["compare", "--runs=1"],
            "error: unrecognized option '--runs=1'",
        );
        rejected(
            &["compare", "127.0.0.1"],
            "error: unexpected argument '127.0.0.1'",
        );
        rejected(
            &["compare", "--scenario", "latency", "--scenario", "latency"],
            "error: duplicate option '--scenario'",
        );
        rejected(
            &["compare", "--runs", "1", "--runs"],
            "error: duplicate option '--runs'",
        );
        rejected(
            &["compare", "--scenario"],
            "error: missing value for '--scenario'",
        );
        rejected(&["compare", "--runs"], "error: missing value for '--runs'");
        rejected(&["compare"], "error: missing required option '--scenario'");
        rejected(
            &["compare", "--runs", "1"],
            "error: missing required option '--scenario'",
        );
        rejected(
            &["compare", "--scenario", "baseline"],
            "error: missing required option '--runs'",
        );
        // A value is validated before later tokens are looked at.
        rejected(
            &["compare", "--runs", "0", "--bogus"],
            "error: invalid value '0' for '--runs': expected an integer from 1 to 20",
        );
    }

    #[test]
    fn echoed_tokens_are_escaped() {
        rejected(
            &["\u{1b}[2J"],
            "error: unrecognized lab command '\\u{1b}[2J'",
        );
        let raw = OsString::from_vec(vec![0xff]);
        assert_eq!(
            parse(&["compare".into(), "--scenario".into(), raw]),
            Err("error: invalid value '\\xff' for '--scenario': expected baseline, latency, chunking, byte-budget or disconnect".to_owned())
        );
    }

    const BOTH: [Direction; 2] = [Direction::ClientToServer, Direction::ServerToClient];

    fn forward(delay_ms: u64, chunk: usize) -> Action {
        Action::Forward {
            delay: Duration::from_millis(delay_ms),
            chunk,
        }
    }

    #[test]
    fn baseline_latency_and_chunking_rules_apply_to_both_directions() {
        for direction in BOTH {
            for (scenario, expected) in [
                (Scenario::Baseline, forward(0, 16_384)),
                (Scenario::Latency, forward(50, 16_384)),
                (Scenario::Chunking, forward(0, 32)),
            ] {
                assert_eq!(rule(scenario, direction, 5000, 16_384), expected);
            }
        }
    }

    #[test]
    fn chunking_splits_a_read_into_pieces_of_at_most_32_bytes() {
        let Action::Forward { chunk, .. } = rule(Scenario::Chunking, BOTH[0], 0, 70) else {
            panic!("chunking never injects");
        };
        let sizes: Vec<usize> = [0_u8; 70].chunks(chunk).map(<[u8]>::len).collect();
        assert_eq!(sizes, [32, 32, 6]);
    }

    #[test]
    fn byte_budget_allows_exactly_1024_bytes_client_to_server() {
        let budget =
            |direction, forwarded, length| rule(Scenario::ByteBudget, direction, forwarded, length);
        let injected = Action::Inject("byte budget of 1024 bytes client to server exceeded");
        use Direction::{ClientToServer as C2s, ServerToClient as S2c};
        assert_eq!(budget(C2s, 0, 1024), forward(0, 16_384));
        assert_eq!(budget(C2s, 1000, 24), forward(0, 16_384));
        assert_eq!(budget(C2s, 0, 1025), injected);
        assert_eq!(budget(C2s, 1024, 1), injected);
        assert_eq!(budget(S2c, 4000, 16_384), forward(0, 16_384));
    }

    #[test]
    fn disconnect_injects_on_server_data_only() {
        let disconnect = |direction| rule(Scenario::Disconnect, direction, 0, 1);
        assert_eq!(
            disconnect(Direction::ServerToClient),
            Action::Inject("disconnected at the first server data")
        );
        assert_eq!(disconnect(Direction::ClientToServer), forward(0, 16_384));
    }

    #[test]
    fn spread_is_min_lower_rounded_median_and_max() {
        assert_eq!(spread(&[]), None);
        assert_eq!(spread(&[7]), Some((7, 7, 7)));
        assert_eq!(spread(&[9, 1, 5]), Some((1, 5, 9)));
        assert_eq!(spread(&[4, 1]), Some((1, 2, 4)));
        assert_eq!(spread(&[10, 40, 20, 31]), Some((10, 25, 40)));
        assert_eq!(
            spread(&[u128::MAX, u128::MAX - 2]),
            Some((u128::MAX - 2, u128::MAX - 1, u128::MAX))
        );
    }

    #[test]
    fn accept_line_must_be_the_exact_loopback_form() {
        let port = |output: &str| accept_port(output.as_bytes());
        assert_eq!(port("ACCEPT 127.0.0.1:40123\n"), Some(40123));
        assert_eq!(
            port("Using default temp DH parameters\n\nACCEPT 127.0.0.1:1\nmore\n"),
            Some(1)
        );
        for output in [
            "",
            "ACCEPT\n",
            "ACCEPT 0.0.0.0:40123\n",
            "ACCEPT [::]:40123\n",
            "ACCEPT [::1]:40123\n",
            "ACCEPT 127.0.0.2:40123\n",
            "ACCEPT localhost:40123\n",
            "ACCEPT 127.0.0.1:0\n",
            "ACCEPT 127.0.0.1:65536\n",
            "ACCEPT 127.0.0.1:040\n",
            "ACCEPT 127.0.0.1:40123 \n",
            // Not terminated: the port may be incomplete.
            "ACCEPT 127.0.0.1:401",
            // The first ACCEPT line decides.
            "ACCEPT 0.0.0.0:5\nACCEPT 127.0.0.1:6\n",
            " ACCEPT 127.0.0.1:40123\n",
        ] {
            assert_eq!(port(output), None, "{output:?}");
        }
    }

    #[test]
    fn accept_line_is_not_searched_beyond_the_output_limit() {
        let noise = "x\n".repeat(radar::OUTPUT_LIMIT / 2);
        let output = noise + "ACCEPT 127.0.0.1:40123\n";
        assert_eq!(accept_port(output.as_bytes()), None);
        let endless = std::io::repeat(b'x');
        assert_eq!(accept_port(endless), None);
    }

    const VERIFIED_X25519: &[u8] = b"Connecting to 127.0.0.1
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=HORIZON-PQ laboratory server
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Peer Temp Key: X25519, 253 bits
DONE
";
    const VERIFIED_HYBRID: &[u8] = b"CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768
DONE
";
    const UNTRUSTED: &[u8] = b"depth=0 CN=HORIZON-PQ laboratory server
verify error:num=20:unable to get local issuer certificate
error:0A000086:SSL routines::certificate verify failed
";

    fn with_request(stderr: &[u8]) -> Vec<u8> {
        [b"Requested Signature Algorithms: ECDSA\n", stderr].concat()
    }

    #[test]
    fn complete_evidence_of_the_requested_group_is_verified() {
        assert_eq!(
            outcome("x25519", None, Some(0), VERIFIED_X25519),
            Outcome::Verified
        );
        assert_eq!(
            outcome("X25519MLKEM768", None, Some(0), VERIFIED_HYBRID),
            Outcome::Verified
        );
    }

    #[test]
    fn injection_takes_precedence_over_everything_the_client_printed() {
        for (code, stderr) in [(Some(0), VERIFIED_X25519), (Some(1), UNTRUSTED)] {
            assert_eq!(
                outcome("x25519", Some("reason"), code, stderr),
                Outcome::Injected("reason")
            );
        }
    }

    #[test]
    fn failed_client_reports_verify_error_then_client_certificate_then_status() {
        let failed = |stderr: &[u8]| outcome("x25519", None, Some(1), stderr);
        let verify = Outcome::VerificationFailed(
            "provider verify code 20: unable to get local issuer certificate".to_owned(),
        );
        assert_eq!(failed(UNTRUSTED), verify);
        assert_eq!(failed(&with_request(UNTRUSTED)), verify);
        assert_eq!(
            failed(&with_request(b"alert\n")),
            Outcome::ClientCertificate
        );
        // A non-zero exit is never verified, whatever was printed.
        assert_eq!(failed(VERIFIED_X25519), Outcome::HandshakeFailed(Some(1)));
        assert_eq!(
            outcome("x25519", None, None, b""),
            Outcome::HandshakeFailed(None)
        );
    }

    #[test]
    fn successful_exit_still_needs_no_certificate_request_and_complete_evidence() {
        assert_eq!(
            outcome("x25519", None, Some(0), &with_request(VERIFIED_X25519)),
            Outcome::ClientCertificate
        );
        assert_eq!(
            outcome("x25519", None, Some(0), b"CONNECTION ESTABLISHED\n"),
            Outcome::IncompleteEvidence("protocol is not TLS 1.3".to_owned())
        );
        assert_eq!(
            outcome("x25519", None, Some(0), b""),
            Outcome::IncompleteEvidence("missing connection confirmation".to_owned())
        );
    }

    #[test]
    fn another_group_is_a_mismatch_with_an_escaped_name() {
        assert_eq!(
            outcome("x25519", None, Some(0), VERIFIED_HYBRID),
            Outcome::GroupMismatch("X25519MLKEM768".to_owned())
        );
        assert_eq!(
            outcome("X25519MLKEM768", None, Some(0), VERIFIED_X25519),
            Outcome::GroupMismatch("x25519".to_owned())
        );
        let hostile = b"CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Verification: OK
Negotiated TLS1.3 group: \x1b[31mevil\xff
";
        assert_eq!(
            outcome("x25519", None, Some(0), hostile),
            Outcome::GroupMismatch("\\u{1b}[31mevil\\xff".to_owned())
        );
        assert_eq!(
            outcome(
                "x25519",
                None,
                Some(1),
                b"verify error:num=7:bad\x1b]0;t\x07\n"
            ),
            Outcome::VerificationFailed("provider verify code 7: bad\\u{1b}]0;t\\u{7}".to_owned())
        );
    }

    struct Peers {
        client: TcpStream,
        server: TcpStream,
    }

    /// Runs the relay between two plain TCP peers while `drive` uses them.
    fn relayed(
        scenario: Scenario,
        limit: Duration,
        drive: impl FnOnce(Peers),
    ) -> Result<Relayed, RelayFailure> {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind server");
        let listener = bind_relay().expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let server_address = upstream.local_addr().expect("server address");
        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let relay = scope.spawn(|| {
                let deadline = Instant::now() + limit;
                relay(&listener, server_address, scenario, deadline, &stop)
            });
            let client = TcpStream::connect(address).expect("connect");
            let (server, _) = upstream.accept().expect("accept");
            for stream in [&client, &server] {
                let timeout = Some(Duration::from_secs(10));
                stream.set_read_timeout(timeout).expect("timeout");
            }
            drive(Peers { client, server });
            relay.join().expect("relay thread")
        })
    }

    /// Everything readable until the end of the stream or a reset.
    fn rest(mut stream: &TcpStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Err(error) = stream.read_to_end(&mut bytes) {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        bytes
    }

    fn exact(mut stream: &TcpStream, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).expect("read");
        bytes
    }

    fn send(mut stream: &TcpStream, bytes: &[u8]) {
        stream.write_all(bytes).expect("write");
    }

    fn finish(stream: &TcpStream) {
        stream.shutdown(Shutdown::Write).expect("shutdown");
    }

    fn pattern(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i % 251) as u8).collect()
    }

    const LIMIT: Duration = Duration::from_secs(10);

    /// Sends 100 bytes up and 3000 down, checking they arrive unchanged.
    fn exchange(scenario: Scenario) -> Relayed {
        relayed(scenario, LIMIT, |peers| {
            send(&peers.client, &pattern(100));
            assert_eq!(exact(&peers.server, 100), pattern(100));
            send(&peers.server, &pattern(3000));
            assert_eq!(exact(&peers.client, 3000), pattern(3000));
            finish(&peers.client);
            assert_eq!(rest(&peers.server), b"");
            finish(&peers.server);
            assert_eq!(rest(&peers.client), b"");
        })
        .expect("relay")
    }

    #[test]
    fn relay_listens_on_ipv4_loopback_only() {
        let listener = bind_relay().expect("bind");
        let address = listener.local_addr().expect("address");
        assert_eq!(address.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_ne!(address.port(), 0);
    }

    #[test]
    fn baseline_forwards_both_directions_unchanged_and_counts_them() {
        let relayed = exchange(Scenario::Baseline);
        assert_eq!(relayed.client_to_server.bytes, 100);
        assert_eq!(relayed.server_to_client.bytes, 3000);
        assert!((1..=100).contains(&relayed.client_to_server.writes));
        assert!((1..=3000).contains(&relayed.server_to_client.writes));
        assert_eq!(relayed.injected, None);
    }

    #[test]
    fn chunking_writes_at_most_32_bytes_per_call() {
        let relayed = exchange(Scenario::Chunking);
        assert_eq!(relayed.client_to_server.bytes, 100);
        assert_eq!(relayed.server_to_client.bytes, 3000);
        assert!(relayed.client_to_server.writes >= 100_usize.div_ceil(32));
        assert!(relayed.server_to_client.writes >= 3000_usize.div_ceil(32));
    }

    #[test]
    fn latency_delays_each_forwarded_read() {
        // Two request-response steps: at least two delayed reads in sequence.
        let relayed = exchange(Scenario::Latency);
        assert!(
            relayed.duration >= Duration::from_millis(100),
            "{relayed:?}"
        );
        assert_eq!(relayed.client_to_server.bytes, 100);
        assert_eq!(relayed.server_to_client.bytes, 3000);
    }

    #[test]
    fn byte_budget_forwards_1024_bytes_and_stops_at_the_1025th() {
        let relayed = relayed(Scenario::ByteBudget, LIMIT, |peers| {
            send(&peers.server, b"hello");
            assert_eq!(exact(&peers.client, 5), b"hello");
            send(&peers.client, &pattern(1024));
            assert_eq!(exact(&peers.server, 1024), pattern(1024));
            send(&peers.client, b"x");
            assert_eq!(rest(&peers.server), b"");
            assert_eq!(rest(&peers.client), b"");
        })
        .expect("relay");
        assert_eq!(relayed.client_to_server.bytes, 1024);
        assert_eq!(relayed.server_to_client.bytes, 5);
        assert_eq!(
            relayed.injected,
            Some("byte budget of 1024 bytes client to server exceeded")
        );
    }

    #[test]
    fn disconnect_forwards_no_server_byte() {
        let relayed = relayed(Scenario::Disconnect, LIMIT, |peers| {
            send(&peers.client, b"ping");
            assert_eq!(exact(&peers.server, 4), b"ping");
            send(&peers.server, b"pong");
            assert_eq!(rest(&peers.client), b"");
        })
        .expect("relay");
        assert_eq!(relayed.client_to_server.bytes, 4);
        assert_eq!(relayed.server_to_client, Traffic::default());
        assert_eq!(
            relayed.injected,
            Some("disconnected at the first server data")
        );
    }

    #[test]
    fn forwarding_beyond_65536_bytes_is_a_laboratory_failure() {
        let at_limit = relayed(Scenario::Baseline, LIMIT, |peers| {
            send(&peers.server, &pattern(65_536));
            assert_eq!(exact(&peers.client, 65_536), pattern(65_536));
            finish(&peers.server);
            finish(&peers.client);
        });
        assert_eq!(at_limit.expect("relay").server_to_client.bytes, 65_536);
        let over = relayed(Scenario::Baseline, LIMIT, |peers| {
            send(&peers.server, &pattern(65_537));
            assert!(rest(&peers.client).len() <= 65_536);
        });
        assert_eq!(over.unwrap_err(), RelayFailure::Limit);
    }

    #[test]
    fn silent_peers_hit_the_deadline_and_are_disconnected() {
        let result = relayed(Scenario::Baseline, Duration::from_millis(300), |peers| {
            assert_eq!(rest(&peers.client), b"");
            assert_eq!(rest(&peers.server), b"");
        });
        assert_eq!(result.unwrap_err(), RelayFailure::Deadline);
    }

    #[test]
    fn missing_client_unreachable_server_and_stop_are_failures() {
        let unused = || {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("address")
        };
        let go = AtomicBool::new(false);
        let soon = || Instant::now() + Duration::from_millis(100);
        let none = relay(
            &bind_relay().expect("bind"),
            unused(),
            Scenario::Baseline,
            soon(),
            &go,
        );
        assert_eq!(none.unwrap_err(), RelayFailure::NoClient);

        let stopped = relay(
            &bind_relay().expect("bind"),
            unused(),
            Scenario::Baseline,
            Instant::now() + LIMIT,
            &AtomicBool::new(true),
        );
        assert_eq!(stopped.unwrap_err(), RelayFailure::NoClient);

        let listener = bind_relay().expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let refused = relay(&listener, unused(), Scenario::Baseline, soon(), &go);
        assert_eq!(refused.unwrap_err(), RelayFailure::Upstream);
        client.set_read_timeout(Some(LIMIT)).expect("timeout");
        assert_eq!(rest(&client), b"");
    }

    fn attempt(outcome: Outcome, duration_us: u128, up: usize, down: usize) -> Attempt {
        let traffic = |bytes| Traffic {
            bytes,
            writes: bytes / 100,
        };
        Attempt {
            outcome,
            duration_us,
            client_to_server: traffic(up),
            server_to_client: traffic(down),
        }
    }

    #[test]
    fn report_text_is_exact() {
        let results: Results = [
            vec![
                attempt(Outcome::Verified, 3000, 300, 900),
                attempt(Outcome::Verified, 1000, 320, 800),
            ],
            vec![
                attempt(
                    Outcome::Injected("byte budget of 1024 bytes client to server exceeded"),
                    500,
                    0,
                    0,
                ),
                attempt(Outcome::HandshakeFailed(Some(1)), 700, 1400, 100),
            ],
        ];
        let expected = "\
HORIZON-PQ lab compare
Mode: local laboratory on IPv4 loopback (127.0.0.1 only), sequential attempts, no retries

Scenario: byte-budget
Scenario rule: stop the connection when client-to-server forwarding would exceed 1024 bytes
Runs per group: 2
Attempt order: per run, x25519 then X25519MLKEM768
Provider: OpenSSL 4.0.3 \\u{1b}[2J
Server and client: OpenSSL s_server and s_client, new processes for every attempt
TLS: version 1.3 only; one group configured on both sides; session tickets and session cache disabled; no client certificate
Trust: ephemeral laboratory CA created for this command and deleted afterwards
Peer verification: certificate chain and IPv4 address 127.0.0.1

Group x25519 (classical, IANA 0x001D)
  Attempts: 2
  Verified: 2
  Ended by injected condition: 0
  Unexpected outcomes: 0
  Attempt 1: VERIFIED; negotiated x25519; duration 3000 us; forwarded client->server 300 B, server->client 900 B; relay writes 3/9; injected termination: no
  Attempt 2: VERIFIED; negotiated x25519; duration 1000 us; forwarded client->server 320 B, server->client 800 B; relay writes 3/8; injected termination: no
  Verified attempts (n=2): duration us min 1000 median 2000 max 3000; client->server B min 300 median 310 max 320; server->client B min 800 median 850 max 900
Group X25519MLKEM768 (hybrid, IANA 0x11EC)
  Attempts: 2
  Verified: 0
  Ended by injected condition: 1
  Unexpected outcomes: 1
  Attempt 1: INJECTED_TERMINATION (byte budget of 1024 bytes client to server exceeded); negotiated none; duration 500 us; forwarded client->server 0 B, server->client 0 B; relay writes 0/0; injected termination: yes
  Attempt 2: HANDSHAKE_FAILED (provider exit status 1); negotiated none; duration 700 us; forwarded client->server 1400 B, server->client 100 B; relay writes 14/1; injected termination: no
  Verified attempts (n=0): no aggregates

Experiment duration: 42 ms (whole command, including certificate generation and process startup)

Measurement notes:
  - Duration: from the relay accepting the client connection until both directions ended; includes TCP connect, TLS handshake, certificate verification, injected delays and close; not handshake latency alone.
  - Forwarded bytes: TCP payload bytes written by the relay; not key sizes, TLS record sizes or IP packet sizes.
  - Relay writes are write calls; TCP may merge or split them, so they are not packets or IP fragments.
  - Loopback on one host with a small sample: no network latency, statistical significance or production compatibility is implied.
";
        let report = render(
            Scenario::ByteBudget,
            2,
            b"OpenSSL 4.0.3 \x1b[2J",
            &results,
            42,
        );
        assert_eq!(report, expected);
        assert_eq!(unexpected(&results), 1);
    }

    #[test]
    fn outcome_labels_and_scenario_rule_texts_are_exact() {
        for (outcome, text) in [
            (
                Outcome::VerificationFailed("provider verify code 20: x".to_owned()),
                "VERIFICATION_FAILED (provider verify code 20: x); negotiated none",
            ),
            (
                Outcome::ClientCertificate,
                "CLIENT_CERTIFICATE_REQUESTED; negotiated none",
            ),
            (
                Outcome::HandshakeFailed(None),
                "HANDSHAKE_FAILED (provider terminated by signal); negotiated none",
            ),
            (
                Outcome::IncompleteEvidence("missing negotiated group".to_owned()),
                "INCOMPLETE_EVIDENCE (missing negotiated group); negotiated none",
            ),
            (
                Outcome::GroupMismatch("secp256r1".to_owned()),
                "GROUP_MISMATCH; negotiated secp256r1",
            ),
        ] {
            let results = [vec![attempt(outcome, 1, 0, 0)], Vec::new()];
            let report = render(Scenario::Baseline, 1, b"v", &results, 0);
            assert!(report.contains(&format!("  Attempt 1: {text}; duration 1 us;")));
            assert_eq!(unexpected(&results), 1);
        }
        for (scenario, rule) in [
            (
                Scenario::Baseline,
                "forward each relay read unchanged in one write",
            ),
            (
                Scenario::Latency,
                "wait 50 ms before forwarding each relay read, in each direction",
            ),
            (
                Scenario::Chunking,
                "forward each relay read in writes of at most 32 bytes",
            ),
            (
                Scenario::ByteBudget,
                "stop the connection when client-to-server forwarding would exceed 1024 bytes",
            ),
            (
                Scenario::Disconnect,
                "stop the connection at the first server-to-client data, forwarding none of it",
            ),
        ] {
            let report = render(scenario, 1, b"v", &Default::default(), 0);
            assert!(report.contains(&format!("\nScenario rule: {rule}\n")));
        }
    }

    /// An empty directory under the system temporary directory.
    fn scratch(name: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("hpq-lab-unit-{name}-{}", process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create scratch");
        path
    }

    #[test]
    fn laboratory_directory_is_private_new_and_removed_on_drop() {
        let base = scratch("directory");
        let name = |k| base.join(format!("horizon-pq-lab-{}-{k}", process::id()));
        // Neither an existing directory nor a symbolic link is reused.
        fs::create_dir(name(0)).expect("create");
        let target = base.join("target");
        fs::create_dir(&target).expect("create");
        symlink(&target, name(1)).expect("symlink");

        let directory = LabDirectory::create(&base).expect("directory");
        assert_eq!(directory.0, name(2));
        let mode = fs::metadata(&directory.0)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        fs::write(directory.0.join("server.key"), "x").expect("write");
        drop(directory);
        assert!(!name(2).exists());
        assert!(name(0).is_dir() && target.is_dir());
        assert_eq!(fs::read_dir(&target).expect("read").count(), 0);
        fs::remove_dir_all(&base).expect("remove");
    }

    #[test]
    fn laboratory_directory_gives_up_after_100_names() {
        let base = scratch("full");
        for k in 0..100 {
            let path = base.join(format!("horizon-pq-lab-{}-{k}", process::id()));
            fs::create_dir(path).expect("create");
        }
        assert!(LabDirectory::create(&base).is_none());
        assert_eq!(fs::read_dir(&base).expect("read").count(), 100);
        fs::remove_dir_all(&base).expect("remove");
    }

    #[test]
    fn an_exhausted_budget_is_the_overall_deadline() {
        let search = env::var_os("PATH").expect("PATH");
        let result = compare_within(&search, Scenario::Baseline, 1, Duration::ZERO);
        assert_eq!(
            result.err().as_deref(),
            Some("laboratory deadline of 120 seconds exceeded")
        );
    }

    #[test]
    fn a_budget_that_runs_out_during_attempts_is_the_overall_deadline() {
        // 20 delayed runs per group take far longer than this.
        let search = env::var_os("PATH").expect("PATH");
        let result = compare_within(&search, Scenario::Latency, 20, Duration::from_secs(1));
        assert_eq!(
            result.err().as_deref(),
            Some("laboratory deadline of 120 seconds exceeded")
        );
    }

    /// Kills the process a fake server left behind, also when the test fails.
    struct Descendant(PathBuf);

    impl Drop for Descendant {
        fn drop(&mut self) {
            if let Ok(pid) = fs::read_to_string(&self.0) {
                let _ = process::Command::new("/bin/sh")
                    .args(["-c", "kill \"$1\"", "sh", pid.trim()])
                    .status();
            }
        }
    }

    #[test]
    fn a_server_descendant_holding_the_output_does_not_outlast_the_readiness_bound() {
        let directory = LabDirectory(scratch("descendant"));
        let provider = directory.0.join("openssl");
        let descendant = Descendant(directory.0.join("openssl.pid"));
        // Written by another process, so that no thread of this one can hand a
        // writable descriptor to a child while the script is being executed.
        let script = "#!/bin/sh\n/bin/sleep 30 &\necho $! > \"$0.pid\"\nwait\n";
        let written = process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf %s \"$1\" > \"$2\" && /bin/chmod 700 \"$2\"",
                "sh",
            ])
            .arg(script)
            .arg(&provider)
            .status()
            .expect("write fake provider");
        assert!(written.success());

        let start = Instant::now();
        let finished = super::attempt(
            &provider,
            &directory,
            "x25519",
            Scenario::Baseline,
            start + OVERALL_DEADLINE,
        );
        let elapsed = start.elapsed();
        assert!(descendant.0.exists(), "the descendant was never started");
        assert_eq!(
            finished.err().as_deref(),
            Some("laboratory server did not start")
        );
        assert!(
            elapsed < READY_DEADLINE + Duration::from_secs(5),
            "{elapsed:?}"
        );
    }

    /// What `s_client` 4.0.3 prints for a refused connection.
    const REFUSED: &[u8] = b"error:8000006F:system library:BIO_connect:Connection refused
connect:errno=111
";

    #[test]
    fn only_the_exact_connect_error_line_counts() {
        assert!(connect_failed(REFUSED));
        for digits in ["1", "11", "111", "1111"] {
            assert!(connect_failed(
                format!("connect:errno={digits}\n").as_bytes()
            ));
        }
        for line in [
            "connect:errno=",
            "connect:errno=11111",
            "connect:errno=111 ",
            "connect:errno=111x",
            "connect:errno=-1",
            "connect:errno= 111",
            " connect:errno=111",
            "write:errno=104",
            "Connect:errno=111",
            "verify error:num=20:connect:errno=111",
        ] {
            assert!(!connect_failed(format!("{line}\n").as_bytes()), "{line:?}");
        }
    }

    #[test]
    fn a_client_that_could_not_connect_is_a_laboratory_failure_before_any_outcome() {
        let observed = |injected| {
            Ok(Relayed {
                client_to_server: Traffic::default(),
                server_to_client: Traffic::default(),
                injected,
                duration: Duration::ZERO,
            })
        };
        // Someone else's bytes triggered the scenario, or the relay failed.
        for relayed in [
            observed(Some("disconnected at the first server data")),
            observed(None),
            Err(RelayFailure::NoClient),
            Err(RelayFailure::Deadline),
        ] {
            let concluded = conclude("x25519", Some(1), REFUSED, relayed);
            assert_eq!(
                concluded.err().as_deref(),
                Some("TLS client could not connect to the relay")
            );
        }
        let injected = conclude("x25519", Some(1), b"write:errno=104\n", observed(Some("r")));
        assert_eq!(injected.map(|a| a.outcome), Ok(Outcome::Injected("r")));
    }

    #[test]
    fn a_relative_temporary_directory_is_refused() {
        // Relative to the working directory, but leading to a scratch
        // directory, so that nothing can appear in the source tree.
        let base = scratch("relative");
        let depth = env::current_dir().expect("cwd").components().count() - 1;
        let relative =
            PathBuf::from("../".repeat(depth)).join(base.strip_prefix("/").expect("absolute"));
        assert!(relative.is_relative() && relative.is_dir());
        assert!(LabDirectory::create(&relative).is_none());
        assert_eq!(fs::read_dir(&base).expect("read").count(), 0);
        fs::remove_dir_all(&base).expect("remove");
    }

    #[test]
    fn a_second_connection_stays_queued_until_the_client_has_finished() {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind server");
        let server_address = upstream.local_addr().expect("server address");
        let listener = bind_relay().expect("bind relay");
        let address = listener.local_addr().expect("relay address");
        let connect = || {
            let stream = TcpStream::connect(address).expect("connect");
            stream.set_read_timeout(Some(LIMIT)).expect("timeout");
            stream
        };
        let deadline = Instant::now() + LIMIT;
        // The closure stands for the client process of an attempt.
        let (client, relayed) = relay_while(
            listener,
            server_address,
            Scenario::Baseline,
            deadline,
            || {
                let first = connect();
                let (server, _) = upstream.accept().expect("accept");
                let second = connect();
                send(&second, b"hello");
                send(&first, b"ping");
                assert_eq!(exact(&server, 4), b"ping");
                finish(&first);
                finish(&server);
                assert_eq!(rest(&first), b"");
                assert_eq!(rest(&server), b"");
                // Both directions have ended; still no byte and no reset.
                second
                    .set_read_timeout(Some(Duration::from_millis(300)))
                    .expect("timeout");
                let silence = (&second).read(&mut [0; 1]).map_err(|error| error.kind());
                assert_eq!(silence, Err(io::ErrorKind::WouldBlock));
                Ok::<_, ()>(second)
            },
        );
        assert_eq!(relayed.expect("relay").client_to_server.bytes, 4);
        // Released only now.
        let second = client.expect("client");
        second.set_read_timeout(Some(LIMIT)).expect("timeout");
        assert_eq!(rest(&second), b"");
    }
}
