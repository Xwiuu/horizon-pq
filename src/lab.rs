//! `lab`: compares TLS 1.3 handshakes with two key agreement groups between a
//! local OpenSSL server and client on IPv4 loopback, through a relay that
//! applies one fixed stream scenario (spec HPQ-S05).

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::time::Duration;

use crate::{escape, radar};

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
}

/// Relay buffer, one per direction.
const BUFFER: usize = 16_384;
/// Delay of the latency scenario before each forwarded read.
const LATENCY: Duration = Duration::from_millis(50);
/// Largest write of the chunking scenario.
const CHUNK: usize = 32;
/// Client-to-server bytes allowed by the byte-budget scenario.
const BYTE_BUDGET: usize = 1024;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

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
}
