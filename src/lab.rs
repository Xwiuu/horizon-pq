//! `lab`: compares TLS 1.3 handshakes with two key agreement groups between a
//! local OpenSSL server and client on IPv4 loopback, through a relay that
//! applies one fixed stream scenario (spec HPQ-S05).

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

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
}
