//! The CI gate (`ci gate`): argument parsing, the pure verdict and the report.
//!
//! Discovery and policy rules are the existing ones; this module adds none. It
//! only reads the scanned tree: no subprocess, network or file write.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;

use crate::discovery::Report;
use crate::migration::Usage;
use crate::policy::{self, Outcome, Profile};
use crate::{
    Outcome as Exit, display_path, escape, scan_root, unknown_profile, write_errors, write_summary,
};

const ZERO_FINDINGS: &str = concat!(
    "  No registry identifier was found. This does not mean that cryptography is ",
    "absent or that the application is secure.\n",
);
const LIMITATIONS: &str = "\
Limitations:
  Findings are textual matches only, not confirmed cryptographic use or confirmed
  vulnerabilities. One operator-declared usage was applied to every finding.
  Skipped entries are not evaluated. This is not a complete inventory, a compliance
  judgment, a security approval or proof of migration. A blocking result only means
  that a configured policy condition matched the evaluated textual evidence.
  Details: docs/DEVSECOPS.md
";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Report,
    Enforce,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Report => "report",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Pass,
    Blocked,
    NotEnforced,
    Incomplete,
}

impl Verdict {
    /// An incomplete scan takes precedence over everything the policy says.
    fn of(mode: Mode, complete: bool, blocking: usize) -> Self {
        match mode {
            _ if !complete => Self::Incomplete,
            Mode::Report => Self::NotEnforced,
            Mode::Enforce if blocking > 0 => Self::Blocked,
            Mode::Enforce => Self::Pass,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Blocked => "BLOCKED",
            Self::NotEnforced => "NOT_ENFORCED",
            Self::Incomplete => "INCOMPLETE",
        }
    }

    fn exit_code(self) -> u8 {
        match self {
            Self::Pass | Self::NotEnforced => 0,
            Self::Incomplete => 1,
            Self::Blocked => 3,
        }
    }
}

pub struct Gate<'a> {
    directory: &'a OsStr,
    profile: Profile,
    usage: Usage,
    mode: Mode,
    /// The configured blocking outcomes; empty exactly in report mode.
    fail_on: Vec<Outcome>,
}

pub enum Command<'a> {
    Help,
    Gate(Gate<'a>),
}

pub enum Error {
    /// The first line of a usage error.
    Usage(String),
    /// The complete message for an unknown profile (no usage block).
    Profile(String),
}

fn usage_error<T>(first_line: impl Into<String>) -> Result<T, Error> {
    Err(Error::Usage(first_line.into()))
}

fn unrecognized<T>(token: &OsStr) -> Result<T, Error> {
    let what = if token.as_bytes().starts_with(b"-") {
        "unrecognized option"
    } else {
        "unexpected argument"
    };
    usage_error(format!("error: {what} '{}'", escape(token.as_bytes())))
}

fn invalid_value<T>(option: &str, value: &OsStr, expected: &str) -> Result<T, Error> {
    usage_error(format!(
        "error: invalid value '{}' for '{option}': expected {expected}",
        escape(value.as_bytes())
    ))
}

/// Parses everything before the directory is touched.
pub fn parse(args: &[OsString]) -> Result<Command<'_>, Error> {
    let Some((command, rest)) = args.split_first() else {
        return usage_error("error: missing ci command");
    };
    match command.as_bytes() {
        b"--help" => match rest.first() {
            Some(extra) => usage_error(format!(
                "error: unexpected argument '{}'",
                escape(extra.as_bytes())
            )),
            None => Ok(Command::Help),
        },
        b"gate" => parse_gate(rest).map(Command::Gate),
        _ => usage_error(format!(
            "error: unrecognized ci command '{}'",
            escape(command.as_bytes())
        )),
    }
}

fn parse_gate(args: &[OsString]) -> Result<Gate<'_>, Error> {
    let Some((directory, options)) = args.split_first() else {
        return usage_error("error: missing directory argument");
    };
    if directory.as_bytes().starts_with(b"-") {
        return unrecognized(directory);
    }
    let (mut profile, mut usage, mut mode) = (None, None, None);
    let mut fail_on = Vec::new();
    let mut tokens = options.iter();
    while let Some(token) = tokens.next() {
        let option = match token.to_str() {
            Some(option @ ("--policy" | "--usage" | "--mode" | "--fail-on")) => option,
            _ => return unrecognized(token),
        };
        let Some(value) = tokens.next() else {
            return usage_error(format!("error: missing value for '{option}'"));
        };
        let duplicate = match option {
            "--policy" => profile.replace(value).is_some(),
            "--usage" => {
                let Some(parsed) = Usage::ALL
                    .into_iter()
                    .find(|u| u.label().as_bytes() == value.as_bytes())
                else {
                    return invalid_value(
                        option,
                        value,
                        "signature, key-establishment, encryption, hashing or unknown",
                    );
                };
                usage.replace(parsed).is_some()
            }
            "--mode" => {
                let Some(parsed) = [Mode::Report, Mode::Enforce]
                    .into_iter()
                    .find(|m| m.label().as_bytes() == value.as_bytes())
                else {
                    return invalid_value(option, value, "report or enforce");
                };
                mode.replace(parsed).is_some()
            }
            _ => {
                let Some(parsed) = Outcome::ALL
                    .into_iter()
                    .find(|&o| o != Outcome::Permitted && o.label().as_bytes() == value.as_bytes())
                else {
                    return invalid_value(
                        option,
                        value,
                        "DENIED, RESTRICTED, CONTEXT_REQUIRED or INCOMPATIBLE_USAGE",
                    );
                };
                if fail_on.contains(&parsed) {
                    return usage_error(format!(
                        "error: duplicate blocking outcome '{}'",
                        parsed.label()
                    ));
                }
                fail_on.push(parsed);
                false
            }
        };
        if duplicate {
            return usage_error(format!("error: duplicate option '{option}'"));
        }
    }
    let missing = |option| Error::Usage(format!("error: missing required option '{option}'"));
    let profile = profile.ok_or_else(|| missing("--policy"))?;
    let usage = usage.ok_or_else(|| missing("--usage"))?;
    let mode = mode.ok_or_else(|| missing("--mode"))?;
    match mode {
        Mode::Enforce if fail_on.is_empty() => {
            return usage_error("error: --mode enforce requires at least one '--fail-on'");
        }
        Mode::Report if !fail_on.is_empty() => {
            return usage_error("error: '--fail-on' is not allowed with --mode report");
        }
        _ => {}
    }
    let Some(profile) = Profile::find(profile.as_bytes()) else {
        return Err(Error::Profile(unknown_profile(profile)));
    };
    Ok(Gate {
        directory,
        profile,
        usage,
        mode,
        fail_on,
    })
}

/// Scans once, evaluates every finding and reports the verdict.
pub fn run(gate: &Gate<'_>) -> Exit {
    let report = match scan_root(gate.directory) {
        Ok(report) => report,
        Err(exit) => return exit,
    };
    let evaluations: Vec<policy::Evaluation> = report
        .findings
        .iter()
        .map(|finding| policy::evaluate(gate.profile, finding.algorithm, gate.usage))
        .collect();
    let blocking = evaluations
        .iter()
        .filter(|e| gate.fail_on.contains(&e.outcome))
        .count();
    let verdict = Verdict::of(gate.mode, report.is_complete(), blocking);
    let stderr = if verdict == Verdict::Incomplete {
        "error: scan incomplete\n".to_owned()
    } else {
        String::new()
    };
    Exit {
        stdout: render(gate, &report, &evaluations, blocking, verdict),
        stderr,
        code: verdict.exit_code(),
    }
}

fn render(
    gate: &Gate<'_>,
    report: &Report,
    evaluations: &[policy::Evaluation],
    blocking: usize,
    verdict: Verdict,
) -> String {
    let mut out = String::from("HORIZON-PQ CI policy gate\n");
    let _ = writeln!(out, "Mode: {}", gate.mode.label());
    let _ = writeln!(out, "Policy: {}", gate.profile.id());
    let _ = writeln!(
        out,
        "Usage: {} (operator-declared, shared by all findings)",
        gate.usage.label()
    );
    let configured: Vec<&str> = Outcome::ALL
        .into_iter()
        .filter(|outcome| gate.fail_on.contains(outcome))
        .map(Outcome::label)
        .collect();
    let configured = match gate.mode {
        Mode::Report => "(none; report mode)".to_owned(),
        Mode::Enforce => configured.join(", "),
    };
    let _ = writeln!(out, "Blocking outcomes: {configured}");
    let status = if report.is_complete() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let _ = writeln!(out, "Scan status: {status}");
    write_summary(&mut out, report);
    out.push_str("Evidence: textual-match (unconfirmed)\n");

    out.push_str("\nFindings by policy outcome:\n");
    for outcome in Outcome::ALL {
        let count = evaluations.iter().filter(|e| e.outcome == outcome).count();
        let _ = writeln!(out, "  {:<20}{count}", outcome.label());
    }
    match gate.mode {
        Mode::Report => out.push_str("Blocking findings: not applicable (report mode)\n"),
        Mode::Enforce => {
            let _ = writeln!(out, "Blocking findings: {blocking}");
        }
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
        out.push_str(ZERO_FINDINGS);
    } else {
        let [marker, outcome, rule, algorithm, location] =
            ["GATE", "OUTCOME", "RULE", "ALGORITHM", "LOCATION"];
        let _ = writeln!(
            out,
            "  {marker:<7}{outcome:<20}{rule:<6}{algorithm:<13}{location}"
        );
        for (finding, evaluation) in report.findings.iter().zip(evaluations) {
            let marker = if gate.fail_on.contains(&evaluation.outcome) {
                "BLOCK"
            } else {
                "-"
            };
            let _ = writeln!(
                out,
                "  {marker:<7}{:<20}{:<6}{:<13}{}:{}",
                evaluation.outcome.label(),
                evaluation.rule.label(),
                finding.algorithm.id,
                display_path(&finding.path),
                finding.line,
            );
        }
    }
    write_errors(&mut out, report);

    let _ = writeln!(out, "\nGate result: {}", verdict.label());
    out.push('\n');
    out.push_str(LIMITATIONS);
    out
}
