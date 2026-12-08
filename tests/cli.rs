use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Output, Stdio};

const HELP: &str = "\
horizon-pq 0.1.0
Post-quantum security engineering toolkit (experimental, pre-alpha)

Usage: horizon-pq [--help | --version]

Options:
  --help     Print help and exit
  --version  Print version and exit
";

const USAGE: &str = "Usage: horizon-pq [--help | --version]\n";

fn run<S: AsRef<OsStr>>(args: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

fn assert_success(output: &Output, expected_stdout: &str) {
    assert_eq!(output.status.code(), Some(0), "exit code");
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected_stdout);
    assert!(output.stderr.is_empty(), "stderr must be empty");
}

fn assert_usage_error(output: &Output, expected_first_line: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "exit code");
    assert!(output.stdout.is_empty(), "stdout must be empty");
    assert!(stderr.starts_with("error: "), "stderr: {stderr}");
    assert!(stderr.contains(USAGE), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
    assert_eq!(stderr, format!("{expected_first_line}\n{USAGE}"));
}

#[test]
fn no_args_prints_help_to_stdout_exit_0() {
    assert_success(&run::<&str>(&[]), HELP);
}

#[test]
fn help_flag_prints_help_exit_0() {
    assert_success(&run(&["--help"]), HELP);
}

#[test]
fn version_flag_prints_version_exit_0() {
    let output = run(&["--version"]);
    let expected = format!("{} {}\n", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    assert_eq!(expected, "horizon-pq 0.1.0\n");
    assert_success(&output, &expected);
}

#[test]
fn unknown_argument_rejected_exit_2() {
    assert_usage_error(&run(&["--bogus"]), "error: unrecognized argument '--bogus'");
    assert_usage_error(&run(&["help"]), "error: unrecognized argument 'help'");
}

#[test]
fn short_flags_rejected_exit_2() {
    assert_usage_error(&run(&["-h"]), "error: unrecognized argument '-h'");
    assert_usage_error(&run(&["-V"]), "error: unrecognized argument '-V'");
}

#[test]
fn extra_argument_after_valid_flag_rejected_exit_2() {
    assert_usage_error(
        &run(&["--help", "extra"]),
        "error: unexpected argument 'extra'",
    );
    assert_usage_error(
        &run(&["--version", "extra", "more"]),
        "error: unexpected argument 'extra'",
    );
    assert_usage_error(
        &run(&["--bogus", "--help"]),
        "error: unrecognized argument '--bogus'",
    );
}

#[test]
fn repeated_and_combined_flags_rejected_exit_2() {
    assert_usage_error(
        &run(&["--help", "--help"]),
        "error: unexpected argument '--help'",
    );
    assert_usage_error(
        &run(&["--version", "--help"]),
        "error: unexpected argument '--help'",
    );
    assert_usage_error(
        &run(&["--help", "--version"]),
        "error: unexpected argument '--version'",
    );
}

#[test]
fn empty_and_double_dash_rejected_exit_2() {
    assert_usage_error(&run(&[""]), "error: unrecognized argument ''");
    assert_usage_error(&run(&["--"]), "error: unrecognized argument '--'");
}

#[test]
fn non_utf8_argument_rejected_without_panic() {
    let invalid = OsStr::from_bytes(b"\xff");
    assert_usage_error(&run(&[invalid]), "error: unrecognized argument '\u{FFFD}'");
    assert_usage_error(
        &run(&[OsStr::new("--help"), invalid]),
        "error: unexpected argument '\u{FFFD}'",
    );
}

#[test]
fn stdout_write_failure_exits_1_without_panic() {
    for args in [&[][..], &["--help"][..], &["--version"][..]] {
        let dev_full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("failed to open /dev/full");
        let output = Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
            .args(args)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute horizon-pq");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        assert!(!stderr.contains("panicked"), "args {args:?}: {stderr}");
    }
}
