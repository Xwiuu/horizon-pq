//! Integration tests for `horizon-pq lab`, run against the compiled binary.
//!
//! Experiments run a real loopback laboratory (requires OpenSSL >= 3.5 on
//! PATH). Provider failures use an `openssl` shell script alone on PATH.
//! Every invocation gets its own TMPDIR, so leftovers are detectable.

use std::process::{Command, Output};

const LAB_USAGE: &str = "\
Usage: horizon-pq lab compare --scenario <SCENARIO> --runs <COUNT>
       horizon-pq lab --help
";

const LAB_HELP: &str = "\
Compare TLS 1.3 handshakes using x25519 and X25519MLKEM768 in a local laboratory:
an OpenSSL server and client on IPv4 loopback (127.0.0.1) with a relay between
them that applies one fixed scenario. Experimental: results describe this host
only, not network performance or production compatibility.

Usage: horizon-pq lab compare --scenario <SCENARIO> --runs <COUNT>
       horizon-pq lab --help

Arguments:
  --scenario <SCENARIO>  baseline     forward bytes unchanged
                         latency      wait 50 ms before forwarding each relay read
                         chunking     forward in writes of at most 32 bytes
                         byte-budget  stop after 1024 bytes client to server
                         disconnect   disconnect at the first server data
  --runs <COUNT>         Attempts per group, an integer from 1 to 20

Exit status:
  0  Experiment completed; every attempt verified or ended by the injected condition
  1  Provider missing or unsupported, laboratory failure, deadline exceeded,
     unexpected attempt outcome, or output write failure
  2  Usage error
";

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_horizon-pq"))
}

fn lab(args: &[&str]) -> Output {
    binary()
        .arg("lab")
        .args(args)
        .output()
        .expect("failed to execute horizon-pq")
}

#[track_caller]
fn assert_output(output: &Output, stdout: &str, stderr: &str, code: i32) {
    assert_eq!(String::from_utf8_lossy(&output.stderr), stderr);
    assert_eq!(String::from_utf8_lossy(&output.stdout), stdout);
    assert_eq!(output.status.code(), Some(code), "exit code");
}

#[test]
fn lab_help_is_exact() {
    assert_output(&lab(&["--help"]), LAB_HELP, "", 0);
}

#[test]
fn usage_errors_print_the_lab_usage_and_exit_2() {
    for (args, line) in [
        (&[][..], "error: missing lab command"),
        (&["probe"][..], "error: unrecognized lab command 'probe'"),
        (&["--help", "x"][..], "error: unexpected argument 'x'"),
        (
            &["compare", "--runs", "21"][..],
            "error: invalid value '21' for '--runs': expected an integer from 1 to 20",
        ),
        (
            &["compare", "--scenario", "baseline"][..],
            "error: missing required option '--runs'",
        ),
    ] {
        assert_output(&lab(args), "", &format!("{line}\n{LAB_USAGE}"), 2);
    }
}
