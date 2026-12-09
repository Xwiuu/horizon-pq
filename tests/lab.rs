//! Integration tests for `horizon-pq lab`, run against the compiled binary.
//!
//! Experiments run a real loopback laboratory (requires OpenSSL >= 3.5 on
//! PATH). Provider failures use an `openssl` shell script alone on PATH.
//! Every invocation gets its own TMPDIR, so leftovers are detectable.

use std::env;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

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

// ------------------------------------------------------------ experiments

/// A fresh directory under the system temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "hpq-lab-test-{}-{}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// No laboratory directory is left in `tmp` and no process still refers to
/// one: every provider command line names a file inside it.
#[track_caller]
fn assert_nothing_left(tmp: &Path) {
    let entries: Vec<_> = fs::read_dir(tmp)
        .expect("read temp dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert!(entries.is_empty(), "left behind: {entries:?}");
    let needle = format!("{}/horizon-pq-lab-", tmp.display());
    for entry in fs::read_dir("/proc").expect("read /proc").flatten() {
        // Processes may disappear while they are being listed.
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&cmdline);
        assert!(!cmdline.contains(&needle), "still running: {cmdline}");
    }
}

/// Runs `lab compare` with its own TMPDIR and checks that it cleaned up.
#[track_caller]
fn compare(scenario: &str, runs: &str, path: Option<&Path>, stdout: Option<File>) -> Output {
    let tmp = TempDir::new();
    let mut command = binary();
    command
        .args(["lab", "compare", "--scenario", scenario, "--runs", runs])
        .env("TMPDIR", &tmp.0)
        .stdin(Stdio::null());
    if let Some(path) = path {
        command.env("PATH", path);
    }
    if let Some(file) = stdout {
        command.stdout(file);
    }
    let output = command.output().expect("failed to execute horizon-pq");
    assert_nothing_left(&tmp.0);
    output
}

/// One `Attempt` line of a report.
#[derive(Debug)]
struct Line {
    group: String,
    outcome: String,
    negotiated: String,
    up: u64,
    down: u64,
    injected: bool,
}

fn attempts(report: &str) -> Vec<Line> {
    let mut group = String::new();
    let mut lines = Vec::new();
    for line in report.lines() {
        if let Some(rest) = line.strip_prefix("Group ") {
            group = rest.split(' ').next().expect("name").to_owned();
        }
        let Some(rest) = line.strip_prefix("  Attempt ") else {
            continue;
        };
        let parts: Vec<&str> = rest.split("; ").collect();
        assert_eq!(parts.len(), 6, "{line}");
        let outcome = parts[0].split_once(": ").expect("outcome").1;
        let outcome = outcome.split(' ').next().expect("label");
        let bytes: Vec<u64> = parts[3]
            .split(' ')
            .filter_map(|word| word.parse().ok())
            .collect();
        lines.push(Line {
            group: group.clone(),
            outcome: outcome.to_owned(),
            negotiated: parts[1].trim_start_matches("negotiated ").to_owned(),
            up: bytes[0],
            down: bytes[1],
            injected: parts[5] == "injected termination: yes",
        });
    }
    lines
}

/// A completed experiment: exit 0, the fixed structure and only expected
/// outcomes, each verified one negotiating exactly the requested group.
#[track_caller]
fn experiment(scenario: &str, runs: usize) -> Vec<Line> {
    let output = compare(scenario, &runs.to_string(), None, None);
    let report = String::from_utf8(output.stdout).expect("UTF-8 report");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{report}");
    assert_eq!(output.status.code(), Some(0), "{report}");
    for expected in [
        "HORIZON-PQ lab compare\n",
        &format!("\nScenario: {scenario}\n"),
        &format!("\nRuns per group: {runs}\n"),
        "\nProvider: OpenSSL ",
        "\nGroup x25519 (classical, IANA 0x001D)\n",
        "\nGroup X25519MLKEM768 (hybrid, IANA 0x11EC)\n",
        &format!("\n  Attempts: {runs}\n"),
        "\n  Unexpected outcomes: 0\n",
        "\n\nExperiment duration: ",
        "\n\nMeasurement notes:\n",
    ] {
        assert!(report.contains(expected), "{expected:?} in {report}");
    }
    let lines = attempts(&report);
    assert_eq!(lines.len(), 2 * runs, "{report}");
    for (index, line) in lines.iter().enumerate() {
        let group = ["x25519", "X25519MLKEM768"][index / runs];
        assert_eq!(line.group, group, "{report}");
        match line.outcome.as_str() {
            "VERIFIED" => {
                assert_eq!(line.negotiated, group, "{report}");
                assert!(!line.injected && line.up > 0 && line.down > 0, "{report}");
            }
            "INJECTED_TERMINATION" => {
                assert_eq!(line.negotiated, "none", "{report}");
                assert!(line.injected, "{report}");
            }
            other => panic!("unexpected {other}: {report}"),
        }
    }
    lines
}

#[track_caller]
fn all_verified(lines: &[Line]) {
    assert!(
        lines.iter().all(|line| line.outcome == "VERIFIED"),
        "{lines:?}"
    );
}

#[test]
fn baseline_verifies_both_groups_in_every_run() {
    all_verified(&experiment("baseline", 3));
}

#[test]
fn latency_and_chunking_still_verify_both_groups() {
    all_verified(&experiment("latency", 1));
    all_verified(&experiment("chunking", 1));
}

#[test]
fn byte_budget_never_forwards_more_than_the_budget_when_it_triggers() {
    for line in experiment("byte-budget", 1) {
        if line.injected {
            assert!(line.up <= 1024, "{line:?}");
        }
    }
}

#[test]
fn disconnect_ends_every_attempt_before_any_server_byte() {
    for line in experiment("disconnect", 1) {
        assert_eq!(line.outcome, "INJECTED_TERMINATION", "{line:?}");
        assert_eq!(line.down, 0, "{line:?}");
    }
}

#[test]
fn full_stdout_is_exit_1() {
    let full = File::options()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let output = compare("baseline", "1", None, Some(full));
    assert_eq!(output.status.code(), Some(1));
}

// ------------------------------------------------------------ providers

fn real_openssl() -> PathBuf {
    env::split_paths(&env::var_os("PATH").expect("PATH"))
        .map(|directory| directory.join("openssl"))
        .find(|candidate| candidate.is_file())
        .expect("openssl on PATH")
}

/// A directory holding an `openssl` shell script, to be alone on PATH. The
/// script runs without an environment, so it uses builtins and full paths.
/// `{real}` and `{here}` stand for the real provider and the directory.
fn provider(script: &str) -> TempDir {
    let directory = TempDir::new();
    let path = directory.0.join("openssl");
    let script = script
        .replace("{real}", real_openssl().to_str().expect("UTF-8 path"))
        .replace("{here}", directory.0.to_str().expect("UTF-8 path"));
    fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    directory
}

#[track_caller]
fn failure_with(provider: &TempDir, message: &str) {
    let output = compare("baseline", "1", Some(&provider.0), None);
    assert_output(&output, "", &format!("error: {message}\n"), 1);
}

#[test]
fn missing_or_unsupported_provider_is_exit_1() {
    let empty = TempDir::new();
    failure_with(
        &empty,
        "TLS provider not found: no 'openssl' executable on PATH",
    );
    failure_with(
        &provider("echo 'OpenSSL 3.4.9 1 Jan 2025'"),
        "unsupported TLS provider: OpenSSL 3.5.0 or later is required",
    );
}

#[test]
fn certificate_creation_failure_is_exit_1() {
    let fake = provider("[ \"$1\" = version ] && { echo 'OpenSSL 4.0.3 x'; exit 0; }\nexit 1");
    failure_with(&fake, "cannot create laboratory certificates");
}

#[test]
fn a_server_that_does_not_listen_is_a_laboratory_failure() {
    for server in ["exit 0", "echo 'ACCEPT 0.0.0.0:4433'; exit 0"] {
        let fake = provider(&format!(
            "case \"$1\" in\n\
             version) echo 'OpenSSL 4.0.3 x' ;;\n\
             s_server) {server} ;;\n\
             *) exec {{real}} \"$@\" ;;\n\
             esac"
        ));
        failure_with(
            &fake,
            "laboratory failure in x25519 attempt 1: laboratory server did not start",
        );
    }
}

#[test]
fn client_output_beyond_the_limit_is_a_laboratory_failure() {
    let fake = provider(
        "[ \"$1\" = s_client ] && while :; do echo 0123456789012345678901234567890; done\n\
         exec {real} \"$@\"",
    );
    failure_with(
        &fake,
        "laboratory failure in x25519 attempt 1: TLS client output exceeded 262144 bytes and was terminated",
    );
}

#[test]
fn a_client_that_does_not_finish_is_a_laboratory_failure() {
    let fake = provider(
        "[ \"$1\" = s_client ] && exec /usr/bin/sleep 60\n\
         exec {real} \"$@\"",
    );
    failure_with(
        &fake,
        "laboratory failure in x25519 attempt 1: TLS client did not finish within its deadline and was terminated",
    );
}

#[test]
fn verification_failures_are_reported_in_full_with_exit_1() {
    // The real provider, additionally required to match a wrong name.
    let fake = provider(
        "[ \"$1\" = s_client ] && exec {real} \"$@\" -verify_hostname wrong.invalid\n\
         exec {real} \"$@\"",
    );
    let output = compare("baseline", "1", Some(&fake.0), None);
    let report = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: 2 unexpected attempt outcome(s)\n",
        "{report}"
    );
    assert_eq!(output.status.code(), Some(1));
    let lines = attempts(&report);
    assert_eq!(lines.len(), 2, "{report}");
    for line in lines {
        assert_eq!(line.outcome, "VERIFICATION_FAILED", "{report}");
        assert_eq!(line.negotiated, "none", "{report}");
    }
    assert!(
        report.contains("VERIFICATION_FAILED (provider verify code 62: hostname mismatch)"),
        "{report}"
    );
    assert!(report.contains("  Verified attempts (n=0): no aggregates\n"));
}

#[test]
fn provider_arguments_and_laboratory_files_are_exactly_as_specified() {
    // Records every command line and what the directory holds for a server.
    let fake = provider(
        "echo \"$@\" >> {here}/log\n\
         [ \"$1\" = s_server ] && /usr/bin/ls \"${7%/*}\" >> {here}/files\n\
         exec {real} \"$@\"",
    );
    let output = compare("baseline", "1", Some(&fake.0), None);
    assert_eq!(output.status.code(), Some(0));

    let log = fs::read_to_string(fake.0.join("log")).expect("log");
    let calls: Vec<&str> = log.lines().collect();
    assert_eq!(calls.len(), 1 + 3 + 2 * 2, "{log}");
    assert_eq!(calls[0], "version");
    let directory = calls[3]
        .rsplit_once(" -out ")
        .and_then(|(_, out)| out.strip_suffix("/server.pem"))
        .expect("certificate path");
    assert!(directory.contains("/horizon-pq-lab-"), "{directory}");
    let d = directory;
    assert_eq!(
        calls[1],
        format!(
            "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout {d}/ca.key -out {d}/ca.pem -days 1 -subj /CN=HORIZON-PQ laboratory CA -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign"
        )
    );
    assert_eq!(
        calls[2],
        format!(
            "req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout {d}/server.key -out {d}/server.csr -subj /CN=HORIZON-PQ laboratory server -addext subjectAltName=IP:127.0.0.1 -addext extendedKeyUsage=serverAuth -addext basicConstraints=critical,CA:FALSE"
        )
    );
    assert_eq!(
        calls[3],
        format!(
            "x509 -req -in {d}/server.csr -CA {d}/ca.pem -CAkey {d}/ca.key -set_serial 1 -days 1 -copy_extensions copyall -out {d}/server.pem"
        )
    );
    for (pair, group) in calls[4..].chunks(2).zip(["x25519", "X25519MLKEM768"]) {
        assert_eq!(
            pair[0],
            format!(
                "s_server -accept 127.0.0.1:0 -naccept 1 -cert {d}/server.pem -key {d}/server.key -tls1_3 -groups {group} -num_tickets 0 -no_cache"
            )
        );
        let port = pair[1]
            .strip_prefix("s_client -connect 127.0.0.1:")
            .and_then(|rest| rest.split_once(' '))
            .expect("client call");
        assert!(port.0.parse::<u16>().is_ok_and(|port| port != 0));
        assert_eq!(
            port.1,
            format!(
                "-4 -noservername -verify_ip 127.0.0.1 -verify_return_error -tls1_3 -groups {group} -brief -CAfile {d}/ca.pem -no-CApath -no-CAstore"
            )
        );
    }
    // The CA key and the request are gone before the first attempt.
    let files = fs::read_to_string(fake.0.join("files")).expect("files");
    assert_eq!(files, "ca.pem\nserver.key\nserver.pem\n".repeat(2));
}

#[test]
fn a_client_refused_by_the_relay_is_a_laboratory_failure() {
    // The real client, sent to a port without a listener: it never reaches
    // the relay, as when another process took the relay's one connection.
    let fake = provider(
        "[ \"$1\" = s_client ] && exec {real} \"$@\" -connect 127.0.0.1:1\n\
         exec {real} \"$@\"",
    );
    failure_with(
        &fake,
        "laboratory failure in x25519 attempt 1: TLS client could not connect to the relay",
    );
}

#[test]
fn a_relative_tmpdir_is_refused_and_nothing_is_created() {
    let cwd = TempDir::new();
    fs::create_dir(cwd.0.join("tmp")).expect("create");
    let output = binary()
        .args(["lab", "compare", "--scenario", "baseline", "--runs", "1"])
        .current_dir(&cwd.0)
        .env("TMPDIR", "tmp")
        .output()
        .expect("failed to execute horizon-pq");
    assert_output(
        &output,
        "",
        "error: cannot create laboratory directory\n",
        1,
    );
    assert_eq!(fs::read_dir(cwd.0.join("tmp")).expect("read").count(), 0);
}

#[test]
fn a_client_queued_behind_another_peer_is_never_an_experiment_outcome() {
    // Before the real client, another connection takes the relay's only
    // accept and sends enough to trigger the byte budget.
    let fake = provider(
        "[ \"$1\" = s_client ] && exec /usr/bin/bash -c '\n\
         exec 3<>\"/dev/tcp/127.0.0.1/$1\"; printf %02000d 0 >&3; shift; exec \"$@\"\n\
         ' bash \"${3##*:}\" {real} \"$@\"\n\
         exec {real} \"$@\"",
    );
    let output = compare("byte-budget", "1", Some(&fake.0), None);
    assert_output(
        &output,
        "",
        "error: laboratory failure in x25519 attempt 1: TLS client did not finish within its deadline and was terminated\n",
        1,
    );
}
