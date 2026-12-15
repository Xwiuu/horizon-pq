//! SEC-01: a signalled server must not leave the Core child or its process
//! group behind. SIGKILL cannot be handled; it is covered for the direct child
//! only, through PR_SET_PDEATHSIG.
mod common;
use common::*;
use serde_json::json;
use std::time::Duration;

const SLEEPER: &str =
    "echo $$ > \"$PIDDIR/child.pid\"\n/bin/sleep 300 &\necho $! > \"$PIDDIR/grand.pid\"\nwait";

struct Running {
    _t: Tmp,
    server: Server,
    child: u32,
    grand: u32,
}

fn running_core() -> Running {
    let t = Tmp::new();
    let root = t.dir("root");
    let aux = t.dir("aux");
    make_project(&root);
    let bin = fake_ok(
        &aux,
        "sleeper",
        &SLEEPER.replace("$PIDDIR", &aux.display().to_string()),
    );
    let mut server = started(&root, &bin);
    let _ = server.call_id("hpq_scan", json!({"path":"."}));
    let child = read_pid(&aux.join("child.pid"), Duration::from_secs(10));
    let grand = read_pid(&aux.join("grand.pid"), Duration::from_secs(10));
    Running {
        _t: t,
        server,
        child,
        grand,
    }
}

fn signal(pid: u32, sig: i32) {
    // SAFETY: plain kill(2) on the pid of the server this test spawned.
    assert_eq!(unsafe { libc::kill(pid as i32, sig) }, 0);
}

fn handled(sig: i32, name: &str) {
    let mut r = running_core();
    signal(r.server.pid(), sig);
    let st = r
        .server
        .wait_exit(Duration::from_secs(15))
        .unwrap_or_else(|| panic!("server did not exit after {name}"));
    assert!(st.success(), "{name}: exit must be clean, got {st:?}");
    assert!(
        wait_until(Duration::from_secs(5), || !proc_exists(r.child)),
        "{name}: child {} still present",
        r.child
    );
    assert!(
        wait_until(Duration::from_secs(5), || !proc_alive(r.grand)),
        "{name}: grandchild {} still alive",
        r.grand
    );
}

#[test]
fn sec01_sigterm_kills_the_child_group_and_exits_cleanly() {
    handled(libc::SIGTERM, "SIGTERM");
}

#[test]
fn sec01_sigint_kills_the_child_group_and_exits_cleanly() {
    handled(libc::SIGINT, "SIGINT");
}

#[test]
fn sec01_sighup_kills_the_child_group_and_exits_cleanly() {
    handled(libc::SIGHUP, "SIGHUP");
}

#[test]
fn sec01_sigkill_kills_the_direct_child() {
    let mut r = running_core();
    signal(r.server.pid(), libc::SIGKILL);
    let _ = r.server.wait_exit(Duration::from_secs(5));
    let alive = wait_until(Duration::from_secs(5), || !proc_alive(r.child));
    // Clean up the grandchild, which PDEATHSIG does not reach.
    signal(r.grand, libc::SIGKILL);
    assert!(alive, "child {} survived SIGKILL of the server", r.child);
}

/// S20-RR1-01: a signal must stop a server that is still waiting for the
/// client's `initialize`; no child exists yet.
fn before_handshake(sig: i32, name: &str) {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    let mut server = Server::start(&Opts::new(&root, &core_bin()));
    // Let the server reach the handshake wait; send no input at all.
    std::thread::sleep(Duration::from_millis(700));
    signal(server.pid(), sig);
    let st = server
        .wait_exit(Duration::from_secs(3))
        .unwrap_or_else(|| panic!("server ignored {name} before the handshake"));
    assert!(st.success(), "{name}: exit must be clean, got {st:?}");
}

#[test]
fn rr1_01_sigterm_before_the_handshake_exits_cleanly() {
    before_handshake(libc::SIGTERM, "SIGTERM");
}

#[test]
fn rr1_01_sigint_before_the_handshake_exits_cleanly() {
    before_handshake(libc::SIGINT, "SIGINT");
}

#[test]
fn rr1_01_sighup_before_the_handshake_exits_cleanly() {
    before_handshake(libc::SIGHUP, "SIGHUP");
}

#[test]
fn rr1_01_eof_before_initialize_still_exits_1() {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    let mut server = Server::start(&Opts::new(&root, &core_bin()));
    server.close_stdin();
    let st = server
        .wait_exit(Duration::from_secs(5))
        .expect("server did not exit on EOF before initialize");
    assert_eq!(st.code(), Some(1), "got {st:?}");
}
