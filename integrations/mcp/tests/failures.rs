//! AC7, AC8, AC9: Core failure handling, timeout, cancellation, cleanup, limits.
mod common;
use common::*;
use serde_json::json;
use std::time::{Duration, Instant};

struct Env {
    _t: Tmp,
    root: std::path::PathBuf,
    aux: std::path::PathBuf,
}
fn env() -> Env {
    let t = Tmp::new();
    let root = t.dir("root");
    let aux = t.dir("aux");
    make_project(&root);
    Env { _t: t, root, aux }
}

#[test]
fn ac7_exit_status_mapping() {
    let e = env();
    let cases: [(&str, &str, &str, bool); 7] = [
        ("echo out; echo err >&2; exit 0", "completed", "0", false),
        (
            "echo partial-out; echo limit-err >&2; exit 1",
            "incomplete",
            "1",
            true,
        ),
        ("echo bad usage >&2; exit 2", "invalid_arguments", "2", true),
        ("exit 3", "execution_failure", "3", true),
        ("exit 7", "execution_failure", "7", true),
        ("exit 255", "execution_failure", "255", true),
        ("exit 126", "execution_failure", "126", true),
    ];
    for (i, (body, st, code, err)) in cases.iter().enumerate() {
        let bin = fake_ok(&e.aux, &format!("f{i}"), body);
        let mut s = started(&e.root, &bin);
        let r = s.call("hpq_scan", json!({"path":"."}));
        let sc = structured(&r);
        assert_eq!(sc["execution_status"], *st, "{body}: {sc}");
        assert_eq!(sc["exit_code"].to_string(), *code);
        assert_eq!(is_error(&r), *err);
        assert_eq!(sc["truncated"], false);
    }
    // stdout/stderr of a failing run are preserved, not replaced
    let bin = fake_ok(
        &e.aux,
        "keep",
        "echo partial-out; echo limit-err >&2; exit 1",
    );
    let mut s = started(&e.root, &bin);
    let sc = structured(&s.call("hpq_scan", json!({"path":"."}))).clone();
    assert_eq!(sc["stdout"], "partial-out\n");
    assert_eq!(sc["stderr"], "limit-err\n");
    s.assert_stdout_clean();
}

#[test]
fn ac7_signal_and_missing_binary_are_execution_failures() {
    let e = env();
    let bin = fake_ok(&e.aux, "sig", "echo before; kill -9 $$");
    let mut s = started(&e.root, &bin);
    let r = s.call("hpq_registry_list", json!({}));
    let sc = structured(&r);
    assert_eq!(sc["execution_status"], "execution_failure", "{sc}");
    assert_eq!(sc["exit_code"], serde_json::Value::Null);
    assert!(is_error(&r));
    // the binary disappears after startup: spawn failure, server survives
    let gone = fake_ok(&e.aux, "gone", "exit 0");
    let mut s = started(&e.root, &gone);
    std::fs::remove_file(&gone).unwrap();
    let r = s.call("hpq_registry_list", json!({}));
    assert_eq!(status(&r), "execution_failure");
    assert_eq!(structured(&r)["exit_code"], serde_json::Value::Null);
    assert!(is_error(&r));
    let r = s.call("hpq_registry_show", json!({"algorithm":"RSA"}));
    assert_eq!(status(&r), "execution_failure");
    s.assert_stdout_clean();
}

#[test]
fn ac7_real_incomplete_scan_is_reported_incomplete() {
    let e = env();
    let deep = e.root.join("deep");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("top.py"), "group = 'RSA'\n").unwrap();
    let mut p = deep.clone();
    for _ in 0..66 {
        p.push("d");
    }
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(p.join("deep.py"), "group = 'ECDSA'\n").unwrap();
    let mut s = started(&e.root, &core_bin());
    let r = s.call("hpq_scan", json!({"path":"deep"}));
    let sc = structured(&r);
    assert_eq!(sc["execution_status"], "incomplete", "{sc}");
    assert_eq!(sc["exit_code"], 1);
    assert!(is_error(&r));
    let (_, direct_out, _) = direct(&["scan", "deep"], &e.root);
    assert_eq!(sc["stdout"], json!(direct_out));
    assert!(
        sc["stdout"]
            .as_str()
            .unwrap()
            .contains("Status: INCOMPLETE")
    );
    assert!(
        sc["stdout"]
            .as_str()
            .unwrap()
            .contains("maximum directory depth (64)")
    );
    // the other deep-scan tools agree
    for (tool, args) in [
        ("hpq_migrate_analyze", json!({"path":"deep"})),
        (
            "hpq_ci_report",
            json!({"path":"deep","profile":"compatibility","usage":"unknown"}),
        ),
    ] {
        let r = s.call(tool, args);
        assert_eq!(status(&r), "incomplete", "{tool}");
        assert!(is_error(&r));
    }
}

const SLEEPER: &str =
    "echo $$ > \"$PIDDIR/child.pid\"\n/bin/sleep 300 &\necho $! > \"$PIDDIR/grand.pid\"\nwait";

fn sleeper(e: &Env) -> std::path::PathBuf {
    let body = SLEEPER.replace("$PIDDIR", &e.aux.display().to_string());
    fake_ok(&e.aux, "sleeper", &body)
}

fn assert_gone(e: &Env) {
    let child = read_pid(&e.aux.join("child.pid"), Duration::from_secs(5));
    let grand = read_pid(&e.aux.join("grand.pid"), Duration::from_secs(5));
    assert!(
        wait_until(Duration::from_secs(5), || !proc_exists(child)),
        "child {child} still present (zombie or alive)"
    );
    assert!(
        wait_until(Duration::from_secs(5), || !proc_alive(grand)),
        "grandchild {grand} still alive"
    );
}

#[test]
fn ac8_timeout_kills_the_whole_group_and_server_continues() {
    let e = env();
    let bin = sleeper(&e);
    let mut s = Server::start(&Opts::new(&e.root, &bin).arg("--timeout-secs").arg("1"));
    s.initialize();
    let t0 = Instant::now();
    let r = s.call("hpq_scan", json!({"path":"."}));
    assert!(t0.elapsed() < Duration::from_secs(15), "{:?}", t0.elapsed());
    let sc = structured(&r);
    assert_eq!(sc["execution_status"], "timeout", "{sc}");
    assert!(is_error(&r));
    assert_eq!(sc["exit_code"], serde_json::Value::Null);
    assert_gone(&e);
    // next call is served
    let v = s.call("hpq_version", json!({}));
    assert_eq!(status(&v), "completed");
    s.assert_stdout_clean();
}

#[test]
fn ac8_cancellation_notification_kills_the_child() {
    let e = env();
    let bin = sleeper(&e);
    let mut s = started(&e.root, &bin);
    let id = s.call_id("hpq_scan", json!({"path":"."}));
    let _ = read_pid(&e.aux.join("grand.pid"), Duration::from_secs(10));
    s.send(&json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id,"reason":"test"}}));
    assert_gone(&e);
    let v = s.call("hpq_version", json!({}));
    assert_eq!(status(&v), "completed");
    s.assert_stdout_clean();
}

#[test]
fn ac8_client_disconnect_kills_the_child_and_reaps() {
    let e = env();
    let bin = sleeper(&e);
    let mut s = started(&e.root, &bin);
    let _ = s.call_id("hpq_scan", json!({"path":"."}));
    let _ = read_pid(&e.aux.join("grand.pid"), Duration::from_secs(10));
    s.close_stdin();
    let st = s
        .wait_exit(Duration::from_secs(15))
        .expect("server exits after EOF");
    assert!(st.success(), "{st:?}");
    assert_gone(&e);
}

#[test]
fn ac8_requests_beyond_the_queue_are_busy() {
    let e = env();
    let bin = sleeper(&e);
    let mut s = started(&e.root, &bin);
    let mut ids = vec![];
    for _ in 0..10 {
        ids.push(s.call_id("hpq_scan", json!({"path":"."})));
    }
    // 1 running + 8 waiting are accepted; the 10th is refused at once.
    let first = s
        .next_message(Duration::from_secs(10))
        .expect("an immediate answer");
    assert_eq!(first["id"], json!(ids[9]), "{first}");
    assert_eq!(status(&first["result"]), "busy");
    assert!(is_error(&first["result"]));
    assert_eq!(
        structured(&first["result"])["exit_code"],
        serde_json::Value::Null
    );
    s.close_stdin();
    let _ = s.wait_exit(Duration::from_secs(20)).expect("exit");
    assert_gone(&e);
}

#[test]
fn ac9_output_overflow_is_never_completed() {
    let e = env();
    for (body, stream) in [
        ("/usr/bin/yes AAAAAAAAAAAAAAAA", "stdout"),
        ("/usr/bin/yes EEEEEEEEEEEEEEEE >&2", "stderr"),
        ("/usr/bin/yes AAAAAAAA | /usr/bin/head -c 100000", "stdout"),
    ] {
        let bin = fake_ok(&e.aux, "flood", body);
        let mut s = Server::start(
            &Opts::new(&e.root, &bin)
                .arg("--max-output-bytes")
                .arg("2048"),
        );
        s.initialize();
        let t0 = Instant::now();
        let r = s.call("hpq_scan", json!({"path":"."}));
        assert!(t0.elapsed() < Duration::from_secs(15));
        let sc = structured(&r);
        assert_eq!(
            sc["execution_status"], "output_limit_exceeded",
            "{body}: {}",
            sc["execution_status"]
        );
        assert_eq!(sc["truncated"], true);
        assert!(is_error(&r));
        let text = sc[stream].as_str().unwrap();
        assert!(
            !text.is_empty() && text.len() <= 2048,
            "{stream} len {}",
            text.len()
        );
        // the server keeps serving
        let v = s.call("hpq_version", json!({}));
        assert_eq!(status(&v), "completed");
    }
}

#[test]
fn ac9_output_at_the_limit_is_not_truncated() {
    let e = env();
    let bin = fake_ok(
        &e.aux,
        "exact",
        "/usr/bin/head -c 1024 /dev/zero | /usr/bin/tr '\\0' 'a'",
    );
    let mut s = Server::start(
        &Opts::new(&e.root, &bin)
            .arg("--max-output-bytes")
            .arg("1024"),
    );
    s.initialize();
    let r = s.call("hpq_scan", json!({"path":"."}));
    let sc = structured(&r);
    assert_eq!(sc["execution_status"], "completed", "{sc}");
    assert_eq!(sc["truncated"], false);
    assert_eq!(sc["stdout"].as_str().unwrap().len(), 1024);
}
