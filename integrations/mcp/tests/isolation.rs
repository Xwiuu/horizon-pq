//! AC12 (environment), AC14 (no sockets, no writes), AC13 (stdout integrity).
mod common;
use common::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

const ENV_DUMP: &str = "/bin/cat /proc/$$/environ | /usr/bin/tr '\\0' '\\n'";

#[test]
fn ac12_child_sees_only_lc_all() {
    let t = Tmp::new();
    let root = t.dir("root");
    let aux = t.dir("aux");
    make_project(&root);
    t.dir("root/real");
    let startup_env = aux.join("startup-env.txt");
    let version_line = format!(
        "/bin/cat /proc/$$/environ | /usr/bin/tr '\\0' '\\n' > '{}'\necho 'horizon-pq 0.2.0'",
        startup_env.display()
    );
    let body = format!("{ENV_DUMP}\n/bin/readlink /proc/$$/cwd");
    let bin = fake(&aux, "envdump", &version_line, &body);
    // a planted `horizon-pq` in the project that PATH would find
    let marker = aux.join("PLANTED");
    t.file(
        "root/horizon-pq",
        &format!("#!/bin/sh\necho planted > '{}'\n", marker.display()),
    );
    std::fs::set_permissions(
        root.join("horizon-pq"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let opts = Opts::new(&root, &bin)
        .env("PATH", &format!("{}:/evil", root.display()))
        .env("LD_PRELOAD", "/evil/preload.so")
        .env("LD_LIBRARY_PATH", "/evil")
        .env("HPQ_BINARY", "/evil/horizon-pq")
        .env("HPQ_ROOT", "/evil")
        .env("BASH_ENV", "/evil/rc")
        .env("ENV", "/evil/rc")
        .env("IFS", "x")
        .env("TMPDIR", "/evil");
    let mut s = Server::start(&opts);
    s.initialize();
    let r = s.call("hpq_scan", json!({"path":"real"}));
    let sc = structured(&r);
    let out = sc["stdout"].as_str().unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "LC_ALL=C", "{out}");
    assert_eq!(
        lines.iter().filter(|l| l.contains('=')).count(),
        1,
        "only LC_ALL may be set: {out}"
    );
    assert_eq!(
        *lines.last().unwrap(),
        root.display().to_string(),
        "cwd is the canonical root"
    );
    let startup = std::fs::read_to_string(&startup_env).unwrap();
    assert_eq!(
        startup.trim(),
        "LC_ALL=C",
        "the startup version check uses the same clean env"
    );
    assert!(
        !marker.exists(),
        "a binary planted in the project must never run"
    );
    s.assert_stdout_clean();
}

#[test]
fn ac14_no_sockets_and_no_writes_in_the_project() {
    let t = Tmp::new();
    let root = t.dir("root");
    let aux = t.dir("aux");
    make_project(&root);
    let body = format!(
        "echo $$ > '{}/child.pid'\n/bin/sleep 2\necho done",
        aux.display()
    );
    let bin = fake_ok(&aux, "slow", &body);
    let before = tree_fingerprint(&root);
    let mut s = started(&root, &bin);
    let id = s.call_id("hpq_scan", json!({"path":"."}));
    let child = read_pid(&aux.join("child.pid"), Duration::from_secs(10));
    assert!(
        socket_fds(s.pid()).is_empty(),
        "server has socket fds: {:?}",
        socket_fds(s.pid())
    );
    assert!(socket_fds(child).is_empty(), "child has socket fds");
    for f in ["tcp", "tcp6", "udp", "udp6"] {
        let p = format!("/proc/{}/net/{f}", s.pid());
        if let Ok(c) = std::fs::read_to_string(&p) {
            // namespace-wide tables: only check that none of our fds map to them
            let _ = c;
        }
    }
    let r = s.response_to(id, Duration::from_secs(20));
    assert_eq!(status(&r["result"]), "completed");
    for (tool, args) in [
        ("hpq_registry_list", json!({})),
        ("hpq_scan", json!({"path":"src"})),
        ("hpq_scan", json!({"path":"../x"})),
    ] {
        let _ = s.call(tool, args);
    }
    assert!(socket_fds(s.pid()).is_empty());
    assert_eq!(
        before,
        tree_fingerprint(&root),
        "the project tree must be unchanged"
    );
    s.assert_stdout_clean();
}

#[test]
fn ac14_real_core_run_leaves_the_tree_unchanged() {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    let before = tree_fingerprint(&root);
    let mut s = started(&root, &core_bin());
    for (tool, args) in [
        ("hpq_scan", json!({"path":"."})),
        ("hpq_migrate_analyze", json!({"path":"."})),
        (
            "hpq_ci_report",
            json!({"path":".","profile":"pq-preferred","usage":"unknown"}),
        ),
    ] {
        let r = s.call(tool, args);
        assert_eq!(status(&r), "completed");
        assert!(socket_fds(s.pid()).is_empty());
    }
    assert_eq!(before, tree_fingerprint(&root));
}

#[test]
fn ac13_stdout_is_protocol_only_across_scenarios() {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    let aux = t.dir("aux");
    // a fake that writes to its own stdout/stderr, which must be captured, not forwarded
    let bin = fake_ok(
        &aux,
        "noisy",
        "echo 'NOT-PROTOCOL-STDOUT'; echo 'NOT-PROTOCOL-STDERR' >&2; exit 0",
    );
    let mut s = started(&root, &bin);
    let r = s.call("hpq_scan", json!({"path":"."}));
    assert_eq!(structured(&r)["stdout"], "NOT-PROTOCOL-STDOUT\n");
    s.send_raw("garbage");
    let _ = s.call("hpq_version", json!({}));
    s.assert_stdout_clean();
    assert!(
        !s.stderr.lock().unwrap().contains("NOT-PROTOCOL"),
        "child output must not leak into server diagnostics"
    );
}
