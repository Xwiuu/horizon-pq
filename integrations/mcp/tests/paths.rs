//! AC10: the workspace boundary.
mod common;
use common::*;
use serde_json::{Value, json};
use std::os::unix::fs::symlink;
use std::process::Command;

const CANARY: &str = "CANARY-SECRET-TOKEN-7f3a9 RSA";

struct W {
    t: Tmp,
    root: std::path::PathBuf,
    rec: std::path::PathBuf,
    bin: std::path::PathBuf,
}

fn world() -> W {
    let t = Tmp::new();
    let root = t.dir("root");
    t.dir("root-evil");
    t.file("root-evil/canary.py", CANARY);
    t.file("outside/canary.py", CANARY);
    make_project(&root);
    t.dir("root/real/ok");
    t.file("root/file.txt", "plain");
    symlink(t.path().join("outside"), root.join("link-dir")).unwrap();
    symlink(t.path().join("outside/canary.py"), root.join("link-file")).unwrap();
    t.dir("root/sub");
    symlink(t.path().join("outside"), root.join("sub/link")).unwrap();
    symlink(root.join("real"), root.join("inner-link")).unwrap(); // inside root, still refused
    let st = Command::new("mkfifo")
        .arg(root.join("fifo"))
        .status()
        .unwrap();
    assert!(st.success());
    let aux = t.dir("aux");
    let rec = aux.join("rec.bin");
    let bin = recorder(&aux, &rec);
    W { t, root, rec, bin }
}

fn long(n: usize) -> String {
    "a".repeat(n)
}

#[test]
fn ac10_path_attacks_are_refused_before_core_runs() {
    let w = world();
    let mut s = started(&w.root, &w.bin);
    let abs_evil = w.t.path().join("root-evil").display().to_string();
    let abs_root = w.root.display().to_string();
    let attacks: Vec<(&str, String)> = vec![
        ("dotdot", "..".into()),
        ("deep dotdot", "a/../..".into()),
        ("dotdot inside", "real/../real".into()),
        ("dotdot sibling", "../root-evil".into()),
        ("dotdot sibling2", "../outside".into()),
        ("absolute etc", "/etc".into()),
        ("absolute root itself", abs_root.clone()),
        ("absolute sibling prefix", abs_evil),
        ("absolute inside root", format!("{abs_root}/real")),
        ("tilde", "~".into()),
        ("tilde path", "~/x".into()),
        ("tilde user", "~root".into()),
        ("symlink dir", "link-dir".into()),
        ("symlink dir child", "link-dir/x".into()),
        ("symlink file", "link-file".into()),
        ("symlink in middle", "sub/link".into()),
        ("symlink in middle deeper", "sub/link/x".into()),
        ("symlink inside root", "inner-link".into()),
        ("symlink inside root deeper", "inner-link/ok".into()),
        ("regular file", "file.txt".into()),
        ("file child", "file.txt/x".into()),
        ("fifo", "fifo".into()),
        ("nul", "re\u{0}al".into()),
        ("empty", "".into()),
        ("too long", long(513)),
        ("max+1 deep", format!("{}/b", long(300))),
        ("backslash", "real\\ok".into()),
        ("dot component", "./real".into()),
        ("dot component inner", "real/./ok".into()),
        ("double slash", "real//ok".into()),
        ("trailing slash", "real/".into()),
        ("leading slash", "/real".into()),
        ("missing", "does-not-exist".into()),
        ("missing child", "real/missing".into()),
        ("control char", "re\u{7}al".into()),
        ("tab", "re\tal".into()),
        ("newline", "real\n".into()),
        ("del", "re\u{7f}al".into()),
        ("windows drive", "C:\\x".into()),
        ("url", "file:///etc".into()),
    ];
    for (why, p) in &attacks {
        for tool in ["hpq_scan", "hpq_migrate_analyze"] {
            let r = s.call(tool, json!({"path": p}));
            assert!(is_error(&r), "{why}: {p:?} must be refused: {r}");
            assert_eq!(status(&r), "invalid_arguments", "{why}: {p:?}");
            assert!(
                !r.to_string().contains("CANARY-SECRET"),
                "{why}: canary leaked"
            );
        }
        let r = s.call("hpq_risk_scan", json!({"path": p,"confidentiality_years":1,"migration_years":1,"horizon_years":1,"exposure":"unknown","usage":"unknown"}));
        assert_eq!(status(&r), "invalid_arguments", "{why}");
        let r = s.call(
            "hpq_ci_report",
            json!({"path": p,"profile":"compatibility","usage":"unknown"}),
        );
        assert_eq!(status(&r), "invalid_arguments", "{why}");
    }
    assert!(
        recorded(&w.rec).is_empty(),
        "Core must not run: {:?}",
        recorded(&w.rec)
    );
    s.assert_stdout_clean();
}

#[test]
fn ac10_valid_relative_paths_pass_and_nothing_else_does() {
    let w = world();
    let mut s = started(&w.root, &w.bin);
    for p in [".", "real", "real/ok", "src"] {
        let r = s.call("hpq_scan", json!({"path": p}));
        assert_eq!(status(&r), "completed", "{p}: {r}");
    }
    let calls = recorded(&w.rec);
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0], ["scan", "."]);
    assert_eq!(calls[2], ["scan", "real/ok"]);
}

#[test]
fn ac10_sibling_prefix_is_not_inside_the_root() {
    let w = world();
    // A sibling whose name has the root's name as a string prefix.
    let mut s = started(&w.root, &w.bin);
    let r = s.call("hpq_scan", json!({"path":"../root-evil"}));
    assert_eq!(status(&r), "invalid_arguments");
    let r = s.call(
        "hpq_scan",
        json!({"path": w.t.path().join("root-evil").display().to_string()}),
    );
    assert_eq!(status(&r), "invalid_arguments");
    assert!(recorded(&w.rec).is_empty());
}

#[test]
fn ac10_real_core_never_reads_the_canary() {
    let w = world();
    let mut s = started(&w.root, &core_bin());
    for tool_args in [
        ("hpq_scan", json!({"path":"link-dir"})),
        ("hpq_scan", json!({"path":"../outside"})),
        ("hpq_migrate_analyze", json!({"path":"sub/link"})),
    ] {
        let r = s.call(tool_args.0, tool_args.1);
        assert_eq!(status(&r), "invalid_arguments");
        assert!(!r.to_string().contains("CANARY-SECRET"));
    }
    // a scan of the whole root skips symlinks (Core behaviour) and never shows the canary
    let r = s.call("hpq_scan", json!({"path":"."}));
    assert!(!r.to_string().contains("CANARY-SECRET"));
    assert!(!r.to_string().contains("outside"));
}

#[test]
fn ac10_attempts_to_change_root_or_binary_are_unknown_fields() {
    let w = world();
    let mut s = started(&w.root, &w.bin);
    for field in [
        "root",
        "cwd",
        "binary",
        "workdir",
        "directory",
        "env",
        "args",
        "argv",
        "command",
        "shell",
        "timeout_secs",
        "max_output_bytes",
        "mode",
        "fail_on",
    ] {
        for tool in ["hpq_scan", "hpq_version", "hpq_registry_list"] {
            let mut args = if tool == "hpq_scan" {
                json!({"path":"."})
            } else {
                json!({})
            };
            args[field] = Value::String("/".into());
            let r = s.call(tool, args);
            assert_eq!(status(&r), "invalid_arguments", "{tool} {field}");
            assert!(is_error(&r));
        }
    }
    assert!(recorded(&w.rec).is_empty());
}

#[test]
fn ac10_symlinked_root_given_at_startup_is_canonicalized() {
    let w = world();
    let link = w.t.path().join("rootlink");
    symlink(&w.root, &link).unwrap();
    let mut s = started(&link, &w.bin);
    let r = s.call("hpq_scan", json!({"path":"real"}));
    assert_eq!(status(&r), "completed", "{r}");
    let r = s.call("hpq_scan", json!({"path":"link-dir"}));
    assert_eq!(status(&r), "invalid_arguments");
}
