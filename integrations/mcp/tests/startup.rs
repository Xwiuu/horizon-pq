//! AC6: startup refuses unsafe configuration with exit 2 and an empty stdout.
mod common;
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn refuse(args: &[String], home: &Path, why: &str) {
    let (code, out, err) = run_cli(args, home, &[]);
    assert_eq!(code, Some(2), "{why}: expected exit 2, stderr={err:?}");
    assert!(out.is_empty(), "{why}: stdout must stay empty, got {out:?}");
    assert!(!err.is_empty(), "{why}: a diagnostic is required on stderr");
}

fn base() -> (Tmp, std::path::PathBuf, std::path::PathBuf) {
    let t = Tmp::new();
    let root = t.dir("root");
    let home = t.dir("home");
    (t, root, home)
}

#[test]
fn ac6_usage_errors() {
    let (_t, root, home) = base();
    let core = core_bin();
    let a = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    refuse(&[], &home, "no arguments");
    refuse(&a(&["--root", &s(&root)]), &home, "missing --binary");
    refuse(&a(&["--binary", &s(&core)]), &home, "missing --root");
    refuse(&a(&["--root"]), &home, "--root without value");
    refuse(
        &a(&["--root", &s(&root), "--binary", &s(&core), "--bogus"]),
        &home,
        "unknown flag",
    );
    refuse(
        &a(&["--root", &s(&root), "--binary", &s(&core), "stray"]),
        &home,
        "stray positional",
    );
    refuse(
        &a(&[
            "--root",
            &s(&root),
            "--root",
            &s(&root),
            "--binary",
            &s(&core),
        ]),
        &home,
        "duplicate --root",
    );
    refuse(
        &a(&[
            "--root",
            &s(&root),
            "--binary",
            &s(&core),
            "--binary",
            &s(&core),
        ]),
        &home,
        "duplicate --binary",
    );
    for bad in ["0", "601", "-1", "abc", "", "1.5"] {
        refuse(
            &a(&[
                "--root",
                &s(&root),
                "--binary",
                &s(&core),
                "--timeout-secs",
                bad,
            ]),
            &home,
            "timeout",
        );
    }
    for bad in ["1023", "4194305", "0", "x"] {
        refuse(
            &a(&[
                "--root",
                &s(&root),
                "--binary",
                &s(&core),
                "--max-output-bytes",
                bad,
            ]),
            &home,
            "max-output",
        );
    }
    refuse(
        &a(&[
            "--root",
            &s(&root),
            "--binary",
            &s(&core),
            "--timeout-secs",
            "5",
            "--timeout-secs",
            "6",
        ]),
        &home,
        "dup timeout",
    );
}

#[test]
fn ac6_root_validation() {
    let (t, root, home) = base();
    let core = s(&core_bin());
    let r = |root: &str| {
        vec![
            "--root".to_string(),
            root.to_string(),
            "--binary".to_string(),
            core.clone(),
        ]
    };
    refuse(&r("relative/dir"), &home, "relative root");
    refuse(&r("."), &home, "dot root");
    refuse(&r(""), &home, "empty root");
    refuse(&r("/"), &home, "filesystem root");
    refuse(&r("/nonexistent-hpq-dir-xyz"), &home, "missing root");
    refuse(&r(&s(&home)), &home, "root equal to HOME");
    refuse(
        &r(&format!("{}/", s(&home))),
        &home,
        "root equal to HOME with slash",
    );
    refuse(&r(&s(t.path())), &home, "root is an ancestor of HOME");
    let file = t.file("afile", "x");
    refuse(&r(&s(&file)), &home, "root is a file");
    let link = t.path().join("homelink");
    std::os::unix::fs::symlink(&home, &link).unwrap();
    refuse(&r(&s(&link)), &home, "symlink to HOME");
    let _ = root;
}

#[test]
fn ac6_binary_validation() {
    let (t, root, home) = base();
    let b = |bin: &str| {
        vec![
            "--root".to_string(),
            s(&root),
            "--binary".to_string(),
            bin.to_string(),
        ]
    };
    refuse(
        &b("horizon-pq"),
        &home,
        "relative bare name (no PATH search)",
    );
    refuse(&b("./horizon-pq"), &home, "relative path");
    refuse(&b(""), &home, "empty binary");
    refuse(&b("/nonexistent/horizon-pq"), &home, "missing binary");
    refuse(&b(&s(t.path())), &home, "binary is a directory");
    let plain = t.file("plain", "#!/bin/sh\necho 'horizon-pq 0.2.0'\n");
    refuse(&b(&s(&plain)), &home, "not executable");
    let d = t.dir("fakes");
    for (name, line) in [
        ("v019", "echo 'horizon-pq 0.1.9'"),
        ("v040", "echo 'horizon-pq 0.4.0'"),
        ("v0100", "echo 'horizon-pq 0.10.0'"),
        ("garbage", "echo 'hello world'"),
        ("empty", "true"),
        ("extra", "echo 'horizon-pq 0.2.0 extra'"),
        ("extra3", "echo 'horizon-pq 0.3.0 extra'"),
        ("suffix", "echo 'horizon-pq 0.2.0-evil'"),
        ("suffix3", "echo 'horizon-pq 0.3.0-evil'"),
        ("other", "echo 'other-tool 0.2.0'"),
        ("other3", "echo 'other-tool 0.3.0'"),
        ("multi", "echo 'horizon-pq 0.2.0'; echo more"),
        ("multi3", "echo 'horizon-pq 0.3.0'; echo more"),
        ("nonnum", "echo 'horizon-pq 0.2.x'"),
        ("nonnum3", "echo 'horizon-pq 0.3.x'"),
        ("nopatch", "echo 'horizon-pq 0.3'"),
        ("nopatchdot", "echo 'horizon-pq 0.3.'"),
        ("lead", "echo ' horizon-pq 0.3.0'"),
        ("trail", "echo 'horizon-pq 0.3.0 '"),
        ("tenpatch", "echo 'horizon-pq 0.3.1234567890'"),
        ("major", "echo 'horizon-pq 1.2.0'"),
    ] {
        let p = fake(&d, name, line, "exit 0");
        refuse(&b(&s(&p)), &home, name);
    }
    let failing = fake(&d, "failing", "echo 'horizon-pq 0.2.0'; exit 3", "exit 0");
    refuse(&b(&s(&failing)), &home, "version check exits non-zero");
    let failing3 = fake(&d, "failing3", "echo 'horizon-pq 0.3.0'; exit 3", "exit 0");
    refuse(&b(&s(&failing3)), &home, "0.3 version check exits non-zero");
    // a binary planted in the project root is not found by name
    t.file("root/horizon-pq", "x");
    std::fs::set_permissions(
        root.join("horizon-pq"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    refuse(&b("horizon-pq"), &home, "planted binary by name");
    // a symlink to a good binary is resolved and accepted
    let ok = fake_ok(&d, "good", "exit 0");
    let ln = d.join("good-link");
    std::os::unix::fs::symlink(&ok, &ln).unwrap();
    let mut srv = Server::start(&Opts::new(&root, &ln));
    assert!(srv.initialize().get("result").is_some());
}

#[test]
fn ac6_valid_start_and_patch_versions() {
    let (t, root, home) = base();
    let d = t.dir("fakes");
    for v in [
        "0.2.0",
        "0.2.7",
        "0.2.15",
        "0.3.0",
        "0.3.7",
        "0.3.123456789",
    ] {
        let p = fake(
            &d,
            &format!("v{v}"),
            &format!("echo 'horizon-pq {v}'"),
            "exit 0",
        );
        let mut srv = Server::start(&Opts::new(&root, &p));
        assert!(srv.initialize().get("result").is_some(), "{v}");
        let r = srv.call("hpq_version", serde_json::json!({}));
        assert_eq!(structured(&r)["tool_version"], format!("horizon-pq {v}"));
    }
    let o = Opts::new(&root, &core_bin())
        .arg("--timeout-secs")
        .arg("600")
        .arg("--max-output-bytes")
        .arg("4194304");
    let mut srv = Server::start(&o);
    assert!(srv.initialize().get("result").is_some());
    // No client at all: the server never writes anything to stdout.
    let args = [
        "--root".to_string(),
        s(&root),
        "--binary".to_string(),
        s(&core_bin()),
    ];
    let (code, out, _) = run_cli(&args, &home, &[]);
    assert_ne!(code, Some(2));
    assert!(out.is_empty(), "stdout must carry protocol only");
}

#[test]
fn ac6_help_and_version_go_to_stdout_and_exit_0() {
    let (_t, _root, home) = base();
    for flag in ["--help", "--version"] {
        let (code, out, _) = run_cli(&[flag.to_string()], &home, &[]);
        assert_eq!(code, Some(0), "{flag}");
        assert!(out.contains("horizon-pq-mcp"), "{flag}: {out:?}");
    }
    let (_, out, _) = run_cli(&["--help".into()], &home, &[]);
    assert!(
        out.contains("--root")
            && out.contains("--binary")
            && out.contains("--timeout-secs")
            && out.contains("--max-output-bytes")
    );
}

#[test]
fn ac6_configuration_is_not_taken_from_the_environment() {
    let (_t, root, home) = base();
    let (code, out, _) = run_cli(
        &[],
        &home,
        &[
            ("HPQ_ROOT", &s(&root)),
            ("HPQ_BINARY", &s(&core_bin())),
            ("ROOT", &s(&root)),
        ],
    );
    assert_eq!(code, Some(2));
    assert!(out.is_empty());
}

/// The home directory from the passwd database, as the server sees it.
fn passwd_home() -> Option<std::path::PathBuf> {
    use std::ffi::CStr;
    let mut buf = vec![0u8; 16384];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: buffers outlive the call; pw_dir is read before `buf` is dropped.
    unsafe {
        if libc::getpwuid_r(
            libc::geteuid(),
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut res,
        ) != 0
            || res.is_null()
        {
            return None;
        }
        let dir = CStr::from_ptr(pwd.pw_dir).to_str().ok()?.to_string();
        std::path::Path::new(&dir).canonicalize().ok()
    }
}

#[test]
fn sec02_home_refusal_does_not_depend_on_the_home_variable() {
    let Some(home) = passwd_home().filter(|h| h.parent().is_some()) else {
        eprintln!("skipped: no usable passwd home directory");
        return;
    };
    let core = s(&core_bin());
    for root in [home.clone(), home.parent().unwrap().to_path_buf()] {
        if root.parent().is_none() {
            continue;
        }
        let args = vec![
            "--root".to_string(),
            s(&root),
            "--binary".to_string(),
            core.clone(),
        ];
        refuse(
            &args,
            Path::new("/nonexistent"),
            "root is the passwd home (HOME bogus)",
        );
    }
}
