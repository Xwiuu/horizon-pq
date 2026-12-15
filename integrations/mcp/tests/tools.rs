//! AC2, AC3, AC11: every tool against the real Core; invalid inputs; injection.
mod common;
use common::*;
use serde_json::{Value, json};

fn setup() -> (Tmp, std::path::PathBuf) {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    (t, root)
}

const SCEN: [(&str, &str); 5] = [
    ("confidentiality_years", "10"),
    ("migration_years", "5"),
    ("horizon_years", "15"),
    ("exposure", "possible"),
    ("usage", "confidentiality"),
];

fn scenario() -> Value {
    json!({"confidentiality_years":10,"migration_years":5,"horizon_years":15,"exposure":"possible","usage":"confidentiality"})
}

fn with(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

fn check_against_core(
    s: &mut Server,
    root: &std::path::Path,
    tool: &str,
    args: Value,
    argv: &[&str],
) {
    let res = s.call(tool, args);
    let (code, out, err) = direct(argv, root);
    let sc = structured(&res);
    assert_eq!(sc["exit_code"], json!(code), "{tool}: {sc}");
    assert_eq!(sc["stdout"], json!(out), "{tool}");
    assert_eq!(sc["stderr"], json!(err), "{tool}");
    assert_eq!(sc["truncated"], false);
    let (want_status, want_err) = match code {
        0 => ("completed", false),
        1 => ("incomplete", true),
        2 => ("invalid_arguments", true),
        _ => ("execution_failure", true),
    };
    assert_eq!(sc["execution_status"], want_status, "{tool}: {sc}");
    assert_eq!(is_error(&res), want_err, "{tool}");
    assert!(
        sc["tool_version"]
            .as_str()
            .unwrap()
            .starts_with("horizon-pq 0.2.")
    );
    let lim = sc["limitations"].as_array().unwrap();
    assert!(
        lim.len() >= 4
            && lim
                .iter()
                .all(|l| l.as_str().is_some_and(|s| !s.is_empty()))
    );
}

#[test]
fn ac2_each_tool_matches_the_real_core() {
    let (_t, root) = setup();
    let mut s = started(&root, &core_bin());
    let (_, ver, _) = direct(&["--version"], &root);

    let res = s.call("hpq_version", json!({}));
    assert_eq!(structured(&res)["stdout"], json!(ver));
    assert_eq!(structured(&res)["tool_version"], json!(ver.trim()));
    check_against_core(&mut s, &root, "hpq_version", json!({}), &["--version"]);
    check_against_core(
        &mut s,
        &root,
        "hpq_registry_list",
        json!({}),
        &["registry", "list"],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_registry_show",
        json!({"algorithm":"ML-KEM-768"}),
        &["registry", "show", "ML-KEM-768"],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_scan",
        json!({"path":"."}),
        &["scan", "."],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_scan",
        json!({"path":"src"}),
        &["scan", "src"],
    );
    let sc = [
        "--confidentiality-years",
        "10",
        "--migration-years",
        "5",
        "--horizon-years",
        "15",
        "--exposure",
        "possible",
        "--usage",
        "confidentiality",
    ];
    let mut a = vec!["risk", "assess", "RSA"];
    a.extend(sc);
    check_against_core(
        &mut s,
        &root,
        "hpq_risk_assess",
        with(scenario(), json!({"algorithm":"RSA"})),
        &a,
    );
    let mut a = vec!["risk", "scan", "."];
    a.extend(sc);
    check_against_core(
        &mut s,
        &root,
        "hpq_risk_scan",
        with(scenario(), json!({"path":"."})),
        &a,
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_migrate_assess",
        json!({"algorithm":"RSA","usage":"key-establishment"}),
        &["migrate", "assess", "RSA", "--usage", "key-establishment"],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_migrate_assess",
        json!({"algorithm":"ECDH","usage":"key-establishment","hndl":{"confidentiality_years":10,"migration_years":5,"horizon_years":15,"exposure":"unknown"}}),
        &[
            "migrate",
            "assess",
            "ECDH",
            "--usage",
            "key-establishment",
            "--confidentiality-years",
            "10",
            "--migration-years",
            "5",
            "--horizon-years",
            "15",
            "--exposure",
            "unknown",
        ],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_migrate_analyze",
        json!({"path":"."}),
        &["migrate", "analyze", "."],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_migrate_analyze",
        json!({"path":".","usage":"signature"}),
        &["migrate", "analyze", ".", "--usage", "signature"],
    );
    check_against_core(
        &mut s,
        &root,
        "hpq_migrate_analyze",
        json!({"path":"src","usage":"unknown","hndl":{"confidentiality_years":1,"migration_years":2,"horizon_years":3,"exposure":"not-identified"}}),
        &[
            "migrate",
            "analyze",
            "src",
            "--usage",
            "unknown",
            "--confidentiality-years",
            "1",
            "--migration-years",
            "2",
            "--horizon-years",
            "3",
            "--exposure",
            "not-identified",
        ],
    );
    for p in ["compatibility", "pq-transition", "pq-preferred"] {
        check_against_core(
            &mut s,
            &root,
            "hpq_policy_check",
            json!({"profile":p,"algorithm":"RSA","usage":"signature"}),
            &["policy", "check", p, "RSA", "--usage", "signature"],
        );
        check_against_core(
            &mut s,
            &root,
            "hpq_ci_report",
            json!({"path":".","profile":p,"usage":"unknown"}),
            &[
                "ci", "gate", ".", "--policy", p, "--usage", "unknown", "--mode", "report",
            ],
        );
    }
    // Core's own refusal of an unknown algorithm is preserved (exit 2).
    let r = s.call("hpq_registry_show", json!({"algorithm":"NOPE"}));
    assert_eq!(status(&r), "invalid_arguments");
    assert_eq!(structured(&r)["exit_code"], 2);
    assert!(is_error(&r));
    let _ = SCEN;
    s.assert_stdout_clean();
}

fn invalid_cases() -> Vec<(&'static str, Value)> {
    let sc = scenario();
    let bad = |k: &str, v: Value| with(sc.clone(), json!({ k: v }));
    let mut c: Vec<(&'static str, Value)> = vec![
        ("hpq_version", json!({"x":1})),
        ("hpq_registry_list", json!({"path":"."})),
        ("hpq_registry_show", json!({})),
        ("hpq_registry_show", json!({"algorithm":7})),
        ("hpq_registry_show", json!({"algorithm":null})),
        ("hpq_registry_show", json!({"algorithm":["RSA"]})),
        ("hpq_registry_show", json!({"algorithm":""})),
        ("hpq_registry_show", json!({"algorithm":"-RSA"})),
        ("hpq_registry_show", json!({"algorithm":"--help"})),
        ("hpq_registry_show", json!({"algorithm":"-x"})),
        ("hpq_registry_show", json!({"algorithm":"RSA;touch X"})),
        ("hpq_registry_show", json!({"algorithm":"$(touch X)"})),
        ("hpq_registry_show", json!({"algorithm":"`touch X`"})),
        ("hpq_registry_show", json!({"algorithm":"RSA\ntouch X"})),
        ("hpq_registry_show", json!({"algorithm":"RSA RSA"})),
        ("hpq_registry_show", json!({"algorithm":"A".repeat(33)})),
        ("hpq_registry_show", json!({"algorithm":"RSÄ"})),
        ("hpq_registry_show", json!({"algorithm":"RSA","extra":true})),
        (
            "hpq_registry_show",
            json!({"algorithm":"RSA","binary":"/bin/sh"}),
        ),
        ("hpq_scan", json!({})),
        ("hpq_scan", json!({"path":5})),
        ("hpq_scan", json!({"path":"."," root":"/"})),
        ("hpq_scan", json!({"path":".","root":"/"})),
        ("hpq_scan", json!({"path":".","cwd":"/"})),
        ("hpq_scan", json!({"path":".","binary":"/bin/sh"})),
        ("hpq_scan", json!({"path":{"a":1}})),
        ("hpq_risk_assess", sc.clone()),
        (
            "hpq_risk_assess",
            with(bad("exposure", json!("maybe")), json!({"algorithm":"RSA"})),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("usage", json!("encryption")),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(bad("horizon_years", json!(0)), json!({"algorithm":"RSA"})),
        ),
        (
            "hpq_risk_assess",
            with(bad("horizon_years", json!(101)), json!({"algorithm":"RSA"})),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("confidentiality_years", json!(-1)),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("confidentiality_years", json!(101)),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("migration_years", json!(2.5)),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("migration_years", json!("5")),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("migration_years", json!(5.0)),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("migration_years", json!(1e2)),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(
                bad("migration_years", json!(null)),
                json!({"algorithm":"RSA"}),
            ),
        ),
        (
            "hpq_risk_assess",
            with(bad("zzz", json!(1)), json!({"algorithm":"RSA"})),
        ),
        (
            "hpq_risk_scan",
            with(bad("exposure", json!("x")), json!({"path":"."})),
        ),
        ("hpq_risk_scan", sc.clone()),
        ("hpq_migrate_assess", json!({"algorithm":"RSA"})),
        ("hpq_migrate_assess", json!({"usage":"signature"})),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"confidentiality"}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":{}}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":{"confidentiality_years":1}}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":{"confidentiality_years":1,"migration_years":2,"horizon_years":3}}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":{"confidentiality_years":1,"migration_years":2,"horizon_years":3,"exposure":"unknown","extra":1}}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":{"confidentiality_years":1,"migration_years":2,"horizon_years":0,"exposure":"unknown"}}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":"yes"}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","hndl":null}),
        ),
        (
            "hpq_migrate_assess",
            json!({"algorithm":"RSA","usage":"signature","confidentiality_years":1}),
        ),
        ("hpq_migrate_analyze", json!({"path":".","usage":"nope"})),
        (
            "hpq_migrate_analyze",
            json!({"path":".","hndl":{"exposure":"unknown"}}),
        ),
        ("hpq_migrate_analyze", json!({"usage":"signature"})),
        (
            "hpq_policy_check",
            json!({"profile":"strict","algorithm":"RSA","usage":"signature"}),
        ),
        (
            "hpq_policy_check",
            json!({"profile":"compatibility","algorithm":"RSA"}),
        ),
        (
            "hpq_policy_check",
            json!({"profile":"compatibility","usage":"signature"}),
        ),
        (
            "hpq_policy_check",
            json!({"profile":"compatibility","algorithm":"-RSA","usage":"signature"}),
        ),
        (
            "hpq_policy_check",
            json!({"profile":"compatibility","algorithm":"RSA","usage":"signature","scan":true}),
        ),
        (
            "hpq_ci_report",
            json!({"path":".","profile":"compatibility","usage":"unknown","mode":"enforce"}),
        ),
        (
            "hpq_ci_report",
            json!({"path":".","profile":"compatibility","usage":"unknown","fail_on":["x"]}),
        ),
        (
            "hpq_ci_report",
            json!({"path":".","profile":"compatibility"}),
        ),
        ("hpq_ci_report", json!({"path":".","usage":"unknown"})),
        (
            "hpq_ci_report",
            json!({"profile":"compatibility","usage":"unknown"}),
        ),
        (
            "hpq_ci_report",
            json!({"path":".","profile":"nope","usage":"unknown"}),
        ),
    ];
    c.push(("hpq_scan", json!({"path":".","path2":"."})));
    c
}

#[test]
fn ac3_invalid_inputs_never_run_core() {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    let aux = t.dir("aux");
    let rec = aux.join("rec.bin");
    let bin = recorder(&aux, &rec);
    let mut s = started(&root, &bin);
    for (tool, args) in invalid_cases() {
        let r = s.request("tools/call", json!({"name":tool,"arguments":args}));
        if r.get("error").is_some() {
            panic!("invalid input must be a tool result, not a protocol error: {tool} {args}: {r}");
        }
        let res = &r["result"];
        assert!(is_error(res), "{tool} {args}: {res}");
        let sc = structured(res);
        assert_eq!(
            sc["execution_status"], "invalid_arguments",
            "{tool} {args}: {sc}"
        );
        assert_eq!(sc["exit_code"], Value::Null, "{tool} {args}");
        assert_eq!(sc["truncated"], false);
    }
    assert!(
        recorded(&rec).is_empty(),
        "Core must never be run for invalid input: {:?}",
        recorded(&rec)
    );
    assert!(!root.join("X").exists() && !aux.join("X").exists());
    s.assert_stdout_clean();
}

#[test]
fn ac11_injection_attempts_never_alter_argv() {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    let aux = t.dir("aux");
    let rec = aux.join("rec.bin");
    let bin = recorder(&aux, &rec);
    // directories whose names look dangerous but are legal path components
    for name in [
        "a;touch X",
        "$(touch X)",
        "`touch X`",
        "--help",
        "-x",
        "a b",
        "a&&b",
        "a|b",
        "*",
        "a'b",
        "a\"b",
    ] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }
    let mut s = started(&root, &bin);
    let cases: Vec<(&str, &str)> = vec![
        ("a;touch X", "a;touch X"),
        ("$(touch X)", "$(touch X)"),
        ("`touch X`", "`touch X`"),
        ("--help", "./--help"),
        ("-x", "./-x"),
        ("a b", "a b"),
        ("a&&b", "a&&b"),
        ("a|b", "a|b"),
        ("*", "*"),
        ("a'b", "a'b"),
        ("a\"b", "a\"b"),
        (".", "."),
    ];
    for (given, expect) in &cases {
        let r = s.call("hpq_scan", json!({"path": given}));
        assert_eq!(status(&r), "completed", "{given}: {r}");
        let calls = recorded(&rec);
        assert_eq!(
            calls.last().unwrap(),
            &vec!["scan".to_string(), expect.to_string()],
            "{given}"
        );
    }
    let n = recorded(&rec).len();
    assert_eq!(n, cases.len());
    // metacharacters in typed fields are refused before any spawn
    for bad in [
        "RSA; touch X",
        "$(touch X)",
        "`touch X`",
        "RSA\ntouch X",
        "--help",
        "-x",
        "RSA --version",
        "RSA|cat",
        "RSA&",
        "../x",
    ] {
        let r = s.call("hpq_registry_show", json!({"algorithm": bad}));
        assert_eq!(status(&r), "invalid_arguments", "{bad}");
        let r = s.call("hpq_scan", json!({"path": format!("{bad}\n")}));
        assert_eq!(status(&r), "invalid_arguments");
    }
    // a newline inside a directory name is a control character: refused
    let r = s.call("hpq_scan", json!({"path": "a\nb"}));
    assert_eq!(status(&r), "invalid_arguments");
    assert_eq!(recorded(&rec).len(), n, "no extra Core run");
    for d in [&root, &aux, &std::env::current_dir().unwrap()] {
        assert!(!d.join("X").exists(), "canary created in {}", d.display());
    }
    // recorded argv for typed tools, exactly
    let _ = s.call("hpq_registry_show", json!({"algorithm":"ML-DSA-65"}));
    assert_eq!(
        recorded(&rec).last().unwrap(),
        &vec!["registry".to_string(), "show".into(), "ML-DSA-65".into()]
    );
    let _ = s.call(
        "hpq_ci_report",
        json!({"path":"--help","profile":"pq-preferred","usage":"unknown"}),
    );
    assert_eq!(
        recorded(&rec).last().unwrap(),
        &[
            "ci",
            "gate",
            "./--help",
            "--policy",
            "pq-preferred",
            "--usage",
            "unknown",
            "--mode",
            "report"
        ]
        .map(String::from)
        .to_vec()
    );
    let _ = s.call(
        "hpq_policy_check",
        json!({"profile":"compatibility","algorithm":"RSA","usage":"hashing"}),
    );
    assert_eq!(
        recorded(&rec).last().unwrap(),
        &[
            "policy",
            "check",
            "compatibility",
            "RSA",
            "--usage",
            "hashing"
        ]
        .map(String::from)
        .to_vec()
    );
    s.assert_stdout_clean();
}
