//! AC1, AC4, AC5, AC13: initialization, discovery, unknown tools, malformed input.
mod common;
use common::*;
use serde_json::{Value, json};
use std::time::Duration;

fn project() -> (Tmp, std::path::PathBuf) {
    let t = Tmp::new();
    let root = t.dir("root");
    make_project(&root);
    (t, root)
}

#[test]
fn ac1_initialize_and_discovery() {
    let (_t, root) = project();
    let mut s = Server::start(&Opts::new(&root, &core_bin()));
    let init = s.initialize();
    let r = &init["result"];
    assert!(r["protocolVersion"].is_string());
    let caps = r["capabilities"].as_object().unwrap();
    let keys: Vec<&String> = caps.keys().collect();
    assert_eq!(
        keys,
        vec!["tools"],
        "only the tools capability may be advertised: {caps:?}"
    );
    assert_eq!(r["serverInfo"]["name"], "horizon-pq-mcp");

    let list = s.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort();
    let mut want = TOOLS.to_vec();
    want.sort();
    assert_eq!(names, want, "exactly the ten tools");
    for t in tools {
        let sch = &t["inputSchema"];
        assert_eq!(sch["type"], "object", "{t}");
        assert_eq!(sch["additionalProperties"], false, "{t}");
        let a = &t["annotations"];
        assert_eq!(a["readOnlyHint"], true);
        assert_eq!(a["destructiveHint"], false);
        assert_eq!(a["idempotentHint"], true);
        assert_eq!(a["openWorldHint"], false);
        assert!(t["description"].as_str().unwrap().len() > 10);
        // every required name is a declared property
        for req in sch["required"].as_array().cloned().unwrap_or_default() {
            assert!(
                sch["properties"].get(req.as_str().unwrap()).is_some(),
                "{t}"
            );
        }
    }
    // no other capabilities answer
    for m in [
        "resources/list",
        "prompts/list",
        "completion/complete",
        "logging/setLevel",
    ] {
        let r = s.request(m, json!({}));
        assert!(r.get("error").is_some(), "{m} must not be served: {r}");
    }
    s.assert_stdout_clean();
}

#[test]
fn ac1_schemas_are_typed() {
    let (_t, root) = project();
    let mut s = started(&root, &core_bin());
    let list = s.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap().clone();
    let by = |n: &str| tools.iter().find(|t| t["name"] == n).unwrap()["inputSchema"].clone();
    assert_eq!(
        by("hpq_version")["properties"]
            .as_object()
            .map_or(0, |m| m.len()),
        0
    );
    let ra = by("hpq_risk_assess");
    assert_eq!(
        ra["properties"]["exposure"]["enum"],
        json!(["possible", "not-identified", "unknown"])
    );
    assert_eq!(
        ra["properties"]["usage"]["enum"],
        json!(["confidentiality", "signature", "unknown"])
    );
    assert_eq!(ra["properties"]["horizon_years"]["minimum"], 1);
    assert_eq!(ra["properties"]["horizon_years"]["maximum"], 100);
    assert_eq!(ra["properties"]["confidentiality_years"]["type"], "integer");
    assert_eq!(ra["required"].as_array().unwrap().len(), 6);
    let ma = by("hpq_migrate_assess");
    assert_eq!(ma["properties"]["hndl"]["type"], "object");
    assert_eq!(ma["properties"]["hndl"]["additionalProperties"], false);
    assert_eq!(
        ma["properties"]["hndl"]["required"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(ma["required"], json!(["algorithm", "usage"]));
    let pc = by("hpq_policy_check");
    assert_eq!(
        pc["properties"]["profile"]["enum"],
        json!(["compatibility", "pq-transition", "pq-preferred"])
    );
    let ci = by("hpq_ci_report");
    assert!(ci["properties"].get("mode").is_none() && ci["properties"].get("fail_on").is_none());
}

#[test]
fn ac1_protocol_revisions() {
    let (_t, root) = project();
    for v in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
        let mut s = Server::start(&Opts::new(&root, &core_bin()));
        let r = s.initialize_with(v);
        assert_eq!(r["result"]["protocolVersion"], v, "{r}");
        let l = s.request("tools/list", json!({}));
        assert_eq!(l["result"]["tools"].as_array().unwrap().len(), 10);
    }
    // A revision this server does not implement gets a supported one back.
    let mut s = Server::start(&Opts::new(&root, &core_bin()));
    let r = s.initialize_with("1999-01-01");
    let got = r["result"]["protocolVersion"].as_str().unwrap().to_string();
    assert!(["2025-11-25", "2025-06-18"].contains(&got.as_str()), "{r}");
}

#[test]
fn ac4_unknown_and_forbidden_tools_rejected() {
    let (_t, root) = project();
    let mut s = started(&root, &core_bin());
    let names = [
        "hpq_policy_list",
        "hpq_policy_show",
        "hpq_policy_scan",
        "hpq_registry_write",
        "hpq_ci_enforce",
        "hpq_ci_gate",
        "hpq_exec",
        "hpq_shell",
        "hpq_radar",
        "hpq_lab",
        "hpq_quantum",
        "hpq_entropy",
        "hpq_kem",
        "hpq_kem_keygen",
        "hpq_sig",
        "hpq_sig_sign",
        "hpq_secure",
        "hpq_secure_encrypt",
        "hpq_proof",
        "hpq_proof_create",
        "hpq_resilience",
        "registry list",
        "scan",
        "horizon-pq",
        "HPQ_SCAN",
        "hpq_scan ",
        "",
        "../hpq_scan",
    ];
    for n in names {
        let r = s.request("tools/call", json!({"name": n, "arguments": {}}));
        assert!(
            r.get("error").is_some(),
            "tool {n:?} must be a protocol error: {r}"
        );
    }
    // the server is still healthy
    let ok = s.call("hpq_version", json!({}));
    assert_eq!(status(&ok), "completed");
    s.assert_stdout_clean();
}

#[test]
fn ac5_oversized_and_malformed_input_do_not_break_the_server() {
    let (_t, root) = project();
    let mut s = started(&root, &core_bin());

    // Huge argument below the message cap: rejected by validation.
    let huge = "A".repeat(100_000);
    let r = s.call("hpq_registry_show", json!({"algorithm": huge}));
    assert_eq!(status(&r), "invalid_arguments");
    let r = s.call("hpq_scan", json!({"path": "p".repeat(100_000)}));
    assert_eq!(status(&r), "invalid_arguments");

    // A JSON-RPC message over the 256 KiB cap is discarded; the server survives.
    let big = json!({"jsonrpc":"2.0","id":900,"method":"tools/call",
        "params":{"name":"hpq_registry_show","arguments":{"algorithm":"A".repeat(1_000_000)}}});
    s.send(&big);
    let m = s
        .next_message(Duration::from_secs(10))
        .expect("an answer to the oversized message");
    assert!(
        m.get("error").is_some(),
        "oversized message must yield an error: {m:.300}"
    );

    // Invalid JSON, non-object JSON, wrong shapes.
    for raw in [
        "{not json",
        "[1,2,3]",
        "\"str\"",
        "42",
        "{}",
        "{\"jsonrpc\":\"2.0\"}",
        "\u{0}\u{1}\u{2}",
    ] {
        s.send_raw(raw);
    }
    s.send(&json!({"jsonrpc":"2.0","id":901,"method":"tools/call"}));
    let m = s.response_to(901, Duration::from_secs(10));
    assert!(m.get("error").is_some());
    s.send(&json!({"jsonrpc":"2.0","id":902,"method":"tools/call","params":{"name":42}}));
    assert!(
        s.response_to(902, Duration::from_secs(10))
            .get("error")
            .is_some()
    );
    s.send(&json!({"jsonrpc":"2.0","id":903,"method":"tools/call","params":{"name":"hpq_version","arguments":[1]}}));
    let m = s.response_to(903, Duration::from_secs(10));
    assert!(m.get("error").is_some() || is_error(&m["result"]), "{m}");
    s.send(&json!({"jsonrpc":"2.0","id":904,"method":"no/such/method"}));
    assert!(
        s.response_to(904, Duration::from_secs(10))
            .get("error")
            .is_some()
    );

    // Still serving, stdout still protocol-only.
    let ok = s.call("hpq_version", json!({}));
    assert_eq!(status(&ok), "completed");
    s.assert_stdout_clean();
    // EOF ends the server cleanly.
    s.close_stdin();
    let st = s
        .wait_exit(Duration::from_secs(10))
        .expect("server exits on EOF");
    assert!(st.success(), "{st:?}");
}

#[test]
fn ac5_call_before_initialize_does_not_corrupt_stdout() {
    let (_t, root) = project();
    let mut s = Server::start(&Opts::new(&root, &core_bin()));
    let r = s.request("tools/call", json!({"name":"hpq_version","arguments":{}}));
    // Either a protocol error or a normal result is defined behaviour; only
    // integrity is required here.
    assert!(r.get("error").is_some() || r.get("result").is_some());
    s.assert_stdout_clean();
}

#[test]
fn ac13_arguments_that_are_not_objects_are_tool_errors_or_protocol_errors() {
    let (_t, root) = project();
    let mut s = started(&root, &core_bin());
    for a in [Value::Null, json!("x"), json!(7), json!(true)] {
        let r = s.request(
            "tools/call",
            json!({"name":"hpq_registry_list","arguments":a}),
        );
        assert!(r.get("error").is_some() || is_error(&r["result"]), "{r}");
    }
    // missing arguments for a tool without parameters is fine
    let r = s.request("tools/call", json!({"name":"hpq_registry_list"}));
    assert_eq!(status(&r["result"]), "completed");
    s.assert_stdout_clean();
}

#[test]
fn ac1_stateless_2026_07_28_requests() {
    let (_t, root) = project();
    let mut s = Server::start(&Opts::new(&root, &core_bin()));
    // initialize under 2026-07-28 falls back to the newest revision with a handshake
    let r = s.initialize_with("2026-07-28");
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25", "{r}");
    // the stateless revision carries its lifecycle in per-request _meta
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let d = s.request("server/discover", json!({"_meta": meta}));
    let v = d["result"]["supportedVersions"].as_array().unwrap().clone();
    assert!(
        v.contains(&json!("2026-07-28")) && v.contains(&json!("2025-11-25")),
        "{d}"
    );
    let l = s.request("tools/list", json!({"_meta": meta}));
    assert_eq!(l["result"]["tools"].as_array().unwrap().len(), 10);
    let c = s.request(
        "tools/call",
        json!({"_meta": meta, "name":"hpq_version","arguments":{}}),
    );
    assert_eq!(status(&c["result"]), "completed");
    s.assert_stdout_clean();
}
