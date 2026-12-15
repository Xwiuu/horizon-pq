//! The ten tools: one table drives the published schema, the server-side
//! validation and the argv handed to the Core binary.

use crate::paths;
use serde_json::{Map, Value, json};
use std::path::Path;

#[derive(Clone, Copy)]
pub enum Kind {
    Algorithm,
    Path,
    Int(u64, u64),
    Enum(&'static [&'static str]),
    /// Optional nested object holding the four HNDL options (all or none).
    Hndl,
}

#[derive(Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
    pub required: bool,
}

/// One element of the argv template.
#[derive(Clone, Copy)]
pub enum Tok {
    Lit(&'static str),
    /// The validated value of a field.
    Val(&'static str),
    /// `--flag value` when the field is present, nothing otherwise.
    Flag(&'static str, &'static str),
}

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub fields: &'static [Field],
    pub argv: &'static [Tok],
}

const EXPOSURE: &[&str] = &["possible", "not-identified", "unknown"];
const RISK_USAGE: &[&str] = &["confidentiality", "signature", "unknown"];
const USAGE: &[&str] = &[
    "signature",
    "key-establishment",
    "encryption",
    "hashing",
    "unknown",
];
const PROFILE: &[&str] = &["compatibility", "pq-transition", "pq-preferred"];

const fn f(name: &'static str, kind: Kind, required: bool) -> Field {
    Field {
        name,
        kind,
        required,
    }
}

const HNDL_FIELDS: &[Field] = &[
    f("confidentiality_years", Kind::Int(0, 100), true),
    f("migration_years", Kind::Int(0, 100), true),
    f("horizon_years", Kind::Int(1, 100), true),
    f("exposure", Kind::Enum(EXPOSURE), true),
];

const ALG: Field = f("algorithm", Kind::Algorithm, true);
const PATH: Field = f("path", Kind::Path, true);
const SCENARIO: [Field; 5] = [
    f("confidentiality_years", Kind::Int(0, 100), true),
    f("migration_years", Kind::Int(0, 100), true),
    f("horizon_years", Kind::Int(1, 100), true),
    f("exposure", Kind::Enum(EXPOSURE), true),
    f("usage", Kind::Enum(RISK_USAGE), true),
];
const SCENARIO_ARGV: [Tok; 5] = [
    Tok::Flag("--confidentiality-years", "confidentiality_years"),
    Tok::Flag("--migration-years", "migration_years"),
    Tok::Flag("--horizon-years", "horizon_years"),
    Tok::Flag("--exposure", "exposure"),
    Tok::Flag("--usage", "usage"),
];
const HNDL_ARGV: [Tok; 4] = [
    Tok::Flag("--confidentiality-years", "confidentiality_years"),
    Tok::Flag("--migration-years", "migration_years"),
    Tok::Flag("--horizon-years", "horizon_years"),
    Tok::Flag("--exposure", "exposure"),
];

pub static TOOLS: [Tool; 10] = [
    Tool {
        name: "hpq_version",
        description: "Print the HORIZON-PQ version (horizon-pq --version).",
        fields: &[],
        argv: &[Tok::Lit("--version")],
    },
    Tool {
        name: "hpq_registry_list",
        description: "List the built-in algorithm registry (horizon-pq registry list). Informational only.",
        fields: &[],
        argv: &[Tok::Lit("registry"), Tok::Lit("list")],
    },
    Tool {
        name: "hpq_registry_show",
        description: "Show metadata for one registry algorithm (horizon-pq registry show).",
        fields: &[ALG],
        argv: &[
            Tok::Lit("registry"),
            Tok::Lit("show"),
            Tok::Val("algorithm"),
        ],
    },
    Tool {
        name: "hpq_scan",
        description: "Find textual algorithm references in source files under a project-relative directory (horizon-pq scan). Textual evidence only; read the Status line first.",
        fields: &[PATH],
        argv: &[Tok::Lit("scan"), Tok::Val("path")],
    },
    Tool {
        name: "hpq_risk_assess",
        description: "HNDL migration-planning indicators for one algorithm and an operator-declared scenario (horizon-pq risk assess). Not a prediction or risk score.",
        fields: &[
            ALG,
            SCENARIO[0],
            SCENARIO[1],
            SCENARIO[2],
            SCENARIO[3],
            SCENARIO[4],
        ],
        argv: &[
            Tok::Lit("risk"),
            Tok::Lit("assess"),
            Tok::Val("algorithm"),
            SCENARIO_ARGV[0],
            SCENARIO_ARGV[1],
            SCENARIO_ARGV[2],
            SCENARIO_ARGV[3],
            SCENARIO_ARGV[4],
        ],
    },
    Tool {
        name: "hpq_risk_scan",
        description: "HNDL indicators for the findings of a directory scan and an operator-declared scenario (horizon-pq risk scan).",
        fields: &[
            PATH,
            SCENARIO[0],
            SCENARIO[1],
            SCENARIO[2],
            SCENARIO[3],
            SCENARIO[4],
        ],
        argv: &[
            Tok::Lit("risk"),
            Tok::Lit("scan"),
            Tok::Val("path"),
            SCENARIO_ARGV[0],
            SCENARIO_ARGV[1],
            SCENARIO_ARGV[2],
            SCENARIO_ARGV[3],
            SCENARIO_ARGV[4],
        ],
    },
    Tool {
        name: "hpq_migrate_assess",
        description: "Post-quantum migration investigation guidance for one algorithm and declared usage (horizon-pq migrate assess). hndl is optional: all four values or none.",
        fields: &[
            ALG,
            f("usage", Kind::Enum(USAGE), true),
            f("hndl", Kind::Hndl, false),
        ],
        argv: &[
            Tok::Lit("migrate"),
            Tok::Lit("assess"),
            Tok::Val("algorithm"),
            Tok::Flag("--usage", "usage"),
            HNDL_ARGV[0],
            HNDL_ARGV[1],
            HNDL_ARGV[2],
            HNDL_ARGV[3],
        ],
    },
    Tool {
        name: "hpq_migrate_analyze",
        description: "Migration investigation guidance for the findings of a directory scan (horizon-pq migrate analyze). usage and hndl are optional.",
        fields: &[
            PATH,
            f("usage", Kind::Enum(USAGE), false),
            f("hndl", Kind::Hndl, false),
        ],
        argv: &[
            Tok::Lit("migrate"),
            Tok::Lit("analyze"),
            Tok::Val("path"),
            Tok::Flag("--usage", "usage"),
            HNDL_ARGV[0],
            HNDL_ARGV[1],
            HNDL_ARGV[2],
            HNDL_ARGV[3],
        ],
    },
    Tool {
        name: "hpq_policy_check",
        description: "Advisory evaluation of one algorithm against an experimental HORIZON-PQ policy profile (horizon-pq policy check). Not a compliance judgment.",
        fields: &[
            f("profile", Kind::Enum(PROFILE), true),
            ALG,
            f("usage", Kind::Enum(USAGE), true),
        ],
        argv: &[
            Tok::Lit("policy"),
            Tok::Lit("check"),
            Tok::Val("profile"),
            Tok::Val("algorithm"),
            Tok::Flag("--usage", "usage"),
        ],
    },
    Tool {
        name: "hpq_ci_report",
        description: "Report-mode CI gate over a directory scan (horizon-pq ci gate --mode report). Never blocks and has no enforce option; a passing result is not a security approval.",
        fields: &[
            PATH,
            f("profile", Kind::Enum(PROFILE), true),
            f("usage", Kind::Enum(USAGE), true),
        ],
        argv: &[
            Tok::Lit("ci"),
            Tok::Lit("gate"),
            Tok::Val("path"),
            Tok::Lit("--policy"),
            Tok::Val("profile"),
            Tok::Lit("--usage"),
            Tok::Val("usage"),
            Tok::Lit("--mode"),
            Tok::Lit("report"),
        ],
    },
];

pub fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

fn field_schema(f: &Field) -> Value {
    match &f.kind {
        Kind::Algorithm => {
            json!({"type":"string","minLength":1,"maxLength":32,"pattern":"^[A-Za-z0-9][A-Za-z0-9-]{0,31}$","description":"Registry algorithm identifier, for example RSA or ML-KEM-768."})
        }
        Kind::Path => {
            json!({"type":"string","minLength":1,"maxLength":512,"description":"Directory relative to the workspace root, at most 512 bytes (UTF-8); \".\" is the root. Absolute paths, .., ~ and symbolic links are refused."})
        }
        Kind::Int(lo, hi) => {
            json!({"type":"integer","minimum":lo,"maximum":hi,"description":"Whole years."})
        }
        Kind::Enum(v) => json!({"type":"string","enum":v}),
        Kind::Hndl => {
            let (props, req) = object_parts(HNDL_FIELDS);
            json!({"type":"object","properties":props,"required":req,"additionalProperties":false,"description":"Optional HNDL scenario: all four values, or omit the object."})
        }
    }
}

fn object_parts(fields: &[Field]) -> (Map<String, Value>, Vec<&'static str>) {
    let props = fields
        .iter()
        .map(|f| (f.name.to_string(), field_schema(f)))
        .collect();
    (
        props,
        fields
            .iter()
            .filter(|f| f.required)
            .map(|f| f.name)
            .collect(),
    )
}

pub fn input_schema(t: &Tool) -> Map<String, Value> {
    let (props, req) = object_parts(t.fields);
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("properties".into(), Value::Object(props));
    if !req.is_empty() {
        m.insert("required".into(), json!(req));
    }
    m.insert("additionalProperties".into(), json!(false));
    m
}

fn valid_algorithm(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validates one object against a field list into rendered string values.
fn check_object(
    fields: &[Field],
    args: &Map<String, Value>,
    root: &Path,
    out: &mut Vec<(&'static str, String)>,
) -> Result<(), String> {
    for k in args.keys() {
        if !fields.iter().any(|f| f.name == k) {
            return Err("unknown field".into());
        }
    }
    for fd in fields {
        let Some(v) = args.get(fd.name) else {
            if fd.required {
                return Err(format!("missing required field: {}", fd.name));
            }
            continue;
        };
        let bad = |why: &str| Err(format!("{}: {why}", fd.name));
        match &fd.kind {
            Kind::Algorithm => match v.as_str() {
                Some(s) if valid_algorithm(s) => out.push((fd.name, s.to_string())),
                _ => return bad("must match [A-Za-z0-9][A-Za-z0-9-]{0,31}"),
            },
            Kind::Path => match v.as_str() {
                Some(s) => out.push((
                    fd.name,
                    paths::resolve(root, s).map_err(|e| format!("{}: {e}", fd.name))?,
                )),
                None => return bad("must be a string"),
            },
            Kind::Int(lo, hi) => match v.as_u64() {
                Some(n) if (*lo..=*hi).contains(&n) => out.push((fd.name, n.to_string())),
                _ => return bad(&format!("must be an integer from {lo} to {hi}")),
            },
            Kind::Enum(allowed) => match v.as_str() {
                Some(s) if allowed.contains(&s) => out.push((fd.name, s.to_string())),
                _ => return bad(&format!("must be one of {}", allowed.join(", "))),
            },
            Kind::Hndl => match v.as_object() {
                Some(o) => {
                    check_object(HNDL_FIELDS, o, root, out).map_err(|e| format!("hndl: {e}"))?
                }
                None => return bad("must be an object"),
            },
        }
    }
    Ok(())
}

/// Validates arguments (independently of the published schema) and builds the
/// argv for the Core binary. `Err` carries a short reason that never echoes
/// the offending value.
pub fn build_argv(
    t: &Tool,
    args: Option<&Map<String, Value>>,
    root: &Path,
) -> Result<Vec<String>, String> {
    let empty = Map::new();
    let mut vals = Vec::new();
    check_object(t.fields, args.unwrap_or(&empty), root, &mut vals)?;
    let get = |n: &str| vals.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone());
    let mut argv = Vec::new();
    for tok in t.argv {
        match tok {
            Tok::Lit(s) => argv.push((*s).to_string()),
            Tok::Val(n) => argv.push(get(n).ok_or("internal: missing value")?),
            Tok::Flag(flag, n) => {
                if let Some(v) = get(n) {
                    argv.push((*flag).to_string());
                    argv.push(v);
                }
            }
        }
    }
    Ok(argv)
}
