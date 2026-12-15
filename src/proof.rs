//! Migration evidence bundles: deterministic reports, a strict versioned
//! manifest binding them by SHA-256, and an ML-DSA signature over the exact
//! manifest bytes. HORIZON-PQ implements no hash or signature mathematics:
//! the OpenSSL provider digests and signs, and Rust only hex-encodes the
//! digest bytes and parses text. Every digest, signature and verification
//! runs on private copies made by the operation, and nothing read from a
//! manifest is ever used as a path. See `docs/PROOF.md`.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::kem::{
    Input, Provider, Workspace, absolute, call, call_any, check_input, check_out_dir,
    open_provider, p, shown, within,
};
use crate::migration::Usage;
use crate::policy::Profile;
use crate::risk::{Exposure, Scenario};
use crate::secure::{copy_bounded, private_file};
use crate::signature::{KEY_LIMIT, REFUSED, VERIFIED, key_set, public_pem};
use crate::{MigrateContext, PolicyContext, escape};

const MANIFEST_LIMIT: u64 = 4096;
const REPORT_LIMIT: u64 = 16_777_216;
const SIGNATURE_LIMIT: u64 = KEY_LIMIT;
const MANIFEST: &str = "manifest.txt";
const SIGNATURE: &str = "manifest.sig";
/// The three reports, in manifest order.
const REPORTS: [&str; 3] = ["discovery.txt", "migration.txt", "policy.txt"];
const FORMAT_VERSION: &str = "1";

const LIMITATIONS: &str = "\nLimitations:\n\
  A bundle binds the generated reports, not the scanned source tree, and\n\
  verification does not rerun discovery. A valid signature authenticates the\n\
  exact manifest bytes relative to the operator-supplied public key; it does\n\
  not establish the signer's identity. Findings are textual matches, and the\n\
  declared policy and usage are operator input that is not verified. Zero\n\
  findings does not prove the absence of cryptography. This is not a security\n\
  certificate, compliance evidence or proof that a migration is complete.\n\
  SHA-256 and ML-DSA are provided by OpenSSL; HORIZON-PQ implements no\n\
  cryptography. Experimental: not qualified for production use.\n";

// ---------------------------------------------------------------- manifest

/// One report bound by the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Artifact {
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

/// The declared HNDL scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hndl {
    pub(crate) confidentiality: u32,
    pub(crate) migration: u32,
    pub(crate) horizon: u32,
    pub(crate) exposure: Exposure,
}

impl Hndl {
    fn of(scenario: &Scenario) -> Self {
        Self {
            confidentiality: scenario.confidentiality_years(),
            migration: scenario.migration_years(),
            horizon: scenario.horizon_years(),
            exposure: scenario.exposure(),
        }
    }

    fn label(&self) -> String {
        format!(
            "confidentiality-years={} migration-years={} horizon-years={} exposure={}",
            self.confidentiality,
            self.migration,
            self.horizon,
            self.exposure.label()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Manifest {
    pub(crate) producer: String,
    pub(crate) policy: Profile,
    pub(crate) usage: Usage,
    pub(crate) hndl: Option<Hndl>,
    pub(crate) artifacts: [Artifact; 3],
}

/// The manifest v1 bytes: ASCII, LF only, exactly ten lines.
pub(crate) fn render_manifest(manifest: &Manifest) -> String {
    let hndl = manifest
        .hndl
        .as_ref()
        .map_or_else(|| "none".to_owned(), Hndl::label);
    let mut out = format!(
        "HORIZON-PQ proof manifest\nformat-version: {FORMAT_VERSION}\n\
         producer-version: {}\npolicy: {}\nusage: {}\nhndl: {hndl}\nscan-status: COMPLETE\n",
        manifest.producer,
        manifest.policy.id(),
        manifest.usage.label()
    );
    for (name, artifact) in REPORTS.iter().zip(&manifest.artifacts) {
        let _ = writeln!(
            out,
            "artifact: {name} {} {}",
            artifact.size, artifact.sha256
        );
    }
    out
}

/// A decimal number with no sign and no leading zero, at most `digits` long.
fn canonical(text: &str, digits: usize) -> Option<u64> {
    let bytes = text.as_bytes();
    let plain = !bytes.is_empty()
        && bytes.len() <= digits
        && bytes.iter().all(u8::is_ascii_digit)
        && (bytes.len() == 1 || bytes[0] != b'0');
    if plain { text.parse().ok() } else { None }
}

fn parse_hndl(text: &str, usage: Usage) -> Option<Hndl> {
    let mut tokens = text.split(' ');
    let mut value = |key: &str| tokens.next()?.strip_prefix(key);
    let confidentiality = canonical(value("confidentiality-years=")?, 3)?;
    let migration = canonical(value("migration-years=")?, 3)?;
    let horizon = canonical(value("horizon-years=")?, 3)?;
    let label = value("exposure=")?;
    if tokens.next().is_some() {
        return None;
    }
    let exposure = Exposure::ALL.into_iter().find(|e| e.label() == label)?;
    let hndl = Hndl {
        confidentiality: u32::try_from(confidentiality).ok()?,
        migration: u32::try_from(migration).ok()?,
        horizon: u32::try_from(horizon).ok()?,
        exposure,
    };
    // The existing scenario validation decides the ranges.
    Scenario::new(
        hndl.confidentiality,
        hndl.migration,
        hndl.horizon,
        exposure,
        usage.hndl_usage(),
    )?;
    Some(hndl)
}

fn parse_producer(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| canonical(part, 9).is_some())
}

fn parse_artifact(line: &str, name: &str) -> Option<Artifact> {
    let mut tokens = line.strip_prefix("artifact: ")?.split(' ');
    if tokens.next()? != name {
        return None;
    }
    let size = canonical(tokens.next()?, 8).filter(|s| (1..=REPORT_LIMIT).contains(s))?;
    let sha256 = tokens.next()?;
    let hex = sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !hex || tokens.next().is_some() {
        return None;
    }
    Some(Artifact {
        size,
        sha256: sha256.to_owned(),
    })
}

/// Parses manifest bytes by the fixed template. A different decimal format
/// version is named; every other deviation is malformed at its line.
pub(crate) fn parse_manifest(bytes: &[u8]) -> Result<Manifest, String> {
    let malformed = |line: usize| format!("malformed manifest (line {line})");
    if bytes.len() as u64 > MANIFEST_LIMIT {
        return Err(format!("manifest exceeds {MANIFEST_LIMIT} bytes"));
    }
    let mut lines: Vec<&str> = Vec::new();
    for chunk in bytes.split_inclusive(|b| *b == b'\n') {
        let line = lines.len() + 1;
        let text = chunk.strip_suffix(b"\n").ok_or_else(|| malformed(line))?;
        lines.push(std::str::from_utf8(text).map_err(|_| malformed(line))?);
    }
    if lines.len() > 10 {
        return Err(malformed(11));
    }
    let line = |n: usize| lines.get(n - 1).copied().ok_or_else(|| malformed(n));
    if line(1)? != "HORIZON-PQ proof manifest" {
        return Err(malformed(1));
    }
    let version = line(2)?
        .strip_prefix("format-version: ")
        .and_then(|v| canonical(v, 9))
        .ok_or_else(|| malformed(2))?;
    if version.to_string() != FORMAT_VERSION {
        return Err("unsupported manifest format version".to_owned());
    }
    let producer = line(3)?
        .strip_prefix("producer-version: ")
        .filter(|v| parse_producer(v))
        .ok_or_else(|| malformed(3))?;
    let policy = line(4)?
        .strip_prefix("policy: ")
        .and_then(|v| Profile::find(v.as_bytes()))
        .ok_or_else(|| malformed(4))?;
    let usage = line(5)?
        .strip_prefix("usage: ")
        .and_then(|v| Usage::ALL.into_iter().find(|u| u.label() == v))
        .ok_or_else(|| malformed(5))?;
    let hndl = match line(6)?.strip_prefix("hndl: ") {
        Some("none") => None,
        Some(text) => Some(parse_hndl(text, usage).ok_or_else(|| malformed(6))?),
        None => return Err(malformed(6)),
    };
    if line(7)? != "scan-status: COMPLETE" {
        return Err(malformed(7));
    }
    let mut artifacts = Vec::new();
    for (index, name) in REPORTS.iter().enumerate() {
        let number = 8 + index;
        artifacts.push(parse_artifact(line(number)?, name).ok_or_else(|| malformed(number))?);
    }
    if lines.len() != 10 {
        return Err(malformed(lines.len() + 1));
    }
    let Ok(artifacts) = <[Artifact; 3]>::try_from(artifacts) else {
        return Err(malformed(8));
    };
    Ok(Manifest {
        producer: producer.to_owned(),
        policy,
        usage,
        hndl,
        artifacts,
    })
}

/// The check that rejected a signed bundle.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    SignatureLength,
    Signature,
    ReportSize,
    ReportDigest,
}

// ----------------------------------------------------------------- parsing

pub enum Command {
    Help,
    Create {
        directory: OsString,
        policy: Profile,
        usage: Usage,
        scenario: Option<Scenario>,
        out_dir: OsString,
    },
    Sign {
        bundle: OsString,
        private_key: OsString,
        out_dir: OsString,
    },
    Verify {
        bundle: OsString,
        public_key: OsString,
    },
}

fn unexpected(arg: &OsStr) -> String {
    format!("error: unexpected argument '{}'", escape(arg.as_bytes()))
}

fn missing_option(name: &str) -> String {
    format!("error: missing required option '{name}'")
}

/// The value of each of `names` in `args`, which hold only those options.
fn named(args: &[OsString], names: &[&str]) -> Result<Vec<OsString>, String> {
    let mut values: Vec<Option<OsString>> = vec![None; names.len()];
    let mut tokens = args.iter();
    while let Some(token) = tokens.next() {
        let Some(slot) = names.iter().position(|n| n.as_bytes() == token.as_bytes()) else {
            let what = if token.as_bytes().starts_with(b"-") {
                "unrecognized option"
            } else {
                "unexpected argument"
            };
            return Err(format!("error: {what} '{}'", escape(token.as_bytes())));
        };
        let Some(value) = tokens.next() else {
            return Err(format!("error: missing value for '{}'", names[slot]));
        };
        if values[slot].replace(value.clone()).is_some() {
            return Err(format!("error: duplicate option '{}'", names[slot]));
        }
    }
    names
        .iter()
        .zip(values)
        .map(|(name, value)| value.ok_or_else(|| missing_option(name)))
        .collect()
}

/// Parses the arguments after `proof`; `Err` is the first line of the usage
/// error.
pub fn parse(args: &[OsString]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("error: missing proof command".to_owned());
    };
    let kind = match first.as_bytes() {
        b"--help" => {
            return match rest.first() {
                Some(extra) => Err(unexpected(extra)),
                None => Ok(Command::Help),
            };
        }
        b"create" | b"sign" | b"verify" => first.as_bytes(),
        _ => {
            return Err(format!(
                "error: unrecognized proof command '{}'",
                escape(first.as_bytes())
            ));
        }
    };
    let Some((target, options)) = rest.split_first() else {
        return Err(if kind == b"create" {
            "error: missing directory argument"
        } else {
            "error: missing bundle argument"
        }
        .to_owned());
    };
    if target.as_bytes().starts_with(b"-") {
        return Err(format!(
            "error: unrecognized option '{}'",
            escape(target.as_bytes())
        ));
    }
    let target = target.clone();
    match kind {
        b"sign" => {
            let mut values = named(options, &["--private-key", "--out-dir"])?;
            let out_dir = values.remove(1);
            Ok(Command::Sign {
                bundle: target,
                private_key: values.remove(0),
                out_dir,
            })
        }
        b"verify" => {
            let mut values = named(options, &["--public-key"])?;
            Ok(Command::Verify {
                bundle: target,
                public_key: values.remove(0),
            })
        }
        _ => parse_create(target, options),
    }
}

/// `--policy` and `--out-dir` are taken here; everything else goes to the
/// existing migrate context parser, which owns the scenario rules.
fn parse_create(directory: OsString, options: &[OsString]) -> Result<Command, String> {
    let mut policy: Option<&OsString> = None;
    let mut out_dir: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::new();
    let mut tokens = options.iter();
    while let Some(token) = tokens.next() {
        let slot = match token.as_bytes() {
            b"--policy" => &mut policy,
            b"--out-dir" => &mut out_dir,
            bytes => {
                rest.push(token.clone());
                // A scenario option owns its value, whatever it looks like.
                if crate::SCENARIO_OPTIONS
                    .iter()
                    .any(|n| n.as_bytes() == bytes)
                {
                    rest.extend(tokens.next().cloned());
                }
                continue;
            }
        };
        let name = escape(token.as_bytes());
        let Some(value) = tokens.next() else {
            return Err(format!("error: missing value for '{name}'"));
        };
        if slot.replace(value).is_some() {
            return Err(format!("error: duplicate option '{name}'"));
        }
    }
    let context = crate::parse_migrate_context(&rest, true)?;
    let policy = policy.ok_or_else(|| missing_option("--policy"))?;
    let policy = Profile::find(policy.as_bytes()).ok_or_else(|| {
        format!(
            "error: unknown policy profile '{}'",
            escape(policy.as_bytes())
        )
    })?;
    if !context.declared {
        return Err(missing_option("--usage"));
    }
    let out_dir = out_dir.ok_or_else(|| missing_option("--out-dir"))?.clone();
    Ok(Command::Create {
        directory,
        policy,
        usage: context.usage,
        scenario: context.scenario,
        out_dir,
    })
}

// --------------------------------------------------------------- execution

/// Runs a parsed operation.
pub fn run(command: &Command) -> crate::Outcome {
    match command {
        Command::Help => unreachable!("help is printed by the caller"),
        Command::Create {
            directory,
            policy,
            usage,
            scenario,
            out_dir,
        } => create(directory, *policy, *usage, *scenario, out_dir),
        Command::Sign {
            bundle,
            private_key,
            out_dir,
        } => finished(sign(bundle, private_key, out_dir), "error: "),
        Command::Verify { bundle, public_key } => {
            finished(verify(bundle, public_key), "error: verification failed: ")
        }
    }
}

fn finished(result: Result<String, String>, prefix: &str) -> crate::Outcome {
    match result {
        Ok(text) => crate::Outcome::success(text),
        Err(message) => crate::Outcome::error(1, format!("{prefix}{message}\n")),
    }
}

/// `Policy`, `Usage` and `HNDL` report lines.
fn context_lines(manifest: &Manifest) -> String {
    let hndl = manifest
        .hndl
        .as_ref()
        .map_or_else(|| "none".to_owned(), Hndl::label);
    format!(
        "Policy: {}\nUsage: {}\nHNDL: {hndl}\n",
        manifest.policy.id(),
        manifest.usage.label()
    )
}

const NOT_ESTABLISHED: &str = "Signer identity: NOT ESTABLISHED\n\
     Source tree state: NOT REVERIFIED\nMigration completeness: NOT PROVEN\n";

/// SHA-256 of one private copy by the provider: exactly 32 bytes, in
/// lowercase hex.
fn digest(provider: &Provider, file: &Path) -> Result<String, String> {
    let finished = call(
        &provider.path,
        &[
            "dgst".as_ref(),
            "-sha256".as_ref(),
            "-binary".as_ref(),
            p(file),
        ],
        "digest",
    )?;
    if finished.stdout.len() != 32 {
        return Err("provider operation failed: digest".to_owned());
    }
    let mut hex = String::with_capacity(64);
    for byte in &finished.stdout {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn create(
    directory: &OsStr,
    policy: Profile,
    usage: Usage,
    scenario: Option<Scenario>,
    out_dir: &OsStr,
) -> crate::Outcome {
    let result = (|| {
        let out = check_out_dir(out_dir).map_err(|m| (1, format!("error: {m}\n")))?;
        let report = crate::scan_root(directory).map_err(|o| (o.code, o.stderr))?;
        if !report.is_complete() {
            return Err((
                1,
                "error: scan incomplete; no evidence bundle created\n".to_owned(),
            ));
        }
        let migrate = MigrateContext {
            usage,
            declared: true,
            scenario,
        };
        let policy_context = PolicyContext {
            profile: policy,
            usage,
            declared: true,
        };
        let reports = [
            crate::render_report(&report),
            crate::render_migrate_report(&report, &migrate),
            crate::render_policy_report(&report, &policy_context),
        ];
        for (name, text) in REPORTS.iter().zip(&reports) {
            if text.len() as u64 > REPORT_LIMIT {
                return Err((
                    1,
                    format!(
                        "error: {name} exceeds {REPORT_LIMIT} bytes; no evidence bundle created\n"
                    ),
                ));
            }
        }
        let hndl = scenario.as_ref().map(Hndl::of);
        let provider = open_provider().map_err(|m| (1, format!("error: {m}\n")))?;
        within(out, |ws| {
            let mut artifacts = Vec::new();
            for (name, text) in REPORTS.iter().zip(&reports) {
                let path = ws.precreate(name)?;
                write_file(&path, text.as_bytes())?;
                ws.artifact_of_size(name, text.len() as u64)?;
                artifacts.push(Artifact {
                    size: text.len() as u64,
                    sha256: digest(&provider, &path)?,
                });
            }
            let manifest = Manifest {
                producer: env!("CARGO_PKG_VERSION").to_owned(),
                policy,
                usage,
                hndl,
                artifacts: <[Artifact; 3]>::try_from(artifacts).map_err(|_| "internal error")?,
            };
            let rendered = render_manifest(&manifest);
            let path = ws.precreate(MANIFEST)?;
            write_file(&path, rendered.as_bytes())?;
            ws.artifact_of_size(MANIFEST, rendered.len() as u64)?;
            ws.verify_private()?;
            Ok(format!(
                "Outcome: CREATED (unsigned)\nBundle: {} (mode 0700)\n\
                 Files: {}, {MANIFEST} (mode 0600)\nManifest format: {FORMAT_VERSION}\n{}\
                 Evidence completeness: COMPLETE\n\
                 Report digests: RECORDED (3, SHA-256)\n\
                 Signature: NOT PRESENT (see 'proof sign')\n{NOT_ESTABLISHED}{LIMITATIONS}",
                shown(&ws.dir),
                REPORTS.join(", "),
                context_lines(&manifest),
            ))
        })
        .map_err(|m| (1, format!("error: {m}\n")))
    })();
    match result {
        Ok(text) => crate::Outcome::success(text),
        Err((code, message)) => crate::Outcome::error(code, message),
    }
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|_| format!("cannot write output file '{}'", shown(path)))
}

/// A checked bundle: the opened files, in the expected name order.
struct Bundle {
    files: Vec<(&'static str, u64, Input)>,
}

/// The structural check of sign (unsigned) and verify (signed): a real
/// directory holding exactly the expected regular files within their limits.
fn check_bundle(arg: &OsStr, signed: bool) -> Result<Bundle, String> {
    let path = absolute(arg)?;
    let shown_path = shown(&path);
    let metadata =
        fs::symlink_metadata(&path).map_err(|_| format!("cannot access bundle '{shown_path}'"))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("bundle '{shown_path}' is a symbolic link"));
    }
    if !metadata.is_dir() {
        return Err(format!("bundle '{shown_path}' is not a directory"));
    }
    let mut expected: Vec<(&'static str, u64)> = vec![
        (REPORTS[0], REPORT_LIMIT),
        (REPORTS[1], REPORT_LIMIT),
        (REPORTS[2], REPORT_LIMIT),
        (MANIFEST, MANIFEST_LIMIT),
    ];
    if signed {
        expected.push((SIGNATURE, SIGNATURE_LIMIT));
    }
    // At most six entries are read: a bundle never holds more.
    let mut present: Vec<Vec<u8>> = Vec::new();
    for entry in fs::read_dir(&path)
        .map_err(|_| format!("cannot read bundle '{shown_path}'"))?
        .take(6)
    {
        let entry = entry.map_err(|_| format!("cannot read bundle '{shown_path}'"))?;
        present.push(entry.file_name().as_bytes().to_vec());
    }
    let has = |name: &str| present.iter().any(|n| n == name.as_bytes());
    if !signed && has(SIGNATURE) && present.len() == 5 {
        return Err(format!(
            "bundle '{shown_path}' is not an unsigned evidence bundle"
        ));
    }
    if signed && !has(SIGNATURE) && present.len() == 4 {
        return Err(format!(
            "bundle '{shown_path}' is not a signed evidence bundle"
        ));
    }
    if let Some((name, _)) = expected.iter().find(|(name, _)| !has(name)) {
        return Err(format!("bundle '{shown_path}' is missing '{name}'"));
    }
    if present.len() != expected.len() {
        return Err(format!(
            "bundle '{shown_path}' contains an unexpected entry"
        ));
    }
    let mut files = Vec::new();
    for (name, limit) in expected {
        let input = check_input(path.join(name).as_os_str(), name, limit)?;
        files.push((name, limit, input));
    }
    Ok(Bundle { files })
}

/// Copies every checked file into the operation's private workspace. The copy
/// must be exactly as long as the file was when it was checked.
fn snapshot(ws: &mut Workspace, bundle: &mut Bundle) -> Result<(), String> {
    for (name, limit, input) in &mut bundle.files {
        let path = ws.precreate(name)?;
        let copied = copy_bounded(input, &path, *limit)
            .ok()
            .flatten()
            .filter(|copied| *copied == input.size)
            .ok_or_else(|| format!("{name} changed or could not be copied"))?;
        private_file(&path, copied).map_err(|()| format!("{name} copy is not private"))?;
    }
    Ok(())
}

/// The manifest of a snapshot, with every report's size and digest checked
/// against it: sizes first, then digests in manifest order.
fn check_reports(
    ws: &Workspace,
    provider: &Provider,
    rejection: &mut Option<Rejection>,
) -> Result<Manifest, String> {
    let bytes =
        fs::read(ws.dir.join(MANIFEST)).map_err(|_| "cannot read the manifest copy".to_owned())?;
    let manifest = parse_manifest(&bytes)?;
    for (name, artifact) in REPORTS.iter().zip(&manifest.artifacts) {
        let size = fs::metadata(ws.dir.join(name)).map_or(0, |m| m.len());
        if size != artifact.size {
            *rejection = Some(Rejection::ReportSize);
            return Err(format!(
                "{name} size {size} does not match the manifest ({})",
                artifact.size
            ));
        }
    }
    for (name, artifact) in REPORTS.iter().zip(&manifest.artifacts) {
        if digest(provider, &ws.dir.join(name))? != artifact.sha256 {
            *rejection = Some(Rejection::ReportDigest);
            return Err(format!("{name} digest does not match the manifest"));
        }
    }
    Ok(manifest)
}

fn key_type_args(key: &Path, public: bool) -> Vec<&OsStr> {
    let mut args = vec![OsStr::new("pkey")];
    if public {
        args.push(OsStr::new("-pubin"));
    } else {
        args.extend([OsStr::new("-passin"), OsStr::new("pass:")]);
    }
    args.extend([
        OsStr::new("-inform"),
        OsStr::new("PEM"),
        OsStr::new("-in"),
        p(key),
        OsStr::new("-text_pub"),
        OsStr::new("-noout"),
    ]);
    args
}

fn sign(bundle: &OsStr, private_key: &OsStr, out_dir: &OsStr) -> Result<String, String> {
    let mut bundle_files = check_bundle(bundle, false)?;
    let private = check_input(private_key, "private key", KEY_LIMIT)?;
    let out = check_out_dir(out_dir)?;
    let inside = out
        .parent()
        .and_then(|parent| fs::canonicalize(parent).ok())
        .zip(fs::canonicalize(absolute(bundle)?).ok())
        .is_none_or(|(parent, bundle)| parent == bundle);
    if inside {
        return Err(format!(
            "output directory '{}' is inside the bundle",
            shown(&out)
        ));
    }
    let provider = open_provider()?;
    let set = key_set(&provider, &key_type_args(&private.path, false))?
        .ok_or("private key is not an ML-DSA key")?;
    within(out, |ws| {
        snapshot(ws, &mut bundle_files)?;
        let manifest = check_reports(ws, &provider, &mut None)?;
        let manifest_copy = ws.dir.join(MANIFEST);
        let signature = ws.precreate(SIGNATURE)?;
        call(
            &provider.path,
            &[
                "pkeyutl".as_ref(),
                "-sign".as_ref(),
                "-rawin".as_ref(),
                "-keyform".as_ref(),
                "PEM".as_ref(),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-inkey".as_ref(),
                p(&private.path),
                "-in".as_ref(),
                p(&manifest_copy),
                "-out".as_ref(),
                p(&signature),
            ],
            "signing",
        )?;
        ws.artifact_of_size(SIGNATURE, set.signature_size())?;
        let finished = call_any(
            &provider.path,
            &[
                "pkeyutl".as_ref(),
                "-verify".as_ref(),
                "-rawin".as_ref(),
                "-keyform".as_ref(),
                "PEM".as_ref(),
                "-passin".as_ref(),
                "pass:".as_ref(),
                "-inkey".as_ref(),
                p(&private.path),
                "-in".as_ref(),
                p(&manifest_copy),
                "-sigfile".as_ref(),
                p(&signature),
            ],
            "verification",
        )?;
        if (finished.status.code(), finished.stdout.as_slice()) != (Some(0), VERIFIED) {
            return Err("provider operation failed: verification".to_owned());
        }
        ws.verify_private()?;
        Ok(format!(
            "Outcome: SIGNED\nBundle: {} (mode 0700)\nFiles: {}, {MANIFEST}, {SIGNATURE} (mode 0600)\n\
             Manifest format: {FORMAT_VERSION}\n{}\
             Signature: CREATED ({}, exact manifest bytes, hedged; verified before publication)\n\
             Report digests: VERIFIED (3 of 3)\n{NOT_ESTABLISHED}{LIMITATIONS}",
            shown(&ws.dir),
            REPORTS.join(", "),
            context_lines(&manifest),
            set.name(),
        ))
    })
}

fn verify(bundle: &OsStr, public_key: &OsStr) -> Result<String, String> {
    verify_in(bundle, public_key, &std::env::temp_dir(), &mut None)
}

/// `proof verify` with the private snapshot created under `parent`, for a
/// caller that must tell a rejection from a failure.
pub(crate) fn verify_in(
    bundle: &OsStr,
    public_key: &OsStr,
    parent: &Path,
    rejection: &mut Option<Rejection>,
) -> Result<String, String> {
    let mut bundle_files = check_bundle(bundle, true)?;
    let public = public_pem(public_key)?;
    let provider = open_provider()?;
    let set = key_set(&provider, &key_type_args(&public.path, true))?
        .ok_or("public key is not an ML-DSA key")?;
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let snapshot_dir: PathBuf = absolute(parent.as_os_str())?.join(format!(
        "horizon-pq-proof-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    within(snapshot_dir, |ws| {
        let outcome = verified(ws, &mut bundle_files, &provider, &public, set, rejection);
        match outcome {
            Ok(text) if ws.cleanup() => Ok(text),
            Ok(_) => Err("cannot remove the private snapshot".to_owned()),
            Err(message) => Err(message),
        }
    })
}

fn verified(
    ws: &mut Workspace,
    bundle: &mut Bundle,
    provider: &Provider,
    public: &Input,
    set: crate::signature::Set,
    rejection: &mut Option<Rejection>,
) -> Result<String, String> {
    snapshot(ws, bundle)?;
    let signature_size = fs::metadata(ws.dir.join(SIGNATURE)).map_or(0, |m| m.len());
    if signature_size != set.signature_size() {
        *rejection = Some(Rejection::SignatureLength);
        return Err(format!(
            "signature is {signature_size} bytes; {} signatures are {} bytes",
            set.name(),
            set.signature_size()
        ));
    }
    let manifest_copy = ws.dir.join(MANIFEST);
    let signature = ws.dir.join(SIGNATURE);
    let finished = call_any(
        &provider.path,
        &[
            "pkeyutl".as_ref(),
            "-verify".as_ref(),
            "-rawin".as_ref(),
            "-pubin".as_ref(),
            "-keyform".as_ref(),
            "PEM".as_ref(),
            "-inkey".as_ref(),
            p(&public.path),
            "-in".as_ref(),
            p(&manifest_copy),
            "-sigfile".as_ref(),
            p(&signature),
        ],
        "verification",
    )?;
    match (finished.status.code(), finished.stdout.as_slice()) {
        (Some(0), VERIFIED) => {}
        (Some(1), REFUSED) => {
            *rejection = Some(Rejection::Signature);
            return Err(
                "signature verification failed (provider reported a failure; \
                 this may include an internal provider error and alone does not prove tampering)"
                    .to_owned(),
            );
        }
        _ => return Err("provider operation failed: verification".to_owned()),
    }
    let manifest = check_reports(ws, provider, rejection)?;
    Ok(format!(
        "Outcome: VERIFIED\nManifest format: {FORMAT_VERSION}\n\
         Producer version: {} (declared, not authenticated)\n{}\
         Evidence completeness: COMPLETE (declared by the signed manifest; discovery not rerun)\n\
         Signature: VALID ({}, exact manifest bytes, operator-supplied public key)\n\
         Report digests: VERIFIED (3 of 3)\n{NOT_ESTABLISHED}{LIMITATIONS}",
        manifest.producer,
        context_lines(&manifest),
        set.name(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const D2: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn sample(hndl: Option<Hndl>) -> Manifest {
        let artifact = |size, sha: &str| Artifact {
            size,
            sha256: sha.to_owned(),
        };
        Manifest {
            producer: "0.1.0".to_owned(),
            policy: Profile::PqTransition,
            usage: Usage::Signature,
            hndl,
            artifacts: [artifact(10, D1), artifact(16_777_216, D2), artifact(1, D1)],
        }
    }

    fn scenario() -> Hndl {
        Hndl {
            confidentiality: 10,
            migration: 0,
            horizon: 100,
            exposure: Exposure::NotIdentified,
        }
    }

    const PLAIN: &str = "HORIZON-PQ proof manifest\nformat-version: 1\n\
        producer-version: 0.1.0\npolicy: pq-transition\nusage: signature\nhndl: none\n\
        scan-status: COMPLETE\n\
        artifact: discovery.txt 10 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
        artifact: migration.txt 16777216 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
        artifact: policy.txt 1 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";

    #[test]
    fn rendering_is_the_frozen_template() {
        assert_eq!(render_manifest(&sample(None)), PLAIN);
        assert!(render_manifest(&sample(Some(scenario()))).contains(
            "\nhndl: confidentiality-years=10 migration-years=0 horizon-years=100 exposure=not-identified\n"
        ));
    }

    #[test]
    fn render_and_parse_round_trip() {
        for manifest in [sample(None), sample(Some(scenario()))] {
            let text = render_manifest(&manifest);
            assert!(text.len() <= 4096 && text.ends_with('\n'));
            assert_eq!(parse_manifest(text.as_bytes()), Ok(manifest));
        }
    }

    fn rejects(text: &str, message: &str) {
        assert_eq!(parse_manifest(text.as_bytes()), Err(message.to_owned()));
    }

    #[test]
    fn parsing_rejects_every_deviation_with_its_line() {
        rejects("", "malformed manifest (line 1)");
        rejects(
            &PLAIN.replace("manifest\n", "manifest \n"),
            "malformed manifest (line 1)",
        );
        rejects(&PLAIN.replace('\n', "\r\n"), "malformed manifest (line 1)");
        rejects(
            &PLAIN.replace("format-version: 1", "format-version: 2"),
            "unsupported manifest format version",
        );
        rejects(
            &PLAIN.replace("format-version: 1", "format-version: 01"),
            "malformed manifest (line 2)",
        );
        rejects(
            &PLAIN.replace("0.1.0", "0.1"),
            "malformed manifest (line 3)",
        );
        rejects(
            &PLAIN.replace("pq-transition", "x"),
            "malformed manifest (line 4)",
        );
        rejects(
            &PLAIN.replace("signature", "Signature"),
            "malformed manifest (line 5)",
        );
        rejects(
            &PLAIN.replace("hndl: none", "hndl:  none"),
            "malformed manifest (line 6)",
        );
        rejects(
            &PLAIN.replace("COMPLETE", "INCOMPLETE"),
            "malformed manifest (line 7)",
        );
        rejects(
            &PLAIN.replace("migration.txt", "../migration.txt"),
            "malformed manifest (line 9)",
        );
        rejects(
            &PLAIN.replace(" 1 ba78", " 0 ba78"),
            "malformed manifest (line 10)",
        );
        rejects(
            &PLAIN.replace(" 10 ba", " 010 ba"),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replace(" 10 ba", " 16777217 ba"),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replace("ba7816bf8f", "BA7816BF8F"),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replacen("ba7816bf8f", "ba7816bf8", 1),
            "malformed manifest (line 8)",
        );
        rejects(
            &PLAIN.replace("policy: pq-transition\n", ""),
            "malformed manifest (line 4)",
        );
        rejects(&(PLAIN.to_owned() + "x\n"), "malformed manifest (line 11)");
        rejects(PLAIN.trim_end_matches('\n'), "malformed manifest (line 10)");
        rejects(
            &PLAIN.replace("0.1.0", "0.1.0\0"),
            "malformed manifest (line 3)",
        );
        for bad in [
            "confidentiality-years=101 migration-years=0 horizon-years=100 exposure=unknown",
            "confidentiality-years=10 migration-years=0 horizon-years=0 exposure=unknown",
            "confidentiality-years=010 migration-years=0 horizon-years=100 exposure=unknown",
            "confidentiality-years=10 migration-years=0 horizon-years=100 exposure=maybe",
            "migration-years=0 confidentiality-years=10 horizon-years=100 exposure=unknown",
        ] {
            rejects(
                &PLAIN.replace("hndl: none", &format!("hndl: {bad}")),
                "malformed manifest (line 6)",
            );
        }
    }
}
