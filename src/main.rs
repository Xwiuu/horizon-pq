mod discovery;
mod registry;
mod risk;

use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use discovery::{LimitKind, Limits, Reason, Report};
use registry::{Algorithm, QuantumClass};

macro_rules! name {
    () => {
        env!("CARGO_PKG_NAME")
    };
}

macro_rules! version {
    () => {
        concat!(name!(), " ", env!("CARGO_PKG_VERSION"), "\n")
    };
}

macro_rules! root_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " [--help | --version]\n",
            "       ",
            name!(),
            " registry <COMMAND>\n",
            "       ",
            name!(),
            " scan <DIRECTORY>\n",
        )
    };
}

macro_rules! scan_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " scan <DIRECTORY>\n",
            "       ",
            name!(),
            " scan --help\n",
        )
    };
}

macro_rules! registry_usage {
    () => {
        concat!(
            "Usage: ",
            name!(),
            " registry list\n",
            "       ",
            name!(),
            " registry show <ALGORITHM>\n",
            "       ",
            name!(),
            " registry --help\n",
        )
    };
}

const VERSION: &str = version!();
const ROOT_USAGE: &str = root_usage!();
const HELP: &str = concat!(
    version!(),
    env!("CARGO_PKG_DESCRIPTION"),
    "\n\n",
    root_usage!(),
    "\n",
    "Commands:\n",
    "  registry   Query the built-in cryptographic algorithm registry\n",
    "  scan       Find textual algorithm references in local source files\n",
    "\n",
    "Options:\n",
    "  --help     Print help and exit\n",
    "  --version  Print version and exit\n",
);
const REGISTRY_USAGE: &str = registry_usage!();
const REGISTRY_HELP: &str = concat!(
    "Query the built-in cryptographic algorithm registry (informational only).\n",
    "\n",
    registry_usage!(),
    "\n",
    "Commands:\n",
    "  list              List all registry entries\n",
    "  show <ALGORITHM>  Show metadata for one entry (ASCII case-insensitive)\n",
);
const SCAN_USAGE: &str = scan_usage!();
const SCAN_HELP: &str = concat!(
    "Find textual references to registry algorithms in local source files.\n",
    "Offline and read-only. A finding is textual evidence only, not proof of use.\n",
    "\n",
    scan_usage!(),
    "\n",
    "Exit status:\n",
    "  0  Scan complete (with or without findings)\n",
    "  1  Scan incomplete, directory unreadable, or output write failure\n",
    "  2  Usage error, or DIRECTORY missing, not a directory, or a symbolic link\n",
);
const EVIDENCE: &str = "textual-match";
const LIMITATIONS: &str = "\
Limitations:
  Findings are textual matches of registry identifiers in allowlisted
  source files. They do not prove that an algorithm is used, executed,
  correctly configured, exploitable or vulnerable. Quantum classes
  describe the algorithm, not the scanned application. Aliases, library
  APIs, other file types and excluded entries are not inspected.
  Details: docs/DISCOVERY.md
";
const SHOW_DISCLAIMER: &str =
    "Informational only. Standardization is not implementation validation or certification.\n";

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if let Some((first, rest)) = args.split_first()
        && first == "scan"
    {
        return scan_command(rest);
    }
    match run(&args) {
        Ok(text) => match write_stdout(&text) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(message) => {
            // Exit status 2 already reports the usage error; a failed stderr
            // write has no better channel to be reported on, so it is ignored.
            let _ = io::stderr().lock().write_all(message.as_bytes());
            ExitCode::from(2)
        }
    }
}

/// Returns the stdout text on success, or the complete stderr message.
fn run(args: &[OsString]) -> Result<String, String> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(HELP.to_owned());
    };
    let text = match first.to_str() {
        Some("--help") => HELP,
        Some("--version") => VERSION,
        Some("registry") => return registry_command(rest),
        _ => return Err(usage_error("unrecognized argument", first, ROOT_USAGE)),
    };
    if let Some(extra) = rest.first() {
        return Err(usage_error("unexpected argument", extra, ROOT_USAGE));
    }
    Ok(text.to_owned())
}

fn registry_command(args: &[OsString]) -> Result<String, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(format!("error: missing registry command\n{REGISTRY_USAGE}"));
    };
    match command.to_str() {
        Some("--help") => {
            reject_extra(rest)?;
            Ok(REGISTRY_HELP.to_owned())
        }
        Some("list") => {
            reject_extra(rest)?;
            Ok(render_list())
        }
        Some("show") => {
            let Some((id, rest)) = rest.split_first() else {
                return Err(format!(
                    "error: missing algorithm identifier\n{REGISTRY_USAGE}"
                ));
            };
            reject_extra(rest)?;
            // A non-UTF-8 identifier never matches.
            match id.to_str().and_then(registry::find) {
                Some(algorithm) => Ok(render_show(algorithm)),
                None => Err(format!(
                    "error: unknown algorithm '{}'\nRun '{} registry list' to see supported identifiers.\n",
                    id.to_string_lossy(),
                    name!(),
                )),
            }
        }
        _ => Err(usage_error(
            "unrecognized registry command",
            command,
            REGISTRY_USAGE,
        )),
    }
}

fn reject_extra(rest: &[OsString]) -> Result<(), String> {
    match rest.first() {
        Some(extra) => Err(usage_error("unexpected argument", extra, REGISTRY_USAGE)),
        None => Ok(()),
    }
}

fn usage_error(what: &str, arg: &OsString, usage: &str) -> String {
    format!("error: {what} '{}'\n{usage}", arg.to_string_lossy())
}

fn purposes(algorithm: &Algorithm) -> String {
    let labels: Vec<&str> = algorithm.purposes.iter().map(|p| p.label()).collect();
    labels.join(", ")
}

fn render_list() -> String {
    let mut out = format!("{:<13}{:<41}{}\n", "IDENTIFIER", "PURPOSES", "QUANTUM");
    for algorithm in registry::all() {
        out.push_str(&format!(
            "{:<13}{:<41}{}\n",
            algorithm.id,
            purposes(algorithm),
            algorithm.quantum.label()
        ));
    }
    out
}

fn render_show(algorithm: &Algorithm) -> String {
    let mut out = String::new();
    let mut field = |label: &str, value: &str| out.push_str(&format!("{label:<18}{value}\n"));
    field("Identifier:", algorithm.id);
    field("Name:", algorithm.name);
    field("Family:", algorithm.family);
    field("Purposes:", &purposes(algorithm));
    field("Standardization:", algorithm.standardization.label());
    field(
        "Quantum:",
        &format!(
            "{} ({})",
            algorithm.quantum.label(),
            algorithm.quantum.description()
        ),
    );
    field("PQC category:", algorithm.pqc_category.label());
    for (index, reference) in algorithm.references.iter().enumerate() {
        let label = if index == 0 { "References:" } else { "" };
        field(label, &format!("{} <{}>", reference.id, reference.url));
    }
    field("Notes:", algorithm.notes);
    out.push('\n');
    out.push_str(SHOW_DISCLAIMER);
    out
}

fn write_stdout(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

/// Result of the `scan` command: stdout text, stderr text and exit status.
struct Outcome {
    stdout: String,
    stderr: String,
    code: u8,
}

impl Outcome {
    fn error(code: u8, stderr: String) -> Self {
        Self {
            stdout: String::new(),
            stderr,
            code,
        }
    }

    fn usage_error(first_line: String) -> Self {
        Self::error(2, format!("{first_line}\n{SCAN_USAGE}"))
    }
}

fn scan_command(args: &[OsString]) -> ExitCode {
    let outcome = scan(args);
    let mut code = outcome.code;
    if !outcome.stdout.is_empty() && write_stdout(&outcome.stdout).is_err() {
        code = 1;
    }
    if !outcome.stderr.is_empty() {
        // The exit status already reports the failure; a failed stderr
        // write has no better channel to be reported on.
        let _ = io::stderr().lock().write_all(outcome.stderr.as_bytes());
    }
    ExitCode::from(code)
}

fn scan(args: &[OsString]) -> Outcome {
    let Some((first, rest)) = args.split_first() else {
        return Outcome::usage_error("error: missing directory argument".to_owned());
    };
    let unexpected = |extra: &OsString| {
        Outcome::usage_error(format!(
            "error: unexpected argument '{}'",
            escape(extra.as_bytes())
        ))
    };
    if first.as_bytes() == b"--help" {
        return match rest.first() {
            Some(extra) => unexpected(extra),
            None => Outcome {
                stdout: SCAN_HELP.to_owned(),
                stderr: String::new(),
                code: 0,
            },
        };
    }
    if first.as_bytes().starts_with(b"-") {
        return Outcome::usage_error(format!(
            "error: unrecognized option '{}'",
            escape(first.as_bytes())
        ));
    }
    if let Some(extra) = rest.first() {
        return unexpected(extra);
    }

    let shown = escape(first.as_bytes());
    // Dropping trailing slashes makes `link/` refer to the link itself.
    let root: PathBuf = Path::new(first).components().collect();
    match fs::symlink_metadata(&root) {
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Outcome::error(2, format!("error: directory not found '{shown}'\n"))
        }
        Err(error) => Outcome::error(
            1,
            format!(
                "error: cannot access '{shown}': {}\n",
                reason_label(Reason::of(&error))
            ),
        ),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Outcome::error(2, format!("error: symbolic link not followed '{shown}'\n"))
        }
        Ok(metadata) if !metadata.is_dir() => {
            Outcome::error(2, format!("error: not a directory '{shown}'\n"))
        }
        Ok(_) => match discovery::scan(&root, &Limits::DEFAULT) {
            Err(reason) => Outcome::error(
                1,
                format!(
                    "error: cannot read directory '{shown}': {}\n",
                    reason_label(reason)
                ),
            ),
            Ok(report) => {
                let complete = report.is_complete();
                Outcome {
                    stdout: render_report(&report),
                    stderr: if complete {
                        String::new()
                    } else {
                        "error: scan incomplete\n".to_owned()
                    },
                    code: if complete { 0 } else { 1 },
                }
            }
        },
    }
}

fn reason_label(reason: Reason) -> &'static str {
    match reason {
        Reason::PermissionDenied => "permission denied",
        Reason::NotFound => "not found",
        Reason::Io => "I/O error",
        Reason::NotRegularFile => "not a regular file",
    }
}

fn limit_label(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Depth => "maximum directory depth",
        LimitKind::Entries => "maximum directory entries",
        LimitKind::Files => "maximum eligible files",
        LimitKind::TotalBytes => "maximum bytes read",
        LimitKind::Findings => "maximum findings",
    }
}

/// Escapes raw bytes as printable ASCII: `\\` for a backslash, `\u{X}` for
/// any other character outside 0x20..=0x7E and `\xHH` for invalid UTF-8.
fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                ' '..='~' => out.push(c),
                _ => {
                    let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
                }
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// Escaped relative path components joined by `/`; the root is `.`.
fn display_path(path: &Path) -> String {
    if path.as_os_str().is_empty() {
        return ".".to_owned();
    }
    let components: Vec<String> = path
        .components()
        .map(|component| escape(component.as_os_str().as_bytes()))
        .collect();
    components.join("/")
}

fn render_report(report: &Report) -> String {
    let mut out =
        String::from("HORIZON-PQ discovery report\nMode: offline read-only static text scan\n");
    let status = if report.is_complete() {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    };
    let _ = writeln!(out, "Status: {status}");
    if let Some((kind, value)) = report.limit {
        let _ = writeln!(out, "Limit reached: {} ({value})", limit_label(kind));
    }
    let skipped = &report.skipped;
    let total = skipped.hidden
        + skipped.symbolic_link
        + skipped.excluded_directory
        + skipped.unsupported_extension
        + skipped.special_file
        + skipped.oversized;
    let _ = writeln!(out, "Files scanned: {}", report.files_scanned);
    let _ = writeln!(
        out,
        "Entries skipped: {total} (hidden {}, symbolic link {}, excluded directory {}, unsupported extension {}, special file {}, oversized {})",
        skipped.hidden,
        skipped.symbolic_link,
        skipped.excluded_directory,
        skipped.unsupported_extension,
        skipped.special_file,
        skipped.oversized,
    );
    let _ = writeln!(out, "Errors: {}", report.errors.len());
    let _ = writeln!(out, "Findings: {}", report.findings.len());

    out.push_str("\nFindings by quantum class:\n");
    let mut classes: Vec<QuantumClass> = Vec::new();
    for algorithm in registry::all() {
        if !classes.contains(&algorithm.quantum) {
            classes.push(algorithm.quantum);
        }
    }
    for class in classes {
        let count = report
            .findings
            .iter()
            .filter(|finding| finding.algorithm.quantum == class)
            .count();
        let _ = writeln!(out, "  {:<21}{count}", class.label());
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let [algorithm, quantum, evidence, location] =
            ["ALGORITHM", "QUANTUM", "EVIDENCE", "LOCATION"];
        let _ = writeln!(
            out,
            "  {algorithm:<13}{quantum:<21}{evidence:<15}{location}"
        );
        for finding in &report.findings {
            let _ = writeln!(
                out,
                "  {:<13}{:<21}{:<15}{}:{}",
                finding.algorithm.id,
                finding.algorithm.quantum.label(),
                EVIDENCE,
                display_path(&finding.path),
                finding.line,
            );
        }
    }

    if !report.errors.is_empty() {
        out.push_str("\nErrors:\n");
        for error in &report.errors {
            let _ = writeln!(
                out,
                "  {}: {}",
                display_path(&error.path),
                reason_label(error.reason)
            );
        }
    }

    out.push('\n');
    out.push_str(LIMITATIONS);
    out
}
