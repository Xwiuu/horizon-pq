mod discovery;
mod registry;

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use registry::Algorithm;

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
const SHOW_DISCLAIMER: &str =
    "Informational only. Standardization is not implementation validation or certification.\n";

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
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
