mod registry;

use std::env;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::process::ExitCode;

macro_rules! usage {
    () => {
        concat!("Usage: ", env!("CARGO_PKG_NAME"), " [--help | --version]\n")
    };
}

macro_rules! version {
    () => {
        concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n")
    };
}

const USAGE: &str = usage!();
const VERSION: &str = version!();
const HELP: &str = concat!(
    version!(),
    env!("CARGO_PKG_DESCRIPTION"),
    "\n\n",
    usage!(),
    "\n",
    "Options:\n",
    "  --help     Print help and exit\n",
    "  --version  Print version and exit\n",
);

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let text = match args.next() {
        None => HELP,
        Some(arg) if arg == "--help" => HELP,
        Some(arg) if arg == "--version" => VERSION,
        Some(arg) => return usage_error("unrecognized", &arg),
    };
    if let Some(extra) = args.next() {
        return usage_error("unexpected", &extra);
    }
    match write_stdout(text) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn write_stdout(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

fn usage_error(kind: &str, arg: &OsStr) -> ExitCode {
    let message = format!(
        "error: {kind} argument '{}'\n{USAGE}",
        arg.to_string_lossy()
    );
    // Exit status 2 already reports the usage error; a failed stderr write
    // has no better channel to be reported on, so it is deliberately ignored.
    let _ = io::stderr().lock().write_all(message.as_bytes());
    ExitCode::from(2)
}
