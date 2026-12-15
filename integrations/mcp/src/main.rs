//! horizon-pq-mcp: a local STDIO MCP server exposing ten read-only HORIZON-PQ
//! commands. The workspace root and the Core binary are fixed at startup.

mod paths;
mod runner;
mod server;
mod tools;

use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;
use server::{Config, Hpq, Shared};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{Semaphore, watch};

const USAGE: &str = "usage: horizon-pq-mcp --root <ABS_DIR> --binary <ABS_FILE> \
[--timeout-secs <1-600>] [--max-output-bytes <1024-4194304>]\n       horizon-pq-mcp --help | --version\n";
const MAX_MESSAGE_BYTES: usize = 256 * 1024;

struct Args {
    root: String,
    binary: String,
    timeout: u64,
    max_output: usize,
}

fn usage_error(why: &str) -> ! {
    eprintln!("horizon-pq-mcp: {why}");
    eprint!("{USAGE}");
    std::process::exit(2);
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| {
            a.into_string()
                .unwrap_or_else(|_| usage_error("arguments must be valid UTF-8"))
        })
        .collect();
    let (mut root, mut binary, mut timeout, mut max_output) = (None, None, None, None);
    let mut it = argv.into_iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--version" => {
                println!("horizon-pq-mcp {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--root" | "--binary" | "--timeout-secs" | "--max-output-bytes" => {
                let Some(v) = it.next() else {
                    usage_error("missing value for a flag")
                };
                let slot = match flag.as_str() {
                    "--root" => &mut root,
                    "--binary" => &mut binary,
                    "--timeout-secs" => &mut timeout,
                    _ => &mut max_output,
                };
                if slot.replace(v).is_some() {
                    usage_error("duplicate flag");
                }
            }
            _ => usage_error("unknown argument"),
        }
    }
    let num = |v: Option<String>, lo: u64, hi: u64, default: u64, what: &str| -> u64 {
        match v {
            None => default,
            Some(s) => match s.parse::<u64>() {
                Ok(n) if (lo..=hi).contains(&n) => n,
                _ => usage_error(what),
            },
        }
    };
    Args {
        root: root.unwrap_or_else(|| usage_error("--root is required")),
        binary: binary.unwrap_or_else(|| usage_error("--binary is required")),
        timeout: num(timeout, 1, 600, 60, "--timeout-secs must be 1 to 600"),
        max_output: num(
            max_output,
            1024,
            4_194_304,
            1_048_576,
            "--max-output-bytes must be 1024 to 4194304",
        ) as usize,
    }
}

fn fail(why: &str) -> ! {
    eprintln!("horizon-pq-mcp: {why}");
    std::process::exit(2);
}

/// The home directory of the effective user from the passwd database, so the
/// refusal does not depend on the environment the host started us with.
fn passwd_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 16384];
    // SAFETY: `passwd` is plain data, zero is a valid initial value.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes only into `pwd` and `buf`, both alive and sized
    // as passed; `pw_dir` points into `buf` and is copied before `buf` drops.
    let dir = unsafe {
        let rc = libc::getpwuid_r(
            libc::geteuid(),
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut res,
        );
        if rc != 0 || res.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr(pwd.pw_dir).to_bytes().to_vec()
    };
    Path::new(std::ffi::OsStr::from_bytes(&dir))
        .canonicalize()
        .ok()
}

/// Absolute, existing, canonical directory that is neither `/` nor the user's
/// home directory nor one of its ancestors. Both the passwd home and `$HOME`
/// (when set) count; they are read only for this check.
fn check_root(root: &str) -> PathBuf {
    if !root.starts_with('/') {
        fail("--root must be an absolute path");
    }
    let canonical = Path::new(root)
        .canonicalize()
        .unwrap_or_else(|_| fail("--root does not exist"));
    if !canonical.is_dir() {
        fail("--root is not a directory");
    }
    if canonical.parent().is_none() {
        fail("--root must not be the filesystem root");
    }
    let env_home = std::env::var_os("HOME").and_then(|h| Path::new(&h).canonicalize().ok());
    if [passwd_home(), env_home]
        .into_iter()
        .flatten()
        .any(|h| h.starts_with(&canonical))
    {
        fail("--root must not be the home directory or one of its ancestors");
    }
    canonical
}

async fn check_binary(
    binary: &str,
    root: &Path,
    stop: impl std::future::Future<Output = ()>,
) -> (PathBuf, String) {
    if !binary.starts_with('/') {
        fail("--binary must be an absolute path");
    }
    let canonical = Path::new(binary)
        .canonicalize()
        .unwrap_or_else(|_| fail("--binary does not exist"));
    let executable = std::fs::metadata(&canonical)
        .map(|m| {
            m.is_file() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0
        })
        .unwrap_or(false);
    if !executable {
        fail("--binary is not an executable regular file");
    }
    let o = runner::run(
        &canonical,
        root,
        &["--version".to_string()],
        Duration::from_secs(10),
        4096,
        stop,
    )
    .await;
    let Some(line) = core_version_line(&o.status, &o.stdout) else {
        fail("--binary is not HORIZON-PQ 0.2.x or 0.3.x");
    };
    (canonical, line.to_string())
}

/// The accepted `--version` output of the Core binary, without its single
/// trailing newline: exactly `horizon-pq 0.<M>.<P>` with M in {2, 3} and P one
/// to nine ASCII digits, from a run that completed. Anything else is `None`.
fn core_version_line<'a>(status: &str, stdout: &'a str) -> Option<&'a str> {
    let line = stdout.strip_suffix('\n').unwrap_or(stdout);
    let patch = line
        .strip_prefix("horizon-pq 0.2.")
        .or_else(|| line.strip_prefix("horizon-pq 0.3."))?;
    let ok = status == "completed"
        && !patch.is_empty()
        && patch.len() <= 9
        && patch.bytes().all(|b| b.is_ascii_digit());
    ok.then_some(line)
}

/// Resolves when SIGTERM, SIGINT or SIGHUP arrives.
struct Stop {
    term: Signal,
    int: Signal,
    hup: Signal,
}

impl Stop {
    fn install() -> Stop {
        let on = |k| signal(k).unwrap_or_else(|_| fail("cannot install signal handlers"));
        Stop {
            term: on(SignalKind::terminate()),
            int: on(SignalKind::interrupt()),
            hup: on(SignalKind::hangup()),
        }
    }
    async fn wait(&mut self) {
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.int.recv() => {}
            _ = self.hup.recv() => {}
        }
    }
}

// A current-thread runtime keeps every child spawn on the main thread, which
// PR_SET_PDEATHSIG in runner.rs relies on. Do not switch to a multi-thread one.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args = parse_args();
    let mut stop = Stop::install();
    let root = check_root(&args.root);
    let (binary, tool_version) = check_binary(&args.binary, &root, stop.wait()).await;
    let (shutdown, _) = watch::channel(false);
    let shared = Arc::new(Shared {
        cfg: Config {
            root,
            binary,
            tool_version,
            timeout: Duration::from_secs(args.timeout),
            max_output: args.max_output,
        },
        slot: Semaphore::new(1),
        pending: AtomicUsize::new(0),
        shutdown,
    });
    let (read, write) = rmcp::transport::stdio_pipes();
    let transport = AsyncRwTransport::new(read, write).with_max_line_length(MAX_MESSAGE_BYTES);
    // A signal during the handshake exits cleanly: no child exists yet.
    let service = tokio::select! {
        r = Hpq(shared.clone()).serve(transport) => match r {
            Ok(s) => s,
            Err(_) => std::process::exit(1),
        },
        _ = stop.wait() => std::process::exit(0),
    };
    // Client EOF or a termination signal: both take the same cleanup path.
    tokio::select! {
        _ = service.waiting() => {}
        _ = stop.wait() => {}
    }
    // The client is gone or we were told to stop: stop any running child and let it be reaped.
    let _ = shared.shutdown.send(true);
    for _ in 0..200 {
        if shared.pending.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::core_version_line;

    #[test]
    fn admits_only_0_2_and_0_3_families() {
        for v in ["0.2.0", "0.2.15", "0.3.0", "0.3.7", "0.3.123456789"] {
            let out = format!("horizon-pq {v}\n");
            assert_eq!(
                core_version_line("completed", &out),
                Some(format!("horizon-pq {v}").as_str())
            );
            assert!(core_version_line("completed", &out[..out.len() - 1]).is_some());
        }
    }

    #[test]
    fn refuses_everything_else() {
        for out in [
            "horizon-pq 0.1.9\n",
            "horizon-pq 0.4.0\n",
            "horizon-pq 0.10.0\n",
            "horizon-pq 1.2.0\n",
            "horizon-pq 0.3\n",
            "horizon-pq 0.3.\n",
            "horizon-pq 0.3.x\n",
            "horizon-pq 0.3.0-evil\n",
            "horizon-pq 0.3.0 extra\n",
            " horizon-pq 0.3.0\n",
            "horizon-pq 0.3.0 \n",
            "horizon-pq 0.3.0\n\n",
            "horizon-pq 0.3.0\nmore\n",
            "horizon-pq 0.3.1234567890\n",
            "other-tool 0.3.0\n",
            "hello world\n",
            "",
        ] {
            assert_eq!(core_version_line("completed", out), None, "{out:?}");
        }
        for status in ["execution_failure", "timeout", "incomplete"] {
            assert_eq!(core_version_line(status, "horizon-pq 0.3.0\n"), None);
        }
    }
}
