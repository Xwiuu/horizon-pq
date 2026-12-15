//! Runs the Core binary once: no shell, no stdin, minimal environment, own
//! process group, bounded time and output, always killed and reaped.

use std::future::Future;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

pub struct Outcome {
    pub exit_code: Option<i32>,
    pub status: &'static str,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub message: String,
}

impl Outcome {
    pub fn failed(status: &'static str, message: impl Into<String>) -> Outcome {
        Outcome {
            exit_code: None,
            status,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            message: message.into(),
        }
    }
}

enum End {
    Exited(std::process::ExitStatus),
    Overflow,
    IoError,
    Timeout,
    Cancelled,
}

async fn read_capped<R: AsyncRead + Unpin>(
    mut r: R,
    cap: usize,
    buf: &mut Vec<u8>,
) -> Result<(), End> {
    let mut chunk = [0u8; 8192];
    loop {
        let n = r.read(&mut chunk).await.map_err(|_| End::IoError)?;
        if n == 0 {
            return Ok(());
        }
        let room = cap - buf.len();
        if n > room {
            buf.extend_from_slice(&chunk[..room]);
            return Err(End::Overflow);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Kills the whole process group of a child that has not been reaped yet.
fn kill_group(pid: u32) {
    if let Ok(pgid) = i32::try_from(pid) {
        // SAFETY: killpg only sends a signal; `pgid` is the group created for
        // our own, still unreaped child, so it cannot name an unrelated group.
        unsafe {
            libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

pub async fn run(
    binary: &Path,
    root: &Path,
    argv: &[String],
    timeout: Duration,
    cap: usize,
    cancel: impl Future<Output = ()>,
) -> Outcome {
    // SAFETY (pre_exec below): only async-signal-safe calls run between fork
    // and exec (prctl, getppid, _exit); nothing allocates or takes a lock.
    // PR_SET_PDEATHSIG is tied to the parent *thread* that spawned the child.
    // main() runs a current-thread runtime, so every spawn happens on the main
    // thread, which lives as long as the process: when the server dies (even by
    // SIGKILL) the kernel sends SIGKILL to the direct child. Grandchildren are
    // not covered. The getppid check closes the race where the parent is
    // already gone before prctl took effect.
    let parent = std::process::id() as libc::pid_t;
    let mut cmd = Command::new(binary);
    cmd.args(argv)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    unsafe {
        cmd.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    let Ok(mut child) = cmd.spawn() else {
        return Outcome::failed(
            "execution_failure",
            "the HORIZON-PQ binary could not be started",
        );
    };
    let pid = child.id();
    let (Some(so), Some(se)) = (child.stdout.take(), child.stderr.take()) else {
        return Outcome::failed(
            "execution_failure",
            "the child output pipes could not be opened",
        );
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let end = {
        let io = async {
            tokio::try_join!(
                read_capped(so, cap, &mut out),
                read_capped(se, cap, &mut err)
            )?;
            child
                .wait()
                .await
                .map(End::Exited)
                .map_err(|_| End::IoError)
        };
        tokio::select! {
            r = io => r.unwrap_or_else(|e| e),
            _ = tokio::time::sleep(timeout) => End::Timeout,
            _ = cancel => End::Cancelled,
        }
    };
    if !matches!(end, End::Exited(_)) {
        // Not yet reaped, so the group id is still ours: kill, then reap.
        if let Some(pid) = pid {
            kill_group(pid);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }
    let (exit_code, status, truncated, message) = match end {
        End::Exited(s) => match s.code() {
            Some(0) => (Some(0), "completed", false, ""),
            Some(1) => (
                Some(1),
                "incomplete",
                false,
                "HORIZON-PQ reported an incomplete result (exit 1)",
            ),
            Some(2) => (
                Some(2),
                "invalid_arguments",
                false,
                "HORIZON-PQ rejected the arguments (exit 2)",
            ),
            Some(c) => (
                Some(c),
                "execution_failure",
                false,
                "HORIZON-PQ exited with an unexpected status",
            ),
            None => (
                None,
                "execution_failure",
                false,
                "HORIZON-PQ was terminated by a signal",
            ),
        },
        End::Overflow => (
            None,
            "output_limit_exceeded",
            true,
            "output limit exceeded; the child was killed and the output is truncated",
        ),
        End::IoError => (
            None,
            "execution_failure",
            false,
            "reading the child output failed",
        ),
        End::Timeout => (
            None,
            "timeout",
            false,
            "the deadline passed; the child was killed",
        ),
        End::Cancelled => (
            None,
            "execution_failure",
            false,
            "the request was cancelled or the server is shutting down",
        ),
    };
    Outcome {
        exit_code,
        status,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
        truncated,
        message: message.into(),
    }
}
