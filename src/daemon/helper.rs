//! Process-group cleanup for commands issued by the daemon worker.

use super::{JobContext, JobError};
use crate::child_process::{exited_without_reaping, stop_group_and_reap};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 4;

const OUTPUT_CAP: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(5);

unsafe extern "C" {
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

#[derive(Debug)]
pub enum HelperError {
    Canceled,
    TimedOut,
    Exit(ExitStatus),
    Io(io::Error),
}

impl From<JobError> for HelperError {
    fn from(value: JobError) -> Self {
        match value {
            JobError::Canceled => Self::Canceled,
            JobError::TimedOut => Self::TimedOut,
            _ => unreachable!("context only reports cancellation and deadline"),
        }
    }
}

impl From<io::Error> for HelperError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<HelperError> for JobError {
    fn from(value: HelperError) -> Self {
        match value {
            HelperError::Canceled => Self::Canceled,
            HelperError::TimedOut => Self::TimedOut,
            HelperError::Exit(_) | HelperError::Io(_) => Self::Failed,
        }
    }
}

#[derive(Debug, Default)]
pub struct HelperOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

/// Run an argument-vector command and reap its leader before returning. Helpers and
/// their descendants must stay in the assigned process group. Output is drained
/// throughout execution and retained up to OUTPUT_CAP bytes per stream.
pub fn run_helper(
    command: &mut Command,
    context: &JobContext,
) -> Result<HelperOutput, HelperError> {
    context.check()?;
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .spawn()?;
    let mut stdout = child.stdout.take().expect("configured stdout pipe");
    let mut stderr = child.stderr.take().expect("configured stderr pipe");
    let mut output = HelperOutput::default();

    let outcome: Result<(), HelperError> = (|| {
        set_nonblocking(stdout.as_raw_fd())?;
        set_nonblocking(stderr.as_raw_fd())?;
        loop {
            context.check()?;
            let output_ready = read_chunk(&mut stdout, &mut output.stdout, &mut output.truncated)?;
            let errors_ready = read_chunk(&mut stderr, &mut output.stderr, &mut output.truncated)?;
            if exited_without_reaping(child.id())? {
                return Ok(());
            }
            if !output_ready && !errors_ready {
                thread::sleep(POLL_INTERVAL);
            }
        }
    })();

    // Keep the leader waitable until the group is gone to prevent PID reuse between
    // observing exit and signaling descendants. Always attempt the direct child
    // reap even if group signaling itself fails.
    let status = stop_group_and_reap(&mut child)?;
    outcome?;
    context.check()?;
    if !status.success() {
        return Err(HelperError::Exit(status));
    }

    while read_chunk(&mut stdout, &mut output.stdout, &mut output.truncated)? {
        context.check()?;
    }
    while read_chunk(&mut stderr, &mut output.stderr, &mut output.truncated)? {
        context.check()?;
    }
    Ok(output)
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fd comes from a live pipe and both commands take integer flags.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags == -1 || unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_chunk(
    pipe: &mut impl Read,
    retained: &mut Vec<u8>,
    truncated: &mut bool,
) -> io::Result<bool> {
    let mut buffer = [0; 8192];
    match pipe.read(&mut buffer) {
        Ok(0) => Ok(false),
        Ok(size) => {
            let saved = size.min(OUTPUT_CAP - retained.len());
            retained.extend_from_slice(&buffer[..saved]);
            *truncated |= saved != size;
            Ok(true)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::CURRENT;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU8;
    use std::time::Instant;

    const ESRCH: i32 = 3;
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }

    fn context(timeout: Duration) -> JobContext {
        JobContext {
            generation: 0,
            deadline: Instant::now() + timeout,
            authorization: Arc::new(AtomicU8::new(CURRENT)),
            open_job: false,
        }
    }

    #[test]
    fn daemon_helper_times_out_and_reaps_leader() {
        let lead = format!("/tmp/wg-selector-leader-{}", std::process::id());
        let _ = std::fs::remove_file(&lead);
        let mut stalled = Command::new("/bin/sh");
        stalled.args([
            "-c",
            "printf '%s' \"$$\" > \"$1\"; exec sleep 30",
            "sh",
            &lead,
        ]);
        let started = Instant::now();
        assert!(matches!(
            run_helper(&mut stalled, &context(Duration::from_millis(300))),
            Err(HelperError::TimedOut)
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
        let pid: i32 = std::fs::read_to_string(&lead).unwrap().parse().unwrap();
        std::fs::remove_file(&lead).unwrap();
        // SAFETY: signal zero observes whether the helper's PID still exists.
        assert_eq!(unsafe { kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(ESRCH));
    }

    #[test]
    fn daemon_helper_kills_descendants_when_leader_exits() {
        let marker = format!("/tmp/wg-selector-orphan-{}", std::process::id());
        let _ = std::fs::remove_file(&marker);
        let mut fork = Command::new("/bin/sh");
        fork.args([
            "-c",
            "(sleep 0.3; printf late > \"$1\") & printf 'spawned'; exit 0",
            "sh",
            &marker,
        ]);
        let output = run_helper(&mut fork, &context(Duration::from_secs(2))).unwrap();
        assert_eq!(output.stdout, b"spawned");
        thread::sleep(Duration::from_millis(450));
        assert!(!std::path::Path::new(&marker).exists());
    }

    #[test]
    fn daemon_helper_drains_both_streams_and_bounds_diagnostics() {
        let mut flood = Command::new("/bin/sh");
        flood.args([
            "-c",
            "head -c 131072 /dev/zero; head -c 131072 /dev/zero >&2",
        ]);
        let output = run_helper(&mut flood, &context(Duration::from_secs(3))).unwrap();
        assert_eq!(output.stdout.len(), OUTPUT_CAP);
        assert_eq!(output.stderr.len(), OUTPUT_CAP);
        assert!(output.truncated);
    }
}
