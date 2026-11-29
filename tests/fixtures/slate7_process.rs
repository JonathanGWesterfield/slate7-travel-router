use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wg_selector::selector::CommandError;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

pub struct TempDirectory(PathBuf);

impl TempDirectory {
    pub fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!(
            "slate7-fixture-{}-{}-{}",
            now.as_nanos(),
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private fixture directory");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SIGKILL: i32 = 9;

unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// The fixture keeps a shell leader alive for the entire test. Its process group
/// remains reserved until we signal it, even if the nested helper's parent exits.
pub struct Helper {
    leader: Child,
    reaped: bool,
}

impl Helper {
    pub fn launch(directory: &Path, orphan: bool) -> io::Result<Self> {
        let script = r#"
set -eu
if [ "$1" = orphan ]; then
    "$2" -c '
        (
            printf ready > "$1/descendant-ready"
            while [ ! -f "$1/release" ]; do sleep 0.02; done
            printf late > "$1/late-write"
        ) &
    ' sh "$3"
    printf exited > "$3/parent-exited"
else
    printf ready > "$3/stalled-ready"
fi
while :; do sleep 3600; done
"#;
        let leader = Command::new("/bin/sh")
            .args(["-c", script, "sh"])
            .arg(if orphan { "orphan" } else { "stalled" })
            .arg("/bin/sh")
            .arg(directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        Ok(Self {
            leader,
            reaped: false,
        })
    }

    pub fn pid(&self) -> u32 {
        self.leader.id()
    }

    pub fn stop(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.leader.try_wait()? {
            self.reaped = true;
            return Err(io::Error::other(format!(
                "fixture process-group leader exited before cleanup: {status}"
            )));
        }
        // SAFETY: the fixture owns this live process and assigned the group its PID.
        let signaled = unsafe { kill(-(self.leader.id() as i32), SIGKILL) };
        if signaled != 0 {
            let error = io::Error::last_os_error();
            let _ = self.leader.kill();
            let _ = self.leader.wait();
            self.reaped = true;
            return Err(error);
        }
        let status = self.leader.wait()?;
        self.reaped = true;
        Ok(status)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.stop();
        }
    }
}

pub fn wait_for(path: &Path, deadline: Instant) -> io::Result<()> {
    while !path.is_file() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("fixture did not create {}", path.display()),
            ));
        }
        thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

/// Return only after the process group has been stopped and the leader reaped.
pub fn terminate_at_deadline(
    helper: &mut Helper,
    deadline: Instant,
    mut check: impl FnMut() -> Result<(), CommandError>,
) -> Result<(), CommandError> {
    let error = loop {
        if let Err(error) = check() {
            break error;
        }
        if Instant::now() >= deadline {
            break CommandError::TimedOut;
        }
        thread::sleep(POLL_INTERVAL);
    };
    helper
        .stop()
        .map_err(|error| CommandError::Failed(format!("helper cleanup: {error}")))?;
    Err(error)
}

#[test]
fn stalled_helper_is_killed_and_leader_reaped() {
    use std::os::unix::process::ExitStatusExt;

    let directory = TempDirectory::new();
    let mut helper = Helper::launch(directory.path(), false).unwrap();
    wait_for(
        &directory.path().join("stalled-ready"),
        Instant::now() + Duration::from_secs(3),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_millis(50);
    assert_eq!(
        terminate_at_deadline(&mut helper, deadline, || Ok(())),
        Err(CommandError::TimedOut)
    );
    assert_eq!(
        helper.leader.try_wait().unwrap().unwrap().signal(),
        Some(SIGKILL)
    );
    assert!(!process_exists(helper.pid()));
}

#[test]
fn cleanup_stops_descendant_after_its_immediate_parent_exits() {
    let directory = TempDirectory::new();
    let mut helper = Helper::launch(directory.path(), true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    wait_for(&directory.path().join("parent-exited"), deadline).unwrap();
    wait_for(&directory.path().join("descendant-ready"), deadline).unwrap();

    assert_eq!(
        terminate_at_deadline(&mut helper, deadline, || Err(CommandError::Canceled)),
        Err(CommandError::Canceled)
    );
    assert!(!process_exists(helper.pid()));
    fs::write(directory.path().join("release"), "").unwrap();
    let late_write = directory.path().join("late-write");
    assert_eq!(
        wait_for(&late_write, Instant::now() + Duration::from_millis(200))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
}

fn process_exists(pid: u32) -> bool {
    // SAFETY: signal zero only checks whether a process with this PID exists.
    unsafe { kill(pid as i32, 0) == 0 }
}
