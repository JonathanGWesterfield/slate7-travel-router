use super::*;
use crate::daemon::JobContext;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(PathBuf::from(format!(
            "/tmp/wgd-test-{}-{next}",
            std::process::id()
        )))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RouterGate {
    entered: SyncSender<()>,
    release: Option<Receiver<()>>,
}

impl Router for RouterGate {
    fn reconcile_closed(&mut self, context: &JobContext) -> Result<(), crate::daemon::JobError> {
        if let Some(release) = self.release.take() {
            self.entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(4)).unwrap();
        }
        context.check()
    }

    fn prepare(&mut self, _: &Mode, _: &JobContext) -> Result<(), crate::daemon::JobError> {
        panic!("no mode configured")
    }

    fn open_verified(&mut self, _: &Mode, _: &JobContext) -> Result<(), crate::daemon::JobError> {
        panic!("no mode configured")
    }

    fn probe(&mut self, _: &Mode, _: &JobContext) -> Result<(), crate::daemon::JobError> {
        panic!("no effective path")
    }
}

fn connect(path: &Path) -> UnixStream {
    let connection = UnixStream::connect(path).unwrap();
    connection.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    connection
}

fn exchange(path: &Path, payload: &[u8]) -> String {
    let mut connection = connect(path);
    connection.write_all(payload).unwrap();
    let mut header = [0; 4];
    connection.read_exact(&mut header).unwrap();
    let mut buffer = vec![0; frame_length(header, RESPONSE_LIMIT).unwrap()];
    connection.read_exact(&mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}

#[test]
fn daemon_socket_serves_status_during_work_and_partial_requests() {
    let directory = TestDirectory::new();
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let uid = unsafe { geteuid() };
    let socket = ControlSocket::bind(&directory.0, uid).unwrap();
    let path = directory.0.join(SOCKET_NAME);
    assert!(private(
        &fs::symlink_metadata(&directory.0).unwrap(),
        uid,
        0o700
    ));
    assert!(private(&fs::symlink_metadata(&path).unwrap(), uid, 0o600));
    assert!(ControlSocket::bind(&directory.0, uid).is_err());

    let (entered, arrived) = sync_channel(1);
    let (release, resume) = sync_channel(1);
    let stopping = AtomicBool::new(false);
    thread::scope(|scope| {
        let thread = scope.spawn(|| {
            run(
                socket,
                RouterGate {
                    entered,
                    release: Some(resume),
                },
                Startup::default(),
                &stopping,
            )
        });
        arrived.recv_timeout(IO_TIMEOUT).unwrap();

        let mut partial = connect(&path);
        partial.write_all(&[0, 0]).unwrap();
        let status = exchange(&path, &frame("status"));
        assert!(status.contains("UNVERIFIED"));
        assert!(status.contains("transition=true"));
        let invalid = ((REQUEST_LIMIT + 1) as u32).to_be_bytes();
        assert_eq!(exchange(&path, &invalid), "ERROR invalid-request");
        assert_eq!(
            exchange(&path, &frame("mode vpn-fixed -bad")),
            "ERROR invalid-request"
        );
        assert_eq!(exchange(&path, &frame("pause")), "OK accepted");
        let status = exchange(&path, &frame("status"));
        assert!(status.contains("paused=true"));
        assert!(status.contains("generation=1"));
        release.send(()).unwrap();
        stopping.store(true, Ordering::Relaxed);
        thread.join().unwrap().unwrap();
    });
    assert!(!path.exists());
}

#[test]
fn daemon_control_rejects_symlinked_and_permissive_directories() {
    let directory = TestDirectory::new();
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let uid = unsafe { geteuid() };
    DirBuilder::new().mode(0o755).create(&directory.0).unwrap();
    fs::set_permissions(&directory.0, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        ControlSocket::bind(&directory.0, uid).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    let link = directory.0.join("link");
    std::os::unix::fs::symlink(&directory.0, &link).unwrap();
    assert_eq!(
        ControlSocket::bind(&link, uid).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}
