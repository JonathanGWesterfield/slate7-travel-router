use super::{Mode, Reply, Request, Router, Runtime, Startup, State};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const CONTROL_DIR: &str = "/tmp/wg-selector";
const ROOT_UID: u32 = 0;
const SOCKET_NAME: &str = "control.sock";
const REQUEST_LIMIT: usize = 256;
const RESPONSE_LIMIT: usize = 512;
const MAX_CLIENTS: usize = 8;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

unsafe extern "C" {
    fn geteuid() -> u32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn signal(number: i32, handler: extern "C" fn(i32)) -> usize;
}

static STOPPING: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: i32) {
    STOPPING.store(true, Ordering::Relaxed);
}

/// Serve the local root-only socket in the foreground for procd.
pub fn serve(router: impl Router, startup: Startup) -> io::Result<()> {
    require_root()?;
    if let Some(Mode::Fixed(profile)) = &startup.mode
        && !valid_profile(profile)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid startup profile",
        ));
    }
    let socket = ControlSocket::bind(Path::new(CONTROL_DIR), ROOT_UID)?;
    STOPPING.store(false, Ordering::Relaxed);
    for number in [SIGINT, SIGTERM] {
        // SAFETY: the C ABI callback only stores to a lock-free atomic.
        if unsafe { signal(number, stop) } == usize::MAX {
            return Err(io::Error::last_os_error());
        }
    }
    run(socket, router, startup, &STOPPING)
}

/// Send one validated, framed control command to the foreground service.
pub fn request(args: &[&str]) -> io::Result<String> {
    if parse(args).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: wg-selector ctl status | mode vpn-auto | mode vpn-fixed PROFILE | pause | resume | probe | uplink-changed",
        ));
    }
    require_root()?;
    let directory = Path::new(CONTROL_DIR);
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || !private(&metadata, ROOT_UID, 0o700) {
        return Err(access_error());
    }
    let path = directory.join(SOCKET_NAME);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_socket() || !private(&metadata, ROOT_UID, 0o600) {
        return Err(access_error());
    }
    let mut connection = UnixStream::connect(path)?;
    if peer_uid(&connection)? != ROOT_UID {
        return Err(access_error());
    }
    connection.set_read_timeout(Some(IO_TIMEOUT))?;
    connection.set_write_timeout(Some(IO_TIMEOUT))?;
    connection.write_all(&frame(&args.join(" ")))?;
    let mut header = [0; 4];
    connection.read_exact(&mut header)?;
    let length = frame_length(header, RESPONSE_LIMIT)?;
    let mut response = vec![0; length];
    connection.read_exact(&mut response)?;
    String::from_utf8(response).map_err(io::Error::other)
}

fn require_root() -> io::Result<()> {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if unsafe { geteuid() } != ROOT_UID {
        return Err(access_error());
    }
    Ok(())
}

fn access_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "selector control requires a private root-owned socket",
    )
}

fn private(metadata: &Metadata, uid: u32, mode: u32) -> bool {
    metadata.uid() == uid && metadata.mode() & 0o7777 == mode
}

#[cfg(target_os = "macos")]
fn peer_uid(connection: &UnixStream) -> io::Result<u32> {
    unsafe extern "C" {
        fn getpeereid(fd: i32, uid: *mut u32, gid: *mut u32) -> i32;
    }
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the Unix socket and both out-parameters are live.
    if unsafe { getpeereid(connection.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

#[cfg(target_os = "linux")]
fn peer_uid(connection: &UnixStream) -> io::Result<u32> {
    #[repr(C)]
    #[derive(Default)]
    struct Credentials {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    unsafe extern "C" {
        fn getsockopt(
            fd: i32,
            level: i32,
            name: i32,
            value: *mut Credentials,
            length: *mut u32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    let mut credentials = Credentials::default();
    let mut length = size_of::<Credentials>() as u32;
    // SAFETY: the Unix socket and both out-parameters are live and length matches the struct.
    if unsafe {
        getsockopt(
            connection.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            &mut credentials,
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<Credentials>() {
        return Err(access_error());
    }
    Ok(credentials.uid)
}

struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
    owner: u32,
    _lock: File,
}

impl ControlSocket {
    fn bind(directory: &Path, owner: u32) -> io::Result<Self> {
        match DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || !private(&metadata, owner, 0o700) {
            return Err(access_error());
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(directory.join("instance.lock"))?;
        let metadata = lock.metadata()?;
        if !metadata.is_file() || !private(&metadata, owner, 0o600) {
            return Err(access_error());
        }
        // SAFETY: the lock file descriptor is live and held through socket cleanup.
        if unsafe { flock(lock.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let path = directory.join(SOCKET_NAME);
        match fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.file_type().is_socket() && private(&metadata, owner, 0o600) =>
            {
                fs::remove_file(&path)?;
            }
            Ok(_) => return Err(access_error()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        let socket = Self {
            listener,
            path,
            owner,
            _lock: lock,
        };
        fs::set_permissions(&socket.path, Permissions::from_mode(0o600))?;
        socket.listener.set_nonblocking(true)?;
        Ok(socket)
    }

    fn accept(&self, clients: &mut Vec<Client>, now: Instant) -> io::Result<()> {
        for _ in 0..MAX_CLIENTS {
            let connection = match self.listener.accept() {
                Ok((connection, _)) => connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if peer_uid(&connection).ok() != Some(self.owner) {
                continue;
            }
            connection.set_nonblocking(true)?;
            // A partially framed request cannot hold the last connector slot.
            if clients.len() == MAX_CLIENTS {
                let Some(oldest) = clients.iter().position(|client| client.response.is_none())
                else {
                    break;
                };
                clients.remove(oldest);
            }
            clients.push(Client::new(connection, now));
        }
        Ok(())
    }
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct Client {
    connection: UnixStream,
    input: [u8; 4 + REQUEST_LIMIT],
    used: usize,
    deadline: Instant,
    response: Option<Vec<u8>>,
    sent: usize,
}

impl Client {
    fn new(connection: UnixStream, now: Instant) -> Self {
        Self {
            connection,
            input: [0; 4 + REQUEST_LIMIT],
            used: 0,
            deadline: now + IO_TIMEOUT,
            response: None,
            sent: 0,
        }
    }

    fn read_request(&mut self) -> io::Result<Option<Request>> {
        match self.connection.read(&mut self.input[self.used..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => self.used += count,
            Err(error) if pending(&error) => return Ok(None),
            Err(error) => return Err(error),
        }
        if self.used < 4 {
            return Ok(None);
        }
        let length = frame_length(
            self.input[..4].try_into().expect("length header"),
            REQUEST_LIMIT,
        )?;
        if self.used < 4 + length {
            return Ok(None);
        }
        if self.used != 4 + length {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let text = std::str::from_utf8(&self.input[4..4 + length])
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let args: Vec<_> = text.split_ascii_whitespace().collect();
        parse(&args)
            .map(Some)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn respond(&mut self, text: &str, now: Instant) {
        self.response = Some(frame(text));
        self.deadline = now + IO_TIMEOUT;
    }

    fn flush(&mut self) -> bool {
        let Some(response) = &self.response else {
            return true;
        };
        match self.connection.write(&response[self.sent..]) {
            Ok(0) => false,
            Ok(count) => {
                self.sent += count;
                self.sent < response.len()
            }
            Err(error) => pending(&error),
        }
    }
}

fn pending(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn frame_length(header: [u8; 4], limit: usize) -> io::Result<usize> {
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(length)
}

fn frame(text: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + text.len());
    frame.extend_from_slice(&(text.len() as u32).to_be_bytes());
    frame.extend_from_slice(text.as_bytes());
    frame
}

fn valid_profile(profile: &str) -> bool {
    let mut bytes = profile.bytes();
    profile.len() <= 128
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn parse(args: &[&str]) -> Option<Request> {
    match args {
        ["status"] => Some(Request::Status),
        ["mode", "vpn-auto"] => Some(Request::Mode(Mode::Auto)),
        ["mode", "vpn-fixed", profile] if valid_profile(profile) => {
            Some(Request::Mode(Mode::Fixed((*profile).into())))
        }
        ["pause"] => Some(Request::Pause),
        ["resume"] => Some(Request::Resume),
        ["probe"] => Some(Request::Probe),
        ["uplink-changed"] => Some(Request::UplinkChanged),
        _ => None,
    }
}

fn priority(request: &Request) -> u8 {
    match request {
        Request::Pause => 0,
        Request::UplinkChanged => 1,
        Request::Resume | Request::Mode(_) => 2,
        Request::Status => 3,
        Request::Probe => 4,
    }
}

fn status(runtime: &Runtime) -> String {
    let snapshot = &runtime.status;
    let state = match snapshot.state {
        State::Unverified => "UNVERIFIED",
        State::Blocked => "BLOCKED",
        State::Active => "ACTIVE",
    };
    fn mode(value: &Option<Mode>) -> String {
        match value {
            None => "none".into(),
            Some(Mode::Auto) => "vpn-auto".into(),
            Some(Mode::Fixed(profile)) => format!("vpn-fixed/{profile}"),
        }
    }
    format!(
        "OK {state}\nrequested={}\neffective={}\npaused={}\ntransition={}\ngeneration={}\nerror={}",
        mode(&snapshot.requested),
        mode(&snapshot.effective),
        snapshot.paused,
        runtime.transitioning() || runtime.retry_at.is_some(),
        snapshot.generation,
        snapshot.error.map_or("none", |error| error.label()),
    )
}

fn run(
    socket: ControlSocket,
    router: impl Router,
    startup: Startup,
    stopping: &AtomicBool,
) -> io::Result<()> {
    let mut runtime = Runtime::start(router, startup)?;
    let mut clients = Vec::with_capacity(MAX_CLIENTS);
    let outcome = (|| {
        while !stopping.load(Ordering::Relaxed) {
            let now = Instant::now();
            clients.retain_mut(|client: &mut Client| now < client.deadline && client.flush());
            socket.accept(&mut clients, now)?;

            let mut ready = Vec::with_capacity(MAX_CLIENTS);
            for (index, client) in clients.iter_mut().enumerate() {
                if client.response.is_some() {
                    continue;
                }
                match client.read_request() {
                    Ok(Some(request)) => ready.push((index, request)),
                    Ok(None) => {}
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        client.respond("ERROR invalid-request", now);
                    }
                    Err(_) => client.deadline = now,
                }
            }
            ready.sort_by_key(|(_, request)| priority(request));
            let mut woke = false;
            for (index, request) in ready {
                let response = match request {
                    Request::Status => status(&runtime),
                    Request::UplinkChanged if woke => "OK accepted".into(),
                    request => {
                        woke |= request == Request::UplinkChanged;
                        match runtime.handle(request) {
                            Reply::Accepted => "OK accepted",
                            Reply::Busy => "ERROR busy",
                            Reply::Unavailable => "ERROR unavailable",
                        }
                        .into()
                    }
                };
                clients[index].respond(&response, now);
            }
            runtime.advance(Instant::now())?;
            thread::sleep(POLL_INTERVAL);
        }
        Ok(())
    })();

    // A signal stops new requests and revokes the old generation first. Give the
    // canceled worker and the final closure job their normal deadlines.
    runtime.revoke(false);
    let deadline = Instant::now() + super::JOB_TIMEOUT * 2;
    let shutdown = loop {
        if let Err(error) = runtime.advance(Instant::now()) {
            break Err(error);
        }
        if !runtime.busy() {
            break if runtime.status.state == State::Blocked {
                Ok(())
            } else {
                Err(io::Error::other(
                    "could not confirm egress closure at shutdown",
                ))
            };
        }
        if Instant::now() >= deadline {
            break Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "selector shutdown timed out",
            ));
        }
        thread::sleep(POLL_INTERVAL);
    };
    outcome.and(shutdown)
}

#[cfg(test)]
mod tests;
