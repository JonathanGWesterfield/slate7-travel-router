//! Durable protected intent and the startup sequence for re-establishing a verified path.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const VERSION: &str = "wg-selector-state-v1";
const MAX_STATE_BYTES: u64 = 512;
static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    fn geteuid() -> u32;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtectedMode {
    Auto,
    Fixed { profile_id: String },
}

/// The mode and last confirmed profile occupy one record. A confirmed fixed profile must match
/// the pin. Save a new confirmed profile only after current-generation live verification.
/// Pause survives restart until an explicit resume is committed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedState {
    pub mode: ProtectedMode,
    pub confirmed_profile: Option<String>,
    pub paused: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteStage {
    Create,
    Write,
    SyncFile,
    Replace,
    SyncDirectory,
}

#[derive(Debug)]
pub enum StateError {
    InvalidState,
    UnsafePath,
    Read(io::Error),
    Write {
        stage: WriteStage,
        source: io::Error,
    },
}

impl StateError {
    /// A directory-sync error can leave the new record visible without confirming durability.
    /// The caller must close egress and reconcile the visible record with live state.
    pub fn replacement_may_be_visible(&self) -> bool {
        matches!(
            self,
            Self::Write {
                stage: WriteStage::SyncDirectory,
                ..
            }
        )
    }
}

pub trait ProtectedStateStore {
    fn load(&self) -> Result<Option<ProtectedState>, StateError>;
    /// The service owner serializes writes and checks the active generation before committing.
    fn save(&self, state: &ProtectedState) -> Result<(), StateError>;
}

/// Use a persistent file inside a service-owned directory inaccessible to other users.
/// On the router, run as root and provision the directory beneath a trusted parent on the overlay.
pub struct FileProtectedStateStore {
    path: PathBuf,
}

impl FileProtectedStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn parent(&self) -> Result<&Path, StateError> {
        self.path
            .parent()
            .filter(|path| !path.as_os_str().is_empty() && self.path.file_name().is_some())
            .ok_or(StateError::UnsafePath)
    }

    fn save_with_checkpoint(
        &self,
        state: &ProtectedState,
        mut checkpoint: impl FnMut(WriteStage) -> io::Result<()>,
    ) -> Result<(), StateError> {
        let encoded = encode(state)?;
        let parent = self.parent()?;
        if !owned_private_directory(
            &fs::symlink_metadata(parent).map_err(write_error(WriteStage::Create))?,
        ) {
            return Err(StateError::UnsafePath);
        }
        let directory = File::open(parent).map_err(write_error(WriteStage::Create))?;
        if !owned_private_directory(
            &directory
                .metadata()
                .map_err(write_error(WriteStage::Create))?,
        ) {
            return Err(StateError::UnsafePath);
        }

        checkpoint(WriteStage::Create).map_err(write_error(WriteStage::Create))?;
        let (mut file, temporary) =
            new_staging_file(parent, &self.path).map_err(write_error(WriteStage::Create))?;
        let result = (|| {
            checkpoint(WriteStage::Write).map_err(write_error(WriteStage::Write))?;
            file.write_all(encoded.as_bytes())
                .map_err(write_error(WriteStage::Write))?;
            checkpoint(WriteStage::SyncFile).map_err(write_error(WriteStage::SyncFile))?;
            file.sync_all().map_err(write_error(WriteStage::SyncFile))?;
            checkpoint(WriteStage::Replace).map_err(write_error(WriteStage::Replace))?;
            fs::rename(&temporary, &self.path).map_err(write_error(WriteStage::Replace))?;
            checkpoint(WriteStage::SyncDirectory)
                .map_err(write_error(WriteStage::SyncDirectory))?;
            directory
                .sync_all()
                .map_err(write_error(WriteStage::SyncDirectory))
        })();
        if result
            .as_ref()
            .is_err_and(|error| !error.replacement_may_be_visible())
        {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

impl ProtectedStateStore for FileProtectedStateStore {
    fn load(&self) -> Result<Option<ProtectedState>, StateError> {
        let parent = self.parent()?;
        match fs::symlink_metadata(parent) {
            Ok(metadata) if owned_private_directory(&metadata) => (),
            Ok(_) => return Err(StateError::UnsafePath),
            Err(error) => return Err(StateError::Read(error)),
        }
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if owned_private_file(&metadata) => (),
            Ok(_) => return Err(StateError::UnsafePath),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StateError::Read(error)),
        }
        let file = File::open(&self.path).map_err(StateError::Read)?;
        if !owned_private_file(&file.metadata().map_err(StateError::Read)?) {
            return Err(StateError::UnsafePath);
        }
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(StateError::Read)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StateError::InvalidState);
        }
        decode(&bytes).map(Some)
    }

    fn save(&self, state: &ProtectedState) -> Result<(), StateError> {
        self.save_with_checkpoint(state, |_| Ok(()))
    }
}

fn write_error(stage: WriteStage) -> impl FnOnce(io::Error) -> StateError {
    move |source| StateError::Write { stage, source }
}

fn new_staging_file(parent: &Path, destination: &Path) -> io::Result<(File, PathBuf)> {
    // A previous crash can leave a staging file. Only a successfully replaced record is read.
    for _ in 0..16 {
        let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            ".wg-selector-state-{}-{sequence}.tmp",
            std::process::id()
        ));
        if path == destination {
            continue;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no available state staging path",
    ))
}

fn owned_private_directory(metadata: &fs::Metadata) -> bool {
    metadata.is_dir() && owned_private(metadata)
}

fn owned_private_file(metadata: &fs::Metadata) -> bool {
    metadata.is_file() && owned_private(metadata)
}

fn owned_private(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid takes no arguments and has no caller-side requirements.
    let euid = unsafe { geteuid() };
    metadata.uid() == euid && metadata.mode() & 0o077 == 0
}

fn valid_profile_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_mode(mode: &ProtectedMode) -> bool {
    match mode {
        ProtectedMode::Auto => true,
        ProtectedMode::Fixed { profile_id } => valid_profile_id(profile_id),
    }
}

fn valid_state(state: &ProtectedState) -> bool {
    valid_mode(&state.mode)
        && state.confirmed_profile.as_deref().is_none_or(|confirmed| {
            valid_profile_id(confirmed)
                && match &state.mode {
                    ProtectedMode::Auto => true,
                    ProtectedMode::Fixed { profile_id } => confirmed == profile_id,
                }
        })
}

fn encode(state: &ProtectedState) -> Result<String, StateError> {
    if !valid_state(state) {
        return Err(StateError::InvalidState);
    }
    let (mode, pin) = match &state.mode {
        ProtectedMode::Auto => ("vpn-auto", "-"),
        ProtectedMode::Fixed { profile_id } => ("vpn-fixed", profile_id.as_str()),
    };
    let profile = state.confirmed_profile.as_deref().unwrap_or("-");
    let pause = if state.paused { "paused" } else { "running" };
    Ok(format!("{VERSION}\n{mode}\n{pin}\n{profile}\n{pause}\n"))
}

fn decode(bytes: &[u8]) -> Result<ProtectedState, StateError> {
    let text = std::str::from_utf8(bytes).map_err(|_| StateError::InvalidState)?;
    let text = text.strip_suffix('\n').ok_or(StateError::InvalidState)?;
    let fields: Vec<_> = text.split('\n').collect();
    let [VERSION, mode, pin, confirmed, pause] = fields.as_slice() else {
        return Err(StateError::InvalidState);
    };
    let mode = match (*mode, *pin) {
        ("vpn-auto", "-") => ProtectedMode::Auto,
        ("vpn-fixed", profile_id) => ProtectedMode::Fixed {
            profile_id: profile_id.to_owned(),
        },
        _ => return Err(StateError::InvalidState),
    };
    let paused = match *pause {
        "paused" => true,
        "running" => false,
        _ => return Err(StateError::InvalidState),
    };
    let state = ProtectedState {
        mode,
        confirmed_profile: (*confirmed != "-").then(|| (*confirmed).to_owned()),
        paused,
    };
    valid_state(&state)
        .then_some(state)
        .ok_or(StateError::InvalidState)
}

/// Router operations used while the worker is idle or has finished cancellation and cleanup.
pub trait RestartRouter {
    type Error;

    fn clear_direct_authorization(&mut self);
    /// Close and confirm both client forwarding and upstream DNS gates.
    fn close_egress(&mut self) -> Result<(), Self::Error>;
    /// Empty the managed upstream resolver list and confirm its reload.
    fn clear_resolver(&mut self) -> Result<(), Self::Error>;
    /// Reconcile actual router state and select an eligible path while keeping both gates closed.
    /// Auto can select another eligible profile if its preference is no longer usable.
    fn reconcile_closed(
        &mut self,
        mode: &ProtectedMode,
        preferred_profile: Option<&str>,
    ) -> Result<Option<String>, Self::Error>;
    /// Verify the selected peer, path, protection and expected resolver with the gates closed.
    fn revalidate(&mut self, profile_id: &str) -> Result<(), Self::Error>;
    fn open_verified(&mut self, profile_id: &str) -> Result<(), Self::Error>;
    fn verify_live(&mut self, profile_id: &str) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartState {
    Unverified,
    Recovering,
    Blocked,
    Active,
}

#[derive(Debug)]
pub enum RestartIssue<E> {
    MissingState,
    LoadState(StateError),
    InvalidConfiguredMode,
    Paused,
    NoEligibleProfile,
    InvalidSelectedProfile,
    CloseEgress(E),
    ClearResolver(E),
    Reconcile(E),
    Revalidate(E),
    Open(E),
    VerifyLive(E),
}

#[derive(Debug)]
pub struct RestartReport<E> {
    pub requested: Option<ProtectedMode>,
    pub effective_profile: Option<String>,
    pub state: RestartState,
    pub paused: bool,
    pub issues: Vec<RestartIssue<E>>,
}

/// Restore protected egress after reconciling the running router. An explicitly configured mode
/// is a first-start default when the record is absent from its provisioned directory. Malformed, unreadable or unsafe storage
/// keeps egress closed because a previous pause cannot be ruled out.
pub fn reconcile_after_restart<R: RestartRouter>(
    store: &impl ProtectedStateStore,
    router: &mut R,
    configured_mode: Option<&ProtectedMode>,
) -> RestartReport<R::Error> {
    let mut report = RestartReport {
        requested: None,
        effective_profile: None,
        state: RestartState::Unverified,
        paused: false,
        issues: Vec::new(),
    };
    router.clear_direct_authorization();
    close_and_clear(router, &mut report);
    if report.state != RestartState::Blocked {
        return report;
    }

    let state = match store.load() {
        Ok(Some(state)) if valid_state(&state) => Some(state),
        Ok(None) => {
            report.issues.push(RestartIssue::MissingState);
            None
        }
        Ok(Some(_)) | Err(StateError::InvalidState) => {
            report
                .issues
                .push(RestartIssue::LoadState(StateError::InvalidState));
            return report;
        }
        Err(error) => {
            report.issues.push(RestartIssue::LoadState(error));
            return report;
        }
    };
    let mode = state.as_ref().map(|state| &state.mode).or(configured_mode);
    let Some(mode) = mode else {
        return report;
    };
    if !valid_mode(mode) {
        report.issues.push(RestartIssue::InvalidConfiguredMode);
        return report;
    }
    report.requested = Some(mode.clone());
    report.paused = state.as_ref().is_some_and(|state| state.paused);
    if report.paused {
        report.issues.push(RestartIssue::Paused);
        return report;
    }

    let preferred_profile = match mode {
        ProtectedMode::Auto => state
            .as_ref()
            .and_then(|state| state.confirmed_profile.as_deref()),
        ProtectedMode::Fixed { profile_id } => Some(profile_id.as_str()),
    };
    let profile_id = match router.reconcile_closed(mode, preferred_profile) {
        Ok(Some(profile_id)) => profile_id,
        Ok(None) => {
            report.issues.push(RestartIssue::NoEligibleProfile);
            return report;
        }
        Err(error) => {
            report.issues.push(RestartIssue::Reconcile(error));
            close_and_clear(router, &mut report);
            return report;
        }
    };
    if !valid_profile_id(&profile_id)
        || matches!(mode, ProtectedMode::Fixed { profile_id: pin } if &profile_id != pin)
    {
        report.issues.push(RestartIssue::InvalidSelectedProfile);
        return report;
    }
    if let Err(error) = router.revalidate(&profile_id) {
        report.issues.push(RestartIssue::Revalidate(error));
        close_and_clear(router, &mut report);
        return report;
    }
    if let Err(error) = router.open_verified(&profile_id) {
        report.issues.push(RestartIssue::Open(error));
        close_and_clear(router, &mut report);
        return report;
    }
    if let Err(error) = router.verify_live(&profile_id) {
        report.issues.push(RestartIssue::VerifyLive(error));
        close_and_clear(router, &mut report);
        return report;
    }
    report.effective_profile = Some(profile_id);
    report.state = RestartState::Active;
    report
}

fn close_and_clear<R: RestartRouter>(router: &mut R, report: &mut RestartReport<R::Error>) {
    let closed = router.close_egress().map_err(RestartIssue::CloseEgress);
    let cleared = router.clear_resolver().map_err(RestartIssue::ClearResolver);
    report.state = match (&closed, &cleared) {
        (Err(_), _) => RestartState::Unverified,
        (Ok(()), Err(_)) => RestartState::Recovering,
        (Ok(()), Ok(())) => RestartState::Blocked,
    };
    report.issues.extend(closed.err());
    report.issues.extend(cleared.err());
}

#[cfg(test)]
mod tests;
