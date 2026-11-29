use super::*;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn create() -> Self {
        let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "wg-selector-state-test-{}-{sequence}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        Self(directory)
    }

    fn store(&self) -> FileProtectedStateStore {
        FileProtectedStateStore::new(self.0.join("protected-state"))
    }

    fn write_raw(&self, contents: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.store().path)
            .unwrap();
        file.write_all(contents).unwrap();
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn fixed(id: &str) -> ProtectedMode {
    ProtectedMode::Fixed {
        profile_id: id.to_owned(),
    }
}

fn state(mode: ProtectedMode, confirmed_profile: Option<&str>, paused: bool) -> ProtectedState {
    ProtectedState {
        mode,
        confirmed_profile: confirmed_profile.map(str::to_owned),
        paused,
    }
}

#[test]
fn commits_mode_confirmed_profile_and_pause_as_one_private_record() {
    let directory = TestDirectory::create();
    let initial = state(ProtectedMode::Auto, Some("profile-a"), false);
    let paused_pin = state(fixed("profile-b"), Some("profile-b"), true);
    directory.store().save(&initial).unwrap();
    assert_eq!(directory.store().load().unwrap(), Some(initial));
    directory.store().save(&paused_pin).unwrap();
    assert_eq!(directory.store().load().unwrap(), Some(paused_pin));
    let metadata = fs::metadata(directory.store().path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn treats_interrupted_write_stages_as_old_or_complete_new_record() {
    for stage in [
        WriteStage::Create,
        WriteStage::Write,
        WriteStage::SyncFile,
        WriteStage::Replace,
        WriteStage::SyncDirectory,
    ] {
        let directory = TestDirectory::create();
        let previous = state(fixed("previous"), Some("previous"), false);
        let intended = state(fixed("intended"), Some("intended"), true);
        directory.store().save(&previous).unwrap();
        let error = directory
            .store()
            .save_with_checkpoint(&intended, |current| {
                if current == stage {
                    Err(io::Error::other("injected storage failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(matches!(error, StateError::Write { stage: actual, .. } if actual == stage));
        let after_replace = stage == WriteStage::SyncDirectory;
        assert_eq!(error.replacement_may_be_visible(), after_replace);
        let expected = if after_replace { intended } else { previous };
        assert_eq!(directory.store().load().unwrap(), Some(expected));
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }
}

#[test]
fn abrupt_exit_before_replace_leaves_old_record_even_with_staging_file() {
    let directory = TestDirectory::create();
    let previous = state(fixed("previous"), Some("previous"), true);
    let intended = state(ProtectedMode::Auto, Some("intended"), false);
    directory.store().save(&previous).unwrap();
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = directory.store().save_with_checkpoint(&intended, |stage| {
                assert_ne!(stage, WriteStage::Replace, "simulated process death");
                Ok(())
            });
        }))
        .is_err()
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    assert_eq!(directory.store().load().unwrap(), Some(previous));
    directory.store().save(&intended).unwrap();
    assert_eq!(directory.store().load().unwrap(), Some(intended));
}

#[test]
fn abrupt_exit_after_replace_before_directory_sync_leaves_complete_visible_record() {
    let directory = TestDirectory::create();
    let previous = state(fixed("previous"), Some("previous"), false);
    let intended = state(fixed("intended"), Some("intended"), true);
    directory.store().save(&previous).unwrap();
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = directory.store().save_with_checkpoint(&intended, |stage| {
                assert_ne!(stage, WriteStage::SyncDirectory, "simulated process death");
                Ok(())
            });
        }))
        .is_err()
    );
    // Process interruption can leave the new record visible. Power loss may differ.
    assert_eq!(directory.store().load().unwrap(), Some(intended));
}

#[test]
fn rejects_untrusted_paths() {
    let directory = TestDirectory::create();
    let store = directory.store();
    let original = state(ProtectedMode::Auto, None, true);
    store.save(&original).unwrap();
    fs::set_permissions(&store.path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(store.load(), Err(StateError::UnsafePath)));
    fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600)).unwrap();

    let linked_file = directory.0.join("linked-file");
    symlink(&store.path, &linked_file).unwrap();
    assert!(matches!(
        FileProtectedStateStore::new(linked_file).load(),
        Err(StateError::UnsafePath)
    ));
    let linked_directory = directory.0.join("linked-directory");
    symlink(&directory.0, &linked_directory).unwrap();
    let indirect = FileProtectedStateStore::new(linked_directory.join("protected-state"));
    assert!(matches!(indirect.load(), Err(StateError::UnsafePath)));
    assert!(matches!(
        indirect.save(&original),
        Err(StateError::UnsafePath)
    ));
}

#[test]
fn rejects_invalid_or_oversized_records_and_keeps_valid_state_on_invalid_save() {
    let valid = state(fixed("pin"), Some("pin"), false);
    let inconsistent = state(fixed("pin"), Some("other-profile"), false);
    let directory = TestDirectory::create();
    directory.store().save(&valid).unwrap();
    assert!(matches!(
        directory.store().save(&inconsistent),
        Err(StateError::InvalidState)
    ));
    assert_eq!(directory.store().load().unwrap(), Some(valid));
    for contents in [
        b"wg-selector-state-v1\nvpn-auto\n".to_vec(),
        b"wg-selector-state-v1\ndirect\n-\n-\nrunning\n".to_vec(),
        b"wg-selector-state-v1\nvpn-fixed\npin\nother-profile\nrunning\n".to_vec(),
        b"wg-selector-state-v2\nvpn-auto\n-\n-\npaused\n".to_vec(),
        vec![b'a'; MAX_STATE_BYTES as usize + 1],
    ] {
        let directory = TestDirectory::create();
        directory.write_raw(&contents);
        assert!(matches!(
            directory.store().load(),
            Err(StateError::InvalidState)
        ));
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Step {
    RevokeDirect,
    Close,
    ClearResolver,
    Reconcile(ProtectedMode, Option<String>),
    Verify(String),
    Open(String),
    VerifyLive(String),
}

struct FakeRouter {
    direct_authorized: bool,
    forwarding: Option<String>,
    upstream_dns: Option<String>,
    resolver_list: Option<String>,
    eligible: Option<String>,
    close_failure: Option<usize>,
    close_count: usize,
    resolver_failure: bool,
    revalidate_failure: bool,
    open_failure: bool,
    live_failure: bool,
    steps: Vec<Step>,
}

impl FakeRouter {
    fn before_restart(eligible: Option<&str>) -> Self {
        Self {
            direct_authorized: true,
            forwarding: Some("direct".into()),
            upstream_dns: Some("direct".into()),
            resolver_list: Some("stale".into()),
            eligible: eligible.map(str::to_owned),
            close_failure: None,
            close_count: 0,
            resolver_failure: false,
            revalidate_failure: false,
            open_failure: false,
            live_failure: false,
            steps: Vec::new(),
        }
    }

    fn assert_closed(&self) {
        assert!(!self.direct_authorized);
        assert_eq!(self.forwarding, None);
        assert_eq!(self.upstream_dns, None);
        assert_eq!(self.resolver_list, None);
    }

    fn assert_active(&self, profile: &str) {
        assert!(!self.direct_authorized);
        assert_eq!(self.forwarding.as_deref(), Some(profile));
        assert_eq!(self.upstream_dns.as_deref(), Some(profile));
        assert_eq!(self.resolver_list.as_deref(), Some(profile));
    }
}

impl RestartRouter for FakeRouter {
    type Error = &'static str;

    fn clear_direct_authorization(&mut self) {
        self.steps.push(Step::RevokeDirect);
        self.direct_authorized = false;
    }

    fn close_egress(&mut self) -> Result<(), Self::Error> {
        self.steps.push(Step::Close);
        assert!(!self.direct_authorized);
        self.close_count += 1;
        if self.close_failure == Some(self.close_count) {
            return Err("close failed");
        }
        self.forwarding = None;
        self.upstream_dns = None;
        Ok(())
    }

    fn clear_resolver(&mut self) -> Result<(), Self::Error> {
        self.steps.push(Step::ClearResolver);
        if self.resolver_failure {
            return Err("resolver cleanup failed");
        }
        self.resolver_list = None;
        Ok(())
    }

    fn reconcile_closed(
        &mut self,
        mode: &ProtectedMode,
        preferred_profile: Option<&str>,
    ) -> Result<Option<String>, Self::Error> {
        self.assert_closed();
        self.steps.push(Step::Reconcile(
            mode.clone(),
            preferred_profile.map(str::to_owned),
        ));
        Ok(self.eligible.clone())
    }

    fn revalidate(&mut self, profile_id: &str) -> Result<(), Self::Error> {
        self.assert_closed();
        self.steps.push(Step::Verify(profile_id.to_owned()));
        if self.revalidate_failure {
            return Err("fresh validation failed");
        }
        Ok(())
    }

    fn open_verified(&mut self, profile_id: &str) -> Result<(), Self::Error> {
        self.assert_closed();
        assert_eq!(
            self.steps.last(),
            Some(&Step::Verify(profile_id.to_owned()))
        );
        self.steps.push(Step::Open(profile_id.to_owned()));
        self.forwarding = Some(profile_id.to_owned());
        self.upstream_dns = Some(profile_id.to_owned());
        self.resolver_list = Some(profile_id.to_owned());
        if self.open_failure {
            return Err("opening failed after applying");
        }
        Ok(())
    }

    fn verify_live(&mut self, profile_id: &str) -> Result<(), Self::Error> {
        self.assert_active(profile_id);
        self.steps.push(Step::VerifyLive(profile_id.to_owned()));
        if self.live_failure {
            return Err("live verification failed");
        }
        Ok(())
    }
}

#[test]
fn startup_honors_persisted_pause_until_resume_and_revalidates_before_open() {
    let directory = TestDirectory::create();
    let mut record = state(fixed("pin"), Some("pin"), true);
    directory.store().save(&record).unwrap();
    let mut router = FakeRouter::before_restart(Some("pin"));
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.requested, Some(fixed("pin")));
    assert_eq!(report.effective_profile, None);
    assert_eq!(report.state, RestartState::Blocked);
    assert!(report.paused);
    assert!(matches!(report.issues.as_slice(), [RestartIssue::Paused]));
    assert_eq!(
        router.steps,
        [Step::RevokeDirect, Step::Close, Step::ClearResolver]
    );
    router.assert_closed();

    record.paused = false;
    directory.store().save(&record).unwrap();
    let mut router = FakeRouter::before_restart(Some("pin"));
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.state, RestartState::Active);
    assert_eq!(report.effective_profile.as_deref(), Some("pin"));
    assert_eq!(
        router.steps,
        [
            Step::RevokeDirect,
            Step::Close,
            Step::ClearResolver,
            Step::Reconcile(fixed("pin"), Some("pin".into())),
            Step::Verify("pin".into()),
            Step::Open("pin".into()),
            Step::VerifyLive("pin".into()),
        ]
    );
    router.assert_active("pin");
}

#[test]
fn startup_uses_explicitly_configured_pin_when_state_is_absent() {
    let directory = TestDirectory::create();
    let mut router = FakeRouter::before_restart(Some("configured"));
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&fixed("configured")));
    assert_eq!(report.state, RestartState::Active);
    assert_eq!(report.requested, Some(fixed("configured")));
    assert_eq!(report.effective_profile.as_deref(), Some("configured"));
    assert!(matches!(
        report.issues.as_slice(),
        [RestartIssue::MissingState]
    ));
    router.assert_active("configured");
}

#[test]
fn startup_keeps_truncated_state_closed_even_with_configured_default() {
    let directory = TestDirectory::create();
    directory.write_raw(b"wg-selector-state-v1\nvpn-fixed\n");
    let mut router = FakeRouter::before_restart(Some("configured"));
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&fixed("configured")));
    assert_eq!(report.state, RestartState::Blocked);
    assert_eq!(report.effective_profile, None);
    assert!(matches!(
        report.issues.as_slice(),
        [RestartIssue::LoadState(StateError::InvalidState)]
    ));
    assert_eq!(
        router.steps,
        [Step::RevokeDirect, Step::Close, Step::ClearResolver]
    );
    router.assert_closed();
}

#[test]
fn startup_without_configured_intent_or_with_unsafe_storage_remains_closed() {
    let directory = TestDirectory::create();
    let mut router = FakeRouter::before_restart(Some("eligible"));
    let report = reconcile_after_restart(&directory.store(), &mut router, None);
    assert_eq!(report.state, RestartState::Blocked);
    assert_eq!(report.requested, None);
    router.assert_closed();

    let unavailable = FileProtectedStateStore::new(directory.0.join("unprovisioned/state"));
    let mut router = FakeRouter::before_restart(Some("eligible"));
    let report = reconcile_after_restart(&unavailable, &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.state, RestartState::Blocked);
    assert!(matches!(
        report.issues.as_slice(),
        [RestartIssue::LoadState(StateError::Read(_))]
    ));
    router.assert_closed();

    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
    let mut router = FakeRouter::before_restart(Some("eligible"));
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.state, RestartState::Blocked);
    assert!(matches!(
        report.issues.as_slice(),
        [RestartIssue::LoadState(StateError::UnsafePath)]
    ));
    router.assert_closed();
}

#[test]
fn startup_reselects_an_ineligible_auto_preference_without_overwriting_confirmation() {
    let directory = TestDirectory::create();
    let old = state(ProtectedMode::Auto, Some("removed"), false);
    directory.store().save(&old).unwrap();
    let mut router = FakeRouter::before_restart(Some("eligible"));
    let report = reconcile_after_restart(&directory.store(), &mut router, None);
    assert_eq!(report.state, RestartState::Active);
    assert_eq!(report.effective_profile.as_deref(), Some("eligible"));
    assert_eq!(
        router.steps[3],
        Step::Reconcile(ProtectedMode::Auto, Some("removed".into()))
    );
    router.assert_active("eligible");
    assert_eq!(directory.store().load().unwrap(), Some(old));
}

#[test]
fn startup_with_ineligible_fixed_pin_does_not_open_another_profile() {
    let directory = TestDirectory::create();
    directory
        .store()
        .save(&state(fixed("missing"), Some("missing"), false))
        .unwrap();
    for eligible in [None, Some("another")] {
        let mut router = FakeRouter::before_restart(eligible);
        let report =
            reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
        assert_eq!(report.state, RestartState::Blocked);
        assert_eq!(report.requested, Some(fixed("missing")));
        assert_eq!(
            router.steps[3],
            Step::Reconcile(fixed("missing"), Some("missing".into()))
        );
        assert_eq!(router.steps.len(), 4);
        assert!(matches!(
            report.issues.as_slice(),
            [RestartIssue::NoEligibleProfile | RestartIssue::InvalidSelectedProfile]
        ));
        router.assert_closed();
    }
}

#[test]
fn startup_requires_fresh_validation_and_verified_live_state() {
    for failure in ["verify", "open", "verify-live"] {
        let directory = TestDirectory::create();
        let mut router = FakeRouter::before_restart(Some("candidate"));
        router.revalidate_failure = failure == "verify";
        router.open_failure = failure == "open";
        router.live_failure = failure == "verify-live";
        let report =
            reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
        assert_eq!(report.state, RestartState::Blocked);
        assert_eq!(report.effective_profile, None);
        assert!(match failure {
            "verify" => matches!(report.issues.last(), Some(RestartIssue::Revalidate(_))),
            "open" => matches!(report.issues.last(), Some(RestartIssue::Open(_))),
            _ => matches!(report.issues.last(), Some(RestartIssue::VerifyLive(_))),
        });
        assert_eq!(router.close_count, 2);
        router.assert_closed();
    }
}

#[test]
fn startup_distinguishes_unconfirmed_gates_and_incomplete_resolver_cleanup() {
    let directory = TestDirectory::create();
    let mut router = FakeRouter::before_restart(Some("eligible"));
    router.close_failure = Some(1);
    router.resolver_failure = true;
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.state, RestartState::Unverified);
    assert!(matches!(
        report.issues.as_slice(),
        [RestartIssue::CloseEgress(_), RestartIssue::ClearResolver(_)]
    ));
    assert_eq!(
        router.steps,
        [Step::RevokeDirect, Step::Close, Step::ClearResolver]
    );
    assert!(!router.direct_authorized);
    assert_eq!(router.forwarding.as_deref(), Some("direct"));

    let mut router = FakeRouter::before_restart(Some("eligible"));
    router.resolver_failure = true;
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.state, RestartState::Recovering);
    assert_eq!(router.forwarding, None);
    assert_eq!(router.upstream_dns, None);
    assert_eq!(router.resolver_list.as_deref(), Some("stale"));
    assert_eq!(
        router.steps,
        [Step::RevokeDirect, Step::Close, Step::ClearResolver]
    );

    let mut router = FakeRouter::before_restart(Some("eligible"));
    router.live_failure = true;
    router.close_failure = Some(2);
    let report =
        reconcile_after_restart(&directory.store(), &mut router, Some(&ProtectedMode::Auto));
    assert_eq!(report.state, RestartState::Unverified);
    assert_eq!(report.effective_profile, None);
    assert!(matches!(
        report.issues.as_slice(),
        [
            RestartIssue::MissingState,
            RestartIssue::VerifyLive(_),
            RestartIssue::CloseEgress(_)
        ]
    ));
    assert!(!router.direct_authorized);
    assert_eq!(router.forwarding.as_deref(), Some("eligible"));
    assert_eq!(router.upstream_dns.as_deref(), Some("eligible"));
    assert_eq!(router.resolver_list, None);
}
