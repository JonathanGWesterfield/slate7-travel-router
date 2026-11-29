use super::*;
use std::sync::atomic::AtomicBool;

const TEST_TIMEOUT: Duration = Duration::from_secs(3);

struct Gate {
    entered: SyncSender<()>,
    release: Receiver<()>,
}

impl Gate {
    fn pair() -> (Self, Receiver<()>, SyncSender<()>) {
        let (notice, entered) = sync_channel(1);
        let (release, wait) = sync_channel(1);
        (
            Self {
                entered: notice,
                release: wait,
            },
            entered,
            release,
        )
    }

    fn wait(self) {
        self.entered.send(()).unwrap();
        self.release.recv_timeout(TEST_TIMEOUT).unwrap();
    }
}

#[derive(Default)]
struct FakeRouter {
    egress: Arc<AtomicBool>,
    dns: Arc<AtomicBool>,
    before_open: Option<Gate>,
    after_open: Option<Gate>,
    recovery: Option<Gate>,
    probe: Option<Gate>,
}

impl Router for FakeRouter {
    fn reconcile_closed(&mut self, context: &JobContext) -> Result<(), JobError> {
        if context.generation() > 0
            && let Some(gate) = self.recovery.take()
        {
            gate.wait();
        }
        self.egress.store(false, Ordering::Release);
        self.dns.store(false, Ordering::Release);
        Ok(())
    }

    fn prepare(&mut self, _: &Mode, context: &JobContext) -> Result<(), JobError> {
        assert!(!self.egress.load(Ordering::Acquire));
        assert!(!self.dns.load(Ordering::Acquire));
        context.check()
    }

    fn open_verified(&mut self, _: &Mode, context: &JobContext) -> Result<(), JobError> {
        if let Some(gate) = self.before_open.take() {
            gate.wait();
        }
        context.authorize_open()?;
        self.egress.store(true, Ordering::Release);
        self.dns.store(true, Ordering::Release);
        if let Some(gate) = self.after_open.take() {
            gate.wait();
        }
        Ok(())
    }

    fn probe(&mut self, _: &Mode, context: &JobContext) -> Result<(), JobError> {
        if let Some(gate) = self.probe.take() {
            gate.wait();
        }
        context.check()
    }
}

fn drive(runtime: &mut Runtime, mut until: impl FnMut(&Runtime) -> bool) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        runtime.advance(Instant::now()).unwrap();
        if until(runtime) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for worker");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn daemon_pause_revokes_uncommitted_open() {
    let (gate, entered, release) = Gate::pair();
    let router = FakeRouter {
        before_open: Some(gate),
        ..FakeRouter::default()
    };
    let egress = Arc::clone(&router.egress);
    let dns = Arc::clone(&router.dns);
    let mut runtime = Runtime::start(
        router,
        Startup {
            mode: Some(Mode::Auto),
            paused: false,
        },
    )
    .unwrap();
    drive(&mut runtime, |_| entered.try_recv().is_ok());

    assert_eq!(runtime.handle(Request::Pause), Reply::Accepted);
    assert!(runtime.status.paused);
    assert_eq!(runtime.status.generation, 1);
    assert_eq!(runtime.status.state, State::Unverified);
    assert_eq!(
        runtime.handle(Request::Mode(Mode::Fixed("profile-a".into()))),
        Reply::Busy
    );
    release.send(()).unwrap();
    drive(&mut runtime, |runtime| !runtime.busy());
    assert_eq!(runtime.status.state, State::Blocked);
    assert_eq!(runtime.status.effective, None);
    assert!(!egress.load(Ordering::Acquire));
    assert!(!dns.load(Ordering::Acquire));

    assert_eq!(runtime.handle(Request::Resume), Reply::Accepted);
    drive(&mut runtime, |runtime| !runtime.busy());
    assert_eq!(runtime.status.state, State::Active);
    assert_eq!(runtime.status.effective, Some(Mode::Auto));
    assert!(egress.load(Ordering::Acquire));
    assert!(dns.load(Ordering::Acquire));
}

#[test]
fn daemon_late_result_requires_actual_reconciliation() {
    let (gate, entered, release) = Gate::pair();
    let (recovery, recovering, finish_recovery) = Gate::pair();
    let router = FakeRouter {
        after_open: Some(gate),
        recovery: Some(recovery),
        ..FakeRouter::default()
    };
    let egress = Arc::clone(&router.egress);
    let dns = Arc::clone(&router.dns);
    let mut runtime = Runtime::start(
        router,
        Startup {
            mode: Some(Mode::Auto),
            paused: false,
        },
    )
    .unwrap();
    drive(&mut runtime, |_| entered.try_recv().is_ok());
    assert!(egress.load(Ordering::Acquire));
    assert!(dns.load(Ordering::Acquire));

    assert_eq!(runtime.handle(Request::UplinkChanged), Reply::Accepted);
    assert_eq!(runtime.handle(Request::Pause), Reply::Accepted);
    assert_eq!(runtime.status.generation, 2);
    assert_eq!(runtime.status.effective, None);
    release.send(()).unwrap();
    drive(&mut runtime, |_| recovering.try_recv().is_ok());
    assert_eq!(runtime.status.state, State::Unverified);
    assert_eq!(runtime.status.effective, None);
    assert!(egress.load(Ordering::Acquire));
    assert!(dns.load(Ordering::Acquire));
    finish_recovery.send(()).unwrap();

    drive(&mut runtime, |runtime| !runtime.busy());
    assert_eq!(runtime.status.state, State::Blocked);
    assert_eq!(runtime.status.effective, None);
    assert!(!egress.load(Ordering::Acquire));
    assert!(!dns.load(Ordering::Acquire));
}

#[test]
fn daemon_mode_change_cancels_probe_and_serializes_next_transition() {
    let (gate, entered, release) = Gate::pair();
    let router = FakeRouter {
        probe: Some(gate),
        ..FakeRouter::default()
    };
    let mut runtime = Runtime::start(
        router,
        Startup {
            mode: Some(Mode::Auto),
            paused: false,
        },
    )
    .unwrap();
    drive(&mut runtime, |runtime| {
        runtime.status.state == State::Active
    });
    assert_eq!(runtime.handle(Request::Probe), Reply::Accepted);
    drive(&mut runtime, |_| entered.try_recv().is_ok());
    assert_eq!(runtime.handle(Request::Probe), Reply::Busy);
    let fixed = Mode::Fixed("profile-a".into());
    assert_eq!(
        runtime.handle(Request::Mode(fixed.clone())),
        Reply::Accepted
    );
    assert_eq!(runtime.handle(Request::Mode(Mode::Auto)), Reply::Busy);
    assert_eq!(runtime.status.effective, None);
    release.send(()).unwrap();
    drive(&mut runtime, |runtime| {
        runtime.status.state == State::Active
    });
    assert_eq!(runtime.status.effective, Some(fixed));
}

#[test]
fn daemon_accepts_requested_mode_between_failed_reconciliations() {
    let mut runtime = Runtime::start(UnavailableRouter, Startup::default()).unwrap();
    drive(&mut runtime, |runtime| runtime.retry_at.is_some());
    assert_eq!(runtime.handle(Request::Mode(Mode::Auto)), Reply::Accepted);
    drive(&mut runtime, |runtime| runtime.retry_at.is_some());
    assert_eq!(runtime.status.requested, Some(Mode::Auto));
    assert_eq!(runtime.status.effective, None);
    assert_eq!(runtime.status.state, State::Unverified);
    assert_eq!(runtime.status.error, Some(JobError::AdapterUnavailable));
}
