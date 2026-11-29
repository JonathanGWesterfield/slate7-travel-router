//! Single-worker runtime for local selector controls. Router I/O is supplied by an adapter.

mod control;
mod helper;

pub use control::{request, serve};
pub use helper::{HelperError, HelperOutput, run_helper};

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const JOB_TIMEOUT: Duration = Duration::from_secs(15);
const RECOVERY_RETRY: Duration = Duration::from_secs(1);
const CURRENT: u8 = 0;
const OPEN_AUTHORIZED: u8 = 1;
const REVOKED: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Fixed(String),
}

#[derive(Default)]
pub struct Startup {
    pub mode: Option<Mode>,
    pub paused: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobError {
    Canceled,
    TimedOut,
    Failed,
    AdapterUnavailable,
}

impl JobError {
    fn label(self) -> &'static str {
        match self {
            Self::Canceled => "canceled",
            Self::TimedOut => "timed-out",
            Self::Failed => "router-operation-failed",
            Self::AdapterUnavailable => "router-adapter-unavailable",
        }
    }
}

#[derive(Debug)]
pub struct JobContext {
    generation: u64,
    deadline: Instant,
    authorization: Arc<AtomicU8>,
    open_job: bool,
}

impl JobContext {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn check(&self) -> Result<(), JobError> {
        if self.authorization.load(Ordering::Acquire) == REVOKED {
            return Err(JobError::Canceled);
        }
        if Instant::now() >= self.deadline {
            return Err(JobError::TimedOut);
        }
        Ok(())
    }

    /// Linearize the authorization against revocation immediately before an open.
    /// If revocation wins, the adapter must leave egress closed. If authorization
    /// wins, the runtime treats a concurrent revocation as an interrupted mutation
    /// and verifies closure after the operation and its helpers have stopped.
    pub fn authorize_open(&self) -> Result<(), JobError> {
        if !self.open_job {
            return Err(JobError::Failed);
        }
        self.check()?;
        self.authorization
            .compare_exchange(
                CURRENT,
                OPEN_AUTHORIZED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|state| {
                if state == REVOKED {
                    JobError::Canceled
                } else {
                    JobError::Failed
                }
            })
    }
}

/// Each operation must check its context during work and return after helper cleanup.
/// Reconciliation reads actual state after revocation, closes forwarding and upstream
/// DNS, and confirms closure. Prepare validates the path with egress closed.
/// Open calls authorize_open immediately before applying changes and verifies the live
/// path afterwards. The runtime schedules recovery after an interrupted mutation.
pub trait Router: Send + 'static {
    fn reconcile_closed(&mut self, context: &JobContext) -> Result<(), JobError>;
    fn prepare(&mut self, mode: &Mode, context: &JobContext) -> Result<(), JobError>;
    fn open_verified(&mut self, mode: &Mode, context: &JobContext) -> Result<(), JobError>;
    fn probe(&mut self, mode: &Mode, context: &JobContext) -> Result<(), JobError>;
}

/// Serves controls while the production router lifecycle adapter is being qualified.
pub struct UnavailableRouter;

impl Router for UnavailableRouter {
    fn reconcile_closed(&mut self, _: &JobContext) -> Result<(), JobError> {
        Err(JobError::AdapterUnavailable)
    }

    fn prepare(&mut self, _: &Mode, _: &JobContext) -> Result<(), JobError> {
        Err(JobError::AdapterUnavailable)
    }

    fn open_verified(&mut self, _: &Mode, _: &JobContext) -> Result<(), JobError> {
        Err(JobError::AdapterUnavailable)
    }

    fn probe(&mut self, _: &Mode, _: &JobContext) -> Result<(), JobError> {
        Err(JobError::AdapterUnavailable)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Request {
    Status,
    Mode(Mode),
    Pause,
    Resume,
    Probe,
    UplinkChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Unverified,
    Blocked,
    Active,
}

struct Status {
    requested: Option<Mode>,
    effective: Option<Mode>,
    state: State,
    paused: bool,
    generation: u64,
    error: Option<JobError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Accepted,
    Busy,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Work {
    Reconcile,
    Prepare(Mode),
    Open(Mode),
    Probe(Mode),
}

struct Job {
    work: Work,
    context: JobContext,
}

struct Completion {
    work: Work,
    generation: u64,
    result: Result<(), JobError>,
}

struct Runtime {
    status: Status,
    queued: Option<Work>,
    active: Option<(Work, Arc<AtomicU8>)>,
    apply_after_reconcile: bool,
    retry_at: Option<Instant>,
    jobs: Option<SyncSender<Job>>,
    completed: Receiver<Completion>,
    worker: Option<JoinHandle<()>>,
}

impl Runtime {
    fn start(mut router: impl Router, startup: Startup) -> std::io::Result<Self> {
        let (jobs, incoming) = sync_channel::<Job>(1);
        let (results, completed) = sync_channel(1);
        let worker = thread::Builder::new()
            .name("selector-worker".into())
            .spawn(move || {
                while let Ok(Job { work, context }) = incoming.recv() {
                    let result = context.check().and_then(|()| match &work {
                        Work::Reconcile => router.reconcile_closed(&context),
                        Work::Prepare(mode) => router.prepare(mode, &context),
                        Work::Open(mode) => router.open_verified(mode, &context),
                        Work::Probe(mode) => router.probe(mode, &context),
                    });
                    let completion = Completion {
                        work,
                        generation: context.generation,
                        result: result.and_then(|()| {
                            context.check()?;
                            if context.open_job
                                && context.authorization.load(Ordering::Acquire) != OPEN_AUTHORIZED
                            {
                                return Err(JobError::Failed);
                            }
                            Ok(())
                        }),
                    };
                    if results.send(completion).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            status: Status {
                requested: startup.mode,
                effective: None,
                state: State::Unverified,
                paused: startup.paused,
                generation: 0,
                error: None,
            },
            queued: Some(Work::Reconcile),
            active: None,
            apply_after_reconcile: true,
            retry_at: None,
            jobs: Some(jobs),
            completed,
            worker: Some(worker),
        })
    }

    fn busy(&self) -> bool {
        self.active.is_some() || self.queued.is_some()
    }

    fn transitioning(&self) -> bool {
        let transition = |work: &Work| !matches!(work, Work::Probe(_));
        self.active
            .as_ref()
            .is_some_and(|(work, _)| transition(work))
            || self.queued.as_ref().is_some_and(transition)
    }

    fn handle(&mut self, request: Request) -> Reply {
        match request {
            Request::Status => unreachable!("status is a snapshot"),
            Request::UplinkChanged => {
                self.revoke(true);
            }
            Request::Pause => {
                if !self.status.paused
                    || (self.status.state == State::Unverified && !self.transitioning())
                {
                    self.status.paused = true;
                    self.revoke(false);
                }
            }
            Request::Resume => {
                if self.status.paused {
                    if self.transitioning() {
                        return Reply::Busy;
                    }
                    self.status.paused = false;
                    self.revoke(true);
                } else if self.status.state == State::Unverified {
                    self.revoke(true);
                }
            }
            Request::Mode(mode) => {
                if self.transitioning() {
                    return Reply::Busy;
                }
                self.status.requested = Some(mode);
                self.revoke(true);
            }
            Request::Probe => {
                if self.busy() {
                    return Reply::Busy;
                }
                let Some(mode) = self.status.effective.clone() else {
                    return Reply::Unavailable;
                };
                self.queued = Some(Work::Probe(mode));
            }
        }
        Reply::Accepted
    }

    fn revoke(&mut self, apply_after_reconcile: bool) {
        if let Some((work, flag)) = &self.active
            && work != &Work::Reconcile
        {
            flag.store(REVOKED, Ordering::Release);
        }
        // Closure-only recovery can finish during repeated wakeups. Its old
        // generation still cannot advance a transition, so reconcile again.
        self.status.generation += 1;
        self.status.state = State::Unverified;
        self.status.effective = None;
        self.status.error = None;
        self.queued = Some(Work::Reconcile);
        self.apply_after_reconcile = apply_after_reconcile;
        self.retry_at = None;
    }

    fn advance(&mut self, now: Instant) -> std::io::Result<()> {
        match self.completed.try_recv() {
            Ok(completion) => self.finish(completion, now),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                return Err(std::io::Error::other("selector worker exited"));
            }
        }
        if self.retry_at.is_some_and(|retry| now >= retry) {
            self.retry_at = None;
            self.queued = Some(Work::Reconcile);
        }
        if self.active.is_none()
            && let Some(work) = self.queued.take()
        {
            let flag = Arc::new(AtomicU8::new(CURRENT));
            let open_job = matches!(work, Work::Open(_));
            if open_job {
                self.status.state = State::Unverified;
            }
            let context = JobContext {
                generation: self.status.generation,
                deadline: now + JOB_TIMEOUT,
                authorization: Arc::clone(&flag),
                open_job,
            };
            self.jobs
                .as_ref()
                .expect("runtime owns worker sender")
                .try_send(Job {
                    work: work.clone(),
                    context,
                })
                .map_err(|_| std::io::Error::other("selector worker is unavailable"))?;
            self.active = Some((work, flag));
        }
        Ok(())
    }

    fn finish(&mut self, completion: Completion, now: Instant) {
        self.active = None;
        if completion.generation != self.status.generation {
            return;
        }
        match (completion.work, completion.result) {
            (Work::Reconcile, Ok(())) => {
                self.status.state = State::Blocked;
                if self.apply_after_reconcile && !self.status.paused {
                    self.queued = self.status.requested.clone().map(Work::Prepare);
                }
            }
            (Work::Prepare(mode), Ok(())) => self.queued = Some(Work::Open(mode)),
            (Work::Open(mode), Ok(())) => {
                self.status.state = State::Active;
                self.status.effective = Some(mode);
                self.status.error = None;
            }
            (Work::Probe(_), Ok(())) => {}
            (Work::Reconcile, Err(error)) => {
                self.status.state = State::Unverified;
                self.status.error = Some(error);
                self.retry_at = Some(now + RECOVERY_RETRY);
            }
            (_, Err(error)) => {
                self.revoke(false);
                self.status.error = Some(error);
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some((_, flag)) = &self.active {
            flag.store(REVOKED, Ordering::Release);
        }
        self.jobs.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests;
