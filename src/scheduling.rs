//! Monotonic scheduling policy for the two-tunnel Auto selector.
//!
//! The main loop supplies live conditions and owns this scheduler. It sends a
//! start or cancellation to its worker and reports completion after cleanup.
//! Times are nondecreasing elapsed durations from the benchmark runner's epoch.
//! Use the same scheduler across uplink and path changes to preserve charges.
//! Poll on invalidating observations and settle reaped work before polling
//! deadlines at the same instant.

use crate::benchmark::{Outcome, Settings};
use crate::benchmark_sample::BenchmarkScope;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub probe_interval: Duration,
    pub benchmark_interval: Duration,
    pub budget_window: Duration,
    pub byte_budget: u64,
    pub minimum_lan_quiet: Duration,
    pub failed_profile_retry: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPolicy;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Measurements,
    ActiveHealth,
    Recovery,
}

pub struct Context<'a> {
    pub scope: &'a BenchmarkScope,
    /// Advance when the primary assignment, protected mode, or authorization
    /// changes, including a replacement on the same uplink, or when active
    /// health targets change. Keep this stable during the job's planned
    /// standby rotation.
    pub active_path_generation: u64,
    /// A verified incumbent, when protected Auto measurements are enabled.
    pub incumbent: Option<&'a str>,
    pub saved_profiles: &'a [String],
    /// The highest priority work currently needed by the main loop.
    pub priority: Priority,
    pub bulk_window_open: bool,
    /// When the LAN last became continuously quiet, or None when busy or unknown.
    pub lan_quiet_since: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobId(u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: JobId,
    pub work: Work,
    pub scope: BenchmarkScope,
    pub active_path_generation: u64,
    pub incumbent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Work {
    /// Closure and reconciliation work that can finish while invalidated.
    Recovery,
    ActiveHealth,
    ChallengerProbe {
        profile: String,
    },
    Benchmark {
        profile: String,
        challenger_first: bool,
    },
}

impl Work {
    fn priority(&self) -> Priority {
        match self {
            Self::Recovery => Priority::Recovery,
            Self::ActiveHealth => Priority::ActiveHealth,
            Self::ChallengerProbe { .. } | Self::Benchmark { .. } => Priority::Measurements,
        }
    }

    fn challenger(&self) -> Option<&str> {
        match self {
            Self::ChallengerProbe { profile } | Self::Benchmark { profile, .. } => Some(profile),
            Self::Recovery | Self::ActiveHealth => None,
        }
    }
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Idle,
    Start(Job),
    /// Signal cancellation. The job retains the worker and any reserved bytes
    /// until completion confirms that the worker has cleaned up.
    Cancel(JobId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengerHealth {
    Ready,
    Unavailable,
    Inconclusive,
}

pub enum WorkerResult<'a> {
    /// Recovery or active health finished, or no result was available after reap.
    Reaped,
    ChallengerProbe(ChallengerHealth),
    Benchmark {
        outcome: &'a Outcome,
        /// Set only for an independently verified failure of this challenger.
        challenger_unavailable: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    UnknownJob,
    Discarded,
    /// The result belongs to the current job and context. Benchmark samples
    /// still require ranking's checks against the verified live tunnel paths.
    Current,
}

struct Active {
    job: Job,
    started_at: Duration,
    reserved_bytes: u64,
    cancelled: bool,
}

struct Cadence {
    next: Option<Duration>,
    interval: Duration,
}

impl Cadence {
    fn take_due(&mut self, now: Duration) -> bool {
        let Some(next) = self.next.filter(|&next| now >= next) else {
            return false;
        };
        // Keep the original cadence through missed rounds without replaying them.
        let remainder = (now - next).as_nanos() % self.interval.as_nanos();
        let remainder = Duration::new(
            (remainder / 1_000_000_000) as u64,
            (remainder % 1_000_000_000) as u32,
        );
        self.next = now.checked_add(self.interval - remainder);
        true
    }

    fn skip_before(&mut self, now: Duration) {
        if let Some(last_in_flight) = now.checked_sub(Duration::from_nanos(1)) {
            self.take_due(last_in_flight);
        }
    }
}

pub struct Scheduler {
    policy: Policy,
    probe: Cadence,
    benchmark: Cadence,
    next_probe_profile: usize,
    next_benchmark_profile: usize,
    last_measurement_was_benchmark: bool,
    challenger_first: bool,
    last_id: u64,
    active: Option<Active>,
    failed_profiles: HashMap<String, Duration>,
    charges: VecDeque<(Duration, u64)>,
    charged_bytes: u128,
}

impl Scheduler {
    pub fn new(policy: Policy, now: Duration) -> Result<Self, InvalidPolicy> {
        if [
            policy.probe_interval,
            policy.benchmark_interval,
            policy.budget_window,
            policy.failed_profile_retry,
        ]
        .into_iter()
        .any(|interval| interval.is_zero())
        {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            policy,
            probe: Cadence {
                next: Some(now),
                interval: policy.probe_interval,
            },
            benchmark: Cadence {
                next: Some(now),
                interval: policy.benchmark_interval,
            },
            next_probe_profile: 0,
            next_benchmark_profile: 0,
            last_measurement_was_benchmark: false,
            challenger_first: false,
            last_id: 0,
            active: None,
            failed_profiles: HashMap::new(),
            charges: VecDeque::new(),
            charged_bytes: 0,
        })
    }

    pub fn poll(&mut self, now: Duration, context: &Context<'_>, settings: &Settings) -> Action {
        let probe_due = self.probe.take_due(now);
        let benchmark_due = self.benchmark.take_due(now);
        if let Some(active) = &mut self.active {
            if !active.cancelled && !active.is_current(self.policy, context) {
                active.cancelled = true;
                // Let closure-only recovery finish even under repeated wakeups.
                if active.job.work != Work::Recovery {
                    return Action::Cancel(active.job.id);
                }
            }
            return Action::Idle;
        }

        let work = match context.priority {
            Priority::Recovery => Work::Recovery,
            Priority::ActiveHealth if context.incumbent.is_some() => Work::ActiveHealth,
            Priority::ActiveHealth => return Action::Idle,
            Priority::Measurements => {
                return self.schedule_measurement(now, context, settings, probe_due, benchmark_due);
            }
        };
        self.start(now, context, work, 0)
    }

    fn schedule_measurement(
        &mut self,
        now: Duration,
        context: &Context<'_>,
        settings: &Settings,
        probe_due: bool,
        benchmark_due: bool,
    ) -> Action {
        if context.incumbent.is_none() || (!probe_due && !benchmark_due) {
            return Action::Idle;
        }
        // If both kinds are due, prefer the kind that didn't run last. With
        // equal intervals this alternates; a gated pair never delays a probe.
        let reservation = if benchmark_due
            && !(probe_due && self.last_measurement_was_benchmark)
            && bulk_allowed(self.policy, context, now)
        {
            settings.payload_reservation().filter(|&reservation| {
                reservation <= self.remaining_bytes(now)
                    && settings.scope(&context.scope.uplink_id, context.scope.uplink_generation)
                        == *context.scope
            })
        } else {
            None
        };

        let next_profile = match reservation {
            Some(_) => &mut self.next_benchmark_profile,
            None if probe_due => &mut self.next_probe_profile,
            None => return Action::Idle,
        };
        self.failed_profiles
            .retain(|_, failed| now.saturating_sub(*failed) < self.policy.failed_profile_retry);
        let Some(profile) = next_challenger(context, &self.failed_profiles, next_profile) else {
            return Action::Idle;
        };
        self.last_measurement_was_benchmark = reservation.is_some();
        if let Some(reservation) = reservation {
            let work = Work::Benchmark {
                profile,
                challenger_first: self.challenger_first,
            };
            self.challenger_first = !self.challenger_first;
            return self.start(now, context, work, reservation);
        }
        self.start(now, context, Work::ChallengerProbe { profile }, 0)
    }

    fn start(&mut self, now: Duration, context: &Context<'_>, work: Work, bytes: u64) -> Action {
        self.last_id = self
            .last_id
            .checked_add(1)
            .expect("scheduler job ID exhausted");
        let job = Job {
            id: JobId(self.last_id),
            work,
            scope: context.scope.clone(),
            active_path_generation: context.active_path_generation,
            incumbent: context.incumbent.map(str::to_owned),
        };
        self.active = Some(Active {
            job: job.clone(),
            started_at: now,
            reserved_bytes: bytes,
            cancelled: false,
        });
        Action::Start(job)
    }

    /// Settle the matching job once, including traffic from discarded outcomes.
    pub fn complete(
        &mut self,
        now: Duration,
        context: &Context<'_>,
        id: JobId,
        result: WorkerResult<'_>,
    ) -> Completion {
        if self
            .active
            .as_ref()
            .is_none_or(|active| active.job.id != id)
        {
            return Completion::UnknownJob;
        }
        let active = self.active.take().expect("matched active job");
        self.probe.skip_before(now);
        self.benchmark.skip_before(now);

        if active.reserved_bytes != 0 {
            let bytes = match result {
                WorkerResult::Benchmark { outcome, .. } => outcome.traffic.charged_bytes,
                _ => active.reserved_bytes,
            };
            self.expire_charges(now);
            if bytes != 0 {
                self.charges.push_back((now, bytes));
                self.charged_bytes += u128::from(bytes);
            }
        }
        if active.cancelled || !active.is_current(self.policy, context) {
            return Completion::Discarded;
        }

        let (profile, unavailable) = match (result, &active.job.work) {
            (WorkerResult::Reaped, Work::Recovery | Work::ActiveHealth) => {
                return Completion::Current;
            }
            (WorkerResult::ChallengerProbe(health), Work::ChallengerProbe { profile }) => {
                (profile, health == ChallengerHealth::Unavailable)
            }
            (
                WorkerResult::Benchmark {
                    outcome,
                    challenger_unavailable,
                },
                Work::Benchmark { profile, .. },
            ) => {
                if let Ok(pair) = &outcome.pair
                    && (pair.challenger.path.profile_id != *profile
                        || Some(pair.incumbent.path.profile_id.as_str()) != context.incumbent
                        || [&pair.incumbent, &pair.challenger].iter().any(|sample| {
                            sample.scope != active.job.scope
                                || !(active.started_at..=now).contains(&sample.completed_at)
                        }))
                {
                    return Completion::Discarded;
                }
                (profile, challenger_unavailable && outcome.pair.is_err())
            }
            _ => return Completion::Discarded,
        };
        if unavailable {
            self.failed_profiles.insert(profile.clone(), now);
        }
        Completion::Current
    }

    /// Capacity available after active reservations and unexpired charges.
    pub fn remaining_bytes(&mut self, now: Duration) -> u64 {
        self.expire_charges(now);
        let reserved = self
            .active
            .as_ref()
            .map_or(0, |active| active.reserved_bytes);
        u128::from(self.policy.byte_budget)
            .saturating_sub(self.charged_bytes + u128::from(reserved)) as u64
    }

    fn expire_charges(&mut self, now: Duration) {
        while let Some(&(recorded, bytes)) = self.charges.front() {
            if now.saturating_sub(recorded) < self.policy.budget_window {
                break;
            }
            self.charges.pop_front();
            self.charged_bytes -= u128::from(bytes);
        }
    }
}

impl Active {
    fn is_current(&self, policy: Policy, context: &Context<'_>) -> bool {
        if self.job.scope.uplink_generation != context.scope.uplink_generation
            || self.job.scope.uplink_id != context.scope.uplink_id
            || self.job.active_path_generation != context.active_path_generation
            || context.priority > self.job.work.priority()
        {
            return false;
        }
        if self.job.work != Work::Recovery && self.job.incumbent.as_deref() != context.incumbent {
            return false;
        }
        let Some(profile) = self.job.work.challenger() else {
            return true;
        };
        self.job.scope == *context.scope
            && context.saved_profiles.iter().any(|saved| saved == profile)
            && (!matches!(self.job.work, Work::Benchmark { .. })
                || bulk_allowed(policy, context, self.started_at))
    }
}

fn next_challenger(
    context: &Context<'_>,
    failed_profiles: &HashMap<String, Duration>,
    next: &mut usize,
) -> Option<String> {
    let profiles = context.saved_profiles;
    if profiles.is_empty() {
        return None;
    }
    let start = *next % profiles.len();
    let (index, profile) = profiles
        .iter()
        .enumerate()
        .cycle()
        .skip(start)
        .take(profiles.len())
        .find(|(_, profile)| {
            !profile.is_empty()
                && Some(profile.as_str()) != context.incumbent
                && !failed_profiles.contains_key(*profile)
        })?;
    *next = index + 1;
    Some(profile.clone())
}

fn bulk_allowed(policy: Policy, context: &Context<'_>, since_at_least: Duration) -> bool {
    context.bulk_window_open
        && context
            .lan_quiet_since
            .and_then(|quiet_since| since_at_least.checked_sub(quiet_since))
            .is_some_and(|duration| duration >= policy.minimum_lan_quiet)
}

#[cfg(test)]
mod tests;
