use super::*;
use crate::benchmark::{MeasurementError, Pair, Target, Traffic};
use crate::benchmark_sample::{
    BenchmarkPath, BenchmarkSample, LatencyMeasurement, TransferMeasurement,
};

const fn seconds(value: u64) -> Duration {
    Duration::from_secs(value)
}

struct Fixture {
    policy: Policy,
    settings: Settings,
    scope: BenchmarkScope,
    profiles: Vec<String>,
}

impl Fixture {
    fn new() -> Self {
        let settings = Settings {
            target: Target {
                host: "example.test".into(),
                address: "192.0.2.1:443".parse().unwrap(),
                version: "test".into(),
            },
            router_settings_id: "test".into(),
            download_bytes: 100,
            upload_bytes: 50,
            download_load_bytes: 100,
            upload_load_bytes: 50,
            download_load_bytes_per_sec: 25,
            upload_load_bytes_per_sec: 25,
            min_load_rate_percent: 95,
            minimum_goodput_duration: Duration::from_millis(500),
            transfer_timeout: seconds(10),
            load_warmup: seconds(1),
            probe_timeout: seconds(1),
            probe_interval: seconds(1),
            probe_attempts: 1,
            latency_percentile: 90,
        };
        Self {
            policy: Policy {
                probe_interval: seconds(5),
                benchmark_interval: seconds(10),
                budget_window: seconds(58),
                byte_budget: settings.payload_reservation().unwrap(),
                minimum_lan_quiet: seconds(2),
                failed_profile_retry: seconds(10),
            },
            scope: settings.scope("eth0", 1),
            settings,
            profiles: ["primary", "candidate-a", "candidate-b"]
                .map(String::from)
                .into(),
        }
    }

    fn context(&self) -> Context<'_> {
        Context {
            scope: &self.scope,
            active_path_generation: 1,
            incumbent: Some("primary"),
            saved_profiles: &self.profiles,
            priority: Priority::Measurements,
            bulk_window_open: true,
            lan_quiet_since: Some(Duration::ZERO),
        }
    }

    fn scheduler(&self) -> Scheduler {
        Scheduler::new(self.policy, seconds(2)).unwrap()
    }

    fn sample(&self, profile: &str) -> BenchmarkSample {
        let transfer = TransferMeasurement::from_bytes_elapsed(100, seconds(1)).unwrap();
        let latency = LatencyMeasurement {
            tail: Duration::from_millis(50),
            failures: 0,
            attempts: 1,
        };
        BenchmarkSample {
            path: BenchmarkPath {
                profile_id: profile.into(),
                peer_id: format!("peer-{profile}"),
                endpoint: "192.0.2.5:51820".parse().unwrap(),
                tunnel_ifname: "wg-test".into(),
                slot_generation: 1,
            },
            scope: self.scope.clone(),
            completed_at: seconds(3),
            download: transfer,
            upload: transfer,
            idle: latency,
            upload_loaded: latency,
            download_loaded: latency,
        }
    }
}

fn expect_start(action: Action, work: Work) -> Job {
    let Action::Start(job) = action else {
        panic!("expected {work:?} to start, got {action:?}");
    };
    assert_eq!(job.work, work);
    job
}

fn benchmark(profile: &str, challenger_first: bool) -> Work {
    Work::Benchmark {
        profile: profile.into(),
        challenger_first,
    }
}

fn probe(profile: &str) -> Work {
    Work::ChallengerProbe {
        profile: profile.into(),
    }
}

#[test]
fn bulk_gates_leave_lightweight_rotation_available() {
    let cases = [
        (false, Some(seconds(0)), 600),
        (true, None, 600),
        (true, Some(Duration::from_nanos(1)), 600),
        (true, Some(seconds(0)), 599),
    ];
    for (bulk_window_open, lan_quiet_since, byte_budget) in cases {
        let mut fixture = Fixture::new();
        fixture.policy.byte_budget = byte_budget;
        let mut scheduler = fixture.scheduler();
        let mut context = fixture.context();
        context.bulk_window_open = bulk_window_open;
        context.lan_quiet_since = lan_quiet_since;

        let first = expect_start(
            scheduler.poll(seconds(2), &context, &fixture.settings),
            probe("candidate-a"),
        );
        assert_eq!(
            scheduler.complete(
                seconds(3),
                &context,
                first.id,
                WorkerResult::ChallengerProbe(ChallengerHealth::Ready),
            ),
            Completion::Current
        );
        expect_start(
            scheduler.poll(seconds(7), &context, &fixture.settings),
            probe("candidate-b"),
        );
    }
}

#[test]
fn missed_intervals_do_not_queue_after_worker_cleanup() {
    let fixture = Fixture::new();
    let mut scheduler = fixture.scheduler();
    let context = Context {
        bulk_window_open: false,
        ..fixture.context()
    };
    let first = expect_start(
        scheduler.poll(seconds(2), &context, &fixture.settings),
        probe("candidate-a"),
    );
    assert_eq!(
        scheduler.poll(seconds(7), &context, &fixture.settings),
        Action::Idle
    );
    // Further cadence ticks elapsed while the worker was occupied, with no poll.
    assert_eq!(
        scheduler.complete(
            seconds(21),
            &context,
            first.id,
            WorkerResult::ChallengerProbe(ChallengerHealth::Ready),
        ),
        Completion::Current
    );
    assert_eq!(
        scheduler.poll(seconds(21), &context, &fixture.settings),
        Action::Idle
    );
    expect_start(
        scheduler.poll(seconds(22), &context, &fixture.settings),
        probe("candidate-b"),
    );
}

#[test]
fn equal_cadences_give_both_measurement_kinds_turns() {
    let mut fixture = Fixture::new();
    fixture.policy.benchmark_interval = fixture.policy.probe_interval;
    fixture.policy.byte_budget *= 4;
    let mut scheduler = fixture.scheduler();
    let context = fixture.context();
    for (at, work) in [
        (2, benchmark("candidate-a", false)),
        (7, probe("candidate-a")),
        (12, benchmark("candidate-b", true)),
        (17, probe("candidate-b")),
    ] {
        let now = seconds(at);
        let job = expect_start(scheduler.poll(now, &context, &fixture.settings), work);
        scheduler.complete(now, &context, job.id, WorkerResult::Reaped);
        assert_eq!(
            scheduler.poll(now, &context, &fixture.settings),
            Action::Idle
        );
    }
}

#[test]
fn stale_partial_benchmark_retains_its_charge_and_holds_worker_until_reaped() {
    let fixture = Fixture::new();
    let mut scheduler = fixture.scheduler();
    let initial = fixture.context();
    let first = expect_start(
        scheduler.poll(seconds(2), &initial, &fixture.settings),
        benchmark("candidate-a", false),
    );
    assert_eq!(scheduler.remaining_bytes(seconds(2)), 0);
    let changed_scope = fixture.settings.scope("eth0", 2);
    let changed = Context {
        scope: &changed_scope,
        ..fixture.context()
    };
    assert_eq!(
        scheduler.poll(seconds(3), &changed, &fixture.settings),
        Action::Cancel(first.id)
    );
    assert_eq!(
        scheduler.poll(seconds(4), &changed, &fixture.settings),
        Action::Idle
    );
    assert_eq!(scheduler.remaining_bytes(seconds(4)), 0);

    let partial = Outcome {
        pair: Err(MeasurementError::Cancelled),
        traffic: Traffic {
            observed_bytes: 13,
            charged_bytes: 63,
            uncounted_transfers: 1,
        },
    };
    let report = || WorkerResult::Benchmark {
        outcome: &partial,
        challenger_unavailable: true,
    };
    assert_eq!(
        scheduler.complete(seconds(4), &changed, first.id, report()),
        Completion::Discarded
    );
    assert_eq!(
        scheduler.remaining_bytes(seconds(4)),
        fixture.policy.byte_budget - 63
    );

    // No backoff from the invalidated result and no new bulk pair while the
    // remaining budget cannot cover its full reservation.
    let next = expect_start(
        scheduler.poll(seconds(12), &changed, &fixture.settings),
        probe("candidate-a"),
    );
    assert_eq!(
        scheduler.complete(seconds(12), &changed, first.id, report()),
        Completion::UnknownJob
    );
    assert_eq!(
        scheduler.remaining_bytes(seconds(61)),
        fixture.policy.byte_budget - 63
    );
    assert_eq!(
        scheduler.remaining_bytes(seconds(62)),
        fixture.policy.byte_budget
    );
    assert_eq!(
        scheduler.poll(seconds(62), &changed, &fixture.settings),
        Action::Idle
    );
    assert_eq!(
        scheduler.complete(
            seconds(62),
            &changed,
            next.id,
            WorkerResult::ChallengerProbe(ChallengerHealth::Inconclusive),
        ),
        Completion::Current
    );
    expect_start(
        scheduler.poll(seconds(72), &changed, &fixture.settings),
        benchmark("candidate-b", true),
    );
}

#[test]
fn priority_preempts_and_missing_traffic_report_is_charged_at_full_reservation() {
    let fixture = Fixture::new();
    let mut scheduler = fixture.scheduler();
    let initial = fixture.context();
    let first = expect_start(
        scheduler.poll(seconds(2), &initial, &fixture.settings),
        benchmark("candidate-a", false),
    );
    let health = Context {
        priority: Priority::ActiveHealth,
        ..fixture.context()
    };
    let recovery = Context {
        priority: Priority::Recovery,
        ..fixture.context()
    };
    assert_eq!(
        scheduler.poll(seconds(3), &health, &fixture.settings),
        Action::Cancel(first.id)
    );
    assert_eq!(
        scheduler.poll(seconds(4), &recovery, &fixture.settings),
        Action::Idle
    );
    assert_eq!(
        scheduler.complete(seconds(5), &recovery, first.id, WorkerResult::Reaped),
        Completion::Discarded
    );
    assert_eq!(scheduler.remaining_bytes(seconds(5)), 0);

    let repair = expect_start(
        scheduler.poll(seconds(5), &recovery, &fixture.settings),
        Work::Recovery,
    );
    assert_eq!(
        scheduler.poll(seconds(6), &health, &fixture.settings),
        Action::Idle
    );
    assert_eq!(
        scheduler.complete(seconds(6), &health, repair.id, WorkerResult::Reaped),
        Completion::Current
    );
    expect_start(
        scheduler.poll(seconds(7), &health, &fixture.settings),
        Work::ActiveHealth,
    );
}

#[test]
fn same_uplink_path_replacement_invalidates_active_health() {
    let fixture = Fixture::new();
    let mut scheduler = fixture.scheduler();
    let initial = Context {
        priority: Priority::ActiveHealth,
        ..fixture.context()
    };
    let first = expect_start(
        scheduler.poll(seconds(2), &initial, &fixture.settings),
        Work::ActiveHealth,
    );
    // A replacement of the same primary keeps the profile and uplink IDs.
    let replaced = Context {
        active_path_generation: 2,
        ..initial
    };
    assert_eq!(
        scheduler.poll(seconds(3), &replaced, &fixture.settings),
        Action::Cancel(first.id)
    );
    assert_eq!(
        scheduler.complete(seconds(4), &replaced, first.id, WorkerResult::Reaped),
        Completion::Discarded
    );
    let second = expect_start(
        scheduler.poll(seconds(4), &replaced, &fixture.settings),
        Work::ActiveHealth,
    );
    let switched = Context {
        incumbent: Some("candidate-a"),
        active_path_generation: 3,
        ..replaced
    };
    // Even when completion arrives before poll, the outdated result is discarded.
    assert_eq!(
        scheduler.complete(seconds(5), &switched, second.id, WorkerResult::Reaped),
        Completion::Discarded
    );
}

#[test]
fn a_failed_profile_is_skipped_until_the_inclusive_retry_boundary() {
    let fixture = Fixture::new();
    let mut scheduler = fixture.scheduler();
    let context = Context {
        bulk_window_open: false,
        saved_profiles: &fixture.profiles[..2],
        ..fixture.context()
    };
    let first = expect_start(
        scheduler.poll(seconds(2), &context, &fixture.settings),
        probe("candidate-a"),
    );
    assert_eq!(
        scheduler.complete(
            seconds(2),
            &context,
            first.id,
            WorkerResult::ChallengerProbe(ChallengerHealth::Unavailable),
        ),
        Completion::Current
    );
    assert_eq!(
        scheduler.poll(seconds(7), &context, &fixture.settings),
        Action::Idle
    );
    expect_start(
        scheduler.poll(seconds(12), &context, &fixture.settings),
        probe("candidate-a"),
    );
}

#[test]
fn validates_benchmark_metadata_and_continuous_quiet_at_completion() {
    let fixture = Fixture::new();
    for (profile, generation, quiet_since, expected) in [
        ("candidate-a", 1, seconds(0), Completion::Current),
        ("candidate-b", 1, seconds(0), Completion::Discarded),
        ("candidate-a", 2, seconds(0), Completion::Discarded),
        ("candidate-a", 1, seconds(3), Completion::Discarded),
    ] {
        let mut scheduler = fixture.scheduler();
        let context = fixture.context();
        let first = expect_start(
            scheduler.poll(seconds(2), &context, &fixture.settings),
            benchmark("candidate-a", false),
        );
        let context = Context {
            lan_quiet_since: Some(quiet_since),
            ..context
        };
        let mut challenger = fixture.sample(profile);
        challenger.scope.uplink_generation = generation;
        let outcome = Outcome {
            pair: Ok(Pair {
                incumbent: fixture.sample("primary"),
                challenger,
            }),
            traffic: Traffic {
                charged_bytes: 560,
                ..Traffic::default()
            },
        };
        assert_eq!(
            scheduler.complete(
                seconds(6),
                &context,
                first.id,
                WorkerResult::Benchmark {
                    outcome: &outcome,
                    challenger_unavailable: false,
                },
            ),
            expected
        );
        assert_eq!(
            scheduler.remaining_bytes(seconds(6)),
            fixture.policy.byte_budget - 560
        );
    }
}
