use std::time::Duration;

use wg_selector::benchmark_sample::{
    BenchmarkPath, BenchmarkSample, BenchmarkScope, LatencyMeasurement, TransferMeasurement,
};
use wg_selector::ranking::{
    DEFAULT_DOWNLOAD_FLOOR_BPS, DEFAULT_UPLOAD_FLOOR_BPS, RankingContext, RankingDecision,
    RankingPolicy, RetentionReason, rank_challenger,
};

const NOW: Duration = Duration::from_secs(61);
const MAX_AGE: Duration = Duration::from_secs(60);
const MARGIN: Duration = Duration::from_millis(10);

fn transfer(rate_bps: u64) -> TransferMeasurement {
    TransferMeasurement::from_bytes_elapsed(rate_bps, Duration::from_secs(8)).unwrap()
}

fn latency(tail_ms: u64) -> LatencyMeasurement {
    LatencyMeasurement {
        tail: Duration::from_millis(tail_ms),
        attempts: 5,
        failures: 0,
    }
}

struct Comparison {
    incumbent: BenchmarkSample,
    challenger: BenchmarkSample,
    live_scope: BenchmarkScope,
    live_incumbent: BenchmarkPath,
    live_challenger: BenchmarkPath,
    policy: RankingPolicy,
    now: Duration,
}

impl Comparison {
    fn new() -> Self {
        let scope = BenchmarkScope {
            uplink_id: "wan".into(),
            uplink_generation: 4,
            settings_id: "synthetic-target-a".into(),
        };
        let incumbent = BenchmarkSample {
            path: BenchmarkPath {
                profile_id: "incumbent".into(),
                peer_id: "peer-a".into(),
                tunnel_ifname: "wg-a".into(),
                endpoint: "192.0.2.1:51820".parse().unwrap(),
                slot_generation: 2,
            },
            scope: scope.clone(),
            completed_at: Duration::from_secs(40),
            download: transfer(45_000_000),
            upload: transfer(15_000_000),
            idle: latency(20),
            upload_loaded: latency(100),
            download_loaded: latency(50),
        };
        let challenger = BenchmarkSample {
            path: BenchmarkPath {
                profile_id: "challenger".into(),
                peer_id: "peer-b".into(),
                tunnel_ifname: "wg-b".into(),
                endpoint: "192.0.2.2:51820".parse().unwrap(),
                slot_generation: 7,
            },
            scope: scope.clone(),
            completed_at: Duration::from_secs(45),
            download: transfer(DEFAULT_DOWNLOAD_FLOOR_BPS),
            upload: transfer(DEFAULT_UPLOAD_FLOOR_BPS),
            idle: latency(40),
            upload_loaded: latency(90),
            download_loaded: latency(60),
        };
        Self {
            live_scope: scope,
            live_incumbent: incumbent.path.clone(),
            live_challenger: challenger.path.clone(),
            incumbent,
            challenger,
            policy: RankingPolicy::new(MARGIN, MAX_AGE),
            now: NOW,
        }
    }

    fn context(&self) -> RankingContext<'_> {
        RankingContext {
            scope: &self.live_scope,
            incumbent: &self.live_incumbent,
            challenger: &self.live_challenger,
            now: self.now,
        }
    }

    fn rank(&self) -> RankingDecision {
        rank_challenger(
            &self.policy,
            &self.context(),
            Some(&self.incumbent),
            Some(&self.challenger),
        )
    }

    fn assert_keeps_incumbent(&self, reason: RetentionReason) {
        assert_eq!(self.rank(), RankingDecision::KeepIncumbent(reason));
    }
}

#[test]
fn independent_default_download_and_upload_floor_boundaries() {
    for offset in [-1, 0, 1] {
        let mut pair = Comparison::new();
        let expected = if offset == -1 {
            RankingDecision::KeepIncumbent(RetentionReason::BelowThroughputFloor)
        } else {
            RankingDecision::PreferChallenger
        };
        pair.challenger.download =
            transfer(DEFAULT_DOWNLOAD_FLOOR_BPS.saturating_add_signed(offset));
        assert_eq!(pair.rank(), expected, "download floor offset {offset}");

        pair.challenger.download = transfer(DEFAULT_DOWNLOAD_FLOOR_BPS);
        pair.challenger.upload = transfer(DEFAULT_UPLOAD_FLOOR_BPS.saturating_add_signed(offset));
        assert_eq!(pair.rank(), expected, "upload floor offset {offset}");
    }
}

#[test]
fn throughput_floors_can_be_configured_independently() {
    let mut pair = Comparison::new();
    pair.policy.download_floor_bps = 25_000_000;
    pair.policy.upload_floor_bps = 10_000_000;
    pair.challenger.download = transfer(25_000_000);
    pair.challenger.upload = transfer(9_999_999);
    pair.assert_keeps_incumbent(RetentionReason::BelowThroughputFloor);
    pair.challenger.upload = transfer(10_000_000);
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);
}

#[test]
fn challenger_can_replace_incumbent_below_either_floor() {
    let mut pair = Comparison::new();
    pair.incumbent.download = transfer(DEFAULT_DOWNLOAD_FLOOR_BPS - 1);
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);

    pair.incumbent.download = transfer(30_000_000);
    pair.incumbent.upload = transfer(DEFAULT_UPLOAD_FLOOR_BPS - 1);
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);

    pair.challenger.upload = transfer(DEFAULT_UPLOAD_FLOOR_BPS - 1);
    pair.assert_keeps_incumbent(RetentionReason::BelowThroughputFloor);

    pair.challenger.upload = transfer(DEFAULT_UPLOAD_FLOOR_BPS);
    pair.challenger.upload_loaded = latency(91);
    pair.assert_keeps_incumbent(RetentionReason::InsufficientLatencyImprovement);
}

#[test]
fn margin_is_inclusive_and_excess_goodput_does_not_compensate() {
    let mut pair = Comparison::new();
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);

    pair.challenger.upload_loaded = latency(89);
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);

    pair.challenger.download = transfer(50_000_000);
    pair.challenger.upload = transfer(40_000_000);
    pair.challenger.upload_loaded = latency(91);
    pair.assert_keeps_incumbent(RetentionReason::InsufficientLatencyImprovement);

    pair.policy.min_upload_latency_improvement = Duration::ZERO;
    pair.challenger.upload_loaded = latency(100);
    pair.assert_keeps_incumbent(RetentionReason::InsufficientLatencyImprovement);
    pair.challenger.upload_loaded = latency(101);
    pair.assert_keeps_incumbent(RetentionReason::InsufficientLatencyImprovement);

    pair.challenger.upload_loaded = latency(99);
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);
}

#[test]
fn failures_may_decrease_or_hold_but_cannot_increase_at_upload_load_or_overall() {
    let mut pair = Comparison::new();
    pair.incumbent.upload_loaded.failures = 1;
    pair.challenger.upload_loaded.failures = 1;
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);

    pair.challenger.upload_loaded.failures = 0;
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);

    pair.challenger.download_loaded.failures = 2;
    pair.assert_keeps_incumbent(RetentionReason::MoreProbeFailures);

    pair.incumbent.idle.failures = 2;
    pair.challenger.download_loaded.failures = 0;
    pair.challenger.upload_loaded.failures = 2;
    pair.assert_keeps_incumbent(RetentionReason::MoreProbeFailures);
}

#[test]
fn fresh_through_the_age_limit_and_rejects_old_or_future_measurements() {
    let mut pair = Comparison::new();
    pair.now = pair.incumbent.completed_at + MAX_AGE;
    assert_eq!(pair.rank(), RankingDecision::PreferChallenger);
    pair.now += Duration::from_nanos(1);
    pair.assert_keeps_incumbent(RetentionReason::StaleEvidence);

    pair.now = NOW;
    pair.challenger.completed_at = pair.now - MAX_AGE - Duration::from_nanos(1);
    pair.assert_keeps_incumbent(RetentionReason::StaleEvidence);

    pair.challenger.completed_at = pair.now + Duration::from_nanos(1);
    pair.assert_keeps_incumbent(RetentionReason::InvalidEvidence);
}

#[test]
fn both_samples_must_match_current_uplink_and_settings() {
    let mut pair = Comparison::new();
    pair.live_scope.uplink_generation += 1;
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);

    pair.live_scope = pair.incumbent.scope.clone();
    pair.incumbent.scope.uplink_id = "repeater".into();
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);

    pair.incumbent.scope = pair.live_scope.clone();
    pair.challenger.scope.settings_id = "other-target-or-paced-rate".into();
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);
}

#[test]
fn both_samples_must_match_current_tunnel_bindings() {
    let mut pair = Comparison::new();
    pair.live_challenger.slot_generation += 1;
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);

    pair.live_challenger.slot_generation = pair.challenger.path.slot_generation;
    pair.incumbent.path.peer_id = "other-peer".into();
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);

    pair.incumbent.path = pair.live_incumbent.clone();
    pair.challenger.path.endpoint.set_port(5207);
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);

    pair.challenger.path = pair.live_challenger.clone();
    pair.challenger.path.tunnel_ifname = pair.live_incumbent.tunnel_ifname.clone();
    pair.live_challenger = pair.challenger.path.clone();
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);
}

#[test]
fn missing_incomplete_and_inconsistent_evidence_keep_the_incumbent() {
    let mut pair = Comparison::new();
    for (incumbent, challenger) in [
        (None, Some(&pair.challenger)),
        (Some(&pair.incumbent), None),
    ] {
        assert_eq!(
            rank_challenger(&pair.policy, &pair.context(), incumbent, challenger),
            RankingDecision::KeepIncumbent(RetentionReason::MissingEvidence)
        );
    }

    pair.challenger.upload.bytes = 0;
    pair.assert_keeps_incumbent(RetentionReason::InvalidEvidence);

    pair.challenger.upload = transfer(DEFAULT_UPLOAD_FLOOR_BPS);
    pair.challenger.upload.goodput_bps += 1;
    pair.assert_keeps_incumbent(RetentionReason::InvalidEvidence);

    pair.challenger.upload = transfer(DEFAULT_UPLOAD_FLOOR_BPS);
    pair.incumbent.idle.failures = pair.incumbent.idle.attempts;
    pair.assert_keeps_incumbent(RetentionReason::InvalidEvidence);

    pair.incumbent.idle.failures = 0;
    pair.challenger.download_loaded.attempts = 0;
    pair.assert_keeps_incumbent(RetentionReason::InvalidEvidence);

    pair.challenger.download_loaded.attempts = pair.incumbent.download_loaded.attempts - 1;
    pair.assert_keeps_incumbent(RetentionReason::IncomparableEvidence);
}
