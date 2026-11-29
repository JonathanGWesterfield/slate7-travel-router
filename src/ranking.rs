//! Pure comparison of one incumbent and one standby challenger for VPN Auto.

use std::time::Duration;

use crate::benchmark_sample::{
    BenchmarkPath, BenchmarkSample, BenchmarkScope, LatencyMeasurement, TransferMeasurement,
};

pub const DEFAULT_DOWNLOAD_FLOOR_BPS: u64 = 30_000_000;
pub const DEFAULT_UPLOAD_FLOOR_BPS: u64 = 9_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RankingPolicy {
    pub download_floor_bps: u64,
    pub upload_floor_bps: u64,
    pub min_upload_latency_improvement: Duration,
    pub max_sample_age: Duration,
}

impl RankingPolicy {
    pub fn new(min_upload_latency_improvement: Duration, max_sample_age: Duration) -> Self {
        Self {
            download_floor_bps: DEFAULT_DOWNLOAD_FLOOR_BPS,
            upload_floor_bps: DEFAULT_UPLOAD_FLOOR_BPS,
            min_upload_latency_improvement,
            max_sample_age,
        }
    }
}

/// Current, independently verified comparison scope and live tunnel assignments.
pub struct RankingContext<'a> {
    pub scope: &'a BenchmarkScope,
    pub incumbent: &'a BenchmarkPath,
    pub challenger: &'a BenchmarkPath,
    /// Monotonic elapsed time measured from the same epoch as sample completion.
    pub now: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionReason {
    MissingEvidence,
    StaleEvidence,
    IncomparableEvidence,
    InvalidEvidence,
    BelowThroughputFloor,
    MoreProbeFailures,
    InsufficientLatencyImprovement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RankingDecision {
    KeepIncumbent(RetentionReason),
    PreferChallenger,
}

/// Evaluate a paired comparison. The caller must revalidate the live tunnel before promotion.
pub fn rank_challenger(
    policy: &RankingPolicy,
    context: &RankingContext<'_>,
    incumbent: Option<&BenchmarkSample>,
    challenger: Option<&BenchmarkSample>,
) -> RankingDecision {
    match compare(policy, context, incumbent, challenger) {
        Ok(()) => RankingDecision::PreferChallenger,
        Err(reason) => RankingDecision::KeepIncumbent(reason),
    }
}

fn compare(
    policy: &RankingPolicy,
    context: &RankingContext<'_>,
    incumbent: Option<&BenchmarkSample>,
    challenger: Option<&BenchmarkSample>,
) -> Result<(), RetentionReason> {
    let incumbent = incumbent.ok_or(RetentionReason::MissingEvidence)?;
    let challenger = challenger.ok_or(RetentionReason::MissingEvidence)?;
    if incumbent.path != *context.incumbent
        || challenger.path != *context.challenger
        || incumbent.path.profile_id == challenger.path.profile_id
        || incumbent.path.tunnel_ifname == challenger.path.tunnel_ifname
        || incumbent.scope != *context.scope
        || challenger.scope != *context.scope
    {
        return Err(RetentionReason::IncomparableEvidence);
    }

    let incumbent_latency = latency_phases(incumbent);
    let challenger_latency = latency_phases(challenger);
    for sample in [incumbent, challenger] {
        let age = context
            .now
            .checked_sub(sample.completed_at)
            .ok_or(RetentionReason::InvalidEvidence)?;
        if age > policy.max_sample_age {
            return Err(RetentionReason::StaleEvidence);
        }

        if ![sample.download, sample.upload]
            .into_iter()
            .all(|transfer| {
                TransferMeasurement::from_bytes_elapsed(transfer.bytes, transfer.elapsed)
                    == Some(transfer)
            })
            || !latency_phases(sample)
                .into_iter()
                .all(|phase| phase.failures < phase.attempts)
        {
            return Err(RetentionReason::InvalidEvidence);
        }
    }

    if incumbent_latency
        .into_iter()
        .zip(challenger_latency)
        .any(|(incumbent, challenger)| incumbent.attempts != challenger.attempts)
    {
        return Err(RetentionReason::IncomparableEvidence);
    }

    if challenger.download.goodput_bps < policy.download_floor_bps
        || challenger.upload.goodput_bps < policy.upload_floor_bps
    {
        return Err(RetentionReason::BelowThroughputFloor);
    }

    if failure_count(challenger_latency) > failure_count(incumbent_latency)
        || challenger.upload_loaded.failures > incumbent.upload_loaded.failures
    {
        return Err(RetentionReason::MoreProbeFailures);
    }

    let improvement = incumbent
        .upload_loaded
        .tail
        .checked_sub(challenger.upload_loaded.tail)
        .filter(|improvement| !improvement.is_zero());
    if improvement.is_none_or(|improvement| improvement < policy.min_upload_latency_improvement) {
        return Err(RetentionReason::InsufficientLatencyImprovement);
    }
    Ok(())
}

fn latency_phases(sample: &BenchmarkSample) -> [LatencyMeasurement; 3] {
    [sample.idle, sample.upload_loaded, sample.download_loaded]
}

fn failure_count(phases: [LatencyMeasurement; 3]) -> u64 {
    phases
        .into_iter()
        .map(|phase| u64::from(phase.failures))
        .sum()
}
