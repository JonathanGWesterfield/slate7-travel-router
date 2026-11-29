//! Paired foreground measurements for one incumbent and one standby challenger.
//!
//! The controlled target serves HTTPS at a pinned IPv4 address with normal
//! certificate verification. Each request includes the configured
//! `X-Slate7-Benchmark-Version`; the target should reject unknown versions.
//!
//! - HEAD `/slate7-benchmark/probe` returns 204 with no body.
//! - GET `/slate7-benchmark/download` returns 206 and exactly the requested
//!   zero-based byte range with a known content length and no compression.
//! - PUT `/slate7-benchmark/upload` accepts a fixed-length synthetic body and
//!   returns 204 only after reading the complete body. Response latency should
//!   be small and consistent.
//!
//! Target and pace calibration are separate from measurement. The target
//! serves the bulk paths without endpoint-side pacing. The worker requests
//! the fixed application-layer pace for loaded samples.

mod curl;

pub use curl::SlateBenchmarkIo;

use crate::benchmark_sample::{
    BenchmarkPath, BenchmarkSample, BenchmarkScope, LatencyMeasurement, TransferMeasurement,
};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// An HTTPS DNS name, without a scheme or path.
    pub host: String,
    /// Pin the address without consulting the LAN or router resolver.
    pub address: SocketAddrV4,
    /// Identifies the configured synthetic endpoint and data version.
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub target: Target,
    /// Change this when the router's benchmark conditions change, e.g. SQM settings.
    pub router_settings_id: String,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub download_load_bytes: u64,
    pub upload_load_bytes: u64,
    pub download_load_bytes_per_sec: u64,
    pub upload_load_bytes_per_sec: u64,
    /// Reject load runs below this percentage of the configured pace.
    pub min_load_rate_percent: u8,
    pub minimum_goodput_duration: Duration,
    pub transfer_timeout: Duration,
    pub load_warmup: Duration,
    pub probe_timeout: Duration,
    pub probe_interval: Duration,
    pub probe_attempts: u32,
    /// Nearest-rank percentile over successful probes.
    pub latency_percentile: u8,
}

const MAX_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TRANSFER_TIME: Duration = Duration::from_secs(120);

impl Settings {
    pub fn scope(&self, uplink_id: impl Into<String>, uplink_generation: u64) -> BenchmarkScope {
        BenchmarkScope {
            uplink_id: uplink_id.into(),
            uplink_generation,
            // Comparison is scoped to this process and this version of the settings schema.
            settings_id: format!("slate7-benchmark-v1:{self:?}"),
        }
    }

    /// Maximum application payload for one pair, including both loaded phases.
    pub fn payload_reservation(&self) -> Option<u64> {
        self.valid().then(|| {
            2 * (self.download_bytes
                + self.upload_bytes
                + self.download_load_bytes
                + self.upload_load_bytes)
        })
    }

    fn valid(&self) -> bool {
        let host = &self.target.host;
        !host.is_empty()
            && host.parse::<Ipv4Addr>().is_err()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && self.target.address.port() != 0
            && !self.target.address.ip().is_unspecified()
            && !self.target.address.ip().is_multicast()
            && !self.target.address.ip().is_broadcast()
            && !self.target.version.is_empty()
            && self.target.version.len() <= 128
            && self
                .target
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            && !self.router_settings_id.is_empty()
            && self.router_settings_id.len() <= 128
            && [
                self.download_bytes,
                self.upload_bytes,
                self.download_load_bytes,
                self.upload_load_bytes,
                self.download_load_bytes_per_sec,
                self.upload_load_bytes_per_sec,
            ]
            .into_iter()
            .all(|value| (1..=MAX_PAYLOAD_BYTES).contains(&value))
            && (1..=100).contains(&self.min_load_rate_percent)
            && (1..=100).contains(&self.latency_percentile)
            && (1..=128).contains(&self.probe_attempts)
            && !self.transfer_timeout.is_zero()
            && self.transfer_timeout <= MAX_TRANSFER_TIME
            && !self.minimum_goodput_duration.is_zero()
            && self.minimum_goodput_duration < self.transfer_timeout
            && !self.probe_timeout.is_zero()
            && self.probe_timeout <= self.probe_interval
            && self.probe_interval <= self.transfer_timeout
            && !self.load_warmup.is_zero()
            && self.load_warmup < self.transfer_timeout
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Download,
    Upload,
}

#[derive(Clone, Copy, Debug)]
pub struct TransferRequest {
    pub direction: Direction,
    pub bytes: u64,
    pub pace_bytes_per_sec: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct Control<'a> {
    pub deadline: Instant,
    pub cancelled: &'a AtomicBool,
}

impl Control<'_> {
    pub fn check(self) -> Result<(), MeasurementError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(MeasurementError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(MeasurementError::TimedOut);
        }
        Ok(())
    }

    fn with_timeout(self, timeout: Duration) -> Self {
        Self {
            deadline: self.deadline.min(Instant::now() + timeout),
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasurementError {
    InvalidRequest,
    UnverifiedPath,
    TargetFailure,
    IncompleteTransfer,
    IncompleteLatency,
    UnmatchedLoad,
    TimedOut,
    Cancelled,
}

#[derive(Debug)]
pub struct TransferReport {
    /// Bytes actually observed, even if the transfer did not complete. When
    /// unavailable, the caller charges the requested maximum.
    pub observed_bytes: Option<u64>,
    pub result: Result<TransferResult, MeasurementError>,
}

#[derive(Debug)]
pub struct TransferResult {
    pub elapsed: Duration,
    /// One entry per scheduled probe made entirely during a paced transfer.
    /// None denotes a probe that ran but failed.
    pub probes: Vec<Option<Duration>>,
}

/// Measurement I/O keeps path verification and the synthetic target protocol
/// out of the ranking and scheduling policy.
pub trait BenchmarkIo {
    fn verify_path(
        &mut self,
        path: &BenchmarkPath,
        scope: &BenchmarkScope,
        target: &Target,
        control: Control<'_>,
    ) -> Result<(), MeasurementError>;

    fn idle_probes(
        &mut self,
        path: &BenchmarkPath,
        settings: &Settings,
        control: Control<'_>,
    ) -> Result<Vec<Option<Duration>>, MeasurementError>;

    fn transfer(
        &mut self,
        path: &BenchmarkPath,
        settings: &Settings,
        request: TransferRequest,
        control: Control<'_>,
    ) -> TransferReport;
}

pub struct Round<'a> {
    pub settings: &'a Settings,
    pub scope: &'a BenchmarkScope,
    pub incumbent: &'a BenchmarkPath,
    pub challenger: &'a BenchmarkPath,
    pub challenger_first: bool,
}

#[derive(Debug)]
pub struct Pair {
    pub incumbent: BenchmarkSample,
    pub challenger: BenchmarkSample,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub observed_bytes: u64,
    /// Actual application payload plus the reservation for transfers whose
    /// byte count is unavailable.
    pub charged_bytes: u64,
    pub uncounted_transfers: u32,
}

#[derive(Debug)]
pub struct Outcome {
    pub pair: Result<Pair, MeasurementError>,
    pub traffic: Traffic,
}

/// Reuse a single instance on the worker. Every request borrows it exclusively
/// until all benchmark I/O has completed and its helpers have been reaped.
pub struct Benchmark<I> {
    io: I,
    epoch: Instant,
}

impl<I: BenchmarkIo> Benchmark<I> {
    pub fn new(io: I, epoch: Instant) -> Self {
        Self { io, epoch }
    }

    pub fn measure(&mut self, round: Round<'_>, control: Control<'_>) -> Outcome {
        let mut traffic = Traffic::default();
        let pair = self.pair(round, control, &mut traffic);
        Outcome { pair, traffic }
    }

    fn pair(
        &mut self,
        round: Round<'_>,
        control: Control<'_>,
        traffic: &mut Traffic,
    ) -> Result<Pair, MeasurementError> {
        let settings = round.settings;
        let scope = round.scope;
        let incumbent = round.incumbent;
        let challenger = round.challenger;
        if !settings.valid()
            || scope != &settings.scope(&scope.uplink_id, scope.uplink_generation)
            || !valid_interface(&scope.uplink_id)
            || ![incumbent, challenger].into_iter().all(|path| {
                valid_interface(&path.tunnel_ifname)
                    && path.tunnel_ifname != scope.uplink_id
                    && !path.profile_id.is_empty()
                    && !path.peer_id.is_empty()
                    && path.endpoint.port() != 0
                    && !path.endpoint.ip().is_unspecified()
            })
            || incumbent.profile_id == challenger.profile_id
            || incumbent.peer_id == challenger.peer_id
            || incumbent.tunnel_ifname == challenger.tunnel_ifname
        {
            return Err(MeasurementError::InvalidRequest);
        }

        let (first, second) = if round.challenger_first {
            (challenger, incumbent)
        } else {
            (incumbent, challenger)
        };
        self.verify(incumbent, &round, control)?;
        self.verify(challenger, &round, control)?;
        let first = self.sample(first, &round, control, traffic)?;
        let second = self.sample(second, &round, control, traffic)?;
        self.verify(incumbent, &round, control)?;
        self.verify(challenger, &round, control)?;

        let (incumbent, challenger) = if round.challenger_first {
            (second, first)
        } else {
            (first, second)
        };
        Ok(Pair {
            incumbent,
            challenger,
        })
    }

    fn verify(
        &mut self,
        path: &BenchmarkPath,
        round: &Round<'_>,
        control: Control<'_>,
    ) -> Result<(), MeasurementError> {
        control.check()?;
        self.io
            .verify_path(path, round.scope, &round.settings.target, control)?;
        control.check()
    }

    fn sample(
        &mut self,
        path: &BenchmarkPath,
        round: &Round<'_>,
        control: Control<'_>,
        traffic: &mut Traffic,
    ) -> Result<BenchmarkSample, MeasurementError> {
        let settings = round.settings;
        self.verify(path, round, control)?;
        let idle = latency(self.io.idle_probes(path, settings, control)?, settings)?;
        let (download, _) =
            self.transfer(path, round, Direction::Download, None, control, traffic)?;
        let (upload, _) = self.transfer(path, round, Direction::Upload, None, control, traffic)?;
        let (_, upload_probes) = self.transfer(
            path,
            round,
            Direction::Upload,
            Some(settings.upload_load_bytes_per_sec),
            control,
            traffic,
        )?;
        let upload_loaded = latency(upload_probes, settings)?;
        let (_, download_probes) = self.transfer(
            path,
            round,
            Direction::Download,
            Some(settings.download_load_bytes_per_sec),
            control,
            traffic,
        )?;
        let download_loaded = latency(download_probes, settings)?;
        self.verify(path, round, control)?;
        Ok(BenchmarkSample {
            path: path.clone(),
            scope: round.scope.clone(),
            completed_at: self.epoch.elapsed(),
            download,
            upload,
            idle,
            upload_loaded,
            download_loaded,
        })
    }

    fn transfer(
        &mut self,
        path: &BenchmarkPath,
        round: &Round<'_>,
        direction: Direction,
        pace_bytes_per_sec: Option<u64>,
        control: Control<'_>,
        traffic: &mut Traffic,
    ) -> Result<(TransferMeasurement, Vec<Option<Duration>>), MeasurementError> {
        let settings = round.settings;
        let bytes = match (direction, pace_bytes_per_sec.is_some()) {
            (Direction::Download, false) => settings.download_bytes,
            (Direction::Upload, false) => settings.upload_bytes,
            (Direction::Download, true) => settings.download_load_bytes,
            (Direction::Upload, true) => settings.upload_load_bytes,
        };
        self.verify(path, round, control)?;
        let control = control.with_timeout(settings.transfer_timeout);
        let report = self.io.transfer(
            path,
            settings,
            TransferRequest {
                direction,
                bytes,
                pace_bytes_per_sec,
            },
            control,
        );
        match report.observed_bytes {
            Some(measured) => {
                traffic.observed_bytes = traffic.observed_bytes.saturating_add(measured);
                traffic.charged_bytes = traffic.charged_bytes.saturating_add(measured);
            }
            None => {
                traffic.uncounted_transfers += 1;
                traffic.charged_bytes = traffic.charged_bytes.saturating_add(bytes);
            }
        }
        control.check()?;
        let result = report.result?;
        if report.observed_bytes != Some(bytes) {
            return Err(MeasurementError::IncompleteTransfer);
        }
        if result.elapsed > settings.transfer_timeout {
            return Err(MeasurementError::IncompleteTransfer);
        }
        let measurement = TransferMeasurement::from_bytes_elapsed(bytes, result.elapsed)
            .ok_or(MeasurementError::IncompleteTransfer)?;
        if let Some(pace) = pace_bytes_per_sec {
            let bps = u128::from(measurement.goodput_bps);
            let pace = u128::from(pace);
            // Reject a path that can't sustain the matched load. Allow a small
            // excess from timing and the curl rate limiter's initial burst.
            if bps * 100 < pace * 8 * u128::from(settings.min_load_rate_percent) || bps > pace * 9 {
                return Err(MeasurementError::UnmatchedLoad);
            }
        } else if result.elapsed < settings.minimum_goodput_duration {
            return Err(MeasurementError::IncompleteTransfer);
        }
        Ok((measurement, result.probes))
    }
}

fn latency(
    probes: Vec<Option<Duration>>,
    settings: &Settings,
) -> Result<LatencyMeasurement, MeasurementError> {
    if probes.len() != settings.probe_attempts as usize {
        return Err(MeasurementError::IncompleteLatency);
    }
    let mut successes: Vec<_> = probes.into_iter().flatten().collect();
    if successes.is_empty()
        || successes
            .iter()
            .any(|elapsed| elapsed.is_zero() || *elapsed > settings.probe_timeout)
    {
        return Err(MeasurementError::IncompleteLatency);
    }
    successes.sort_unstable();
    let rank = (successes.len() * usize::from(settings.latency_percentile)).div_ceil(100);
    Ok(LatencyMeasurement {
        tail: successes[rank - 1],
        failures: settings.probe_attempts - successes.len() as u32,
        attempts: settings.probe_attempts,
    })
}

fn valid_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

#[cfg(test)]
mod tests;
