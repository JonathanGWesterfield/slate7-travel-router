use std::net::SocketAddrV4;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchmarkPath {
    pub profile_id: String,
    pub peer_id: String,
    pub endpoint: SocketAddrV4,
    pub tunnel_ifname: String,
    pub slot_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchmarkScope {
    pub uplink_id: String,
    pub uplink_generation: u64,
    pub settings_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferMeasurement {
    pub bytes: u64,
    pub elapsed: Duration,
    pub goodput_bps: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencyMeasurement {
    pub tail: Duration,
    pub failures: u32,
    pub attempts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchmarkSample {
    pub path: BenchmarkPath,
    pub scope: BenchmarkScope,
    pub completed_at: Duration,
    pub download: TransferMeasurement,
    pub upload: TransferMeasurement,
    pub idle: LatencyMeasurement,
    pub upload_loaded: LatencyMeasurement,
    pub download_loaded: LatencyMeasurement,
}

impl TransferMeasurement {
    /// Decimal application bits per second, rounded down.
    pub fn from_bytes_elapsed(bytes: u64, elapsed: Duration) -> Option<Self> {
        let goodput_bps =
            u64::try_from((u128::from(bytes) * 8_000_000_000).checked_div(elapsed.as_nanos())?)
                .ok()
                .filter(|rate| *rate != 0)?;
        Some(Self {
            bytes,
            elapsed,
            goodput_bps,
        })
    }
}
