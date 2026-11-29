use super::*;

#[derive(Clone, Copy)]
enum Fault {
    Short,
    UnknownBytes,
    PathChanged,
    IncompleteProbes,
    ImplausibleRate,
    Cancelled,
}

#[derive(Default)]
struct FakeIo {
    fault: Option<Fault>,
    calls: Vec<(String, Direction, bool)>,
}

impl BenchmarkIo for FakeIo {
    fn verify_path(
        &mut self,
        _: &BenchmarkPath,
        _: &BenchmarkScope,
        _: &Target,
        _: Control<'_>,
    ) -> Result<(), MeasurementError> {
        if matches!(self.fault, Some(Fault::PathChanged)) && self.calls.len() == 1 {
            return Err(MeasurementError::UnverifiedPath);
        }
        Ok(())
    }

    fn idle_probes(
        &mut self,
        _: &BenchmarkPath,
        _: &Settings,
        _: Control<'_>,
    ) -> Result<Vec<Option<Duration>>, MeasurementError> {
        Ok(probe_observations())
    }

    fn transfer(
        &mut self,
        path: &BenchmarkPath,
        _: &Settings,
        request: TransferRequest,
        control: Control<'_>,
    ) -> TransferReport {
        self.calls.push((
            path.profile_id.clone(),
            request.direction,
            request.pace_bytes_per_sec.is_some(),
        ));
        let mut observed_bytes = Some(request.bytes);
        let mut result = Ok(TransferResult {
            elapsed: Duration::from_secs(1),
            probes: if request.pace_bytes_per_sec.is_some() {
                probe_observations()
            } else {
                Vec::new()
            },
        });
        match self.fault {
            Some(Fault::Short) => observed_bytes = Some(request.bytes / 2),
            Some(Fault::UnknownBytes) => {
                observed_bytes = None;
                result = Err(MeasurementError::TimedOut);
            }
            Some(Fault::IncompleteProbes) if request.pace_bytes_per_sec.is_some() => {
                result.as_mut().unwrap().probes.pop();
            }
            Some(Fault::ImplausibleRate) if request.pace_bytes_per_sec.is_some() => {
                result.as_mut().unwrap().elapsed = Duration::from_nanos(1);
            }
            Some(Fault::Cancelled) => control.cancelled.store(true, Ordering::Release),
            _ => {}
        }
        TransferReport {
            observed_bytes,
            result,
        }
    }
}

fn probe_observations() -> Vec<Option<Duration>> {
    vec![
        Some(Duration::from_millis(2)),
        None,
        Some(Duration::from_millis(14)),
    ]
}

struct Fixture {
    settings: Settings,
    scope: BenchmarkScope,
    incumbent: BenchmarkPath,
    challenger: BenchmarkPath,
    cancelled: AtomicBool,
    now: Instant,
}

impl Fixture {
    fn new() -> Self {
        let settings = Settings {
            target: Target {
                host: "benchmark.example.test".into(),
                address: "192.0.2.1:443".parse().unwrap(),
                version: "data-1".into(),
            },
            router_settings_id: "sqm-1".into(),
            download_bytes: 4_000_000,
            upload_bytes: 2_000_000,
            download_load_bytes: 2_000_000,
            upload_load_bytes: 1_000_000,
            download_load_bytes_per_sec: 2_000_000,
            upload_load_bytes_per_sec: 1_000_000,
            min_load_rate_percent: 90,
            minimum_goodput_duration: Duration::from_millis(500),
            transfer_timeout: Duration::from_secs(5),
            load_warmup: Duration::from_millis(100),
            probe_timeout: Duration::from_millis(90),
            probe_interval: Duration::from_millis(100),
            probe_attempts: 3,
            latency_percentile: 95,
        };
        Self {
            scope: settings.scope("wan0", 4),
            settings,
            incumbent: path("a", "wg0", "192.0.2.2:51820"),
            challenger: path("b", "wg1", "192.0.2.3:51820"),
            cancelled: AtomicBool::new(false),
            now: Instant::now(),
        }
    }

    fn measure(&self, io: FakeIo, challenger_first: bool) -> (Outcome, FakeIo) {
        let mut measurement = Benchmark::new(io, self.now);
        let result = measurement.measure(
            Round {
                settings: &self.settings,
                scope: &self.scope,
                incumbent: &self.incumbent,
                challenger: &self.challenger,
                challenger_first,
            },
            Control {
                deadline: self.now + Duration::from_secs(10),
                cancelled: &self.cancelled,
            },
        );
        (result, measurement.io)
    }
}

fn path(id: &str, ifname: &str, endpoint: &str) -> BenchmarkPath {
    BenchmarkPath {
        profile_id: id.into(),
        peer_id: format!("peer-{id}"),
        endpoint: endpoint.parse().unwrap(),
        tunnel_ifname: ifname.into(),
        slot_generation: 2,
    }
}

#[test]
fn pair_attribution_order_units_and_probe_failures() {
    let fixture = Fixture::new();
    let (outcome, fake) = fixture.measure(FakeIo::default(), true);
    let pair = outcome.pair.unwrap();
    assert_eq!(pair.incumbent.path, fixture.incumbent);
    assert_eq!(pair.challenger.path, fixture.challenger);
    assert_eq!(pair.incumbent.scope, fixture.scope);
    assert_eq!(pair.challenger.scope, fixture.scope);
    assert!(pair.incumbent.completed_at >= pair.challenger.completed_at);
    assert_eq!(pair.incumbent.download.goodput_bps, 32_000_000);
    assert_eq!(pair.incumbent.upload.goodput_bps, 16_000_000);
    for phase in [
        pair.incumbent.idle,
        pair.incumbent.upload_loaded,
        pair.incumbent.download_loaded,
    ] {
        assert_eq!(phase.tail, Duration::from_millis(14));
        assert_eq!((phase.failures, phase.attempts), (1, 3));
    }
    let sequence = [
        (Direction::Download, false),
        (Direction::Upload, false),
        (Direction::Upload, true),
        (Direction::Download, true),
    ];
    assert_eq!(
        fake.calls,
        ["b", "a"]
            .into_iter()
            .flat_map(|id| sequence.map(move |(direction, paced)| (id.into(), direction, paced)))
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        Some(outcome.traffic.observed_bytes),
        fixture.settings.payload_reservation()
    );
    assert_eq!(
        outcome.traffic.charged_bytes,
        outcome.traffic.observed_bytes
    );
}

#[test]
fn partial_and_unverified_transfers_are_discarded_and_charged() {
    for (fault, error, observed_bytes, charged_bytes, uncounted_transfers) in [
        (
            Fault::Short,
            MeasurementError::IncompleteTransfer,
            2_000_000,
            2_000_000,
            0,
        ),
        (
            Fault::UnknownBytes,
            MeasurementError::TimedOut,
            0,
            4_000_000,
            1,
        ),
        (
            Fault::PathChanged,
            MeasurementError::UnverifiedPath,
            4_000_000,
            4_000_000,
            0,
        ),
        (
            Fault::Cancelled,
            MeasurementError::Cancelled,
            4_000_000,
            4_000_000,
            0,
        ),
        (
            Fault::IncompleteProbes,
            MeasurementError::IncompleteLatency,
            7_000_000,
            7_000_000,
            0,
        ),
        (
            Fault::ImplausibleRate,
            MeasurementError::UnmatchedLoad,
            7_000_000,
            7_000_000,
            0,
        ),
    ] {
        let (outcome, _) = Fixture::new().measure(
            FakeIo {
                fault: Some(fault),
                ..FakeIo::default()
            },
            false,
        );
        assert_eq!(outcome.pair.unwrap_err(), error);
        assert_eq!(
            outcome.traffic,
            Traffic {
                observed_bytes,
                charged_bytes,
                uncounted_transfers
            }
        );
    }
}

#[test]
fn mismatched_settings_and_duplicate_slots_fail_before_transfers() {
    let mut fixture = Fixture::new();
    fixture.settings.target.version = "data-2".into();
    let (outcome, fake) = fixture.measure(FakeIo::default(), false);
    assert_eq!(outcome.pair.unwrap_err(), MeasurementError::InvalidRequest);
    assert!(fake.calls.is_empty());

    fixture.scope = fixture.settings.scope("wan0", 4);
    fixture.challenger.tunnel_ifname = fixture.incumbent.tunnel_ifname.clone();
    let (outcome, fake) = fixture.measure(FakeIo::default(), false);
    assert_eq!(outcome.pair.unwrap_err(), MeasurementError::InvalidRequest);
    assert!(fake.calls.is_empty());

    fixture.settings.target.version = "injected\r\nX-Field: header".into();
    assert_eq!(fixture.settings.payload_reservation(), None);
}

#[test]
fn integer_goodput_rejects_invalid_values_and_rounds_down() {
    let measured = TransferMeasurement::from_bytes_elapsed(1, Duration::from_secs(3)).unwrap();
    assert_eq!(measured.goodput_bps, 2);
    assert!(TransferMeasurement::from_bytes_elapsed(0, Duration::from_secs(3)).is_none());
    assert!(TransferMeasurement::from_bytes_elapsed(1, Duration::ZERO).is_none());
    assert!(TransferMeasurement::from_bytes_elapsed(u64::MAX, Duration::from_nanos(1)).is_none());
}
