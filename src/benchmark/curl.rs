use super::{
    BenchmarkIo, Control, Direction, MeasurementError, Settings, Target, TransferReport,
    TransferRequest, TransferResult,
};
use crate::benchmark_sample::{BenchmarkPath, BenchmarkScope};
use crate::child_process::{exited_without_reaping, stop_group_and_reap};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const CURL_POLL: Duration = Duration::from_millis(5);
const SMALL_OUTPUT: usize = 4096;
const WRITE_OUT: &str = "%{stderr}%{response_code} %{size_download} %{size_upload} %{time_total} %{time_pretransfer} %{time_starttransfer} %{remote_ip}\n";

/// The callback must compare current slot/uplink generations and reject
/// material competing LAN traffic. Kernel readback also checks both routes.
pub struct SlateBenchmarkIo<F> {
    still_current: F,
    uplink: Option<(String, u64, TransportRoute)>,
}

impl<F> SlateBenchmarkIo<F> {
    pub fn new(still_current: F) -> Self {
        Self {
            still_current,
            uplink: None,
        }
    }
}

impl<F> BenchmarkIo for SlateBenchmarkIo<F>
where
    F: FnMut(&BenchmarkPath, &BenchmarkScope) -> bool,
{
    fn verify_path(
        &mut self,
        path: &BenchmarkPath,
        scope: &BenchmarkScope,
        target: &Target,
        control: Control<'_>,
    ) -> Result<(), MeasurementError> {
        if !(self.still_current)(path, scope) {
            return Err(MeasurementError::UnverifiedPath);
        }
        let interface = path.tunnel_ifname.as_str();
        let endpoints = readback("wg", &["show", interface, "endpoints"], control)?;
        let mut fields = endpoints.split_whitespace();
        if fields.next() != Some(path.peer_id.as_str())
            || fields
                .next()
                .and_then(|value| value.parse::<SocketAddrV4>().ok())
                != Some(path.endpoint)
            || fields.next().is_some()
        {
            return Err(MeasurementError::UnverifiedPath);
        }

        let mark = readback("wg", &["show", interface, "fwmark"], control)?;
        let endpoint = path.endpoint.ip().to_string();
        let mut route = vec!["-4", "route", "get", endpoint.as_str()];
        if mark.trim() != "off" {
            let mark = mark.trim();
            if !mark
                .strip_prefix("0x")
                .is_some_and(|hex| u32::from_str_radix(hex, 16).is_ok())
            {
                return Err(MeasurementError::UnverifiedPath);
            }
            route.extend(["mark", mark]);
        }
        let physical = readback("ip", &route, control)?;
        let address = target.address.ip().to_string();
        let tunnel = readback(
            "ip",
            &["-4", "route", "get", &address, "oif", interface],
            control,
        )?;
        let transport = TransportRoute::parse(&physical, &endpoint, &scope.uplink_id)
            .ok_or(MeasurementError::UnverifiedPath)?;
        if route_fields(&tunnel, &address, interface).is_none()
            || !(self.still_current)(path, scope)
        {
            return Err(MeasurementError::UnverifiedPath);
        }
        if let Some((device, generation, expected)) = &self.uplink
            && device == &scope.uplink_id
            && *generation == scope.uplink_generation
        {
            if expected != &transport {
                return Err(MeasurementError::UnverifiedPath);
            }
        } else {
            self.uplink = Some((scope.uplink_id.clone(), scope.uplink_generation, transport));
        }
        Ok(())
    }

    fn idle_probes(
        &mut self,
        path: &BenchmarkPath,
        settings: &Settings,
        control: Control<'_>,
    ) -> Result<Vec<Option<Duration>>, MeasurementError> {
        probes(path, settings, control, Instant::now(), None)
    }

    fn transfer(
        &mut self,
        path: &BenchmarkPath,
        settings: &Settings,
        request: TransferRequest,
        control: Control<'_>,
    ) -> TransferReport {
        if request.pace_bytes_per_sec.is_none() {
            return bulk(path, settings, request, control, None);
        }
        let payload = Mutex::new(Payload::default());
        thread::scope(|scope| {
            let start = Instant::now();
            let worker = scope.spawn(|| bulk(path, settings, request, control, Some(&payload)));
            let observations = probes(
                path,
                settings,
                control,
                start + settings.load_warmup,
                Some(&payload),
            );
            let mut report = worker.join().expect("bounded bulk worker completed");
            if let Ok(nonempty) = &mut report.result {
                match observations {
                    Ok(observations) => nonempty.probes = observations,
                    Err(error) => report.result = Err(error),
                }
            }
            report
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TransportRoute {
    gateway: Option<Ipv4Addr>,
    source: Ipv4Addr,
}

impl TransportRoute {
    fn parse(output: &str, address: &str, device: &str) -> Option<Self> {
        let fields = route_fields(output, address, device)?;
        let values = |name| {
            fields
                .windows(2)
                .filter(move |pair| pair[0] == name)
                .map(|pair| pair[1])
        };
        let mut source = values("src");
        let mut gateway = values("via");
        let route = Self {
            source: source.next()?.parse().ok()?,
            gateway: match gateway.next() {
                Some(address) => Some(address.parse().ok()?),
                None => None,
            },
        };
        (source.next().is_none() && gateway.next().is_none()).then_some(route)
    }
}

fn route_fields<'a>(output: &'a str, address: &str, device: &str) -> Option<Vec<&'a str>> {
    let fields: Vec<_> = output.lines().next()?.split_whitespace().collect();
    (fields.first() == Some(&address)
        && fields
            .windows(2)
            .filter(|pair| pair[0] == "dev")
            .map(|pair| pair[1])
            .eq([device]))
    .then_some(fields)
}

fn readback(
    program: &str,
    args: &[&str],
    control: Control<'_>,
) -> Result<String, MeasurementError> {
    let output = execute(
        program,
        args,
        0,
        OutputLimit {
            stdout: SMALL_OUTPUT as u64,
            capture_stdout: true,
        },
        control.with_timeout(LOOKUP_TIMEOUT),
        None,
    );
    output.result.map_err(|error| match error {
        MeasurementError::TimedOut | MeasurementError::Cancelled => error,
        _ => MeasurementError::UnverifiedPath,
    })?;
    String::from_utf8(output.stdout.contents).map_err(|_| MeasurementError::UnverifiedPath)
}

fn probes(
    path: &BenchmarkPath,
    settings: &Settings,
    control: Control<'_>,
    first: Instant,
    payload: Option<&Mutex<Payload>>,
) -> Result<Vec<Option<Duration>>, MeasurementError> {
    let mut probes = Vec::with_capacity(settings.probe_attempts as usize);
    for n in 0..settings.probe_attempts {
        let scheduled_at = first + settings.probe_interval * n;
        while let Some(wait) = scheduled_at.checked_duration_since(Instant::now()) {
            control.check()?;
            if payload.is_some_and(|progress| progress.lock().unwrap().finished.is_some()) {
                return Err(MeasurementError::UnmatchedLoad);
            }
            thread::sleep(wait.min(CURL_POLL));
        }
        control.check()?;
        let started = Instant::now();
        if started >= scheduled_at + settings.probe_interval {
            return Err(MeasurementError::IncompleteLatency);
        }
        let deadline = Control {
            deadline: control.deadline.min(scheduled_at + settings.probe_timeout),
            ..control
        };
        let observed = probe(path, &settings.target, deadline);
        let ended = Instant::now();
        if let Some(payload) = payload {
            let payload = payload.lock().unwrap();
            if payload.started.is_none_or(|began| began >= started)
                || payload.finished.is_some_and(|finished| finished <= ended)
            {
                return Err(MeasurementError::UnmatchedLoad);
            }
        }
        probes.push(observed);
    }
    control.check()?;
    Ok(probes)
}

fn probe(path: &BenchmarkPath, target: &Target, control: Control<'_>) -> Option<Duration> {
    let mut args = curl_args(path, target, control);
    args.extend(["--head".into(), "--output".into(), "/dev/null".into()]);
    args.push(url(target, "probe"));
    let output = curl(args, 0, 0, control, None);
    output.result.ok()?;
    let metrics = Metrics::parse(&output.stderr.contents)?;
    (metrics.http_status == 204
        && metrics.remote == Some(*target.address.ip())
        && metrics.download == 0
        && metrics.upload == 0)
        .then_some(metrics.elapsed)
}

fn bulk(
    path: &BenchmarkPath,
    settings: &Settings,
    request: TransferRequest,
    control: Control<'_>,
    payload: Option<&Mutex<Payload>>,
) -> TransferReport {
    let mut args = curl_args(path, &settings.target, control);
    if let Some(pace) = request.pace_bytes_per_sec {
        args.extend(["--limit-rate".into(), pace.to_string()]);
    }
    let (stdin, stdout, expected_status, resource) = match request.direction {
        Direction::Download => {
            args.extend([
                "--range".into(),
                format!("0-{}", request.bytes - 1),
                "--max-filesize".into(),
                request.bytes.to_string(),
            ]);
            (0, request.bytes, 206, "download")
        }
        Direction::Upload => {
            args.extend([
                "--upload-file".into(),
                "-".into(),
                "--header".into(),
                format!("Content-Length: {}", request.bytes),
                "--header".into(),
                "Transfer-Encoding:".into(),
                "--header".into(),
                "Expect:".into(),
                "--max-filesize".into(),
                "1".into(),
            ]);
            (request.bytes, 0, 204, "upload")
        }
    };
    args.push(url(&settings.target, resource));
    let output = curl(args, stdin, stdout, control, payload);
    let metrics = Metrics::parse(&output.stderr.contents);
    let observed_bytes = match request.direction {
        Direction::Download => Some(metrics.as_ref().map_or(output.stdout.count, |metrics| {
            output.stdout.count.max(metrics.download)
        })),
        Direction::Upload => metrics.as_ref().map(|metrics| metrics.upload),
    };
    let result = output.result.and_then(|()| {
        let metrics = metrics.ok_or(MeasurementError::TargetFailure)?;
        if metrics.http_status != expected_status
            || metrics.remote != Some(*settings.target.address.ip())
            || metrics.download != stdout
            || metrics.upload != stdin
        {
            return Err(MeasurementError::IncompleteTransfer);
        }
        let started = if matches!(request.direction, Direction::Upload) {
            metrics.pretransfer
        } else {
            metrics.first_response
        };
        if payload.is_some() && started >= settings.load_warmup {
            return Err(MeasurementError::UnmatchedLoad);
        }
        let elapsed = metrics
            .elapsed
            .checked_sub(started)
            .ok_or(MeasurementError::IncompleteTransfer)?;
        Ok(TransferResult {
            elapsed,
            probes: Vec::new(),
        })
    });
    TransferReport {
        observed_bytes,
        result,
    }
}

fn curl_args(path: &BenchmarkPath, target: &Target, control: Control<'_>) -> Vec<String> {
    let remaining = control
        .deadline
        .saturating_duration_since(Instant::now())
        // Allow curl to emit size counters when its own deadline fires.
        .saturating_sub(CURL_POLL * 4);
    let port = target.address.port();
    vec![
        "-q".into(),
        "--silent".into(),
        "--globoff".into(),
        "--ipv4".into(),
        "--http1.1".into(),
        "--proto".into(),
        "=https".into(),
        "--noproxy".into(),
        "*".into(),
        "--interface".into(),
        format!("if!{}", path.tunnel_ifname),
        "--resolve".into(),
        format!("{}:{port}:{}", target.host, target.address.ip()),
        "--max-time".into(),
        format!("{:.3}", remaining.as_secs_f64().max(0.001)),
        "--write-out".into(),
        WRITE_OUT.into(),
        "--header".into(),
        format!("X-Slate7-Benchmark-Version: {}", target.version),
    ]
}

fn url(target: &Target, resource: &str) -> String {
    format!(
        "https://{}:{}/slate7-benchmark/{resource}",
        target.host,
        target.address.port()
    )
}

fn curl(
    args: Vec<String>,
    input: u64,
    output: u64,
    control: Control<'_>,
    payload: Option<&Mutex<Payload>>,
) -> ProcessOutput {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    execute(
        "curl",
        &args,
        input,
        OutputLimit {
            stdout: output,
            capture_stdout: false,
        },
        control,
        payload,
    )
}

struct Metrics {
    http_status: u16,
    download: u64,
    upload: u64,
    elapsed: Duration,
    pretransfer: Duration,
    first_response: Duration,
    remote: Option<Ipv4Addr>,
}

impl Metrics {
    fn parse(output: &[u8]) -> Option<Self> {
        let mut fields = std::str::from_utf8(output).ok()?.split_ascii_whitespace();
        let metrics = Self {
            http_status: fields.next()?.parse().ok()?,
            download: fields.next()?.parse().ok()?,
            upload: fields.next()?.parse().ok()?,
            elapsed: seconds(fields.next()?)?,
            pretransfer: seconds(fields.next()?)?,
            first_response: seconds(fields.next()?)?,
            remote: fields.next().and_then(|ip| ip.parse().ok()),
        };
        fields.next().is_none().then_some(metrics)
    }
}

fn seconds(value: &str) -> Option<Duration> {
    let (seconds, fraction) = value.split_once('.')?;
    if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Duration::new(
        seconds.parse().ok()?,
        fraction.parse::<u32>().ok()? * 10_u32.pow(9 - fraction.len() as u32),
    ))
}

#[derive(Default)]
struct Payload {
    started: Option<Instant>,
    finished: Option<Instant>,
}

impl Payload {
    fn record(progress: Option<&Mutex<Self>>, bytes: u64, expected: u64) {
        if let Some(progress) = progress {
            let mut progress = progress.lock().unwrap();
            let now = Instant::now();
            progress.started.get_or_insert(now);
            if bytes >= expected {
                progress.finished.get_or_insert(now);
            }
        }
    }

    fn finish(progress: Option<&Mutex<Self>>) {
        if let Some(progress) = progress {
            progress
                .lock()
                .unwrap()
                .finished
                .get_or_insert(Instant::now());
        }
    }
}

struct OutputLimit {
    stdout: u64,
    capture_stdout: bool,
}

#[derive(Default)]
struct Drained {
    contents: Vec<u8>,
    count: u64,
    complete: bool,
}

struct ProcessOutput {
    result: Result<(), MeasurementError>,
    stdout: Drained,
    stderr: Drained,
}

fn execute(
    program: &str,
    args: &[&str],
    input_bytes: u64,
    limits: OutputLimit,
    control: Control<'_>,
    payload: Option<&Mutex<Payload>>,
) -> ProcessOutput {
    let failed = |result| ProcessOutput {
        result,
        stdout: Drained::default(),
        stderr: Drained::default(),
    };
    if let Err(error) = control.check() {
        return failed(Err(error));
    }
    let child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .process_group(0)
        .stdin(if input_bytes == 0 {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        return failed(Err(MeasurementError::TargetFailure));
    };
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let stdin = child.stdin.take();
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let download_payload = (input_bytes == 0).then_some(payload).flatten();
            drain(
                stdout,
                limits.stdout,
                limits.capture_stdout,
                download_payload,
            )
        });
        let diagnostics = scope.spawn(move || drain(stderr, SMALL_OUTPUT as u64, true, None));
        let writer = stdin.map(|stdin| scope.spawn(move || feed(stdin, input_bytes, payload)));
        let completion = loop {
            if let Err(error) = control.check() {
                break Err(error);
            }
            match exited_without_reaping(child.id()) {
                Ok(true) => break Ok(()),
                Ok(false) => thread::sleep(CURL_POLL),
                Err(_) => break Err(MeasurementError::TargetFailure),
            }
        };
        Payload::finish(payload);
        let completion = completion.and_then(|()| {
            // Keep the leader waitable while draining. Otherwise a recycled
            // PID could identify a different group at the job deadline.
            while !(reader.is_finished()
                && diagnostics.is_finished()
                && writer.as_ref().is_none_or(|writer| writer.is_finished()))
            {
                control.check()?;
                thread::sleep(CURL_POLL);
            }
            control.check()
        });
        let status = stop_group_and_reap(&mut child).map_err(|_| MeasurementError::TargetFailure);
        let result = completion
            .and(status)
            .and_then(|status| match status.code() {
                Some(0) => Ok(()),
                Some(28) if program == "curl" => Err(MeasurementError::TimedOut),
                _ => Err(MeasurementError::TargetFailure),
            });
        let stdout = reader.join().expect("stdout reader completed");
        let stderr = diagnostics.join().expect("stderr reader completed");
        let written = writer.is_none_or(|writer| writer.join().expect("upload writer completed"));
        let result = result.and(if !stdout.complete || !stderr.complete || !written {
            Err(MeasurementError::IncompleteTransfer)
        } else {
            Ok(())
        });
        ProcessOutput {
            result,
            stdout,
            stderr,
        }
    })
}

fn drain(reader: impl Read, cap: u64, retain: bool, payload: Option<&Mutex<Payload>>) -> Drained {
    let mut reader = reader.take(cap + 1);
    let mut drained = Drained::default();
    let mut scratch = [0; 16 * 1024];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => {
                drained.complete = drained.count <= cap;
                return drained;
            }
            Ok(count) => {
                drained.count += count as u64;
                Payload::record(payload, drained.count, cap);
                if drained.count > cap {
                    return drained;
                }
                if retain {
                    drained.contents.extend_from_slice(&scratch[..count]);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return drained,
        }
    }
}

fn feed(mut stdin: impl Write, bytes: u64, payload: Option<&Mutex<Payload>>) -> bool {
    let mut written = 0;
    let data = [0; 16 * 1024];
    while written < bytes {
        let count = (bytes - written).min(data.len() as u64) as usize;
        if stdin.write_all(&data[..count]).is_err() {
            return false;
        }
        written += count as u64;
        Payload::record(payload, written, bytes);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parses_controlled_target_metrics_without_float_rounding() {
        let metrics = Metrics::parse(b"206 300 0 2.123456 0.012345 0.123456 192.0.2.1\n").unwrap();
        assert_eq!(metrics.http_status, 206);
        assert_eq!((metrics.download, metrics.upload), (300, 0));
        assert_eq!(metrics.elapsed, Duration::from_micros(2_123_456));
        assert_eq!(metrics.pretransfer, Duration::from_micros(12_345));
        assert_eq!(metrics.first_response, Duration::from_micros(123_456));
        assert_eq!(metrics.remote, Some(Ipv4Addr::new(192, 0, 2, 1)));
        let partial = Metrics::parse(b"000 0 300 2.123456 0.012345 0.000000 \n").unwrap();
        assert_eq!(partial.upload, 300);
        assert_eq!(partial.remote, None);
        assert!(Metrics::parse(b"206 300 0 not-a-time 0.012345 0.123456 192.0.2.1\n").is_none());
    }

    #[test]
    fn verifies_the_bound_output_route_and_material_uplink_changes() {
        let route = "192.0.2.2 via 192.0.2.254 dev wan0 src 192.0.2.100 uid 0\n    cache";
        let initial = TransportRoute::parse(route, "192.0.2.2", "wan0").unwrap();
        assert!(TransportRoute::parse(route, "192.0.2.2", "wan1").is_none());
        assert_ne!(
            initial,
            TransportRoute::parse(
                &route.replace("192.0.2.254", "192.0.2.253"),
                "192.0.2.2",
                "wan0"
            )
            .unwrap(),
        );
        assert_ne!(
            initial,
            TransportRoute::parse(
                &route.replace("192.0.2.100", "192.0.2.101"),
                "192.0.2.2",
                "wan0"
            )
            .unwrap(),
        );
        assert!(
            route_fields("192.0.2.1 dev wg1 src 192.0.2.10 uid 0", "192.0.2.1", "wg1").is_some()
        );
        assert!(route_fields("unreachable 192.0.2.1 dev wg1", "192.0.2.1", "wg1").is_none());
        assert!(route_fields("192.0.2.1 dev wg1 dev wan0", "192.0.2.1", "wg1").is_none());
    }

    #[test]
    fn bulk_command_does_not_inherit_curl_defaults_or_resolver_selection() {
        let path = BenchmarkPath {
            profile_id: "a".into(),
            peer_id: "peer-a".into(),
            endpoint: "192.0.2.2:51820".parse().unwrap(),
            tunnel_ifname: "wg1".into(),
            slot_generation: 1,
        };
        let target = Target {
            host: "benchmark.example.test".into(),
            address: "192.0.2.1:8443".parse().unwrap(),
            version: "test-v1".into(),
        };
        let cancelled = AtomicBool::new(false);
        let args = curl_args(
            &path,
            &target,
            Control {
                deadline: Instant::now() + Duration::from_secs(1),
                cancelled: &cancelled,
            },
        );
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert!(
            args.windows(2)
                .any(|args| args == ["--interface", "if!wg1"])
        );
        assert!(
            args.windows(2)
                .any(|args| args == ["--resolve", "benchmark.example.test:8443:192.0.2.1"])
        );
        assert!(args.windows(2).any(|args| args == ["--noproxy", "*"]));
        assert!(args.windows(2).any(|args| args == ["--proto", "=https"]));
        assert!(!args.contains(&"--location".into()) && !args.contains(&"--insecure".into()));
    }

    #[test]
    fn command_diagnostics_and_payload_are_bounded() {
        let cancelled = AtomicBool::new(false);
        let control = Control {
            deadline: Instant::now() + Duration::from_secs(2),
            cancelled: &cancelled,
        };
        let limits = OutputLimit {
            stdout: 3,
            capture_stdout: true,
        };
        let output = execute("/bin/sh", &["-c", "printf abcd"], 0, limits, control, None);
        assert_eq!(output.result, Err(MeasurementError::IncompleteTransfer));
        assert_eq!(output.stdout.count, 4);
        assert!(output.stdout.contents.len() <= 3);
    }

    #[test]
    fn parent_exit_with_inherited_pipes_cannot_hold_the_worker() {
        let cancelled = AtomicBool::new(false);
        let start = Instant::now();
        let control = Control {
            deadline: start + Duration::from_millis(400),
            cancelled: &cancelled,
        };
        let limits = OutputLimit {
            stdout: 16,
            capture_stdout: true,
        };
        let output = execute(
            "/bin/sh",
            &["-c", "printf partial; /bin/sleep 8 & exit 0"],
            0,
            limits,
            control,
            None,
        );
        assert_eq!(output.result, Err(MeasurementError::TimedOut));
        assert_eq!(output.stdout.contents, b"partial");
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
