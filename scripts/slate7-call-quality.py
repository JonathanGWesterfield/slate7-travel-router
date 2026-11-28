#!/usr/bin/env python3
"""Observe the Slate's WAN path during a call, with an optional bounded upload."""

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import math
from pathlib import Path
import re
import shlex
import socket
import statistics
import subprocess
import sys
import tempfile
import time


HOST = "speed.cloudflare.com"
TRACE = f"https://{HOST}/cdn-cgi/trace"
UPLOAD = f"https://{HOST}/__up"
UPLOAD_SECONDS = 8
UPLOAD_DEADLINE = 12
BASELINE_SAMPLES = 10
SSH = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
       "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=3", "--"]

# Keep SSH stdin open as a cancellation channel. An explicit stop or EOF kills
# curl on the Slate. Curl has its own deadline if cancellation cannot reach it.
REMOTE_UPLOAD = r'''
set -eu
size=$1
shift
file=$(mktemp /tmp/slate7-call-upload.XXXXXX)
trap 'rm -f "$file"' EXIT
head -c "$size" /dev/zero >"$file"
exec 3<&0
"$@" --upload-file "$file" </dev/null 3<&- &
transfer=$!
trap 'kill "$transfer" 2>/dev/null || :; exit 1' HUP INT TERM
(
    read -r stop <&3 || :
    kill "$transfer" 2>/dev/null || :
) &
watcher=$!
status=0
wait "$transfer" || status=$?
kill "$watcher" 2>/dev/null || :
wait "$watcher" 2>/dev/null || :
exit "$status"
'''


def name(value):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", value):
        raise argparse.ArgumentTypeError("Expected an SSH alias or interface name")
    return value


def remote(host, argv):
    return SSH + [host, shlex.join(argv)]


def curl(address, timeout, interface=None):
    command = ["curl", "-q", "-4fsS", "--noproxy", "*", "--max-time", str(timeout),
               "--resolve", f"{HOST}:443:{address}"]
    if interface:
        command += ["--interface", f"if!{interface}"]
    return command


def probe(command, host):
    argv = command + ["--max-filesize", "2048", "--write-out", "\nconnect=%{time_connect}\n", TRACE]
    if host:
        argv = remote(host, argv)
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=4, check=True)
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        return {"exit_ip": str(ipaddress.IPv4Address(fields["ip"])),
                "connect_ms": round(1000 * float(fields["connect"]), 2)}
    except subprocess.CalledProcessError as error:
        return {"error": f"exit {error.returncode}: {error.stderr.strip()[:200]}"}
    except (subprocess.TimeoutExpired, ValueError, KeyError) as error:
        return {"error": str(error)}


class Trial:
    def __init__(self, log):
        self.log = log
        self.started = time.monotonic()

    def record(self, event, **fields):
        row = {"utc": datetime.now(timezone.utc).isoformat(),
               "elapsed_s": round(time.monotonic() - self.started, 3), "event": event, **fields}
        print(json.dumps(row), file=self.log, flush=True)

    def sample(self, phase, path, command, expected=None, host=None):
        result = probe(command, host)
        if "exit_ip" in result and expected and result["exit_ip"] != expected:
            result["error"] = f"expected exit {expected}, observed {result['exit_ip']}"
        self.record("probe", phase=phase, path=path, **result)
        return result

    def summarize(self, phase, path, samples):
        times = sorted(sample["connect_ms"] for sample in samples if "error" not in sample)
        errors = len(samples) - len(times)
        fields = {"phase": phase, "path": path, "attempts": len(samples), "failed": errors}
        if times:
            fields.update(median_ms=round(statistics.median(times), 2),
                          p95_ms=times[math.ceil(.95 * len(times)) - 1])
            print(f"{phase} {path}  median {fields['median_ms']:.1f} ms, p95 {fields['p95_ms']:.1f} ms, "
                  f"{errors}/{len(samples)} failed", flush=True)
        else:
            print(f"{phase} {path}  {errors}/{len(samples)} failed", flush=True)
        self.record("summary", **fields)


def route_check(address, gateway):
    result = subprocess.run(["route", "-n", "get", address], capture_output=True, text=True,
                            timeout=4, check=True)
    observed = re.search(r"^\s*gateway:\s*(\S+)", result.stdout, re.M)
    if not observed or observed[1] != gateway:
        raise ValueError(f"The Mac's route to {address} must use Slate LAN gateway {gateway}")


def candidate_counters(args):
    command = remote(args.ssh, ["wg", "show", args.candidate_interface, "transfer"])
    result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
    rows = result.stdout.splitlines()
    if len(rows) != 1 or len(rows[0].split()) != 3:
        raise ValueError("The candidate must be a WireGuard interface with one configured peer")
    _, received, sent = rows[0].split()
    return int(received), int(sent)


def transfer(args, address, file):
    rate = args.rate_kib * 1024
    command = curl(address, UPLOAD_DEADLINE,
                   args.candidate_interface if args.upload == "candidate" else None)
    command += ["--limit-rate", str(rate), "--request", "POST", "--header",
                "Content-Type: application/octet-stream", "--output", "/dev/null",
                "--write-out", "%{http_code} %{size_upload} %{time_total}\n", UPLOAD]
    if args.upload == "candidate":
        command = remote(args.ssh, ["sh", "-c", REMOTE_UPLOAD, "slate7-call-upload",
                                    str(rate * UPLOAD_SECONDS), *command])
        return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
    command += ["--upload-file", file.name]
    return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)


def stop(process):
    if process.stdin is not None:
        process.stdin.close()
        process.stdin = None
    elif process.poll() is None:
        process.terminate()
    try:
        return process.communicate(timeout=3)[0]
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()[0]


def upload_trial(trial, args, address, primary, expected, baseline):
    limit = baseline + args.rise_ms
    size = args.rate_kib * 1024 * UPLOAD_SECONDS
    print(f"Starting {size // 1024} KiB through {args.upload} at {args.rate_kib} KiB/s. "
          f"Stop limit {limit:.1f} ms or a failed probe. Press Ctrl-C to stop.", flush=True)
    trial.record("upload_start", path=args.upload, max_bytes=size, rate_kib_s=args.rate_kib,
                 guard_connect_ms=limit)
    with tempfile.NamedTemporaryFile() as payload:
        if args.upload == "incumbent":
            payload.truncate(size)
        process = transfer(args, address, payload)
        samples = []
        high = 0
        reason = None
        deadline = time.monotonic() + UPLOAD_DEADLINE + 4
        try:
            while process.poll() is None:
                started = time.monotonic()
                if started >= deadline:
                    reason = "transfer deadline exceeded"
                    break
                sample = trial.sample("upload", "incumbent", primary, expected)
                samples.append(sample)
                if "error" in sample:
                    reason = sample["error"]
                    break
                high = high + 1 if sample["connect_ms"] >= limit else 0
                if high >= 2:
                    reason = "two consecutive incumbent probes exceeded the latency limit"
                    break
                time.sleep(max(0, started + 1 - time.monotonic()))
        except KeyboardInterrupt:
            reason = "stopped by user"
            raise
        finally:
            output = stop(process)
            trial.record("upload_end", path=args.upload, stop_reason=reason,
                         returncode=process.returncode, curl_output=output.strip()[:400])
    trial.summarize("upload", "incumbent", samples)
    fields = output.strip().split()
    if reason:
        print(f"Upload stopped  {reason}", flush=True)
        return 2
    if process.returncode or len(fields) != 3 or not fields[0].startswith("2") or fields[1] != str(size):
        print(f"Upload failed  {output.strip()[:200]}", flush=True)
        return 2
    print(f"Upload completed  {size // 1024} KiB in {float(fields[2]):.1f} s", flush=True)
    if len(samples) < 2:
        print("Upload monitoring incomplete  fewer than two incumbent probes", flush=True)
        return 2
    return 0


def run(trial, args):
    address = args.probe_address or socket.getaddrinfo(HOST, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    route_check(address, args.lan)
    primary = curl(address, 2)
    candidate = None
    if args.candidate_interface:
        candidate = curl(address, 2, args.candidate_interface)
    trial.record("start", target=HOST, address=address, candidate_interface=args.candidate_interface)
    baseline = []
    expected = args.incumbent_exit
    print("Sampling incumbent during your call", flush=True)
    for _ in range(BASELINE_SAMPLES):
        started = time.monotonic()
        sample = trial.sample("baseline", "incumbent", primary, expected)
        baseline.append(sample)
        if expected is None:
            expected = sample.get("exit_ip")
        time.sleep(max(0, started + 1 - time.monotonic()))
    trial.summarize("baseline", "incumbent", baseline)
    if not expected or sum("error" not in sample for sample in baseline) < 8:
        raise ValueError("Too few successful baseline probes; see the trial log")
    print(f"Incumbent public IPv4  {expected}", flush=True)

    if candidate:
        if args.candidate_exit == expected:
            raise ValueError("Use distinct public IPv4 exits to verify candidate routing")
        counters_before = candidate_counters(args)
        paired_primary, paired_candidate = [], []
        for _ in range(5):
            sample = trial.sample("candidate-probes", "candidate", candidate, args.candidate_exit, host=args.ssh)
            if "error" in sample:
                raise ValueError(f"Candidate validation failed: {sample['error']}")
            paired_candidate.append(sample)
            paired_primary.append(trial.sample("candidate-probes", "incumbent", primary, expected))
            time.sleep(1)
        trial.summarize("candidate-probes", "incumbent", paired_primary)
        trial.summarize("candidate-probes", "candidate", paired_candidate)
        counters_after = candidate_counters(args)
        delta = [after - before for before, after in zip(counters_before, counters_after)]
        trial.record("candidate_wireguard", received_delta=delta[0], sent_delta=delta[1])
        if min(delta) <= 0:
            raise ValueError("Candidate WireGuard counters did not increase in both directions")
        if args.upload and any("error" in sample for sample in paired_primary):
            raise ValueError("Incumbent probe failed during candidate checks; upload skipped")

    status = 0
    if args.upload:
        if any("error" in sample for sample in baseline):
            raise ValueError("Baseline had failed probes; upload skipped")
        route_check(address, args.lan)
        median = statistics.median(sample["connect_ms"] for sample in baseline)
        status = upload_trial(trial, args, address, primary, expected, median)

    phase = "after-upload" if args.upload else "observation"
    samples = []
    for _ in range(8):
        started = time.monotonic()
        samples.append(trial.sample(phase, "incumbent", primary, expected))
        time.sleep(max(0, started + 1 - time.monotonic()))
    trial.summarize(phase, "incumbent", samples)
    return status or (2 if any("error" in sample for sample in baseline + samples) else 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default="192.168.8.1")
    parser.add_argument("--ssh", type=name, default="slate7", help="Slate SSH alias")
    parser.add_argument("--incumbent-exit", type=ipaddress.IPv4Address, help="Expected Mac public IPv4")
    parser.add_argument("--candidate-interface", type=name, help="Already configured second WireGuard interface")
    parser.add_argument("--candidate-exit", type=ipaddress.IPv4Address, help="Known public IPv4 of the second profile")
    parser.add_argument("--probe-address", type=ipaddress.IPv4Address, help=f"Pinned IPv4 for {HOST}")
    parser.add_argument("--upload", choices=("candidate", "incumbent"), help="Opt in to one bounded upload")
    parser.add_argument("--rate-kib", type=int, choices=range(4, 33), metavar="4–32", default=8,
                        help="Upload payload rate in KiB/s, default 8")
    parser.add_argument("--rise-ms", type=int, choices=range(10, 251), metavar="10–250", default=40,
                        help="Stop after two TCP setup samples this far above baseline, default 40 ms")
    args = parser.parse_args()
    for attribute in ("lan", "incumbent_exit", "candidate_exit", "probe_address"):
        value = getattr(args, attribute)
        if value is not None:
            setattr(args, attribute, str(value))
    if bool(args.candidate_interface) != bool(args.candidate_exit):
        parser.error("--candidate-interface and --candidate-exit must be supplied together")
    if args.upload == "candidate" and not args.candidate_interface:
        parser.error("Candidate upload requires an already configured candidate interface and its expected exit")
    out = Path(__file__).resolve().parents[1] / "diagnostics/local/slate7-call-quality"
    try:
        out.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", prefix="call.", suffix=".jsonl", dir=out, delete=False) as log:
            print(f"Trial log  {log.name}", flush=True)
            trial = Trial(log)
            try:
                return run(trial, args)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                trial.record("error", message=str(error))
                raise
            except KeyboardInterrupt:
                trial.record("interrupted")
                raise
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Trial stopped  {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Trial stopped by user", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
