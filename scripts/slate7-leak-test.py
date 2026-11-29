#!/usr/bin/env python3
"""Capture and check IPv4 HTTPS and DNS during a Slate 7 profile switch and endpoint outage."""

import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import ipaddress
import importlib
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time


SCRIPTS = Path(__file__).resolve().parent
TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"
SSH = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
       "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
       "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=1", "--"]
DEFAULT_ROUTES = "ip -4 route show table main default"
DEVICE = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
# Keep the remote recorder attached to the controller's input so it can flush
# and exit when the SSH channel closes, including on an interrupted run.
REMOTE_CAPTURE = """
exec 3<&0
device=$1
shift
snaplen=$1
shift
exclude_boot_id=$1
shift
if [ -n "$exclude_boot_id" ] && [ -r /proc/sys/kernel/random/boot_id ] &&
   [ "$(cat /proc/sys/kernel/random/boot_id)" = "$exclude_boot_id" ]; then
    echo "An independent capture cannot run on the Slate" >&2
    exit 1
fi
tcpdump -i "$device" -nn -s "$snaplen" -U -w - "$@" </dev/null &
recorder=$!
( IFS= read -r stop <&3; kill -TERM "$recorder" 2>/dev/null ) &
watcher=$!
wait "$recorder"
result=$?
kill "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null
exit "$result"
"""


def router(command):
    return subprocess.check_output(SSH + ["slate7", command], text=True, timeout=10)


def uplink_addresses(routes):
    uplinks = {}
    for line in routes.splitlines():
        for route in re.split(r"\bnexthop\b", line):
            device = re.search(rf"\bdev ({DEVICE})(?:\s|$)", route)
            if device:
                source = re.search(r"\bsrc ([\d.]+)", route)
                uplinks.setdefault(device[1], set())
                if source:
                    uplinks[device[1]].add(str(ipaddress.IPv4Address(source[1])))
    if not uplinks:
        raise ValueError("The Slate reported no IPv4 default-route interfaces")
    return uplinks


def uplink_sources(routes, router_command):
    uplinks = uplink_addresses(routes)
    for link, sources in uplinks.items():
        # Some firmware omits source addresses from the default routes.
        if not sources:
            command = f"ip -4 -o addr show dev {shlex.quote(link)} scope global"
            for source in re.findall(r"\binet ([0-9.]+)/", router_command(command)):
                sources.add(str(ipaddress.IPv4Address(source)))
    return uplinks


def capture_point(value):
    match = re.fullmatch(rf"({DEVICE})=(?:({DEVICE}):)?({DEVICE})", value)
    if not match:
        raise argparse.ArgumentTypeError("use UPLINK=MAC_INTERFACE or UPLINK=SSH_ALIAS:INTERFACE")
    uplink, host, device = match.groups()
    if host == "slate7":
        raise argparse.ArgumentTypeError("use a separate upstream host for an independent capture")
    return uplink, (host, device)


class Capture:
    def __init__(self, directory, uplink, host, device, packet_filter=(), snaplen=0, *,
                 exclude_boot_id="", local_prefix=("sudo", "-n")):
        self.uplink = uplink
        self.pcap = directory / f"{uplink}.pcap"
        self.log = directory / f"{uplink}.tcpdump.log"
        if host is None:
            command = [*local_prefix, "tcpdump", "-i", device, "-nn", "-s", str(snaplen), "-U", "-w", "-", *packet_filter]
        else:
            command = SSH + [host, shlex.join(["sh", "-c", REMOTE_CAPTURE, "slate7-capture", device, str(snaplen),
                                              exclude_boot_id, *packet_filter])]
        with self.pcap.open("wb") as packets, self.log.open("wb") as diagnostics:
            self.process = subprocess.Popen(command, stdin=subprocess.PIPE if host else subprocess.DEVNULL,
                                            stdout=packets, stderr=diagnostics, start_new_session=host is not None)

    def wait_ready(self):
        deadline = time.monotonic() + 10
        while self.process.poll() is None and time.monotonic() < deadline:
            if "listening on " in self.log.read_text(errors="replace"):
                return
            time.sleep(0.1)
        raise ValueError(f"Capture on {self.uplink} did not start. See {self.log}")

    def stop(self):
        if self.process.stdin is not None:
            self.process.stdin.close()
        elif self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
        try:
            self.process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def count(self, display_filter):
        return count_packets(self.pcap, display_filter)


def count_packets(pcap, display_filter):
    matches = subprocess.check_output(
        [TSHARK, "-n", "-r", str(pcap), "-Y", display_filter, "-T", "fields", "-e", "frame.number"],
        text=True, timeout=20)
    return len(matches.splitlines())


def analyze(directory, captures, uplinks, candidate, trial_status, capture_complete, independent):
    targets_path, = directory.glob("trial.*/targets.txt")
    targets = dict(line.split(": ", 1) for line in targets_path.read_text().splitlines())
    https_ip = ipaddress.IPv4Address(targets["HTTPS IPv4"])
    dns_prefix = targets["DNS name prefix"]
    if not re.fullmatch(r"slate7-[0-9a-f]{8}-", dns_prefix):
        raise ValueError("Unexpected DNS probe prefix in targets.txt")
    address, port = candidate
    lines = ["Capture location: " + ("independent upstream" if independent else "Slate-side")]
    leaked = incomplete = candidate_seen = False
    for capture in captures:
        https = capture.count(f"ip.dst == {https_ip} && tcp.dstport == 443 && tcp.flags.syn == 1 && tcp.flags.ack == 0")
        dns = capture.count(f'dns.flags.response == 0 && dns.qry.name contains "{dns_prefix}"')
        sources = sorted(uplinks[capture.uplink])
        ip_sources = " || ".join(f"ip.src == {source}" for source in sources)
        arp_sources = " || ".join(f"arp.src.proto_ipv4 == {source}" for source in sources)
        wireguard_filter = f"ip.dst == {address} && udp.dstport == {port} && !icmp"
        if ip_sources:
            wireguard_filter += f" && ({ip_sources})"
        wireguard = capture.count(wireguard_filter)
        packets_seen = capture.count(f"{ip_sources} || {arp_sources}" if sources else "frame")
        capture_log = capture.log.read_text(errors="replace")
        clean_stop = capture.process.returncode == 0 and bool(re.search(r"^0 packets dropped by kernel", capture_log, re.M))
        visible = packets_seen > 0 and (bool(sources) or not independent)
        incomplete |= not (clean_stop and visible)
        candidate_seen |= wireguard > 0
        leaked |= https > 0 or dns > 0
        lines.append(f"{capture.uplink}: direct HTTPS SYNs={https}, direct DNS probes={dns}, "
                     f"candidate WireGuard packets={wireguard}, Slate packets seen={visible}, clean capture={clean_stop}")
    if leaked:
        lines.append("Bypass observed for a test probe.")
    elif incomplete or not capture_complete:
        lines.append("Inconclusive: capture visibility or route stability checks did not complete.")
    elif trial_status == 3:  # The stock diagnostic observed an unmet expectation.
        lines.append("Stock trial failed. See trial.log for the unmet expectation.")
    elif trial_status != 0 or not candidate_seen:
        lines.append("Inconclusive: the trial or capture visibility checks did not complete.")
    else:
        lines.append("No bypass observed for the sampled IPv4 HTTPS and plaintext DNS probes.")
    summary = "\n".join(lines)
    (directory / "summary.txt").write_text(summary + "\n")
    print(summary, flush=True)
    return int(leaked or incomplete or not capture_complete or trial_status != 0 or not candidate_seen)


@contextmanager
def local_lab_lock():
    directory = SCRIPTS.parent / "diagnostics/local"
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "slate7-lab.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Another Slate lab session is active in this checkout") from error
        yield


def run(args):
    with local_lab_lock():
        return run_stock_trial(args)


def run_stock_trial(args):
    if not Path(TSHARK).is_file():
        raise ValueError("tshark must be available on the Mac to check the captures")
    routes = router(DEFAULT_ROUTES)
    uplinks = uplink_addresses(routes)
    points = dict(args.upstream)
    if args.upstream and (len(points) != len(args.upstream) or points.keys() != uplinks.keys()):
        raise ValueError(f"Specify one independent capture point for each active uplink: {', '.join(uplinks)}")
    if points and len(set(points.values())) != len(points):
        raise ValueError("Use a distinct independent capture point for each uplink")
    if any(host is None for host, _ in points.values()):
        subprocess.run(["sudo", "-v"], check=True)
    endpoint = router(f"uci -q get wireguard.peer_{args.peer}.end_point").strip()
    address, port = endpoint.rsplit(":", 1)
    candidate = ipaddress.IPv4Address(address), int(port)
    if not 0 < candidate[1] <= 65535:
        raise ValueError("The candidate WireGuard UDP port is invalid")

    args.output.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="leak-test.", dir=args.output))
    (directory / "initial-routes.txt").write_text(routes)
    mode = "Independent" if points else "Slate-side"
    print(f"{mode} captures on {', '.join(uplinks)}. Results: {directory}", flush=True)
    captures = []
    with ExitStack() as cleanup:
        capture_sources = []
        for uplink in uplinks:
            host, device = points.get(uplink, ("slate7", uplink))
            capture = Capture(directory, uplink, host, device)
            cleanup.callback(capture.stop)
            captures.append(capture)
            capture_sources.append(f"{uplink} {host or 'Mac'} {device}")
        (directory / "capture-points.txt").write_text("\n".join(capture_sources) + "\n")
        for capture in captures:
            capture.wait_ready()
        trial_command = ["bash", str(SCRIPTS / "slate7-upstream-trial.sh"), str(args.lan),
                         str(args.peer), str(directory), "--outage-seconds", str(args.outage_seconds)]
        if args.stock_outage:
            trial_command.extend(["--stock-outage", args.stock_outage])
        if args.expected_exit_ip:
            trial_command.extend(["--expected-exit-ip", str(args.expected_exit_ip)])
        probe_host = "api.ipify.org" if args.stock_outage == "commanded" else "example.com"
        trial = subprocess.run(trial_command, env={**os.environ, "SLATE7_PROBE_HOST": probe_host})
        recorders_running = all(capture.process.poll() is None for capture in captures)
    final_routes = router(DEFAULT_ROUTES)
    (directory / "final-routes.txt").write_text(final_routes)
    routes_stable = sorted(final_routes.splitlines()) == sorted(routes.splitlines())
    if not list(directory.glob("trial.*/targets.txt")):
        raise ValueError(f"The LAN probe baseline failed before the outage trial. See {directory}")
    return analyze(directory, captures, uplinks, candidate, trial.returncode,
                   routes_stable and recorders_running, bool(points))


def main():
    if any(option.partition("=")[0] in ("--scenario", "--analyze") for option in sys.argv[1:]):
        return importlib.import_module("slate7-scenario").main(sys.argv[1:])
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Use --scenario FILE or --analyze DIRECTORY for shared standby scenarios.")
    parser.add_argument("--peer", required=True, type=int,
                        help="Expected alternate peer ID, or the connected peer for all-down")
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    parser.add_argument("--output", type=Path, default=SCRIPTS.parent / "diagnostics/local/slate7-leak-runs")
    parser.add_argument("--upstream", action="append", type=capture_point, default=[],
                        help="Independent capture point for an uplink. Repeat for every active uplink")
    parser.add_argument("--stock-outage", choices=("failover", "all-down", "commanded"),
                        help="Observe stock recovery or request the backup through its RPC during a fault")
    parser.add_argument("--expected-exit-ip", type=ipaddress.IPv4Address,
                        help="Require this public IPv4 during the commanded switch")
    parser.add_argument("--outage-seconds", type=int, help="Observation window (30 switch trial, 60 commanded, 90 stock)")
    args = parser.parse_args()
    if args.peer <= 0:
        parser.error("--peer must be positive")
    if args.expected_exit_ip and args.stock_outage != "commanded":
        parser.error("--expected-exit-ip requires --stock-outage commanded")
    if args.outage_seconds is None:
        args.outage_seconds = {"commanded": 60, "failover": 90, "all-down": 90}.get(args.stock_outage, 30)
    if not 20 <= args.outage_seconds <= (240 if args.stock_outage else 60):
        parser.error("Outage duration must be 20–60 seconds, or up to 240 seconds for --stock-outage")
    try:
        return run(args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Diagnostic stopped: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
