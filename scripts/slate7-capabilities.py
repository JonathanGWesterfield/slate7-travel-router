#!/usr/bin/env python3
"""Check the Slate's stock tunnel isolation, routing, and installed command capabilities."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


SSH = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", "-o", "StrictHostKeyChecking=yes",
       "-o", "UpdateHostKeys=no", "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=1", "--"]
INVENTORY = """
printf 'GL.iNet firmware: '; cat /etc/glversion
for tool in ip wg nft fw4 curl ubus uci dnsmasq procd logread tc conntrack iperf3 wg-quick tcpdump timeout; do
    command -v "$tool" || printf '%s unavailable\\n' "$tool"
done
for check in 'ip -j -4 rule show' 'ip -j -4 route show table main default' 'nft -j list tables' \
             'ubus -v list network.interface' 'curl --version' 'dnsmasq --version' 'tc qdisc show'; do
    printf '\\n== %s ==\\n' "$check"
    sh -c "$check" || printf 'Check unavailable\\n'
done
"""
NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"


def name(value):
    if not re.fullmatch(NAME, value):
        raise argparse.ArgumentTypeError("Use an interface name or SSH alias")
    return value


def command(argv, timeout=10):
    return subprocess.check_output(argv, text=True, timeout=timeout).strip()


def remote(host, argv):
    return command(SSH + [host, shlex.join(argv)])


def transfer(host, interface):
    rows = remote(host, ["wg", "show", interface, "transfer"]).splitlines()
    if len(rows) != 1:
        raise ValueError(f"Expected one WireGuard peer on {interface}")
    _, received, sent = rows[0].split()
    return int(received), int(sent)


def isolation(args):
    if args.primary_interface == args.candidate_interface or args.primary_exit == args.candidate_exit:
        raise ValueError("Use different WireGuard devices and distinct known public IPv4 exits")
    url = urlsplit(args.url)
    if url.scheme != "https" or not url.hostname or url.port not in (443, None) or url.username or url.password:
        raise ValueError("Use an HTTPS endpoint on port 443 that returns a plain IPv4 address")
    address = args.probe_address or socket.getaddrinfo(url.hostname, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]

    def verify_gateway(target):
        gateway = re.search(r"^\s*gateway:\s*(\S+)", command(["route", "-n", "get", str(target)]), re.M)
        if not gateway or gateway[1] != str(args.lan):
            raise ValueError(f"The Mac's route to {target} must use the Slate LAN gateway")

    verify_gateway(address)
    curl = ["curl", "-q", "-4fsS", "--noproxy", "*", "--max-time", "3",
            "--resolve", f"{url.hostname}:443:{address}"]

    def check(label, value, expected):
        seen = ipaddress.IPv4Address(value)
        print(f"{label}: {seen} (expected {expected})", flush=True)
        if seen != expected:
            raise ValueError(f"{label} used the wrong exit")

    check("Primary Mac baseline", command(curl + [args.url]), args.primary_exit)
    check("Spare client baseline", remote(args.spare, curl + [args.url]), args.candidate_exit)
    transfer(args.ssh, args.primary_interface)
    transfer(args.ssh, args.candidate_interface)
    load = None
    load_log = directory(args, "isolation") / "iperf.json" if args.iperf_server else None
    try:
        if load_log:
            load_address = socket.getaddrinfo(args.iperf_server, 5201, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
            verify_gateway(load_address)
            print(f"Primary load results: {load_log}", flush=True)
            with load_log.open("wb") as output:
                load = subprocess.Popen(["iperf3", "-4", "-c", load_address, "-u", "-b", "1M", "-t", "30",
                                         "-J", "--get-server-output"], stdout=output)
            time.sleep(2)
        for _ in range(3):
            check("Primary before candidate", command(curl + [args.url]), args.primary_exit)
            before = transfer(args.ssh, args.candidate_interface)
            bound = curl + ["--interface", f"if!{args.candidate_interface}", args.url]
            check("Router bound to candidate", remote(args.ssh, bound), args.candidate_exit)
            after = transfer(args.ssh, args.candidate_interface)
            if any(current <= previous for current, previous in zip(after, before)):
                raise ValueError("Candidate WireGuard did not transfer bytes in both directions")
            check("Primary after candidate", command(curl + [args.url]), args.primary_exit)
            if load and load.poll() is not None:
                raise ValueError("The primary stream stopped before the isolation checks finished")
        check("Spare client after candidate checks", remote(args.spare, curl + [args.url]), args.candidate_exit)
        if load:
            if load.wait(timeout=35):
                raise ValueError("The primary iperf3 stream failed")
            report = json.loads(load_log.read_text())
            intervals = report.get("server_output_json", {}).get("intervals", [])
            if not intervals or any(item["sum"]["bytes"] == 0 for item in intervals):
                raise ValueError("Receiver JSON was missing or had an interval with no traffic")
            print("Primary load completed. Inspect receiver loss in the iperf3 report.")
        else:
            print("Exit isolation verified for sampled HTTPS requests. Continuous traffic was not exercised.")
    finally:
        stop(load)


def directory(args, prefix):
    args.output.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{prefix}.", dir=args.output))


def stop(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def routes(args):
    output = directory(args, "uplink")
    print(f"Uplink logs: {output}", flush=True)
    remote(args.ssh, ["ip", "-j", "-4", "rule", "show"])
    command_line = f"timeout {args.seconds + 15} ubus listen network.interface"
    with (output / "ubus-events.log").open("wb") as events, (output / "ubus-stderr.log").open("wb") as errors:
        listener = subprocess.Popen(SSH + [args.ssh, command_line], stdout=events, stderr=errors)

    def route_get(argv):
        result = subprocess.run(SSH + [args.ssh, shlex.join(argv)], capture_output=True, text=True, timeout=10)
        if result.returncode == 255:
            raise ValueError(result.stderr.strip())
        return json.loads(result.stdout)[0] if result.returncode == 0 else {"error": result.stderr.strip()}

    expected = list(args.expect)
    previous = None
    deadline = time.monotonic() + args.seconds
    try:
        with (output / "routes.jsonl").open("w") as log:
            while time.monotonic() < deadline:
                main_routes = json.loads(remote(args.ssh, ["ip", "-j", "-4", "route", "show", "table", "main", "default"]))
                netifd = json.loads(remote(args.ssh, ["ubus", "call", "network.interface", "dump"]))
                primary_route = min(main_routes, key=lambda route: route.get("metric", 0), default={})
                primary = primary_route.get("dev")
                mark = "off"
                if args.wg_interface:
                    try:
                        mark = remote(args.ssh, ["wg", "show", args.wg_interface, "fwmark"])
                    except subprocess.CalledProcessError as error:
                        if error.returncode == 255:
                            raise
                        mark = None
                transport_lookup = ["ip", "-j", "-4", "route", "get", str(args.endpoint)]
                if mark not in (None, "off"):
                    transport_lookup.extend(["mark", str(int(mark, 0))])
                transport = route_get(transport_lookup) if mark is not None else {"error": "WireGuard mark unavailable"}
                record = {"time": time.time(), "primary": primary, "transport": transport, "fwmark": mark,
                          "netifd": [{key: item.get(key) for key in ("interface", "up", "l3_device")}
                                     for item in netifd["interface"]]}
                if args.lan_source:
                    route = ["ip", "-j", "-4", "route", "get", str(args.lan_target),
                             "from", str(args.lan_source), "iif", args.lan_device]
                    record["lan_route"] = route_get(route)
                print(json.dumps(record), file=log, flush=True)
                observed = primary, transport.get("dev")
                if observed != previous:
                    print(f"Main default: {primary}; WireGuard endpoint route: {observed[1]}", flush=True)
                    previous = observed
                if listener.poll() is not None:
                    raise ValueError(f"The ubus listener stopped early. See {output}")
                if expected and observed == (expected[0], expected[0]):
                    expected.pop(0)
                    if not expected:
                        break
                    print(f"Waiting for {expected[0]}. Change the physical uplink now.", flush=True)
                time.sleep(0.5)
    finally:
        stop(listener)
    if expected:
        raise ValueError(f"Uplink sequence incomplete, still waiting for {', '.join(expected)}")
    if len(args.expect) > 1 and (output / "ubus-events.log").stat().st_size == 0:
        raise ValueError("Route states matched, but the listener received no interface events")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", type=name, default="slate7")
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parent.parent / "diagnostics/local/slate7-capabilities")
    subcommands = parser.add_subparsers(dest="mode", required=True)
    subcommands.add_parser("inventory", help="Read installed utilities and feature checks")
    isolate = subcommands.add_parser("isolation", help="Verify two stock tunnel exits and router-bound probing")
    for option in ("spare", "primary-interface", "candidate-interface"):
        isolate.add_argument(f"--{option}", type=name, required=True)
    for option in ("primary-exit", "candidate-exit"):
        isolate.add_argument(f"--{option}", type=ipaddress.IPv4Address, required=True)
    isolate.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    isolate.add_argument("--url", default="https://api.ipify.org")
    isolate.add_argument("--probe-address", type=ipaddress.IPv4Address)
    isolate.add_argument("--iperf-server", type=name, help="Controlled endpoint for a 30-second, 1 Mb/s UDP stream")
    route = subcommands.add_parser("uplink", help="Observe physical uplink and marked endpoint routing")
    route.add_argument("--endpoint", type=ipaddress.IPv4Address, required=True)
    route.add_argument("--wg-interface", type=name, help="Read this WireGuard interface's actual socket mark")
    route.add_argument("--expect", type=name, nargs="+", default=[])
    route.add_argument("--seconds", type=int, choices=range(10, 301), metavar="10-300", default=90)
    route.add_argument("--lan-source", type=ipaddress.IPv4Address)
    route.add_argument("--lan-device", type=name, default="br-lan")
    route.add_argument("--lan-target", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("1.1.1.1"))
    args = parser.parse_args()
    try:
        if args.mode == "inventory":
            print(remote(args.ssh, ["sh", "-c", INVENTORY]))
        elif args.mode == "isolation":
            isolation(args)
        else:
            routes(args)
        return 0
    except subprocess.CalledProcessError as error:
        print(f"Capability check stopped: {error.cmd[0]} exited with status {error.returncode}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as error:
        print(f"Capability check stopped: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
