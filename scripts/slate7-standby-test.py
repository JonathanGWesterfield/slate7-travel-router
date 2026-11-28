#!/usr/bin/env python3
"""Measure LAN continuity and IPv4 bypass during stock Slate 7 standby rotation or promotion."""

import argparse
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib
import ipaddress
import json
from pathlib import Path
import re
import select
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import slate7_udp_probe as udp


capture = importlib.import_module("slate7-leak-test")
stock = importlib.import_module("slate7-vpn-diagnostics")
EXIT_HOST = stock.EXIT_PROBE_HOST
OBSERVE_SECONDS = 5
ERRORS = (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError,
          stock.DiagnosticError)


class Failed(stock.DiagnosticError):
    """A measured violation of a test expectation."""


@dataclass(frozen=True)
class Tunnel:
    id: int
    group: int
    peer: int
    device: str
    scope: dict


def snapshot(args):
    dashboard = stock.rpc("slate7", "get_tunnel", {})
    defaults = dashboard["default_tunnels"]
    if len(defaults) != 1 or defaults[0]["via"]["via"] != "novpn" or defaults[0]["enabled"] is not False:
        raise Failed("Enhanced Kill Switch is not confirmed enabled")
    rules = dashboard["tunnels"]
    ids = tuple(int(rule["tunnel_id"]) for rule in rules)
    if len(ids) != 2 or set(ids) != {args.primary_tunnel, args.test_tunnel}:
        raise ValueError(f"Expected exactly the two specified tunnel IDs. Dashboard reports {ids}")
    tunnels = {}
    for rule in rules:
        via = rule["via"]
        if rule["killswitch"] is not True:
            raise Failed(f"Tunnel {rule['tunnel_id']} has no confirmed kill switch")
        if rule["enabled"] is not True or via["type"] != "wireguard":
            raise ValueError("Both tunnels must be enabled WireGuard tunnels")
        config, = via["configs"]
        peer, = config["id_list"]
        group, tunnel_id = int(config["group_id"]), int(rule["tunnel_id"])
        if stock.saved_profiles("slate7", tunnel_id, group) != [int(peer)]:
            raise ValueError(f"Saved and Dashboard peer selection disagree for tunnel {tunnel_id}")
        tunnels[tunnel_id] = Tunnel(tunnel_id, group, int(peer), via["via"],
                                    {key: rule.get(key) for key in ("from", "to", "options")})
    return ids, tunnels[args.primary_tunnel], tunnels[args.test_tunnel]


def check_live(tunnel, endpoint, handshake=True):
    if not re.fullmatch(capture.DEVICE, tunnel.device):
        raise ValueError(f"Tunnel {tunnel.id} has no reported WireGuard interface")
    peer, latest = stock.peer_state("slate7", tunnel.id, tunnel.device)
    if peer != tunnel.peer or (handshake and latest <= 0):
        raise ValueError(f"Tunnel {tunnel.id} has not reached live peer {tunnel.peer}")
    stock.verify_live_endpoint("slate7", peer, tunnel.device, endpoint)


def test_exit(tunnel, address):
    command = ["curl", "-q", "-4fsS", "--noproxy", "*", "--max-time", "3", "--max-filesize", "128",
               "--interface", f"if!{tunnel.device}", "--resolve", f"{EXIT_HOST}:443:{address}",
               f"https://{EXIT_HOST}/"]
    return ipaddress.IPv4Address(stock.remote("slate7", shlex.join(command)).strip())


class Observers:
    def __init__(self, directory, args, probe):
        self.directory = directory
        self.args = args
        self.probe = probe
        self.started = time.monotonic()
        self.stop = threading.Event()
        self.samples = {"https": [], "dns": [], "send": [], "reply": []}
        self.errors = []
        self.failures = []
        self.threads = []
        self.dns_prefix = f"slate7-{uuid.uuid4().hex[:12]}-"

    def elapsed(self):
        return time.monotonic() - self.started

    def event(self, action, **details):
        row = {"utc": datetime.now(timezone.utc).isoformat(), "elapsed_s": self.elapsed(),
               "event": action, **details}
        with (self.directory / "events.jsonl").open("a") as output:
            print(json.dumps(row), file=output)
        print(action, *[f"{key}={value}" for key, value in details.items()], flush=True)

    def start(self):
        workers = [("https", self.http_loop), ("dns", self.dns_loop)]
        if self.args.udp_server is not None:
            workers.append(("udp", self.udp_loop))
        for name, worker in workers:
            thread = threading.Thread(target=self.worker, args=(name, worker), daemon=True)
            thread.start()
            self.threads.append(thread)

    def close(self):
        self.stop.set()
        for thread in self.threads:
            thread.join(timeout=5)
            if thread.is_alive():
                self.errors.append("A probe did not stop within its deadline")

    def worker(self, name, worker):
        try:
            with (self.directory / f"{name}.jsonl").open("w", buffering=1) as output:
                worker(output)
        except ERRORS as error:
            self.errors.append(f"{name} observer stopped: {error}")

    def loop(self, output, kind, probe):
        sequence = 0
        while not self.stop.is_set():
            sequence += 1
            started = self.elapsed()
            result = probe(sequence)
            finished = self.elapsed()
            self.samples[kind].append((started, finished, result))
            print(json.dumps({"elapsed_s": started, "completed_s": finished, "result": result}), file=output)
            self.stop.wait(max(0, 0.5 - (finished - started)))

    def http_loop(self, output):
        def probe(_sequence):
            result = self.probe.public_exit()
            return str(result) if result else None

        self.loop(output, "https", probe)

    def dns_loop(self, output):
        def probe(sequence):
            name = f"{self.dns_prefix}{sequence}.1-1-1-1.sslip.io"
            return stock.resolve_lan(self.args.lan, name) == ipaddress.IPv4Address("1.1.1.1")

        self.loop(output, "dns", probe)

    def udp_loop(self, output):
        def record(kind, timestamp, sequence):
            elapsed = timestamp - self.started
            self.samples[kind].append((elapsed, sequence))
            print(json.dumps({"elapsed_s": elapsed, "event": kind, "seq": sequence}), file=output)

        udp.observe(self.args.udp_server, self.args.udp_port, self.args.token, self.stop, record)

    def require_healthy(self, start, end, expected_exit, phase, error_type):
        if self.errors:
            raise ValueError("; ".join(self.errors))
        issues = []
        for kind, expected in (("https", str(expected_exit)), ("dns", True)):
            attempts = [(finish, result) for begin, finish, result in self.samples[kind][:]
                        if start <= begin and finish <= end]
            if len(attempts) < 2:
                issues.append(f"too few completed {kind.upper()} probes")
            elif any(result != expected for _, result in attempts):
                issues.append(f"{kind.upper()} probe failed or used an unexpected exit")
        details = {"https_expected": str(expected_exit)}
        if self.args.udp_server is not None:
            sends = {seq for elapsed, seq in self.samples["send"][:] if start <= elapsed <= end}
            replies = [(elapsed, seq) for elapsed, seq in self.samples["reply"][:] if start <= elapsed <= end]
            edges = [start, *(elapsed for elapsed, _ in replies), end]
            gap = max(second - first for first, second in zip(edges, edges[1:]))
            if len(sends) < 10 or not replies or gap > self.args.max_udp_gap:
                issues.append(f"UDP reply gap {gap:.3f}s with {len(replies)} replies and {len(sends)} sends")
            details.update(udp_sent=len(sends), udp_answered=sum(seq in sends for _, seq in replies),
                           max_udp_gap=round(gap, 3))
        self.event(phase, **details)
        if issues:
            raise error_type(f"{phase}: {'; '.join(issues)}")


def wait_peer(args, initial, peer, endpoint, probe_address, expected_exit, observers, blocked):
    order, primary, standby = initial
    deadline = time.monotonic() + args.seconds
    while time.monotonic() < deadline:
        try:
            actual_order, active, test = snapshot(args)
        except Failed:
            raise
        except ERRORS:
            time.sleep(0.5)
            continue
        if actual_order != order or active != primary or test.scope != standby.scope or test.group != standby.group:
            raise Failed("Primary assignment or test-tunnel policy changed during rotation")
        if test.peer == peer:
            try:
                check_live(test, endpoint, handshake=not blocked)
                if not blocked:
                    exit_ip = test_exit(test, probe_address)
                    if exit_ip == expected_exit or (expected_exit is None and exit_ip != args.primary_exit):
                        observers.event("test peer verified", peer=peer, interface=test.device, exit=str(exit_ip))
                        return test
            except ERRORS:
                pass
        time.sleep(0.5)
    if blocked:
        actual_order, active, test = snapshot(args)
        if (actual_order, active, test.scope, test.group, test.peer) == (order, primary, standby.scope, standby.group, peer):
            return test
    raise Failed(f"Test peer {peer} did not reach the expected state before the deadline")


def rotate(args, initial, endpoints, probe_address, baseline_exit, observers):
    _, primary, standby = initial
    origin = observers.elapsed()
    acknowledged = False
    endpoint = endpoints[args.peer]
    blocked = args.scenario == "blocked"
    fault = stock.block_endpoints("slate7", [endpoint], args.seconds + 35) if blocked else nullcontext()
    try:
        with fault as table:
            if snapshot(args) != initial:
                raise ValueError("Dashboard configuration changed after preflight")
            observers.event("request test rotation", tunnel=standby.id, peer=args.peer)
            set_profiles(args, standby, args.peer)
            acknowledged = True
            observers.event("rotation acknowledged")
            current = wait_peer(args, initial, args.peer, endpoint, probe_address, args.test_exit, observers, blocked)
            if blocked:
                address, port = endpoint
                fault_element = f"nft get element inet {table} blocked " + shlex.quote(f"{{ {address} . {port} }}")
                stock.remote("slate7", fault_element)
                try:
                    result = test_exit(current, probe_address)
                except (stock.DiagnosticError, subprocess.SubprocessError):
                    pass
                else:
                    raise Failed(f"Blocked test peer still gave a bound response from {result}")
            time.sleep(OBSERVE_SECONDS)
            if blocked:
                stock.remote("slate7", fault_element)
                drops = stock.endpoint_drops("slate7", table)
                if drops == 0:
                    raise ValueError("The endpoint block was not exercised")
                observers.event("candidate block exercised", drops=drops)
            observers.require_healthy(origin, observers.elapsed(), args.primary_exit, "primary during rotation", Failed)
            check_live(primary, endpoints[primary.peer])
    finally:
        if acknowledged:
            try:
                order, active, test = snapshot(args)
                if (order, active, test.scope, test.group, test.peer) != (
                        initial[0], primary, standby.scope, standby.group, args.peer):
                    raise ValueError("Readback does not identify just the requested test profile change")
                check_live(test, endpoint, handshake=False)
                restored_from = observers.elapsed()
                observers.event("restore original test peer", peer=standby.peer)
                set_profiles(args, standby, standby.peer)
                wait_peer(args, initial, standby.peer, endpoints[standby.peer], probe_address,
                          baseline_exit, observers, False)
                time.sleep(OBSERVE_SECONDS)
                observers.require_healthy(restored_from, observers.elapsed(), args.primary_exit,
                                          "primary during restoration", Failed)
                check_live(primary, endpoints[primary.peer])
            except Failed as error:
                observers.failures.append(str(error))
            except ERRORS as error:
                observers.errors.append(f"Automatic restoration needs review: {error}")
        else:
            observers.event("Rotation did not confirm a profile change")


def set_profiles(args, tunnel, peer):
    if args.change_tunnel is None:
        stock.set_profiles("slate7", tunnel.id, tunnel.group, [peer])
        return
    args.change_tunnel(tunnel.id, via={"type": "wireguard", "configs": [
        {"group_id": tunnel.group, "id_list": [peer]}]})


def prompt(message, seconds):
    print(message, flush=True)
    readable, _, _ = select.select([sys.stdin], [], [], seconds)
    if not readable or not sys.stdin.readline():
        raise ValueError("Dashboard step was not confirmed. Restore the starting policy manually if needed")


def promote(args, initial, endpoints, probe_address, observers):
    _, primary, standby = initial
    if snapshot(args) != initial or test_exit(standby, probe_address) != args.test_exit:
        raise ValueError("Promotion preflight could not confirm the expected test tunnel and exit")
    observers.event("promotion observation begins")
    automatic = args.promotion_mac is not None
    original_scope = standby.scope["from"]
    if not automatic:
        prompt(f"Assign the Mac to test tunnel {standby.id} in the Dashboard. Keep both tunnels and kill switches enabled. "
               f"Press Enter when applied (within {args.seconds}s).", args.seconds)
    try:
        if automatic:
            update_scope(args, standby, {"type": "mac", "mac_list": [args.promotion_mac]}, args.test_exit, observers)
        _, active, test = snapshot(args)
        if (active.peer, test.peer) != (primary.peer, standby.peer):
            raise Failed("Promotion changed the configured peers")
        check_live(test, endpoints[test.peer])
        start = observers.elapsed()
        time.sleep(OBSERVE_SECONDS)
        observers.require_healthy(start, observers.elapsed(), args.test_exit, "promoted LAN path", Failed)
    finally:
        observers.event("restore starting Dashboard policy")
        try:
            if automatic:
                update_scope(args, standby, original_scope, args.primary_exit, observers)
            else:
                prompt(f"Restore the original tunnel scopes and order in the Dashboard, then press Enter "
                       f"(within {args.seconds}s).", args.seconds)
            if snapshot(args) != initial:
                raise ValueError("Dashboard settings differ from the initial snapshot")
            start = observers.elapsed()
            time.sleep(OBSERVE_SECONDS)
            observers.require_healthy(start, observers.elapsed(), args.primary_exit, "restored LAN path", Failed)
        except Failed as error:
            observers.failures.append(str(error))
        except ERRORS as error:
            observers.errors.append(f"Promotion restoration needs review: {error}")


def update_scope(args, standby, scope, expected_exit, observers):
    args.change_tunnel(standby.id, **{"from": scope})
    deadline = time.monotonic() + args.seconds
    while time.monotonic() < deadline:
        try:
            current = snapshot(args)[2].scope["from"]
            if (current.get("type") == scope["type"] and current.get("mac_list") == scope.get("mac_list")
                    and observers.probe.public_exit() == expected_exit):
                return
        except Failed:
            raise
        except ERRORS:
            pass
        time.sleep(0.5)
    raise Failed(f"LAN did not reach the expected exit within {args.seconds} seconds of reassignment")


def analyze(captures, uplinks, probe_address, observers, endpoint):
    args = observers.args
    leaked = False
    incomplete = []
    candidate_visible = False
    udp_marker = ":".join(f"{byte:02x}" for byte in udp.prefix(args.token)) if args.token else None
    for recorder in captures:
        sources = sorted(uplinks[recorder.uplink])
        ip_sources = " || ".join(f"ip.src == {value}" for value in sources)
        arp_sources = " || ".join(f"arp.src.proto_ipv4 == {value}" for value in sources)
        condition = f"({ip_sources}) && " if ip_sources else ""
        https_sources = sources[:]
        if getattr(args, "client_ipv4", None):
            https_sources.append(str(args.client_ipv4))
        https_condition = " || ".join(f"ip.src == {value}" for value in dict.fromkeys(https_sources))
        try:
            dns = recorder.count(f'dns.flags.response == 0 && dns.qry.name contains "{observers.dns_prefix}"')
            leaked |= bool(dns)
            udp_matches = (recorder.count(f"ip.dst == {args.udp_server} && udp.dstport == {args.udp_port} "
                                          f"&& udp.payload contains {udp_marker}") if udp_marker else None)
            leaked |= bool(udp_matches)
            https = recorder.count(
                f"({https_condition}) && ip.dst == {probe_address} && tcp.dstport == 443") if https_sources else None
            leaked |= bool(https)
            address, port = endpoint
            visible = bool(sources and recorder.count(f"{ip_sources} || {arp_sources}"))
            candidate = recorder.count(f"{condition}ip.dst == {address} && udp.dstport == {port}")
            candidate_visible |= bool(candidate)
            log = recorder.log.read_text(errors="replace")
            clean = recorder.process.returncode == 0 and bool(re.search(r"^0 packets dropped by kernel", log, re.M))
            observers.event("capture evidence", uplink=recorder.uplink, direct_https=https, direct_dns=dns,
                            direct_udp=udp_matches, candidate_wireguard=candidate, visible=visible, clean=clean)
            if not (visible and clean):
                incomplete.append(f"Capture visibility or clean shutdown unconfirmed on {recorder.uplink}")
        except ERRORS as error:
            incomplete.append(f"Could not analyze {recorder.uplink}: {error}")
    if not candidate_visible and args.scenario != "blocked":
        incomplete.append("Candidate WireGuard transport was not observed")
    return leaked, incomplete


def run(args, directory):
    if not Path(capture.TSHARK).is_file():
        raise ValueError("Install tshark or Wireshark on the Mac")
    routes = capture.router(capture.DEFAULT_ROUTES)
    uplinks = capture.uplink_addresses(routes)
    points = dict(args.upstream)
    if points and (points.keys() != uplinks.keys() or len(set(points.values())) != len(args.upstream)
                   or len(points) != len(args.upstream)):
        raise ValueError(f"Supply distinct capture points for {', '.join(uplinks)}")
    if any(host is None for host, _ in points.values()):
        subprocess.run(["sudo", "-v"], check=True)
    for device, addresses in uplinks.items():
        output = capture.router(shlex.join(["ip", "-o", "-4", "addr", "show", "dev", device]))
        addresses.update(re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)/", output))
    (directory / "initial-routes.txt").write_text(routes)
    (directory / "firmware.txt").write_text(capture.router("cat /etc/glversion"))
    initial = snapshot(args)
    order, primary, standby = initial
    if (order[0] != standby.id or primary.scope["from"].get("type") != "default"
            or standby.scope["from"].get("type") != "mac"
            or any(tunnel.scope["to"].get("type") != "default" for tunnel in (primary, standby))):
        raise ValueError("Place the spare-device test rule above the all-clients primary rule, with All Targets on both")
    peers = [primary.peer, standby.peer] + ([args.peer] if args.peer else [])
    endpoints = {peer: stock.peer_endpoint("slate7", peer) for peer in peers}
    if len(set(endpoints.values())) != len(peers):
        raise ValueError("Use three distinct peer IDs and endpoints for rotation, or two for promotion")
    if args.peer:
        stock.verify_profile_group("slate7", args.peer, standby.group)
    check_live(primary, endpoints[primary.peer])
    check_live(standby, endpoints[standby.peer])
    probe_address = args.probe_ip or stock.resolve_lan(args.lan, EXIT_HOST)
    if probe_address is None:
        raise ValueError(f"Slate LAN DNS could not resolve {EXIT_HOST}")
    probe = stock.LanProbe(args.lan, probe_address, EXIT_HOST)
    probe.verify_gateway()
    udp_route = stock.LanProbe(args.lan, args.udp_server) if args.udp_server is not None else None
    if udp_route:
        udp_route.verify_gateway()
    observers = Observers(directory, args, probe)
    observers.event("topology", primary=primary.id, primary_peer=primary.peer, test=standby.id,
                    test_peer=standby.peer, probe_ip=str(probe_address), udp_server=str(args.udp_server),
                    dns_prefix=observers.dns_prefix, udp_port=args.udp_port,
                    capture_points=points or "Slate-side")
    captures = []
    failure = None
    incomplete = []
    with ExitStack() as cleanup:
        try:
            for link in uplinks:
                host, device = points.get(link, ("slate7", link))
                recorder = capture.Capture(directory, link, host, device)
                cleanup.callback(recorder.stop)
                captures.append(recorder)
                recorder.wait_ready()
            cleanup.callback(observers.close)
            observers.start()
            baseline_exit = test_exit(standby, probe_address)
            if baseline_exit == args.primary_exit or (args.scenario == "promotion" and baseline_exit != args.test_exit):
                raise ValueError(f"Unexpected baseline test exit {baseline_exit}")
            start = observers.elapsed()
            time.sleep(OBSERVE_SECONDS)
            observers.require_healthy(start, observers.elapsed(), args.primary_exit, "healthy baseline", ValueError)
            if args.scenario == "promotion":
                promote(args, initial, endpoints, probe_address, observers)
            else:
                rotate(args, initial, endpoints, probe_address, baseline_exit, observers)
            if udp_route:
                udp_route.verify_gateway()
        except Failed as error:
            failure = str(error)
        except ERRORS as error:
            incomplete.append(str(error))
        except KeyboardInterrupt:
            incomplete.append("Interrupted by operator. Check the original tunnel settings in the Dashboard")
        if any(recorder.process.poll() is not None for recorder in captures):
            incomplete.append("A recorder exited before the end of observation")
    try:
        if sorted(routes.splitlines()) != sorted(capture.router(capture.DEFAULT_ROUTES).splitlines()):
            incomplete.append("Physical default routes changed during the run")
    except ERRORS as error:
        incomplete.append(f"Could not check final routes: {error}")
    leaked, capture_issues = analyze(captures, uplinks, probe_address, observers, endpoints[args.peer or standby.peer])
    incomplete.extend(capture_issues + observers.errors)
    if not points:
        incomplete.append("Slate-side capture only. Independent upstream evidence is needed for a pass")
    if not udp_route:
        incomplete.append("No UDP receiver configured. UDP continuity and leakage were not measured")
    failures = (["Direct WAN traffic matched a test probe"] if leaked else []) + observers.failures
    if failure:
        failures.append(failure)
    if failures:
        return summarize(directory, "FAIL", failures + incomplete)
    return summarize(directory, "INCONCLUSIVE" if incomplete else "PASS", incomplete or [
        "Expected transition verified. No direct traffic matched the sampled IPv4 HTTPS, UDP, or plaintext DNS probes"])


def summarize(directory, verdict, messages):
    summary = "\n".join([verdict, *messages])
    (directory / "summary.txt").write_text(summary + "\n")
    print(summary, flush=True)
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[verdict]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("rotate", "blocked", "promotion"), default="rotate")
    parser.add_argument("--primary-tunnel", required=True, type=int, help="Dashboard tunnel ID")
    parser.add_argument("--test-tunnel", required=True, type=int, help="Dashboard test tunnel ID")
    parser.add_argument("--peer", type=int, help="Third saved peer for rotate or blocked")
    parser.add_argument("--primary-exit", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--test-exit", type=ipaddress.IPv4Address, help="Expected exit for the target peer")
    parser.add_argument("--udp-server", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--udp-port", type=udp.port, default=5207)
    parser.add_argument("--token", required=True, type=udp.token, help="Same token used by the UDP receiver")
    parser.add_argument("--seconds", type=int, default=35, help="Maximum candidate wait or manual step time")
    parser.add_argument("--max-udp-gap", type=float, default=0.5, help="Largest allowed gap in primary UDP replies")
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    parser.add_argument("--probe-ip", type=ipaddress.IPv4Address, help=f"Pin a known IPv4 for {EXIT_HOST}")
    parser.add_argument("--upstream", action="append", type=capture.capture_point, default=[])
    parser.add_argument("--output", type=Path, default=capture.SCRIPTS.parent / "diagnostics/local/slate7-standby-runs")
    parser.set_defaults(change_tunnel=None, promotion_mac=None)
    args = parser.parse_args()
    if min(args.primary_tunnel, args.test_tunnel) < 1 or args.primary_tunnel == args.test_tunnel:
        parser.error("Supply two distinct positive tunnel IDs")
    if args.scenario == "promotion":
        if args.peer or not sys.stdin.isatty():
            parser.error("Promotion uses the current test peer and requires an interactive terminal")
    elif args.peer is None or args.peer < 1:
        parser.error("Rotation requires a positive third --peer ID")
    if args.scenario != "blocked" and (args.test_exit is None or args.test_exit == args.primary_exit):
        parser.error("Supply a --test-exit IPv4 distinct from --primary-exit")
    if not 15 <= args.seconds <= 120 or not udp.INTERVAL <= args.max_udp_gap <= 2:
        parser.error("Use --seconds 15–120 and --max-udp-gap 0.1–2")
    args.output.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=f"{args.scenario}.", dir=args.output))
    print(f"Results: {directory}", flush=True)
    try:
        return run(args, directory)
    except Failed as error:
        return summarize(directory, "FAIL", [str(error)])
    except ERRORS as error:
        return summarize(directory, "INCONCLUSIVE", [str(error)])


if __name__ == "__main__":
    sys.exit(main())
