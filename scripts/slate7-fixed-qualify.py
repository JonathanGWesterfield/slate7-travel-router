#!/usr/bin/env python3
"""Test protected VPN Fixed switching and recovery from the Slate LAN."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import importlib
import ipaddress
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time

scenario = importlib.import_module("slate7-scenario")
readiness = importlib.import_module("slate7-lab-check")
RemoteRecorder = importlib.import_module("slate7-fixed-capture").RemoteRecorder
batch, lab, stock, capture = scenario.batch, scenario.lab, scenario.stock, scenario.capture
HOST = batch.HOST
OUTPUT = capture.SCRIPTS.parent / "diagnostics/local/slate7-fixed-qualification"
WORKER_LIMIT = 310


def save_json(directory, filename, data):
    path = directory / filename
    staging = path.with_suffix(".json.partial")
    scenario.write_json(staging, data)
    staging.replace(path)


def active_rule(dashboard):
    rules = dashboard["tunnels"]
    if any(type(rule["enabled"]) is not bool for rule in rules):
        raise ValueError("Every Dashboard tunnel needs an explicit enabled flag")
    active, = (rule for rule in rules if rule["enabled"])
    default, = dashboard["default_tunnels"]
    if (default["enabled"] is not False or default["via"]["via"] != "novpn"
            or active["killswitch"] is not True or active["from"]["type"] != "default"
            or active["to"]["type"] != "default" or active["via"]["type"] != "wireguard"):
        raise ValueError("Expected one protected All Clients WireGuard rule with Enhanced Kill Switch")
    return active


def policy_without_selection(dashboard):
    active_id = active_rule(dashboard)["tunnel_id"]
    fields = batch.baseline_fields(dashboard)
    for rule in fields["tunnels"]:
        if rule["tunnel_id"] == active_id:
            group, = rule["via"]["configs"]
            # Copy the config before dropping the one permitted change.
            rule["via"]["configs"] = [{key: value for key, value in group.items() if key != "id_list"}]
    return fields


def wait_until(check, message, seconds=35):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = check()
        except lab.Failed:
            raise
        except (stock.DiagnosticError, subprocess.TimeoutExpired):
            result = None
        if result:
            return result
        time.sleep(0.5)
    raise lab.Failed(message)


def capture_points(args, uplinks):
    points = dict(args.upstream)
    if args.slate_side:
        return {link: (HOST, link) for link in uplinks}
    if (points.keys() != uplinks.keys() or len(points) != len(args.upstream)
            or len(set(points.values())) != len(points)):
        raise ValueError(f"Supply a distinct independent capture for each active WAN: {', '.join(uplinks)}")
    if (None, args.client_interface) in points.values():
        raise ValueError("The LAN Wi-Fi interface cannot serve as a WAN mirror")
    if any(not addresses for addresses in uplinks.values()):
        raise ValueError("Each WAN needs a known Slate IPv4 source")
    all_addresses = set().union(*uplinks.values())
    if len(all_addresses) != sum(map(len, uplinks.values())):
        raise ValueError("The WANs share an IPv4 source and cannot be distinguished")
    if any(host == str(args.lan) or host in all_addresses for host, _ in points.values()):
        raise ValueError("Use an upstream capture host outside the Slate")
    return points


class FixedRun:
    def __init__(self, args, directory, probe, original, observers):
        self.args, self.probe, self.original, self.observers = args, probe, original, observers
        self.directory = directory
        self.policy = policy_without_selection(original)
        rule = active_rule(original)
        self.tunnel, _, self.group, self.saved, self.a = stock.stock_state(HOST, rule, False)
        if self.saved[0] != self.a or self.a == args.peer:
            raise ValueError("Connect the first saved profile and choose a different peer for the test")
        self.b = args.peer
        stock.verify_profile_group(HOST, self.b, self.group)
        self.endpoints = {peer: stock.peer_endpoint(HOST, peer) for peer in (self.a, self.b)}
        if len(set(self.endpoints.values())) != 2:
            raise ValueError("The two profiles must use distinct WireGuard endpoints")
        self.guard = None

    def stage_recovery(self):
        self.guard.upload("fixed.json", json.dumps({"tunnel": self.tunnel, "group": self.group,
                                                   "peer": self.a,
                                                   "alternate": self.b}))
        self.guard.upload("restore-fixed.json", batch.rpc_message("set_tunnel", {
            "enabled": True, "tunnel_id": self.tunnel,
            "via": {"type": "wireguard", "configs": [{"group_id": self.group, "id_list": self.saved}]},
        }))

    def stage(self):
        selector = self.args.selector_binary.read_bytes()
        digest = hashlib.sha256(selector).hexdigest()
        path = shlex.quote(f"{self.guard.remote_dir}/wg-selector")
        stock.remote(HOST, f"umask 077; base64 -d > {path} && chmod 700 {path}",
                     payload=base64.b64encode(selector).decode())
        if stock.remote(HOST, f"sha256sum {path}").split()[0] != digest:
            raise ValueError("The staged selector digest differs from the local build")
        version = batch.guard_command(self.guard.remote_dir, "selector", timeout=15,
                                      extra=("--version",)).strip()
        if not version.startswith("wg-selector "):
            raise ValueError("The staged selector did not report its version")
        scenario.write_json(self.directory / "selector-build.json", {"sha256": digest, "version": version})

    def select(self, peer, code=0, write=True):
        if self.guard.failed.is_set():
            raise ValueError("Router rollback heartbeat failed")
        command = shlex.join(["sh", f"{self.guard.remote_dir}/guard.sh", "selector",
                              "vpn-fixed", str(peer), "--probe-ip", str(self.probe.https_address), "--json"])
        self.observers.event("select fixed", peer=peer)
        result = subprocess.run(capture.SSH + [HOST, command], capture_output=True, text=True, timeout=50)
        self.observers.event("selector response", peer=peer, exit_code=result.returncode,
                             response=result.stdout.strip(), error=result.stderr.strip())
        if result.returncode != code:
            raise lab.Failed(f"Selector request for {peer} returned {result.returncode}; expected {code}")
        reply = json.loads(result.stdout)
        address, port = self.endpoints[peer]
        if (reply["requested_peer"] != peer or reply["rpc"] != ("acknowledged" if write else "not-sent")
                or (type(reply["ack_ms"]) is int) != write or reply["saved_order"] != [peer]
                or reply["live_peer"] != peer or reply["endpoint"] != f"{address}:{port}"
                or reply["pending_peer"] is not None or reply["lan_path"] != "unverified"
                or (reply["router_exit"] is None) != (code != 0)
                or (code == 0 and reply["handshake_seen"] is not True)):
            raise lab.Failed(f"Selector evidence for {peer} did not match the fixed selection")
        self.verify_pin(peer)
        return reply

    def verify_pin(self, peer, order=None):
        order = [peer] if order is None else order
        dashboard = stock.rpc(HOST, "get_tunnel", {})
        rule = active_rule(dashboard)
        config, = rule["via"]["configs"]
        if (policy_without_selection(dashboard) != self.policy or config["id_list"] != order
                or stock.saved_profiles(HOST, self.tunnel, self.group) != order):
            raise lab.Failed("Protected policy or saved selection does not match the expected state")
        stock.verify_live_endpoint(HOST, peer, rule["via"]["via"], self.endpoints[peer])

    def verify_restored(self):
        if batch.baseline_fields(stock.rpc(HOST, "get_tunnel", {})) != batch.baseline_fields(self.original):
            raise lab.Failed("Original Dashboard policy did not restore")
        self.verify_pin(self.a, self.saved)

    def lan_state(self, peer):
        dashboard = stock.rpc(HOST, "get_tunnel", {})
        rule = active_rule(dashboard)
        if policy_without_selection(dashboard) != self.policy:
            raise lab.Failed("Protected Dashboard policy changed during LAN verification")
        live, handshake = stock.peer_state(HOST, self.tunnel, rule["via"]["via"])
        name = f"{self.observers.dns_prefix}check-{time.time_ns()}.1-1-1-1.sslip.io"
        dns = stock.resolve_lan(self.args.lan, name) == ipaddress.IPv4Address("1.1.1.1")
        exit_address = self.probe.public_exit()
        return (exit_address, dns) if live == peer and handshake else (None, dns)

    def healthy(self, peer, expected=None, seconds=35):
        def check():
            exit_address, dns = self.lan_state(peer)
            return exit_address if dns and exit_address and (expected is None or exit_address == expected) else None

        actual = wait_until(check, f"LAN HTTPS exit and fresh DNS did not recover on peer {peer}", seconds)
        self.observers.event("LAN verified", peer=peer, public_ipv4=str(actual), fresh_dns=True)
        return actual

    def blocked(self, table, peer):
        address, port = self.endpoints[peer]
        stock.remote(HOST, f"nft get element inet {table} blocked "
                     + shlex.quote(f"{{ {address} . {port} }}"))
        drops = stock.endpoint_drops(HOST, table)
        if not drops:
            raise lab.Failed(f"Blocking peer {peer} did not drop WireGuard traffic")
        self.observers.event("endpoint still blocked", peer=peer, drops=drops)
        return drops

    def wait_down(self, table):
        def check():
            name = f"{self.observers.dns_prefix}outage-{time.time_ns()}.1-1-1-1.sslip.io"
            return (not self.probe.https_works() and
                    stock.resolve_lan(self.args.lan, name) is None and
                    stock.endpoint_drops(HOST, table))

        wait_until(check, "Could not prove LAN HTTPS and fresh DNS failed while the endpoint was blocked", 12)

    def cases(self, report, exit_a):
        def passed(case):
            report["cases"][case] = "PASS"
            save_json(self.directory, "qualification.json", report)

        self.select(self.a, write=self.saved != [self.a])
        reply_b = self.select(self.b)
        exit_b = self.healthy(self.b, ipaddress.IPv4Address(reply_b["router_exit"]))
        if exit_b == exit_a:
            raise lab.Failed("Profiles A and B returned the same public IPv4")
        self.select(self.a)
        self.healthy(self.a, exit_a)
        passed("A-B-A")

        with stock.block_endpoints(HOST, [self.endpoints[self.b]], 125) as table:
            self.select(self.b, code=3)
            self.wait_down(table)
            first_drops = self.blocked(table, self.b)
            self.select(self.b, code=3, write=False)
            self.wait_down(table)
            if self.blocked(table, self.b) <= first_drops:
                raise lab.Failed("The pinned peer did not keep trying its blocked endpoint")
        self.healthy(self.b, exit_b)
        self.verify_pin(self.b)
        passed("unavailable-B-and-same-pin-recovery")
        self.select(self.a)
        self.healthy(self.a, exit_a)

        with stock.block_endpoints(HOST, [self.endpoints[self.a]], 80) as table:
            self.wait_down(table)
            first_drops = self.blocked(table, self.a)
            self.select(self.b)
            self.healthy(self.b, exit_b)
            if self.blocked(table, self.a) < first_drops:
                raise lab.Failed("The original endpoint block counter reset during recovery")
        passed("commanded-recovery-with-A-blocked")


def capture_report(directory, state):
    actual, missing, leaks = {}, [], []
    wireguard = {"profile A WireGuard": False, "profile B WireGuard": False}
    for link, sources in state["uplinks"].items():
        observation = state["observations"].get(link, {})
        findings, incomplete, frames = scenario.score_capture(
            directory, link, {**observation, "sources": sources}, state["targets"], scenario.packet_matches)
        wireguard["profile A WireGuard"] |= bool(frames.get("primary WireGuard"))
        path = directory / f"{link}.pcap"
        if path.is_file() and sources:
            address, port = state["targets"]["candidate_endpoint"]
            source = " || ".join(f"ip.src == {ip}" for ip in sources)
            matches, issue = scenario.packet_matches(path, f"({source}) && ip.dst == {address} && udp.dstport == {port}")
            if matches:
                frames["profile B WireGuard"] = matches
                wireguard["profile B WireGuard"] = True
            if issue:
                incomplete.append(f"{link}: profile B WireGuard: {issue}")
        if observation.get("error"):
            incomplete.append(observation["error"])
        actual[link] = {name: len(matches) for name, matches in frames.items()}
        leaks.extend(findings)
        missing.extend(incomplete)
    missing.extend(f"No encrypted traffic observed for {name}" for name, seen in wireguard.items() if not seen)
    if not state["routes_stable"]:
        missing.append("Active WAN routes or addresses changed or were unverified")
    if not state.get("scenario_complete"):
        missing.append("All three cases and local restoration must be verified")
    return {"independent": state["independent"], "matches": actual, "leaks": leaks, "missing": missing,
            "verdict": "FAIL" if leaks else "INCONCLUSIVE" if missing or not state["independent"] else "PASS"}


def collect_remote(directory, state):
    for link, row in state["remote"].items():
        observation = state["observations"].get(link, {})
        if observation.get("exit_code") is not None and (directory / f"{link}.pcap").is_file():
            continue
        recorder = RemoteRecorder.reopen(capture.SSH, directory, link, row)
        state["observations"][link] = recorder.collect(row.get("required_seconds"))
        save_json(directory, "capture-state.json", state)


def slate_wifi(lan, interface):
    route = readiness.route_to(lan)
    ports = subprocess.check_output(["networksetup", "-listallhardwareports"], text=True, timeout=4)
    if (route.get("interface") != interface or "GATEWAY" in route.get("flags", "")
            or f"Hardware Port: Wi-Fi\nDevice: {interface}\n" not in ports):
        raise ValueError("Connect the Mac to the Slate LAN Wi-Fi")
    return ipaddress.IPv4Address(subprocess.check_output(
        ["ipconfig", "getifaddr", interface], text=True, timeout=4).strip())


def run(args, directory, report):
    if not Path(capture.TSHARK).is_file():
        raise ValueError("tshark is required to verify capture evidence")
    if args.slate_side:
        client = slate_wifi(args.lan, args.client_interface)
    else:
        client = readiness.wifi_path(args)
    readiness.verify_admin(lambda command: readiness.lan_ssh(args.lan, client, command), args.lan, client)
    probe = stock.lan_probe(args.lan, host=stock.EXIT_PROBE_HOST)
    if readiness.route_to(probe.https_address).get("interface") != args.client_interface:
        raise ValueError("The HTTPS test route changed away from Slate LAN Wi-Fi")
    stock.remote(HOST, "test ! -e /tmp/slate7-standby-active && test ! -e /var/lock/wg-selector-fixed.pending")
    original = stock.rpc(HOST, "get_tunnel", {})
    observers = lab.Observers(directory, args, probe)
    fixed = FixedRun(args, directory, probe, original, observers)
    routes = capture.router(capture.DEFAULT_ROUTES)
    uplinks = capture.uplink_sources(routes, capture.router)
    points = capture_points(args, uplinks)
    report["wan_capture_points"] = points
    boot_id = "" if args.slate_side else capture.router(f"cat {capture.BOOT_ID}").strip()
    recorders, local_active = {}, {}
    observed_until = None
    targets = {"https": str(probe.https_address), "dns_prefix": observers.dns_prefix, "client": str(client),
               "primary_endpoint": [str(fixed.endpoints[fixed.a][0]), fixed.endpoints[fixed.a][1]],
               "candidate_endpoint": [str(fixed.endpoints[fixed.b][0]), fixed.endpoints[fixed.b][1]]}
    state = {"targets": targets, "independent": not args.slate_side,
             "uplinks": {link: sorted(sources) for link, sources in uplinks.items()},
             "observations": {}, "remote": {}, "routes_stable": False}
    save_json(directory, "targets.json", targets)

    def score_finished():
        if recorders:
            try:
                current_routes = capture.router(capture.DEFAULT_ROUTES)
                state["routes_stable"] = (
                    current_routes == routes and capture.uplink_sources(current_routes, capture.router) == uplinks)
            except lab.ERRORS:
                pass
            state["scenario_complete"] = len(report["cases"]) == 3 and report["restored"]
            for link, recorder in recorders.items():
                if isinstance(recorder, RemoteRecorder):
                    if observed_until is not None:
                        state["remote"][link]["required_seconds"] = recorder.minimum_duration(observed_until)
                else:
                    state["observations"][link] = {"exit_code": recorder.process.returncode,
                                                  "active_at_end": local_active.get(link, False)}
            save_json(directory, "capture-state.json", state)
            save_json(directory, "qualification.json", report)
            # Router restoration and its local evidence precede any attempt
            # to contact a WAN capture host.
            collect_remote(directory, state)
            report["capture"] = capture_report(directory, state)

    with ExitStack() as cleanup:
        cleanup.callback(score_finished)
        for link, (host, device) in points.items():
            sources = sorted({*uplinks[link], str(client)})
            bpf = "ip and (" + " or ".join(f"host {source}" for source in sources) + ")"
            if host is not None and not args.slate_side:
                recorder = RemoteRecorder(capture.SSH, directory, link, host,
                                          args.capture_helper, device, boot_id, bpf)
                state["remote"][link] = recorder.manifest()
                save_json(directory, "capture-state.json", state)
            else:
                recorder = capture.Capture(directory, link, host, device, (bpf,), snaplen=512)
                cleanup.callback(recorder.stop)
                recorder.wait_ready()
            recorders[link] = recorder
        if not args.slate_side:
            from_host = lambda command: readiness.lan_ssh(args.lan, client, command)
            lab_check = readiness.collector.check_udp_receiver
            lab_check(args, source=client)
        else:
            from_host = capture.router
        gateways = dict(readiness.wan_gateways(routes))
        for link, gateway in gateways.items():
            from_host(shlex.join(["ping", "-I", link, "-c", "1", "-W", "1", gateway]) + " || true")
        for link, recorder in recorders.items():
            if link not in gateways or not uplinks[link]:
                raise ValueError(f"Cannot verify the IPv4 capture path for {link}")
            source = " || ".join(f"ip.src == {ip}" for ip in sorted(uplinks[link]))
            ping = f"({source}) && ip.dst == {gateways[link]} && icmp.type == 8"
            def unicast_visible():
                if isinstance(recorder, RemoteRecorder):
                    recorder.snapshot()
                return scenario.packet_matches(recorder.pcap, ping)[0]

            try:
                wait_until(unicast_visible, f"Slate unicast traffic was not visible on {link} before mutation", 6)
            except lab.Failed as error:
                raise ValueError(str(error)) from error
        if capture.router(capture.DEFAULT_ROUTES) != routes:
            raise ValueError("WAN routes changed before the test")
        observers.start()
        cleanup.callback(observers.close)
        exit_a = fixed.healthy(fixed.a)
        guard = batch.RouterGuard(original, directory)
        fixed.guard = guard
        fixed.stage_recovery()
        guard.arm()
        try:
            fixed.stage()
            fixed.cases(report, exit_a)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            try:
                guard.restore()
                fixed.verify_restored()
                readiness.verify_admin(lambda cmd: readiness.lan_ssh(args.lan, client, cmd), args.lan, client)
                report["restored"] = True
                report["restoration"]["policy"] = "PASS"
                save_json(directory, "qualification.json", report)
                try:
                    fixed.healthy(fixed.a, exit_a, seconds=60)
                    report["restoration"]["lan"] = "PASS"
                except lab.Failed as error:
                    report["restoration"]["lan_detail"] = str(error)
            finally:
                observed_until = time.monotonic()
                local_active = {link: recorder.process.poll() is None for link, recorder in recorders.items()
                                if not isinstance(recorder, RemoteRecorder)}
    if observers.errors:
        raise ValueError("; ".join(observers.errors))


def run_worker(args, directory):
    report = {"cases": {}, "restored": False, "capture": {"verdict": "INCONCLUSIVE"},
              "restoration": {"policy": "UNVERIFIED", "lan": "UNVERIFIED"}}
    save_json(directory, "qualification.json", report)
    (directory / "worker.pid").write_text(f"{os.getpid()}\n")

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt()

    def watch():
        while not finished.wait(0.5):
            if (directory / "recover.request").exists():
                os.kill(os.getpid(), signal.SIGTERM)
                return

    finished = threading.Event()
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGALRM, interrupt)
    thread = threading.Thread(target=watch, daemon=True)
    thread.start()
    try:
        signal.setitimer(signal.ITIMER_REAL, WORKER_LIMIT)
        with capture.local_lab_lock():
            run(args, directory, report)
    except lab.Failed as error:
        report["functional_verdict"] = "FAIL"
        report["error"] = str(error)
    except (KeyboardInterrupt, *lab.ERRORS) as error:
        report["error"] = str(error) or type(error).__name__
    finally:
        finished.set()
        signal.setitimer(signal.ITIMER_REAL, 0)
    report.setdefault("functional_verdict",
                      "PASS" if len(report["cases"]) == 3 and report["restored"]
                      and report["restoration"]["lan"] == "PASS" and "error" not in report
                      else "INCONCLUSIVE")
    report["complete"] = True
    save_json(directory, "qualification.json", report)
    print(json.dumps(report, indent=2), flush=True)
    return int(report["functional_verdict"] != "PASS" or report["capture"]["verdict"] == "FAIL"
               or (not args.slate_side and report["capture"]["verdict"] != "PASS"))


def recorded_directory(path):
    directory = path.resolve()
    if directory.parent != OUTPUT.resolve() or not directory.is_dir() or not directory.name.startswith("fixed."):
        raise ValueError("Use a printed fixed-profile run directory")
    return directory


def resume_command(action, directory):
    directory = recorded_directory(directory)
    report_path = directory / "qualification.json"
    report = json.loads(report_path.read_text()) if report_path.is_file() else {}
    if action == "status":
        log = directory / "progress.log"
        if log.is_file():
            print("".join(log.read_text(errors="replace").splitlines(keepends=True)[-18:]), end="")
        print(json.dumps(report, indent=2))
        return 0
    if action == "collect":
        if not report.get("complete"):
            raise ValueError("Wait for the worker to finish or request local recovery before collecting")
        state = json.loads((directory / "capture-state.json").read_text())
        collect_remote(directory, state)
        report["capture"] = capture_report(directory, state)
        save_json(directory, "qualification.json", report)
        print(json.dumps(report["capture"], indent=2))
        return int(report["capture"]["verdict"] != "PASS")
    (directory / "recover.request").touch()
    owner = directory / "router-guard.txt"
    run_settings = directory / "runner.json"
    settings = json.loads(run_settings.read_text()) if run_settings.is_file() else {
        "lan": "192.168.8.1", "client_interface": "en0"}
    try:
        with capture.local_lab_lock():
            if not owner.is_file():
                report.setdefault("functional_verdict", "INCONCLUSIVE")
                report["complete"] = True
                save_json(directory, "qualification.json", report)
                print("The worker is stopped. No router rollback snapshot was staged.")
                return 0
            slate_wifi(ipaddress.IPv4Address(settings["lan"]), settings["client_interface"])
            print(batch.guard_command(owner.read_text().strip(), "restore", timeout=70).strip())
            report["restored"] = True
            restoration = report.setdefault("restoration", {})
            restoration["policy"] = "PASS"
            restoration.setdefault("lan", "UNVERIFIED")
            report.setdefault("functional_verdict", "INCONCLUSIVE")
            report["complete"] = True
            save_json(directory, "qualification.json", report)
            print("Router policy restoration was verified locally. Run LAN probes separately.")
    except ValueError as error:
        if "Another Slate lab session" not in str(error):
            raise
        print("Recovery requested. The local worker or its router watchdog will handle rollback.")
    return 0


def launch_worker(argv, directory):
    command = [sys.executable, "-u", str(Path(__file__).resolve()), *argv, "--worker", str(directory)]
    caffeinate = Path("/usr/bin/caffeinate")
    if caffeinate.is_file():
        command = [str(caffeinate), "-i", *command]
    with (directory / "progress.log").open("ab") as log:
        worker = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                  stderr=subprocess.STDOUT, start_new_session=True)
    return worker.pid


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__)
    control = parser.add_mutually_exclusive_group()
    control.add_argument("--status", type=Path, metavar="RUN_DIRECTORY")
    control.add_argument("--recover", type=Path, metavar="RUN_DIRECTORY")
    control.add_argument("--collect", type=Path, metavar="RUN_DIRECTORY")
    parser.add_argument("--selector-binary", type=Path)
    parser.add_argument("--peer", type=int, help="Alternate saved peer ID")
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    parser.add_argument("--client-interface", default="en0")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--slate-side", action="store_true", help="Functional diagnostic with on-Slate capture")
    mode.add_argument("--upstream", type=capture.capture_point, action="append", default=[],
                      help="Independent UPLINK=SSH_ALIAS:INTERFACE; repeat for every active WAN")
    parser.add_argument("--capture-helper", default="slate7-travel-router/scripts/slate7-capture-host.sh",
                        help="Path to the helper on each capture host, relative to the SSH login directory or absolute")
    parser.add_argument("--udp-server", type=ipaddress.IPv4Address)
    parser.add_argument("--udp-port", type=lab.udp.port, default=5207)
    parser.add_argument("--token", type=lab.udp.token)
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    for action in ("status", "recover", "collect"):
        if directory := getattr(args, action):
            try:
                return resume_command(action, directory)
            except lab.ERRORS as error:
                print(f"Fixed-profile lab: {error}", file=sys.stderr)
                return 1
    if (args.peer is None or not 0 < args.peer <= 2**32 - 1
            or args.selector_binary is None or not args.selector_binary.is_file()):
        parser.error("Supply a positive peer ID and an existing ARM64 selector binary")
    if not args.slate_side and not args.upstream:
        parser.error("Choose --slate-side or supply independent --upstream mappings")
    if any(host is None for _, (host, _) in args.upstream):
        parser.error("Use UPLINK=SSH_ALIAS:INTERFACE with a standalone capture host")
    if bool(args.udp_server) != bool(args.token) or (args.upstream and not args.udp_server):
        parser.error("Independent qualification requires both --udp-server and --token")
    if args.worker:
        return run_worker(args, recorded_directory(args.worker))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="fixed.", dir=OUTPUT))
    save_json(directory, "runner.json", {"lan": str(args.lan), "client_interface": args.client_interface})
    pid = launch_worker(argv, directory)
    print(f"Started detached fixed-profile worker {pid}. Evidence: {directory}", flush=True)
    print(f"Use --status {shlex.quote(str(directory))} to inspect progress.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
