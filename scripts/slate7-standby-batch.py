#!/usr/bin/env python3
"""Run the standby lab locally, even if the Mac loses Internet access."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import importlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time

lab = importlib.import_module("slate7-standby-test")
stock, capture, udp = lab.stock, lab.capture, lab.udp
HOST = "slate7"
ROOT = capture.SCRIPTS.parent / "diagnostics/local/slate7-standby-runs"
WORKER_LIMIT = 300
WAIT = 30
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"


class StopBatch(BaseException):
    """Stop the worker without letting a scenario handler consume its deadline."""


def log(message):
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), message, flush=True)


def rpc_message(method, settings):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "call",
                       "params": ["", "vpn-client", method, settings]})


def baseline_fields(dashboard):
    return {"tunnels": [{**{key: rule.get(key) for key in ("tunnel_id", "enabled", "killswitch", "from", "to")},
                         "via": {key: rule["via"].get(key) for key in ("type", "configs")}}
                        for rule in dashboard["tunnels"]],
            "default_tunnels": [{"enabled": rule["enabled"], "via": rule["via"]["via"]}
                                for rule in dashboard["default_tunnels"]]}


def guard_command(remote_dir, action, payload=None, timeout=10, extra=()):
    if not re.fullmatch(r"/tmp/slate7-standby\.[A-Za-z0-9]+", remote_dir):
        raise ValueError("Unexpected rollback directory on the Slate")
    command = shlex.join(["sh", f"{remote_dir}/guard.sh", action, *extra])
    result = subprocess.run(capture.SSH + [HOST, command], input=payload if payload is not None else "",
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise stock.DiagnosticError(f"Slate rollback guard {action} failed: {result.stderr.strip() or result.returncode}")
    return result.stdout


class RouterGuard:
    def __init__(self, dashboard, directory):
        self.stop = threading.Event()
        self.failed = threading.Event()
        self.thread = threading.Thread(target=self.refresh, daemon=True)
        self.remote_dir = stock.remote(HOST, "mktemp -d /tmp/slate7-standby.XXXXXX").strip()
        if not re.fullmatch(r"/tmp/slate7-standby\.[A-Za-z0-9]+", self.remote_dir):
            raise ValueError("Unexpected rollback directory on the Slate")
        baseline = baseline_fields(dashboard)
        self.upload("guard.sh", (capture.SCRIPTS / "slate7-standby-guard.sh").read_text())
        self.upload("baseline.json", json.dumps(baseline, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        for index, rule in enumerate(baseline["tunnels"]):
            original = {key: rule[key] for key in ("tunnel_id", "enabled", "from", "via")}
            self.upload(f"restore-{index}.json", rpc_message("set_tunnel", original))
        (directory / "router-guard.txt").write_text(self.remote_dir + "\n")

    def upload(self, filename, contents):
        stock.remote(HOST, "umask 077; cat > " + shlex.quote(f"{self.remote_dir}/{filename}"), payload=contents)

    def command(self, action, payload=None, timeout=10):
        return guard_command(self.remote_dir, action, payload, timeout)

    def arm(self):
        log(self.command("arm").strip())
        self.thread.start()

    def refresh(self):
        while not self.stop.wait(8):
            try:
                self.command("heartbeat", timeout=50)
            except lab.ERRORS as error:
                self.failed.set()
                log(f"Rollback heartbeat stopped: {error}")
                return

    def change(self, tunnel_id, **settings):
        if self.failed.is_set():
            raise stock.DiagnosticError("Awaiting Slate rollback after a lost heartbeat")
        message = rpc_message("set_tunnel", {"tunnel_id": tunnel_id, **settings})
        reply = json.loads(self.command("write", payload=message, timeout=20))
        if reply.get("result", {}).get("tunnel_id") != tunnel_id:
            raise stock.DiagnosticError(f"Slate did not acknowledge the configuration for rule {tunnel_id}")

    def restore(self):
        self.stop.set()
        self.thread.join(timeout=11)
        # The router's timer continues to retry if the Mac cannot reach it here.
        log(self.command("restore", timeout=70).strip())


def wait_for(action, message, seconds=WAIT):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = action()
            if value:
                return value
        except lab.ERRORS:
            pass
        time.sleep(0.5)
    raise ValueError(message)


def client_ipv4(probe):
    route = subprocess.check_output(["route", "-n", "get", str(probe.https_address)], text=True, timeout=4)
    interface = re.search(r"^\s*interface:\s*(\S+)", route, re.M)
    if not interface:
        raise ValueError("Could not identify the Mac's interface towards the Slate")
    return ipaddress.IPv4Address(subprocess.check_output(
        ["ipconfig", "getifaddr", interface[1]], text=True, timeout=4).strip())


def client_mac(probe):
    address = client_ipv4(probe)
    values = stock.remote(HOST, shlex.join(["ip", "neigh", "show", "to", str(address)]))
    matches = set(re.findall(rf"\blladdr ({MAC})\b", values.lower()))
    if len(matches) != 1:
        raise ValueError("Could not verify the Mac's current LAN address on the Slate")
    return matches.pop()


def preflight(args, directory):
    if not Path(capture.TSHARK).is_file():
        raise ValueError("Install tshark or Wireshark before starting the lab")
    dashboard = stock.rpc(HOST, "get_tunnel", {})
    rules = dashboard["tunnels"]
    defaults = dashboard["default_tunnels"]
    if len(defaults) != 1 or defaults[0]["enabled"] is not False or defaults[0]["via"]["via"] != "novpn":
        raise ValueError("Enhanced Kill Switch must be enabled before the lab")
    if [rule["tunnel_id"] for rule in rules] != [args.test_tunnel, args.primary_tunnel]:
        raise ValueError("The Slate must have exactly the specified rules, with standby above primary")
    standby, primary = rules
    for rule in rules:
        if rule["killswitch"] is not True or rule["via"]["type"] != "wireguard" or rule["to"]["type"] != "default":
            raise ValueError("Both rules must be WireGuard, with Kill Switch enabled and All Targets selected")
    if primary["enabled"] is not True or primary["from"]["type"] != "default":
        raise ValueError("The primary must be enabled and set to All Clients")
    primary_config, = primary["via"]["configs"]
    standby_config, = standby["via"]["configs"]
    for rule, config, expected in ((primary, primary_config, args.primary_peer), (standby, standby_config, args.standby_peer)):
        profiles = config["id_list"]
        if (not profiles or profiles[0] != expected
                or stock.saved_profiles(HOST, rule["tunnel_id"], config["group_id"]) != profiles):
            raise ValueError(f"Unexpected saved profiles on rule {rule['tunnel_id']}")
        if rule["enabled"] and stock.peer_state(HOST, rule["tunnel_id"], rule["via"]["via"])[0] != expected:
            raise ValueError(f"Rule {rule['tunnel_id']} is running a fallback profile. Reconnect its first profile before testing")
    stock.verify_profile_group(HOST, args.peer, standby_config["group_id"])
    endpoints = {peer: stock.peer_endpoint(HOST, peer) for peer in (args.primary_peer, args.standby_peer, args.peer)}
    if len(endpoints) != 3 or len(set(endpoints.values())) != 3:
        raise ValueError("The lab needs three profiles with distinct endpoints")
    routes = capture.uplink_addresses(capture.router(capture.DEFAULT_ROUTES))
    points = dict(args.upstream)
    if points and (points.keys() != routes.keys() or len(points) != len(args.upstream)
                   or len(set(points.values())) != len(points)):
        raise ValueError(f"Supply upstream capture mappings for {', '.join(routes)}")
    capture_check = directory / "capture-check"
    capture_check.mkdir()
    with ExitStack() as cleanup:
        for link in routes:
            host, device = points.get(link, (HOST, link))
            recorder = capture.Capture(capture_check, link, host, device)
            cleanup.callback(recorder.stop)
            recorder.wait_ready()
    args.probe_ip = stock.resolve_lan(args.lan, lab.EXIT_HOST)
    if not args.probe_ip:
        raise ValueError("The Slate did not resolve the HTTPS target before setup")
    probe = stock.LanProbe(args.lan, args.probe_ip, lab.EXIT_HOST)
    probe.verify_gateway()
    if args.udp_server:
        stock.LanProbe(args.lan, args.udp_server).verify_gateway()
    live_primary = lab.Tunnel(args.primary_tunnel, primary_config["group_id"], args.primary_peer, primary["via"]["via"], {})
    lab.check_live(live_primary, endpoints[args.primary_peer])
    args.primary_exit = lab.test_exit(live_primary, args.probe_ip)
    if probe.public_exit() != args.primary_exit:
        raise ValueError("The Mac is not starting on the expected primary VPN exit")
    args.promotion_mac = client_mac(probe)
    return dashboard, probe, endpoints, primary_config, standby_config


def prepare(args, guard, probe, endpoints, primary, standby):
    args.change_tunnel = guard.change
    if primary["id_list"] != [args.primary_peer]:
        log("Pinning primary to its current profile; allowing 30 seconds for recovery")
        guard.change(args.primary_tunnel, via={"type": "wireguard", "configs": [
            {"group_id": primary["group_id"], "id_list": [args.primary_peer]}]})
        time.sleep(5)
        wait_for(lambda: probe.public_exit() == args.primary_exit, "Primary did not recover during setup")
    # An unused locally administered address keeps real clients on the primary until promotion.
    neighbor_text = stock.remote(HOST, "ip neigh show")
    spare = "02:" + ":".join(f"{byte:02x}" for byte in secrets.token_bytes(5))
    if spare == args.promotion_mac or spare in neighbor_text.lower():
        raise ValueError("The temporary spare address is already in use")
    log("Preparing the standby rule; allowing 30 seconds for both exits to recover")
    guard.change(args.test_tunnel, enabled=True, **{"from": {"type": "mac", "mac_list": [spare]},
        "via": {"type": "wireguard", "configs": [{"group_id": standby["group_id"], "id_list": [args.standby_peer]}]}})

    def ready():
        _, active, test = lab.snapshot(args)
        if (active.peer, test.peer) != (args.primary_peer, args.standby_peer) or test.scope["from"].get("mac_list") != [spare]:
            return None
        for tunnel in (active, test):
            lab.check_live(tunnel, endpoints[tunnel.peer])
        return test if probe.public_exit() == args.primary_exit else None

    tunnel = wait_for(ready, "The two tunnels and primary LAN path did not recover during setup")
    exit_ip = wait_for(lambda: lab.test_exit(tunnel, args.probe_ip), "Standby did not obtain a public exit")
    if exit_ip == args.primary_exit:
        raise ValueError("Primary and standby returned the same exit")
    return exit_ip


def interrupted(signum, frame):
    raise StopBatch("Local deadline or stop signal reached; restoring the router")


def worker(args):
    directory = args.worker
    results = {}
    restored = None
    guard = None
    signal.signal(signal.SIGALRM, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        log("Checking the current router settings, probe route, and kill switches")
        dashboard, probe, endpoints, primary, standby = preflight(args, directory)
        (directory / "starting-rules.json").write_text(json.dumps(baseline_fields(dashboard), indent=2) + "\n")
        guard = RouterGuard(dashboard, directory)
        guard.arm()
        signal.alarm(WORKER_LIMIT)
        setup_directory = directory / "setup"
        setup_directory.mkdir()
        setup_observers = lab.Observers(setup_directory, args, probe)
        with ExitStack() as cleanup:
            cleanup.callback(setup_observers.close)
            setup_observers.start()
            standby_exit = prepare(args, guard, probe, endpoints, primary, standby)
        for scenario in ("rotate", "promotion", "blocked"):
            log(f"Starting {scenario}; scenario logs are written locally")
            case_directory = directory / scenario
            case_directory.mkdir()
            case = argparse.Namespace(**vars(args))
            case.scenario = scenario
            case.seconds = WAIT
            case.test_exit = standby_exit if scenario == "promotion" else None
            case.peer = None if scenario == "promotion" else args.peer
            try:
                status = lab.run(case, case_directory)
            except lab.Failed as error:
                status = lab.summarize(case_directory, "FAIL", [str(error)])
            except lab.ERRORS as error:
                status = lab.summarize(case_directory, "INCONCLUSIVE", [str(error)])
            results[scenario] = {0: "PASS", 1: "FAIL", 2: "INCONCLUSIVE"}[status]
            if guard.failed.is_set():
                raise stock.DiagnosticError("Lost contact with the Slate rollback guard")
            _, active, test = lab.snapshot(args)
            if (active.peer != args.primary_peer or test.peer != args.standby_peer
                    or args.promotion_mac in test.scope["from"].get("mac_list", [])):
                raise ValueError("Scenario did not restore the prepared test state")
    except (StopBatch, KeyboardInterrupt, *lab.ERRORS) as error:
        log(f"Lab stopped: {error}")
        results["error"] = str(error)
    finally:
        signal.alarm(0)
        if guard and guard.thread.ident is not None:
            try:
                log("Restoring the starting router settings")
                guard.restore()
                restored = True
                wait_for(lambda: probe.public_exit() == args.primary_exit, "Starting settings restored, but the Mac's original exit did not verify")
                log("Mac connectivity through the original primary verified")
            except (StopBatch, KeyboardInterrupt, *lab.ERRORS) as error:
                if restored is None:
                    restored = False
                results["recovery_note"] = str(error)
                log(f"Recovery check: {error}")
        (directory / "batch-summary.json").write_text(json.dumps({"settings_verified_restored": restored,
                                                                  "results": results}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-tunnel", type=int, default=9007)
    parser.add_argument("--test-tunnel", type=int, default=4127)
    parser.add_argument("--primary-peer", type=int, default=2004)
    parser.add_argument("--standby-peer", type=int, default=2001)
    parser.add_argument("--peer", type=int, default=2003, help="Saved candidate for the standby rotation")
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    parser.add_argument("--udp-server", type=ipaddress.IPv4Address)
    parser.add_argument("--token", type=udp.token)
    parser.add_argument("--udp-port", type=udp.port, default=5207)
    parser.add_argument("--upstream", action="append", type=capture.capture_point, default=[])
    commands = parser.add_mutually_exclusive_group()
    commands.add_argument("--status", action="store_true", help="Read the latest batch log from disk")
    commands.add_argument("--recover", action="store_true", help="Ask the Slate to restore the latest batch immediately")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    parser.set_defaults(max_udp_gap=0.5)
    args = parser.parse_args()
    if args.status or args.recover:
        latest = max(ROOT.glob("batch.*"), key=lambda path: path.stat().st_mtime, default=None)
        if latest is None:
            parser.exit(1, "No local batch results yet\n")
        print(latest)
        if args.recover:
            try:
                remote = (latest / "router-guard.txt").read_text().strip()
                print(guard_command(remote, "restore", timeout=70).strip() or "Original VPN rules already verified restored")
            except lab.ERRORS as error:
                parser.exit(1, f"Could not verify recovery over the Slate LAN: {error}\n")
            return
        print((latest / "progress.log").read_text(), end="")
        summary = latest / "batch-summary.json"
        print(summary.read_text() if summary.exists() else "Batch has no final summary yet", end="\n")
        return
    if bool(args.udp_server) != bool(args.token):
        parser.error("Supply both --udp-server and --token, or omit both for an HTTPS/DNS diagnostic")
    if args.upstream and any(host is None for _, (host, _) in args.upstream):
        if subprocess.run(["sudo", "-n", "-v"], capture_output=True).returncode:
            parser.error("Run sudo -v in Terminal before launching a batch with a Mac capture adapter")
    if args.worker is not None:
        worker(args)
        return
    ROOT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="batch.", dir=ROOT))
    command = [sys.executable, "-u", str(Path(__file__).resolve()), *sys.argv[1:], "--worker", str(directory)]
    if Path("/usr/bin/caffeinate").is_file():
        command = ["/usr/bin/caffeinate", "-i", *command]
    with (directory / "progress.log").open("w") as output:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output,
                                   stderr=subprocess.STDOUT, start_new_session=True)
    print(f"Started local lab (PID {process.pid}). Progress: {directory / 'progress.log'}")


if __name__ == "__main__":
    main()
