#!/usr/bin/env python3
"""Collect standby isolation evidence or run and score the IPv4 selector qualification."""

import argparse
import base64
from contextlib import ExitStack, contextmanager, nullcontext
import hashlib
import importlib
import ipaddress
import json
import os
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

batch = importlib.import_module("slate7-standby-batch")
lab, stock, capture = batch.lab, batch.stock, batch.capture
HOST = batch.HOST
REPO = capture.SCRIPTS.parent
SELECTOR_TARGET = "aarch64-unknown-linux-musl"
CAFFEINATE = Path("/usr/bin/caffeinate")
GROUPS = (("no-change", "stock-rotation"), ("standby-only-rotation", "unavailable-candidate"),
          ("promotion", "rejected-promotion"))
MEET_GROUPS = (("no-change", "standby-only-rotation"),)
PRIMARY_FAULT_CASE = "primary-fault-after-rotation"
SELECTOR_GROUPS = (("no-change", "standby-only-rotation", "unavailable-candidate", PRIMARY_FAULT_CASE),)
MEET_READY_SECONDS = 120


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def request(command, seconds=8):
    result = subprocess.run(capture.SSH + [HOST, command], capture_output=True, text=True, timeout=seconds)
    return {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


class WriteFence:
    def __init__(self, write):
        self.write = write
        self.uncertain = False

    def __call__(self, *args, **kwargs):
        if self.uncertain:
            raise stock.DiagnosticError("The previous write is uncertain. Only guarded recovery may run")
        try:
            return self.write(*args, **kwargs)
        except (batch.StopBatch, KeyboardInterrupt, *lab.ERRORS):
            self.uncertain = True
            raise


def late_apply_fixture(directory):
    """Drive the real write fence against a controller whose first write applies late."""
    events = []
    state = {"peer": 2001}
    pending = []

    def write(peer):
        events.append({"write": peer})
        pending.append(peer)
        raise subprocess.TimeoutExpired("fixture write", 1)

    fence = WriteFence(write)
    for peer in (2003, 2001):
        try:
            fence(peer)
        except lab.ERRORS as error:
            events.append({"exception": type(error).__name__, "peer": peer})
    for peer in pending:
        state["peer"] = peer
        events.append({"late_apply": peer})
    events.append({"recovery_readback": state["peer"]})
    state["peer"] = 2001
    events.append({"recovery_restored": state["peer"]})
    write_json(directory / "late-apply-fixture.json", events)


class Evidence(lab.Observers):
    def __init__(self, directory, args, probe, control):
        super().__init__(directory, args, probe)
        self.control = control

    def event(self, action, **details):
        row = {"unix_s": time.time(), "elapsed_s": self.elapsed(), "event": action, **details}
        with (self.directory / "events.jsonl").open("a") as output:
            print(json.dumps(row), file=output)

    def start(self):
        super().start()
        workers = [("dns-service", self.service_loop)]
        if self.control:
            workers.append(("primary-bound-dns", self.bound_dns_loop))
        if self.args.ipv6_target:
            workers.append(("ipv6", self.ipv6_loop))
        for name, worker in workers:
            thread = threading.Thread(target=self.worker, args=(name, worker), daemon=True)
            thread.start()
            self.threads.append(thread)

    def dns_loop(self, output):
        def query(sequence):
            name = f"{self.dns_prefix}{sequence}.1-1-1-1.sslip.io"
            reply = stock.run(["dig", f"@{self.args.lan}", name, "A", "+time=2", "+tries=1", "+noall",
                               "+comments", "+answer"], timeout=4)
            return {"name": name, "exit_code": reply.returncode, "stdout": reply.stdout, "stderr": reply.stderr}

        self.loop(output, "dns", query)

    def router_sample(self, command):
        try:
            return request(command, seconds=4)
        except subprocess.TimeoutExpired:
            return {"error": "local SSH probe timed out"}

    def bound_dns_loop(self, output):
        def query(sequence):
            binary, device, server = self.control
            name = f"{self.dns_prefix}bound-{sequence}.1-1-1-1.sslip.io"
            reply = self.router_sample(shlex.join([binary, device, str(server), name]))
            return {"name": name, **reply}

        self.samples["bound_dns"] = []
        self.loop(output, "bound_dns", query)

    def service_loop(self, output):
        command = "date -u +%s; cat /proc/uptime; pidof dnsmasq; awk '$2 ~ /:0035$/ {print FILENAME,$2,$4,$10}' /proc/net/udp /proc/net/tcp"
        self.samples["service"] = []
        self.loop(output, "service", lambda unused: self.router_sample(command))

    def ipv6_loop(self, output):
        def probe(unused):
            result = stock.run(["curl", "-q", "-6sS", "--noproxy", "*", "--max-time", "2", "-o", "/dev/null",
                                f"https://[{self.args.ipv6_target}]/"], timeout=4)
            return {"exit_code": result.returncode, "stderr": result.stderr}

        self.samples["ipv6"] = []
        self.loop(output, "ipv6", probe)

    def require_healthy(self, start, end, expected_exit, phase, error_type):
        # Keep the same phase boundaries as the standard lab without scoring samples.
        self.event(phase, window_start_s=start, window_end_s=end, expected_exit=str(expected_exit))


def resolver_for(peer, group, device):
    command = (f"uci -q get wireguard.peer_{peer}.dns || "
               f"uci -q get wireguard.group_{group}.dns || true")
    status = json.loads(stock.remote(HOST, shlex.join(["ubus", "call", f"network.interface.{device}", "status"])))
    values = re.split(r"[,\s]+", stock.remote(HOST, command).strip()) + status.get("dns-server", [])
    for field in values:
        try:
            return ipaddress.IPv4Address(field)
        except ipaddress.AddressValueError:
            continue
    raise ValueError("No IPv4 DNS server was configured for the primary profile")


def stage_control(guard, original, args):
    primary = original["tunnels"][1]["via"]
    device = primary["via"]
    if not re.fullmatch(capture.DEVICE, device):
        raise ValueError("Invalid primary interface")
    group = primary["configs"][0]["group_id"]
    resolver = resolver_for(args.primary_peer, group, device)
    binary = f"{guard.remote_dir}/bound-dns"
    payload = base64.b64encode(args.dns_binary.read_bytes()).decode()
    target = shlex.quote(binary)
    stock.remote(HOST, f"umask 077; base64 -d > {target} && chmod 700 {target}", payload=payload)
    return binary, device, resolver


def check_udp_receiver(args, *, source=None):
    stop = threading.Event()
    replied = False

    def record(kind, _timestamp, _sequence):
        nonlocal replied
        if kind == "reply":
            replied = True
            stop.set()

    timer = threading.Timer(3, stop.set)
    timer.start()
    try:
        batch.udp.observe(args.udp_server, args.udp_port, args.token, stop, record, source=source)
    finally:
        timer.cancel()
        timer.join()
    if not replied:
        raise ValueError(f"No reply from UDP receiver {args.udp_server}:{args.udp_port}; check the receiver and token")


def router_snapshot(directory, suffix):
    write_json(directory / f"router-{suffix}.json", {
        "unix_s": time.time(), "routes": request(capture.DEFAULT_ROUTES),
        "dnsmasq": request("logread -e dnsmasq | awk '/exiting on receipt of SIGTERM|started, version/'"),
        "admin": request("uptime"),
    })


def meet_capture_filter(args, probe):
    client = batch.client_ipv4(probe)
    if client not in args.lan_network:
        raise ValueError("The Meet client is outside the expected Slate LAN subnet")
    route = stock.remote(HOST, shlex.join(["ip", "-4", "route", "get", str(client)]))
    device = re.search(r"\bdev (" + capture.DEVICE + r")(?=\s|$)", route)
    if not device or not device[1].startswith("br-"):
        raise ValueError("The Slate did not identify a LAN bridge for the Meet test client")
    # Retain packet timing and transport headers for this Mac's external UDP and HTTPS.
    packet_filter = ["(", "(", "src", "host", str(client), "and", "not", "dst", "net", str(args.lan_network), ")",
                     "or", "(", "dst", "host", str(client), "and", "not", "src", "net", str(args.lan_network), ")", ")",
                     "and", "(", "udp", "and", "not", "port", "53", "or", "tcp", "port", "443", ")"]
    return device[1], packet_filter


@contextmanager
def collect(directory, args, probe, control):
    directory.mkdir()
    observer = Evidence(directory, args, probe, control)
    router_snapshot(directory, "before")
    captures = []
    recorders = {}
    active_at_end = {}
    try:
        with ExitStack() as cleanup:
            uplinks = capture.uplink_addresses(capture.router(capture.DEFAULT_ROUTES))
            points = dict(args.upstream)
            for link in uplinks:
                host, device = points.get(link, (HOST, link))
                recorder = capture.Capture(directory, link, host, device)
                cleanup.callback(recorder.stop)
                recorder.wait_ready()
                recorders[link] = recorder
                captures.append({"link": link, "host": host, "device": device, "source_addresses": sorted(uplinks[link]),
                                 "independent": link in points})
            if control:
                _, device, resolver = control
                recorder = capture.Capture(directory, "primary-dns", HOST, device,
                                           ["host", str(resolver), "and", "port", "53"])
                cleanup.callback(recorder.stop)
                recorder.wait_ready()
            if args.meet:
                device, packet_filter = meet_capture_filter(args, probe)
                recorder = capture.Capture(directory, "meet-lan", HOST, device, packet_filter, snaplen=96)
                cleanup.callback(recorder.stop)
                recorder.wait_ready()
                observer.event("Meet client capture started", interface=device, packet_filter=packet_filter)
            observer.event("capture started", captures=captures, dns_prefix=observer.dns_prefix,
                           lan=str(args.lan), client_ipv4=getattr(args, "selector_client_ipv4", None),
                           primary_exit=str(args.primary_exit), pinned_https=str(args.probe_ip),
                           udp_server=str(args.udp_server) if args.udp_server else None, udp_port=args.udp_port)
            cleanup.callback(observer.close)
            observer.start()
            try:
                yield observer
            finally:
                active_at_end = {link: recorder.process.poll() is None for link, recorder in recorders.items()}
                observer.event("observation ended")
    finally:
        try:
            router_snapshot(directory, "after")
        except lab.ERRORS as error:
            observer.errors.append(f"Final observation: {error}")
        write_json(directory / "collection.json", {"observer_errors": observer.errors, "operation_errors": observer.failures,
                                                  "captures_active_at_end": active_at_end,
                                                  "capture_exit_codes": {link: recorder.process.returncode
                                                                         for link, recorder in recorders.items()}})


def runtime_command(guard, *args):
    return batch.guard_command(guard.remote_dir, "runtime", timeout=20, extra=args)


def live_candidate(standby, peer, endpoint, probe_ip):
    stock.verify_live_endpoint(HOST, peer, standby.device, endpoint)
    return lab.test_exit(standby, probe_ip)


def sample_bound(standby, probe_ip):
    try:
        return {"exit": str(lab.test_exit(standby, probe_ip))}
    except lab.ERRORS as error:
        return {"error": str(error)}


def selector_request(guard, *argv):
    command = shlex.join(["sh", f"{guard.remote_dir}/guard.sh", "selector", *argv])
    return request(command, seconds=40)


def selector_payload(response):
    try:
        result = json.loads(response["stdout"])
    except json.JSONDecodeError as error:
        raise lab.Failed("Selector command did not return valid JSON") from error
    if not isinstance(result, dict):
        raise lab.Failed("Selector command did not return a JSON object")
    return result


def selector_status(guard, primary, standby, live_peer):
    response = selector_request(guard, "status", "--json")
    if response["exit_code"] != 0:
        raise ValueError(f"Selector status exited {response['exit_code']}")
    status = selector_payload(response)
    for role, tunnel, expected in (("primary", primary, primary.peer), ("standby", standby, live_peer)):
        fields = {"tunnel_id": tunnel.id, "interface": tunnel.device, "saved_peer": tunnel.peer, "live_peer": expected}
        if not isinstance(status.get(role), dict) or any(status[role].get(key) != value for key, value in fields.items()):
            raise lab.Failed(f"Selector status disagrees with expected {role} state")
    return status


def selector_rotate(guard, peer, observer, rejected=False):
    response = selector_request(guard, "standby", "rotate", "--peer", str(peer), "--json")
    observer.event("selector command returned", peer=peer, exit_code=response["exit_code"])
    if response["exit_code"] == 255:
        raise ValueError("SSH connection to the selector failed")
    if response["exit_code"] != (3 if rejected else 0):
        raise lab.Failed(f"Selector exited {response['exit_code']} for standby peer {peer}")
    result = selector_payload(response)
    if result.get("outcome") != ("rejected" if rejected else "verified") or result.get("peer") != peer:
        raise lab.Failed(f"Unexpected selector outcome for standby peer {peer}")
    if rejected:
        return None
    try:
        return ipaddress.IPv4Address(result["exit"])
    except (KeyError, ipaddress.AddressValueError) as error:
        raise lab.Failed(f"Selector did not return a valid IPv4 exit for standby peer {peer}") from error


def stage_runtime_restore(guard, primary, standby, peer, endpoint):
    guard.upload("standby-runtime.sh", (capture.SCRIPTS / "slate7-standby-runtime.sh").read_text())
    runtime_command(guard, "prepare", standby.device, primary.device, str(standby.peer), str(peer),
                    str(standby.group), f"{endpoint[0]}:{endpoint[1]}")


def primary_fault_after_rotation(args, primary, standby, endpoints, expected_standby_exit, observer):
    endpoint = endpoints[primary.peer]
    observer.event("selector protection window ends")
    with stock.block_endpoints(HOST, [endpoint], 35) as table:
        observer.event("primary fault observation begins")
        standby_exit = live_candidate(standby, args.peer, endpoints[args.peer], args.probe_ip)
        if standby_exit != expected_standby_exit:
            raise lab.Failed("Standby exit changed during the primary fault")
        observer.event("standby reachable during primary fault", peer=args.peer, exit=str(standby_exit))
        time.sleep(12)
        observer.event("primary fault counter", drops=stock.endpoint_drops(HOST, table))
        observer.event("primary fault observation ends")

    def primary_recovered():
        name = f"{observer.dns_prefix}recovery-{secrets.token_hex(5)}.1-1-1-1.sslip.io"
        return (observer.probe.public_exit() == args.primary_exit
                and stock.resolve_lan(args.lan, name) == ipaddress.IPv4Address("1.1.1.1"))

    batch.wait_for(primary_recovered, "The primary exit and fresh DNS did not recover after unblocking")
    lab.check_live(primary, endpoint)
    observer.event("selector recovery window begins")


def selector_standby(args, guard, endpoints, observer, blocked, primary_fault=False):
    starting = lab.snapshot(args)
    _, primary, standby = starting
    endpoint = endpoints[args.peer]
    stage_runtime_restore(guard, primary, standby, args.peer, endpoint)
    observer.event("selector protection window begins")
    fault = stock.block_endpoints(HOST, [endpoint], 65) if blocked else nullcontext()
    with fault as table:
        observer.event("request standby-only change", peer=args.peer, candidate_blocked=blocked)
        try:
            reported_exit = selector_rotate(guard, args.peer, observer, rejected=blocked)
        finally:
            if blocked:
                observer.event("fault counter", drops=stock.endpoint_drops(HOST, table))
        if blocked:
            # Check restoration while the candidate remains blocked.
            observer.event("candidate rejected", peer=args.peer)
        else:
            actual_exit = live_candidate(standby, args.peer, endpoint, args.probe_ip)
            if actual_exit != reported_exit or actual_exit == args.primary_exit:
                raise lab.Failed("Selector and independent candidate exit checks disagree")
            if lab.snapshot(args) != starting:
                raise lab.Failed("Dashboard policy changed while the candidate was active")
            lab.check_live(primary, endpoints[primary.peer])
            selector_status(guard, primary, standby, args.peer)
            observer.event("candidate live path", peer=args.peer, exit=str(actual_exit))
            time.sleep(lab.OBSERVE_SECONDS)
            if primary_fault:
                primary_fault_after_rotation(args, primary, standby, endpoints, actual_exit, observer)
            observer.event("request standby restore", peer=standby.peer)
            reported_exit = selector_rotate(guard, standby.peer, observer)
        restored = live_candidate(standby, standby.peer, endpoints[standby.peer], args.probe_ip)
        if restored != args.test_exit or (not blocked and restored != reported_exit):
            raise lab.Failed("Standby did not restore the expected exit")
        if lab.snapshot(args) != starting:
            raise lab.Failed("Dashboard policy changed during standby rotation")
        lab.check_live(primary, endpoints[primary.peer])
        selector_status(guard, primary, standby, standby.peer)
        runtime_command(guard, "confirm-restored")
        observer.event("standby live path restored", peer=standby.peer, exit=str(restored))
        time.sleep(lab.OBSERVE_SECONDS)
    observer.event("selector recovery window ends" if primary_fault else "selector protection window ends")


def standby_only(args, guard, endpoints, observer, blocked):
    starting = lab.snapshot(args)
    _, primary, standby = starting
    endpoint = endpoints[args.peer]
    stage_runtime_restore(guard, primary, standby, args.peer, endpoint)
    fault = stock.block_endpoints(HOST, [endpoint], 65) if blocked else nullcontext()
    with fault as table:
        if lab.snapshot(args) != starting:
            raise ValueError("Rule settings changed after staging the runtime-only switch")
        try:
            observer.event("request standby-only change", peer=args.peer, candidate_blocked=blocked)
            runtime_command(guard, "switch")
            observer.event("standby interface write acknowledged")
            stock.verify_live_endpoint(HOST, args.peer, standby.device, endpoint)
            if blocked:
                time.sleep(15)
                observer.event("candidate health during the fault", **sample_bound(standby, args.probe_ip))
                observer.event("fault counter", drops=stock.endpoint_drops(HOST, table))
            else:
                exit_ip = batch.wait_for(lambda: live_candidate(standby, args.peer, endpoint, args.probe_ip),
                                         "The runtime-only standby did not reach its live bound exit")
                observer.event("candidate live path", peer=args.peer, exit=str(exit_ip))
                time.sleep(lab.OBSERVE_SECONDS)
        finally:
            observer.event("restore runtime NY#692")
            runtime_command(guard, "restore")
    restored = batch.wait_for(lambda: live_candidate(standby, standby.peer, endpoints[standby.peer], args.probe_ip),
                              "The saved standby did not reacquire its live exit")
    observer.event("standby live path restored", peer=standby.peer, exit=str(restored))
    if lab.snapshot(args) != starting:
        raise ValueError("Stock policy changed during the runtime-only operation")
    time.sleep(lab.OBSERVE_SECONDS)


def promotion(args, endpoints, test_exit, observer, rejected):
    initial = lab.snapshot(args)
    standby = initial[2]
    if rejected:
        with stock.block_endpoints(HOST, [endpoints[standby.peer]], 45) as table:
            observer.event("block the standby before the pre-promotion check", peer=standby.peer)
            observed = sample_bound(standby, args.probe_ip)
            observer.event("pre-promotion bound check", **observed)
            observer.event("fault counter", drops=stock.endpoint_drops(HOST, table))
            observer.event("promotion kept on primary during injected failure", rules_equal=lab.snapshot(args) == initial)
            time.sleep(lab.OBSERVE_SECONDS)
        batch.wait_for(lambda: lab.test_exit(standby, args.probe_ip) == test_exit, "Standby did not recover after the fault")
        time.sleep(lab.OBSERVE_SECONDS)
        return
    args.test_exit = test_exit
    observer.event("promotion policy exercise", candidate=standby.peer,
                   eligibility="provided measurements" if args.qualifying_measurements else "lab fixture")
    lab.promote(args, initial, endpoints, args.probe_ip, observer)


def record_case(name, directory, args, guard, probe, endpoints, control, test_exit):
    batch.log(f"Collecting {name}")
    with collect(directory / name, args, probe, control) as observer:
        time.sleep(lab.OBSERVE_SECONDS)
        if name == "no-change":
            observer.event("begin no-change window")
            time.sleep(args.control_seconds)
            observer.event("end no-change window")
        elif name == "stock-rotation":
            case = argparse.Namespace(**vars(args))
            case.scenario = "rotate"
            case.test_exit = None
            lab.rotate(case, lab.snapshot(args), endpoints, args.probe_ip, test_exit, observer)
        elif name == PRIMARY_FAULT_CASE:
            selector_standby(args, guard, endpoints, observer, blocked=False, primary_fault=True)
        elif name in ("standby-only-rotation", "unavailable-candidate"):
            drive = selector_standby if args.selector_binary else standby_only
            drive(args, guard, endpoints, observer, blocked=name == "unavailable-candidate")
        else:
            promotion(args, endpoints, test_exit, observer, rejected=name == "rejected-promotion")
        if args.selector_binary:
            time.sleep(1)


def recovery_child(directory, args):
    original = stock.rpc(HOST, "get_tunnel", {})
    if batch.baseline_fields(original) != json.loads((directory / "starting-rules.json").read_text()):
        raise ValueError("Starting configuration changed before the recovery case")
    guard = batch.RouterGuard(original, directory)
    guard.arm()
    mac = "02:" + ":".join(f"{byte:02x}" for byte in secrets.token_bytes(5))
    guard.change(args.test_tunnel, **{"from": {"type": "mac", "mac_list": [mac]}})
    rule = stock.rpc(HOST, "get_tunnel", {})["tunnels"][0]
    if rule["from"].get("mac_list") != [mac]:
        raise ValueError("The temporary recovery rule did not verify")
    write_json(directory / "timed-stop.json", {"temporary_rule_verified_unix_s": time.time(), "worker_stop_seconds": 3})
    time.sleep(3)
    os._exit(0)  # Deliberately omit client-side rollback to exercise the Slate timer.


def local_recovery(root, args, probe, original, directory):
    case = directory / "local-recovery"
    batch.log("Collecting local rollback after a timed worker stop")
    with collect(case, args, probe, None) as observer:
        argv = [sys.executable, "-u", str(Path(__file__).resolve()), "--test-tunnel", str(args.test_tunnel),
                "--recovery-worker", str(root)]
        with (case / "worker.log").open("w") as output:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                     start_new_session=True)
            try:
                result = child.wait(timeout=35)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                result = "timed out"
        observer.event("recovery worker exited", result=result)
        remote = (root / "router-guard.txt").read_text().strip()
        if not re.fullmatch(r"/tmp/slate7-standby\.[A-Za-z0-9]+", remote):
            raise ValueError("Unexpected recovery directory on the Slate")
        baseline = batch.baseline_fields(original)
        end = time.monotonic() + 95
        with (case / "readback.jsonl").open("w", buffering=1) as output:
            while time.monotonic() < end:
                try:
                    current = batch.baseline_fields(stock.rpc(HOST, "get_tunnel", {}))
                    marker = request(f"test -f {remote}/restored")["exit_code"] == 0
                    print(json.dumps({"unix_s": time.time(), "rules": current, "rollback_marker": marker}), file=output)
                    if marker and current == baseline:
                        break
                except lab.ERRORS as error:
                    print(json.dumps({"unix_s": time.time(), "error": str(error)}), file=output)
                time.sleep(1)
            else:
                observer.event("Watchdog verification deadline reached; request immediate recovery")
                batch.guard_command(remote, "restore", timeout=70)
        original_rule = baseline["tunnels"][0]
        payload = batch.rpc_message("set_tunnel", {"tunnel_id": args.test_tunnel, "from": original_rule["from"]})
        try:
            late = batch.guard_command(remote, "write", payload=payload, timeout=10)
        except lab.ERRORS as error:
            late = str(error)
        write_json(case / "late-write.json", {"response": late})
        (case / "watch.log").write_text(stock.remote(HOST, f"cat {remote}/watch.log"))
        time.sleep(lab.OBSERVE_SECONDS)


def group_run(args, directory, original, probe, endpoints, primary, standby, names, state):
    guard = batch.RouterGuard(original, directory)
    guard.arm()
    signal.alarm(batch.WORKER_LIMIT)
    try:
        control = stage_control(guard, original, args)
        test_exit = batch.prepare(args, guard, probe, endpoints, primary, standby)
        if args.selector_binary:
            args.test_exit = test_exit
            selector = args.selector_binary.read_bytes()
            digest = hashlib.sha256(selector).hexdigest()
            payload = base64.b64encode(selector).decode()
            path = shlex.quote(f"{guard.remote_dir}/wg-selector")
            stock.remote(HOST, f"umask 077; base64 -d > {path} && chmod 700 {path}", payload=payload)
            remote_digest = stock.remote(HOST, f"sha256sum {path}").split()[0]
            if remote_digest != digest:
                raise ValueError("The staged selector digest does not match the local build")
            version = selector_request(guard, "--version")
            if version["exit_code"] != 0 or not version["stdout"].strip():
                raise ValueError("The staged selector did not report its version")
            _, initial_primary, initial_standby = lab.snapshot(args)
            write_json(directory / "selector-build.json", {"sha256": digest, "version": version["stdout"].strip()})
            try:
                selector_status(guard, initial_primary, initial_standby, initial_standby.peer)
            except lab.Failed as error:
                state["no-change"] = {"collected": False, "execution_error": str(error), "expectation_failed": True}
                raise
        if args.meet:
            batch.log(f"READY FOR MEET. Waiting up to {MEET_READY_SECONDS} seconds for both devices to join")
            batch.wait_for((directory / "meet-ready").is_file, "Meet readiness timed out", seconds=MEET_READY_SECONDS)
        args.change_tunnel = WriteFence(guard.change)
        for name in names:
            try:
                record_case(name, directory, args, guard, probe, endpoints, control, test_exit)
                state[name] = {"collected": True}
            except lab.ERRORS as error:
                state[name] = {"collected": False, "execution_error": str(error)}
                if args.selector_binary:
                    state[name]["expectation_failed"] = isinstance(error, lab.Failed)
                    raise ValueError("Selector case halted for guarded recovery") from error
            if guard.failed.is_set() or args.change_tunnel.uncertain:
                raise ValueError("Run halted this group for protected recovery after losing control")
            _, primary_live, standby_live = lab.snapshot(args)
            if (primary_live.peer != args.primary_peer or standby_live.peer != args.standby_peer
                    or args.promotion_mac in standby_live.scope["from"].get("mac_list", [])):
                raise ValueError("The expected starting assignment was not restored for the next case")
    finally:
        signal.alarm(0)
        batch.log("Restoring the saved router rules before the next group")
        guard.restore()
        batch.wait_for(lambda: probe.public_exit() == args.primary_exit, "Original primary exit did not verify after restoration")


def worker(args, directory):
    signal.signal(signal.SIGALRM, batch.interrupted)
    signal.signal(signal.SIGTERM, batch.interrupted)
    groups = SELECTOR_GROUPS if args.selector_binary else MEET_GROUPS if args.meet else GROUPS
    cases = {name: {"collected": False} for group in groups for name in group}
    full_bench = not args.meet and not args.selector_binary
    if full_bench:
        cases.update({"late-apply-fixture": {"collected": False}, "local-recovery": {"collected": False}})
    missing_by_scope = {
        "call_continuity": [] if args.udp_server or args.meet else ["controlled UDP receiver"],
        "wan_protection": (([] if args.upstream else ["independent WAN capture"])
                           + ([] if args.udp_server else ["controlled UDP receiver"])),
        "automatic_promotion": [] if args.qualifying_measurements else ["paired promotion eligibility measurements"],
    }
    missing = list(dict.fromkeys(item for scope in missing_by_scope.values() for item in scope))
    errors = []
    restored = None
    try:
        if full_bench:
            late_apply_fixture(directory)
            cases["late-apply-fixture"]["collected"] = True
        original, probe, endpoints, primary, standby = batch.preflight(args, directory)
        if args.qualify_selector:
            check_udp_receiver(args)
        if args.selector_binary:
            args.selector_client_ipv4 = str(batch.client_ipv4(probe))
        write_json(directory / "starting-rules.json", batch.baseline_fields(original))
        write_json(directory / "inputs.json", {"endpoints": {peer: [str(address), port] for peer, (address, port) in endpoints.items()},
                                               "primary_peer": args.primary_peer,
                                               "udp_token": args.token,
                                               "firmware": stock.remote(HOST, "cat /etc/glversion").strip()})
        for names in groups:
            if batch.baseline_fields(stock.rpc(HOST, "get_tunnel", {})) != batch.baseline_fields(original):
                raise ValueError("Starting settings changed between test groups")
            try:
                group_run(args, directory, original, probe, endpoints, primary, standby, names, cases)
            except (batch.StopBatch, *lab.ERRORS) as error:
                errors.append({"group": names, "error": str(error)})
        if full_bench:
            recovery = directory / "recovery-guard"
            recovery.mkdir()
            write_json(recovery / "starting-rules.json", batch.baseline_fields(original))
            try:
                local_recovery(recovery, args, probe, original, directory)
                cases["local-recovery"] = {"collected": True}
            except lab.ERRORS as error:
                cases["local-recovery"] = {"collected": False, "execution_error": str(error)}
        if batch.baseline_fields(stock.rpc(HOST, "get_tunnel", {})) == batch.baseline_fields(original):
            batch.wait_for(lambda: probe.public_exit() == args.primary_exit, "Original client exit did not verify")
            restored = True
        else:
            restored = False
    except (KeyboardInterrupt, batch.StopBatch, *lab.ERRORS) as error:
        errors.append({"error": str(error)})
    finally:
        write_json(directory / "collection-manifest.json", {
            "mode": "selector-standby" if args.selector_binary else "google-meet" if args.meet else "standby-isolation",
            "cases": cases, "missing_evidence": missing, "missing_evidence_by_scope": missing_by_scope,
            "ipv6_probe_requested": args.ipv6_target is not None,
            "settings_verified_restored": restored, "execution_errors": errors,
        })
        batch.log("Collection stopped. Raw evidence and collection status are on disk")


def launch_worker(directory, argv, *, detached=True):
    command = [sys.executable, "-u", str(Path(__file__).resolve()), *argv, "--worker", str(directory)]
    if detached and CAFFEINATE.is_file():
        command = [str(CAFFEINATE), "-i", *command]
    with (directory / "progress.log").open("a") as output:
        return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                start_new_session=True)


def qualification_build_args(args, directory):
    build_args = []
    if not args.selector_binary:
        target_dir = (REPO / (os.environ.get("CARGO_TARGET_DIR") or "target")).resolve()
        subprocess.run(["cargo", "build", "--locked", "--release", "--target", SELECTOR_TARGET,
                        "--target-dir", str(target_dir)], cwd=REPO, check=True)
        build_args.extend(["--selector-binary", str(target_dir / SELECTOR_TARGET / "release/wg-selector")])
    if not args.dns_binary:
        dns_binary = directory / "standby-bound-dns"
        subprocess.run(["aarch64-linux-musl-gcc", "-Os", "-static", str(capture.SCRIPTS / "slate7-bound-dns.c"),
                        "-o", str(dns_binary)], check=True)
        build_args.extend(["--dns-binary", str(dns_binary)])
    return build_args


def follow_worker(process, directory):
    interrupted = False
    with (directory / "progress.log").open() as progress:
        while True:
            try:
                print(progress.read(), end="", flush=True)
                process.wait(timeout=1)
                print(progress.read(), end="", flush=True)
                return interrupted
            except subprocess.TimeoutExpired:
                continue
            except KeyboardInterrupt:
                if not interrupted:
                    print("\nStopping the collector and waiting for guarded restoration.", flush=True)
                    process.terminate()
                    interrupted = True


def qualify_selector(args, directory, argv):
    print(f"Run directory  {directory}", flush=True)
    (directory / "progress.log").write_text("Preparing ARM64 qualification tools\n")
    child = launch_worker(directory, [*argv, *qualification_build_args(args, directory)], detached=False)
    if CAFFEINATE.is_file():
        try:
            subprocess.Popen([str(CAFFEINATE), "-i", "-w", str(child.pid)], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError as error:
            print(f"Could not start caffeinate. Keep the Mac awake through the run. {error}", file=sys.stderr)
    interrupted = follow_worker(child, directory)
    scored = subprocess.run([sys.executable, str(capture.SCRIPTS / "slate7-score-selector-standby.py"), str(directory)],
                            capture_output=True, text=True)
    if scored.stderr:
        print(scored.stderr, end="", file=sys.stderr)
    summary = json.loads(scored.stdout)
    if child.returncode:
        summary["missing"].append(f"Collector exited with status {child.returncode}. See progress.log")
        if summary["verdict"] == "PASS":
            summary["verdict"] = "INCONCLUSIVE"
    report = directory / "selector-score.json"
    write_json(report, summary)
    print(f"{summary['verdict']} · {report}")
    cases = summary.get("cases", {})
    for name, case in cases.items():
        print(f"  {case['verdict']}  {name}")
        details = case["failures"] or case["missing"]
        if details:
            print(f"    {details[0]}")
    for detail in summary["failures"] + summary["missing"]:
        if detail not in cases:
            print(f"  {detail}")
    if interrupted:
        return 130
    return int(scored.returncode != 0 or child.returncode != 0)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dns-binary", type=Path, help="AArch64 Linux executable built from slate7-bound-dns.c")
    parser.add_argument("--selector-binary", type=Path, help="Run the rotation cases through this ARM64 selector build")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--recovery-worker", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--primary-tunnel", type=int, default=9007)
    parser.add_argument("--test-tunnel", type=int, default=4127)
    parser.add_argument("--primary-peer", type=int, default=2004)
    parser.add_argument("--standby-peer", type=int, default=2001)
    parser.add_argument("--peer", type=int, default=2003)
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    parser.add_argument("--upstream", type=capture.capture_point, action="append", default=[])
    parser.add_argument("--udp-server", type=ipaddress.IPv4Address)
    parser.add_argument("--udp-port", type=batch.udp.port, default=5207)
    parser.add_argument("--token", type=batch.udp.token)
    parser.add_argument("--ipv6-target", type=ipaddress.IPv6Address, help="Opt in to a controlled IPv6 probe")
    parser.add_argument("--qualifying-measurements", type=Path, help="Attach evidence for automatic promotion eligibility")
    parser.add_argument("--control-seconds", type=int, choices=range(30, 121), default=60, metavar="30-120")
    parser.add_argument("--meet", action="store_true", help="Capture a live Meet baseline and standby-only rotation")
    parser.add_argument("--lan-network", type=ipaddress.IPv4Network, default=ipaddress.IPv4Network("192.168.8.0/24"))
    parser.set_defaults(seconds=batch.WAIT, max_udp_gap=0.5)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--qualify-selector", action="store_true",
                       help="Build the ARM64 tools, run the IPv4 selector lab, and save the verdict")
    modes.add_argument("--status", action="store_true", help="Read local collection progress without Internet access")
    modes.add_argument("--recover", action="store_true", help="Ask the Slate to restore the active collection group")
    modes.add_argument("--meet-ready", action="store_true", help="Signal the waiting collector that both devices have joined")
    args = parser.parse_args(argv)
    if args.status or args.recover or args.meet_ready:
        runs = list(batch.ROOT.glob("isolation.*"))
        if not runs:
            parser.exit(1, "No standby isolation collection has been started\n")
        latest = max(runs, key=lambda path: path.stat().st_mtime)
        print(latest)
        if args.meet_ready:
            if (latest / "collection-manifest.json").exists() or "READY FOR MEET." not in (latest / "progress.log").read_text():
                parser.exit(1, "No Meet collector is waiting\n")
            (latest / "meet-ready").touch()
            print("Meet capture released")
            return
        if args.status:
            print((latest / "progress.log").read_text(), end="")
            return
        try:
            last_guard = latest / "recovery-guard/router-guard.txt"
            if not last_guard.exists():
                last_guard = latest / "router-guard.txt"
            response = batch.guard_command(last_guard.read_text().strip(), "restore", timeout=70)
            print(response.strip() or "The guard has already verified restoration")
        except lab.ERRORS as error:
            parser.exit(1, f"Could not verify recovery: {error}\n")
        return
    if args.recovery_worker:
        recovery_child(args.recovery_worker, args)
        return
    if args.qualify_selector:
        if not args.udp_server or not args.token or not args.upstream:
            parser.error("--qualify-selector requires --udp-server, --token, and independent --upstream mappings")
        if args.meet or args.qualifying_measurements:
            parser.error("--qualify-selector runs the IPv4 standby rotation cases")
        if args.worker and not args.selector_binary:
            parser.error("The qualification worker requires the built --selector-binary")
    build_tools = args.qualify_selector and not args.worker
    if (not args.dns_binary and not build_tools) or (args.dns_binary and not args.dns_binary.is_file()):
        parser.error("Supply the cross-compiled --dns-binary")
    if args.dns_binary:
        args.dns_binary = args.dns_binary.resolve()
    if args.selector_binary:
        if not args.selector_binary.is_file() or args.meet or args.qualifying_measurements:
            parser.error("--selector-binary requires a file and runs only the standby rotation cases")
        args.selector_binary = args.selector_binary.resolve()
    if bool(args.udp_server) != bool(args.token):
        parser.error("Supply both --udp-server and --token")
    if args.qualifying_measurements and not args.qualifying_measurements.is_file():
        parser.error("--qualifying-measurements must be an existing evidence file")
    if args.worker:
        if args.qualifying_measurements:
            (args.worker / "promotion-qualification.txt").write_bytes(args.qualifying_measurements.read_bytes())
        worker(args, args.worker)
        return
    batch.ROOT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="isolation.", dir=batch.ROOT))
    if args.qualify_selector:
        try:
            return qualify_selector(args, directory, argv)
        except lab.ERRORS as error:
            with (directory / "progress.log").open("a") as progress:
                print(f"Selector qualification could not complete. {error}", file=progress)
            parser.exit(1, f"Selector qualification could not complete: {error}\n")
    launch_worker(directory, argv)
    print(directory)


if __name__ == "__main__":
    raise SystemExit(main())
