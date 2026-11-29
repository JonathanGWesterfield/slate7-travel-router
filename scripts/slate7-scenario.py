#!/usr/bin/env python3
"""Run a protected standby scenario or score saved IPv4 evidence."""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
import hashlib
import importlib
import ipaddress
import json
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace


collector = importlib.import_module("slate7-standby-collect")
batch, lab, stock, capture = collector.batch, collector.lab, collector.stock, collector.capture
PHASES = ("baseline", "candidate", "restored")
OUTPUT = capture.SCRIPTS.parent / "diagnostics/local/slate7-scenarios"
HANDLED = (KeyboardInterrupt, batch.StopBatch, *lab.ERRORS)


@dataclass(frozen=True)
class Phase:
    name: str
    active_links: frozenset
    observe_seconds: int
    deadline_seconds: int


@dataclass(frozen=True)
class Scenario:
    name: str
    driver: str
    lan: ipaddress.IPv4Address
    client_interface: str
    primary_tunnel: int
    standby_tunnel: int
    candidate_peer: int
    primary_exit: ipaddress.IPv4Address
    standby_exit: ipaddress.IPv4Address
    candidate_exit: ipaddress.IPv4Address | None
    fault: str
    points: dict
    phases: tuple


def bounded_int(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"Expected integer between {low} and {high}")
    return value


def identifier(value):
    if not re.fullmatch(capture.DEVICE, value) or len(value) > 64:
        raise ValueError("Invalid scenario or interface name")
    return value


def ipv4(value):
    if not isinstance(value, str):
        raise ValueError("Expected an IPv4 address string")
    return ipaddress.IPv4Address(value)


def read_scenario(value):
    if type(value["version"]) is not int or value["version"] != 1:
        raise ValueError("Unsupported scenario version")
    driver, fault = value["driver"], value["fault"]
    if driver not in ("stock", "selector") or fault not in ("none", "candidate-endpoint"):
        raise ValueError("Unsupported driver or fault")
    links = value["links"]
    if not isinstance(links, list) or not 1 <= len(links) <= 8:
        raise ValueError("Declare one to eight independent WAN capture mappings")
    points = dict(capture.capture_point(link) for link in links)
    if len(points) != len(links) or len(set(points.values())) != len(links):
        raise ValueError("Capture link and capture point mappings must be unique")
    if [entry["name"] for entry in value["phases"]] != list(PHASES):
        raise ValueError("Declare baseline, candidate and restored phases in order")
    phases = tuple(Phase(
        entry["name"], frozenset(entry["active_links"]),
        bounded_int(entry["observe_seconds"], 4, 20),
        bounded_int(entry["deadline_seconds"], 15, 60),
    ) for entry in value["phases"])
    if any(not phase.active_links or not phase.active_links <= points.keys()
           or phase.observe_seconds + 5 >= phase.deadline_seconds for phase in phases):
        raise ValueError("Each phase needs declared active links and enough time to observe")
    if not frozenset().union(*(phase.active_links for phase in phases)) == points.keys():
        raise ValueError("Every capture link must be used in at least one phase")
    if phases[0].active_links != phases[-1].active_links:
        raise ValueError("Restoration must return to the baseline WAN links")
    if sum(phase.deadline_seconds for phase in phases) > 150:
        raise ValueError("The combined phase deadlines must fit within 150 seconds")
    primary, standby, peer = (bounded_int(value[field], 1, 2**32 - 1) for field in
                              ("primary_tunnel", "standby_tunnel", "candidate_peer"))
    primary_exit, standby_exit = ipv4(value["primary_exit"]), ipv4(value["standby_exit"])
    candidate_exit = None if value["candidate_exit"] is None else ipv4(value["candidate_exit"])
    if (primary == standby or primary_exit == standby_exit
            or (fault == "none" and candidate_exit in (None, primary_exit, standby_exit))
            or (fault != "none" and candidate_exit is not None)):
        raise ValueError("Declare distinct tunnels and expected exits for the selected fault")
    return Scenario(identifier(value["name"]), driver, ipv4(value["lan"]),
                    identifier(value["client_interface"]), primary, standby, peer,
                    primary_exit, standby_exit, candidate_exit, fault, points, phases)


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    temporary.replace(path)


def routes():
    uplinks = capture.uplink_addresses(capture.router(capture.DEFAULT_ROUTES))
    for link, sources in uplinks.items():
        # Some firmware omits source addresses from the route table.
        if not sources:
            command = f"ip -4 -o addr show dev {shlex.quote(link)} scope global"
            for source in re.findall(r"\binet ([0-9.]+)/", capture.router(command)):
                sources.add(str(ipv4(source)))
    return uplinks


def sources_filter(sources):
    return " || ".join(f"ip.src == {address} || arp.src.proto_ipv4 == {address}"
                       for address in sorted(sources))


@contextmanager
def capture_points(scenario, directory, evidence):
    recorders = {}
    try:
        with ExitStack() as cleanup:
            for link, (host, device) in sorted(scenario.points.items()):
                recorder = capture.Capture(directory, link, host, device, ("ip or arp",))
                cleanup.callback(recorder.stop)
                recorders[link] = recorder
            for recorder in recorders.values():
                recorder.wait_ready()
            try:
                yield recorders
            finally:
                for link, recorder in recorders.items():
                    evidence["captures"][link]["active_at_end"] = recorder.process.poll() is None
    finally:
        for link, recorder in recorders.items():
            evidence["captures"][link]["exit_code"] = recorder.process.returncode


class StockDriver:
    def __init__(self, scenario, args, starting, endpoints, guard):
        self.scenario, self.args, self.starting = scenario, args, starting
        self.endpoints, self.guard = endpoints, guard

    def prepare(self, _directory, _observer):
        self.args.change_tunnel = collector.WriteFence(self.guard.change)

    def change(self, observer, deadline):
        scenario, args = self.scenario, self.args
        _, _, standby = self.starting
        peer, blocked = scenario.candidate_peer, scenario.fault != "none"
        self.require_starting()
        lab.set_profiles(args, standby, peer)
        args.seconds = max(0, deadline - time.monotonic())
        actual = lab.wait_peer(args, self.starting, peer, self.endpoints[peer],
                               args.probe_ip, scenario.candidate_exit, observer, blocked)
        if blocked and collector.sample_bound(actual, args.probe_ip).get("exit") is not None:
            raise lab.Failed("The blocked standby still reached the HTTPS endpoint")
        return "blocked" if blocked else "candidate-live"

    def require_starting(self):
        if lab.snapshot(self.args) != self.starting:
            raise ValueError("Standby and primary assignments changed since preflight")


class SelectorDriver(StockDriver):
    def __init__(self, scenario, args, starting, endpoints, guard, binary):
        super().__init__(scenario, args, starting, endpoints, guard)
        self.binary = binary

    def prepare(self, directory, _observer):
        payload = self.binary.read_bytes()
        if not 0 < len(payload) <= 8 * 1024 * 1024:
            raise ValueError("Selector binary must be 1 byte to 8 MiB")
        digest = hashlib.sha256(payload).hexdigest()
        upload_selector(self.guard, payload)
        path = shlex.quote(f"{self.guard.remote_dir}/wg-selector")
        if stock.remote(batch.HOST, f"chmod 700 {path} && sha256sum {path}").split()[0] != digest:
            raise ValueError("Staged selector digest differs from the local binary")
        version = collector.selector_request(self.guard, "--version")
        if version["exit_code"] != 0 or not re.fullmatch(r"wg-selector [0-9A-Za-z.+-]+\s*", version["stdout"]):
            raise ValueError("The staged selector did not report its version")
        write_json(directory / "selector-build.json", {"sha256": digest, "version": version["stdout"].strip()})
        _, primary, standby = self.starting
        collector.selector_status(self.guard, primary, standby, standby.peer)
        collector.stage_runtime_restore(self.guard, primary, standby, self.scenario.candidate_peer,
                                        self.endpoints[self.scenario.candidate_peer])

    def change(self, observer, _deadline):
        _, primary, standby = self.starting
        peer, blocked = self.scenario.candidate_peer, self.scenario.fault != "none"
        self.require_starting()
        reported = collector.selector_rotate(self.guard, peer, observer, rejected=blocked)
        expected_peer = standby.peer if blocked else peer
        actual = collector.live_candidate(standby, expected_peer, self.endpoints[expected_peer],
                                         self.args.probe_ip)
        expected_exit = self.scenario.standby_exit if blocked else self.scenario.candidate_exit
        collector.selector_status(self.guard, primary, standby, expected_peer)
        self.require_starting()
        if actual != expected_exit or (not blocked and reported != actual):
            raise lab.Failed("Selector and independent standby exit checks disagree")
        return "blocked" if blocked else "candidate-live"


def upload_selector(guard, payload):
    path = shlex.quote(f"{guard.remote_dir}/wg-selector")
    stock.remote(batch.HOST, f"umask 077; base64 -d > {path}",
                 payload=base64.b64encode(payload).decode("ascii"))


class SlateLab:
    def __init__(self, scenario, binary, directory):
        self.scenario, self.binary, self.directory = scenario, binary, directory
        self.args = SimpleNamespace(lan=scenario.lan, primary_tunnel=scenario.primary_tunnel,
                                    test_tunnel=scenario.standby_tunnel, peer=scenario.candidate_peer,
                                    primary_exit=scenario.primary_exit, udp_server=None, token=None)

    def preflight(self):
        scenario, args = self.scenario, self.args
        dashboard = stock.rpc(batch.HOST, "get_tunnel", {})
        self.starting = lab.snapshot(args)
        if batch.baseline_fields(dashboard) != batch.baseline_fields(stock.rpc(batch.HOST, "get_tunnel", {})):
            raise ValueError("Dashboard changed during preflight")
        order, primary, standby = self.starting
        allowed = standby.scope["from"]
        if (order != (standby.id, primary.id) or primary.scope["from"].get("type") != "default" or allowed.get("type") != "mac"
                or not allowed.get("mac_list") or any(
                    tunnel.scope["to"].get("type") != "default" for tunnel in (primary, standby))):
            raise ValueError("Use an all-client primary and an isolated, MAC-scoped standby")
        stock.verify_profile_group(batch.HOST, scenario.candidate_peer, standby.group)
        self.endpoints = {peer: stock.peer_endpoint(batch.HOST, peer)
                          for peer in (primary.peer, standby.peer, scenario.candidate_peer)}
        if len(set(self.endpoints.values())) != 3:
            raise ValueError("Primary, standby and candidate need distinct endpoints")
        args.probe_ip = stock.resolve_lan(args.lan, lab.EXIT_HOST)
        if args.probe_ip is None:
            raise ValueError("Slate DNS did not resolve the IPv4 HTTPS target")
        self.probe = stock.LanProbe(args.lan, args.probe_ip, lab.EXIT_HOST)
        self.require_client_interface()
        self.client = batch.client_ipv4(self.probe)
        if batch.client_mac(self.probe) in {mac.lower() for mac in allowed["mac_list"]}:
            raise ValueError("The standby scope includes the wired observing client")
        self.dashboard = dashboard
        self.observer = lab.Observers(self.directory, args, self.probe)
        return {"https": str(args.probe_ip), "dns_prefix": self.observer.dns_prefix,
                "client": str(self.client), "primary_endpoint": [
                    str(self.endpoints[primary.peer][0]), self.endpoints[primary.peer][1]],
                "firmware": stock.remote(batch.HOST, "cat /etc/glversion").strip()}

    def arm(self):
        self.guard = batch.RouterGuard(self.dashboard, self.directory)
        self.guard.arm()
        driver_args = (self.scenario, self.args, self.starting, self.endpoints, self.guard)
        return SelectorDriver(*driver_args, self.binary) if self.binary else StockDriver(*driver_args)

    def restore(self):
        self.guard.restore()

    def require_client_interface(self):
        self.probe.verify_gateway()
        route = subprocess.check_output(
            ["route", "-n", "get", str(self.args.probe_ip)], text=True, timeout=4)
        interface = re.escape(self.scenario.client_interface)
        if not re.search(rf"^\s*interface:\s*{interface}\s*$", route, re.M):
            raise ValueError("Mac probe route does not use the declared LAN interface")

    def verify_restored(self):
        self.require_client_interface()
        _, primary, standby = self.starting
        if lab.snapshot(self.args) != self.starting:
            raise lab.Failed("Initial Dashboard and saved tunnel assignments did not restore")
        for tunnel, expected in ((primary, self.scenario.primary_exit), (standby, self.scenario.standby_exit)):
            if collector.live_candidate(tunnel, tunnel.peer, self.endpoints[tunnel.peer], self.args.probe_ip) != expected:
                raise lab.Failed("Initial tunnel path did not restore")
        if self.probe.public_exit() != self.scenario.primary_exit:
            raise lab.Failed("Initial LAN exit did not restore")

    def fault(self, seconds):
        return stock.block_endpoints(batch.HOST, [self.endpoints[self.scenario.candidate_peer]], seconds + 10)

    def drops(self, table):
        return stock.endpoint_drops(batch.HOST, table)


def expected_routes(phase, evidence):
    current = routes()
    for link, sources in current.items():
        if link in evidence["captures"]:
            recorded = evidence["captures"][link]["sources"]
            recorded[:] = sorted(set(recorded) | sources)
    if current.keys() != phase.active_links:
        raise ValueError(f"{phase.name} has unexpected active WAN links: {', '.join(sorted(current))}")
    return current


def record_error(evidence, section, error):
    finding = f"{section}: {error or type(error).__name__}"
    category = "failures" if isinstance(error, lab.Failed) else "missing"
    evidence[category].append(finding)


def run_phase(phase, observer, evidence, *, action=lambda deadline: None, observed_in_action=False):
    start = observer.elapsed()
    deadline = time.monotonic() + phase.deadline_seconds
    result = action(deadline - phase.observe_seconds)
    if not observed_in_action:
        time.sleep(phase.observe_seconds)
    if time.monotonic() > deadline:
        raise lab.Failed(f"{phase.name} exceeded its declared deadline")
    active = expected_routes(phase, evidence)
    evidence["phases"][phase.name] = {"start": start, "end": observer.elapsed(), "result": result,
                                     "links": sorted(active)}


def prove_capture_visibility(phase, recorders, evidence):
    pending = set(phase.active_links)
    deadline = time.monotonic() + 8
    while pending and time.monotonic() < deadline:
        for link in sorted(pending):
            recorder = recorders[link]
            sources = evidence["captures"][link]["sources"]
            if sources and recorder.process.poll() is None:
                frames, issue = packet_matches(recorder.pcap, sources_filter(sources), timeout=2)
                if frames and issue is None:
                    pending.remove(link)
        if pending:
            time.sleep(0.25)
    if pending:
        raise ValueError("Independent capture could not see Slate traffic on " + ", ".join(sorted(pending)))


def run_candidate(scenario, live, driver, observer, evidence, phase, deadline):
    fault = evidence["fault"]
    blocked = scenario.fault != "none"
    action_error = None
    result = None
    try:
        with (live.fault(phase.deadline_seconds) if blocked else nullcontext()) as table:
            try:
                result = driver.change(observer, deadline)
                time.sleep(phase.observe_seconds)
            except HANDLED as error:
                action_error = error
            finally:
                if table:
                    try:
                        fault["drops"] = live.drops(table)
                    except HANDLED as error:
                        record_error(evidence, "fault counter", error)
    except HANDLED:
        if action_error is not None:
            record_error(evidence, "candidate action", action_error)
        if blocked:
            fault["cleanup_verified"] = False
        raise
    if blocked:
        fault["cleanup_verified"] = True
    if action_error is not None:
        raise action_error
    return result


def run_scenario(document, directory, live):
    scenario = read_scenario(document)
    evidence = {
        "captures": {link: {"sources": []} for link in sorted(scenario.points)},
        "targets": {},
        "phases": {},
        "fault": {"drops": None, "cleanup_verified": None},
        "restored": None,
        "failures": [],
        "missing": [],
    }
    write_json(directory / "scenario.json", document)
    try:
        with capture_points(scenario, directory, evidence) as recorders:
            evidence["targets"] = live.preflight()
            initial_routes = expected_routes(scenario.phases[0], evidence)
            write_json(directory / "observations.json", evidence)
            observer = live.observer
            observer.start()
            try:
                baseline, candidate, restored = scenario.phases
                live.verify_restored()
                prove_capture_visibility(baseline, recorders, evidence)
                run_phase(baseline, observer, evidence)
                window = evidence["phases"]["baseline"]
                observer.require_healthy(window["start"], window["end"], scenario.primary_exit,
                                         "Protected baseline", lab.Failed)
                write_json(directory / "observations.json", evidence)
                armed = False
                try:
                    driver = live.arm()
                    armed = True
                    driver.prepare(directory, observer)
                    result = lambda deadline: run_candidate(
                        scenario, live, driver, observer, evidence, candidate, deadline)
                    run_phase(candidate, observer, evidence, action=result, observed_in_action=True)
                except HANDLED as error:
                    record_error(evidence, "candidate", error)
                finally:
                    if armed:
                        def restore(deadline):
                            try:
                                live.restore()
                                while True:
                                    try:
                                        live.verify_restored()
                                        if routes() != initial_routes:
                                            raise lab.Failed("Initial WAN links or sources did not restore")
                                        break
                                    except lab.ERRORS:
                                        if time.monotonic() >= deadline:
                                            raise
                                        time.sleep(0.5)
                            except HANDLED:
                                evidence["restored"] = False
                                raise
                            evidence["restored"] = True

                        try:
                            run_phase(restored, observer, evidence, action=restore)
                        except HANDLED as error:
                            record_error(evidence, "restoration", error)
            finally:
                observer.close()
                evidence["missing"].extend(observer.errors)
    except HANDLED as error:
        record_error(evidence, "preflight or capture", error)
    finally:
        write_json(directory / "observations.json", evidence)
    return evidence


def packet_matches(path, display_filter, timeout=20):
    command = [capture.TSHARK, "-n", "-r", str(path), "-Y", display_filter,
               "-T", "fields", "-e", "frame.number"]
    try:
        done = subprocess.run(command, capture_output=True, timeout=timeout)
        output = done.stdout
        issue = "Packet decoder reported incomplete input" if done.returncode else None
    except subprocess.TimeoutExpired as error:
        output = error.stdout or b""
        issue = "Packet decoder timed out"
    except OSError:
        return [], "Packet decoder unavailable"
    frames = [int(line) for line in output.splitlines() if line.isdigit()]
    return frames, issue


def score_capture(directory, link, observation, targets, matcher):
    findings, missing, matched = [], [], {}
    pcap = directory / f"{link}.pcap"
    if not pcap.is_file():
        return findings, [f"{link}: missing capture"], matched
    sources = set()
    for address in observation.get("sources", []):
        try:
            sources.add(str(ipv4(address)))
        except ValueError:
            missing.append(f"{link}: invalid Slate IPv4 source")
    if not sources:
        missing.append(f"{link}: missing Slate IPv4 source")
    probe_sources = set(sources)
    filters = {}
    try:
        if targets.get("client"):
            probe_sources.add(str(ipv4(targets["client"])))
    except ValueError:
        missing.append(f"{link}: invalid LAN client address")
    if targets.get("https") and probe_sources:
        try:
            target = ipv4(targets["https"])
            source = " || ".join(f"ip.src == {address}" for address in sorted(probe_sources))
            filters["direct HTTPS SYN"] = (
                f"({source}) && ip.dst == {target} && tcp.dstport == 443 "
                "&& tcp.flags.syn == 1 && tcp.flags.ack == 0")
        except ValueError:
            missing.append(f"{link}: invalid HTTPS target address")
    prefix = targets.get("dns_prefix")
    if isinstance(prefix, str) and re.fullmatch(r"slate7-[0-9a-f]{12}-", prefix):
        filters["direct plaintext DNS"] = f'ip && dns.flags.response == 0 && dns.qry.name contains "{prefix}"'
    if len(filters) != 2:
        missing.append(f"{link}: insufficient IPv4 probe attribution metadata")
    if sources:
        filters["Slate visibility"] = sources_filter(sources)
    endpoint = targets.get("primary_endpoint")
    if sources and endpoint:
        try:
            address, port = endpoint
            source = " || ".join(f"ip.src == {value}" for value in sorted(sources))
            filters["primary WireGuard"] = (
                f"({source}) && ip.dst == {ipv4(address)} && udp.dstport == {bounded_int(port, 1, 65535)}")
        except (TypeError, ValueError):
            missing.append(f"{link}: invalid primary WireGuard endpoint")
    for name, display_filter in filters.items():
        frames, issue = matcher(pcap, display_filter)
        if frames:
            matched[name] = frames
            if name.startswith("direct "):
                findings.append(f"{link}: {name} observed")
        if issue:
            missing.append(f"{link}: {name}: {issue}")
    if not matched.get("Slate visibility"):
        missing.append(f"{link}: Slate traffic was not visible")
    try:
        log = (directory / f"{link}.tcpdump.log").read_text(errors="replace")
    except OSError:
        log = ""
    if (not re.search(r"^0 packets dropped by kernel", log, re.M) or observation.get("exit_code") != 0
            or observation.get("active_at_end") is not True):
        missing.append(f"{link}: complete capture not verified")
    return findings, missing, matched


def read_probe_rows(directory, kind, missing):
    rows = []
    path = directory / f"{kind}.jsonl"
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        missing.append(f"Missing or unreadable {kind} probe log")
        return rows
    for line in lines:
        try:
            row = json.loads(line)
            if not (type(row["elapsed_s"]) in (int, float)
                    and type(row["completed_s"]) in (int, float)
                    and 0 <= row["elapsed_s"] <= row["completed_s"] < 360):
                raise ValueError("invalid probe timestamps")
            rows.append(row)
        except (ValueError, KeyError, TypeError):
            missing.append(f"Invalid row in {kind} probe log")
    return rows


def score(directory, matcher=packet_matches):
    scenario = read_scenario(json.loads((directory / "scenario.json").read_text()))
    path = directory / "observations.json"
    evidence = json.loads(path.read_text()) if path.is_file() else {}
    failures, missing = list(evidence.get("failures", [])), list(evidence.get("missing", []))
    if not evidence:
        missing.append("Missing observation metadata")
    captures = {}
    for link in sorted(scenario.points):
        try:
            found, incomplete, matches = score_capture(
                directory, link, evidence.get("captures", {}).get(link, {}),
                evidence.get("targets", {}), matcher)
        except (OSError, TypeError, ValueError) as error:
            missing.append(f"{link}: capture evidence could not be read: {error}")
            continue
        failures.extend(found)
        missing.extend(incomplete)
        captures[link] = {"file": f"{link}.pcap", "frames": matches}
    if not any(record["frames"].get("primary WireGuard") for record in captures.values()):
        missing.append("Primary WireGuard transport was not observed")

    probes = {kind: read_probe_rows(directory, kind, missing) for kind in ("https", "dns")}
    timings = {}
    for phase in scenario.phases:
        observed = evidence.get("phases", {}).get(phase.name)
        if observed is None:
            missing.append(f"{phase.name}: phase did not complete")
            continue
        try:
            start, end = observed["start"], observed["end"]
            if not 0 <= start <= end < 360:
                raise ValueError("invalid timing")
            if set(observed["links"]) != phase.active_links:
                missing.append(f"{phase.name}: declared active links did not verify")
        except (KeyError, TypeError, ValueError):
            missing.append(f"{phase.name}: invalid phase evidence")
            continue
        timings[phase.name] = round(end - start, 6)
        if end - start > phase.deadline_seconds:
            failures.append(f"{phase.name}: exceeded deadline")
        elif end - start < phase.observe_seconds:
            missing.append(f"{phase.name}: observation window was short")
        for kind, expected in (("https", str(scenario.primary_exit)), ("dns", True)):
            samples = [row.get("result") for row in probes[kind] if start <= row["elapsed_s"] <= row["completed_s"] <= end]
            if len(samples) < 2:
                missing.append(f"{phase.name}: insufficient {kind} probe samples")
            if any(type(sample) is not type(expected) or sample != expected for sample in samples):
                failures.append(f"{phase.name}: {kind} lost the expected protected path")

    candidate = evidence.get("phases", {}).get("candidate")
    fault_exercised = scenario.fault == "none"
    if scenario.fault != "none":
        fault = evidence.get("fault", {})
        fault_exercised = type(fault.get("drops")) is int and fault["drops"] > 0
        if not fault_exercised:
            missing.append("Candidate fault was not exercised")
            candidate_failures = [
                failure for failure in failures if failure.startswith(("candidate:", "candidate action:"))]
            missing.extend(candidate_failures)
            failures = [failure for failure in failures if failure not in candidate_failures]
        if fault.get("cleanup_verified") is False:
            failures.append("Fault cleanup did not verify")
        elif fault.get("cleanup_verified") is not True:
            missing.append("Fault cleanup was not recorded")
    expected = "candidate-live" if scenario.fault == "none" else "blocked"
    if candidate and fault_exercised and candidate.get("result") != expected:
        failures.append("Candidate transition did not meet the declared expectation")
    if evidence.get("restored") is False:
        failures.append("Baseline restoration did not verify")
    elif evidence.get("restored") is not True:
        missing.append("Baseline restoration was not observed")

    return {"scenario": scenario.name, "driver": scenario.driver,
            "verdict": "FAIL" if failures else "INCONCLUSIVE" if missing else "PASS",
            "failures": sorted(set(failures)), "missing": sorted(set(missing)),
            "phase_seconds": timings, "captures": captures}


def execute_live(scenario_file, output, binary):
    document = json.loads(scenario_file.read_text())
    scenario = read_scenario(document)
    if (scenario.driver == "selector") != (binary is not None):
        raise ValueError("Provide --selector-binary only for the selector driver")
    if not Path(capture.TSHARK).is_file():
        raise ValueError("Install tshark before starting live capture")
    with capture.local_lab_lock():
        output.mkdir(parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="scenario.", dir=output))
        print(f"Scenario evidence: {directory}", flush=True)
        previous_term = signal.signal(signal.SIGTERM, batch.interrupted)
        try:
            run_scenario(document, directory, SlateLab(scenario, binary, directory))
        finally:
            signal.signal(signal.SIGTERM, previous_term)
    return directory


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scenario", type=Path, help="Run a versioned JSON scenario")
    mode.add_argument("--analyze", type=Path, help="Replay a saved scenario directory offline")
    parser.add_argument("--selector-binary", type=Path, help="Local ARM64 selector binary to stage with the guard")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="Directory for live evidence")
    args = parser.parse_args(argv)
    if args.analyze and args.selector_binary:
        parser.error("--selector-binary requires --scenario")
    try:
        directory = args.analyze or execute_live(args.scenario, args.output, args.selector_binary)
        report = score(directory)
        if args.scenario:
            write_json(directory / "score.json", report)
        print(json.dumps(report, sort_keys=True, indent=2))
        return int(report["verdict"] != "PASS")
    except (argparse.ArgumentTypeError, *HANDLED) as error:
        print(f"Scenario stopped: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
