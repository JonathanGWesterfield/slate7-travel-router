#!/usr/bin/env python3
"""Score a selector standby rotation run offline."""

import argparse
from collections import Counter
import importlib
import ipaddress
import json
from pathlib import Path
import re
from types import SimpleNamespace

collector = importlib.import_module("slate7-standby-collect")
capture, lab, udp = collector.capture, collector.lab, collector.batch.udp
MAX_UDP_GAP = 0.5


def json_file(path):
    return json.loads(path.read_text())


def json_lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def result(failures, missing, **details):
    return {"verdict": "FAIL" if failures else "INCONCLUSIVE" if missing else "PASS",
            "failures": failures, "missing": missing, **details}


def timestamp(events, name):
    return next((event["elapsed_s"] for event in events if event["event"] == name), None)


def dns_answer(row):
    query = re.escape(row["name"].rstrip("."))
    return (row["exit_code"] == 0 and "status: NOERROR," in row["stdout"]
            and re.search(rf"^{query}\.\s+\d+\s+IN\s+A\s+1\.1\.1\.1\s*$", row["stdout"], re.M))


def continuity(directory, events, metadata, settings, window=None):
    primary_fault = directory.name == collector.PRIMARY_FAULT_CASE
    if window is not None:
        start_event, end_event = window
    elif directory.name == "no-change":
        start_event, end_event = "begin no-change window", "end no-change window"
    else:
        start_event, end_event = "selector protection window begins", "selector protection window ends"
    start, end = (timestamp(events, event) for event in (start_event, end_event))
    failures, missing = [], []
    if end is None:
        missing.append("No complete continuity window")
        end = timestamp(events, "observation ended")
    if start is None or end is None or start >= end:
        return result([], ["No complete continuity window"])

    metrics = {}
    for stream in ("dns", "https", "dns-service"):
        try:
            samples = [row for row in json_lines(directory / f"{stream}.jsonl")
                       if start <= row["elapsed_s"] <= end
                       and (not primary_fault or row["completed_s"] <= end)]
        except lab.ERRORS as error:
            missing.append(f"{stream}: {error}")
            continue
        if len(samples) < 2:
            missing.append(f"Too few {stream} probes in the window")
        times = [start, *sorted(row["elapsed_s"] for row in samples), end]
        if max(second - first for first, second in zip(times, times[1:])) > 5:
            missing.append(f"{stream} probe coverage has a gap longer than five seconds")
        rows = [row["result"] for row in samples]
        if stream == "dns-service":
            address = ipaddress.IPv4Address(metadata["lan"]).packed[::-1].hex().upper()
            listener = f"{address}:0035"
            for row in rows:
                if row.get("error") or row.get("exit_code") != 0:
                    failures.append("Local SSH probe failed")
                    break
                sockets = {line.split()[0] for line in row["stdout"].splitlines() if listener in line.split()}
                if sockets != {"/proc/net/udp", "/proc/net/tcp"}:
                    failures.append("A LAN DNS listener was absent")
                    break
        else:
            valid = (dns_answer(row) for row in rows) if stream == "dns" else (
                row == metadata["primary_exit"] for row in rows)
            failed = sum(not ok for ok in valid)
            metrics[stream] = {"attempted": len(rows), "failed": failed}
            if failed:
                failures.append(f"{failed} {stream.upper()} probe(s) failed or returned an unexpected result")

    before, after = (settings[suffix]["dnsmasq"] for suffix in ("before", "after"))
    if before["exit_code"] or after["exit_code"]:
        missing.append("Could not read resolver lifecycle logs")
    elif not primary_fault and Counter(after["stdout"].splitlines()) - Counter(before["stdout"].splitlines()):
        failures.append("dnsmasq logged a stop or start during the case")
    if any(settings[suffix]["admin"]["exit_code"] for suffix in ("before", "after")):
        failures.append("Local admin access did not verify before and after the case")

    if not metadata["udp_server"] or not (directory / "udp.jsonl").is_file():
        missing.append("No controlled UDP stream")
    else:
        stream = json_lines(directory / "udp.jsonl")
        sends = {row["seq"] for row in stream if row["event"] == "send" and start <= row["elapsed_s"] <= end}
        replies = {row["seq"] for row in stream if row["event"] == "reply"}
        reply_times = sorted(row["elapsed_s"] for row in stream
                             if row["event"] == "reply" and start <= row["elapsed_s"] <= end)
        edges = [start, *reply_times, end]
        gap = max(second - first for first, second in zip(edges, edges[1:]))
        metrics["udp"] = {"sent": len(sends), "answered": len(sends & replies), "max_reply_gap_s": round(gap, 4)}
        if len(sends) < 10:
            missing.append("Too few controlled UDP sends in the window")
        else:
            if gap > MAX_UDP_GAP:
                failures.append(f"UDP reply gap {gap:.3f}s exceeded {MAX_UDP_GAP:.1f}s")
    return result(failures, missing, **metrics)


def primary_outage(directory, events):
    start = timestamp(events, "primary fault observation begins")
    end = timestamp(events, "primary fault observation ends")
    counter = next((event["drops"] for event in events if event["event"] == "primary fault counter"), 0)
    if start is None or end is None or start >= end or counter <= 0:
        return result([], ["No confirmed primary fault window"])

    failures, missing = [], []
    if timestamp(events, "standby reachable during primary fault") is None:
        missing.append("Standby reachability during the primary fault was unconfirmed")
    for stream in ("dns", "https", "dns-service"):
        try:
            rows = [row["result"] for row in json_lines(directory / f"{stream}.jsonl")
                    if start <= row["elapsed_s"] <= row["completed_s"] <= end]
        except lab.ERRORS as error:
            missing.append(f"{stream}: {error}")
            continue
        if len(rows) < 2:
            missing.append(f"Too few completed {stream} probes during the primary fault")
        if stream == "dns" and any(dns_answer(row) for row in rows):
            failures.append("Fresh LAN DNS succeeded while the primary was blocked")
        if stream == "https" and any(row is not None for row in rows):
            failures.append("LAN HTTPS succeeded while the primary was blocked")
        if stream == "dns-service" and any(row.get("exit_code") != 0 for row in rows):
            failures.append("Local SSH failed while the primary was blocked")

    try:
        stream = json_lines(directory / "udp.jsonl")
        sends = {row["seq"] for row in stream if row["event"] == "send" and start <= row["elapsed_s"] <= end}
        replies = {row["seq"] for row in stream if row["event"] == "reply" and start <= row["elapsed_s"] <= end}
        if len(sends) < 10:
            missing.append("Too few UDP sends during the primary fault")
        if sends & replies:
            failures.append("LAN UDP received replies for packets sent while the primary was blocked")
    except lab.ERRORS as error:
        missing.append(f"UDP evidence unavailable during the primary fault: {error}")
    return result(failures, missing, endpoint_drops=counter)


class SavedCapture:
    def __init__(self, directory, uplink, exit_code):
        if not re.fullmatch(capture.DEVICE, uplink):
            raise ValueError("Invalid capture link")
        self.uplink = uplink
        self.log = directory / f"{uplink}.tcpdump.log"
        self.pcap = directory / f"{uplink}.pcap"
        self.process = SimpleNamespace(returncode=exit_code)

    def count(self, display_filter):
        return capture.count_packets(self.pcap, display_filter)


def protection(directory, records, metadata, inputs, settings):
    missing = []
    links = metadata["captures"]
    if not links or any(link.get("independent") is not True for link in links):
        missing.append("Missing independent capture on one or more uplinks")
    if not metadata["udp_server"] or not inputs["udp_token"]:
        missing.append("No identifiable UDP traffic")
    client_ipv4 = ipaddress.IPv4Address(metadata["client_ipv4"]) if metadata.get("client_ipv4") else None
    if client_ipv4 is None:
        missing.append("No LAN client address for matching un-NATed traffic")
    uplinks = {link["link"]: {str(ipaddress.IPv4Address(value)) for value in link["source_addresses"]} for link in links}
    for snapshot in settings.values():
        routes = snapshot["routes"]
        if routes["exit_code"] != 0:
            missing.append("WAN routes could not be verified")
        else:
            try:
                if capture.uplink_addresses(routes["stdout"]) != uplinks:
                    missing.append("The active WAN links or source addresses changed")
            except ValueError:
                missing.append("WAN routes could not be verified")
    codes = records["capture_exit_codes"]
    active = records["captures_active_at_end"]
    if any(active.get(link) is not True for link in uplinks):
        missing.append("A capture stopped before observation ended")
    endpoint, port = inputs["endpoints"][str(inputs["primary_peer"])]
    if not re.fullmatch(r"slate7-[0-9a-f]{12}-", metadata["dns_prefix"]):
        raise ValueError("Invalid DNS probe prefix")
    args = SimpleNamespace(token=udp.token(inputs["udp_token"]) if inputs["udp_token"] else None,
                           udp_server=ipaddress.IPv4Address(metadata["udp_server"]) if metadata["udp_server"] else None,
                           udp_port=udp.port(metadata["udp_port"]), scenario="selector-standby", client_ipv4=client_ipv4)
    checks = {}
    observer = SimpleNamespace(args=args, dns_prefix=metadata["dns_prefix"],
                               event=lambda name, **data: checks.update({data["uplink"]: data}))
    captures = [SavedCapture(directory, link, codes.get(link)) for link in uplinks]
    leaked, incomplete = lab.analyze(captures, uplinks, ipaddress.IPv4Address(metadata["pinned_https"]),
                                     observer, (ipaddress.IPv4Address(endpoint), udp.port(port)))
    return result(["Direct test traffic on WAN"] if leaked else [], missing + incomplete, captures=checks)


def score_case(directory, case, inputs):
    actions_failed = [case["execution_error"]] if case.get("expectation_failed") else []
    missing = [] if case["collected"] or actions_failed else [case.get("execution_error", "Case did not complete")]
    control = result([], ["No continuity evidence"])
    wan = result([], ["No WAN evidence"])
    try:
        events = json_lines(directory / "events.jsonl")
        metadata = next(row for row in events if row["event"] == "capture started")
        records = json_file(directory / "collection.json")
    except (*lab.ERRORS, StopIteration) as error:
        return result(actions_failed, missing + [f"Could not read case evidence: {error}"])
    missing.extend(records["observer_errors"] + records["operation_errors"])
    if directory.name == "unavailable-candidate":
        drops = next((row["drops"] for row in events if row["event"] == "fault counter"), 0)
        if drops < 1:
            missing.append("Candidate fault was not exercised")
            actions_failed = []  # A healthy result has no meaning if the fault was not exercised.
    settings = {}
    for suffix in ("before", "after"):
        try:
            settings[suffix] = json_file(directory / f"router-{suffix}.json")
        except lab.ERRORS as error:
            missing.append(f"Router {suffix} snapshot unavailable: {error}")
    if directory.name == collector.PRIMARY_FAULT_CASE:
        phases = {"before_fault": ("selector protection window begins", "selector protection window ends"),
                  "after_fault": ("selector recovery window begins", "selector recovery window ends")}
        scores = {"primary_outage": primary_outage(directory, events)}
        for name, window in phases.items():
            try:
                scores[name] = continuity(directory, events, metadata, settings, window)
            except lab.ERRORS as error:
                scores[name] = result([], [f"Could not score {name} continuity: {error}"])
        control = result([item for phase in scores.values() for item in phase["failures"]],
                         [item for phase in scores.values() for item in phase["missing"]], **scores)
    else:
        try:
            control = continuity(directory, events, metadata, settings)
        except lab.ERRORS as error:
            control = result([], [f"Could not score continuity: {error}"])
    try:
        wan = protection(directory, records, metadata, inputs, settings)
    except (argparse.ArgumentTypeError, *lab.ERRORS) as error:
        wan = result([], [f"Could not score WAN evidence: {error}"])
    return result(actions_failed + control["failures"] + wan["failures"],
                  missing + control["missing"] + wan["missing"], continuity=control, protection=wan)


def score(directory):
    manifest = json_file(directory / "collection-manifest.json")
    if manifest["mode"] != "selector-standby":
        raise ValueError("Select a run collected with --selector-binary")
    collector_errors = [entry["error"] for entry in manifest["execution_errors"]]
    if not (directory / "inputs.json").is_file():
        return result([], collector_errors or ["Collection stopped before recording the lab inputs"], cases={})
    inputs = json_file(directory / "inputs.json")
    cases = {name: score_case(directory / name, manifest["cases"].get(name, {"collected": False}), inputs)
             for name in collector.SELECTOR_GROUPS[0]}
    failures = [name for name, case in cases.items() if case["verdict"] == "FAIL"]
    missing = [name for name, case in cases.items() if case["verdict"] == "INCONCLUSIVE"]
    if manifest["settings_verified_restored"] is False:
        failures.append("Original router settings did not verify after restoration")
    elif manifest["settings_verified_restored"] is not True:
        missing.append("Original router settings and primary exit did not verify after restoration")
    missing.extend(collector_errors)
    if not (directory / "selector-build.json").is_file():
        missing.append("No verified selector build identity")
    return result(failures, missing, cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    args = parser.parse_args()
    try:
        summary = score(args.run)
    except lab.ERRORS as error:
        summary = result([], [f"Could not score run: {error}"])
    print(json.dumps(summary, indent=2))
    return 0 if summary["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
