#!/usr/bin/env python3
"""Verify the IPv4 qualification lab over Slate LAN Wi-Fi without changing settings."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import importlib
import ipaddress
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import uuid


scenario = importlib.import_module("slate7-scenario")
collector = scenario.collector
capture, stock, udp = scenario.capture, scenario.stock, scenario.batch.udp
OUTPUT = capture.SCRIPTS.parent / "diagnostics/local/slate7-lab-readiness"


def route_to(address):
    result = stock.run(["route", "-n", "get", "-inet", str(address)], timeout=4)
    if result.returncode:
        raise ValueError(f"Could not read the Mac's IPv4 route to {address}: {result.stderr.strip()}")
    return dict(re.findall(r"^\s*(interface|gateway|flags):\s*(\S+)", result.stdout, re.M))


def wifi_path(args):
    admin = route_to(args.lan)
    flags = admin.get("flags", "").strip("<>").split(",")
    if admin.get("interface") != args.client_interface or "GATEWAY" in flags:
        raise ValueError(f"The route to Slate LAN {args.lan} must be on-link on {args.client_interface} "
                         f"(current interface: {admin.get('interface', 'unknown')})")
    receiver = route_to(args.udp_server)
    if receiver.get("interface") != args.client_interface or receiver.get("gateway") != str(args.lan):
        raise ValueError(f"The UDP receiver route must use Slate LAN {args.lan} on {args.client_interface}")
    ports = subprocess.check_output(["networksetup", "-listallhardwareports"], text=True, timeout=4)
    wifi_devices = re.findall(r"^Hardware Port: (?:Wi-Fi|AirPort)\s*\nDevice: (\S+)", ports, re.M)
    if args.client_interface not in wifi_devices:
        raise ValueError(f"{args.client_interface} is not a Mac Wi-Fi device")
    source = subprocess.check_output(["ipconfig", "getifaddr", args.client_interface], text=True, timeout=4)
    return ipaddress.IPv4Address(source.strip())


def lan_ssh(lan, client, command):
    # Preserve the alias's authentication configuration and pin this fresh connection to the LAN.
    ssh = capture.SSH[:-1] + ["-4", "-o", f"HostName={lan}", "-o", f"BindAddress={client}",
                               "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
                               "-o", "ControlPath=none", "--", "slate7", command]
    result = stock.run(ssh)
    if result.returncode:
        raise ValueError(f"SSH to Slate LAN {lan} failed: {result.stderr.strip() or result.returncode}")
    return result.stdout


def verify_admin(router, lan, client):
    connection = router('printf "%s\\n" "$SSH_CONNECTION"').split()
    if len(connection) != 4 or (connection[0], connection[2]) != (str(client), str(lan)):
        raise ValueError("Slate SSH did not confirm the Wi-Fi client and LAN address")


def wan_gateways(defaults):
    # Each nexthop occupies one segment, including on multipath default routes.
    for route in re.split(r"\bnexthop\b|\n", defaults):
        match = re.search(rf"\bvia ([\d.]+)\s+dev ({capture.DEVICE})(?:\s|$)", route)
        if match:
            yield match[2], str(ipaddress.IPv4Address(match[1]))


def check_lab(args, directory, report):
    if not Path(capture.TSHARK).is_file():
        raise ValueError("Install tshark or Wireshark on the Mac to verify the captures")
    client = wifi_path(args)

    def router(command):
        return lan_ssh(args.lan, client, command)

    verify_admin(router, args.lan, client)
    report["lan_ssh"] = {"transport": "wifi", "interface": args.client_interface,
                         "client": str(client), "lan": str(args.lan)}
    defaults = router(capture.DEFAULT_ROUTES)
    uplinks = capture.uplink_sources(defaults, router)
    report["active_wans"] = sorted(uplinks)
    points = dict(args.upstream)
    if (points.keys() != uplinks.keys() or len(points) != len(args.upstream)
            or len(set(points.values())) != len(points)):
        raise ValueError(f"Supply one distinct independent capture for each active WAN: {', '.join(sorted(uplinks))}")
    if (None, args.client_interface) in points.values():
        raise ValueError("Use a separate mirror-port adapter for local WAN capture")
    known_sources = set()
    for link, sources in uplinks.items():
        if not sources:
            raise ValueError(f"No Slate IPv4 source address found on {link}")
        if known_sources & sources:
            raise ValueError("Active WANs share a source IPv4 and the captures cannot distinguish them")
        known_sources.update(sources)
    if any(host == str(args.lan) or host in known_sources for host, _ in points.values()):
        raise ValueError("Use an independent capture host outside the Slate")
    slate_boot_id = ""
    if any(host is not None for host, _ in points.values()):
        slate_boot_id = str(uuid.UUID(router(f"cat {capture.BOOT_ID}").strip()))

    with ExitStack() as cleanup:
        recorders = {}
        for link, (host, device) in points.items():
            recorder = capture.Capture(directory, link, host, device, ("ip or arp",), exclude_boot_id=slate_boot_id)
            cleanup.callback(recorder.stop)
            recorders[link] = recorder
        for recorder in recorders.values():
            recorder.wait_ready()
        collector.check_udp_receiver(args, source=client)
        report["udp_echo"] = {"server": str(args.udp_server), "port": args.udp_port}
        # Give an idle secondary WAN traffic to capture. A gateway need not answer.
        for link, gateway in dict(wan_gateways(defaults)).items():
            router(shlex.join(["ping", "-I", link, "-c", "1", "-W", "1", gateway]) + " || true")
        active = {link: recorder.process.poll() is None for link, recorder in recorders.items()}

    if wifi_path(args) != client:
        raise ValueError("The Wi-Fi client address changed during the check")
    verify_admin(router, args.lan, client)
    current = router(capture.DEFAULT_ROUTES)
    if defaults != current or capture.uplink_sources(current, router) != uplinks:
        raise ValueError("The active WAN routes or addresses changed during the check")

    for link, recorder in recorders.items():
        host, device = points[link]
        clean = (active[link] and recorder.process.returncode == 0
                 and bool(re.search(r"^0 packets dropped by kernel", recorder.log.read_text(), re.M)))
        frames, issue = scenario.packet_matches(recorder.pcap, scenario.sources_filter(uplinks[link]))
        report["captures"][link] = {"host": host, "device": device, "slate_packets": len(frames),
                                    "complete": clean and issue is None}
        if not clean or issue or not frames:
            report["issues"].append(f"{link}: could not verify Slate traffic in a complete capture"
                                    + (f" ({issue})" if issue else ""))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lan", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("192.168.8.1"))
    parser.add_argument("--client-interface", required=True,
                        help="Mac Wi-Fi interface connected to the isolated Slate's LAN")
    parser.add_argument("--udp-server", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--udp-port", type=udp.port, default=5207)
    parser.add_argument("--token", type=udp.token, required=True)
    parser.add_argument("--upstream", type=capture.capture_point, action="append", required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"en[0-9]+", args.client_interface):
        parser.error("--client-interface must be a Mac Wi-Fi device such as en0")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="readiness.", dir=OUTPUT))
    report = {"checked_at": datetime.now(timezone.utc).isoformat(), "lan_ssh": None,
              "udp_echo": None, "active_wans": [], "captures": {}, "issues": []}
    try:
        with capture.local_lab_lock():
            check_lab(args, directory, report)
    except (*scenario.lab.ERRORS, KeyboardInterrupt) as error:
        report["issues"].append(str(error) or "Lab check interrupted")
    report["ready"] = not report["issues"]
    path = directory / "readiness.json"
    scenario.write_json(path, report)
    print(f"{'READY' if report['ready'] else 'NOT READY'} · {path}")
    for issue in report["issues"]:
        print(f"  {issue}")
    return int(not report["ready"])


if __name__ == "__main__":
    raise SystemExit(main())
