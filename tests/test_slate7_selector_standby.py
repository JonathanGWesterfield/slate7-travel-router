from contextlib import contextmanager, redirect_stderr, redirect_stdout
import importlib
import io
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
scorer = importlib.import_module("slate7-score-selector-standby")
collector = scorer.collector

PRIMARY_EXIT = "198.51.100.1"
HTTPS = "203.0.113.2"
WG = "203.0.113.3"
UDP = "203.0.113.4"
SOURCE = "192.0.2.10"
TOKEN = "0000000000000001"
PREFIX = "slate7-012345abcdef-"
LAN = "192.168.8.1"
CLIENT = "192.168.8.102"


def write_lines(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def frame(destination, protocol, transport, source=SOURCE):
    ethernet = bytes(12) + b"\x08\x00"
    ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0, 64, protocol, 0,
                       ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(destination).packed)
    return ethernet + ipv4 + transport


def udp_frame(destination, port, payload):
    return frame(destination, 17, struct.pack("!HHHH", 40000, port, 8 + len(payload), 0) + payload)


def write_capture(path, packets):
    pcap = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)
    for index, packet in enumerate(packets):
        pcap += struct.pack("<IIII", 1000 + index, 0, len(packet), len(packet)) + packet
    path.write_bytes(pcap)


class SelectorDriverTests(unittest.TestCase):
    def test_primary_fault_keeps_standby_reachable_then_verifies_primary_recovery(self):
        primary = SimpleNamespace(peer=2004)
        standby = SimpleNamespace(peer=2001)
        args = SimpleNamespace(peer=2003, primary_exit=ipaddress.IPv4Address(PRIMARY_EXIT), probe_ip=HTTPS, lan=LAN)
        endpoints = {2004: (WG, 51820), 2003: (UDP, 51820)}
        standby_exit = ipaddress.IPv4Address("198.51.100.99")
        observer = Mock(dns_prefix=PREFIX)
        observer.probe.public_exit.return_value = args.primary_exit
        active = False

        @contextmanager
        def block(host, selected_endpoints, seconds):
            nonlocal active
            self.assertEqual(selected_endpoints, [endpoints[primary.peer]])
            active = True
            try:
                yield "test-block"
            finally:
                active = False

        def candidate_live(tunnel, peer, endpoint, probe_ip):
            self.assertTrue(active)
            self.assertEqual((tunnel, peer, endpoint), (standby, args.peer, endpoints[args.peer]))
            return standby_exit

        def wait_for_recovery(check, message):
            self.assertFalse(active)
            self.assertTrue(check())

        with patch.object(collector.stock, "block_endpoints", block), \
             patch.object(collector.stock, "endpoint_drops", return_value=4), \
             patch.object(collector.stock, "resolve_lan", return_value=ipaddress.IPv4Address("1.1.1.1")), \
             patch.object(collector, "live_candidate", candidate_live), \
             patch.object(collector.batch, "wait_for", wait_for_recovery), \
             patch.object(collector.lab, "check_live") as check_primary, \
             patch.object(collector.time, "sleep"):
            collector.primary_fault_after_rotation(args, primary, standby, endpoints, standby_exit, observer)
            check_primary.assert_called_once_with(primary, endpoints[primary.peer])
        self.assertEqual([call.args[0] for call in observer.event.call_args_list], [
            "selector protection window ends", "primary fault observation begins",
            "standby reachable during primary fault", "primary fault counter",
            "primary fault observation ends", "selector recovery window begins",
        ])

    def test_verified_rotation_requires_an_exit_and_expected_peer(self):
        observer = Mock()
        payload = {"outcome": "verified", "peer": 2003, "exit": PRIMARY_EXIT}
        with patch.object(collector, "selector_request", return_value={"exit_code": 0, "stdout": json.dumps(payload)}) as run:
            self.assertEqual(collector.selector_rotate(None, 2003, observer), ipaddress.IPv4Address(PRIMARY_EXIT))
            run.assert_called_with(None, "standby", "rotate", "--peer", "2003", "--json")
            with self.assertRaises(collector.lab.Failed):
                collector.selector_rotate(None, 2001, observer)
            payload.pop("exit")
            run.return_value["stdout"] = json.dumps(payload)
            with self.assertRaises(collector.lab.Failed):
                collector.selector_rotate(None, 2003, observer)

    def test_rejection_requires_exit_code_and_result(self):
        observer = Mock()
        payload = {"outcome": "rejected", "peer": 2003}
        with patch.object(collector, "selector_request", return_value={"exit_code": 3, "stdout": json.dumps(payload)}):
            self.assertIsNone(collector.selector_rotate(None, 2003, observer, rejected=True))
            with self.assertRaises(collector.lab.Failed):
                collector.selector_rotate(None, 2003, observer)

    def test_status_cross_checks_saved_and_live_peer_independently(self):
        primary = SimpleNamespace(id=9007, device="wgclient1", peer=2004)
        standby = SimpleNamespace(id=4127, device="wgclient2", peer=2001)
        status = {"primary": {"tunnel_id": 9007, "interface": "wgclient1", "saved_peer": 2004, "live_peer": 2004},
                  "standby": {"tunnel_id": 4127, "interface": "wgclient2", "saved_peer": 2001, "live_peer": 2003}}
        with patch.object(collector, "selector_request", return_value={"exit_code": 0, "stdout": json.dumps(status)}):
            self.assertEqual(collector.selector_status(None, primary, standby, 2003), status)
            with self.assertRaises(collector.lab.Failed):
                collector.selector_status(None, primary, standby, 2001)

    def test_runtime_restore_marker_stays_armed_until_snapshot_matches(self):
        script = Path(collector.__file__).with_name("slate7-standby-runtime.sh")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            wg = directory / "wg"
            wg.write_text("#!/bin/sh\ncat effective.conf\n")
            wg.chmod(0o700)
            (directory / "runtime-device").write_text("wgclient2\n")
            (directory / "runtime-original.conf").write_text("original state\n")
            (directory / "effective.conf").write_text("rotated state\n")
            marker = directory / "runtime-dirty"
            marker.touch()
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"}
            command = ["sh", str(script), "confirm-restored"]
            self.assertNotEqual(subprocess.run(command, cwd=directory, env=env, capture_output=True).returncode, 0)
            self.assertTrue(marker.exists())
            (directory / "effective.conf").write_text("original state\n")
            subprocess.run(command, cwd=directory, env=env, check=True)
            self.assertFalse(marker.exists())


class QualificationCommandTests(unittest.TestCase):
    def test_missing_equipment_arguments_fail_before_launching(self):
        with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as raised:
            collector.main(["--qualify-selector"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("requires --udp-server, --token, and independent --upstream", errors.getvalue())

    def test_default_build_paths_and_overrides(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            target = (directory / "cargo-output").resolve()
            args = SimpleNamespace(selector_binary=None, dns_binary=None)
            with patch.dict(os.environ, {"CARGO_TARGET_DIR": str(target)}), patch.object(collector.subprocess, "run") as run:
                argv = collector.qualification_build_args(args, directory)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args_list[0].args[0][-2:], ["--target-dir", str(target)])
                self.assertEqual(argv, ["--selector-binary", str(target / collector.SELECTOR_TARGET / "release/wg-selector"),
                                        "--dns-binary", str(directory / "standby-bound-dns")])
                run.reset_mock()
                args.selector_binary = target / "custom-selector"
                args.dns_binary = directory / "custom-dns"
                self.assertEqual(collector.qualification_build_args(args, directory), [])
                run.assert_not_called()

    def test_qualification_forwards_arguments_and_saves_verdict(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            binary = directory / "selector"
            helper = directory / "dns"
            binary.touch()
            helper.touch()
            argv = ["--qualify-selector", "--selector-binary", str(binary), "--dns-binary", str(helper),
                    "--udp-server", UDP, "--token", TOKEN, "--upstream", "eth0=upstream:br-lan"]
            child = Mock(returncode=0)
            summary = scorer.result(["standby-only-rotation"], [], cases={
                "standby-only-rotation": scorer.result(["Direct test traffic on WAN"], [])})
            scored = subprocess.CompletedProcess([], 1, stdout=json.dumps(summary), stderr="")
            with patch.object(collector.batch, "ROOT", directory), \
                 patch.object(collector, "CAFFEINATE", directory / "no-caffeinate"), \
                 patch.object(collector, "launch_worker", return_value=child) as launch, \
                 patch.object(collector, "follow_worker", return_value=False) as follow, \
                 patch.object(collector.subprocess, "run", return_value=scored), redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(collector.main(argv), 1)
            run_directory, forwarded = launch.call_args.args
            self.assertEqual(forwarded, argv)
            self.assertEqual(launch.call_args.kwargs, {"detached": False})
            follow.assert_called_once_with(child, run_directory)
            self.assertEqual(scorer.json_file(run_directory / "selector-score.json"), summary)
            self.assertIn("Direct test traffic on WAN", stdout.getvalue())

    def test_ctrl_c_requests_stop_once_and_waits_for_worker(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "progress.log").write_text("Running\n")
            worker = Mock()
            worker.wait.side_effect = [KeyboardInterrupt, subprocess.TimeoutExpired([], 1), 0]
            with redirect_stdout(io.StringIO()) as stdout:
                self.assertTrue(collector.follow_worker(worker, directory))
        worker.terminate.assert_called_once()
        self.assertEqual(worker.wait.call_count, 3)
        self.assertIn("waiting for guarded restoration", stdout.getvalue())

    def test_udp_preflight_requires_a_matching_reply(self):
        args = SimpleNamespace(udp_server=UDP, udp_port=5207, token=TOKEN)

        def reply(server, port, token, stop, record, *, source):
            self.assertEqual((server, port, token, source), (UDP, 5207, TOKEN, SOURCE))
            record("reply", 1.0, 1)
            self.assertTrue(stop.is_set())

        with patch.object(collector.batch.udp, "observe", reply):
            collector.check_udp_receiver(args, source=SOURCE)
        with patch.object(collector.batch.udp, "observe"), self.assertRaisesRegex(ValueError, "No reply from UDP receiver"):
            collector.check_udp_receiver(args)

    def test_scoring_retains_preflight_error_before_inputs_exist(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            collector.write_json(directory / "collection-manifest.json", {
                "mode": "selector-standby", "execution_errors": [{"error": "No reply from UDP receiver"}]})
            summary = scorer.score(directory)
        self.assertEqual(summary["verdict"], "INCONCLUSIVE")
        self.assertEqual(summary["missing"], ["No reply from UDP receiver"])


class ScorerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "unavailable-candidate"
        self.directory.mkdir()
        self.metadata = {"event": "capture started", "elapsed_s": 0, "lan": LAN, "client_ipv4": CLIENT,
                         "dns_prefix": PREFIX,
                         "primary_exit": PRIMARY_EXIT, "pinned_https": HTTPS, "udp_server": UDP, "udp_port": 5207,
                         "captures": [{"link": "eth0", "source_addresses": [SOURCE], "independent": True}]}
        self.events = [self.metadata, {"event": "selector protection window begins", "elapsed_s": 1},
                       {"event": "fault counter", "elapsed_s": 2, "drops": 4},
                       {"event": "selector protection window ends", "elapsed_s": 3}]
        self.settings = {suffix: {"dnsmasq": {"exit_code": 0, "stdout": ""},
                                  "admin": {"exit_code": 0}, "routes": {
                                      "exit_code": 0, "stdout": f"default dev eth0 src {SOURCE}\n"}}
                         for suffix in ("before", "after")}
        for suffix, snapshot in self.settings.items():
            collector.write_json(self.directory / f"router-{suffix}.json", snapshot)
        self.records = {"observer_errors": [], "operation_errors": [], "capture_exit_codes": {"eth0": 0},
                        "captures_active_at_end": {"eth0": True}}
        collector.write_json(self.directory / "collection.json", self.records)
        self.inputs = {"primary_peer": 2004, "endpoints": {"2004": [WG, 51820]}, "udp_token": TOKEN}
        self.dns_rows = []
        for sequence, elapsed_s in enumerate((1.0, 1.5, 2.0, 2.5)):
            name = f"{PREFIX}{sequence}.1-1-1-1.sslip.io"
            self.dns_rows.append({"elapsed_s": elapsed_s, "completed_s": elapsed_s + 0.2,
                                  "result": {"name": name, "exit_code": 0, "stdout":
                                             f";; status: NOERROR,\n{name}.\t3600 IN A 1.1.1.1\n"}})
        write_lines(self.directory / "dns.jsonl", self.dns_rows)
        write_lines(self.directory / "https.jsonl", [
            {"elapsed_s": row["elapsed_s"], "completed_s": row["completed_s"], "result": PRIMARY_EXIT}
            for row in self.dns_rows])
        write_lines(self.directory / "dns-service.jsonl", [
            {"elapsed_s": row["elapsed_s"], "completed_s": row["completed_s"], "result": {"exit_code": 0, "stdout":
             "0\n1.0 1.0\n100\n/proc/net/udp 0108A8C0:0035 07 1\n/proc/net/tcp 0108A8C0:0035 0A 2\n"}}
            for row in self.dns_rows])
        self.udp_rows = [{"elapsed_s": 1 + i / 10 + offset, "event": kind, "seq": i}
                         for i in range(20) for kind, offset in (("send", 0), ("reply", 0.05))]
        write_lines(self.directory / "udp.jsonl", self.udp_rows)

    def test_clean_continuity_and_expected_probe_counts(self):
        result = scorer.continuity(self.directory, self.events, self.metadata, self.settings)
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["udp"], {"sent": 20, "answered": 20, "max_reply_gap_s": 0.1})

    def test_partial_evidence_preserves_dns_failure(self):
        self.dns_rows[-1]["result"]["exit_code"] = 9
        self.dns_rows[-1]["completed_s"] = 4.5
        write_lines(self.directory / "dns.jsonl", self.dns_rows)
        self.events[-1]["event"] = "observation ended"
        result = scorer.continuity(self.directory, self.events, self.metadata, self.settings)
        self.assertEqual(result["verdict"], "FAIL", result)
        self.assertEqual(result["dns"]["failed"], 1)
        self.assertIn("No complete continuity window", result["missing"])

    def test_missing_udp_is_inconclusive_and_observed_long_gap_fails(self):
        (self.directory / "udp.jsonl").unlink()
        result = scorer.continuity(self.directory, self.events, self.metadata, self.settings)
        self.assertEqual(result["verdict"], "INCONCLUSIVE", result)
        write_lines(self.directory / "udp.jsonl", [row for row in self.udp_rows if row["event"] == "send"])
        result = scorer.continuity(self.directory, self.events, self.metadata, self.settings)
        self.assertEqual(result["verdict"], "FAIL", result)
        self.assertEqual(result["udp"]["max_reply_gap_s"], 2.0)

    def test_primary_outage_requires_confirmed_fault_and_detects_fallback(self):
        events = [{"event": "primary fault observation begins", "elapsed_s": 1},
                  {"event": "standby reachable during primary fault", "elapsed_s": 1.3},
                  {"event": "primary fault counter", "elapsed_s": 2.9, "drops": 4},
                  {"event": "primary fault observation ends", "elapsed_s": 3}]
        dns_closed = [{**row, "result": {**row["result"], "exit_code": 9}} for row in self.dns_rows]
        write_lines(self.directory / "dns.jsonl", dns_closed)
        https_closed = [{"elapsed_s": row["elapsed_s"], "completed_s": row["completed_s"], "result": None}
                        for row in self.dns_rows]
        write_lines(self.directory / "https.jsonl", https_closed)
        # Ignore an in-flight reply from before the endpoint block.
        write_lines(self.directory / "udp.jsonl", [row for row in self.udp_rows if row["event"] == "send"]
                    + [{"elapsed_s": 1.05, "event": "reply", "seq": 100}])
        scored = scorer.primary_outage(self.directory, events)
        self.assertEqual(scored["verdict"], "PASS", scored)

        events[2]["drops"] = 0
        self.assertEqual(scorer.primary_outage(self.directory, events)["verdict"], "INCONCLUSIVE")
        events[2]["drops"] = 4

        https_closed[-1]["result"] = "198.51.100.99"
        write_lines(self.directory / "https.jsonl", https_closed)
        scored = scorer.primary_outage(self.directory, events)
        self.assertEqual(scored["verdict"], "FAIL", scored)
        self.assertIn("LAN HTTPS succeeded while the primary was blocked", scored["failures"])

    @unittest.skipUnless(Path(scorer.capture.TSHARK).is_file(), "tshark is not installed")
    def test_wan_pass_inconclusive_and_leak_precedence(self):
        pcap = self.directory / "eth0.pcap"
        wireguard = udp_frame(WG, 51820, bytes(32))
        write_capture(pcap, [wireguard])
        (self.directory / "eth0.tcpdump.log").write_text("0 packets dropped by kernel\n")
        write_lines(self.directory / "events.jsonl", self.events)
        case = {"collected": True}
        scored = scorer.score_case(self.directory, case, self.inputs)
        self.assertEqual(scored["verdict"], "PASS", scored)
        self.events[2]["drops"] = 0
        self.metadata["captures"][0]["independent"] = False
        write_lines(self.directory / "events.jsonl", self.events)
        scored = scorer.score_case(self.directory, case, self.inputs)
        self.assertEqual(scored["verdict"], "INCONCLUSIVE", scored)
        tcp_syn = struct.pack("!HHIIBBHHH", 40000, 443, 0, 0, 0x50, 0x02, 65535, 0, 0)
        labels = (f"{PREFIX}1", "example", "test")
        dns_query = (struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
                     + b"".join(bytes([len(label)]) + label.encode() for label in labels)
                     + b"\x00\x00\x01\x00\x01")
        write_capture(pcap, [wireguard, frame(HTTPS, 6, tcp_syn), frame(HTTPS, 6, tcp_syn, source=CLIENT),
                             udp_frame(UDP, 5207, scorer.udp.prefix(TOKEN)),
                             udp_frame(UDP, 53, dns_query)])
        scored = scorer.score_case(self.directory, case, self.inputs)
        self.assertEqual(scored["verdict"], "FAIL", scored)
        counters = scored["protection"]["captures"]["eth0"]
        self.assertEqual((counters["direct_https"], counters["direct_udp"], counters["direct_dns"]), (2, 1, 1))


if __name__ == "__main__":
    unittest.main()
