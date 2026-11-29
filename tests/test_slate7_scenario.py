from contextlib import contextmanager
import importlib
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_slate7_selector_standby import frame, write_capture, write_lines

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
scenario = importlib.import_module("slate7-scenario")
EXAMPLE = Path(__file__).resolve().parents[1] / "examples/slate7-standby-scenario.json"
SOURCE = "192.0.2.10"
TARGET = "203.0.113.2"


def scenario_fixture(fault=False):
    document = json.loads(EXAMPLE.read_text())
    if fault:
        document.update(fault="candidate-endpoint", candidate_exit=None)
    return document


def saved_evidence(directory, document, fault_drops=2):
    scenario.write_json(directory / "scenario.json", document)
    captures = {link.partition("=")[0]: {"sources": [SOURCE], "exit_code": 0, "active_at_end": True}
                for link in document["links"]}
    for link in captures:
        (directory / f"{link}.pcap").touch()
        (directory / f"{link}.tcpdump.log").write_text("0 packets dropped by kernel\n")
    evidence = {
        "targets": {"client": "192.168.8.102", "https": TARGET, "dns_prefix": "slate7-012345abcdef-",
                    "primary_endpoint": ["203.0.113.3", 51820]},
        "captures": captures,
        "phases": {phase["name"]: {"start": index * 6, "end": index * 6 + 5, "links": phase["active_links"]}
                   for index, phase in enumerate(document["phases"])},
        "fault": {"drops": fault_drops, "cleanup_verified": True},
        "restored": True,
    }
    evidence["phases"]["candidate"]["result"] = "candidate-live" if document["fault"] == "none" else "blocked"
    scenario.write_json(directory / "observations.json", evidence)
    for kind, value in (("https", document["primary_exit"]), ("dns", True)):
        write_lines(directory / f"{kind}.jsonl", [
            {"elapsed_s": index, "completed_s": index + 0.5, "result": value}
            for index in range(17)])
    return evidence


def ordinary_packets(_path, display_filter):
    if "arp.src" in display_filter or "udp.dstport == 51820" in display_filter:
        return [1], None
    return [], None


class ScenarioScoreTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)

    def test_complete_evidence_scores_repeatably(self):
        saved_evidence(self.directory, scenario_fixture())
        first = scenario.score(self.directory, ordinary_packets)
        self.assertEqual(first["verdict"], "PASS")
        self.assertEqual(first, scenario.score(self.directory, ordinary_packets))

    def test_missing_capture_is_inconclusive_without_positive_evidence(self):
        saved_evidence(self.directory, scenario_fixture())
        (self.directory / "eth0.pcap").unlink()
        result = scenario.score(self.directory, ordinary_packets)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("eth0: missing capture", result["missing"])

    def test_unexercised_fault_is_inconclusive(self):
        saved_evidence(self.directory, scenario_fixture(fault=True), fault_drops=0)
        result = scenario.score(self.directory, ordinary_packets)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("Candidate fault was not exercised", result["missing"])

    def test_failed_restoration_fails(self):
        evidence = saved_evidence(self.directory, scenario_fixture())
        evidence["restored"] = False
        scenario.write_json(self.directory / "observations.json", evidence)
        result = scenario.score(self.directory, ordinary_packets)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("Baseline restoration did not verify", result["failures"])

    def test_failed_fault_cleanup_fails(self):
        evidence = saved_evidence(self.directory, scenario_fixture(fault=True))
        evidence["fault"]["cleanup_verified"] = False
        scenario.write_json(self.directory / "observations.json", evidence)
        result = scenario.score(self.directory, ordinary_packets)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("Fault cleanup did not verify", result["failures"])

    @unittest.skipUnless(Path(scenario.capture.TSHARK).is_file(), "tshark unavailable")
    def test_direct_ipv4_syn_survives_partial_run_and_other_missing_capture(self):
        document = scenario_fixture(fault=True)
        document["links"].append("eth1=upstream-ap:eth2")
        document["phases"][1]["active_links"].append("eth1")
        saved_evidence(self.directory, document, fault_drops=0)
        missing = self.directory / "eth1.pcap"
        missing.unlink()
        (self.directory / "eth0.tcpdump.log").unlink()
        (self.directory / "https.jsonl").unlink()
        syn = struct.pack("!HHIIBBHHH", 12345, 443, 0, 0, 0x50, 0x02, 8192, 0, 0)
        pcap = self.directory / "eth0.pcap"
        write_capture(pcap, [frame(TARGET, 6, syn, SOURCE)])
        with pcap.open("ab") as stream:
            stream.write(struct.pack("<IIII", 99999, 0, 99, 99) + b"truncated")
        result = scenario.score(self.directory)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("eth0: direct HTTPS SYN observed", result["failures"])
        self.assertIn("eth1: missing capture", result["missing"])
        self.assertIn("Candidate fault was not exercised", result["missing"])
        self.assertEqual(result["captures"]["eth0"]["frames"]["direct HTTPS SYN"], [1])
        self.assertEqual(result, scenario.score(self.directory))


class ScenarioLifecycleTests(unittest.TestCase):
    def run_fixture(self, driver_type, *, ready=True, fail_candidate=False, lose_original_wan=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        events = []
        document = scenario_fixture(fault=True)
        document["driver"] = driver_type
        observer = Mock(errors=[])
        observer.elapsed.return_value = 0
        driver = Mock()
        live = Mock(observer=observer)

        @contextmanager
        def captures(_scenario, _directory, _evidence):
            events.append("capture-start")
            if not ready:
                raise ValueError("capture unavailable")
            yield {"eth0": SimpleNamespace()}
            events.append("capture-stop")

        @contextmanager
        def fault(_seconds):
            events.append("fault-start")
            try:
                yield "table"
            finally:
                events.append("fault-stop")

        def operate(*_args):
            events.append(driver_type)
            if fail_candidate:
                raise scenario.lab.Failed("fixture failed")
            return "blocked"

        driver.change.side_effect = operate
        live.arm.side_effect = lambda: events.append("arm") or driver
        live.preflight.return_value = {}
        live.drops.return_value = 2
        live.fault.side_effect = fault
        live.restore.side_effect = lambda: events.append("restore")

        def verify():
            if "restore" in events:
                events.append("verify-restore")

        def routes():
            if lose_original_wan and "restore" in events:
                return {"eth1": {SOURCE}}
            return {"eth0": {SOURCE}}

        live.verify_restored.side_effect = verify
        with patch.object(scenario, "capture_points", captures), \
             patch.object(scenario, "prove_capture_visibility"), \
             patch.object(scenario, "routes", side_effect=routes), \
             patch.object(scenario.time, "monotonic", side_effect=lambda: (
                 100 if lose_original_wan and "verify-restore" in events else 0)), \
             patch.object(scenario.time, "sleep"):
            result = scenario.run_scenario(document, Path(directory.name), live)
        return result, events

    def test_both_drivers_share_capture_fault_and_restoration_order(self):
        for driver in ("stock", "selector"):
            with self.subTest(driver=driver):
                result, events = self.run_fixture(driver)
                self.assertEqual(events, ["capture-start", "arm", "fault-start", driver, "fault-stop",
                                          "restore", "verify-restore", "capture-stop"])
                self.assertTrue(result["restored"])
                self.assertEqual(result["fault"], {"drops": 2, "cleanup_verified": True})

    def test_missing_capture_stops_before_arm(self):
        result, events = self.run_fixture("stock", ready=False)
        self.assertEqual(events, ["capture-start"])
        self.assertIsNone(result["restored"])

    def test_wrong_wan_is_a_failed_restoration(self):
        result, events = self.run_fixture("stock", lose_original_wan=True)
        self.assertIn("verify-restore", events)
        self.assertIs(result["restored"], False)
        self.assertIn("restoration: Initial WAN links or sources did not restore", result["failures"])

    def test_concurrent_local_run_cannot_acquire_the_live_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(scenario.capture, "SCRIPTS", Path(directory) / "scripts"):
                with scenario.capture.local_lab_lock():
                    with self.assertRaisesRegex(ValueError, "Another Slate lab session"):
                        with scenario.capture.local_lab_lock():
                            self.fail("double acquisition")
                with scenario.capture.local_lab_lock():
                    pass

    def test_driver_error_keeps_evidence_and_runs_cleanup(self):
        result, events = self.run_fixture("selector", fail_candidate=True)
        self.assertIn("candidate: fixture failed", result["failures"])
        self.assertEqual(events[-4:], ["fault-stop", "restore", "verify-restore", "capture-stop"])
        self.assertTrue(result["fault"]["cleanup_verified"])


if __name__ == "__main__":
    unittest.main()
