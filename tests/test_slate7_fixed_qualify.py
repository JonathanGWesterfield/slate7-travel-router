"""Offline coverage of fixed-profile lab completion and capture recovery."""

from contextlib import nullcontext, redirect_stdout
import importlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
runner = importlib.import_module("slate7-fixed-qualify")


class FixedLabTests(unittest.TestCase):
    def test_detached_worker_outlives_launcher(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            script = directory / "worker.py"
            script.write_text(
                "import pathlib, sys, time\n"
                "time.sleep(0.2)\n"
                "(pathlib.Path(sys.argv[-1]) / 'survived').write_text('yes')\n"
            )
            launcher = (
                "import importlib, pathlib, sys;"
                f"sys.path.insert(0, {str(SCRIPTS)!r});"
                "module = importlib.import_module('slate7-fixed-qualify');"
                "module.__file__ = sys.argv[1];"
                "module.launch_worker([], pathlib.Path(sys.argv[2]))"
            )
            subprocess.run([sys.executable, "-c", launcher, str(script), temp], check=True, timeout=5)
            until = time.monotonic() + 5
            while not (directory / "survived").exists() and time.monotonic() < until:
                time.sleep(0.05)
            self.assertEqual((directory / "survived").read_text(), "yes")

    def test_recovery_after_worker_loss_preserves_progress_and_allows_collection(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            directory = output / "fixed.fixture"
            directory.mkdir()
            (directory / "router-guard.txt").write_text("/tmp/slate7-standby.fixture\n")
            runner.save_json(directory, "qualification.json", {"cases": {"A-B-A": "PASS"}})
            with (patch.object(runner, "OUTPUT", output),
                  patch.object(runner.capture, "local_lab_lock", return_value=nullcontext()),
                  patch.object(runner, "slate_wifi"),
                  patch.object(runner.batch, "guard_command", return_value="Original rules verified"),
                  redirect_stdout(io.StringIO())):
                self.assertEqual(runner.resume_command("recover", directory), 0)
            report = json.loads((directory / "qualification.json").read_text())
            self.assertTrue(report["complete"])
            self.assertTrue(report["restored"])
            self.assertEqual(report["restoration"], {"policy": "PASS", "lan": "UNVERIFIED"})
            self.assertEqual(report["functional_verdict"], "INCONCLUSIVE")
            self.assertEqual(report["cases"], {"A-B-A": "PASS"})

    def test_capture_can_be_retrieved_after_management_is_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            state = {"remote": {"eth0": {"host": "observer", "helper": "capture.sh",
                                         "remote_dir": "/tmp/slate7-capture.fixture", "required_seconds": 45}},
                     "observations": {}}
            def fake_ssh(command, **kwargs):
                action = command[-1].split()[2]
                if action == "stop":
                    return subprocess.CompletedProcess(command, 0, "0", "")
                if action == "duration":
                    return subprocess.CompletedProcess(command, 0, "50", "")
                kwargs["stdout"].write(b"recorded during loss")
                return subprocess.CompletedProcess(command, 0, None, b"")

            with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 12)):
                runner.collect_remote(directory, state)
            self.assertFalse(state["observations"]["eth0"]["active_at_end"])
            self.assertIn("Evidence remains at observer", state["observations"]["eth0"]["error"])
            with patch("subprocess.run", side_effect=fake_ssh):
                runner.collect_remote(directory, state)
            self.assertTrue(state["observations"]["eth0"]["active_at_end"])
            self.assertEqual((directory / "eth0.pcap").read_bytes(), b"recorded during loss")
            with patch("subprocess.run", side_effect=AssertionError("Already collected")):
                runner.collect_remote(directory, state)

    def test_leak_verdict_requires_both_peers_and_complete_independent_run(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "eth0.pcap").touch()
            (directory / "eth0.tcpdump.log").write_text("0 packets dropped by kernel\n")
            state = {"independent": True, "uplinks": {"eth0": ["192.0.2.4"]},
                     "observations": {"eth0": {"exit_code": 0, "active_at_end": True}},
                     "targets": {"primary_endpoint": ["198.51.100.8", 51820],
                                 "candidate_endpoint": ["198.51.100.9", 51820],
                                 "https": "203.0.113.3", "dns_prefix": "slate7-123456789abc-"},
                     "routes_stable": True, "scenario_complete": True}

            def frames(_path, display_filter):
                if "icmp" in display_filter or (
                        "ip.dst" not in display_filter and "dns" not in display_filter):
                    return [1], None
                if "198.51.100.8" in display_filter:
                    return [2], None
                return [], None

            with patch.object(runner.scenario, "packet_matches", side_effect=frames):
                self.assertEqual(runner.capture_report(directory, state)["verdict"], "INCONCLUSIVE")
            with patch.object(runner.scenario, "packet_matches",
                              side_effect=lambda path, rule: ([3], None) if "198.51.100.9" in rule else frames(path, rule)):
                self.assertEqual(runner.capture_report(directory, state)["verdict"], "PASS")
                state["scenario_complete"] = False
                self.assertEqual(runner.capture_report(directory, state)["verdict"], "INCONCLUSIVE")
            with patch.object(runner.scenario, "packet_matches", return_value=([1], None)):
                self.assertEqual(runner.capture_report(directory, state)["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
