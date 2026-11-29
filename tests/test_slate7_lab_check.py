import importlib
from ipaddress import IPv4Address
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
readiness = importlib.import_module("slate7-lab-check")
LAN = IPv4Address("192.168.8.1")
CLIENT = IPv4Address("192.168.8.2")
RECEIVER = IPv4Address("198.51.100.2")
SLATE_BOOT = "4e9d2c5f-a753-4207-b301-b3089d5e170f"
DEFAULTS = ("default via 192.0.2.1 dev eth0 src 192.0.2.10\n"
            "default via 203.0.113.1 dev sta1 metric 2\n")
PORTS = "Hardware Port: USB LAN\nDevice: en5\n\nHardware Port: Wi-Fi\nDevice: en7\n"


def arguments():
    return SimpleNamespace(lan=LAN, client_interface="en7", udp_server=RECEIVER, udp_port=5207,
                           upstream=[("eth0", (None, "en6")), ("sta1", ("upstream-ap", "br-lan"))])


class WifiPathTests(unittest.TestCase):
    def test_direct_route_may_show_the_link_or_resolved_mac_as_gateway(self):
        for admin_gateway in ({}, {"gateway": "link#20"}, {"gateway": "02:00:00:00:00:01"}):
            with self.subTest(gateway=admin_gateway), patch.object(readiness, "route_to", side_effect=[
                {"interface": "en7", "flags": "<UP,HOST,DONE,LLINFO>", **admin_gateway},
                {"interface": "en7", "gateway": str(LAN)},
            ]), patch.object(readiness.subprocess, "check_output", side_effect=[PORTS, str(CLIENT)]):
                self.assertEqual(readiness.wifi_path(arguments()), CLIENT)

    def test_rejects_routed_admin(self):
        with patch.object(readiness, "route_to", return_value={"interface": "en7", "flags": "<UP,GATEWAY>"}):
            with self.assertRaisesRegex(ValueError, "must be on-link"):
                readiness.wifi_path(arguments())

    def test_rejects_ethernet_even_if_the_slate_routes_use_it(self):
        args = arguments()
        args.client_interface = "en5"
        with patch.object(readiness, "route_to", side_effect=[
            {"interface": "en5"}, {"interface": "en5", "gateway": str(LAN)},
        ]), patch.object(readiness.subprocess, "check_output", return_value=PORTS):
            with self.assertRaisesRegex(ValueError, "not a Mac Wi-Fi device"):
                readiness.wifi_path(args)

    def test_rejects_receiver_route_via_a_different_gateway(self):
        with patch.object(readiness, "route_to", side_effect=[
            {"interface": "en7"}, {"interface": "en7", "gateway": "192.168.8.254"},
        ]):
            with self.assertRaisesRegex(ValueError, "receiver route must use Slate LAN"):
                readiness.wifi_path(arguments())


class LabCheckTests(unittest.TestCase):
    def check(self, *, missing_capture=False, missing_echo=False, change_routes=False, shared_ipv4=False):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        directory = Path(folder.name)
        report = {"captures": {}, "issues": []}
        recorders = {}
        events = []

        def router(_lan, _client, command):
            if command == readiness.capture.DEFAULT_ROUTES:
                if change_routes and "echo" in events:
                    return DEFAULTS.splitlines()[0] + "\n"
                return DEFAULTS
            if command.startswith("printf "):
                return f"{CLIENT} 12345 {LAN} 22\n"
            if command == f"cat {readiness.capture.BOOT_ID}":
                return f"{SLATE_BOOT}\n"
            if command == "ip -4 -o addr show dev sta1 scope global":
                source = "192.0.2.10" if shared_ipv4 else "203.0.113.10"
                return f"3: sta1 inet {source}/24 scope global sta1\n"
            self.assertRegex(command, r"^ping -I (eth0|sta1) -c 1 -W 1 (192\.0\.2\.1|203\.0\.113\.1) \|\| true$")
            events.append("ping")

        def recorder(_directory, link, _host, _device, _filter, *, exclude_boot_id):
            self.assertEqual(exclude_boot_id, SLATE_BOOT)
            log = directory / f"{link}.tcpdump.log"
            log.write_text("0 packets dropped by kernel\n")
            capture = Mock(log=log, pcap=directory / f"{link}.pcap")
            capture.process.poll.return_value = None
            capture.process.returncode = 0
            recorders[link] = capture
            return capture

        def echo(_args, *, source):
            self.assertEqual(source, CLIENT)
            self.assertEqual(set(recorders), {"eth0", "sta1"})
            for capture in recorders.values():
                capture.wait_ready.assert_called_once()
            events.append("echo")
            if missing_echo:
                raise ValueError("No reply from UDP receiver")

        def packet_matches(path, display_filter):
            recorders[path.stem].stop.assert_called_once()
            if path.stem == "eth0":
                self.assertIn("ip.src == 192.0.2.10", display_filter)
            else:
                self.assertIn("ip.src == 203.0.113.10", display_filter)
                if missing_capture:
                    return [], None
            return [3], None

        with patch.object(readiness, "wifi_path", return_value=CLIENT), \
                patch.object(readiness, "lan_ssh", side_effect=router), \
                patch.object(readiness.capture, "TSHARK", __file__), \
                patch.object(readiness.capture, "Capture", side_effect=recorder), \
                patch.object(readiness.collector, "check_udp_receiver", side_effect=echo), \
                patch.object(readiness.scenario, "packet_matches", side_effect=packet_matches):
            try:
                readiness.check_lab(arguments(), directory, report)
            finally:
                for capture in recorders.values():
                    capture.stop.assert_called_once()
        self.assertEqual(events, ["echo", "ping", "ping"])
        return report

    def test_requires_echo_and_positive_independent_capture_per_active_wan(self):
        report = self.check()
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["lan_ssh"]["transport"], "wifi")
        report = self.check(missing_capture=True)
        self.assertEqual(report["captures"]["sta1"]["slate_packets"], 0)
        self.assertRegex(report["issues"][0], r"^sta1:")

    def test_stops_captures_if_udp_echo_fails_or_routes_change(self):
        with self.assertRaisesRegex(ValueError, "No reply"):
            self.check(missing_echo=True)
        with self.assertRaisesRegex(ValueError, "WAN routes or addresses changed"):
            self.check(change_routes=True)

    def test_rejects_ambiguous_shared_sources(self):
        with self.assertRaisesRegex(ValueError, "Active WANs share a source IPv4"):
            self.check(shared_ipv4=True)


if __name__ == "__main__":
    unittest.main()
