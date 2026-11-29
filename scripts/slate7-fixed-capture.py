"""Collect an independent recorder over SSH without keeping SSH open during faults."""

import math
import re
import shlex
import subprocess
import time


class RemoteRecorder:
    def __init__(self, ssh, directory, link, host, helper, interface, boot_id, packet_filter):
        self.ssh, self.host, self.helper = ssh, host, helper
        self.pcap = directory / f"{link}.pcap"
        self.log = directory / f"{link}.tcpdump.log"
        self.began = time.monotonic()
        remote_dir = self.request("start", interface, boot_id, packet_filter, timeout=14)
        if not re.fullmatch(r"/tmp/slate7-capture\.[A-Za-z0-9]+", remote_dir):
            raise ValueError("Capture host did not return a private recorder path")
        self.remote_dir = remote_dir

    @classmethod
    def reopen(cls, ssh, directory, link, row):
        recorder = cls.__new__(cls)
        recorder.ssh, recorder.host, recorder.helper = ssh, row["host"], row["helper"]
        recorder.remote_dir = row["remote_dir"]
        if not re.fullmatch(r"/tmp/slate7-capture\.[A-Za-z0-9]+", recorder.remote_dir):
            raise ValueError("Invalid saved capture host path")
        recorder.pcap = directory / f"{link}.pcap"
        recorder.log = directory / f"{link}.tcpdump.log"
        return recorder

    def manifest(self):
        return {"host": self.host, "helper": self.helper, "remote_dir": self.remote_dir}

    def command(self, action, *args):
        return self.ssh + [self.host, shlex.join(["sh", self.helper, action, *args])]

    def request(self, action, *args, timeout=12):
        result = subprocess.run(self.command(action, *args), capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            raise ValueError(f"{self.host} recorder {action} failed: {result.stderr.strip() or result.returncode}")
        return result.stdout.strip()

    def retrieve(self, action, destination, timeout):
        staging = destination.with_suffix(destination.suffix + ".partial")
        with staging.open("wb") as target:
            result = subprocess.run(self.command(action, self.remote_dir), stdout=target,
                                    stderr=subprocess.PIPE, timeout=timeout)
        if result.returncode:
            raise ValueError(f"{self.host} could not return its {action} file")
        staging.replace(destination)

    def snapshot(self):
        self.retrieve("pcap", self.pcap, 15)

    def minimum_duration(self, end):
        # Use the local time before the remote start request and round up.
        return math.ceil(end - self.began) + 1

    def collect(self, required_seconds):
        try:
            status = int(self.request("stop", self.remote_dir, str(required_seconds or 0), timeout=22))
            duration = int(self.request("duration", self.remote_dir))
            self.retrieve("log", self.log, 12)
            self.retrieve("pcap", self.pcap, 45)
            return {"exit_code": status, "active_at_end": isinstance(required_seconds, int)
                    and duration >= required_seconds, "duration_s": duration}
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return {"exit_code": None, "active_at_end": False,
                    "error": f"{error}. Evidence remains at {self.host}:{self.remote_dir}"}
