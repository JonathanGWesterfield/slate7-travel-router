#!/usr/bin/env python3
"""Run a bounded UDP echo receiver for the Slate 7 continuity test."""

import argparse
import ipaddress
import re
import socket
import time


INTERVAL = 0.1
SEQUENCE_BYTES = 8
PAYLOAD = bytes(128)


def token(value):
    if not re.fullmatch(r"[0-9a-f]{16}", value):
        raise argparse.ArgumentTypeError("Use 16 lowercase hexadecimal characters")
    return value


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("Port must be 1–65535")
    return number


def prefix(run_token):
    return b"slate7-udp:" + bytes.fromhex(run_token)


def echo(bind, listen_port, run_token, seconds):
    marker = prefix(run_token)
    length = len(marker) + SEQUENCE_BYTES + len(PAYLOAD)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((str(bind), listen_port))
        sock.settimeout(0.5)
        print(f"Listening on {bind}:{listen_port} for {seconds} seconds", flush=True)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                packet, source = sock.recvfrom(length + 1)
            except socket.timeout:
                continue
            if len(packet) == length and packet.startswith(marker) and packet.endswith(PAYLOAD):
                sock.sendto(packet, source)


def observe(server, listen_port, run_token, stop, record, *, source=None):
    marker = prefix(run_token)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if source is not None:
            sock.bind((str(source), 0))
        sock.connect((str(server), listen_port))
        sequence = 0
        pending = {}
        next_send = time.monotonic()
        while not stop.is_set():
            now = time.monotonic()
            if now >= next_send:
                sequence += 1
                pending.pop(sequence - 20, None)
                packet = marker + sequence.to_bytes(SEQUENCE_BYTES, "big") + PAYLOAD
                record("send", now, sequence)
                try:
                    sock.send(packet)
                    pending[sequence] = now
                except ConnectionRefusedError:
                    pass
                next_send = now + INTERVAL
            sock.settimeout(max(0.001, next_send - time.monotonic()))
            try:
                reply = sock.recv(len(packet) + 1)
            except (socket.timeout, ConnectionRefusedError):
                continue
            if len(reply) != len(packet) or not reply.startswith(marker) or not reply.endswith(PAYLOAD):
                continue
            number = int.from_bytes(reply[len(marker):len(marker) + SEQUENCE_BYTES], "big")
            if pending.pop(number, None) is not None:
                record("reply", time.monotonic(), number)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--port", type=port, default=5207)
    parser.add_argument("--token", required=True, type=token)
    parser.add_argument("--seconds", type=int, default=600)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600:
        parser.error("Receiver duration must be 1–3600 seconds")
    try:
        echo(args.bind, args.port, args.token, args.seconds)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
