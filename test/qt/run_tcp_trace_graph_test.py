#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise TCP stream graphs using a synthetic capture with overlapping events."""

import argparse
import os
from pathlib import Path
import socket
import struct
import subprocess

from run_follow_stream_filter_test import build_driver, checksum, ethernet_ipv4, udp_packet


def write_fixture(path):
    client = socket.inet_aton("192.0.2.1")
    server = socket.inet_aton("192.0.2.2")

    def packet(forward, seq, ack, flags=0x10, size=0, win=1000, options=b""):
        src, dst, sport, dport = (server, client, 443, 50000) if forward else (client, server, 50000, 443)
        offset = (5 + len(options) // 4) << 4
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset, flags, win, 0, 0)
        tcp += options + b"x" * size
        pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        return ethernet_ipv4(6, src, dst, tcp)

    sack_ok = bytes([4, 2, 1, 1])
    sacks = bytes([1, 1, 5, 18]) + struct.pack("!4I", 2201, 2301, 2401, 2501)
    data = packet(True, 2201, 1001, size=100)
    packets = [
        (0, packet(False, 1000, 0, 2, options=sack_ok)),
        (1, packet(True, 2000, 1001, 0x12, options=sack_ok)),
        (2, packet(False, 1001, 2001)),
        (3, packet(True, 2001, 1001, size=100)),
        (3, data), (3, data),
        (3, packet(False, 1001, 2101, options=sacks)),
        (4, packet(True, 2001, 1001, size=100)),
        (5, packet(False, 1001, 2301, win=0)),
        (6, packet(True, 2301, 1001, size=1)),
        (7, packet(False, 1001, 2301, win=0)),
        (8, packet(False, 1001, 2301)),
        (9, packet(False, 1001, 2301, win=0)),
        (12, udp_packet(client, server, 51000, 51001, b"capture end")),
    ]
    with path.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for second, data in packets:
            capture.write(struct.pack("<IIII", 1700000000 + second, 0, len(data), len(data)) + data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    args = parser.parse_args()
    build = args.build_dir.resolve()
    output = build / "tcp-trace-graph-test"
    profile = output / "config"
    profile.mkdir(parents=True, exist_ok=True)
    fixture = output / "events.pcap"
    write_fixture(fixture)
    exe = build_driver(Path(__file__).resolve().parents[2], build, output,
                       "test/qt/tcp_trace_graph_integration.cpp", "tcp_trace_graph_integration")
    env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(profile))
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    subprocess.run([exe, "-n", "-r", fixture, "-o", "tcp.detect_duplicate_packets:TRUE"],
                   env=env, timeout=90, check=True)


if __name__ == "__main__":
    main()
