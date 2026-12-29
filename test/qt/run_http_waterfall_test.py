#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the HTTP waterfall in the built Wireshark application."""
import argparse
import os
from pathlib import Path
import socket
import subprocess

from run_follow_stream_filter_test import build_driver, tcp_packet, write_http_fixture, write_packets


def write_errors(path):
    client = socket.inet_aton("192.0.2.1")
    server = socket.inet_aton("192.0.2.2")
    packets = []
    for i in range(3):
        port = 55000 + i
        request = b"GET /failure HTTP/1.1\r\nHost: example.test\r\n\r\n"
        packets.extend([tcp_packet(client, server, port, 80, 100, 0, 2),
                        tcp_packet(server, client, 80, port, 200, 101, 0x12),
                        tcp_packet(client, server, port, 80, 101, 201, 0x18, request)])
        if i == 0:
            packets.append(tcp_packet(server, client, 80, port, 201, 101 + len(request), 0x18,
                                      b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n"))
        elif i == 1:
            packets.append(tcp_packet(server, client, 80, port, 201, 101 + len(request), 0x14))
    write_packets(path, packets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2]
    build = args.build_dir.resolve()
    output = build / "http-waterfall-test"
    profile = output / "config"
    profile.mkdir(parents=True, exist_ok=True)
    mixed, errors = output / "mixed.pcap", output / "errors.pcap"
    write_http_fixture(mixed)
    write_errors(errors)
    exe = build_driver(source, build, output, "test/qt/http_waterfall_integration.cpp",
                       "http_waterfall_integration")
    env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(profile))
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    for case, capture in [("mixed", mixed), ("errors", errors),
                          ("h2", source / "test/captures/http2_follow_multistream.pcapng")]:
        subprocess.run([exe, "-n", "-r", capture, "-Y", "frame.number <= 4"], timeout=60,
                       env=dict(env, WATERFALL_CASE=case), check=True)


if __name__ == "__main__":
    main()
