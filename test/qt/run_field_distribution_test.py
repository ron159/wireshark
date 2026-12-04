#!/usr/bin/env python3
"""Exercise field distributions through the packet details context menu."""

import argparse
import os
from pathlib import Path
import socket
import struct
import subprocess

from run_follow_stream_filter_test import build_driver, udp_packet


def write_fixture(path):
    client = socket.inet_aton("192.0.2.1")
    server = socket.inet_aton("192.0.2.2")

    def query(*labels):
        questions = b"".join(bytes([len(label)]) + label + b"\0\0\1\0\1" for label in labels)
        dns = struct.pack("!6H", 1, 0x100, len(labels), 0, 0, 0) + questions
        return udp_packet(client, server, 51000, 53, dns)

    packets = [query(b"a", b"a", b"b"), query(b"b"),
               udp_packet(client, server, 51000, 52000, b"no DNS field"),
               query(b"a", b"hidden")]
    with path.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for number, packet in enumerate(packets, 1):
            capture.write(struct.pack("<IIII", number, 0, len(packet), len(packet)) + packet)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    args = parser.parse_args()
    build = args.build_dir.resolve()
    output = build / "field-distribution-test"
    profile = output / "config"
    profile.mkdir(parents=True, exist_ok=True)
    fixture = output / "questions.pcap"
    write_fixture(fixture)
    exe = build_driver(Path(__file__).resolve().parents[2], build, output,
                       "test/qt/field_distribution_integration.cpp", "field_distribution_integration")
    env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(profile))
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    subprocess.run([exe, "-n", "-r", fixture, "-Y", "frame.number == 1 || frame.number in {2..3}"],
                   env=env, timeout=60, check=True)


if __name__ == "__main__":
    main()
