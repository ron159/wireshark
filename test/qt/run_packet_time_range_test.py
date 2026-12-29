#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check two-click inclusive display filtering at single-nanosecond precision."""
import argparse
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile

from run_follow_stream_filter_test import build_driver, tcp_packet, udp_packet


def fixture(path):
    client, server = socket.inet_aton('192.0.2.10'), socket.inet_aton('192.0.2.12')
    with path.open('wb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 65535, 1))
        # Time order differs from capture order. Frames 1 and 5 tie.
        for number, nanos in enumerate([101, 103, 104, 102, 101, 105, 100, 106, 99], 1):
            if number in (4, 7, 8):
                packet = tcp_packet(client, server, 51000 + number, 80, 1200, 0, 2)
            else:
                packet = udp_packet(client, server, 51000 + number, 4000, b'time range')
            out.write(struct.pack('<IIII', 1700000000, nanos, len(packet), len(packet)))
            out.write(packet)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, default=Path('build'))
    parser.add_argument('--screenshot-dir', type=Path)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2]
    build = args.build_dir.resolve()
    output = build / 'packet-time-range-test'
    output.mkdir(exist_ok=True)
    exe = build_driver(source, build, output, 'test/qt/packet_time_range_integration.cpp',
                       'packet_time_range_integration')
    with tempfile.TemporaryDirectory(dir=output) as temp:
        base = Path(temp)
        profile = base / 'config'
        profile.mkdir()
        (profile / 'language').write_text('ui_language.language: zh_CN\n')
        fixture(base / 'range.pcap')
        env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(profile))
        env.setdefault('QT_QPA_PLATFORM', 'offscreen')
        if args.screenshot_dir:
            args.screenshot_dir.mkdir(parents=True, exist_ok=True)
            env['WS_RANGE_IMAGES'] = str(args.screenshot_dir.resolve())
        subprocess.run([exe, '-n', '-r', base / 'range.pcap'], env=env, check=True, timeout=60)


if __name__ == '__main__':
    main()
