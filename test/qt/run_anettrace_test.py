#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Drag generated AnetTrace traces onto an open capture in real Wireshark."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile

from run_follow_stream_filter_test import build_driver, tcp_packet, udp_packet, write_packets


def varint(number):
    result = bytearray()
    while number >= 128:
        result.append((number & 127) | 128)
        number >>= 7
    result.append(number)
    return bytes(result)


def tag(field, value):
    if isinstance(value, int):
        return varint(field * 8) + varint(value)
    if isinstance(value, str):
        value = value.encode()
    return varint(field * 8 + 2) + varint(len(value)) + value


def packet(data, seq=91):
    return tag(1, tag(10, seq) + data)


def tracks(uuid, name, tid):
    parent = tag(1, uuid) + tag(2, 'parent') + tag(4, tag(1, 800) + tag(2, tid) + tag(5, name))
    child = tag(1, uuid + 1) + tag(2, 'Network') + tag(5, uuid)
    return packet(tag(60, parent)) + packet(tag(60, child))


def generate_trace(epoch, worker='RenderLoop'):
    start = 4_242_000_000_000
    snapshot = tag(1, tag(1, 1) + tag(2, epoch)) + tag(1, tag(1, 3) + tag(2, start))
    fields = ['src', 'dst', 'flow', 'call', 'sock', 'dir']
    categories = ['anettrace.packet', 'anettrace.syscall', 'anettrace.socket.packet']
    intern = b''.join(tag(1, tag(1, i) + tag(2, s)) for i, s in enumerate(categories, 1))
    intern += b''.join(tag(3, tag(1, i) + tag(2, s)) for i, s in enumerate(fields, 1))

    def event(second, track, category=1, **args):
        payload = tag(9, 1 if category == 2 else 3) + tag(11, track) + tag(3, category)
        for name, value in args.items():
            payload += tag(4, tag(1, fields.index(name) + 1) + tag(6, value))
        return packet(tag(11, payload) + tag(8, start + second * 1_000_000_000) + tag(58, 3))

    local, remote = '192.0.2.1:51234', '198.51.100.2:443'
    trace = packet(tag(6, snapshot)) + packet(tag(13, 1) + tag(12, intern))
    # Another writer can use the same intern IDs independently.
    trace += packet(tag(13, 1) + tag(12, tag(1, tag(1, 1) + tag(2, 'other'))), 92)
    trace += event(0, 101, src=local, dst=remote, flow='tcp-1', call='ab')
    trace += event(0, 201, 2, call='ab', flow='tcp-1')
    trace += event(1, 401, 3, src=remote, dst=local, flow='tcp-1')
    trace += event(2, 401, src=local, dst=remote, flow='tcp-0')
    trace += event(4, 301, src=remote, dst=local, flow='tcp-2', sock='da')
    trace += event(4, 301, 2, sock='da')
    trace += event(6, 401, src='[::ffff:192.0.2.1]:51234', dst=remote, flow='udp-1')
    trace += event(9, 101, src='192.0.2.1:51236', dst=remote, flow='udp-2')
    trace += event(10, 501, src='192.0.2.1:51237', dst=remote, flow='udp-3')
    # Descriptors can come after the packet. Only the parent owns a thread.
    trace += tracks(100, 'ksoftirqd/0', 233) + tracks(200, worker, 811)
    trace += tracks(300, 'NextConnection', 822) + tracks(400, 'UdpReceiver', 833)
    trace += packet(tag(60, tag(1, 501) + tag(2, 'Network') + tag(5, 999)))
    return trace


def fixture(folder):
    local, remote = socket.inet_aton('192.0.2.1'), socket.inet_aton('198.51.100.2')
    packets = [
        tcp_packet(local, remote, 51234, 443, 100, 0, 2),
        tcp_packet(remote, local, 443, 51234, 200, 101, 0x12),
        tcp_packet(local, remote, 51234, 443, 101, 201, 0x10),
        tcp_packet(remote, local, 443, 51234, 201, 101, 0x14),
        tcp_packet(local, remote, 51234, 443, 9000, 0, 2),
        tcp_packet(remote, local, 443, 51234, 8000, 9001, 0x12),
        udp_packet(local, remote, 51234, 443, b'query'),
        udp_packet(remote, local, 443, 51234, b'reply'),
        tcp_packet(local, remote, 51235, 443, 100, 0, 2),
        udp_packet(local, remote, 51236, 443, b'kernel-only'),
        udp_packet(local, remote, 51237, 443, b'unknown-parent'),
    ]
    write_packets(folder / 'synthetic.pcap', packets)
    trace = generate_trace(1_700_000_000_000_000_000)
    (folder / 'synthetic.pftrace').write_bytes(trace)
    (folder / 'replacement.trace').write_bytes(generate_trace(1_700_000_000_000_000_000, 'HttpWorker'))
    (folder / 'different-time.pftrace').write_bytes(generate_trace(1_700_100_000_000_000_000))
    (folder / 'broken.pftrace').write_bytes(trace[:-1])
    (folder / 'missing-clock.pftrace').write_bytes(trace[2 + trace[1]:])
    (folder / 'invalid.pftrace').write_bytes(b'\x0a\xff\xff\xff\xff\xff\xff\xff\x7f')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, default=Path('build'))
    parser.add_argument('--sample-dir', type=Path, help='Optional paired worker/echo loopback samples')
    parser.add_argument('--screenshot-dir', type=Path)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2]
    build = args.build_dir.resolve()
    output = build / 'anettrace-test'
    output.mkdir(exist_ok=True)
    exe = build_driver(source, build, output, 'test/qt/anettrace_integration.cpp', 'anettrace_integration')
    with tempfile.TemporaryDirectory(dir=output) as base:
        folder = Path(base)
        profile = folder / 'config'
        profile.mkdir()
        (profile / 'language').write_text('ui_language.language: zh_CN\n')
        fixture(folder)
        env = dict(os.environ, HOME=str(folder), WIRESHARK_CONFIG_DIR=str(profile), WS_ANET_FIXTURES=str(folder))
        env.setdefault('QT_QPA_PLATFORM', 'offscreen')
        if args.screenshot_dir:
            args.screenshot_dir.mkdir(parents=True, exist_ok=True)
            env['WS_ANET_IMAGES'] = str(args.screenshot_dir.resolve())
        cases = [folder / 'synthetic.pcap']
        if args.sample_dir:
            cases += [args.sample_dir.resolve() / f'{mode}.pcap' for mode in ('compact', 'detailed', 'tags')]
        for capture in cases:
            subprocess.run([exe, '-n', '-r', capture, '-Y', 'frame.number <= 3'], check=True, timeout=60,
                           env=dict(env, WS_ANET_CASE=capture.stem,
                                    WS_ANET_TRACE=str(capture.with_suffix('.pftrace'))))
        if '#define HAVE_LUA 1' in (build / 'config.h').read_text():
            # The existing pcapng metadata plugin owns both names, even before a trace is attached.
            plugin = folder / 'metadata.lua'
            plugin.write_text('''local meta = Proto("anettrace", "Anettrace Meta")
local pid = ProtoField.uint32("anettrace.pid", "Packet PID")
meta.fields = { pid }
function meta.dissector(tvb, pinfo, tree)
    tree:add(meta, tvb()):add(pid, 999)
end
register_postdissector(meta)
''')
            subprocess.run([exe, '-n', '-X', f'lua_script:{plugin}', '-r', cases[0], '-Y', 'frame.number <= 3'],
                           check=True, timeout=60, env=dict(env, WS_ANET_CASE='metadata',
                                                          WS_ANET_TRACE=str(folder / 'synthetic.pftrace')))


if __name__ == '__main__':
    main()
