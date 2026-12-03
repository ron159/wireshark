#!/usr/bin/env python3
"""Exercise Wireshark and androiddump with a fake ADB server, without Android hardware."""

import argparse
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading

from run_follow_stream_filter_test import build_driver, write_fixture


def framed(payload):
    return f"{len(payload):04x}".encode() + payload


class AdbRequest(socketserver.StreamRequestHandler):
    def service(self):
        length = self.rfile.read(4)
        if not length:
            return b""
        return self.rfile.read(int(length, 16))

    def handle(self):
        service = self.service()
        if self.server.offline.exists():
            self.wfile.write(b"FAIL" + framed(b"server temporarily unavailable"))
            return
        if service == b"host:track-devices":
            self.wfile.write(b"OKAY")
            previous = None
            while not self.server.stop.wait(0.05) and not self.server.offline.exists():
                devices = self.server.inventory.read_bytes()
                if devices != previous:
                    self.wfile.write(framed(devices))
                    previous = devices
        elif service == b"host:devices-l":
            devices = self.server.inventory.read_bytes()
            listing = b"".join(line.replace(b"\t", b" ") + b"\n"
                               for line in devices.splitlines())
            self.wfile.write(b"OKAY" + framed(listing))
        elif service.startswith(b"host:transport:"):
            serial = service.split(b":", 2)[2]
            if serial + b"\tdevice" not in self.server.inventory.read_bytes().splitlines():
                self.wfile.write(b"FAIL" + framed(b"device not available"))
                return
            self.wfile.write(b"OKAY")
            service = self.service()
            if service == b"shell:tcpdump -D":
                self.wfile.write(b"OKAY1.wlan0\n")
            elif service.startswith(b"exec:tcpdump "):
                self.wfile.write(b"OKAY" + self.server.capture.read_bytes())
                self.server.stop.wait()
            elif service == b"shell:getprop ro.build.version.sdk":
                self.wfile.write(b"OKAY34\n")
            elif service:
                self.wfile.write(b"OKAY")
        elif service:
            self.wfile.write(b"FAIL" + framed(b"unknown service"))


class AdbServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        # A tracker can close its connection while an inventory update is sent.
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, client_address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2]
    build = args.build_dir.resolve()
    output = build / "android-device-hotplug-test"
    output.mkdir(exist_ok=True)
    executable = build_driver(source, build, output, "test/qt/android_device_hotplug_integration.cpp",
                              "android_device_hotplug_integration")
    with tempfile.TemporaryDirectory(prefix="ws-adb-", dir=output) as directory:
        folder = Path(directory)
        inventory = folder / "devices"
        inventory.write_bytes(b"")
        capture = folder / "tcpdump.pcap"
        write_fixture(capture)
        profile = folder / "profile"
        profile.mkdir()
        with AdbServer(("127.0.0.1", 0), AdbRequest) as server:
            server.inventory = inventory
            server.offline = inventory.with_suffix(".offline")
            server.capture = capture
            server.stop = threading.Event()
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(profile),
                       ANDROID_ADB_SERVER_PORT=str(server.server_address[1]),
                       WS_ANDROID_HOTPLUG_DEVICES=str(inventory), WIRESHARK_RUN_FROM_BUILD_DIRECTORY="1")
            env.setdefault("QT_QPA_PLATFORM", "offscreen")
            try:
                return subprocess.run((str(executable), "-n"), env=env, timeout=45).returncode
            finally:
                server.stop.set()
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    raise SystemExit(main())
