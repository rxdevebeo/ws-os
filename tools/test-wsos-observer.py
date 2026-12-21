#!/usr/bin/env python3
"""Exercise the observer on a local HTTP probe and synthetic signed guest log."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile


CLI = [sys.executable, "-I", str(Path(__file__).with_name("wsos-observer.py"))]
KEY = bytes(range(32))


def row(seq, kind, previous=bytes(32), *, timestamp=1, extra="-"):
    body = f"{seq} {timestamp} 0 {kind} {extra}".encode()
    tag = hmac.new(KEY, previous + body, hashlib.sha256).digest()
    return f"[      10] audit: ".encode() + body + b" " + tag.hex().encode() + b"\n", tag


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        healthy = self.server.healthy
        self.send_response(200 if healthy else 503)
        self.end_headers()
        self.wfile.write(b"ok\n" if healthy else b"unhealthy\n")

    def log_message(self, *_):
        pass


class Observer(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state = self.root / "state"
        self.archive = self.root / "archive"
        self.input = self.root / "com1"
        self.stop_http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.stop_http.healthy = True
        thread = threading.Thread(target=self.stop_http.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.stop_http.server_close)
        self.addCleanup(self.stop_http.shutdown)
        self.url = f"http://127.0.0.1:{self.stop_http.server_port}/healthz"
        self.key = self.root / "audit.key"
        self.key.write_text(KEY.hex(), encoding="ascii")

    def wait_for(self, condition):
        stop = time.monotonic() + 7
        while time.monotonic() < stop:
            if result := condition():
                return result
            time.sleep(0.025)
        self.fail(f"missing observer state: {self.events('alerts')}")

    def events(self, name):
        path = self.state / f"{name}.ndjson"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]

    def assert_alert(self, kind):
        return self.wait_for(lambda: next((e for e in self.events("alerts") if e["kind"] == kind), None))

    def test_probe_loss_com1_recovery_and_segment_verification(self):
        boot, boot_tag = row(0, "boot")
        operation = "op=read result=ok program=test pid=9 start_us=1 secret=test-secret"
        prior_access, prior_tag = row(1, "vault-access", boot_tag, extra=operation)
        self.input.write_bytes(boot + prior_access)
        cmd = CLI + [
            "run", str(self.input), "--vm", "test", "--health-url", self.url, "--state", str(self.state),
            "--archive", str(self.archive), "--key-file", str(self.key), "--duration", "5",
            "--probe-interval", "0.1", "--heartbeat-timeout", "0.6", "--restart-delay", "0.5",
            "--segment-seconds", "0.25", "--keep-segments", "3", "--canary", "test-secret",
        ]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
            try:
                self.wait_for(lambda: any(e["ok"] for e in self.events("probes")))
                check = subprocess.run(CLI + ["check", str(self.state / "status.json")], capture_output=True, timeout=5)
                self.assertEqual(check.returncode, 0, check.stderr)
                duplicate = subprocess.run(cmd, capture_output=True, timeout=5)
                self.assertIn(b"observer already owns", duplicate.stderr)
                self.stop_http.healthy = False
                self.assert_alert("health_failed")
                self.assert_alert("audit_heartbeat_timeout")
                self.stop_http.healthy = True
                heartbeat, tag = row(2, "heartbeat", prior_tag)
                access, _ = row(3, "vault-access", tag, extra=operation)
                with self.input.open("ab") as log:
                    log.write(heartbeat + access)
                self.assert_alert("canary_access")
                self.assertEqual(sum(e["kind"] == "canary_access" for e in self.events("alerts")), 1)
                self.assert_alert("audit_liveness_restored")
                self.assert_alert("health_restored")
                self.input.write_bytes(b"")
                self.assert_alert("collector_unavailable")
                self.input.write_bytes(row(0, "boot", timestamp=2)[0])
                self.assert_alert("collector_restored")
                _, err = observer.communicate(timeout=8)
                self.assertEqual(observer.returncode, 0, err)
            finally:
                if observer.poll() is None:
                    observer.terminate()

        segments = list(self.archive.glob("segment-*.zip"))
        self.assertGreaterEqual(len(segments), 2)
        self.assertLessEqual(len(segments), 3)
        for segment in segments:
            result = subprocess.run(CLI + ["verify-archive", str(segment)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
        check = subprocess.run(CLI + ["check", str(self.state / "status.json")], capture_output=True, timeout=5)
        self.assertEqual(check.returncode, 1)

    def test_repacked_archive_with_modified_log_fails_verification(self):
        target = self.root / "tampered.zip"
        meta = {"schema": 1, "capture_id": "test",
                "artifacts": {name: {"bytes": 1, "sha256": hashlib.sha256(b"a").hexdigest()}
                              for name in ("serial.log", "events.ndjson")}}
        with zipfile.ZipFile(target, "x") as package:
            package.writestr("manifest.json", json.dumps(meta))
            package.writestr("serial.log", b"b")
            package.writestr("events.ndjson", b"a")
        result = subprocess.run(CLI + ["verify-archive", str(target)], capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"artifact mismatch", result.stderr)

    def test_encryption_child_has_no_console_on_windows(self):
        package = runpy.run_path(CLI[-1])["package"]
        stage = self.root / "stage"
        stage.mkdir()
        (stage / "serial.log").write_bytes(b"COM1")
        manifest = {"artifacts": {"serial.log": {}}}

        def encrypt(args, **_options):
            Path(args[args.index("-out") + 1]).write_bytes(b"encrypted fixture")

        with patch("subprocess.run", side_effect=encrypt) as command:
            package(stage, self.root / "segment", manifest, self.root / "recipient.pem")
        expected = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        self.assertEqual(command.call_args.kwargs["creationflags"], expected)


class Signals(unittest.TestCase):
    def test_urgent_alerts_are_not_displaced_by_a_flood(self):
        observer = runpy.run_path(CLI[-1])
        signals, progress = observer["Signals"](maxsize=4), {"signal_dropped": 0}
        for _ in range(10):
            observer["signal"](signals, progress, {"kind": "guest_log_dropped"})
        observer["signal"](signals, progress, {"kind": "canary_access"})
        self.assertEqual(progress["signal_dropped"], 6)
        self.assertEqual(signals.get_nowait()["kind"], "canary_access")

    def test_oversized_artifact_is_not_inflated(self):
        observer = runpy.run_path(CLI[-1])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bomb.zip"
            manifest = {"schema": 1, "artifacts": {"serial.log": {"bytes": 10, "sha256": "0" * 64}}}
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as out:
                out.writestr("manifest.json", json.dumps(manifest))
                out.writestr("serial.log", bytes(64 * 1024 * 1024))
            with self.assertRaisesRegex(ValueError, "artifact mismatch"):
                observer["verify_archive"](path, ("serial.log",))
            manifest["artifacts"]["serial.log"]["bytes"] = -1
            with zipfile.ZipFile(path, "w") as out:
                out.writestr("manifest.json", json.dumps(manifest))
                out.writestr("serial.log", b"")
            with self.assertRaisesRegex(ValueError, "out of range"):
                observer["verify_archive"](path, ("serial.log",))


if __name__ == "__main__":
    unittest.main()
