#!/usr/bin/env python3
"""`wsos watchdog` на местном ответчике и подписанном логе; запуск — cli/tests/watchdog.rs."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile


CLI = [os.environ["WSOS"], "watchdog"]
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
        stop = time.monotonic() + 60  # a loaded machine; success returns at once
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
            "--archive", str(self.archive), "--key-file", str(self.key), "--duration", "300",
            "--probe-interval", "0.1", "--heartbeat-timeout", "0.6", "--restart-delay", "0.5",
            "--segment-seconds", "0.25", "--keep-segments", "3", "--canary", "test-secret",
        ]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
            try:
                self.wait_for(lambda: any(e["ok"] for e in self.events("probes")))
                check = subprocess.run(CLI + ["check", str(self.state / "status.json")], capture_output=True, timeout=60)
                self.assertEqual(check.returncode, 0, check.stderr)
                duplicate = subprocess.run(cmd, capture_output=True, timeout=60)
                self.assertIn(b"another watchdog", duplicate.stderr)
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
                observer.terminate()  # a clean stop, as at the end of --duration
                _, err = observer.communicate(timeout=60)
                self.assertEqual(observer.returncode, 0, err)
            finally:
                if observer.poll() is None:
                    observer.terminate()

        segments = list(self.archive.glob("segment-*.zip"))
        self.assertGreaterEqual(len(segments), 2)
        self.assertLessEqual(len(segments), 3)
        for segment in segments:
            result = subprocess.run(CLI + ["verify-archive", str(segment)], capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
        check = subprocess.run(CLI + ["check", str(self.state / "status.json")], capture_output=True, timeout=60)
        self.assertEqual(check.returncode, 1)

    def observe(self, *args):
        cmd = CLI + [
            "run", str(self.input), "--vm", "test", "--health-url", self.url, "--state", str(self.state),
            "--archive", str(self.archive), "--key-file", str(self.key), "--duration", "1.5",
            "--probe-interval", "0.1", "--segment-seconds", "0.5", *args,
        ]
        return subprocess.run(cmd, capture_output=True, timeout=30)

    def test_archives_for_a_recipient_are_never_left_in_the_clear(self):
        cert, private = self.root / "cert.pem", self.root / "private.pem"
        made = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=archive", "-days", "2",
             "-keyout", str(private), "-out", str(cert)], capture_output=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        self.input.write_bytes(row(0, "boot")[0] + b"[      11] user: a private line\n")
        result = self.observe("--recipient-cert", str(cert))
        self.assertEqual(result.returncode, 0, result.stderr)
        sealed = sorted(self.archive.iterdir())
        self.assertTrue(sealed)
        self.assertEqual({p.suffix for p in sealed}, {".cms"})
        self.assertFalse(any(b"a private line" in p.read_bytes() for p in sealed))
        logs = b""
        for path in sealed:
            opened = self.root / "opened.zip"
            result = subprocess.run(
                ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-in", str(path), "-inkey", str(private),
                 "-out", str(opened)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run(CLI + ["verify-archive", str(opened)], capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(opened) as package:
                logs += package.read("serial.log")
        self.assertIn(b"a private line", logs)

    def test_a_failed_encryption_is_an_alert_and_leaves_no_plain_archive(self):
        self.input.write_bytes(row(0, "boot")[0])
        cert = self.root / "cert.pem"
        cert.write_text("not a certificate")
        self.observe("--recipient-cert", str(cert))
        self.assertTrue({"collector_failed", "archive_failed"} & {e["kind"] for e in self.events("alerts")})
        self.assertEqual(list(self.archive.iterdir()), [])

    def test_lines_the_guest_dropped_are_an_alert(self):
        self.input.write_bytes(row(0, "boot")[0] + b"[      12] log: dropped 17 lines (buffer full)\n")
        result = self.observe()
        self.assertEqual(result.returncode, 0, result.stderr)
        [alert] = [e for e in self.events("alerts") if e["kind"] == "guest_log_dropped"]
        self.assertEqual((alert["lines"], alert["lines_since_last_alert"]), (17, 17))

    def test_repacked_archive_with_modified_log_fails_verification(self):
        # Прежний наблюдатель сжимал архивы: такие тоже читаются.
        def pack(name, log, **options):
            target = self.root / name
            digest = hashlib.sha256(good).hexdigest()
            meta = {"schema": 1, "capture_id": "test", "artifacts": {
                name: {"bytes": len(good), "sha256": digest} for name in ("serial.log", "events.ndjson")}}
            with zipfile.ZipFile(target, "x", **options) as package:
                package.writestr("manifest.json", json.dumps(meta))
                package.writestr("serial.log", log)
                package.writestr("events.ndjson", good)
            return subprocess.run(CLI + ["verify-archive", str(target)], capture_output=True, timeout=20)

        good = b"".join(b"%d line %s\n" % (n, hashlib.sha256(b"%d" % n).hexdigest().encode()) for n in range(3000)) + bytes(40000)
        for name, options in {
            "stored.zip": {},
            "packed.zip": {"compression": zipfile.ZIP_DEFLATED},
            "fixed.zip": {"compression": zipfile.ZIP_DEFLATED, "compresslevel": 1},
        }.items():
            result = pack(name, good, **options)
            self.assertEqual(result.returncode, 0, result.stderr)
        result = pack("changed.zip", good[:-1] + b"b", compression=zipfile.ZIP_DEFLATED)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"does not match", result.stderr)
        result = pack("bomb.zip", bytes(64 * 1024 * 1024), compression=zipfile.ZIP_DEFLATED)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"longer than", result.stderr)
        target = self.root / "tampered.zip"
        meta = {"schema": 1, "capture_id": "test",
                "artifacts": {name: {"bytes": 1, "sha256": hashlib.sha256(b"a").hexdigest()}
                              for name in ("serial.log", "events.ndjson")}}
        with zipfile.ZipFile(target, "x") as package:
            package.writestr("manifest.json", json.dumps(meta))
            package.writestr("serial.log", b"b")
            package.writestr("events.ndjson", b"a")
        result = subprocess.run(CLI + ["verify-archive", str(target)], capture_output=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"does not match", result.stderr)


if __name__ == "__main__":
    unittest.main()
