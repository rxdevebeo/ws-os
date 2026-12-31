#!/usr/bin/env python3
"""Exercise the audit monitor CLI with synthetic serial captures."""

import hashlib
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


MONITOR = Path(__file__).with_name("audit-monitor.py")
KEY = bytes(range(32))
NEW_KEY = bytes(reversed(range(32)))


def record(previous, seq, kind, text="-", *, tick=1, epoch=0, key=KEY):
    body = f"{seq} {tick} {epoch} {kind} {text}".encode()
    tag = hmac.new(key, previous + body, hashlib.sha256).digest()
    return tag, b"[      10] audit: " + body + b" " + tag.hex().encode() + b"\r\n"


class MonitorCLI(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.input = self.root / "com1.log"
        self.output = self.root / "archive"
        self.key = self.root / "audit.key"
        self.key.write_text(KEY.hex(), encoding="ascii")
        self.command = [
            sys.executable, "-I", str(MONITOR), str(self.input),
            "--output", str(self.output), "--vm", "test-vm", "--key-file", str(self.key),
        ]
        self.boot_tag, self.boot = record(bytes(32), 0, "boot")

    def events(self):
        path = self.output / "events.ndjson"
        if path.exists():
            # Ignore an incomplete final line observed while the monitor writes it.
            return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]
        return []

    def verify_capture(self, captured, expected_status, *flags):
        self.input.write_bytes(captured)
        result = subprocess.run(self.command + ["--once", *flags], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, expected_status, result.stderr)
        self.assertEqual((self.output / "serial.log").read_bytes(), captured)
        return self.events()

    def wait_for_event(self, kind):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            for event in self.events():
                if event["kind"] == kind:
                    return event
            time.sleep(0.025)
        self.fail(f"missing {kind}")

    def test_rotation_and_second_boot(self):
        evolved = hashlib.sha256(b"wsos-audit-evolve" + KEY).digest()
        new_id = hmac.new(NEW_KEY, b"wsos-audit-id", hashlib.sha256).digest()[:8].hex()
        new_key_file = self.root / "new.key"
        new_key_file.write_text(NEW_KEY.hex(), encoding="ascii")
        rekey_tag, rekey = record(self.boot_tag, 1, "audit-rekey", f"next key {new_id}", epoch=1, key=evolved)
        _, heartbeat = record(rekey_tag, 2, "heartbeat", key=NEW_KEY)
        _, reboot = record(bytes(32), 0, "boot", tick=2, key=NEW_KEY)
        drop = b"[      11] log: dropped 42 lines (buffer full)\n"
        ordinary = (b"[      12] user: app[7]: audit: arbitrary output\n"
                    b"[      12] audit: journal on: epoch 64 entries or 600 s, heartbeat 60 s\r\n")
        events = self.verify_capture(ordinary + self.boot + drop + rekey + heartbeat + reboot, 0,
                                     "--key-file", str(new_key_file))
        self.assertEqual([event["kind"] for event in events],
                         ["collector_started", "audit_boot", "guest_log_dropped",
                          "audit_rekey", "audit_heartbeat", "audit_boot", "collector_finished"])
        self.assertEqual(events[1]["offset"], len(ordinary))
        self.assertEqual(events[2]["lines"], 42)
        self.assertEqual(events[-1]["verified_boots"], 2)

        # Boots after a rekey go on with the epochs; the replaced key starts nothing.
        later = NEW_KEY
        for _ in range(7):
            later = hashlib.sha256(b"wsos-audit-evolve" + later).digest()
        _, third = record(bytes(32), 0, "boot", tick=3, epoch=7, key=later)
        _, back = record(bytes(32), 0, "boot", tick=4, key=NEW_KEY)
        _, forged = record(bytes(32), 0, "boot", tick=5)
        for tail, reason in ((back, "replayed_boot"), (forged, "retired_key")):
            shutil.rmtree(self.output)
            events = self.verify_capture(self.boot + rekey + heartbeat + reboot + third + tail, 1,
                                         "--key-file", str(new_key_file))
            self.assertEqual([event["reason"] for event in events if event["kind"] == "audit_integrity_error"], [reason])
            self.assertEqual(events[-1]["verified_boots"], 3)

    def test_gap_and_recovery_at_authenticated_reboot(self):
        _, gap = record(self.boot_tag, 3, "heartbeat")
        reboot_tag, reboot = record(bytes(32), 0, "boot", tick=2)
        _, heartbeat = record(reboot_tag, 1, "heartbeat", tick=3)
        events = self.verify_capture(self.boot + gap + reboot + heartbeat, 1)
        error = next(event for event in events if event["kind"] == "audit_integrity_error")
        self.assertEqual((error["reason"], error["expected"], error["received"]), ("sequence_gap", 1, 3))
        self.assertEqual([event["boot"] for event in events if event["kind"] == "audit_heartbeat"], [2])

    def test_records_after_a_broken_chain_stay_visible_unverified(self):
        proc = "program=owner pid=9 start_us=100"
        tag, gap = record(self.boot_tag, 3, "vault-access", f"op=read result=ok {proc} secret=canary")
        tag, started = record(tag, 4, "process-start", proc)
        _, heartbeat = record(tag, 5, "heartbeat")
        events = self.verify_capture(self.boot + gap + started + heartbeat, 1)
        kinds = [event["kind"] for event in events]
        self.assertIn("audit_integrity_error", kinds)
        vault = next(event for event in events if event["kind"] == "vault_access")
        self.assertEqual((vault["secret"], vault["verified"], vault["chain_broken"]), ("canary", False, True))
        start = next(event for event in events if event["kind"] == "process_start")
        self.assertFalse(start["verified"])
        self.assertNotIn("audit_heartbeat", kinds)

    def test_modified_record_cannot_refresh_heartbeat(self):
        _, record_bytes = record(self.boot_tag, 1, "secret", "set test canary")
        captured = self.boot + record_bytes.replace(b"secret", b"heartbeat")
        events = self.verify_capture(captured, 1)
        self.assertTrue(any(event.get("reason") == "hmac_mismatch" for event in events))
        self.assertNotIn("audit_heartbeat", [event["kind"] for event in events])
        self.assertNotIn("canary", (self.output / "events.ndjson").read_text(encoding="utf-8"))

    def test_structured_guest_security_events(self):
        boot_id, image_id = "a" * 32, "b" * 64
        boot_tag, boot = record(bytes(32), 0, "boot", f"boot_id={boot_id} image_id={image_id}")
        proc = "program=owner pid=9 start_us=100"
        tag, started = record(boot_tag, 1, "process-start", proc)
        tag, opened = record(tag, 2, "vault-access", f"op=open result=ok {proc} secret=canary")
        tag, denied = record(tag, 3, "vault-access", "op=open result=denied program=peek pid=8 start_us=50 secret=")
        tag, exited = record(tag, 4, "process-exit", f"{proc} code=0")
        _, heartbeat = record(tag, 5, "heartbeat", "vault_suppressed=248 audit_dropped=0")
        _, forged = record(tag, 6, "vault-access", f"op=read result=ok {proc} secret=canary")
        events = self.verify_capture(boot + started + opened + denied + exited + heartbeat + forged, 1)
        self.assertEqual((events[1]["boot_id"], events[1]["image_id"]), (boot_id, image_id))
        self.assertEqual(events[2]["kind"], "process_start")
        self.assertEqual((events[3]["pid"], events[3]["start_us"], events[3]["secret"]), (9, 100, "canary"))
        self.assertIsNone(events[4]["secret"])
        self.assertEqual((events[5]["kind"], events[5]["code"]), ("process_exit", 0))
        self.assertEqual((events[6]["vault_suppressed"], events[6]["audit_dropped"]), (248, 0))
        self.assertEqual(events[7]["reason"], "hmac_mismatch")

    def test_replayed_boot_is_not_a_new_session(self):
        events = self.verify_capture(self.boot + self.boot, 1)
        self.assertTrue(any(event.get("reason") == "replayed_boot" for event in events))
        self.assertEqual(events[-1]["verified_boots"], 1)

    def test_request_trace_is_unsigned_and_uses_the_collector_boot(self):
        serial_trace = b"[      30] trace: request " + b"a" * 32 + b" Get 3000 0 502 25 " + b"b" * 16 + b"\n"
        forged_application_line = b"[      31] user: app[9]: " + serial_trace
        tls = b"[      24] user: tls[7]: tls connection " + b"b" * 16 + b" accepted h2\n"
        app = b"[      25] user: app[9]: app request " + b"a" * 32 + b" begin\n"
        events = self.verify_capture(self.boot + tls + app + forged_application_line + serial_trace, 0)
        requests = [e for e in events if e["kind"] == "guest_request"]
        self.assertEqual(len(requests), 1)
        self.assertEqual((requests[0]["trace_id"], requests[0]["boot"], requests[0]["status"]), ("a" * 32, 1, 502))
        self.assertFalse(requests[0]["signed"])
        self.assertEqual(requests[0]["tls_connection_id"], "b" * 16)
        self.assertEqual([e["pid"] for e in events if e["kind"] == "tls_connection"], [7])
        self.assertEqual([e["phase"] for e in events if e["kind"] == "app_request"], ["begin"])

    def test_request_evidence_links_verified_vault_to_application_interval(self):
        trace, conn = b"e" * 32, b"d" * 16
        setup = b"[      15] user: tls[7]: tls connection " + conn + b" accepted h2\n"
        begin = b"[      31] user: owner[9]: app request " + trace + b" begin\n"
        _, access = record(self.boot_tag, 1, "vault-access", "op=read result=ok program=owner pid=9 start_us=10 secret=incident_canary")
        end = b"[      33] user: owner[9]: app request " + trace + b" end\n"
        outcome = b"[      34] trace: request " + trace + b" Get 3000 3 200 25 " + conn + b"\n"
        self.verify_capture(self.boot + setup + begin + access + end + outcome, 0)
        script = MONITOR.with_name("request-evidence.py")
        result = subprocess.run([sys.executable, "-I", str(script), trace.decode("ascii"), str(self.output / "events.ndjson")],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        joined = json.loads(result.stdout)
        self.assertEqual(joined["tls"][0]["alpn"], "h2")
        self.assertEqual(joined["vault_correlation"], "application_interval")
        self.assertEqual([e["secret"] for e in joined["vault_candidates"]], ["incident_canary"])

    def test_partial_final_record_is_retained(self):
        _, heartbeat = record(self.boot_tag, 1, "heartbeat")
        events = self.verify_capture(self.boot + heartbeat[:40], 1)
        self.assertTrue(any(event.get("reason") == "partial_final_line" for event in events))

    def test_archive_limit_preserves_prefix(self):
        limit = 1024 * 1024
        diagnostic = b"diagnostic output\n"
        captured = self.boot + diagnostic * (limit // len(diagnostic) + 1)
        self.input.write_bytes(captured)
        result = subprocess.run(self.command + ["--once", "--max-raw-mib", "1"],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual((self.output / "serial.log").read_bytes(), captured[:limit])
        self.assertEqual(self.events()[-1]["kind"], "collector_error")

    def test_live_missing_heartbeat_and_recovery(self):
        self.input.write_bytes(self.boot)
        _, heartbeat = record(self.boot_tag, 1, "heartbeat")
        with subprocess.Popen(self.command + ["--heartbeat-timeout", "0.4"], stderr=subprocess.PIPE) as process:
            try:
                with self.input.open("ab", buffering=0) as log:
                    log.write(heartbeat[:40])
                    expired = self.wait_for_event("audit_heartbeat_timeout")
                    self.assertEqual(expired["boot"], 1)
                    self.assertNotIn("audit_heartbeat", [event["kind"] for event in self.events()])
                    log.write(heartbeat[40:])
                self.wait_for_event("audit_liveness_restored")
                self.assertEqual((self.output / "serial.log").read_bytes(), self.boot + heartbeat)
                self.input.write_bytes(b"")
                self.wait_for_event("collector_error")
                _, error = process.communicate(timeout=8)
                self.assertEqual(process.returncode, 2)
                self.assertIn(b"serial log was replaced or truncated", error)
            finally:
                if process.poll() is None:
                    process.terminate()


if __name__ == "__main__":
    unittest.main()
