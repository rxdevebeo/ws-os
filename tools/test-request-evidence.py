#!/usr/bin/env python3
"""Checks for request attribution and read-only PCAP segmentation."""

from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace
import unittest


TOOLS = Path(__file__).parent
join = runpy.run_path(str(TOOLS / "request-evidence.py"))["correlate"]
PcapRing = runpy.run_path(str(TOOLS / "vbox-incident.py"))["CaptureRing"]
TRACE = "a" * 32
TLS = "b" * 16


def event(kind, offset, **extra):
    return {"kind": kind, "offset": offset, "vm": "lab", "boot": 1, "capture_id": "run", **extra}


class Evidence(unittest.TestCase):
    def test_tls_and_vault_correlation_with_no_overlap(self):
        process = {"program": "owner", "pid": 4}
        rows = [
            event("tls_connection", 10, tls_connection_id=TLS),
            event("app_request", 20, trace_id=TRACE, phase="begin", **process),
            event("vault_access", 30, secret="canary", **process),
            event("vault_access", 31, secret="different-process", program="other", pid=1),
            event("app_request", 40, trace_id=TRACE, phase="end", **process),
            event("guest_request", 50, trace_id=TRACE, tls_connection_id=TLS),
        ]
        result = join(rows, TRACE)
        self.assertEqual(result["tls"], [rows[0]])
        self.assertEqual(result["vault_candidates"], [rows[2]])
        rows.append(event("app_request", 25, trace_id="2" * 32, phase="begin", **process))
        ambiguous = join(rows, TRACE)
        self.assertEqual(ambiguous["vault_correlation"], "overlapping_application_requests")
        self.assertEqual(ambiguous["vault_candidates"], [])

    def test_partial_packet_and_rotation_keep_complete_records(self):
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(output=Path(directory), ring_bytes=42, ring_files=2)
            ring = PcapRing(None, args)
            header = b"\xd4\xc3\xb2\xa1" + bytes(20)
            record = struct.pack("<IIII", 1, 0, 3, 3) + b"abc"
            ring.source.write_bytes(header + record + record[:8])
            self.assertEqual(ring.pump(), 1)
            self.assertEqual(ring.offset, len(header + record))
            with ring.source.open("ab") as stream:
                stream.write(record[8:] + record)
            self.assertEqual(ring.pump(), 2)
            self.assertEqual(len(ring.completed), 2)
            self.assertEqual([p.read_bytes() for p in ring.completed], [header + record] * 2)


if __name__ == "__main__":
    unittest.main()
