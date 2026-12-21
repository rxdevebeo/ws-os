#!/usr/bin/env python3
"""Check an external capture from the disposable vault-audit-image.sh fixture."""

import argparse
from collections import Counter
import json
from pathlib import Path


def check(run, archive):
    raw = (archive / "serial.log").read_bytes()
    normalized = (archive / "events.ndjson").read_bytes()
    canary = (run / "secrets/program/owner/canary").read_bytes()
    if not canary or canary in raw or canary in normalized or b"unknown-input" in raw + normalized:
        raise ValueError("test value or undeclared name found in the capture")
    if b"vault-audit denied ok" not in raw or b"vault-audit owner ok" not in raw:
        raise ValueError("fixture jobs did not report success")

    events = [json.loads(line) for line in normalized.splitlines()]
    kinds = Counter(e["kind"] for e in events)
    if kinds["audit_integrity_error"] or kinds["collector_error"] or kinds["vault_access_unparsed"]:
        raise ValueError("capture has integrity, transport or schema errors")
    if kinds["audit_boot"] != 1 or not kinds["audit_heartbeat"]:
        raise ValueError("capture needs one authenticated boot and at least one authenticated pulse")

    access = [e for e in events if e["kind"] == "vault_access"]
    counts = Counter((e["program"], e["op"], e["result"]) for e in access)
    denied = counts.pop(("peek", "open", "denied"), 0)
    expected = {
        ("owner", "env", "ok"): 1,
        ("owner", "open", "missing"): 1,
        ("owner", "open", "ok"): 3,
        ("owner", "read", "ok"): 3,
        ("owner", "map", "ok"): 1,
    }
    if not 8 <= denied < 256 or counts != expected or any(e["secret"] is not None for e in access if e["program"] == "peek"):
        raise ValueError(f"unexpected Vault operations: {dict(counts)}")

    def instance(event):
        return (event["program"], event["pid"], event["start_us"])

    started = {instance(e) for e in events if e["kind"] == "process_start"}
    exited = {instance(e) for e in events if e["kind"] == "process_exit" and e["code"] == 0}
    if started != exited or started != {instance(e) for e in access} or len(started) != 2:
        raise ValueError("Vault events did not correlate with two completed processes")

    pulse = next(e for e in events if e["kind"] == "audit_heartbeat")
    suppressed = pulse.get("vault_suppressed")
    if suppressed != 256 - denied or pulse.get("audit_dropped") != 0:
        raise ValueError("unexpected audit loss counters")
    print("Vault operations and process identities verified")
    print(f"Heartbeat: {suppressed} suppressed Vault events, 0 audit lines dropped")
    print("No test secret or undeclared input name in either archive file")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="vault-audit-image.sh output directory")
    parser.add_argument("archive", type=Path, help="audit-monitor.py output directory")
    args = parser.parse_args()
    try:
        check(args.run, args.archive)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"capture check failed: {error}\n")


if __name__ == "__main__":
    main()
