#!/usr/bin/env python3
"""Correlate one gateway request with TLS, application and Vault evidence."""

import argparse
import json
from pathlib import Path
import re


def correlate(rows, trace_id):
    requests = [row for row in rows if row["kind"] == "guest_request" and row.get("trace_id") == trace_id]
    if len(requests) != 1 or requests[0].get("boot") is None:
        raise ValueError("need exactly one gateway request associated with a verified boot")
    request = requests[0]
    scope = ("vm", "capture_id", "boot")
    events = sorted((row for row in rows if "offset" in row
                     and all(row.get(key) == request.get(key) for key in scope)), key=lambda r: r["offset"])
    tls_id = request.get("tls_connection_id")
    tls = [row for row in events if tls_id and row["kind"] == "tls_connection" and row.get("tls_connection_id") == tls_id]
    markers = [row for row in events if row["kind"] == "app_request" and row.get("trace_id") == trace_id]
    candidates = []
    status = "missing_or_conflicting_application_markers"
    if len(markers) == 2:
        start, end = markers
        process = (start["program"], start["pid"])
        if (start["phase"], end["phase"]) == ("begin", "end") and (end["program"], end["pid"]) == process:
            statuses = set()
            overlap = False
            for row in events:
                if row["offset"] >= end["offset"]:
                    break
                if row["kind"] != "app_request" or row["trace_id"] == trace_id or (row["program"], row["pid"]) != process:
                    continue
                if row["offset"] >= start["offset"]:
                    overlap = True
                if row["phase"] == "begin":
                    statuses.add(row["trace_id"])
                else:
                    statuses.discard(row["trace_id"])
            if overlap or statuses:
                status = "overlapping_application_requests"
            else:
                status = "application_interval"
                candidates = [row for row in events if start["offset"] < row["offset"] < end["offset"]
                              and row["kind"] == "vault_access" and (row["program"], row["pid"]) == process]
    return {"request": request, "tls": tls, "application": markers,
            "vault_correlation": status, "vault_candidates": candidates}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace_id")
    parser.add_argument("events", nargs="+", type=Path, help="NDJSON from verified archives")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{32}", args.trace_id):
        parser.error("trace identifier must contain 32 lowercase hexadecimal digits")
    try:
        rows = []
        for path in args.events:
            with path.open("rb") as stream:
                rows.extend(json.loads(line) for line in stream if line.strip())
        result = correlate(rows, args.trace_id)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"request-evidence: {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
