#!/usr/bin/env python3
"""Verify request tracing against the isolated request-trace-image.sh fixture."""

import argparse
import http.client
import json
import re
import ssl
from urllib.parse import urlsplit


def check(conn, read_canary):
    seen = set()

    def request(path, expected, spoof=False):
        try:
            conn.putrequest("GET", path)
            if spoof:
                conn.putheader("X-Request-ID", "first-client")
                conn.putheader("x-request-id", "second-client")
                conn.putheader("traceparent", "00-" + "a" * 32 + "-" + "b" * 16 + "-01")
                conn.putheader("tracestate", "vendor=untrusted")
            conn.endheaders()
            response = conn.getresponse()
            headers = response.getheaders()
            body = response.read()
        except BaseException:
            conn.close()
            raise
        if response.status != expected:
            raise ValueError(f"{path}: expected {expected}, got {response.status}")
        ids = [v for k, v in headers if k.lower() == "x-request-id"]
        if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{32}", ids[0]) or ids[0] in seen:
            raise ValueError(f"{path}: response lacks a single fresh ID")
        seen.add(ids[0])
        return ids[0], dict((k.lower(), v) for k, v in headers), body

    try:
        if read_canary:
            trace_id, _, body = request("/canary", 200)
            if body != b"canary checked\n":
                raise ValueError("fixture did not report the expected Vault read")
            return {"canary": trace_id}
        echo_id, _, body = request("/echo", 200, spoof=True)
        echo = dict(line.split("=", 1) for line in body.decode("ascii").splitlines())
        if echo["rid"] != echo_id or not re.fullmatch(rf"00-{echo_id}-[0-9a-f]{{16}}-0[01]", echo["parent"]) or echo["state"]:
            raise ValueError("application did not receive the same trusted trace context")
        if echo["parent"][36:52] == "0" * 16:
            raise ValueError("invalid parent span")
        request("/cache", 200)
        cache_id, cache, body = request("/cache", 200)
        if cache.get("x-cache") != "hit" or body != b"cached body\n":
            raise ValueError("expected cache hit with unchanged body")
        health_id, _, _ = request("/.wsos/healthz", 200)
        fail_id, _, _ = request("/fail", 503)
        drop_id, _, _ = request("/drop", 502)
        return {"echo": echo_id, "cache_hit": cache_id, "health": health_id, "upstream_503": fail_id, "gateway_502": drop_id}
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--ca-file", help="certificate for the isolated test TLS endpoint")
    parser.add_argument("--read-canary", action="store_true", help="exercise only the fixture's approved Vault read")
    args = parser.parse_args()
    url = urlsplit(args.url)
    if url.scheme not in ("http", "https") or not url.hostname:
        parser.error("fixture URL must use HTTP or HTTPS")
    try:
        if url.scheme == "https":
            context = ssl.create_default_context(cafile=args.ca_file)
            conn = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=5, context=context)
        else:
            conn = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=5)
        print(json.dumps(check(conn, args.read_canary)))
    except (OSError, ValueError, KeyError, http.client.HTTPException) as error:
        parser.exit(1, f"request trace check failed: {error}\n")


if __name__ == "__main__":
    main()
