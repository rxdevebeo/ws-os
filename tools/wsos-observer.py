#!/usr/bin/env python3
"""External WS-OS observer with bounded archives, health checks and local alerts."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import json
import math
import os
from pathlib import Path
import queue
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener
from uuid import uuid4
import zipfile


AUDIT = runpy.run_path(str(Path(__file__).with_name("audit-monitor.py")))
SIGNALS = {
    "audit_integrity_error", "audit_heartbeat_timeout", "audit_liveness_restored",
    "guest_log_dropped", "collector_failed",
}
# Never displaced by a flood of ordinary signals (security audit 2026-12-17, P2-H5).
URGENT = {"canary_access", "audit_integrity_error", "collector_failed", "archive_failed"}
# A guest flooding its log produces one drop notice per buffer overflow: at most
# one alert per this many seconds, the rest are summed into it.
LOG_DROPPED_ALERT_S = 60
ARCHIVE_FILES = ("serial.log", "events.ndjson")
SEGMENT_NAME = re.compile(r"segment-[0-9]{20}-[a-f0-9]{32}\.(zip|cms)")


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


PROBER = build_opener(NoRedirects())


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def envelope(vm, kind, **fields):
    return {"schema": 1, "vm": vm, "kind": kind, "received_at": utc(), **fields}


def encode(record):
    return (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")


def write_status(path, record):
    pending = path.with_suffix(".tmp")
    pending.unlink(missing_ok=True)
    with pending.open("xb") as f:
        f.write(encode(record))
    pending.replace(path)


@contextmanager
def exclusive_state(path):
    with path.open("a+b") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise OSError(f"observer already owns {path.parent}") from error
        yield


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# An artifact is at most a serial capture segment; far above any real one.
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024 * 1024


def verify_archive(path, names=ARCHIVE_FILES):
    with zipfile.ZipFile(path) as archive:
        with archive.open("manifest.json") as meta:
            manifest = json.loads(meta.read(65537))
        if names is None:
            names = tuple(manifest["artifacts"])
            if any(not name or name in (".", "..", "manifest.json") or "/" in name or "\\" in name for name in names):
                raise ValueError("invalid artifact path")
        expected = {"manifest.json", *names}
        if set(archive.namelist()) != expected or len(archive.namelist()) != len(expected):
            raise ValueError("unexpected archive members")
        if manifest["schema"] != 1 or set(manifest["artifacts"]) != set(names):
            raise ValueError("invalid artifact manifest")
        for name, entry in manifest["artifacts"].items():
            checksum = hashlib.sha256()
            size = 0
            limit = entry["bytes"]
            if not isinstance(limit, int) or not 0 <= limit <= MAX_ARTIFACT_BYTES:
                raise ValueError(f"artifact size out of range: {name}")
            with archive.open(name) as stream:
                # Stop at the declared size: a compression bomb must not be
                # inflated to the end (security audit 2026-12-17, P2-M6).
                for chunk in iter(lambda: stream.read(min(1024 * 1024, limit + 1 - size)), b""):
                    checksum.update(chunk)
                    size += len(chunk)
                    if size > limit:
                        break
            if size != entry["bytes"] or checksum.hexdigest() != entry["sha256"]:
                raise ValueError(f"artifact mismatch: {name}")
    return manifest


def package(stage, output, manifest, recipient=None, openssl="openssl"):
    compressed = stage / ".archive.zip"
    with zipfile.ZipFile(compressed, "x", compression=zipfile.ZIP_DEFLATED) as out:
        out.writestr("manifest.json", encode(manifest))
        for name in manifest["artifacts"]:
            out.write(stage / name, name)
    if recipient:
        encrypted = stage / ".archive.cms"
        subprocess.run(
            [openssl, "cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
             # An absolute path: a certificate named "-…" is not an option (P2-M6).
             "-in", str(compressed), "-out", str(encrypted), str(Path(recipient).resolve())],
            check=True,
            timeout=120,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        encrypted.replace(output.with_suffix(".cms"))
        compressed.unlink()
        return output.with_suffix(".cms")
    compressed.replace(output.with_suffix(".zip"))
    return output.with_suffix(".zip")


class Journal:
    def __init__(self, path, size=1024 * 1024):
        self.path = path
        self.size = size
        generations = (p.name[len(path.stem) + 1:-len(path.suffix)]
                       for p in path.parent.glob(f"{path.stem}.????????{path.suffix}"))
        self.generation = max((int(item) for item in generations if item.isdecimal()), default=0)
        self.stream = path.open("ab")

    def write(self, record):
        data = encode(record)
        if self.stream.tell() + len(data) > self.size and self.stream.tell():
            self.stream.close()
            self.generation += 1
            archived = self.path.with_suffix(f".{self.generation:08}.ndjson")
            self.path.rename(archived)
            if self.generation > 4:
                self.path.with_suffix(f".{self.generation - 4:08}.ndjson").unlink()
            self.stream = self.path.open("xb")
        self.stream.write(data)
        self.stream.flush()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.close()


class Archives:
    def __init__(self, args, capture_id):
        self.args = args
        self.capture_id = capture_id
        self.offset = 0
        self.opened = None

    def ensure_open(self):
        if self.opened is not None:
            return
        self.opened = time.monotonic()
        self.start_utc = utc()
        self.start_offset = self.offset
        self.stage = Path(tempfile.mkdtemp(prefix=".segment-", dir=self.args.archive))
        self.raw = (self.stage / ARCHIVE_FILES[0]).open("xb")
        self.events = (self.stage / ARCHIVE_FILES[1]).open("xb")

    def add_raw(self, data):
        self.ensure_open()
        self.raw.write(data)
        self.raw.flush()
        self.offset += len(data)

    def add_event(self, event):
        self.ensure_open()
        self.events.write(encode(event))
        self.events.flush()

    def rotate(self, force=False):
        if self.opened is None:
            return
        size = self.raw.tell() + self.events.tell()
        if not force and size < self.args.segment_bytes and time.monotonic() - self.opened < self.args.segment_seconds:
            return
        self.raw.close()
        self.events.close()
        self.opened = None
        manifest = {
            "schema": 1, "vm": self.args.vm, "capture_id": self.capture_id,
            "start_utc": self.start_utc, "end_utc": utc(),
            "byte_start": self.start_offset, "byte_end": self.offset,
            "artifacts": {name: {"sha256": digest_file(self.stage / name), "bytes": (self.stage / name).stat().st_size}
                          for name in ARCHIVE_FILES},
        }
        filename = f"segment-{time.time_ns():020}-{uuid4().hex}"
        package(self.stage, self.args.archive / filename, manifest, self.args.recipient_cert, self.args.openssl)
        for name in ARCHIVE_FILES:
            (self.stage / name).unlink()
        self.stage.rmdir()
        self.prune()

    def prune(self):
        segments = sorted(path for path in self.args.archive.glob("segment-*")
                          if SEGMENT_NAME.fullmatch(path.name) and path.is_file() and not path.is_symlink())
        for path in segments[:-self.args.keep_segments]:
            path.unlink()


def collect(args, keys, stop, signals, progress):
    capture_id = uuid4().hex
    archive = Archives(args, capture_id)
    armed_offset = 0
    dropped = {"at": None, "lines": 0, "notices": 0}

    def emit(kind, **fields):
        event = envelope(args.vm, kind, capture_id=capture_id, **fields)
        archive.add_event(event)
        canary = (args.canary and kind == "vault_access" and event["offset"] >= armed_offset and event["secret"] == args.canary
                  and event["result"] == "ok" and event["op"] in ("read", "map"))
        if kind == "guest_log_dropped":
            now = time.monotonic()
            dropped["lines"] += event["lines"]
            dropped["notices"] += 1
            if dropped["at"] is not None and now - dropped["at"] < LOG_DROPPED_ALERT_S:
                return
            event = {**event, "lines_since_last_alert": dropped["lines"], "notices_since_last_alert": dropped["notices"]}
            dropped.update(at=now, lines=0, notices=0)
        if kind in SIGNALS or canary:
            signal(signals, progress, event if not canary else {**event, "kind": "canary_access"})

    monitor = AUDIT["AuditMonitor"](keys, emit, args.heartbeat_timeout)
    lines = AUDIT["SerialLines"](monitor)
    try:
        if not stat.S_ISREG(args.serial_log.stat().st_mode):
            raise OSError("serial log must be a regular file")
        with args.serial_log.open("rb") as source:
            original = os.fstat(source.fileno())
            armed_offset = original.st_size
            emit("collector_started", mode="observe")
            while not stop.is_set():
                current = args.serial_log.stat()
                if not os.path.samestat(original, current) or current.st_size < lines.offset:
                    raise OSError("serial log was replaced or truncated")
                data = source.read(AUDIT["READ_SIZE"])
                if data:
                    archive.add_raw(data)
                    lines.feed(data)
                monitor.check_deadline()
                progress["last"] = time.monotonic()
                archive.rotate()
                if not data:
                    stop.wait(0.1)
            emit("collector_stopped")
    except (OSError, subprocess.SubprocessError) as error:
        signal(signals, progress, envelope(args.vm, "collector_failed", capture_id=capture_id, error=str(error)))
    finally:
        try:
            archive.rotate(force=True)
        except (OSError, subprocess.SubprocessError) as error:
            signal(signals, progress, envelope(args.vm, "archive_failed", capture_id=capture_id, error=str(error)))


class Signals:
    """Alerts from the collector: urgent ones have their own queue."""

    def __init__(self, maxsize=128):
        self.maxsize = maxsize
        self.urgent = queue.Queue(maxsize=maxsize)
        self.ordinary = queue.Queue(maxsize=maxsize)

    def put_nowait(self, event):
        (self.urgent if event.get("kind") in URGENT else self.ordinary).put_nowait(event)

    def get_nowait(self):
        try:
            return self.urgent.get_nowait()
        except queue.Empty:
            return self.ordinary.get_nowait()

    def empty(self):
        return self.urgent.empty() and self.ordinary.empty()


def signal(signals, progress, event):
    try:
        signals.put_nowait(event)
    except queue.Full:
        progress["signal_dropped"] += 1


def probe(url, timeout):
    started = time.monotonic()
    try:
        with PROBER.open(url, timeout=timeout) as response:
            body = response.read(4097)
            ok = response.status == 200 and body.strip() == b"ok"
            detail = str(response.status) if ok else f"unexpected health response ({response.status})"
    except HTTPError as error:
        ok, detail = False, f"HTTP {error.code}"
    except (OSError, HTTPException) as error:
        ok, detail = False, type(error).__name__
    return ok, detail, round(1000 * (time.monotonic() - started), 1)


def observe(args):
    keys = AUDIT["load_keys"](args.key_file)
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    args.archive.mkdir(mode=0o700, parents=True, exist_ok=True)
    with exclusive_state(args.state / "observer.lock"):
        return run_observer(args, keys)


def run_observer(args, keys):
    progress = {"last": time.monotonic(), "signal_dropped": 0}
    signals = Signals(maxsize=128)
    stop = threading.Event()
    def start_reader():
        progress["last"] = time.monotonic()
        thread = threading.Thread(target=collect, args=(args, keys, stop, signals, progress), daemon=True)
        thread.start()
        return thread

    probe_ok = None
    probe_at = 0.0
    collector_ok = True
    started = time.monotonic()
    restart_at = started + args.restart_delay
    with Journal(args.state / "alerts.ndjson") as alerts, Journal(args.state / "probes.ndjson") as probes:
        reader = start_reader()
        try:
            while not args.duration or time.monotonic() < started + args.duration:
                now = time.monotonic()
                if now >= probe_at:
                    ok, detail, elapsed = probe(args.health_url, args.probe_timeout)
                    record = envelope(args.vm, "health_probe", ok=ok, result=detail, latency_ms=elapsed)
                    probes.write(record)
                    if ok != probe_ok and (not ok or probe_ok is False):
                        alerts.write({**record, "kind": "health_restored" if ok else "health_failed"})
                    probe_ok = ok
                    probe_at = now + args.probe_interval
                for _ in range(2 * signals.maxsize):
                    try:
                        alerts.write(signals.get_nowait())
                    except queue.Empty:
                        break
                ok = reader.is_alive() and time.monotonic() - progress["last"] < args.collector_timeout
                if ok != collector_ok:
                    alerts.write(envelope(args.vm, "collector_restored" if ok else "collector_unavailable"))
                    collector_ok = ok
                if not ok and not reader.is_alive() and now >= restart_at:
                    alerts.write(envelope(args.vm, "collector_restart"))
                    reader = start_reader()
                    restart_at = now + args.restart_delay
                write_status(args.state / "status.json", envelope(
                    args.vm, "observer_status", observer="running", collector_ok=ok, probe_ok=probe_ok,
                    signal_dropped=progress["signal_dropped"],
                ))
                stop.wait(0.25)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            reader.join(timeout=35)
            while not signals.empty():
                alerts.write(signals.get_nowait())
            write_status(args.state / "status.json", envelope(
                args.vm, "observer_status", observer="stopped", collector_ok=False, probe_ok=probe_ok,
                signal_dropped=progress["signal_dropped"],
            ))
    return int(reader.is_alive() or not collector_ok)


def check(path, max_age):
    status = json.loads(path.read_bytes())
    received = datetime.fromisoformat(status["received_at"])
    age = (datetime.now(timezone.utc) - received).total_seconds()
    if not 0 <= age <= max_age or status["observer"] != "running" or not status["collector_ok"]:
        print("observer or collector unavailable", file=sys.stderr)
        return 1
    if status.get("probe_ok") is not True:
        print("independent health probe failed", file=sys.stderr)
        return 1
    print("observer, collector and independent health probe available")
    return 0


def positive(value):
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("expected a positive finite number")
    return value


def positive_int(value):
    value = int(value)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("serial_log", type=Path)
    run.add_argument("--vm", required=True)
    run.add_argument("--health-url", required=True)
    run.add_argument("--state", type=Path, required=True, help="dedicated directory for live state and local alerts")
    run.add_argument("--archive", type=Path, required=True, help="dedicated directory for this observer's segments")
    run.add_argument("--key-file", action="append", type=Path, required=True)
    run.add_argument("--recipient-cert", type=Path, help="public CMS recipient certificate for encrypted archives")
    run.add_argument("--openssl", default="openssl", help="OpenSSL executable for CMS encryption")
    run.add_argument("--canary", help="secret name to report when Vault issues it outside startup environment delivery")
    run.add_argument("--heartbeat-timeout", type=positive, default=130)
    run.add_argument("--collector-timeout", type=positive, default=40)
    run.add_argument("--restart-delay", type=positive, default=5)
    run.add_argument("--probe-interval", type=positive, default=5)
    run.add_argument("--probe-timeout", type=positive, default=2)
    run.add_argument("--segment-seconds", type=positive, default=30)
    run.add_argument("--segment-bytes", type=positive_int, default=4 * 1024 * 1024)
    run.add_argument("--keep-segments", type=positive_int, default=120)
    run.add_argument("--duration", type=positive, help="stop after this many seconds for a bounded run")
    status = sub.add_parser("check")
    status.add_argument("status", type=Path)
    status.add_argument("--max-age", type=positive, default=15)
    archive = sub.add_parser("verify-archive")
    archive.add_argument("path", type=Path, help="ZIP archive or decrypted CMS payload")
    args = parser.parse_args()
    try:
        if args.command == "check":
            return check(args.status, args.max_age)
        if args.command == "verify-archive":
            manifest = verify_archive(args.path)
            print(f"verified {len(manifest['artifacts'])} artifacts in capture {manifest['capture_id']}")
            return 0
        url = urlsplit(args.health_url)
        if url.scheme not in ("http", "https") or not url.hostname or url.username is not None:
            parser.error("health URL must be HTTP(S) without credentials")
        return observe(args)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f"wsos-observer: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
