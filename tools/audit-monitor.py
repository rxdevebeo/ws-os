#!/usr/bin/env python3
"""Archive an external WS-OS serial log and watch its authenticated audit stream."""

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time

# The audit subsystem also emits unsigned diagnostics under the same prefix.
AUDIT_PREFIX = re.compile(rb"^\[ *([0-9]{1,20})\] audit: (?=[0-9])")
RECORD = re.compile(
    rb"(([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([A-Za-z0-9_-]+) ([^\r\n]*))"
    rb" ([0-9a-f]{64})\r?\n"
)
DROPPED = re.compile(rb"^\[ *[0-9]{1,20}\] log: dropped ([0-9]{1,20}) lines \(buffer full\)\r?\n$")
REKEY = re.compile(rb"next key ([0-9a-f]{16})")
BOOT = re.compile(rb"boot_id=([0-9a-f]{32}|-) image_id=([0-9a-fA-F]{64}|-)")
PULSE = re.compile(rb"vault_suppressed=([0-9]{1,20}) audit_dropped=([0-9]{1,20})")
VAULT = re.compile(
    rb"op=(open|read|map|env) result=(ok|missing|denied|fd_limit|invalid)"
    rb" program=([a-zA-Z0-9_.-]+) pid=([0-9]{1,10}) start_us=([0-9]{1,20})"
    rb" secret=([a-z0-9_.-]{0,64})"
)
PROCESS = re.compile(rb"program=([a-zA-Z0-9_.-]+) pid=([0-9]{1,10}) start_us=([0-9]{1,20})(?: code=(-?[0-9]{1,10}))?")
REQUEST = re.compile(
    rb"\[ *([0-9]{1,20})\] trace: request ([0-9a-f]{32}) ([A-Za-z]+)"
    rb" ([0-9]{1,5}) ([0-7]) ([0-9]{1,3}) ([0-9]{1,20})(?: ([0-9a-f]{16}))?\r?\n"
)
APP_MARKER = re.compile(
    rb"\[ *([0-9]{1,20})\] user: ([a-zA-Z0-9_.-]{1,128})\[([0-9]{1,10})\]: "
    rb"(?:tls connection ([0-9a-f]{16}) (accepted|failed|timeout) (http1|h2|-)"
    rb"|app request ([0-9a-f]{32}) (begin|end))\r?\n"
)
MAX_LINE = 64 * 1024
READ_SIZE = 64 * 1024
ZERO_TAG = bytes(32)


def evolve(key: bytes) -> bytes:
    return hashlib.sha256(b"wsos-audit-evolve" + key).digest()


def key_id(key: bytes) -> str:
    return hmac.digest(key, b"wsos-audit-id", "sha256")[:8].hex()


def record_tag(key: bytes, previous_tag: bytes, body: bytes) -> bytes:
    return hmac.digest(key, previous_tag + body, "sha256")


def load_keys(paths):
    keys = {}
    for path in paths:
        with path.open("rb") as key_file:
            contents = key_file.read(129)
        value = contents.strip()
        if len(contents) > 128 or not re.fullmatch(rb"[0-9a-fA-F]{64}", value):
            raise ValueError(f"expected 64 hexadecimal digits in {path}")
        key = bytes.fromhex(value.decode("ascii"))
        keys[key_id(key)] = key
    return keys


# Each epoch costs one SHA-256 per key.
MAX_BOOT_EPOCH = 1_000_000


class AuditMonitor:
    def __init__(self, keys, emit, heartbeat_timeout):
        self.keys = keys
        self.emit = emit
        self.heartbeat_timeout = heartbeat_timeout
        self.deadline = time.monotonic() + heartbeat_timeout
        self.stale = False
        self.boot_tags = set()
        # Epoch of the last boot with each key, the key of this chain, keys replaced by a rekey.
        self.starts = {}
        self.current = None
        self.retired = set()
        self.boot = 0
        self.key = None
        self.epoch = 0
        self.prev = ZERO_TAG
        self.expected = 0
        self.broken = False
        self.had_failure = False

    def observe_liveness(self):
        self.deadline = time.monotonic() + self.heartbeat_timeout
        if self.stale:
            self.emit("audit_liveness_restored", boot=self.boot)
            self.stale = False

    def check_deadline(self):
        if not self.stale and time.monotonic() >= self.deadline:
            self.emit("audit_heartbeat_timeout", boot=self.boot, timeout_s=self.heartbeat_timeout)
            self.stale = True

    def fail_chain(self, reason, offset, **fields):
        if not self.broken:
            self.emit("audit_integrity_error", boot=self.boot, reason=reason, offset=offset, **fields)
        self.broken = True
        self.had_failure = True

    def start_boot(self, tag, body, epoch, message, timing):
        # After `audit rekey` a boot goes on with the epochs of the key on the volume.
        if epoch > MAX_BOOT_EPOCH:
            self.fail_chain("invalid_boot_epoch", timing["offset"], epoch=epoch)
            return
        for ident, initial in self.keys.items():
            key = initial
            for _ in range(epoch):
                key = evolve(key)
            if hmac.compare_digest(record_tag(key, ZERO_TAG, body), tag):
                break
        else:
            self.fail_chain("boot_hmac_mismatch", timing["offset"])
            return
        if ident in self.retired:
            self.fail_chain("retired_key", timing["offset"], key_id=ident)
            return
        # Epochs of a key never go back: an earlier one is an old journal or a key from an old disk.
        if tag in self.boot_tags or epoch < self.starts.get(ident, 0):
            self.fail_chain("replayed_boot", timing["offset"])
            return
        self.starts[ident] = epoch
        self.current = ident
        self.boot_tags.add(tag)
        self.boot += 1
        self.key = key
        self.epoch = epoch
        self.prev = tag
        self.expected = 1
        self.broken = False
        fields = BOOT.fullmatch(message)
        if fields:
            timing.update(boot_id=fields[1].decode("ascii"), image_id=fields[2].decode("ascii"))
        self.emit("audit_boot", boot=self.boot, key_id=ident, **timing)
        self.observe_liveness()

    def line(self, raw, offset):
        prefix = AUDIT_PREFIX.match(raw)
        if prefix is None:
            if b"] trace: request " in raw:
                request = REQUEST.fullmatch(raw)
                if request:
                    uptime, trace_id, method, port, flags, status, duration, connection = request.groups()
                    flags = int(flags)
                    self.emit("guest_request", boot=self.boot or None, signed=False, offset=offset,
                              trace_id=trace_id.decode("ascii"), method=method.decode("ascii"), port=int(port),
                              h2=bool(flags & 1), status=int(status) or None, completed=bool(flags & 2),
                              background=bool(flags & 4), duration_us=int(duration), guest_uptime_ms=int(uptime),
                              tls_connection_id=connection.decode("ascii") if connection and connection != b"0" * 16 else None)
            elif b": tls connection " in raw or b": app request " in raw:
                marker = APP_MARKER.fullmatch(raw)
                if marker:
                    uptime, program, pid, tls_id, result, alpn, trace_id, phase = marker.groups()
                    source = {"boot": self.boot or None, "signed": False, "offset": offset,
                              "program": program.decode("ascii"), "pid": int(pid), "guest_uptime_ms": int(uptime)}
                    if tls_id:
                        self.emit("tls_connection", **source, tls_connection_id=tls_id.decode("ascii"),
                                  result=result.decode("ascii"), alpn=alpn.decode("ascii"))
                    else:
                        self.emit("app_request", **source, trace_id=trace_id.decode("ascii"), phase=phase.decode("ascii"))
            dropped = DROPPED.fullmatch(raw)
            if dropped:
                self.emit("guest_log_dropped", offset=offset, lines=int(dropped[1]))
            return
        match = RECORD.fullmatch(raw, prefix.end())
        if match is None:
            self.fail_chain("malformed_record", offset)
            return

        body, seq, guest_ms, epoch, kind, message, tag_hex = match.groups()
        seq, guest_ms, epoch = int(seq), int(guest_ms), int(epoch)
        tag = bytes.fromhex(tag_hex.decode("ascii"))
        timing = {"guest_unix_ms": guest_ms, "guest_uptime_ms": int(prefix[1]), "offset": offset}
        if seq == 0 and kind == b"boot":
            self.start_boot(tag, body, epoch, message, timing)
            return
        if self.broken:
            self.unverified(kind, message, seq, timing)
            return
        if self.key is None or seq != self.expected:
            self.fail_chain("sequence_gap", offset, expected=self.expected, received=seq)
            self.unverified(kind, message, seq, timing)
            return
        if epoch not in (self.epoch, self.epoch + 1):
            self.fail_chain("invalid_epoch", offset, seq=seq, epoch=epoch)
            self.unverified(kind, message, seq, timing)
            return

        key = evolve(self.key) if epoch > self.epoch else self.key
        if not hmac.compare_digest(record_tag(key, self.prev, body), tag):
            self.fail_chain("hmac_mismatch", offset, seq=seq)
            self.unverified(kind, message, seq, timing)
            return
        if kind == b"audit-rekey":
            rekey = REKEY.fullmatch(message)
            ident = rekey[1].decode("ascii") if rekey else None
            if ident not in self.keys:
                self.fail_chain("unknown_rekey", offset, seq=seq, key_id=ident)
                return
            key, epoch = self.keys[ident], 0
            self.retired.add(self.current)
            self.retired.discard(ident)
            self.current = ident
            self.emit("audit_rekey", boot=self.boot, seq=seq, key_id=ident, offset=offset)
        if kind == b"heartbeat":
            fields = PULSE.fullmatch(message)
            if fields:
                timing.update(vault_suppressed=int(fields[1]), audit_dropped=int(fields[2]))
            self.emit("audit_heartbeat", boot=self.boot, seq=seq, **timing)
            self.observe_liveness()
        else:
            self.content(kind, message, seq, timing)
        self.key, self.epoch, self.prev, self.expected = key, epoch, tag, seq + 1

    def unverified(self, kind, message, seq, timing):
        """Once the chain is broken nothing after it can be verified, but going
        blind until the next boot would hide Vault reads and the canary
        (security audit 2026-12-17, P2-H5): report the content, marked
        unverified. Heartbeats still need a verified record."""
        if kind != b"heartbeat":
            self.content(kind, message, seq, timing, verified=False, chain_broken=True)

    def content(self, kind, message, seq, timing, **mark):
        """Vault and process records; `mark` flags ones after a broken chain."""
        timing = {**timing, **mark}
        if kind == b"vault-access":
            fields = VAULT.fullmatch(message)
            if fields:
                op, result, program, pid, start_us, secret = (field.decode("ascii") for field in fields.groups())
                self.emit("vault_access", boot=self.boot, seq=seq, op=op, result=result, program=program,
                          pid=int(pid), start_us=int(start_us), secret=secret or None, **timing)
            else:
                self.emit("vault_access_unparsed", boot=self.boot, seq=seq, **timing)
        elif kind in (b"process-start", b"process-exit"):
            fields = PROCESS.fullmatch(message)
            if fields and (fields[4] is not None) == (kind == b"process-exit"):
                self.emit(kind.decode("ascii").replace("-", "_"), boot=self.boot, seq=seq,
                          program=fields[1].decode("ascii"), pid=int(fields[2]), start_us=int(fields[3]),
                          code=int(fields[4]) if fields[4] is not None else None, **timing)


class SerialLines:
    """Frame complete lines without buffering an unbounded serial record."""

    def __init__(self, monitor):
        self.monitor = monitor
        self.pending = bytearray()
        self.discard = False
        self.offset = 0
        self.line_offset = 0

    def feed(self, chunk):
        parts = chunk.split(b"\n")
        for index, part in enumerate(parts):
            complete = index < len(parts) - 1
            self.offset += len(part) + complete
            if not self.discard:
                if len(self.pending) + len(part) + complete > MAX_LINE:
                    self.monitor.fail_chain("line_too_long", self.line_offset)
                    self.discard = True
                else:
                    self.pending.extend(part)
                    if complete:
                        self.monitor.line(bytes(self.pending) + b"\n", self.line_offset)
            if complete:
                self.discard = False
                self.pending.clear()
                self.line_offset = self.offset


def collect(source, archive, monitor, args):
    lines = SerialLines(monitor)
    raw_limit = args.max_raw_mib * 1024 * 1024
    original = os.fstat(source.fileno())
    while True:
        current = args.serial_log.stat()
        if not os.path.samestat(original, current) or current.st_size < lines.offset:
            raise OSError("serial log was replaced or truncated")
        remaining = raw_limit - lines.offset
        chunk = source.read(min(READ_SIZE, remaining + 1))
        if chunk:
            captured = chunk[:remaining]
            archive.write(captured)
            archive.flush()
            lines.feed(captured)
            if len(chunk) > remaining:
                raise OSError("raw archive limit reached")
        elif args.once:
            if lines.pending or lines.discard:
                monitor.fail_chain("partial_final_line", lines.line_offset)
            break
        if not args.once:
            monitor.check_deadline()
            if not chunk:
                time.sleep(0.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial_log", type=Path, help="append-only serial log captured from boot")
    parser.add_argument("--vm", required=True, help="VM label in collector events")
    parser.add_argument("--output", type=Path, required=True, help="new per-run archive directory")
    parser.add_argument("--key-file", type=Path, action="append", required=True, help="audit key file, repeat for rekey")
    parser.add_argument("--heartbeat-timeout", type=float, default=130, help="seconds since the last verified boot or pulse")
    parser.add_argument("--max-raw-mib", type=int, default=512, help="maximum bytes retained, in MiB")
    parser.add_argument("--once", action="store_true", help="verify an existing capture once without live heartbeat checks")
    args = parser.parse_args()
    if not math.isfinite(args.heartbeat_timeout) or args.heartbeat_timeout <= 0 or args.max_raw_mib <= 0:
        parser.error("heartbeat timeout and archive limit must be positive and finite")

    try:
        keys = load_keys(args.key_file)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    try:
        if not stat.S_ISREG(args.serial_log.stat().st_mode):
            parser.error("serial log must be a regular file")
        with args.serial_log.open("rb") as source:
            args.output.mkdir(mode=0o700, parents=True)
            with (args.output / "serial.log").open("xb") as archive, (args.output / "events.ndjson").open(
                "x", encoding="utf-8", newline="\n", buffering=1
            ) as events:
                def emit(kind, **fields):
                    item = {
                        "schema": 1,
                        "kind": kind,
                        "vm": args.vm,
                        "received_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                        **fields,
                    }
                    events.write(json.dumps(item, ensure_ascii=False) + "\n")

                monitor = AuditMonitor(keys, emit, args.heartbeat_timeout)
                emit("collector_started", mode="verify" if args.once else "follow")
                try:
                    collect(source, archive, monitor, args)
                except KeyboardInterrupt:
                    emit("collector_stopped")
                    return 0
                except OSError as error:
                    emit("collector_error", error=str(error))
                    raise
                if not monitor.boot:
                    emit("audit_no_verified_boot")
                emit("collector_finished", verified_boots=monitor.boot, integrity_error=monitor.had_failure)
                return int(not monitor.boot or monitor.had_failure)
    except OSError as error:
        print(f"audit-monitor: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
