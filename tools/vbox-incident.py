#!/usr/bin/env python3
"""Keep VirtualBox NIC captures in a ring and seal evidence for a test VM."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from uuid import UUID, uuid4
import zipfile


OBS = runpy.run_path(str(Path(__file__).with_name("wsos-observer.py")))
utc, encode = OBS["utc"], OBS["encode"]


class VBox:
    def __init__(self, args):
        self.exe = args.vboxmanage
        self.vm = str(UUID(args.vm_id))
        self.name = args.expect_name
        self.info = self.inspect()
        trace = self.info.get("nictrace1")
        if trace is None:
            # VirtualBox 7.2 exposes this property in human-readable info only.
            details = self.call("showvminfo", self.vm)
            match = re.search(r"(?m)^NIC 1:[^\r\n]*\bTrace: (on|off)\b", details)
            trace = match[1] if match else None
        if self.info.get("VMState") != "running" or trace != "off":
            raise ValueError("test VM must be running with NIC 1 capture available")

    def call(self, *args, timeout=20):
        return subprocess.run(
            [self.exe, *map(str, args)], capture_output=True, check=True, timeout=timeout,
        ).stdout.decode("utf-8", errors="replace")

    def inspect(self):
        info = {}
        for line in self.call("showvminfo", self.vm, "--machinereadable").splitlines():
            key, separator, value = line.partition("=")
            if separator:
                info[key.strip('"')] = value.strip('"').replace("\\\\", "\\")
        if info.get("UUID", "").lower() != self.vm or info.get("name") != self.name:
            raise ValueError("VirtualBox UUID and name did not match the test VM")
        return info

    def control(self, *args):
        return self.call("controlvm", self.vm, *args)


class CaptureRing:
    def __init__(self, vbox, args):
        self.vbox = vbox
        self.args = args
        self.active = None
        self.enabled = False
        self.source = args.output / "wire-source.pcap"
        self.offset = 0
        self.next_id = 0
        self.completed = []
        self.index = args.output / "pcap-index.ndjson"

    def note(self, kind, **fields):
        with self.index.open("ab") as log:
            log.write(encode({"at": utc(), "kind": kind, **fields}))

    def start(self):
        self.vbox.control("nictracefile1", self.source)
        self.vbox.control("nictrace1", "on")
        self.enabled = True
        self.note("pcap_source_started", file=self.source.name)

    def open_segment(self):
        self.next_id += 1
        path = self.args.output / f"link-{self.next_id:06}.pcap"
        with path.open("xb") as out:
            out.write(self.header)
        self.started = time.monotonic()
        self.active = path
        self.note("pcap_started", file=path.name)

    def cut(self):
        if self.active is None:
            return
        self.note("pcap_closed", file=self.active.name)
        self.completed.append(self.active)
        self.active = None
        while len(self.completed) > self.args.ring_files:
            self.completed.pop(0).unlink(missing_ok=True)

    def pump(self):
        if not self.source.exists():
            return 0
        if self.source.stat().st_size < self.offset:
            raise ValueError("VirtualBox PCAP source was truncated")
        with self.source.open("rb") as source:
            if self.offset == 0:
                header = source.read(24)
                if len(header) < 24:
                    return 0
                formats = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                           b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
                self.endian = formats.get(header[:4])
                if self.endian is None:
                    raise ValueError("expected a classic PCAP from VirtualBox")
                self.header = header
                self.offset = 24
            source.seek(self.offset)
            count = 0
            out = None
            try:
                while count < 4096:
                    record = source.read(16)
                    if len(record) < 16:
                        break
                    length = struct.unpack_from(self.endian + "I", record, 8)[0]
                    if length > 4 * 1024 * 1024:
                        raise ValueError("oversized PCAP record")
                    frame = source.read(length)
                    if len(frame) != length:
                        break
                    if out is None:
                        if self.active is None:
                            self.open_segment()
                        out = self.active.open("ab")
                    out.write(record + frame)
                    self.offset += 16 + length
                    count += 1
                    if out.tell() >= self.args.ring_bytes:
                        out.close()
                        out = None
                        self.cut()
            finally:
                if out is not None:
                    out.close()
            return count

    def tick(self):
        self.pump()
        if self.active is not None and time.monotonic() - self.started >= self.args.ring_seconds:
            self.cut()
        if self.source.exists() and self.source.stat().st_size >= self.args.source_bytes:
            self.note("pcap_source_limit", bytes=self.source.stat().st_size)
            raise OSError("VirtualBox source PCAP reached its configured limit")

    def stop(self):
        if self.enabled:
            self.vbox.control("nictrace1", "off")
            self.enabled = False
            while self.pump():
                pass
            self.cut()
            self.note("pcap_source_closed", bytes=self.offset)


def failure(error):
    if isinstance(error, subprocess.CalledProcessError):
        return (error.stderr or error.stdout or b"").decode("utf-8", errors="replace")[-1500:]
    return str(error)


def preserve(vbox, ring, args, event, signal_at):
    incident_id = f"incident-{time.time_ns()}-{uuid4().hex[:8]}"
    stage = Path(tempfile.mkdtemp(prefix=".incident-", dir=args.output))
    actions = []

    def action(name, call):
        started = utc()
        try:
            value = call()
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            actions.append({"operation": name, "start": started, "end": utc(), "ok": False, "error": failure(error)})
            return None
        actions.append({"operation": name, "start": started, "end": utc(), "ok": True})
        return value

    paused = False
    isolated = False
    powered_off = False
    signal_file = stage / "trigger.json"
    signal_file.write_bytes(encode(event))
    try:
        if args.isolate and vbox.info.get("cableconnected1") == "on":
            isolated = action("isolate_nic", lambda: vbox.control("setlinkstate1", "off")) is not None
        action("read_pre_signal_packets", ring.pump)
        action("pin_pre_signal_pcap", ring.cut)
        pinned = []
        for file in ring.completed:
            if action("copy_pre_" + file.name, lambda file=file: shutil.copyfile(file, stage / file.name)) is not None:
                pinned.append(file.name)
        info = action("inspect_vm", vbox.inspect)
        if info and info.get("VMState") == "running":
            paused = action("pause_vm", lambda: vbox.control("pause")) is not None
        memory = action("dump_guest_memory", lambda: vbox.call(
            "debugvm", vbox.vm, "dumpvmcore", f"--filename={stage / 'memory.elf'}", timeout=80,
        ))
        registers = action("read_guest_registers", lambda: vbox.call(
            "debugvm", vbox.vm, "getregisters", "--cpu=0", "rip", "rsp", "cr3",
        ))
        if registers is not None:
            (stage / "registers.txt").write_text(registers, encoding="utf-8")
        disk = info.get("SATA-0-0") if info else None
        if args.offline_disk:
            def stop_after_memory():
                if memory is None or not (stage / "memory.elf").stat().st_size:
                    raise ValueError("refusing to stop the VM without a saved memory dump")
                ring.stop()
                return vbox.control("poweroff")

            powered_off = action("stop_drill_after_memory", stop_after_memory) is not None
            if powered_off:
                paused = False
                if disk:
                    action("clone_stopped_disk", lambda: vbox.call(
                        "clonemedium", "disk", disk, stage / "disk.vdi", "--format", "VDI", timeout=120,
                    ))
                else:
                    actions.append({"operation": "clone_stopped_disk", "start": utc(), "end": utc(), "ok": False,
                                    "error": "SATA port 0 medium unavailable"})
        elif paused:
            paused = action("resume_after_dump", lambda: vbox.control("resume")) is None
        if not args.offline_disk and disk and not paused:
            snapshot = action("snapshot_disk", lambda: vbox.call(
                "snapshot", vbox.vm, "take", incident_id, "--live", timeout=90,
            ))
            if snapshot is not None:
                action("clone_frozen_disk", lambda: vbox.call(
                    "clonemedium", "disk", disk, stage / "disk.vdi", "--format", "VDI", timeout=120,
                ))
        elif not args.offline_disk:
            actions.append({"operation": "snapshot_disk", "start": utc(), "end": utc(), "ok": False,
                            "error": "SATA port 0 medium unavailable or VM still paused"})
        time.sleep(max(0, signal_at + args.post_seconds - time.monotonic()))
    finally:
        if paused:
            action("resume_test_vm", lambda: vbox.control("resume"))
        action("pin_post_signal_pcap", ring.stop)
        if powered_off and args.restore_link:
            powered_off = action("restart_drill_vm", lambda: vbox.call("startvm", vbox.vm, "--type", "headless", timeout=40)) is None
        if isolated and args.restore_link and not powered_off:
            action("restore_drill_link", lambda: vbox.control("setlinkstate1", "on"))

    for file in ring.completed:
        if file.name not in pinned:
            action("copy_" + file.name, lambda file=file: shutil.copyfile(file, stage / file.name))
    action("copy_pcap_index", lambda: shutil.copyfile(ring.index, stage / ring.index.name))
    if args.observer_state:
        for file in sorted(args.observer_state.glob("*.ndjson")):
            target = stage / f"observer-{file.name}"
            action("pin_" + file.name, lambda file=file, target=target: shutil.copyfile(file, target))
    if args.observer_archive:
        until = time.time() - args.pre_seconds - (time.monotonic() - signal_at)
        for file in sorted(args.observer_archive.glob("segment-*")):
            if file.suffix not in (".zip", ".cms") or file.stat().st_mtime < until:
                continue
            action("pin_" + file.name, lambda file=file: shutil.copyfile(file, stage / file.name))

    (stage / "actions.ndjson").write_bytes(b"".join(encode(row) for row in actions))
    (stage / "vm.json").write_bytes(encode({"uuid": vbox.vm, "name": vbox.name, "settings": vbox.info}))
    manifest = {
        "schema": 1, "capture_id": incident_id, "vm": vbox.name, "vm_uuid": vbox.vm,
        "trigger": event["kind"], "gathered_at": utc(), "complete": all(row["ok"] for row in actions),
        "artifacts": {path.name: {"sha256": OBS["digest_file"](path), "bytes": path.stat().st_size}
                      for path in stage.iterdir() if path.is_file()},
    }
    try:
        sealed = OBS["package"](stage, args.output / incident_id, manifest, args.recipient_cert, args.openssl)
    except (OSError, subprocess.SubprocessError):
        print(f"Unsealed evidence retained at {stage}", file=sys.stderr)
        raise
    with (args.output / f"{incident_id}.receipt.json").open("xb") as receipt:
        receipt.write(encode({"capture_id": incident_id, "archive": sealed.name, "ready_at": utc(),
                              "bytes": sealed.stat().st_size, "sha256": OBS["digest_file"](sealed)}))
    for name in manifest["artifacts"]:
        (stage / name).unlink()
    stage.rmdir()
    print(f"{sealed} complete={manifest['complete']}")
    return int(not manifest["complete"])


def watch(args):
    args.output = args.output.resolve()
    if args.drill_signal and args.drill_signal.exists():
        raise ValueError("drill signal must be new for this capture")
    vbox = VBox(args)
    args.output.mkdir(mode=0o700, parents=True)
    ring = CaptureRing(vbox, args)
    alert_file = args.alerts.stat() if args.alerts and args.alerts.exists() else None
    cursor = alert_file.st_size if alert_file else 0
    deadline = time.monotonic() + args.timeout if args.timeout else float("inf")
    try:
        ring.start()
        (args.output / "ready.json").write_bytes(encode({"vm": vbox.name, "at": utc(), "nic": 1}))
        while time.monotonic() < deadline:
            if args.drill_signal and args.drill_signal.exists():
                event = json.loads(args.drill_signal.read_bytes())
                if event.get("kind") != "training" or event.get("vm") != vbox.name:
                    raise ValueError("invalid training signal")
                return preserve(vbox, ring, args, event, time.monotonic())
            if args.alerts and args.alerts.exists():
                with args.alerts.open("rb") as stream:
                    current = os.fstat(stream.fileno())
                    if alert_file is None or not os.path.samestat(alert_file, current) or current.st_size < cursor:
                        cursor = 0
                    alert_file = current
                    stream.seek(cursor)
                    for _ in range(256):
                        line = stream.readline(65537)
                        if not line.endswith(b"\n"):
                            break
                        cursor = stream.tell()
                        event = json.loads(line)
                        if event.get("vm") == vbox.name and event.get("kind") == "canary_access":
                            return preserve(vbox, ring, args, event, time.monotonic())
            ring.tick()
            time.sleep(0.2)
    finally:
        ring.stop()
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("watch")
    run.add_argument("--vboxmanage", default="VBoxManage")
    run.add_argument("--vm-id", required=True)
    run.add_argument("--expect-name", required=True)
    run.add_argument("--output", required=True, type=Path)
    source = run.add_mutually_exclusive_group(required=True)
    source.add_argument("--drill-signal", type=Path)
    source.add_argument("--alerts", type=Path)
    run.add_argument("--observer-state", type=Path)
    run.add_argument("--observer-archive", type=Path)
    run.add_argument("--recipient-cert", type=Path, required=True)
    run.add_argument("--openssl", default="openssl")
    run.add_argument("--timeout", type=OBS["positive"])
    run.add_argument("--ring-seconds", type=OBS["positive"], default=30)
    run.add_argument("--ring-files", type=OBS["positive_int"], default=60)
    run.add_argument("--ring-bytes", type=OBS["positive_int"], default=8 * 1024 * 1024)
    run.add_argument("--source-bytes", type=OBS["positive_int"], default=1024 * 1024 * 1024)
    run.add_argument("--pre-seconds", type=OBS["positive"], default=900)
    run.add_argument("--post-seconds", type=OBS["positive"], default=300)
    run.add_argument("--isolate", action="store_true")
    run.add_argument("--restore-link", action="store_true")
    run.add_argument("--offline-disk", action="store_true", help="for an isolated drill, stop the VM after saving RAM and clone its disk offline")
    trigger = sub.add_parser("trigger")
    trigger.add_argument("path", type=Path)
    trigger.add_argument("--vm", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("path", type=Path, help="decrypted incident ZIP")
    args = parser.parse_args()
    try:
        if args.command == "verify":
            manifest = OBS["verify_archive"](args.path, None)
            print(f"verified {len(manifest['artifacts'])} incident artifacts; complete={manifest['complete']}")
            return 0
        if args.command == "trigger":
            if args.path.exists():
                raise ValueError("training signal already exists")
            OBS["write_status"](args.path, OBS["envelope"](args.vm, "training"))
            return 0
        if args.restore_link and not (args.drill_signal and args.isolate):
            parser.error("link restoration applies only to an isolated drill")
        if args.offline_disk and not (args.drill_signal and args.isolate):
            parser.error("stopping a VM for an offline disk copy applies only to an isolated drill")
        return watch(args)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f"vbox-incident: {failure(error)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
