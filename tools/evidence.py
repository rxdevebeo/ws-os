"""Sealed evidence archives: a ZIP with a manifest of checksums, encrypted on request."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import zipfile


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


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# An artifact is at most a serial capture segment; far above any real one.
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024 * 1024


def verify_archive(path, names=None):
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
