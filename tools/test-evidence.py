#!/usr/bin/env python3
"""tools/evidence.py: архивы улик не распаковываются сверх заявленного и шифруются без окна."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

EVIDENCE = runpy.run_path(str(Path(__file__).with_name("evidence.py")))


class Evidence(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_encryption_child_has_no_console_on_windows(self):
        package = EVIDENCE["package"]
        stage = self.root / "stage"
        stage.mkdir()
        (stage / "serial.log").write_bytes(b"COM1")
        manifest = {"artifacts": {"serial.log": {}}}

        def encrypt(args, **_options):
            Path(args[args.index("-out") + 1]).write_bytes(b"encrypted fixture")

        with patch("subprocess.run", side_effect=encrypt) as command:
            package(stage, self.root / "segment", manifest, self.root / "recipient.pem")
        expected = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        self.assertEqual(command.call_args.kwargs["creationflags"], expected)

    def test_oversized_artifact_is_not_inflated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bomb.zip"
            manifest = {"schema": 1, "artifacts": {"serial.log": {"bytes": 10, "sha256": "0" * 64}}}
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as out:
                out.writestr("manifest.json", json.dumps(manifest))
                out.writestr("serial.log", bytes(64 * 1024 * 1024))
            with self.assertRaisesRegex(ValueError, "artifact mismatch"):
                EVIDENCE["verify_archive"](path, ("serial.log",))
            manifest["artifacts"]["serial.log"]["bytes"] = -1
            with zipfile.ZipFile(path, "w") as out:
                out.writestr("manifest.json", json.dumps(manifest))
                out.writestr("serial.log", b"")
            with self.assertRaisesRegex(ValueError, "out of range"):
                EVIDENCE["verify_archive"](path, ("serial.log",))


if __name__ == "__main__":
    unittest.main()
