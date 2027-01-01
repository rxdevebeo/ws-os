#!/usr/bin/env python3
"""tools/cloud-api.sh без облака: поддельный API, который бывает недоступен."""

import http.server
import os
from pathlib import Path
import re
import subprocess
import threading
import unittest

TOOLS = Path(__file__).resolve().parent


class Api(http.server.BaseHTTPRequestHandler):
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        server = self.server
        server.seen.append((self.command, self.path, self.headers["Authorization"]))
        code, body = server.replies.pop(0) if len(server.replies) > 1 else server.replies[0]
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST = do_DELETE = answer

    def log_message(self, *_):
        pass


class CloudApi(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
        self.server.seen = []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def bash(self, text, *replies, wait=30):
        self.server.replies = list(replies)
        return subprocess.run(
            ["bash", "-c", "set -euo pipefail; source tools/cloud-api.sh; " + text], cwd=TOOLS.parent,
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "HETZNER_API": f"http://127.0.0.1:{self.server.server_port}",
                 "HETZNER_API_TOKEN": "secret", "CLOUD_API_PAUSE": "0.05", "CLOUD_API_WAIT": str(wait)})

    def test_waits_for_the_api(self):
        for code in (429, 500, 503, 504):
            self.server.seen.clear()
            done = self.bash("hapi GET /servers", (code, "<html>"), (code, ""), (200, '{"servers": []}'))
            self.assertEqual((done.returncode, done.stdout), (0, '{"servers": []}\n'), code)
            self.assertEqual(self.server.seen, [("GET", "/servers", "Bearer secret")] * 3)

    def test_own_mistake_is_not_repeated(self):
        done = self.bash("hapi GET /servers/1", (404, '{"error": {"message": "not found"}}'))
        self.assertEqual((done.returncode, len(self.server.seen)), (22, 1))
        self.assertIn("not found", done.stdout)

    def test_creation_is_not_repeated(self):
        done = self.bash("hapi POST /servers '{\"a\":1}'", (504, "late"))
        self.assertEqual((done.returncode, done.stdout, len(self.server.seen)), (22, "late\n", 1))

    def test_deletion(self):
        # Ответ потерялся, а сервер удалён.
        self.assertEqual(self.bash("hapi DELETE /servers/1", (504, ""), (404, "")).returncode, 0)
        self.assertEqual(self.bash("hapi DELETE /servers/1", (404, "")).returncode, 22)
        self.assertEqual(self.bash("hapi DELETE /servers/1", (204, "")).returncode, 0)

    def test_gives_up(self):
        done = self.bash("hapi GET /servers", (503, ""), wait=1)
        self.assertEqual(done.returncode, 22)
        self.assertGreater(len(self.server.seen), 2)

    def test_unknown_is_not_empty(self):
        ids = 'ids() { hapi GET "/$1"; }; '
        done = self.bash(ids + "left=$(left_of servers volumes); echo \"[$left]\"", (503, ""), wait=0)
        self.assertIn("servers: список не получен", done.stdout)
        self.assertIn("volumes: список не получен", done.stdout)
        self.assertEqual(self.bash(ids + 'echo "[$(left_of servers volumes)]"', (200, "")).stdout, "[]\n")

    def test_scenarios_use_it(self):
        for path in sorted(TOOLS.glob("*.sh")):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                if path.name != "cloud-api.sh":
                    self.assertNotRegex(text, r"curl[^\n]*(\\\n[^\n]*)*https://api\.(hetzner|cherryservers)")
                self.assertFalse(re.search(r"(left=|-z )\$\(ids ", text), "список не получен — не «ничего не осталось»")


if __name__ == "__main__":
    unittest.main()
