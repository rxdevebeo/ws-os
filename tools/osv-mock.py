#!/usr/bin/env python3
"""База уязвимостей для tools/test-layers.sh: osv-mock.py ПОРТ ЗАПРОСЫ.

Отвечает, как api.osv.dev, про две уязвимости: openssl ниже 3.5.9 и пакет npm
old-thing 1.0.0. Второй ответ — на второй странице: клиент, который её не
спросит, уязвимость пропустит. Тела запросов — строками в файл ЗАПРОСЫ.
"""
import http.server
import json
import sys

VULNS = {
    "ALPINE-CVE-2099-1": {
        "id": "ALPINE-CVE-2099-1", "details": "A test\nhole.\u001b[2J",
        "affected": [{"package": {"ecosystem": "Alpine:v3.24", "name": "openssl"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.9-r0"}]}]}],
    },
    "GHSA-test-old": {
        "id": "GHSA-test-old", "aliases": ["CVE-2099-2"], "summary": "Old thing",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "npm", "name": "old-thing"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}],
    },
}


def answer(q):
    p, version = q["package"], q["version"]
    if p == {"ecosystem": "Alpine:v3.24", "name": "openssl"} and version == "3.5.0-r0":
        return {"vulns": [{"id": "ALPINE-CVE-2099-1"}]}
    if p == {"ecosystem": "npm", "name": "old-thing"} and version == "1.0.0":
        return {"vulns": [{"id": "GHSA-test-old"}]} if q.get("page_token") == "more" else {"next_page_token": "more"}
    return {}


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body):
        body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        v = VULNS.get(self.path.removeprefix("/v1/vulns/"))
        self.reply(200 if v else 404, v or {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with open(sys.argv[2], "ab") as f:
            f.write(body + b"\n")
        self.reply(200, {"results": [answer(q) for q in json.loads(body)["queries"]]})

    def log_message(self, *_):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
