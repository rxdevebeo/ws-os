import os
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer, ThreadingMixIn


def visits(add):
    # /data is the volume: it survives restarts and releases.
    with closing(sqlite3.connect("/data/app.db", timeout=5)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS visits (id INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP)")
        if add:
            db.execute("INSERT INTO visits DEFAULT VALUES")
        return db.execute("SELECT count(*) FROM visits").fetchone()[0]


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1  # headers and body leave together

    def do_GET(self):
        health = self.path == "/healthz"
        n = visits(add=not health)
        body = b"ok\n" if health else f"It works. Visits: {n}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# Not http.server.ThreadingHTTPServer: it looks its own name up in DNS at start.
class Server(ThreadingMixIn, TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


Server(("127.0.0.1", int(os.environ.get("PORT", "3000"))), App).serve_forever()
