# Заглушка S3 и Sentry для сценариев (запускается без трассы): любой метод — 200.
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def reply(self, body=b""):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        self.send_response(200); self.send_header("ETag", '"0"')
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_PUT(self): self.reply()
    def do_POST(self): self.reply(b"{}")
    def do_GET(self): self.reply(b"hello")
    def do_HEAD(self): self.reply()
    def log_message(self, *a): pass
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
