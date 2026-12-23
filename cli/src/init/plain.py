import os
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer, ThreadingMixIn


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1  # headers and body leave together

    def do_GET(self):
        body = b"ok\n" if self.path == "/healthz" else b"It works\n"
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
