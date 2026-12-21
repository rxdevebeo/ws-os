# Flask на встроенном сервере werkzeug (потоки), запросы через requests.
import threading, requests
from werkzeug.serving import make_server
from app_wsgi import app
srv = make_server("127.0.0.1", 18090, app, threaded=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
print([requests.get("http://127.0.0.1:18090/healthz").status_code for _ in range(5)])
srv.shutdown()
