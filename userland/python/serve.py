# Запуск ASGI-приложения на uvicorn в одном процессе (без --workers): порт —
# из PORT, который ядро даёт каждому экземпляру (3000, 3001, ...).
#   serve.py МОДУЛЬ:ОБЪЕКТ [uvloop|asyncio] [httptools|h11]
#   APP_DIR — каталог модуля, если он не рядом с serve.py (Django).
import os, sys

import uvicorn

if __name__ == "__main__":
    target = sys.argv[1]
    loop = sys.argv[2] if len(sys.argv) > 2 else "uvloop"
    http = sys.argv[3] if len(sys.argv) > 3 else "httptools"
    sys.path.insert(0, os.environ.get("APP_DIR") or os.path.dirname(os.path.abspath(__file__)))
    uvicorn.run(target, host="127.0.0.1", port=int(os.environ.get("PORT", "3000")),
                loop=loop, http=http, workers=None, access_log=False,
                log_level=os.environ.get("LOG_LEVEL", "info"), timeout_graceful_shutdown=5)
