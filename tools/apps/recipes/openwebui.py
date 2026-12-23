"""Open WebUI: чаты через REST; модели — внешний сервис, своих вычислений нет.

Пакеты с torch, распознаванием речи и картинок не ставятся: вложения считает
внешний API (RAG_EMBEDDING_ENGINE), как и ответы."""
from _pyimg import ImageApp

READY = "import os\nos.makedirs('/data/static', exist_ok=True)\nimport open_webui.config\n"
WITHOUT = "torch|accelerate|sentence-transformers|faster-whisper|rapidocr|opencv-python-headless|av|datasets|playwright"


class Recipe(ImageApp):
    versions = ("0.14.2", "0.14.3")
    services = ("pg", "valkey")
    image = "python:3.12-slim-trixie"
    python = "3.12"
    memory = 1024
    health = "/health"

    def build(self, b):
        self.pip_inside(b, f"pip install -q --no-compile --no-deps --target $O/lib open-webui=={b.v}; sed -n 's/^Requires-Dist: //p' $O/lib/open_webui-*.dist-info/METADATA | grep -v 'extra ==' | grep -vE '^({WITHOUT})\\b' >$O/r.txt; "
                       "pip install -q --no-compile --target $O/lib -r $O/r.txt pgvector==0.4.2 psycopg2-binary==2.9.12")
        (b.out / "ready.py").write_text(READY)
        self.take(b)
        self.finish(b)

    def env(self, v):
        e = super().env(v) | {"DATA_DIR": "/data", "FROM_INIT_PY": "true", "STATIC_DIR": "/data/static", "WEBUI_SECRET_KEY": self.pw, "WEBUI_URL": self.site, "ENV": "prod", "RAG_EMBEDDING_ENGINE": "openai", "ENABLE_OLLAMA_API": "false", "ENABLE_OPENAI_API": "false", "ENABLE_VERSION_UPDATE_CHECK": "false",
                              "HF_HUB_OFFLINE": "1", "HF_HOME": "/data/hf", "ANONYMIZED_TELEMETRY": "false", "JWT_EXPIRES_IN": "-1", "GLOBAL_LOG_LEVEL": "WARNING", "TIKTOKEN_CACHE_DIR": "/data/tiktoken", "CORS_ALLOW_ORIGIN": self.site}
        if v == "p":
            redis = f"redis://:{self.pw}@{self.target.host}:6379/{self.db}"
            e |= {"DATABASE_URL": f"postgresql://openwebui:{self.pw}@{self.target.host}:5432/openwebui", "VECTOR_DB": "pgvector", "PGVECTOR_CREATE_EXTENSION": "false", "REDIS_URL": redis, "ENABLE_WEBSOCKET_SUPPORT": "true", "WEBSOCKET_MANAGER": "redis", "WEBSOCKET_REDIS_URL": redis}
        return e

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "open_webui.main:app")}

    def setup(self, s):
        who = {"email": "root1@example.com", "password": s.pw[:40]}
        s.http.headers.pop("Authorization", None)
        s.http.jar.clear()
        a = s.http("POST", "/api/v1/auths/signin", who, ok=None, timeout=60)
        if a.status != 200:
            a = s.http("POST", "/api/v1/auths/signup", who | {"name": "Root"}, timeout=60)
        s.http.headers["Authorization"] = "Bearer " + a.json["token"]

    def main(self, s):
        s.http("GET", "/").find("(<html|<!doctype html|<!DOCTYPE html)")
        assert s.http("GET", "/api/config").json["version"] in self.versions
        self.write(s, "hello")
        assert self.has(s, "hello")

    def write(self, s, mark):
        s.http("POST", "/api/v1/chats/new", {"chat": {"title": mark, "models": [], "messages": [], "history": {"messages": {}, "currentId": None}}}, timeout=20)

    def has(self, s, mark):
        return any(c["title"] == mark for c in s.http("GET", f"/api/v1/chats/search?text={mark}").json)
