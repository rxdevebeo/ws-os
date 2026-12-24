"""Uptime Kuma: настройка и проверки через Socket.IO."""
from _node import NodeApp, SocketIO


class Recipe(NodeApp):
    versions = ("2.5.12", "2.5.13")
    services = ("mariadb",)
    entry = "server/server.js"

    def build(self, b):
        b.image(f"louislam/uptime-kuma:{b.v}-slim", *[(f"/app/{x}", x) for x in ("package.json", "package-lock.json", "db", "dist", "server", "src", "extra", "config")])
        # В образе — Debian, база группы — musl.
        self.node(b, "npm ci --legacy-peer-deps --omit=dev --no-audit --no-fund", apk="python3 make g++ linux-headers")
        self.launcher(b)

    def programs(self, v):
        env = {"DATA_DIR": "/data/kuma/", "UPTIME_KUMA_HOST": "127.0.0.1", "UPTIME_KUMA_PORT": "{PORT}", "UPTIME_KUMA_WS_ORIGIN_CHECK": "bypass"}
        env |= {"UPTIME_KUMA_DB_TYPE": "sqlite"} if v == "l" else {"UPTIME_KUMA_DB_TYPE": "mariadb", "UPTIME_KUMA_DB_HOSTNAME": self.target.host, "UPTIME_KUMA_DB_PORT": "3306",
                                                                   "UPTIME_KUMA_DB_NAME": "kuma", "UPTIME_KUMA_DB_USERNAME": "kuma", "UPTIME_KUMA_DB_PASSWORD": self.pw}
        return {"": self.run(env, seal_keep=["listen"])}  # после выбора базы открывает порт заново

    def client(self, s):
        c = SocketIO(s.http, "info")
        a = c.emit("loginByToken", s.memo["token"])[0]
        assert a["ok"], str(a)
        return c

    def setup(self, s):
        c = SocketIO(s.http, "info")
        if c.emit("needSetup")[0]:
            a = c.emit("setup", "root", s.pw + "Aa1")[0]
            assert a["ok"], str(a)
        # Дальше — по токену: паролем Kuma пускает 20 раз в минуту.
        a = c.emit("login", {"username": "root", "password": s.pw + "Aa1", "token": ""})[0]
        assert a["ok"], str(a)
        s.memo["token"] = a["token"]
        c.close()

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/dashboard").find("(<html|<!DOCTYPE html)")

    def write(self, s, mark):
        c = self.client(s)
        a = c.emit("add", {"type": "http", "name": mark, "url": s.http.base + "/", "method": "GET", "interval": 3600, "retryInterval": 3600, "resendInterval": 0, "maxretries": 0, "timeout": 5,
                           "active": False, "upsideDown": False, "expiryNotification": False, "ignoreTls": False, "maxredirects": 5, "accepted_statuscodes": ["200-299"], "notificationIDList": {}, "conditions": [],
                           "kafkaProducerBrokers": [], "kafkaProducerSaslOptions": {"mechanism": "None"}, "rabbitmqNodes": [], "dns_resolve_type": "A", "dns_resolve_server": "1.1.1.1", "httpBodyEncoding": "json"})[0]
        assert a["ok"], str(a)[:300]
        c.close()

    def has(self, s, mark):
        import json
        c = SocketIO(s.http, "info")
        c.n = 90
        c.send('4291' + json.dumps(["loginByToken", s.memo["token"]]))
        p = c.wait(lambda p: p.startswith('42["monitorList"'))
        c.close()
        return any(m["name"] == mark for m in json.loads(p[2:])[1].values())
