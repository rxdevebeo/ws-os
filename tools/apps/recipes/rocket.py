"""Rocket.Chat на MongoDB: сообщения через REST."""
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("9.1.1", "9.1.2")
    services = ("mongo",)
    variants = ("p",)
    entry = "main.js"
    binary = "/app/rocket/_node"
    memory = 2048
    wait = 180
    health = "/api/info"

    def build(self, b):
        b.sh("i=rocketchat/rocket.chat:$V; docker image inspect $i >/dev/null 2>&1 || docker pull -q $i; c=$(docker create $i); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/app/bundle/. $OUT/; docker cp -q $c:/usr/local/bin/node $OUT/_node; "
             "find $OUT/programs -name '*.node' | grep -E 'darwin|win32|android|arm|glibc|-gnu|obj.target' | xargs -r rm -f; find $OUT/programs/server/npm $OUT/programs/web* -name '*.map' -type f -delete")
        self.launcher(b)

    def programs(self, v):
        base = f"mongodb://stand:{self.pw}@{self.target.host}:27017"
        env = {"MONGO_URL": f"{base}/rocket?authSource=admin&replicaSet=rs0", "MONGO_OPLOG_URL": f"{base}/local?authSource=admin&replicaSet=rs0", "ROOT_URL": self.site, "PORT": "{PORT}", "BIND_IP": "127.0.0.1", "DEPLOY_METHOD": "docker", "HOME": "/data",
               "ADMIN_USERNAME": "root1", "ADMIN_PASS": self.pw, "ADMIN_EMAIL": "root@example.com", "Accounts_AvatarStorePath": "/data/uploads", "OVERWRITE_SETTING_Show_Setup_Wizard": "completed", "OVERWRITE_SETTING_API_Enable_Rate_Limiter": "false",
               "OVERWRITE_SETTING_Accounts_TwoFactorAuthentication_Enabled": "false", "OVERWRITE_SETTING_Statistics_reporting": "false", "OVERWRITE_SETTING_Update_EnableChecker": "false"}
        link = str(5900 + self.port % 100)
        return {"": self.run(env | {"TCP_PORT": link}, listen=[link])}  # порт обмена между копиями; запечатывание ждёт и его

    def setup(self, s):
        a = s.http("POST", "/api/v1/login", {"user": "root1", "password": s.pw}, timeout=60).json["data"]
        s.http.headers |= {"X-Auth-Token": a["authToken"], "X-User-Id": a["userId"]}

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/home").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/v1/chat.postMessage", {"channel": "#general", "text": mark}, timeout=15)

    def has(self, s, mark):
        return mark in s.http("GET", f"/api/v1/chat.search?roomId=GENERAL&searchText={mark}").text
