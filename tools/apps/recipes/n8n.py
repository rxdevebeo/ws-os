"""n8n: сценарии и вебхук; у p выполнение — отдельной программой через очередь."""
import json
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("2.50.17", "2.50.18")
    services = ("pg", "valkey")
    entry = "bin/n8n"
    binary = "/app/n8n/_node"
    memory = 1024
    health = "/healthz/readiness"

    def build(self, b):
        b.sh("docker image inspect n8nio/n8n:$V >/dev/null 2>&1 || docker pull -q n8nio/n8n:$V; c=$(docker create n8nio/n8n:$V); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/usr/local/lib/node_modules/n8n/. $OUT/; docker cp -q $c:/usr/local/bin/node $OUT/_node; "
             "find $OUT/node_modules -name '*.node' | grep -E 'darwin|win32|arm|glibc|-gnu' | xargs -r rm -f; find $OUT/node_modules \\( -name '*.map' -o -name '*.d.ts' \\) -type f -delete")
        self.launcher(b)

    def programs(self, v):
        t = self.target
        env = {"N8N_USER_FOLDER": "/data", "N8N_LISTEN_ADDRESS": "127.0.0.1", "N8N_PORT": "{PORT}", "N8N_ENCRYPTION_KEY": self.pw, "N8N_SECURE_COOKIE": "false", "N8N_EDITOR_BASE_URL": self.site, "WEBHOOK_URL": self.site, "N8N_DIAGNOSTICS_ENABLED": "false",
               "N8N_VERSION_NOTIFICATIONS_ENABLED": "false", "N8N_TEMPLATES_ENABLED": "false", "N8N_PERSONALIZATION_ENABLED": "false", "N8N_HIRING_BANNER_ENABLED": "false", "N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS": "false", "N8N_COMMUNITY_PACKAGES_ENABLED": "false",
               "N8N_RUNNERS_BROKER_PORT": str(5700 + self.port % 100)}
        extra = {"own": True, "fds": 4096, "kernel_heap_kib": 16384, "listen": [str(5700 + self.port % 100)]}  # порт исполнителей; при старте открывает разом тысячу файлов интерфейса
        if v == "l":
            return {"": self.run(env | {"DB_TYPE": "sqlite", "DB_SQLITE_POOL_SIZE": "2"}, **extra)}
        env |= {"DB_TYPE": "postgresdb", "DB_POSTGRESDB_HOST": t.host, "DB_POSTGRESDB_PORT": "5432", "DB_POSTGRESDB_DATABASE": "n8n", "DB_POSTGRESDB_USER": "n8n", "DB_POSTGRESDB_PASSWORD": self.pw,
                "EXECUTIONS_MODE": "queue", "QUEUE_BULL_REDIS_HOST": t.host, "QUEUE_BULL_REDIS_PORT": "6379", "QUEUE_BULL_REDIS_PASSWORD": self.pw, "QUEUE_BULL_REDIS_DB": str(self.db)}
        worker = self.run(env | {"N8N_RUNNERS_BROKER_PORT": str(5800 + self.port % 100)}, listen=[str(5800 + self.port % 100)], own=True)
        return {"": self.run(env, **extra), "worker": worker | {"command": [*worker["command"], "worker"], "data": None}}

    def setup(self, s):
        s.http.headers["browser-id"] = "stand"
        s.http.jar.clear()
        who = {"email": "root@example.com", "password": s.pw[:40] + "Aa1", "firstName": "R", "lastName": "S"}
        if s.http("GET", "/rest/settings").json["data"]["userManagement"].get("showSetupOnFirstLoad"):
            s.http("POST", "/rest/owner/setup", who, timeout=60)
        s.http("POST", "/rest/login", {"emailOrLdapLoginId": who["email"], "email": who["email"], "password": who["password"]})

    def main(self, s):
        import time
        self.write(s, "hello")
        assert self.has(s, "hello")
        path = f"hook{time.time_ns()}"
        nodes = [{"id": "a", "name": "Webhook", "type": "n8n-nodes-base.webhook", "typeVersion": 2, "position": [0, 0], "webhookId": path, "parameters": {"path": path, "responseMode": "lastNode", "options": {}}},
                 {"id": "b", "name": "Code", "type": "n8n-nodes-base.code", "typeVersion": 2, "position": [200, 0], "parameters": {"jsCode": "return [{ json: { answer: 6 * 7 } }];"}}]
        w = s.http("POST", "/rest/workflows", {"name": path, "nodes": nodes, "connections": {"Webhook": {"main": [[{"node": "Code", "type": "main", "index": 0}]]}}, "settings": {}}).json["data"]
        s.http("POST", f"/rest/workflows/{w['id']}/activate", {"versionId": w["versionId"], "name": "", "description": ""})
        time.sleep(2)
        a = s.http("GET", f"/webhook/{path}", timeout=60)
        assert "42" in a.text, json.dumps(a.text)[:300]

    def write(self, s, mark):
        s.http("POST", "/rest/workflows", {"name": mark, "nodes": [], "connections": {}, "settings": {}}, timeout=15)

    def has(self, s, mark):
        return bool(s.http("GET", "/rest/workflows?filter=%7B%22query%22%3A%22" + mark + "%22%7D").json["data"])
