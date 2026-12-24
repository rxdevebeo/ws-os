"""Infisical: проекты и секреты через API. Драйверы баз (Oracle, FreeTDS), HSM, git и OpenSSL
из образа не берутся: ими пользуются только сканер и отдельные подключения."""
import hashlib
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("0.167.30", "0.167.31")
    services = ("pg", "valkey")
    variants = ("p",)
    public = True
    entry = "dist/main.mjs"
    binary = "/app/infisical/_node"
    memory = 2048
    health = "/api/status"
    usual = r"/etc/odbcinst\.ini refused|connect EACCES 127\.0\.0\.1:587"  # драйвер SAP и проверка почты, которой нет

    def build(self, b):
        b.sh("i=infisical/infisical:v$V; docker image inspect $i >/dev/null 2>&1 || docker pull -q $i; c=$(docker create $i); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/backend/. $OUT/; docker cp -q $c:/usr/local/bin/node $OUT/_node; "
             "mkdir $OUT/_lib; docker run --rm --entrypoint sh $i -c 'cd /usr/lib/x86_64-linux-gnu && tar -chf - libstdc++.so.6 libgcc_s.so.1 libatomic.so.1 libodbc.so.2 libodbcinst.so.2 libltdl.so.7' | tar -C $OUT/_lib -xf -; find $OUT -name '*.map' -type f -delete")
        self.launcher(b)

    def programs(self, v):
        t = self.target
        key = hashlib.sha256(self.pw.encode()).hexdigest()
        env = {"SITE_URL": self.site, "HOST": "127.0.0.1", "PORT": "{PORT}", "ENCRYPTION_KEY": key[:32], "AUTH_SECRET": key, "DB_CONNECTION_URI": f"postgres://infisical:{self.pw}@{t.host}:5432/infisical",
               "REDIS_URL": f"redis://:{self.pw}@{t.host}:{t.port('valkey')}/{self.db}", "STANDALONE_BUILD": "true", "STANDALONE_MODE": "true", "HTTPS_ENABLED": "false", "TELEMETRY_ENABLED": "false",
               "LD_LIBRARY_PATH": "/app/infisical/_lib"}
        if t.public:
            env |= {"DB_CONNECTION_URI": env["DB_CONNECTION_URI"] + "?sslmode=verify-full", "NODE_EXTRA_CA_CERTS": "/etc/stand-ca.pem", "REDIS_URL": env["REDIS_URL"].replace("redis:", "rediss:")}
        return {"": self.run(env)}

    def setup(self, s):
        if "token" not in s.memo:
            a = s.http("POST", "/api/v1/admin/bootstrap", {"email": "root@example.com", "password": s.admin, "organization": "Stand"}, timeout=60).json
            s.memo["token"] = a["identity"]["credentials"]["token"]
        s.http.headers["Authorization"] = "Bearer " + s.memo["token"]
        if "project" not in s.memo:
            a = s.http("POST", "/api/v2/workspace", {"projectName": "Stand"}, timeout=60).json
            s.memo["project"] = (a.get("project") or a["workspace"])["id"]

    def main(self, s):
        self.write(s, "MAIN1")
        assert self.has(s, "MAIN1")
        s.http("GET", "/").find("(<html|<!doctype html|<!DOCTYPE html)")

    def write(self, s, mark):
        s.http("POST", f"/api/v3/secrets/raw/{mark}", {"workspaceId": s.memo["project"], "environment": "dev", "secretPath": "/", "secretValue": "v-" + mark}, timeout=15, ok=(200, 201, 400))

    def has(self, s, mark):
        a = s.http("GET", f"/api/v3/secrets/raw/{mark}?workspaceId={s.memo['project']}&environment=dev&secretPath=/", ok=(200, 404))
        return a.status == 200 and a.json["secret"]["secretValue"] == "v-" + mark
