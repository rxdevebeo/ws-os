"""OpenBao: хранилище секретов; вскрывается само ключом из окружения."""
import base64, hashlib, time
from group import App

CONF = """const e = process.env;
await require("node:fs/promises").mkdir("/data/raft", {recursive: true});
const storage = e.PG ? {postgresql: {connection_url: e.PG}} : {raft: {path: "/data/raft", node_id: "n1"}};
await Bun.write("/data/bao.json", JSON.stringify({storage, listener: {tcp: {address: "127.0.0.1:" + e.PORT_OF, cluster_address: "127.0.0.1:" + e.CLUSTER, tls_disable: true}},
  seal: {static: {current_key_id: "1", current_key: "env://UNSEAL_KEY"}}, api_addr: "http://127.0.0.1:" + e.PORT_OF, cluster_addr: "https://127.0.0.1:" + e.CLUSTER, disable_clustering: !!e.PG, ui: true}));
"""


class Recipe(App):
    versions = ("2.7.3", "2.7.4")
    services = ("pg",)
    public = True
    alone = True
    health = "/v1/sys/health?uninitcode=200&sealedcode=503"

    def build(self, b):
        b.unpack(f"https://github.com/openbao/openbao/releases/download/v{b.v}/openbao_{b.v}_linux_amd64.tar.gz")
        (b.out / "conf.js").write_text(CONF)

    def programs(self, v):
        t = self.target
        cluster = str(self.port + 1)
        env = {"PORT_OF": str(self.port), "CLUSTER": cluster}
        if v == "p":
            tls = "verify-full&sslrootcert=/etc/stand-ca.pem" if t.public else "disable"
            env["PG"] = f"postgres://openbao:{self.pw}@{t.host}:5432/openbao?sslmode={tls}"
        key = base64.b64encode(hashlib.sha256(self.pw.encode()).digest()).decode()
        return {"conf": dict(job=True, profile="bun", command=["/bin/bun", "/app/openbao/conf.js"], env=env),
                "": dict(command=["/app/openbao/bao", "server", "-config=/data/bao.json"], env={"UNSEAL_KEY": key}, **({"listen": [cluster]} if v == "l" else {}), file_locks=True, memory_mib=384)}

    def setup(self, s):
        if "token" not in s.memo:
            s.memo["token"] = s.http("POST", "/v1/sys/init", {"recovery_shares": 1, "recovery_threshold": 1}).json["root_token"]
        s.http.headers["X-Vault-Token"] = s.memo["token"]
        for _ in range(30):
            if s.http("GET", "/v1/sys/health", ok=None).status == 200:
                break
            time.sleep(1)
        s.http("POST", "/v1/sys/mounts/kv", {"type": "kv", "options": {"version": "2"}}, ok=(200, 204, 400))
        # Хранилище с версиями после подключения недолго перестраивается: 400.
        for _ in range(30):
            if s.http("GET", "/v1/kv/config", ok=None).status == 200:
                break
            time.sleep(1)

    def main(self, s):
        s.http("POST", "/v1/sys/mounts/transit", {"type": "transit"}, ok=(200, 204, 400))
        s.http("POST", "/v1/transit/keys/k1", {})
        c = s.http("POST", "/v1/transit/encrypt/k1", {"plaintext": "aGVsbG8="}).json["data"]["ciphertext"]
        assert s.http("POST", "/v1/transit/decrypt/k1", {"ciphertext": c}).json["data"]["plaintext"] == "aGVsbG8="
        # Запечатано от чужих: без ключа доступа секрет не прочесть.
        self.write(s, "main1")
        assert s.http("GET", "/v1/kv/data/main1", headers={"X-Vault-Token": "wrong"}, ok=None).status == 403

    def write(self, s, mark):
        s.http("POST", f"/v1/kv/data/{mark}", {"data": {"v": mark}}, timeout=10)

    def has(self, s, mark):
        a = s.http("GET", f"/v1/kv/data/{mark}", ok=(200, 404))
        return a.status == 200 and a.json["data"]["data"]["v"] == mark
