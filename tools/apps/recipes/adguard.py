"""AdGuard Home: правила и DNS поверх HTTPS (TLS снимает входная точка).
Обычный DNS — это входящий UDP, его WS-OS программам не отдаёт."""
import base64, struct
from group import App

CONF = """const e = process.env;
const file = "/data/AdGuardHome.yaml";
if (!(await Bun.file(file).exists())) await Bun.write(file, JSON.stringify({
  http: {address: "127.0.0.1:" + e.PORT_OF, session_ttl: "720h", doh: {insecure_enabled: true}},
  users: [{name: "root1", password: Bun.password.hashSync(e.ADMIN_PASSWORD, {algorithm: "bcrypt", cost: 4})}],
  dns: {bind_hosts: ["127.0.0.1"], port: Number(e.DNS_PORT), upstream_dns: ["tcp://10.78.1.20:53"], bootstrap_dns: [], ratelimit: 0},
  tls: {enabled: false, allow_unencrypted_doh: true}, schema_version: 29}));
"""


class Recipe(App):
    versions = ("1.0.2", "1.0.3")
    variants = ("l",)
    alone = True
    health = "/login.html"
    synced = "last"  # файл настроек фиксирует, а его переименование — нет

    def build(self, b):
        b.unpack(f"https://github.com/AdguardTeam/AdGuardHome/releases/download/v{b.v}/AdGuardHome_linux_amd64.tar.gz", strip=2)
        (b.out / "conf.js").write_text(CONF)

    def programs(self, v):
        dns = str(self.port + 1)
        return {"conf": dict(job=True, profile="bun", command=["/bin/bun", "/app/adguard/conf.js"], env={"PORT_OF": str(self.port), "DNS_PORT": dns, "ADMIN_PASSWORD": self.pw}),
                "": dict(command=["/app/adguard/AdGuardHome", "-c", "/data/AdGuardHome.yaml", "-w", "/data", "--no-check-update"], listen=[dns], file_locks=True, memory_mib=384)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"root1:{s.pw}".encode()).decode()

    def ask(self, s, name):
        """Запрос A по DoH; ответ — сырые байты."""
        q = struct.pack(">6H", 0, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
        return s.http("GET", "/dns-query?dns=" + base64.urlsafe_b64encode(q).decode().rstrip("="), headers={"Accept": "application/dns-message"}).body

    def main(self, s):
        assert s.http("GET", "/control/status").json["running"]
        s.http("POST", "/control/filtering/set_rules", {"rules": ["||blocked.test^"]})
        assert s.http("GET", "/control/filtering/check_host?name=blocked.test").json["reason"] == "FilteredBlackList"
        self.write(s, "main1")
        assert self.has(s, "main1")

    def write(self, s, mark):
        s.http("POST", "/control/rewrite/add", {"domain": f"{mark}.stand.test", "answer": "192.0.2.77", "enabled": True}, timeout=10)

    def has(self, s, mark):
        return bytes([192, 0, 2, 77]) in self.ask(s, f"{mark}.stand.test")
