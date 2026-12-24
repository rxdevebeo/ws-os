"""Syncthing: папки и файлы через его API; обмен — только по TCP."""
from group import App

# Проверка имени хоста и порты обмена задаются до старта: через API их меняют
# уже после печати, а новый порт программа тогда не откроет.
CONF = """const fs = require("node:fs");
if (!fs.existsSync("/data/st/config.xml")) {
  fs.mkdirSync("/data/st", {recursive: true});
  fs.writeFileSync("/data/st/config.xml", `<configuration version="37"><gui enabled="true" tls="false"><address>127.0.0.1:${process.env.PORT_OF}</address><insecureSkipHostcheck>true</insecureSkipHostcheck></gui>
<options><listenAddress></listenAddress><globalAnnounceEnabled>false</globalAnnounceEnabled><localAnnounceEnabled>false</localAnnounceEnabled><relaysEnabled>false</relaysEnabled>
<natEnabled>false</natEnabled><crashReportingEnabled>false</crashReportingEnabled><urAccepted>-1</urAccepted><setLowPriority>false</setLowPriority></options></configuration>`);
}
"""


class Recipe(App):
    versions = ("2.1.7", "2.2.0")
    variants = ("l",)
    alone = True
    health = "/rest/noauth/health"

    def build(self, b):
        b.unpack(f"https://github.com/syncthing/syncthing/releases/download/v{b.v}/syncthing-linux-amd64-v{b.v}.tar.gz", strip=1)
        (b.out / "conf.js").write_text(CONF)

    def programs(self, v):
        # STMONITORED: наблюдающий процесс запустил бы второй, а это дело WS-OS.
        return {"conf": dict(job=True, profile="bun", command=["/bin/bun", "/app/syncthing/conf.js"], env={"PORT_OF": str(self.port)}),
                "": dict(profile="cgo", command=["/app/syncthing/syncthing", "serve", "--home=/data/st", "--gui-address=http://127.0.0.1:{PORT}", f"--gui-apikey={self.pw}", "--no-browser",
                                  "--no-restart", "--no-upgrade", "--no-port-probing"], env={"STMONITORED": "yes"}, file_locks=True, memory_mib=384)}

    def setup(self, s):
        s.http.headers["X-API-Key"] = s.pw

    def main(self, s):
        assert s.http("GET", "/rest/system/status").json["myID"]
        self.write(s, "main1")
        assert s.http("GET", "/rest/db/status?folder=main1").json["state"]

    def write(self, s, mark):
        s.http("POST", "/rest/config/folders", {"id": mark, "label": mark, "path": f"/data/f/{mark}", "fsWatcherEnabled": False}, timeout=10)

    def has(self, s, mark):
        return s.http("GET", f"/rest/config/folders/{mark}", ok=None).status == 200
