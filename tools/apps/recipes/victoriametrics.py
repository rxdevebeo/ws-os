"""VictoriaMetrics: приём в текстовом виде, запросы, выгрузка."""
import time
from group import App


class Recipe(App):
    versions = ("1.158.0", "1.159.0")
    variants = ("l",)
    alone = True
    synced = False  # данные в памяти до 5 с, журнала нет
    health = "/health"

    def build(self, b):
        b.unpack(f"https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/v{b.v}/victoria-metrics-linux-amd64-v{b.v}.tar.gz")

    def programs(self, v):
        return {"": dict(profile="cgo", command=["/app/victoriametrics/victoria-metrics-prod", "-httpListenAddr=127.0.0.1:{PORT}", "-storageDataPath=/data/vm", "-retentionPeriod=1y",
                                  "-selfScrapeInterval=5s", "-search.latencyOffset=0s", "-memory.allowedBytes=200MB"], file_locks=True, memory_mib=512)}

    def main(self, s):
        self.write(s, "main1")
        assert self.has(s, "main1")
        assert s.http("GET", "/api/v1/query?query=main1").json["status"] == "success"
        s.http("GET", "/vmui/").find(r"(<html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/v1/import/prometheus", raw=f"{mark} 1\n".encode(), timeout=10)
        s.http("POST", "/internal/force_flush", timeout=10)

    def has(self, s, mark):
        for _ in range(4):  # принятое видно поиску через секунду
            if mark in s.http("GET", f"/api/v1/export?match[]={mark}").text:
                return True
            time.sleep(1)
        return False
