"""Prometheus: опрос себя, приём OTLP, запросы."""
import time
from group import App

CONF = """const p = process.env.PORT_OF;
await Bun.write("/data/prometheus.yml", JSON.stringify({global: {scrape_interval: "5s"}, scrape_configs: [{job_name: "self", static_configs: [{targets: ["127.0.0.1:" + p]}]}]}));
"""


class Recipe(App):
    versions = ("3.16.0", "3.17.0")
    variants = ("l",)
    alone = True
    synced = False  # журнал TSDB не синхронизируется на каждую запись
    health = "/-/healthy"

    def build(self, b):
        b.unpack(f"https://github.com/prometheus/prometheus/releases/download/v{b.v}/prometheus-{b.v}.linux-amd64.tar.gz", strip=1)
        (b.out / "conf.js").write_text(CONF)

    def programs(self, v):
        return {"conf": dict(job=True, profile="bun", command=["/bin/bun", "/app/prometheus/conf.js"], env={"PORT_OF": str(self.port)}),
                "": dict(command=["/app/prometheus/prometheus", "--config.file=/data/prometheus.yml", "--storage.tsdb.path=/data/tsdb", "--web.listen-address=127.0.0.1:{PORT}",
                                  "--web.enable-otlp-receiver"], outbound=[f"127.0.0.1:{self.port}"], file_locks=True, memory_mib=512)}

    def main(self, s):
        for _ in range(30):
            r = s.http("GET", "/api/v1/query?query=up").json["data"]["result"]
            if r and r[0]["value"][1] == "1":
                break
            time.sleep(1)
        else:
            raise AssertionError("сам себя не опросил")
        s.http("GET", "/api/v1/query_range?query=rate(prometheus_http_requests_total[1m])&step=5&start=%d&end=%d" % (time.time() - 300, time.time()))
        s.http("GET", "/query").find(r"(<html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/v1/otlp/v1/metrics", {"resourceMetrics": [{"scopeMetrics": [{"metrics": [{"name": mark, "gauge": {"dataPoints": [
            {"asDouble": 1, "timeUnixNano": str(time.time_ns())}]}}]}]}]}, timeout=10)

    def has(self, s, mark):
        return bool(s.http("GET", f"/api/v1/query?query=last_over_time({mark}[6h])").json["data"]["result"])
