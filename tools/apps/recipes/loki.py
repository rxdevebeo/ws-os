"""Loki: приём и поиск строк, всё в одном процессе."""
import json, time, urllib.parse
from group import App

CONFIG = json.dumps({
    "auth_enabled": False, "analytics": {"reporting_enabled": False},
    "server": {"http_listen_address": "127.0.0.1", "http_listen_port": "${PORT}", "grpc_listen_address": "127.0.0.1", "grpc_listen_port": "${GRPC}"},
    "common": {"path_prefix": "/data/loki", "replication_factor": 1, "instance_addr": "127.0.0.1", "ring": {"instance_addr": "127.0.0.1", "kvstore": {"store": "inmemory"}},
               "storage": {"filesystem": {"chunks_directory": "/data/loki/chunks", "rules_directory": "/data/loki/rules"}}},
    "schema_config": {"configs": [{"from": "2024-01-01", "store": "tsdb", "object_store": "filesystem", "schema": "v13", "index": {"prefix": "index_", "period": "24h"}}]},
    "frontend": {"address": "127.0.0.1"}}).replace('"${PORT}"', "${PORT}").replace('"${GRPC}"', "${GRPC}")


class Recipe(App):
    versions = ("3.7.10", "3.7.11")
    variants = ("l",)
    alone = True
    synced = False  # журнал не синхронизируется на каждую запись
    health = "/ready"

    def build(self, b):
        b.unpack(f"https://github.com/grafana/loki/releases/download/v{b.v}/loki-linux-amd64.zip")
        b.sh("mv $OUT/loki-linux-amd64 $OUT/loki; chmod 755 $OUT/loki")
        (b.out / "loki.yaml").write_text(CONFIG)

    def programs(self, v):
        grpc = str(self.port + 1)
        return {"": dict(command=["/app/loki/loki", "-config.file=/app/loki/loki.yaml", "-config.expand-env=true"], env={"PORT": "{PORT}", "GRPC": grpc}, listen=[grpc], own=True,
                         file_locks=True, memory_mib=512)}

    def main(self, s):
        self.write(s, "main1")
        assert self.has(s, "main1")
        assert "stand" in s.http("GET", "/loki/api/v1/label/app/values").json["data"]
        q = urllib.parse.quote('sum(count_over_time({app="stand"}[5m]))')
        assert s.http("GET", f"/loki/api/v1/query?query={q}").json["status"] == "success"

    def write(self, s, mark):
        s.http("POST", "/loki/api/v1/push", {"streams": [{"stream": {"app": "stand"}, "values": [[str(time.time_ns()), mark]]}]}, timeout=10)

    def has(self, s, mark):
        q = urllib.parse.quote('{app="stand"} |= "%s"' % mark)
        return bool(s.http("GET", f"/loki/api/v1/query_range?query={q}&since=6h&limit=5").json["data"]["result"])
