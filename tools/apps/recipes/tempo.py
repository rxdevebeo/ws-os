"""Tempo за сборщиком OpenTelemetry: приём трасс по OTLP, чтение по номеру, поиск."""
import json, time
import _otel
from group import App

CONFIG = json.dumps({
    "stream_over_http_enabled": True, "usage_report": {"reporting_enabled": False},
    "server": {"http_listen_address": "127.0.0.1", "http_listen_port": "${PORT}", "grpc_listen_address": "127.0.0.1", "grpc_listen_port": "${GRPC}"},
    "distributor": {"receivers": {"otlp": {"protocols": {"http": {"endpoint": "127.0.0.1:${OTLP}"}}}}},
    "ingester": {"lifecycler": {"address": "127.0.0.1", "ring": {"kvstore": {"store": "inmemory"}, "replication_factor": 1}}},
    "querier": {"frontend_worker": {"frontend_address": "127.0.0.1:${GRPC}"}},
    "storage": {"trace": {"backend": "local", "wal": {"path": "/data/wal"}, "local": {"path": "/data/blocks"}}}}).replace('"${PORT}"', "${PORT}").replace('"${GRPC}"', "${GRPC}")


class Recipe(App):
    versions = ("2.10.10", "2.10.11")
    variants = ("l",)
    alone = True
    synced = False
    health = "/ready"

    def build(self, b):
        b.unpack(f"https://github.com/grafana/tempo/releases/download/v{b.v}/tempo_{b.v}_linux_amd64.tar.gz")
        _otel.collector(b)
        (b.out / "tempo.yaml").write_text(CONFIG)

    def programs(self, v):
        grpc, otlp = str(self.port + 1), str(self.port + 2)
        return {"": dict(command=["/app/tempo/tempo", "-config.file=/app/tempo/tempo.yaml", "-config.expand-env=true"], env={"PORT": "{PORT}", "GRPC": grpc, "OTLP": otlp},
                         listen=[grpc, otlp], own=True, file_locks=True, memory_mib=512),
                "in": _otel.program("tempo", self.port + 3, otlp)}

    def main(self, s):
        self.write(s, "main1")
        for _ in range(30):
            if self.has(s, "main1"):
                break
            time.sleep(1)
        else:
            raise AssertionError("трассы нет")
        assert "traces" in s.http("GET", "/api/search?limit=5").json

    def write(self, s, mark):
        _otel.send(s, self.port + 3, mark)

    def has(self, s, mark):
        return s.http("GET", "/api/traces/" + _otel.trace_id(mark), ok=None).status == 200
