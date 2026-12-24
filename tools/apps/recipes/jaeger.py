"""Jaeger 2 с хранилищем Badger за сборщиком OpenTelemetry."""
import json, time
import _otel
from group import App

CONFIG = json.dumps({
    "extensions": {"jaeger_storage": {"backends": {"main": {"badger": {"directories": {"keys": "/data/keys", "values": "/data/values"}, "ephemeral": False}}}},
                   "jaeger_query": {"storage": {"traces": "main"}, "http": {"endpoint": "127.0.0.1:${env:PORT}"}, "grpc": {"endpoint": "127.0.0.1:${env:GRPC}"}}},
    "receivers": {"otlp": {"protocols": {"http": {"endpoint": "127.0.0.1:${env:OTLP}"}}}},
    "exporters": {"jaeger_storage_exporter": {"trace_storage": "main"}},
    "service": {"extensions": ["jaeger_storage", "jaeger_query"], "telemetry": {"metrics": {"level": "none"}},
                "pipelines": {"traces": {"receivers": ["otlp"], "exporters": ["jaeger_storage_exporter"]}}}})


class Recipe(App):
    versions = ("2.22.0", "2.23.0")
    variants = ("l",)
    alone = True
    synced = False

    def build(self, b):
        b.unpack(f"https://github.com/jaegertracing/jaeger/releases/download/v{b.v}/jaeger-{b.v}-linux-amd64.tar.gz", strip=1)
        _otel.collector(b)
        (b.out / "jaeger.yaml").write_text(CONFIG)

    def programs(self, v):
        grpc, otlp = str(self.port + 1), str(self.port + 2)
        return {"": dict(command=["/app/jaeger/jaeger", "--config=/app/jaeger/jaeger.yaml"], env={"PORT": "{PORT}", "GRPC": grpc, "OTLP": otlp}, listen=[grpc, otlp],
                         file_locks=True, memory_mib=512),
                "in": _otel.program("jaeger", self.port + 3, otlp)}

    def main(self, s):
        self.write(s, "main1")
        for _ in range(30):
            if self.has(s, "main1"):
                break
            time.sleep(1)
        else:
            raise AssertionError("трассы нет")
        assert "stand" in s.http("GET", "/api/v3/services").json["services"]
        s.http("GET", "/search").find(r"(<html|<!doctype html)")

    def write(self, s, mark):
        _otel.send(s, self.port + 3, mark)

    def has(self, s, mark):
        return s.http("GET", "/api/traces/" + _otel.trace_id(mark), ok=None).status == 200
