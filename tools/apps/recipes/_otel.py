"""Сборщик OpenTelemetry перед хранилищем трасс: у входной точки один порт на
программу, поэтому приём OTLP — у отдельной программы со своим портом."""
import hashlib, json, time

COLLECTOR = "0.167.0"
CONFIG = json.dumps({
    "receivers": {"otlp": {"protocols": {"http": {"endpoint": "127.0.0.1:${env:IN_PORT}"}}}},
    # Без очереди: отправитель видит отказ хранилища сам.
    "exporters": {"otlphttp": {"endpoint": "http://127.0.0.1:${env:TO_PORT}", "sending_queue": {"enabled": False}, "retry_on_failure": {"enabled": False}}},
    "service": {"telemetry": {"metrics": {"level": "none"}}, "pipelines": {"traces": {"receivers": ["otlp"], "exporters": ["otlphttp"]}}}})


def collector(b):
    b.unpack(f"https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v{COLLECTOR}/otelcol_{COLLECTOR}_linux_amd64.tar.gz")
    (b.out / "otelcol.yaml").write_text(CONFIG)


def program(name, port, to):
    return dict(command=[f"/app/{name}/otelcol", f"--config=/app/{name}/otelcol.yaml"], env={"IN_PORT": str(port), "TO_PORT": str(to)}, port=port,
                outbound=[f"127.0.0.1:{to}"], memory_mib=256, data=None)


def trace_id(mark):
    return hashlib.md5(mark.encode()).hexdigest()


def send(s, port, mark):
    now = time.time_ns()
    span = {"traceId": trace_id(mark), "spanId": trace_id(mark)[:16], "name": mark, "kind": 2, "startTimeUnixNano": str(now - 1000000), "endTimeUnixNano": str(now)}
    s.http("POST", s.url.rsplit(":", 1)[0] + f":{port}/v1/traces", {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "stand"}}]},
                                                                                     "scopeSpans": [{"spans": [span]}]}]}, timeout=10)
