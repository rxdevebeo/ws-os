#!/usr/bin/env python3
"""Генератор нагрузки для сценариев этапа 2 (только стандартная библиотека).

  load.py URL СЦЕНАРИЙ [параметры] [--out FILE.json] [--metrics URL]

Открытый цикл: запрос i отправляется в момент t0 + i/rate независимо от
ответов, задержка считается от запланированного момента, поэтому очередь на
сервере не прячет задержку (coordinated omission). Каждый запрос — новое
соединение (`Connection: close`), с `--keepalive` — из пула соединений.

Сценарии (у всех: --rate запросов/с, --duration с):
  steady     ровная нагрузка
  step       ступени: --rates 2,4,8 по --step с каждая
  burst      фон --rate, всплеск --burst-rate с --burst-at на --burst-len с
  slow       фон и --clients медленных клиентов (заголовки по байту,
             медленное чтение ответа)
  keepalive  фон и --clients простаивающих keep-alive соединений
  degrade    фон, апстрим замедляется по фазам: --delays 0,300,1000 (мс),
             задержку задаёт GET --degrade-url?ms=N
  connflood  фон и --clients соединений без запроса (в QEMU с NAT
             рукопожатие завершает сам QEMU: это не SYN-флуд, а удержание
             соединений до первого байта)

--mix /healthz,/a,/a,/error=503 чередует маршруты. Суффикс задаёт ожидаемый
статус, а повторение маршрута увеличивает его долю в нагрузке.

Итог — по фазам: отправлено, ожидаемых ответов, RPS, p50/p95/p99/max, отказы по
видам; с --metrics — пик кучи ядра, соединений и куча на соединение.
"""

import argparse
import asyncio
import json
import sys
import time
import urllib.parse


class Phase:
    def __init__(self, name, start, end, rate):
        self.name, self.start, self.end, self.rate = name, start, end, rate
        self.sent = 0
        self.lat = []
        self.errors = {}
        self.routes = {}

    def error(self, kind):
        self.errors[kind] = self.errors.get(kind, 0) + 1

    def summary(self):
        dur = self.end - self.start
        lat = sorted(self.lat)

        def pct(p):
            if not lat:
                return None
            return round(lat[min(len(lat) - 1, int(p / 100 * len(lat)))] * 1000, 1)

        failed = sum(self.errors.values())
        result = {
            "phase": self.name,
            "seconds": round(dur, 1),
            "target_rps": self.rate,
            "sent": self.sent,
            "ok": len(lat),
            "rps": round(len(lat) / dur, 1) if dur > 0 else 0,
            "p50_ms": pct(50),
            "p95_ms": pct(95),
            "p99_ms": pct(99),
            "max_ms": round(lat[-1] * 1000, 1) if lat else None,
            "fail_pct": round(100 * failed / self.sent, 1) if self.sent else 0,
            "errors": self.errors,
        }
        if self.routes:
            result["routes"] = {name: route.summary() for name, route in self.routes.items()}
        return result


class Target:
    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        self.host, self.port = u.hostname, u.port or 80
        self.path = (u.path or "/") + (f"?{u.query}" if u.query else "")


async def read_response(reader, keepalive):
    """Статус ответа; тело читается целиком (Content-Length или до EOF)."""
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    length = None
    for line in lines[1:]:
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1])
    if length is not None:
        await reader.readexactly(length)
    elif not keepalive:
        await reader.read()
    return status


async def one_request(t, path, keepalive, pool, timeout):
    conn = pool.pop() if (keepalive and pool) else None
    try:
        if conn is None:
            conn = await asyncio.wait_for(asyncio.open_connection(t.host, t.port), timeout)
        reader, writer = conn
        hdr = "keep-alive" if keepalive else "close"
        writer.write(f"GET {path} HTTP/1.1\r\nHost: {t.host}\r\nConnection: {hdr}\r\n\r\n".encode())
        await writer.drain()
        status = await asyncio.wait_for(read_response(reader, keepalive), timeout)
        if keepalive:
            pool.append(conn)
        else:
            writer.close()
        return status
    except BaseException:
        if conn is not None:
            conn[1].close()
        raise


async def run_load(t, phases, args, stop_at):
    """Отправляет запросы по расписанию фаз; ждёт завершения всех."""
    pool = []
    tasks = set()
    inflight = 0

    async def fire(phase, route, path, expected_status, scheduled):
        nonlocal inflight
        inflight += 1
        failure = None
        try:
            status = await one_request(t, path, args.keepalive, pool, args.timeout)
            accepted = 200 <= status < 300 if expected_status is None else status == expected_status
            if accepted:
                elapsed = time.monotonic() - scheduled
                phase.lat.append(elapsed)
                if route:
                    route.lat.append(elapsed)
            else:
                failure = f"http_{status}"
        except asyncio.TimeoutError:
            failure = "timeout"
        except (ConnectionRefusedError,):
            failure = "refused"
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
            failure = "reset"
        except OSError as e:
            failure = f"os_{e.errno}"
        except ValueError:
            failure = "bad_response"
        finally:
            if failure:
                phase.error(failure)
                if route:
                    route.error(failure)
            inflight -= 1

    t0 = time.monotonic()
    for phase in phases:
        phase.start += t0
        phase.end += t0
        if args.mix:
            for path, _ in args.mix:
                if path not in phase.routes:
                    rate = phase.rate * sum(p == path for p, _ in args.mix) / len(args.mix)
                    phase.routes[path] = Phase(path, phase.start, phase.end, rate)
    for phase in phases:
        if phase.rate <= 0:
            continue
        i = 0
        while True:
            at = phase.start + i / phase.rate
            if at >= phase.end:
                break
            delay = at - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            path, status = args.mix[i % len(args.mix)] if args.mix else (t.path, None)
            route = phase.routes.get(path)
            i += 1
            phase.sent += 1
            if route:
                route.sent += 1
            if inflight >= args.max_inflight:
                phase.error("client_overload")
                if route:
                    route.error("client_overload")
                continue
            task = asyncio.create_task(fire(phase, route, path, status, at))
            tasks.add(task)
            task.add_done_callback(tasks.discard)
    if tasks:
        await asyncio.wait(tasks, timeout=args.timeout + 5)
    stop_at.set()
    for _, w in pool:
        w.close()


async def sample_metrics(url, stop, samples):
    """Раз в секунду: heap_used, conn_active, conn_queued из /metrics ядра."""
    t = Target(url)
    while not stop.is_set():
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(t.host, t.port), 2)
            w.write(f"GET {t.path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
            data = await asyncio.wait_for(r.read(), 3)
            w.close()
            body = data.split(b"\r\n\r\n", 1)[-1].decode()
            m = {}
            for line in body.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    m[parts[0]] = int(parts[1])
            m["t"] = round(time.monotonic(), 1)
            samples.append(m)
        except (OSError, asyncio.TimeoutError):
            pass
        try:
            await asyncio.wait_for(stop.wait(), 1)
        except asyncio.TimeoutError:
            pass


async def slow_client(t, stop, kind, counts):
    """Медленный клиент: заголовки по байту раз в секунду или медленное чтение."""
    while not stop.is_set():
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(t.host, t.port), 5)
        except (OSError, asyncio.TimeoutError):
            counts["connect_failed"] = counts.get("connect_failed", 0) + 1
            await asyncio.sleep(1)
            continue
        counts["opened"] = counts.get("opened", 0) + 1
        try:
            if kind == "headers":
                req = f"GET {t.path} HTTP/1.1\r\nHost: x\r\nX-Slow: {'a' * 64}\r\n\r\n".encode()
                for b in req:
                    if stop.is_set():
                        break
                    w.write(bytes([b]))
                    await w.drain()
                    await asyncio.sleep(1)
            elif kind == "reader":
                w.write(f"GET {t.path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                await w.drain()
                while not stop.is_set():
                    if not await r.read(16):
                        break
                    await asyncio.sleep(1)
            else:  # idle: соединение без запроса или keep-alive после ответа
                if kind == "keepalive":
                    w.write(f"GET {t.path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                    await w.drain()
                    await read_response(r, True)
                while not stop.is_set():
                    if await asyncio.wait_for(r.read(1), 3600) == b"":
                        break
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError):
            pass
        counts["closed_by_server"] = counts.get("closed_by_server", 0) + 1
        w.close()


async def set_degrade(url, ms):
    t = Target(f"{url}?ms={ms}")
    r, w = await asyncio.open_connection(t.host, t.port)
    w.write(f"GET {t.path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    await r.read()
    w.close()


async def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url")
    ap.add_argument("scenario", choices=["steady", "step", "burst", "slow", "keepalive", "degrade", "connflood"])
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--duration", type=float, default=20)
    ap.add_argument("--rates", default="2,4,8")
    ap.add_argument("--step", type=float, default=10)
    ap.add_argument("--burst-rate", type=float, default=50)
    ap.add_argument("--burst-at", type=float, default=5)
    ap.add_argument("--burst-len", type=float, default=2)
    ap.add_argument("--clients", type=int, default=8)
    ap.add_argument("--delays", default="0,300,1000")
    ap.add_argument("--degrade-url")
    ap.add_argument("--keepalive", action="store_true")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--max-inflight", type=int, default=500)
    ap.add_argument("--metrics")
    ap.add_argument("--conn-metric", help="счётчик соединений цели в /metrics (conn_active у сервера ядра)")
    ap.add_argument("--out")
    ap.add_argument("--label", default="")
    ap.add_argument("--mix", help="comma-separated request targets, optionally followed by =STATUS")
    args = ap.parse_args()
    if args.mix is not None:
        mix = []
        for entry in args.mix.split(","):
            path, sep, value = entry.rpartition("=")
            has_status = bool(sep and len(value) == 3 and value.isascii() and value.isdecimal())
            path, status = (path, int(value)) if has_status else (entry, None)
            if not path.startswith("/") or not all(33 <= ord(ch) <= 126 for ch in path):
                ap.error("--mix requires paths beginning with '/' without spaces")
            if status is not None and not 100 <= status <= 599:
                ap.error("--mix status must be in 100..599")
            mix.append((path, status))
        args.mix = mix
    t = Target(args.url)

    d = args.duration
    if args.scenario == "step":
        rates = [float(x) for x in args.rates.split(",")]
        phases = [Phase(f"{r:g}/s", i * args.step, (i + 1) * args.step, r) for i, r in enumerate(rates)]
    elif args.scenario == "burst":
        a, b = args.burst_at, args.burst_at + args.burst_len
        phases = [
            Phase("before", 0, a, args.rate),
            Phase(f"burst {args.burst_rate:g}/s", a, b, args.burst_rate),
            Phase("after", b, d, args.rate),
        ]
    elif args.scenario == "degrade":
        delays = [int(x) for x in args.delays.split(",")]
        n = len(delays)
        phases = [Phase(f"upstream +{ms} ms", i * d / n, (i + 1) * d / n, args.rate) for i, ms in enumerate(delays)]
    else:
        phases = [Phase(args.scenario, 0, d, args.rate)]

    stop = asyncio.Event()
    samples = []
    bg = []
    if args.metrics:
        bg.append(asyncio.create_task(sample_metrics(args.metrics, stop, samples)))
    slow_counts = {}
    kind = {"slow": None, "keepalive": "keepalive", "connflood": "idle"}.get(args.scenario, "none")
    if args.scenario in ("slow", "keepalive", "connflood"):
        for i in range(args.clients):
            k = kind or ("headers" if i % 2 == 0 else "reader")
            bg.append(asyncio.create_task(slow_client(t, stop, k, slow_counts)))
        await asyncio.sleep(2)  # медленные клиенты успевают занять места
    if args.scenario == "degrade":
        if not args.degrade_url:
            sys.exit("degrade: нужен --degrade-url")

        # Начала фаз — до того, как run_load сделает их абсолютными.
        starts = [p.start for p in phases]

        async def switch():
            t0 = time.monotonic()
            for start, ms in zip(starts, [int(x) for x in args.delays.split(",")]):
                await asyncio.sleep(max(0, t0 + start - time.monotonic()))
                await set_degrade(args.degrade_url, ms)

        bg.append(asyncio.create_task(switch()))

    await run_load(t, phases, args, stop)
    stop.set()
    if args.scenario == "degrade":
        # Здесь, а не в фоновой задаче: фоновые задачи ниже отменяются.
        await set_degrade(args.degrade_url, 0)
    # Фоновые клиенты могут ждать в чтении: отменить, а не ждать. Выборка
    # метрик (первая задача) сама заканчивается по stop.
    for task in bg[1 if args.metrics else 0:]:
        task.cancel()
    await asyncio.gather(*bg, return_exceptions=True)

    # Простой ЦП ядра по фазам (выборки /metrics раз в секунду).
    for p, summ in zip(phases, (p.summary() for p in phases)):
        idle = [x["cpu_idle_pct"] for x in samples if "cpu_idle_pct" in x and p.start <= x["t"] < p.end]
        p.idle = round(sum(idle) / len(idle)) if idle else None
    result = {
        "label": args.label,
        "url": args.url,
        "scenario": args.scenario,
        "keepalive": args.keepalive,
        "phases": [{**p.summary(), "cpu_idle_pct": p.idle} for p in phases],
    }
    if args.mix:
        result["mix"] = args.mix
    if slow_counts:
        result["slow_clients"] = {"clients": args.clients, **slow_counts}
    if samples:
        heap = [s.get("heap_used", 0) for s in samples]
        base = heap[0]
        idle = [s["cpu_idle_pct"] for s in samples if "cpu_idle_pct" in s]
        result["kernel"] = {
            "heap_kib_start": base // 1024,
            "heap_kib_max": max(heap) // 1024,
            "cpu_idle_pct_min": min(idle) if idle else None,
            "cpu_idle_pct_avg": round(sum(idle) / len(idle)) if idle else None,
            "samples": len(samples),
        }
        if args.conn_metric:
            conns = [s.get(args.conn_metric, 0) for s in samples]
            per_conn = [(h - base) / c for h, c in zip(heap, conns) if c > 0]
            result["kernel"]["conn_max"] = max(conns)
            result["kernel"]["heap_per_conn_kib"] = round(max(per_conn) / 1024, 1) if per_conn else None
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
    for p in result["phases"]:
        err = ", ".join(f"{k} {v}" for k, v in sorted(p["errors"].items())) or "—"
        print(
            f"{args.label or args.scenario:24} {p['phase']:18} sent {p['sent']:5} ok {p['ok']:5} "
            f"rps {p['rps']:6} p50 {p['p50_ms']} p95 {p['p95_ms']} p99 {p['p99_ms']} max {p['max_ms']} ms; "
            f"отказы {p['fail_pct']}% ({err})" + (f"; простой ЦП {p['cpu_idle_pct']}%" if p["cpu_idle_pct"] is not None else "")
        )
    if "kernel" in result:
        k = result["kernel"]
        line = f"{'':24} ядро: куча {k['heap_kib_start']}..{k['heap_kib_max']} КиБ, простой ЦП ср. {k['cpu_idle_pct_avg']}% мин. {k['cpu_idle_pct_min']}%"
        if "conn_max" in k:
            line += f", соединений до {k['conn_max']}, на соединение {k['heap_per_conn_kib']} КиБ"
        print(line)
    if slow_counts:
        print(f"{'':24} медленные клиенты: {result['slow_clients']}")


if __name__ == "__main__":
    asyncio.run(main())
