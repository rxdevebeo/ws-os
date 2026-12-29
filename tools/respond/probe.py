#!/usr/bin/env python3
"""Пробник отзывчивости (tools/hetzner-respond.sh), идёт на генераторе.

probe.py СИСТЕМА АДРЕС СЕКУНД ИТОГ.jsonl [СЛУЧАЙ...]

Каждый случай: нарушители получают работу, и одновременно измеряются пять
направлений у соседа: короткий запрос, транзакция в /db, fsync в /data,
загрузка 1 МиБ одним соединением, вход по SSH с командой. Время транзакции и
fsync измеряет сама программа.
"""
import http.client
import json
import subprocess
import sys
import threading
import time

# Имя: (вычисления и вызовы — сколько нарушителей; диск — что делает h1; трафик — соединений к каждому).
CASES = {
    "idle": ({}, 0, 0),
    "cpu1": ({"cpu": 1}, 0, 0),
    "cpu3": ({"cpu": 3}, 0, 0),
    "cpu6": ({"cpu": 6}, 0, 0),
    "sys1": ({"sys": 1}, 0, 0),
    "sys6": ({"sys": 6}, 0, 0),
    "loop1": ({"loop": 1}, 0, 0),
    "loop6": ({"loop": 6}, 0, 0),
    "meta1": ({"meta": 1}, 0, 0),
    "meta6": ({"meta": 6}, 0, 0),
    "net1": ({}, 1, 100),
    "net3": ({}, 3, 50),
    # Файл 1 МиБ на четырёх соединениях: скорость без толпы.
    "few": ({}, 1, 4),
    "rfiles": ({"rfiles": 1}, 0, 0),
    "rdb": ({"rdb": 1}, 0, 0),
    "wfiles": ({"wfiles": 1}, 0, 0),
    "wsync": ({"wsync": 1}, 0, 0),
    "hash1": ({"hash": 1}, 0, 0),
    "wdb": ({"wdb": 1}, 0, 0),
    # h2 и h3 завершаются сразу, как поднимутся: перезапуски по кругу.
    "exit2": ({"exit": (2, 3)}, 0, 0),
    "all": ({"rfiles": 1, "cpu": (2, 4), "sys": (5, 6)}, 1, 50),
}


def get(host, port, path, timeout=30):
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def count(host, port):
    """Работа нарушителя; после падений он поднимается не сразу."""
    for _ in range(3):
        try:
            return get(host, port, "/count", 5)[1].decode().strip()
        except Exception:  # noqa: BLE001
            time.sleep(1)
    return "нет ответа"


def loop(host, port, path, gap, until, own, out):
    """Запросы подряд с паузой; own — время из тела ответа."""
    times, bad, c = [], {}, None
    while time.monotonic() < until:
        t = time.monotonic()
        try:
            if c is None:
                c = http.client.HTTPConnection(host, port, timeout=20)
            c.request("GET", path)
            r = c.getresponse()
            body = r.read()
            if r.status != 200:
                raise RuntimeError(r.status)
            times.append(float(body) if own else (time.monotonic() - t) * 1000)
        except Exception as e:  # noqa: BLE001 — любой сбой — отказ соседу
            name = f"{type(e).__name__} {e}"[:60]
            bad[name] = bad.get(name, 0) + 1
            if c is not None:
                c.close()
            c = None
            time.sleep(0.05)
        time.sleep(gap)
    out.append((times, bad))


def shell(host, user, command, until, out):
    times, bad = [], {}
    ssh = ["ssh", "-F", "/dev/null", "-i", "/root/key", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
           "-o", "ConnectTimeout=20", f"{user}@{host}", command]
    while time.monotonic() < until:
        t = time.monotonic()
        try:
            r = subprocess.run(ssh, stdin=subprocess.DEVNULL, capture_output=True, timeout=40)
            if r.returncode == 0 and r.stdout:
                times.append((time.monotonic() - t) * 1000)
            else:
                name = (r.stderr.decode(errors="replace").strip() or f"rc {r.returncode}")[:80]
                bad[name] = bad.get(name, 0) + 1
        except subprocess.TimeoutExpired:
            bad["timeout"] = bad.get("timeout", 0) + 1
        time.sleep(max(0.0, 0.7 - (time.monotonic() - t)))
    out.append((times, bad))


def exits(host, ports, until, out):
    """Завершает программы, как только они отвечают; считает завершения."""
    while time.monotonic() < until:
        for port in ports:
            try:
                get(host, port, "/exit", 2)
            except http.client.RemoteDisconnected:
                out.append(port)
            except Exception:  # noqa: BLE001 — ещё не поднялась
                pass
        time.sleep(0.2)


def received():
    """Счётчики TCP генератора: пришло не по порядку и пришло повторно (повтор был лишним)."""
    with open("/proc/net/netstat") as f:
        lines = f.read().splitlines()
    names, values = next((a.split(), b.split()) for a, b in zip(lines, lines[1:]) if a.startswith("TcpExt:") and "TCPOFOQueue" in a)
    all_ = dict(zip(names, values))
    return {k: int(all_[k]) for k in ("TCPOFOQueue", "TCPDSACKOldSent")}


def summary(times, bad):
    times.sort()
    at = lambda p: round(times[min(len(times) - 1, int(len(times) * p))], 2) if times else None
    return {"n": len(times), "p50": at(0.5), "p99": at(0.99), "max": at(1), "bad": bad}


def main():
    system, host, seconds, path = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    user, command = ("wsos", "ps") if system.startswith("wsos") else ("root", "ps -e")
    for case in sys.argv[5:] or CASES:
        work, net, conns = CASES[case]
        for h in range(1, 7):
            count(host, 3000 + h)
        ended = []
        for what, who in work.items():
            hogs = range(*((1, who + 1) if isinstance(who, int) else (who[0], who[1] + 1)))
            if what == "exit":
                args = (host, [3000 + h for h in hogs], time.monotonic() + seconds + 2, ended)
                threading.Thread(target=exits, args=args).start()
                continue
            for h in hogs:
                get(host, 3000 + h, f"/do?what={what}&s={seconds + 4}")
        before = received()
        loads = [subprocess.Popen(["wrk", "-t2", f"-c{conns}", f"-d{seconds + 3}s", "--timeout", "30s",
                                   f"http://{host}:{3000 + h}/blob"], stdout=subprocess.PIPE, text=True)
                 for h in range(1, net + 1)]
        time.sleep(2)
        until = time.monotonic() + seconds
        jobs = {
            "http": (loop, host, 3000, "/", 0.01, until, False),
            "tx": (loop, host, 3007, "/tx", 0.02, until, True),
            "put": (loop, host, 3007, "/put", 0.05, until, True),
            "blob": (loop, host, 3000, "/blob", 0.2, until, False),
            "ssh": (shell, host, user, command, until),
        }
        outs, threads = {k: [] for k in jobs}, []
        for name, (f, *args) in jobs.items():
            threads.append(threading.Thread(target=f, args=(*args, outs[name])))
            threads[-1].start()
        for t in threads:
            t.join()
        row = {"system": system, "case": case, **{k: summary(*v[0]) for k, v in outs.items()}}
        row["traffic"] = [next((x.split()[1] for x in p.communicate()[0].splitlines() if x.startswith("Transfer/sec")), "?")
                          for p in loads]
        time.sleep(3)
        row["received"] = {k: v - before[k] for k, v in received().items()}
        row["exits"] = len(ended)
        row["hogs"] = [count(host, 3000 + h) for h in range(1, 7)]
        with open(path, "a") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        brief = "; ".join(f"{k} {row[k]['p50']}/{row[k]['p99']}/{row[k]['max']}{' ОТКАЗЫ ' + str(row[k]['bad']) if row[k]['bad'] else ''}" for k in jobs)
        print(f"{system} {case}: {brief}; {row['traffic']}{' ' + str(row['received']) if net else ''} {row['hogs'][0]}{' завершений ' + str(len(ended)) if ended else ''}", flush=True)
    print("check:", get(host, 3007, "/check", 120)[1].decode().strip(), flush=True)


main()
