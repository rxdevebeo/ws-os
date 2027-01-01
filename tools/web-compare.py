#!/usr/bin/env python3
"""Сравнение веб-серверов на одной и той же работе; запускается на
клиенте стенда tools/aws-compare.sh.

    web-compare.py КРУГОВ СЕКУНД АДРЕС_WSOS АДРЕС_NGINX [АДРЕС_WSOS_B]

WSOS_B — второй образ WS-OS (другой параметр сборки) в том же круге. Цель с
цифрой 6 в имени (`wsos6.test`) — тот же сервер по IPv6.
Цели чередуются внутри круга, порядок в чётных кругах обратный. Нагрузка —
h2load (HTTP/1.1 и HTTP/2, два потока); новое соединение на запрос — два
процесса ab. Печатает строки JSON: сырой замер на строку, в конце — таблицу
медиан. Простой клиента (`client_idle`) ниже ~10% значит, что мерили клиента,
а не сервер. `cpu` у nginx — занятость обоих ядер, %; у WS-OS — только CPU 0
(приращение `bsp_busy_us` к `bsp_observed_us`; активный опрос сети ядро
считает простоем) и код программ на втором ядре. Замер, в котором генератор
нагрузки упал или не дал итогов, помечен `failed` и в медиану не входит; нет
данных — прочерк, а не ноль."""
import json, os, re, statistics, subprocess, sys, time, urllib.request

rounds, secs = int(sys.argv[1]), int(sys.argv[2])
addr = {"wsos": sys.argv[3], "nginx": sys.argv[4]}
if len(sys.argv) > 5:
    addr["wsosb"] = sys.argv[5]
# (имя, TLS, путь, вид, параметры[, по IPv6])
H1, H2 = ["--h1"], []
# Окна приёма Chrome: 6 МиБ на поток и 15 МиБ на соединение (у h2load — по
# степени двойки: 2^22 и 2^24). С окном h2load по умолчанию (1 ГиБ) сервер
# не ждал бы клиента никогда.
H2_WINDOW = ["-w22", "-W24"]
# Тело загрузки; приложение (POST /echo) читает его целиком и считает SHA-256.
UPLOAD = "/tmp/up.bin"
SCEN = [
    ("прокси в Bun, HTTPS HTTP/1.1, c1", True, "/", "h2load", H1 + ["-t1", "-c1"]),
    ("прокси в Bun, HTTPS HTTP/1.1, c16", True, "/", "h2load", H1 + ["-t2", "-c16"]),
    ("прокси в Bun, HTTPS HTTP/1.1, c64", True, "/", "h2load", H1 + ["-t2", "-c64"]),
    ("прокси в Bun, HTTPS HTTP/2, c8 m4", True, "/", "h2load", H2 + ["-t2", "-c8", "-m4"]),
    ("прокси в Bun, HTTP, c16", False, "/", "h2load", H1 + ["-t2", "-c16"]),
    ("прокси в Bun, HTTP, c64", False, "/", "h2load", H1 + ["-t2", "-c64"]),
    ("прокси в Bun, HTTP, новое соединение, c16", False, "/", "ab", []),
    ("статика 1 КиБ, HTTPS, c16", True, "/asset/1", "h2load", H1 + ["-t2", "-c16"]),
    ("статика 1 КиБ, HTTP, c16", False, "/asset/1", "h2load", H1 + ["-t2", "-c16"]),
    ("статика 64 КиБ, HTTPS, c16", True, "/asset/64", "h2load", H1 + ["-t2", "-c16"]),
    ("статика 512 КиБ, HTTPS, c4", True, "/asset/512", "h2load", H1 + ["-t2", "-c4"]),
    ("статика 1 МиБ, HTTPS, c4", True, "/asset/1024", "h2load", H1 + ["-t2", "-c4"]),
    ("статика 1 МиБ, HTTP, c4", False, "/asset/1024", "h2load", H1 + ["-t2", "-c4"]),
    ("статика 1 МиБ, HTTP, c1", False, "/asset/1024", "h2load", H1 + ["-t1", "-c1"]),
    # Браузеры: HTTP/2, несколько потоков в соединении.
    ("статика 1 КиБ, HTTPS HTTP/2, c8 m4", True, "/asset/1", "h2load", H2 + ["-t2", "-c8", "-m4"]),
    ("статика 64 КиБ, HTTPS HTTP/2, c8 m4", True, "/asset/64", "h2load", H2 + ["-t2", "-c8", "-m4", *H2_WINDOW]),
    ("статика 512 КиБ, HTTPS HTTP/2, c4 m1", True, "/asset/512", "h2load", H2 + ["-t2", "-c4", "-m1", *H2_WINDOW]),
    ("загрузка 1 МиБ, HTTPS HTTP/2, c4 m1", True, "/echo", "h2load", H2 + ["-t2", "-c4", "-m1", f"-d{UPLOAD}"]),
    ("задержка при 10 000/с, прокси, HTTPS, c16", True, "/", "latency", H1 + ["-t2", "-c16", "--rps=625"]),
    ("IPv6: прокси в Bun, HTTPS HTTP/1.1, c16", True, "/", "h2load", H1 + ["-t2", "-c16"], True),
    ("IPv6: прокси в Bun, HTTP, c16", False, "/", "h2load", H1 + ["-t2", "-c16"], True),
    ("IPv6: статика 1 КиБ, HTTP, c16", False, "/asset/1", "h2load", H1 + ["-t2", "-c16"], True),
    ("IPv6: статика 64 КиБ, HTTPS, c16", True, "/asset/64", "h2load", H1 + ["-t2", "-c16"], True),
    ("IPv6: статика 512 КиБ, HTTPS, c4", True, "/asset/512", "h2load", H1 + ["-t2", "-c4"], True),
    ("загрузка 1 МиБ, HTTP, c4", False, "/echo", "h2load", H1 + ["-t2", "-c4", f"-d{UPLOAD}"]),
    ("загрузка 1 МиБ, HTTPS, c4", True, "/echo", "h2load", H1 + ["-t2", "-c4", f"-d{UPLOAD}"]),
    ("IPv6: загрузка 1 МиБ, HTTP, c4", False, "/echo", "h2load", H1 + ["-t2", "-c4", f"-d{UPLOAD}"], True),
]
# SCEN — выражение: только сценарии с подходящими именами.
SCEN = [s for s in SCEN if re.search(os.environ.get("SCEN", ""), s[0])]


def stat(text):
    v = [int(x) for x in text.split("\n", 1)[0].split()[1:9]]
    return sum(v), v[3] + v[4], v[7]


def get(url):
    return urllib.request.urlopen(url, timeout=5).read().decode()


def server(kind):
    if kind == "nginx":
        return stat(get(f"http://{addr[kind]}:8081/"))
    return {k: int(v) for k, v in re.findall(r"^(\w+) (\d+)$", get(f"http://{addr[kind]}:8080/metrics"), re.M)}


def number(text, pattern):
    m = re.search(pattern, text)
    return float(m.group(1)) if m else 0.0


def load(tool, opts, url, log):
    """(запросов/с, МБ/с, отказов, вывод); скорость None — замер не состоялся."""
    if tool == "ab":
        ps = [subprocess.Popen(["ab", "-q", "-r", "-c", "8", "-t", str(secs), "-n", "10000000", url],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for _ in range(2)]
        outs = [p.communicate()[0] for p in ps]
        total = r"Requests per second:\s+([\d.]+)"
        for p, o in zip(ps, outs):
            if p.returncode or not re.search(total, o):
                return None, None, 0, f"ab: код {p.returncode}\n{o}"
        rps = sum(number(o, total) for o in outs)
        # «Failed» у ab считает и разную длину тела (номер ответа растёт).
        bad = sum(number(o, r"Non-2xx responses:\s+(\d+)") + number(o, r"\(Connect: (\d+)") +
                  number(o, r"Receive: (\d+)") + number(o, r"Exceptions: (\d+)") + o.count("SSL handshake failed") for o in outs)
        return rps, 0.0, bad, outs[0]
    cmd = ["h2load", *opts, "-D", str(secs), "--warm-up-time=1"]
    if log:
        cmd.append(f"--log-file={log}")
    p = subprocess.run(cmd + [url], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out = p.stdout
    m = re.search(r"finished in [\d.]+\w+, ([\d.]+) req/s, ([\d.]+)(\w+)/s", out)
    if p.returncode or not m:
        return None, None, 0, f"h2load: код {p.returncode}\n{out}"
    mb = float(m[2]) * {"B": 1e-6, "KB": 1.024e-3, "MB": 1.048576, "GB": 1073.741824}[m[3]]
    bad = number(out, r"(\d+) failed") + number(out, r"(\d+) errored") + number(out, r"(\d+) 3xx") + \
        number(out, r"(\d+) 4xx") + number(out, r"(\d+) 5xx")
    # Соединение, отвергнутое сервером, h2load просто не использует: без этой
    # проверки предел сервера на адрес выглядит как низкая скорость.
    bad += out.count("andshake failed")
    return float(m[1]), mb, bad, out


def measure(kind, scen):
    name, tls, path, tool, opts, *v6 = scen
    host = f"{kind}{'6' if v6 else ''}{'' if tls else '-plain'}"
    url = f"http{'s' if tls else ''}://{host}.test{path}"
    log = "/dev/shm/h2load.log" if tool == "latency" else None
    if log and os.path.exists(log):
        os.remove(log)
    s0, c0, t0 = server(kind), stat(open("/proc/stat").read()), time.monotonic()
    rps, mb, bad, out = load(tool, opts, url, log)
    s1, c1, dt = server(kind), stat(open("/proc/stat").read()), time.monotonic() - t0
    if rps is None:
        return {"scen": name, "kind": kind, "failed": True, "out": out[-400:]}
    r = {"scen": name, "kind": kind, "rps": round(rps), "mb": round(mb, 1), "bad": int(bad),
         "client_idle": round(100 * (c1[1] - c0[1]) / max(c1[0] - c0[0], 1))}
    if kind == "nginx":
        total = max(s1[0] - s0[0], 1)
        r["cpu"] = round(100 - 100 * (s1[1] - s0[1]) / total)
        r["steal"] = round(100 * (s1[2] - s0[2]) / total, 1)
    else:
        # Ядро обновляет оба счётчика раз в окно; окно не закрылось — данных нет.
        # В старых сборках счётчиков нет вовсе.
        seen, busy = (s1.get(k, 0) - s0.get(k, 0) for k in ("bsp_observed_us", "bsp_busy_us"))
        r["cpu"] = round(100 * busy / seen) if seen > 0 else None
        r["ap_user"] = round((s1["ap_user_us"] - s0["ap_user_us"]) / dt / 1e4)
    if log:
        t = sorted(int(l.split("\t")[2]) for l in open(log) if l.count("\t") >= 2)
        for p in (50, 99, 99.9):
            r[f"p{p}"] = t[min(int(len(t) * p / 100), len(t) - 1)] if t else 0
    if not rps:
        r["out"] = out[-400:]
    return r


def median(rows):
    """Медианы полей по состоявшимся замерам; None — поле не измерено ни разу."""
    good = [r for r in rows if not r.get("failed")]
    fields = {f for r in good for f in r if f not in ("scen", "kind", "out", "round")}
    out = {}
    for f in fields:
        v = [r[f] for r in good if r.get(f) is not None]
        out[f] = statistics.median(v) if v else None
    return out


def percent(v):
    return "—" if v is None else f"{v:.0f}%"


def cell(name, rows):
    good, m = [r for r in rows if not r.get("failed")], median(rows)
    lost = f"; сорвалось {len(rows) - len(good)} из {len(rows)}" if len(good) < len(rows) else ""
    if not good:
        return "—" + lost
    return f"{m['rps']:.0f} ({min(r['rps'] for r in good)}–{max(r['rps'] for r in good)})" + \
        (f"; {m['mb']:.0f} МБ/с" if "КиБ" in name else "") + \
        (f"; p50/p99/p99.9 {m['p50']:.0f}/{m['p99']:.0f}/{m['p99.9']:.0f} мкс" if "p50" in m else "") + lost


def table_row(name, wsos, nginx):
    w, g = median(wsos), median(nginx)
    ratio = f"{w['rps'] / g['rps']:.2f}" if w.get("rps") is not None and g.get("rps") else "—"
    return f"| {name} | {cell(name, wsos)} | {cell(name, nginx)} | {ratio} | {percent(w.get('cpu'))} | " \
        f"{percent(g.get('cpu'))} | {percent(w.get('client_idle'))} / {percent(g.get('client_idle'))} |"


def main():
    rows = []
    for n in range(rounds):
        for scen in SCEN:
            for kind in list(addr)[::1 if n % 2 == 0 else -1]:
                r = measure(kind, scen)
                r["round"] = n + 1
                rows.append(r)
                print(json.dumps(r, ensure_ascii=False), flush=True)
                time.sleep(0.5)

    for wsos in [k for k in addr if k != "nginx"]:
        print(f"\n{wsos}\n\n| Сценарий | WS-OS | nginx | WS-OS / nginx | CPU 0 WS-OS | CPU nginx | Клиент простаивал |\n|---|---:|---:|---:|---:|---:|---:|")
        for scen in SCEN:
            by = {k: [r for r in rows if r["scen"] == scen[0] and r["kind"] == k] for k in addr}
            print(table_row(scen[0], by[wsos], by["nginx"]))
    print("отказов:", {k: sum(r.get("bad", 0) for r in rows if r["kind"] == k) for k in addr})
    failed = sum(1 for r in rows if r.get("failed"))
    if failed:
        print(f"сорвавшихся замеров: {failed} из {len(rows)} (в медианы не вошли)")
    return int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
