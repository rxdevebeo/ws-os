#!/usr/bin/env python3
"""Замер этапа 13: страница с десятками ресурсов при заданном RTT —
HTTP/1.1 (до 6 соединений, как у браузера) против HTTP/2 (одно соединение).

    python3 -I tools/h2-bench.py HOST PORT [--rtt 60] [--assets 40] [--kb 8]
        [--runs 5] [--pid PID_ТЕРМИНАТОРА] [--sni wsos.test]

Перед адресом ставится свой TCP-посредник с задержкой RTT/2 в каждую сторону
(без tc и прав root). Загрузка — один вызов curl на режим: `/` и ресурсы
`/asset/KB?i=N` параллельно (браузер находит ресурсы после HTML — плюс один
RTT обоим режимам). Время — медиана прогонов, с рукопожатием TLS. С `--pid` —
процессорное время терминатора на запрос (utime + stime из /proc), по нему
видна цена звена: перевод HTTP/2 → HTTP/1.1 против пересылки байтов.
"""
import argparse, os, socket, statistics, subprocess, sys, threading, time, heapq


def delay_proxy(target, one_way):
    """Посредник: каждый кусок байтов доходит через `one_way` секунд."""
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0))
    ls.listen(256)

    def pump(src, dst):
        q, cv, done = [], threading.Condition(), [False]

        def writer():
            while True:
                with cv:
                    while not q and not done[0]:
                        cv.wait()
                    if not q and done[0]:
                        break
                    at, _, data = q[0]
                    wait = at - time.monotonic()
                    if wait > 0:
                        cv.wait(wait)
                        continue
                    heapq.heappop(q)
                try:
                    dst.sendall(data)
                except OSError:
                    break
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=writer, daemon=True).start()
        n = 0
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                data = b""
            with cv:
                if not data:
                    done[0] = True
                    cv.notify()
                    return
                n += 1
                heapq.heappush(q, (time.monotonic() + one_way, n, data))
                cv.notify()

    def accept():
        while True:
            c, _ = ls.accept()
            u = socket.create_connection(target)
            for s in (c, u):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=pump, args=(c, u), daemon=True).start()
            threading.Thread(target=pump, args=(u, c), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return ls.getsockname()[1]


def cpu(pid):
    # schedstat — время на процессоре в нс (stat — с шагом в 10 мс).
    if not pid:
        return 0.0
    return int(open(f"/proc/{pid}/schedstat").read().split()[0]) / 1e9


def load(port, sni, http, n, kb):
    urls = [f"https://{sni}:{port}/"] + [f"https://{sni}:{port}/asset/{kb}?i={i}" for i in range(n)]
    args = ["curl", "--silent", "--show-error", "--insecure", "--resolve", f"{sni}:{port}:127.0.0.1", "--parallel"]
    # HTTP/1.1 — сразу 6 соединений, как браузер; HTTP/2 — curl ждёт первое
    # соединение и пускает потоки по нему.
    args += ["--http1.1", "--parallel-max", "6", "--parallel-immediate"] if http == "1.1" else ["--http2", "--parallel-max", "100"]
    args += ["-w", "%{http_code} %{http_version}\n"]
    for u in urls:
        args += [u, "-o", "/dev/null"]
    t = time.monotonic()
    out = subprocess.run(args, capture_output=True, text=True, timeout=300)
    took = time.monotonic() - t
    codes = out.stdout.split("\n")
    ok = sum(1 for l in codes if l.startswith("200 " + ("1.1" if http == "1.1" else "2")))
    if ok != n + 1:
        sys.exit(f"FAIL HTTP/{http}: {ok} из {n + 1} ответов 200: {out.stdout[-300:]} {out.stderr[-300:]}")
    return took


def main():
    a = argparse.ArgumentParser()
    a.add_argument("host")
    a.add_argument("port", type=int)
    a.add_argument("--rtt", type=float, default=60)
    a.add_argument("--assets", type=int, default=40)
    a.add_argument("--kb", type=int, default=8)
    a.add_argument("--runs", type=int, default=5)
    a.add_argument("--pid", type=int, default=0)
    a.add_argument("--sni", default="wsos.test")
    o = a.parse_args()
    port = delay_proxy((o.host, o.port), o.rtt / 2000) if o.rtt > 0 else o.port
    print(f"страница: / и {o.assets} ресурсов по {o.kb} КиБ, RTT {o.rtt:.0f} мс, прогонов {o.runs}")
    res = {}
    for http in ("1.1", "2"):
        times, c0 = [], cpu(o.pid)
        for _ in range(o.runs):
            times.append(load(port, o.sni, http, o.assets, o.kb))
        per = (cpu(o.pid) - c0) / (o.runs * (o.assets + 1)) * 1e6
        res[http] = statistics.median(times)
        line = f"HTTP/{http:<4} медиана {res[http] * 1000:7.0f} мс (мин {min(times) * 1000:.0f}, макс {max(times) * 1000:.0f})"
        if o.pid:
            line += f"; CPU терминатора {per:.0f} мкс на запрос"
        print(line)
    print(f"HTTP/2 быстрее в {res['1.1'] / res['2']:.2f} раза")


if __name__ == "__main__":
    main()
