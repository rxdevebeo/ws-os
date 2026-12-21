#!/usr/bin/env python3
"""Куда уходит CPU сервера WS-OS под нагрузкой: счётчики `/metrics` ядра до и
после команды нагрузки и простой CPU 0 (`cpu_idle_pct`, окно 1 с) во время
неё. Печатает одну строку: запросов в секунду (из вывода ab), простой CPU 0 и
на запрос — время кода программ на CPU 0 и на других ядрах, системные вызовы,
кадры, опросы сети.

    load-profile.py URL_МЕТРИК КОМАНДА...

Без зависимостей: запускается на клиенте стенда (tools/aws-https.sh)."""
import re, subprocess, sys, threading, time, urllib.request

url, cmd = sys.argv[1], sys.argv[2:]
KEYS = ["bsp_user_us", "ap_user_us", "ap_runs", "ap_syscalls", "user_syscalls", "task_polls",
        "net_polls", "rx_frames", "tx_frames", "gw_requests", "gw_upstream", "gw_upstream_reused", "conn_accepted"]


def metrics():
    text = urllib.request.urlopen(url, timeout=5).read().decode()
    return {k: int(v) for k, v in (l.split() for l in text.splitlines() if l.count(" ") == 1 and l.split()[1].isdigit())}


idle = []
done = threading.Event()


def sample():
    while not done.wait(0.5):
        try:
            idle.append(metrics()["cpu_idle_pct"])
        except Exception:
            pass


before = metrics()
t0 = time.monotonic()
sampler = threading.Thread(target=sample)
sampler.start()
out = subprocess.run(cmd, capture_output=True, text=True).stdout
done.set()
sampler.join()
elapsed = time.monotonic() - t0
after = metrics()
d = {k: after.get(k, 0) - before.get(k, 0) for k in KEYS}
rps = re.search(r"Requests per second:\s+([\d.]+)", out)
n = max(d["gw_requests"], 1)
busy = idle[1:-1] or idle
line = [f"rps {rps.group(1) if rps else '-'}",
        f"cpu0_idle {sum(busy) / max(len(busy), 1):.0f}%",
        f"cpu0_user {d['bsp_user_us'] / elapsed / 1e4:.0f}%",
        f"ap_user {d['ap_user_us'] / elapsed / 1e4:.0f}%"]
line += [f"{k}/req {d[k] / n:.1f}" for k in ("bsp_user_us", "ap_user_us", "user_syscalls", "ap_syscalls", "net_polls", "rx_frames", "tx_frames",
                                     "gw_upstream", "gw_upstream_reused", "conn_accepted")]
print(" ".join(line))
