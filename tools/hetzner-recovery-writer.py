"""Вставки для tools/hetzner-recovery.sh: WRITERS соединений, каждое пишет строки
своего диапазона по одной (следующая — после ответа на прежнюю), пока машину не
выключат. Итог — файл: по строке «первая последняя» подтверждённая на соединение.

    hetzner-recovery-writer.py HOST WRITERS НОМЕР_СБОЯ ФАЙЛ
"""

import http.client
import sys
import threading

host, writers, cut, path = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
acked = {}
errors = []


def write(n):
    first = k = cut * 10_000_000 + n * 1_000_000
    conn = http.client.HTTPConnection(host, 3000, timeout=5)
    try:
        while True:
            conn.request("GET", f"/insert?k={k}")
            answer = conn.getresponse()
            body = answer.read()
            if answer.status != 200 or body != b"ok\n":
                # Отказ — не подтверждение; ответ не от сбоя питания.
                errors.append(f"{answer.status} {body[:80]!r}")
                return
            acked[n] = (first, k)
            k += 1
    except (OSError, http.client.HTTPException):
        pass  # машину выключили


threads = [threading.Thread(target=write, args=(n,)) for n in range(writers)]
for t in threads:
    t.start()
for t in threads:
    t.join()
with open(path, "w", encoding="ascii") as f:
    for first, last in acked.values():
        f.write(f"{first} {last}\n")
if errors:
    sys.exit("; ".join(errors))
