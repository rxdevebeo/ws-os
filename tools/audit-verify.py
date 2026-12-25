#!/usr/bin/env python3
"""Проверка защищённого журнала WS-OS (kernel/src/audit.rs) на хосте.

  audit-verify.py @ФАЙЛ_КЛЮЧА [ЛОГ ...]
  WSOS_AUDIT_KEY=КЛЮЧ_HEX audit-verify.py - [ЛОГ ...]
  audit-verify.py КЛЮЧ_HEX[,КЛЮЧ_HEX...] [ЛОГ ...]

КЛЮЧ_HEX — начальный ключ (файл секретов audit/key, 64 шестнадцатеричных
знака; он остаётся у владельца). Лучше из файла (`@ФАЙЛ`, ключи через
запятую или по строке) или из WSOS_AUDIT_KEY (первый аргумент `-`): в
командной строке ключ виден другим пользователям машины в `ps`. После смены ключа с консоли (`audit rekey`)
— старый и новые через запятую: цепочка начинается ключом, который сходится
с первой записью, а после записи `audit-rekey` («next key ID») продолжается
ключом с этим идентификатором с эпохи 0. ЛОГ — лог ядра (последовательный порт,
`ssh HOST log 1000`); без него — стандартный ввод. Строки журнала —
`[мс] audit: SEQ UNIX_MS EPOCH KIND TEXT TAG`, остальные пропускаются.

Проверяется: номера подряд с 0 (пропуск — запись потеряна или убрана), тег
каждой записи (HMAC-SHA256 ключом эпохи по тегу предыдущей и телу записи —
вставку, правку и перестановку видно), эпохи не убывают. Выводится число
записей, последняя запись и время с последнего пульса. Код выхода 0 — цепочка
цела, 1 — нет.
"""
import hashlib
import hmac
import os
import re
import sys
import time

# Строка ядра с начала: «[мс] audit: ...» (или без метки времени). Внутри
# чужой строки (вывод программы) запись журнала не ищется.
LINE = re.compile(r"^(?:\[\s*\d+\] )?audit: (\d+) (\d+) (\d+) (\S+) (.*) ([0-9a-f]{64})\s*$")
# Эпоха растёт не быстрее записей; скачок больше — подделка, и SHA-256 на
# каждую эпоху не считается (поддельная строка с эпохой 10^18 повесила бы
# проверку).
MAX_EVOLVE = 1_000_000


def evolve(key: bytes) -> bytes:
    return hashlib.sha256(b"wsos-audit-evolve" + key).digest()


def key_id(key: bytes) -> str:
    return hmac.new(key, b"wsos-audit-id", hashlib.sha256).digest()[:8].hex()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    spec = sys.argv[1]
    try:
        if spec.startswith("@"):
            with open(spec[1:], encoding="ascii") as f:
                spec = f.read()
        elif spec == "-":
            spec = os.environ.get("WSOS_AUDIT_KEY", "")
        keys = [bytes.fromhex(k.strip()) for k in spec.replace("\n", ",").split(",") if k.strip()]
    except (OSError, ValueError):
        keys = []
    if not keys or any(len(k) != 32 for k in keys):
        print("ключ: 64 шестнадцатеричных знака (несколько — через запятую)", file=sys.stderr)
        return 2
    by_id = {key_id(k): k for k in keys}
    lines = []
    for path in sys.argv[2:] or ["-"]:
        f = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
        lines.extend(f.read().splitlines())
    key, epoch, prev, expect = keys[0], 0, bytes(32), 0
    rekeys = 0
    last = None
    beat_ms = None
    ok = True
    kinds: dict[str, int] = {}
    for raw in lines:
        m = LINE.match(raw)
        if not m:
            continue
        seq, unix_ms, ep = int(m[1]), int(m[2]), int(m[3])
        kind, text, tag = m[4], m[5], bytes.fromhex(m[6])
        if seq == 0 and last is not None:
            # Перезагрузка: своя цепочка. Обрыв прежней виден по её пульсу.
            print(f"новая загрузка после записи {last[0]}")
            key, epoch, prev, expect = keys[0], 0, bytes(32), 0
        if seq != expect:
            print(f"разрыв: ожидалась запись {expect}, пришла {seq}")
            ok = False
            if seq < expect:
                continue
            expect = seq  # дальше цепочку не проверить: нет тега пропущенной
            prev = None
        if ep < epoch:
            print(f"запись {seq}: эпоха {ep} меньше {epoch}")
            ok = False
            continue
        if ep - epoch > MAX_EVOLVE:
            print(f"запись {seq}: эпоха {ep} — скачок больше {MAX_EVOLVE}")
            ok = False
            continue
        body = f"{seq} {unix_ms} {ep} {kind} {text}".encode()
        if seq == 0:
            # Начало цепочки: ключ, который сходится с первой записью.
            for k in keys:
                kk = k
                for _ in range(ep):
                    kk = evolve(kk)
                if hmac.compare_digest(hmac.new(kk, bytes(32) + body, hashlib.sha256).digest(), tag):
                    key, epoch = k, 0
                    break
        if key is not None:
            while epoch < ep:
                key = evolve(key)
                epoch += 1
        if prev is not None and key is not None:
            want = hmac.new(key, prev + body, hashlib.sha256).digest()
            if not hmac.compare_digest(want, tag):
                print(f"запись {seq}: тег не сходится ({kind} {text})")
                ok = False
        prev = tag
        expect = seq + 1
        if kind == "audit-rekey":
            rekeys += 1
            nid = text.removeprefix("next key ").strip()
            key, epoch = by_id.get(nid), 0
            if key is None:
                print(f"запись {seq}: ключ сменён на {nid}, его нет среди данных: дальше теги не проверить")
                ok = False
        last = (seq, unix_ms, kind, text)
        kinds[kind] = kinds.get(kind, 0) + 1
        if kind == "heartbeat":
            beat_ms = unix_ms
    if last is None:
        print("записей журнала нет")
        return 1
    print(f"записей {expect}, смен ключа {rekeys}, эпох текущего ключа {epoch + 1}: " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())))
    print(f"последняя: {last[0]} {last[2]} {last[3]}")
    if beat_ms is not None:
        print(f"последний пульс {time.time() - beat_ms / 1000:.0f} с назад")
    print("цепочка цела" if ok else "ЦЕПОЧКА НАРУШЕНА")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
