#!/usr/bin/env python3
"""Отказы внешних базы и очереди: общий сценарий стенда в QEMU
(tools/test-backends.sh) и Hetzner Networks (tools/hetzner-backends.sh).

Программа — userland/js/backends.js из manifests/backends.toml. После каждого
отказа все клиенты (Bun.sql, pg, mysql2, amqplib, kafkajs) возобновляют работу
сами, подтверждённые записи и сообщения на месте.

  --app, --wave, --tight URL   программы манифеста
  --backends КОМАНДА           tools/backends/backends.sh (к ней — слова команды)
  --cut, --mend КОМАНДА        отнять и вернуть адаптер частной сети
  --hole, --fill КОМАНДА       молча терять кадры и перестать
  --log КОМАНДА                журнал WS-OS (без неё сообщения не сверяются)
  --steps ИМЕНА                часть сценария (через запятую)
  --idle СЕКУНД                простой с сердцебиениями
"""
import argparse, json, re, shlex, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

SQL = ["bun", "bun-mysql", "pg", "mysql2"]
MQ = ["amqp", "kafka"]
p = argparse.ArgumentParser()
for name in "app wave tight backends cut mend hole fill log".split():
    p.add_argument("--" + name, default="")
p.add_argument("--steps", default="start,cut,hole,crash,restart,leader,ledger,tight,wave,idle")
p.add_argument("--console", default="", help="команда консоли сервера")
p.add_argument("--idle", type=float, default=75)
p.add_argument("--recover", type=float, default=60, help="срок возобновления, с")
a = p.parse_args()


class Failed(Exception):
    pass


def say(text):
    print(f"[{time.strftime('%T')}] {text}", flush=True)


def get(path, base=None, timeout=60):
    try:
        with urllib.request.urlopen((base or a.app) + path, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        # Чей это ответ и на какой фазе, видно по трассе входной точки.
        why = [f"{path}: {e.code} {e.read()[:300]!r}"]
        for command in ["trace errors", "trace last 12", "log 40"] if a.console else []:
            why.append(sh(a.console, command))
        raise Failed("\n".join(why)) from None


def sh(command, *words):
    # Без оболочки: слова приходят и от служб стенда (номер лидера Kafka).
    args = shlex.split(command) + [w for word in words for w in word.split()]
    r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=240)
    if r.returncode:
        raise Failed(f"{command} {' '.join(words)}: {r.stdout[-300:]}{r.stderr[-300:]}")
    return r.stdout.strip()


def log_has(text):
    until = time.time() + 30
    while a.log and text not in sh(a.log):
        if time.time() > until:
            raise Failed(f"в журнале нет «{text}»")
        time.sleep(1)


def working(state, names, before):
    """Кто из клиентов ещё не возобновил работу."""
    def count(s, n):
        return s[n]["ok"] if n in SQL else s[n]["seen"]
    return [n for n in names if count(state, n) < count(before, n) + 5 or state[n]["idle"] > 3000]


def recovered(what, names=SQL + MQ, base=None, limit=None):
    before, from_ = get("/state", base), time.time()
    late = {}
    while True:
        time.sleep(0.5)
        state = get("/state", base)
        left = working(state, names, before)
        for n in names:
            if n not in left:
                late.setdefault(n, time.time() - from_)
        if not left:
            break
        if time.time() - from_ > (limit or a.recover):
            raise Failed(f"{what}: не возобновили работу {left}: {json.dumps(state, ensure_ascii=False)}")
    say(f"ok   {what}: возобновили работу, с: " + ", ".join(f"{n} {late[n]:.1f}" for n in names))
    if any("uncaught" in e or "unhandled" in e for e in state["errors"]):
        raise Failed(f"{what}: необработанный отказ в программе: {state['errors']}")


def start():
    get("/start?" + urllib.parse.urlencode({"sql": ",".join(SQL), "n": 4, "amqp": 1, "kafka": 1}))
    recovered("запуск", limit=2 * a.recover)  # на эмуляции первый запуск драйверов долгий


def cut():
    sh(a.cut)
    time.sleep(10)
    state = get("/state")
    alive = [n for n in SQL + MQ if state[n]["idle"] < 3000]
    if alive:
        raise Failed(f"сеть отнята, а {alive} работают")
    sh(a.mend)
    recovered("адаптер отнят на 10 с")


def hole():
    sh(a.hole)
    time.sleep(20)
    sh(a.fill)
    recovered("кадры терялись 20 с")


def crash():
    sh(a.backends, "kill pg mariadb rabbit")
    time.sleep(3)
    sh(a.backends, "start pg mariadb rabbit")
    recovered("базы и брокер убиты")


def restart():
    sh(a.backends, "stop pg mariadb rabbit")
    sh(a.backends, "start pg mariadb rabbit")
    recovered("базы и брокер перезапущены")


def leader_id():
    """Номер лидера или пусто: слово уходит в команды стенда."""
    answer = sh(a.backends, "leader stand")
    if not re.fullmatch(r"[123]|none|", answer):
        raise Failed(f"номер лидера: {answer[:80]!r}")
    return answer.replace("none", "")


def leader():
    old = leader_id()
    if not old:
        raise Failed("у темы нет лидера")
    sh(a.backends, f"kill kafka{old}")
    killed = time.time()
    try:
        # Поток считается после перевыбора: принятое до сбоя программа ещё разбирает.
        while (new := leader_id()) in (old, ""):
            if time.time() - killed > a.recover:
                raise Failed("лидер прежний")
            time.sleep(0.5)
        say(f"     лидер: {old} → {new} за {time.time() - killed:.1f} с")
        recovered(f"лидер Kafka {old} убит", ["kafka"])
    finally:
        sh(a.backends, f"start kafka{old}")
    recovered("брокер вернулся")


def ledger():
    """Подтверждённое — на месте. Записей может быть больше: ответ на
    последнюю пропал вместе с соединением. Дольше 15 с молча не ждёт только pg:
    у Bun.sql срока на запрос нет, а mysql2 по своему сроку возвращает в пул то
    же соединение, и повтор ждёт на нём (на Linux — так же)."""
    for name, s in get("/stop-sql", timeout=90).items():
        if s["rows"] < s["written"] or s["stuck"] and name == "pg":
            raise Failed(f"{name}: {s}")
        say(f"     {name}: подтверждено {s['written']}, в базе {s['rows']}, отказов {s['failed']}, зависло {s['stuck']}")
    get("/pause")
    until = time.time() + 40
    while any((state := get("/state"))[n]["waiting"] for n in MQ):
        if time.time() > until:
            raise Failed(f"сообщения потеряны: {state}")
        time.sleep(0.5)
    for n in MQ:
        s = state[n]
        say(f"     {n}: подтверждено {s['confirmed']}, пришло {s['seen']}, повторов {s['again']}, соединений {s['connects']}")
    get("/pause?on=0")
    say("ok   подтверждённые записи и сообщения на месте")


def tight():
    # Соединение начинает с 48 КиБ: в 4 МиБ помещается не больше 80.
    r = get("/hold?n=100", a.tight, 90)
    if not 40 <= r["open"] <= 80:
        raise Failed(f"соединений при kernel_heap_kib = 4096: {r}")
    log_has("connect refused: kernel_heap_kib is used up")
    get("/", a.tight)
    get("/release", a.tight)
    until = time.time() + 30
    while True:  # закрытые соединения отдают буферы не сразу
        again = get("/hold?n=10", a.tight, 90)
        get("/release", a.tight)
        if again["open"] == 10:
            break
        if time.time() > until:
            raise Failed(f"после освобождения: {again}")
        time.sleep(1)
    say(f"ok   kernel_heap_kib исчерпан: открыто {r['open']} из 100, остальным {r['failed']}, за {r['ms']} мс; после освобождения — снова")


def wave():
    """Все экземпляры работают после отказов выше; места
    к PostgreSQL — ровно по одному на экземпляр."""
    until, seen = time.time() + a.recover, {}
    while time.time() < until:
        s = get("/state", a.wave)
        names = ["pg", "mysql2", "amqp", "kafka"]
        first = seen.setdefault(s["instance"], s)
        if s is not first and not (left := working(s, names, first)):
            s["fine"] = True
            seen[s["instance"]] = {**first, "fine": True}
        if sum("fine" in s for s in seen.values()) == 4:
            say("ok   волна: все четыре экземпляра работают")
            return
        time.sleep(0.2)
    raise Failed(f"волна: {json.dumps(seen, ensure_ascii=False)}")


def idle():
    """Простой: соединения целы, первое сообщение приходит сразу."""
    get("/idle-open")
    get("/pause")
    time.sleep(3)
    before = get("/state")
    end = time.time() + a.idle
    while time.time() < end:
        time.sleep(min(60, max(0.1, end - time.time())))
        get("/")
    after = get("/state")
    checks = get("/idle-check", timeout=90)
    get("/pause?on=0")
    for n in MQ:
        if after[n]["connects"] != before[n]["connects"]:
            raise Failed(f"{n}: переподключение на простое: {before[n]} → {after[n]}, {after['errors']}")
    bad = {n: c for n, c in checks.items() if not isinstance(c, dict) or not c["same"] or c["ms"] > 2000}
    if bad:
        raise Failed(f"после простоя: {bad}")
    recovered(f"простой {a.idle:g} с, соединения прежние", [n for n in SQL + MQ if n in after])  # базы остановил ledger


try:
    for step in a.steps.split(","):
        globals()[step]()
except Failed as e:
    print(f"FAIL {step}: {e}", flush=True)
    sys.exit(1)
