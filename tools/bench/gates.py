"""Цена проверок входной точки: wrk по HTTPS, сайт с проверкой против сайта без неё.

  python3 -I gates.py ПОВТОРОВ СЕКУНД ФАЙЛ      на генераторе (tools/hetzner-gates.sh)
  python3 -I gates.py table ФАЙЛ                таблица по файлу

Каждый повтор мерит все сайты подряд в случайном порядке, и сравнение идёт
внутри повтора: дрейф машины за час на разницу не влияет.
"""
import json, random, re, statistics, subprocess, sys

COOKIE = "theme=dark; __Host-sid=0123456789abcdef0123456789abcdef; who=anna"
CASES = {  # запрос: путь, метод, сайты; первый — без проверки
    "get": ("/", "GET", ["plain", "again", "auth"]),
    "session": ("/session/?set", "GET", ["plain", "again", "cookie"]),
    "post": ("/sink", "POST", ["plain", "again", "csrf"]),
}
CONNS = [1, 32]


def wrk(site, case, conns, seconds):
    path, method, _ = CASES[case]
    lua = f'wrk.method = "{method}"\n'
    if method == "POST":
        lua += 'wrk.body = "name=anna&text=hello"\n'
    lua += (
        'done = function(s, l) io.write(string.format("R %d %d %d %.1f %.1f\\n", s.requests, s.duration,'
        " s.errors.connect + s.errors.read + s.errors.write + s.errors.status + s.errors.timeout,"
        " l:percentile(50), l:percentile(99))) end\n"
    )
    with open("/root/gates.lua", "w") as f:
        f.write(lua)
    head = {"Cookie": COOKIE, "Origin": f"https://{site}.test", "Sec-Fetch-Site": "same-origin"}
    cmd = ["wrk", f"-t{min(conns, 2)}", f"-c{conns}", f"-d{seconds}s", "-s", "/root/gates.lua"]
    for k, v in head.items():
        cmd += ["-H", f"{k}: {v}"]
    out = subprocess.run([*cmd, f"https://{site}.test{path}"], capture_output=True, text=True, check=True).stdout
    n, us, bad, p50, p99 = re.search(r"^R (\d+) (\d+) (\d+) (\S+) (\S+)$", out, re.M).groups()
    return {"rps": int(n) / int(us) * 1e6, "bad": int(bad), "p50": float(p50), "p99": float(p99)}


def run(rounds, seconds, path):
    for r in range(rounds):
        todo = [(c, n, s) for c in CASES for n in CONNS for s in CASES[c][2]]
        random.shuffle(todo)
        todo.sort(key=lambda t: (t[0], t[1]))  # сайты одного запроса — рядом, порядок между ними случаен
        for case, conns, site in todo:
            row = {"round": r, "case": case, "conns": conns, "site": site, **wrk(site, case, conns, seconds)}
            with open(path, "a") as f:
                f.write(json.dumps(row) + "\n")
            print(f"{r} {case} c{conns} {site}: {row['rps']:.0f}/с p50 {row['p50']:.0f} мкс, ошибок {row['bad']}", flush=True)


def table(path):
    rows = [json.loads(line) for line in open(path)]
    at = {(x["round"], x["case"], x["conns"], x["site"]): x for x in rows}
    print("| Запрос | Соединений | Сайт | Запросов в секунду | Разница (мин … макс) | p50, мкс | p99, мкс | Ошибок |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for case, (_, _, sites) in CASES.items():
        for conns in CONNS:
            for site in sites:
                got = [x for x in rows if (x["case"], x["conns"], x["site"]) == (case, conns, site)]
                if not got:
                    continue
                diff = [100 * (x["rps"] / at[x["round"], case, conns, "plain"]["rps"] - 1) for x in got]
                mid = lambda k: statistics.median(x[k] for x in got)
                note = "—" if site == "plain" else f"{statistics.median(diff):+.1f}% ({min(diff):+.1f} … {max(diff):+.1f})"
                print(f"| {case} | {conns} | {site} | {mid('rps'):.0f} | {note} | {mid('p50'):.0f} | {mid('p99'):.0f} | {sum(x['bad'] for x in got)} |")


if sys.argv[1] == "table":
    table(sys.argv[2])
else:
    run(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
