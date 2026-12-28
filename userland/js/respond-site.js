// Соседи в замере отзывчивости (tools/hetzner-respond.sh): одна программа
// отвечает на короткие запросы, другая (BASE=1) пишет в свою базу. Врозь:
// fsync ждут на месте, и короткие запросы стояли бы за ним.
//   GET /        короткий ответ
//   GET /tx      транзакция SQLite в /db (synchronous=FULL); ответ — мс
//   GET /put     4 КиБ и fsync в /data; ответ — мс
//   GET /blob    1 МиБ
//   GET /check   integrity_check и число подтверждённых строк, которых нет
import { Database } from "bun:sqlite";
import fs from "node:fs";

const base = process.env.BASE ? openBase() : null;
const page = crypto.getRandomValues(new Uint8Array(4096));
const blob = crypto.getRandomValues(new Uint8Array(1 << 20));
let puts = 0;

function openBase() {
  const db = new Database("/db/site.db", { create: true });
  db.exec("PRAGMA locking_mode = EXCLUSIVE");
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA synchronous = FULL");
  db.exec("CREATE TABLE IF NOT EXISTS t (k INTEGER PRIMARY KEY, v TEXT NOT NULL)");
  const rows = () => db.query("SELECT count(*) AS n FROM t").get().n;
  return {
    db,
    rows,
    insert: db.query("INSERT INTO t (k, v) VALUES (?, ?)"),
    k: db.query("SELECT coalesce(max(k), 0) AS m FROM t").get().m,
    done: rows(),
    file: fs.openSync("/data/put", "w"),
  };
}

const timed = (f) => {
  const t = performance.now();
  f();
  return new Response((performance.now() - t).toFixed(2));
};

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  idleTimeout: 120,
  fetch(req) {
    try {
      switch (new URL(req.url).pathname) {
        case "/tx":
          return timed(() => {
            base.insert.run(++base.k, `value ${base.k}`);
            base.done++;
          });
        case "/put":
          return timed(() => {
            fs.writeSync(base.file, page, 0, 4096, (puts++ % 256) * 4096);
            fs.fsyncSync(base.file);
          });
        case "/blob":
          return new Response(blob);
        case "/check": {
          const ok = base.db.query("PRAGMA integrity_check").get().integrity_check;
          return new Response(`${ok} ${base.done - base.rows()}\n`);
        }
      }
      return new Response("ok\n");
    } catch (e) {
      return new Response(`${e?.code ?? e}\n`, { status: 500 });
    }
  },
});
console.log("respond-site: listening");
