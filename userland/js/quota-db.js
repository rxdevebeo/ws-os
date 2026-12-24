// База проверки квот /data (tools/test-quota.sh, manifests/quota.toml):
// SQLite в режиме WAL с synchronous=FULL — каждая транзакция ждёт fsync.
// QUOTA_DIR — где лежит база: /db — tools/test-db-neighbour.sh.
//   GET /lat?s=N&gap=MS  N секунд коротких транзакций с паузой между ними;
//                        ответ — "число p50 p99 max" (мс)
//   GET /rows            число строк и наибольшая подтверждённая
//   GET /check           PRAGMA integrity_check
//   GET /phase?who=P     что сейчас делать соседу P (его опрос)
//   GET /set?who=P&do=X  назначить
import { Database } from "bun:sqlite";

const dir = process.env.QUOTA_DIR ?? "/data";
const db = new Database(`${dir}/app.db`, { create: true });
// Без общей памяти (-shm): в /db отображения для записи нет.
if (dir === "/db") db.exec("PRAGMA locking_mode = EXCLUSIVE");
db.exec("PRAGMA journal_mode = WAL");
db.exec("PRAGMA synchronous = FULL");
db.exec("CREATE TABLE IF NOT EXISTS t (k INTEGER PRIMARY KEY, v TEXT NOT NULL)");
const insert = db.query("INSERT INTO t (k, v) VALUES (?, ?)");
let k = db.query("SELECT coalesce(max(k), 0) AS m FROM t").get().m;
const phase = new Map();

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    const q = (name) => url.searchParams.get(name);
    try {
      switch (url.pathname) {
        case "/lat": {
          const times = [];
          const gap = Number(q("gap") ?? 0);
          const end = performance.now() + Number(q("s")) * 1000;
          while (performance.now() < end) {
            const t = performance.now();
            insert.run(++k, `value ${k}`);
            times.push(performance.now() - t);
            await Bun.sleep(gap);
          }
          times.sort((a, b) => a - b);
          const at = (p) => times[Math.min(times.length - 1, Math.floor(times.length * p))].toFixed(1);
          return new Response(`${times.length} ${at(0.5)} ${at(0.99)} ${at(1)}\n`);
        }
        case "/rows":
          return new Response(`${db.query("SELECT count(*) AS n FROM t").get().n} ${k}\n`);
        case "/check":
          return new Response(`${db.query("PRAGMA integrity_check").get().integrity_check}\n`);
        case "/phase":
          return new Response(phase.get(q("who")) ?? "idle");
        case "/set":
          phase.set(q("who"), q("do"));
          return new Response("ok\n");
      }
      return new Response("not found\n", { status: 404 });
    } catch (e) {
      return new Response(`${e?.code ?? e}\n`, { status: 500 });
    }
  },
});
console.log("quota-db: listening");
