// Публикатор для проверки программ на Go (tools/test-go.sh): HTTP за Caddy.
//   POST /api/pub?n=N   — N сообщений в поток JetStream ORDERS с подтверждением,
//                         ответ — номер последнего (seq)
//   POST /api/rows?n=N  — N строк в SQLite /data/app.db (WAL; её реплицирует
//                         Litestream)
//   GET  /api/rows[?db=restored] — число строк в базе или в восстановленной
import { Database } from "bun:sqlite";
import { existsSync } from "node:fs";

const PORT = Number(process.env.PORT ?? 3100);
const NATS = Number(process.env.NATS_PORT ?? 4222);
const db = new Database(process.env.DB ?? "/data/app.db");
// Litestream takes a lock for its snapshot and checkpoints.
db.run("pragma busy_timeout = 5000");
db.run("pragma journal_mode = wal");
db.run("create table if not exists rows (id integer primary key, body text)");

// Клиент протокола NATS: одно соединение на запрос, подтверждения JetStream —
// ответы в _INBOX.
async function publish(n) {
  let buf = "";
  const waiters = [];
  const check = () => {
    for (const w of [...waiters]) if (w.re.test(buf)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(); }
  };
  const wait = (re, ms = 30000) => new Promise((resolve, reject) => {
    waiters.push({ re, resolve });
    check();
    setTimeout(() => reject(new Error(`timeout waiting ${re}; got ${buf.slice(-300)}`)), ms);
  });
  const s = await Bun.connect({
    hostname: "127.0.0.1", port: NATS,
    socket: { data(_, d) { buf += d.toString(); check(); } },
  });
  s.write('CONNECT {"verbose":false,"headers":true}\r\nSUB _INBOX.c 1\r\n');
  const cfg = JSON.stringify({ name: "ORDERS", subjects: ["orders.*"], storage: "file" });
  s.write(`PUB $JS.API.STREAM.CREATE.ORDERS _INBOX.c ${cfg.length}\r\n${cfg}\r\n`);
  await wait(/MSG _INBOX\.c 1 \d+\r\n[^\r]*\r\n/);
  buf = "";
  for (let i = 0; i < n; i++) s.write(`PUB orders.new _INBOX.c 7\r\norder${i % 10}!\r\n`);
  s.write("PING\r\n");
  // Подтверждения приходят по порядку: ждём n штук.
  await new Promise((resolve, reject) => {
    const t = setInterval(() => {
      if ((buf.match(/"seq":\d+/g) || []).length >= n) { clearInterval(t); resolve(); }
    }, 10);
    setTimeout(() => { clearInterval(t); reject(new Error(`acks: ${buf.slice(-300)}`)); }, 60000);
  });
  const seqs = (buf.match(/"seq":(\d+)/g) || []).map((x) => Number(x.slice(6)));
  s.end();
  return Math.max(...seqs);
}

Bun.serve({
  port: PORT,
  hostname: "127.0.0.1",
  async fetch(req) {
    const url = new URL(req.url);
    // Bounded: an unbounded n kept CPU, SQLite and NATS busy for any client
    // (security audit 2026-12-17, P2-L5).
    const n = Math.min(Math.max(Math.trunc(Number(url.searchParams.get("n") ?? 1)) || 1, 1), 1000);
    if (url.pathname === "/api/pub" && req.method === "POST") {
      return Response.json({ seq: await publish(n) });
    }
    if (url.pathname === "/api/rows" && req.method === "POST") {
      const ins = db.prepare("insert into rows (body) values (?)");
      db.transaction(() => { for (let i = 0; i < n; i++) ins.run(`row ${i}`); })();
      return Response.json({ rows: db.query("select count(*) c from rows").get().c });
    }
    if (url.pathname === "/api/rows") {
      const file = url.searchParams.get("db") === "restored" ? "/data/restored.db" : null;
      if (file && !existsSync(file)) return Response.json({ rows: null });
      const d = file ? new Database(file, { readonly: true }) : db;
      const rows = d.query("select count(*) c from rows").get().c;
      if (file) d.close();
      return Response.json({ rows });
    }
    return new Response("not found\n", { status: 404 });
  },
});
console.log(`gopub listening on ${PORT}`);
