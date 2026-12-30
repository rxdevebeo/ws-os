import { Database } from "bun:sqlite";

// /data is the volume: it survives restarts and releases.
const db = new Database("/data/app.db", { create: true });
// Wait for a lock: a job may write to the database too.
db.run("PRAGMA busy_timeout = 5000");
db.run("PRAGMA journal_mode = WAL");
db.run("CREATE TABLE IF NOT EXISTS visits (id INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP)");
const add = db.query("INSERT INTO visits DEFAULT VALUES");
const count = db.query("SELECT count(*) AS n FROM visits");

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  fetch(req) {
    const { pathname } = new URL(req.url);
    if (pathname === "/healthz") return new Response(count.get() ? "ok\n" : "no database\n");
    add.run();
    return new Response(`It works. Visits: ${count.get().n}\n`);
  },
});
