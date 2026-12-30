import { createServer } from "node:http";
import { DatabaseSync } from "node:sqlite";

// /data is the volume: it survives restarts and releases.
const db = new DatabaseSync("/data/app.db");
// Wait for a lock: a job may write to the database too.
db.exec("PRAGMA busy_timeout = 5000");
db.exec("PRAGMA journal_mode = WAL");
db.exec("CREATE TABLE IF NOT EXISTS visits (id INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP)");
const add = db.prepare("INSERT INTO visits DEFAULT VALUES");
const count = db.prepare("SELECT count(*) AS n FROM visits");

createServer((req, res) => {
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  if (req.url === "/healthz") return res.end(count.get() ? "ok\n" : "no database\n");
  add.run();
  res.end(`It works. Visits: ${count.get().n}\n`);
}).listen(Number(process.env.PORT ?? 3000), "127.0.0.1");
