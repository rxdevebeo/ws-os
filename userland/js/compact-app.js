// Программа проверки сжатия баз SQLite (tools/test-compact.sh): база в /data
// (at=data) или /db (at=db), в которую всё время пишут.
//   GET /open?at=A&vacuum=V  открыть; новой базе — auto_vacuum = V (NONE,
//                     INCREMENTAL); с этих пор — строка в log каждые 100 мс
//   GET /fill?at=A&mib=N   N МиБ строк
//   GET /shrink?at=A  удалить 9 строк из 10
//   GET /state?at=A   integrity_check, строк в big, строк в log, не
//                     записалось, размер базы и -wal в КиБ
//   GET /ballast?mib=N  файл в /data на N МиБ (0 — удалить)
import { Database } from "bun:sqlite";
import fs from "node:fs";

const open = {};
const path = (at) => `/${at}/app.db`;
const size = (file) => (fs.existsSync(file) ? Math.ceil(fs.statSync(file).size / 1024) : 0);

const calls = {
  open({ at, vacuum }) {
    const db = new Database(path(at), { create: true });
    // Раньше WAL: он уже пишет в базу, и новой она больше не считается.
    if (vacuum) db.run(`PRAGMA auto_vacuum = ${vacuum}`);
    db.run("PRAGMA journal_mode = WAL");
    db.run("PRAGMA journal_size_limit = 1048576");
    db.run("PRAGMA busy_timeout = 60000");
    db.run("CREATE TABLE IF NOT EXISTS big (id INTEGER PRIMARY KEY, v BLOB)");
    db.run("CREATE TABLE IF NOT EXISTS log (id INTEGER PRIMARY KEY, at INTEGER)");
    const add = db.query("INSERT INTO log (at) VALUES (?)");
    const one = { db, failed: 0, why: "" };
    setInterval(() => {
      try {
        add.run(Date.now());
      } catch (e) {
        one.failed++;
        one.why = String(e);
      }
    }, 100);
    open[at] = one;
    return `auto_vacuum ${db.query("PRAGMA auto_vacuum").get().auto_vacuum}`;
  },
  fill({ at, mib }) {
    const { db } = open[at];
    const add = db.query("INSERT INTO big (v) VALUES (randomblob(16000))");
    for (let i = 0; i < Number(mib); i++) db.transaction(() => { for (let k = 0; k < 64; k++) add.run(); })();
    return "ok";
  },
  shrink({ at }) {
    open[at].db.run("DELETE FROM big WHERE id % 10 <> 0");
    return "ok";
  },
  state({ at }) {
    const { db, failed, why } = open[at];
    const good = db.query("PRAGMA integrity_check").get().integrity_check;
    const count = (t) => db.query(`SELECT count(*) AS n FROM ${t}`).get().n;
    return `${good} ${count("big")} ${count("log")} ${failed} ${size(path(at))} ${size(`${path(at)}-wal`)} ${why}`.trim();
  },
  ballast({ mib }) {
    fs.rmSync("/data/ballast", { force: true });
    if (Number(mib)) {
      const fd = fs.openSync("/data/ballast", "w");
      for (let i = 0; i < Number(mib); i++) fs.writeSync(fd, Buffer.alloc(1 << 20, i + 1));
      fs.fsyncSync(fd);
      fs.closeSync(fd);
    }
    return "ok";
  },
};

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  hostname: "127.0.0.1",
  idleTimeout: 0,
  fetch(req) {
    const url = new URL(req.url);
    try {
      return new Response(`${calls[url.pathname.slice(1)](Object.fromEntries(url.searchParams))}\n`);
    } catch (e) {
      return new Response(`${e}\n`, { status: 500 });
    }
  },
});
console.log("compact app listening");
