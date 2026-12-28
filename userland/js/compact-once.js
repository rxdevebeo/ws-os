// Разовая перестройка базы в /data (tools/test-compact.sh, пример в
// docs/DATA.md): программа остановлена, рядом с базой — одна её копия.
import { Database } from "bun:sqlite";
import fs from "node:fs";

const [path, fresh] = ["/data/app.db", "/data/app.db.new"];
if (!fs.existsSync(path)) process.exit(0);
const db = new Database(path, { readwrite: true });
if (db.query("PRAGMA auto_vacuum").get().auto_vacuum === 2) process.exit(0); // done before
// Fails while the program has the database open: its writes would be lost.
db.query("PRAGMA journal_mode = DELETE").get();
fs.rmSync(fresh, { force: true });
db.run("PRAGMA auto_vacuum = INCREMENTAL");
db.run(`VACUUM INTO '${fresh}'`);
db.close();
const fd = fs.openSync(fresh, "r+");
fs.fsyncSync(fd);
fs.closeSync(fd);
fs.renameSync(fresh, path);
console.log("compact-once: done");
