// Задание по расписанию (tools/test-compact.sh, пример в docs/DATA.md): отдаёт
// свободные страницы базы в /data порциями, между которыми пишет программа.
import { Database } from "bun:sqlite";

const db = new Database("/data/app.db", { readwrite: true });
db.run("PRAGMA busy_timeout = 5000");
if (db.query("PRAGMA auto_vacuum").get().auto_vacuum !== 2) throw new Error("auto_vacuum is not INCREMENTAL");
const free = () => db.query("PRAGMA freelist_count").get().freelist_count;
const before = free();
while (free() > 256) {
  db.query("PRAGMA incremental_vacuum(256)").all(); // all(): one row is one page
  await Bun.sleep(50); // the program writes meanwhile
}
db.query("PRAGMA wal_checkpoint(TRUNCATE)").all();
console.log(`compact: ${before} free pages, now ${free()}`);
