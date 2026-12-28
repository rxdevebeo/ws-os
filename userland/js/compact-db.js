// Задание по расписанию для базы в /db (tools/test-compact.sh, пример в
// docs/DATA.md): VACUUM, когда свободна четверть страниц.
import { Database } from "bun:sqlite";

const db = new Database("/db/app.db", { readwrite: true });
db.run("PRAGMA busy_timeout = 5000");
const { freelist_count: free } = db.query("PRAGMA freelist_count").get();
const { page_count: all } = db.query("PRAGMA page_count").get();
if (free * 4 > all) {
  db.run("VACUUM");
  db.query("PRAGMA wal_checkpoint(TRUNCATE)").all();
}
console.log(`compact-db: ${free} of ${all} pages were free`);
