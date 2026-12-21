import { Database } from "bun:sqlite";
const [mode, op] = [process.argv[2], process.argv[3]];
const path = `m-${mode}.db`; for (const s of ["", "-wal", "-shm"]) try { require("fs").unlinkSync(path + s); } catch {}
const db = new Database(path);
if (mode.includes("excl")) db.run("pragma locking_mode=exclusive");
db.run("pragma journal_mode=wal"); db.run("pragma synchronous=NORMAL");
if (mode.includes("mmap")) db.run("pragma mmap_size=268435456");
db.run("create table kv(k integer primary key, v text)");
db.transaction(() => { for (let i = 0; i < 50000; i++) db.run("insert into kv values(?,?)", [i, "x".repeat(200)]); })();
db.run("pragma wal_checkpoint(truncate)");
const ins = db.prepare("insert into kv values(?,?)"), get = db.prepare("select v from kv where k=?");
console.error("MARK");
if (op === "write") for (let i = 0; i < 2000; i++) ins.run(100000 + i, "y".repeat(200));
else for (let i = 0; i < 2000; i++) get.get((i * 7919) % 50000);
console.error("MARK");
