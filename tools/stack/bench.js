import { Database } from "bun:sqlite";
const [dir, sync] = [process.argv[2], process.argv[3]];
const path = `${dir}/bench-${sync}.db`;
for (const s of ["", "-wal", "-shm"]) try { require("fs").unlinkSync(path + s); } catch {}
const db = new Database(path); db.run("pragma journal_mode=wal"); db.run(`pragma synchronous=${sync}`);
db.run("create table kv(k integer primary key, v text)");
const ins = db.prepare("insert into kv values(?,?)"); const v = "x".repeat(200);
const t = (f) => { const a = performance.now(); f(); return (performance.now() - a) / 1000; };
let n = 0;
const single = 3000 / t(() => { for (let i = 0; i < 3000; i++) ins.run(n++, v); });
const batched = 200000 / t(() => db.transaction(() => { for (let i = 0; i < 200000; i++) ins.run(n++, v); })());
const get = db.prepare("select v from kv where k=?");
const reads = 200000 / t(() => { for (let i = 0; i < 200000; i++) get.get((i * 7919) % n); });
console.log(JSON.stringify({ dir, sync, single_tx_per_s: Math.round(single), batched_rows_per_s: Math.round(batched), point_reads_per_s: Math.round(reads) }));
