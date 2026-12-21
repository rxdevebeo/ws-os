import { Database } from "bun:sqlite";
const path = "/dev/shm/readers.db"; for (const s of ["", "-wal", "-shm"]) try { require("fs").unlinkSync(path + s); } catch {}
const db = new Database(path); db.run("pragma busy_timeout=5000"); db.run("pragma journal_mode=wal"); db.run("pragma synchronous=NORMAL");
db.run("create table kv(k integer primary key, v text)");
db.transaction(() => { for (let i = 0; i < 100000; i++) db.run("insert into kv values(?,?)", [i, "x".repeat(200)]); })();
const src = `import { Database } from "bun:sqlite";
self.onmessage = (e) => { const db = new Database("${path}", { readonly: true }); db.run("pragma busy_timeout=5000"); const g = db.prepare("select v from kv where k=?");
 const end = performance.now() + 2000; let n = 0; while (performance.now() < end) { g.get((n * 7919) % 100000); n++; } postMessage(n / 2); };`;
await Bun.write("/dev/shm/rw.js", src);
for (const k of [1, 2, 4]) {
  const ws = Array.from({ length: k }, () => new Worker("/dev/shm/rw.js"));
  // writer in main thread during the read window
  let w = 0; const ins = db.prepare("update kv set v=? where k=?"); const end = performance.now() + 2000;
  const res = Promise.all(ws.map(x => new Promise(r => { x.onmessage = e => { r(e.data); x.terminate(); }; x.postMessage(0); })));
  while (performance.now() < end) { ins.run("y".repeat(200), w % 100000); w++; await null; }
  const r = await res; console.log(JSON.stringify({ readers: k, reads_per_s_total: Math.round(r.reduce((a, b) => a + b)), writer_tx_per_s: Math.round(w / 2) }));
}
