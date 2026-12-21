import { Database } from "bun:sqlite";
const db = new Database("app.db"); db.run("pragma busy_timeout=5000"); db.run("pragma journal_mode=wal"); db.run("create table if not exists t(x)");
for (let k=0;k<5;k++){ db.transaction(()=>{ for (let i=0;i<1000;i++) db.run("insert into t values(?)", [i]); })(); await Bun.sleep(1000); }
console.log(db.query("select count(*) n from t").get().n);
