import { Database } from "bun:sqlite";
const db = new Database("fts.db"); db.run("pragma journal_mode=wal");
db.run("create virtual table if not exists docs using fts5(title, body, tokenize='unicode61')");
const ins = db.prepare("insert into docs values(?,?)");
const words = ["ядро","сеть","память","поток","сигнал","файл","bun","sqlite","очередь","поиск"];
db.transaction(()=>{ for (let i=0;i<20000;i++) ins.run("doc "+i, Array.from({length:30},(_, j)=>words[(i*7+j*3)%10]).join(" ")); })();
console.log(db.query("select count(*) n from docs where docs match 'ядро AND очередь'").get(), db.query("select json_extract('{\"a\":[1,2]}','$.a[1]') v").get());
