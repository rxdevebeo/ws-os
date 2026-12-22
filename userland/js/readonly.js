// Задание с data_read_only = true (tools/test-isolation.sh,
// tools/test-files.sh): чужой файл PATH читается, а изменить ничего нельзя.
//   bun /app/readonly.js PATH СОДЕРЖИМОЕ [БАЗА SQLite с 10 строками в t]
import { constants, Database } from "bun:sqlite";
import fs from "node:fs";
import { dirname } from "node:path";

const [path, text, base] = process.argv.slice(2);
const dir = dirname(path);
const result = (call) => {
  try {
    return call() ?? "ok";
  } catch (e) {
    return e.code ?? String(e);
  }
};
const fd = fs.openSync(path, "r");
const denied = {
  "open r+": () => fs.openSync(path, "r+"),
  "open w": () => fs.openSync(path, "w"),
  append: () => fs.appendFileSync(path, "x"),
  "open O_TRUNC": () => fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_TRUNC),
  create: () => fs.openSync(`${dir}/ro-new`, "wx"),
  truncate: () => fs.truncateSync(path, 0),
  unlink: () => fs.unlinkSync(path),
  "rename from": () => fs.renameSync(path, `${dir}/ro-moved`),
  "rename away": () => fs.renameSync(path, "/tmp/ro-moved"),
  mkdir: () => fs.mkdirSync(`${dir}/ro-dir`),
  utimes: () => fs.utimesSync(path, 1, 1),
  futimes: () => fs.futimesSync(fd, 1, 1),
  access: () => fs.accessSync(path, fs.constants.W_OK),
};
const wrong = Object.entries(denied)
  .map(([name, call]) => [name, result(call)])
  .filter(([, got]) => got !== "EACCES");
// Открыть заново через дескриптор ядро не даёт никому (ENOENT).
const again = result(() => fs.openSync(`/proc/self/fd/${fd}`, "r+"));
if (typeof again === "number") wrong.push(["open /proc/self/fd", "ok"]);
// Ссылок и прав у /files нет: там это EPERM и пустое действие.
const links = { symlink: () => fs.symlinkSync(path, `${dir}/ro-link`), link: () => fs.linkSync(path, `${dir}/ro-hard`) };
for (const [name, call] of Object.entries(links)) {
  const got = result(call);
  if (got !== "EACCES" && got !== "EPERM") wrong.push([name, got]);
}
const read = fs.readFileSync(path, "utf8");
if (read !== text) wrong.push(["read", read]);
// Своё место для записи — /tmp.
const copy = result(() => fs.copyFileSync(path, "/tmp/ro-copy"));
if (copy !== "ok" || fs.readFileSync("/tmp/ro-copy", "utf8") !== text) wrong.push(["copy to /tmp", copy]);
if (fs.readdirSync(dir).some((name) => name.startsWith("ro-"))) wrong.push(["readdir", fs.readdirSync(dir).join()]);
if (base) {
  const rows = (name) => {
    try {
      const db = new Database(name, constants.SQLITE_OPEN_READONLY | constants.SQLITE_OPEN_URI);
      return db.query("SELECT count(*) AS n FROM t").get().n;
    } catch (e) {
      return e.message;
    }
  };
  // Блокировка — отказ, и общая тоже; без неё SQLite читает как неизменную.
  const [locked, immutable] = [rows(`file:${base}`), rows(`file:${base}?immutable=1`)];
  if (locked !== "database is locked") wrong.push(["sqlite", locked]);
  if (immutable !== 10) wrong.push(["sqlite immutable", immutable]);
}
console.log(wrong.length ? `readonly: WRONG ${wrong.map((w) => w.join(" = ")).join("; ")}` : `readonly: ${path} only reads`);
process.exit(wrong.length ? 1 : 0);
