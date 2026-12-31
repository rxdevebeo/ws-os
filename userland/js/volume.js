// Приложение проверки тома данных (этап 10, tools/test-volume.sh): SQLite в
// режиме WAL на /data и файлы с fsync и rename.
//   GET /init          открыть /data/app.db (WAL, synchronous=FULL), создать таблицу
//   GET /insert?k=N    одна транзакция: строка N; ответ — после COMMIT
//   GET /burst?from=N  вставки N, N+1, ... без конца (до сброса машины); в лог
//                      каждые 50 — номер последней подтверждённой
//   GET /count         число строк и наибольший k; ?from=A&to=B — строк с k в [A, B]
//   GET /plain         база plain.db без WAL с 10 строками, закрыта
//   GET /delete?from=A&to=B  удалить строки с k в [A, B]
//   GET /check         PRAGMA integrity_check
//   GET /bench?n=N     N транзакций по строке: мс на транзакцию
//   GET /many?from=A&to=B  файлы many/A..B по 100 байт и fsync
//   GET /brim?n=N      N файлов brim/i по 100 байт, потом brim.dat до полного тома
//                      (&dirs=1 — N пустых каталогов: brim/i/in)
//   GET /unbrim        удалить всё в brim/ и fsync: мс или код ошибки
//   GET /brimmed       сколько имён в brim/
//   GET /tree?n=N      каталог tree из N файлов: зафиксировать, перенести в moved,
//                      поменять в нём имена и снова зафиксировать; мс на перенос
//   GET /moved?n=N     всё ли на месте после /tree: ok или что не так
//   GET /fsync?n=N     N раз переписать страницу файла и fsync: мс, медиана и 99-й
//                      процентиль
//   GET /elsewhere?n=N&on=X  N раз: страница в /data без fsync и fsync файла в
//                      /tmp (tmp), в /data (file) или каталога /data (dir); мс
//   GET /churn?mb=N     переписывать /data/churn без конца и без fsync, проход за
//                      проходом, каждый второй — с усечением; номер порции —
//                      в churn.pre до записи и в churn.post после
//   GET /churned       соответствуют ли три файла одному моменту: ok или что не так
//   GET /file?name=F&data=D  записать D во временный файл, fsync, rename в F
//   GET /read?name=F   содержимое F (или 404)
//   GET /volume        /proc/mounts-подобная сводка: что видно в /data
//   GET /write?path=P&data=D  записать D в P (любой путь: запечатывание,
//                      tools/test-seal.sh); ответ — ok или код ошибки
//   GET /link?from=A&to=B, /symlink?from=A&to=B  жёсткая и символьная ссылка
//                      (обход печати, tools/test-seal.sh); ответ — как у /write
//   GET /access?path=P fs.accessSync(P, W_OK): ok или код ошибки (W_OK
//                      по правилам печати, tools/test-seal.sh)
//   GET /exists?path=P yes или no
//   GET /fs?op=ИМЯ&a=P[&b=Q]  операция node:fs (rename, unlink, mkdir, …):
//                      результат, ok или код ошибки (tools/test-isolation.sh)
//   GET /rss           process.memoryUsage().rss, МиБ
//   GET /listen?port=N второй сервер на порту N (вызов после старта,
//                      tools/test-seal.sh)
//   GET /isatty        tty.isatty(1): вызов ioctl (снят печатью)
//   GET /chdir         process.chdir("/tmp"): вызов chdir (снят печатью)
//   GET /nice          os.setPriority(0, 5): setpriority, вне профиля bun
//                      (ответ — ok или код ошибки)
import { Database } from "bun:sqlite";
import fs from "node:fs";
import os from "node:os";
import tty from "node:tty";

// STORE_DIR=/db — то же на хранилище баз (tools/hetzner-recovery.sh).
const DIR = process.env.STORE_DIR ?? "/data";
let db = null;
const open = () => {
  if (db) return db;
  db = new Database(`${DIR}/app.db`, { create: true });
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA synchronous = FULL");
  db.exec("CREATE TABLE IF NOT EXISTS t (k INTEGER PRIMARY KEY, v TEXT NOT NULL)");
  return db;
};
const insert = (k) => open().query("INSERT OR REPLACE INTO t (k, v) VALUES (?, ?)").run(k, `value ${k} `.repeat(20));

const CHURN = 256 << 10;

// Последний шаг мал: свободного на томе остаётся немногим больше запаса ядра.
function brim(n, dirs) {
  fs.mkdirSync(`${DIR}/brim`, { recursive: true });
  for (let i = 0; i < n; i++) {
    if (!dirs) fs.writeFileSync(`${DIR}/brim/${i}`, "x".repeat(100));
    else if (i % 2) fs.mkdirSync(`${DIR}/brim/${i}/in`, { recursive: true });
  }
  const fd = fs.openSync(`${DIR}/brim.dat`, "w");
  fs.fsyncSync(fd);
  let size = 0;
  for (const step of [64 << 20, 8 << 20, 1 << 20, 128 << 10]) {
    const data = new Uint8Array(step).fill(size + 1);
    for (;;) {
      try {
        fs.writeSync(fd, data, 0, step, size);
        fs.fsyncSync(fd);
        size += step;
      } catch {
        fs.ftruncateSync(fd, size);
        fs.fsyncSync(fd);
        break;
      }
    }
  }
  fs.closeSync(fd);
  return size;
}

function unbrim() {
  for (const { name } of fs.readdirSync(`${DIR}/brim`, { withFileTypes: true })) {
    const path = `${DIR}/brim/${name}`;
    if (!fs.statSync(path).isDirectory()) fs.unlinkSync(path);
    else {
      fs.rmdirSync(`${path}/in`);
      fs.rmdirSync(path);
    }
  }
  const fd = fs.openSync(`${DIR}/brim.dat`, "r");
  const from = performance.now();
  fs.fsyncSync(fd);
  fs.closeSync(fd);
  return Math.round(performance.now() - from);
}

const marker = (fd, n) => fs.writeSync(fd, String(n).padStart(16), 0);

// Порция p прохода g заполнена числом g; порции нумеруются подряд.
async function churn(chunks) {
  const [file, pre, post] = ["churn", "churn.pre", "churn.post"].map((name) => fs.openSync(`${DIR}/${name}`, "w"));
  for (let pass = 1; ; pass++) {
    const chunk = new Uint32Array(CHURN / 4).fill(pass);
    for (let p = 0; p < chunks; p++) {
      marker(pre, pass * chunks + p + 1);
      if (p === 0 && pass % 2) fs.ftruncateSync(file, 0);
      fs.writeSync(file, chunk, 0, CHURN, p * CHURN);
      marker(post, pass * chunks + p + 1);
      if (p % 16 === 0) await Bun.sleep(0);
    }
    if (pass % 10 === 0) console.log(`churn pass ${pass}`);
  }
}

function churned(chunks) {
  const data = fs.readFileSync(`${DIR}/churn`);
  const [pre, post] = ["pre", "post"].map((name) => Number(fs.readFileSync(`${DIR}/churn.${name}`, "utf8")));
  const passes = [];
  for (let at = 0; at < data.length; at += CHURN) {
    const part = new Uint32Array(data.buffer, data.byteOffset + at, Math.min(CHURN, data.length - at) / 4);
    if (part.length !== CHURN / 4) return `length ${data.length}`;
    if (part.some((v) => v !== part[0])) return `chunk ${passes.length} is torn`;
    passes.push(part[0]);
  }
  // Усечённый файл: запись нового прохода ещё не началась.
  if (passes.length === 0) return post % chunks === 0 ? "ok empty" : `empty file after ${post}`;
  const current = passes[0];
  const done = passes.filter((pass) => pass === current).length;
  const rest = passes.slice(done);
  if (rest.some((pass) => pass !== current - 1)) return `passes ${[...new Set(passes)]}`;
  if (rest.length && passes.length !== chunks) return `length ${data.length}`;
  const last = current * chunks + done;
  if (last < post || last > pre) return `chunk ${last} outside ${post}..${pre}`;
  return `ok ${last}`;
}

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const url = new URL(req.url);
    const q = (name) => url.searchParams.get(name);
    try {
      switch (url.pathname) {
        case "/init": {
          const mode = open().query("PRAGMA journal_mode").get();
          return new Response(`ok ${JSON.stringify(mode)}\n`);
        }
        case "/insert":
          insert(Number(q("k")));
          return new Response("ok\n");
        case "/burst": {
          let k = Number(q("from"));
          // Без ответа: машину сбросят посреди этого цикла.
          (async () => {
            for (;;) {
              insert(k);
              if (k % 50 === 0) console.log(`burst acked ${k}`);
              k++;
              if (k % 10 === 0) await Bun.sleep(0);
            }
          })();
          return new Response("started\n");
        }
        case "/count": {
          if (q("from") !== null) {
            const r = open().query("SELECT count(*) AS n FROM t WHERE k BETWEEN ? AND ?").get(Number(q("from")), Number(q("to")));
            return new Response(`${r.n}\n`);
          }
          const r = open().query("SELECT count(*) AS n, max(k) AS m FROM t").get();
          return new Response(`${r.n} ${r.m}\n`);
        }
        case "/plain": {
          const plain = new Database(`${DIR}/plain.db`, { create: true });
          plain.exec("CREATE TABLE t (k INTEGER PRIMARY KEY)");
          for (let k = 0; k < 10; k++) plain.query("INSERT INTO t VALUES (?)").run(k);
          plain.close();
          return new Response("ok\n");
        }
        case "/delete":
          open().query("DELETE FROM t WHERE k BETWEEN ? AND ?").run(Number(q("from")), Number(q("to")));
          return new Response("ok\n");
        case "/brim":
          return new Response(`${brim(Number(q("n")), q("dirs"))}\n`);
        case "/unbrim":
          return new Response(`${unbrim()}\n`);
        case "/brimmed":
          return new Response(`${fs.readdirSync(`${DIR}/brim`).length}\n`);
        case "/check": {
          const r = open().query("PRAGMA integrity_check").get();
          return new Response(`${r.integrity_check}\n`);
        }
        case "/bench": {
          const n = Number(q("n") ?? 100);
          const base = 1_000_000;
          const t = performance.now();
          for (let i = 0; i < n; i++) insert(base + i);
          return new Response(`${((performance.now() - t) / n).toFixed(2)}\n`);
        }
        case "/tree": {
          const sync = () => {
            const fd = fs.openSync(`${DIR}/tree.sync`, "w");
            fs.fsyncSync(fd);
            fs.closeSync(fd);
          };
          for (let i = 0; i < Number(q("n")); i++) {
            const dir = `${DIR}/tree/d${i % 20}/in`;
            if (i < 20) fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(`${dir}/f${i}`, `file ${i}`);
          }
          sync();
          const start = performance.now();
          fs.renameSync(`${DIR}/tree`, `${DIR}/moved`);
          const ms = performance.now() - start;
          // Имена, которые менялись до и после переноса, — в той же фиксации.
          fs.unlinkSync(`${DIR}/moved/d0/in/f0`);
          fs.renameSync(`${DIR}/moved/d1/in`, `${DIR}/moved/d1/out`);
          fs.writeFileSync(`${DIR}/moved/new`, "new");
          fs.mkdirSync(`${DIR}/tree`);
          fs.writeFileSync(`${DIR}/tree/second`, "second");
          sync();
          return new Response(`${ms.toFixed(2)}\n`);
        }
        case "/moved": {
          const n = Number(q("n"));
          const names = fs.readdirSync(`${DIR}/moved`, { recursive: true });
          // 20 каталогов, в каждом ещё один, файлы без одного удалённого и new.
          if (names.length !== 40 + n) return new Response(`${names.length} names\n`);
          for (let i = 1; i < n; i++) {
            const file = `${DIR}/moved/d${i % 20}/${i % 20 === 1 ? "out" : "in"}/f${i}`;
            if (fs.readFileSync(file, "utf8") !== `file ${i}`) return new Response(`content of ${file}\n`);
          }
          if (fs.readdirSync(`${DIR}/tree`).join() !== "second") return new Response("tree is not the new one\n");
          return new Response("ok\n");
        }
        case "/many": {
          fs.mkdirSync(`${DIR}/many`, { recursive: true });
          const text = "x".repeat(100);
          for (let i = Number(q("from")); i < Number(q("to")); i++) {
            fs.writeFileSync(`${DIR}/many/${i}`, text);
            if (i % 500 === 0) await Bun.sleep(0);
          }
          const fd = fs.openSync(DIR, "r");
          fs.fsyncSync(fd);
          fs.closeSync(fd);
          return new Response("ok\n");
        }
        case "/fsync": {
          const page = new Uint8Array(4096);
          const fd = fs.openSync(`${DIR}/page`, "w");
          const took = [];
          for (let i = 0; i < Number(q("n")); i++) {
            const t = performance.now();
            page.fill(i + 1);
            fs.writeSync(fd, page, 0, page.length, 0);
            fs.fsyncSync(fd);
            took.push(performance.now() - t);
          }
          fs.closeSync(fd);
          took.sort((a, b) => a - b);
          const at = (part) => took[Math.floor((took.length - 1) * part)].toFixed(2);
          return new Response(`${at(0.5)} ${at(0.99)}\n`);
        }
        case "/elsewhere": {
          const page = new Uint8Array(4096);
          const data = fs.openSync(`${DIR}/elsewhere`, "w");
          const on = { tmp: ["/tmp/elsewhere", "w"], file: [`${DIR}/elsewhere`, "r+"], dir: [DIR, "r"] };
          const synced = fs.openSync(...on[q("on")]);
          const t = performance.now();
          for (let i = 0; i < Number(q("n")); i++) {
            page.fill(i + 1);
            fs.writeSync(data, page, 0, page.length, 0);
            fs.fsyncSync(synced);
          }
          const ms = performance.now() - t;
          fs.closeSync(synced);
          fs.closeSync(data);
          return new Response(`${Math.ceil(ms)}\n`);
        }
        case "/file": {
          const name = `${DIR}/${q("name")}`;
          const tmp = `${name}.tmp`;
          const fd = fs.openSync(tmp, "w");
          fs.writeSync(fd, q("data"));
          fs.fsyncSync(fd);
          fs.closeSync(fd);
          fs.renameSync(tmp, name);
          const dir = fs.openSync(DIR, "r");
          fs.fsyncSync(dir);
          fs.closeSync(dir);
          return new Response("ok\n");
        }
        case "/read": {
          const name = `${DIR}/${q("name")}`;
          if (!fs.existsSync(name)) return new Response("missing\n", { status: 404 });
          return new Response(fs.readFileSync(name, "utf8"));
        }
        case "/volume":
          return new Response(fs.readdirSync(DIR).sort().join("\n") + "\n");
        case "/fill": {
          // mb МиБ случайных байт (нулевые страницы стали бы дырами).
          const chunk = crypto.getRandomValues(new Uint8Array(1 << 20));
          const fd = fs.openSync(`${DIR}/${q("name")}`, "w");
          for (let i = 0; i < Number(q("mb")); i++) fs.writeSync(fd, chunk);
          fs.closeSync(fd);
          return new Response("ok\n");
        }
        case "/churn":
          churn(Number(q("mb")) * 4).catch((e) => console.log(`churn failed: ${e?.code ?? e}`));
          return new Response("started\n");
        case "/churned":
          return new Response(`${churned(Number(q("mb")) * 4)}\n`);
        case "/rm":
          fs.unlinkSync(`${DIR}/${q("name")}`);
          return new Response("ok\n");
        case "/write":
          try {
            fs.writeFileSync(q("path"), q("data") ?? "");
            return new Response("ok\n");
          } catch (e) {
            return new Response(`${e?.code ?? "error"}\n`, { status: 403 });
          }
        case "/link":
        case "/symlink":
          try {
            (url.pathname === "/link" ? fs.linkSync : fs.symlinkSync)(q("from"), q("to"));
            return new Response("ok\n");
          } catch (e) {
            return new Response(`${e?.code ?? "error"}\n`, { status: 403 });
          }
        // Любая операция с файлами: ?op=ИМЯ&a=путь[&b=…], ответ — результат
        // или код ошибки.
        case "/fs": {
          const [a, b] = [q("a"), q("b")];
          const ops = {
            rename: () => fs.renameSync(a, b),
            unlink: () => fs.unlinkSync(a),
            rmdir: () => fs.rmdirSync(a),
            mkdir: () => fs.mkdirSync(a),
            mkdirp: () => fs.mkdirSync(a, { recursive: true }),
            truncate: () => fs.truncateSync(a, 0),
            chmod: () => fs.chmodSync(a, 0o777),
            append: () => fs.appendFileSync(a, b),
            create: () => fs.closeSync(fs.openSync(a, "wx")),
            stat: () => fs.statSync(a).size,
            names: () => [a, b].map((p) => fs.statSync(p)).map((s) => `${(s.mode & 0o777).toString(8)}/${s.nlink}`).join(" ")
              + (fs.statSync(a).ino === fs.statSync(b).ino ? " same" : " different"),
            mtime: () => fs.statSync(a).mtimeMs,
            utimes: () => fs.utimesSync(a, Number(b), Number(b)),
            read: () => fs.readFileSync(a, "utf8").trim(),
            list: () => fs.readdirSync(a).sort().join(" "),
          };
          try {
            return new Response(`${ops[q("op")]() ?? "ok"}\n`);
          } catch (e) {
            return new Response(`${e?.code ?? "error"}\n`);
          }
        }
        case "/rss":
          return new Response(`${process.memoryUsage().rss >> 20}\n`);
        case "/access":
          try {
            fs.accessSync(q("path"), fs.constants.W_OK);
            return new Response("ok\n");
          } catch (e) {
            return new Response(`${e?.code ?? "error"}\n`, { status: 403 });
          }
        case "/exists":
          return new Response(fs.existsSync(q("path")) ? "yes\n" : "no\n");
        case "/isatty":
          return new Response(`${tty.isatty(1)}\n`);
        case "/chdir":
        case "/nice":
          try {
            if (url.pathname === "/chdir") process.chdir("/tmp");
            else os.setPriority(0, 5);
            return new Response("ok\n");
          } catch (e) {
            return new Response(`${e?.code ?? "error"}\n`, { status: 403 });
          }
        case "/listen":
          Bun.serve({ port: Number(q("port")), fetch: () => new Response("second\n") });
          return new Response("listening\n");
      }
      return new Response("not found\n", { status: 404 });
    } catch (e) {
      return new Response(`error ${e?.code ?? ""} ${e?.message ?? e}\n`, { status: 500 });
    }
  },
});
console.log("volume app listening");
