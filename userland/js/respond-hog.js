// Нарушитель в замере отзывчивости (tools/hetzner-respond.sh). Работу ведут
// потоки, главный поток отвечает: программа нагружает машину, но не зависла.
//   GET /do?what=X&s=N   N секунд делать X; ответ — сразу
//     cpu      вычисления на всех ядрах
//     sys      частые системные вызовы на всех ядрах
//     loop     короткие соединения с самой собой через 127.0.0.1
//     meta     создание, переименование и удаление пустых файлов в /tmp
//     rfiles, rdb   чтение случайных мегабайт набора из /files, /db
//     wfiles, wdb   запись по кругу в /files (новые файлы), /db
//     wsync    то же, что wfiles, и fsync каждого файла: на Linux запись доходит до
//              диска, а не удаляется в кэше раньше
//     hash     сумма SHA-256 по мегабайту: процессор без диска
//   GET /exit            завершиться с ошибкой
//   GET /prepare?mib=N   создать наборы для чтения (больше памяти машины)
//   GET /count           сколько сделано с прошлого вопроса и состояние
//   GET /blob            1 МиБ: трафик создаёт генератор
import fs from "node:fs";
import os from "node:os";

const PART = 256; // МиБ в одном файле набора
const body = `
const fs = require("node:fs");
const crypto = require("node:crypto");
const MIB = 1 << 20;
const buf = crypto.randomBytes(MIB);
const PART = ${PART};
const self_url = "http://127.0.0.1:${Number(process.env.PORT)}/";
const open = new Map();
const get = (path, how) => {
  if (!open.has(path)) open.set(path, fs.openSync(path, how));
  return open.get(path);
};
let n = 0;
const step = {
  cpu() { let h = 0; for (let i = 0; i < 3e6; i++) h = (Math.imul(h, 31) + i) | 0; n += h === 1 ? 2 : 1; },
  sys() { for (let i = 0; i < 500; i++) fs.fstatSync(0, { throwIfNoEntry: false }); n += 500; },
  async loop() {
    await Promise.all(Array.from({ length: 16 }, () =>
      fetch(self_url, { headers: { connection: "close" } }).then((r) => r.arrayBuffer())));
    n += 16;
  },
  meta(id) {
    for (let i = 0; i < 50; i++) {
      const path = "/tmp/m" + process.pid + "-" + id + "-" + (n++ % 512);
      fs.closeSync(fs.openSync(path, "w"));
      fs.renameSync(path, path + "x");
      fs.unlinkSync(path + "x");
    }
  },
  read(dir, parts) {
    const f = get(dir + "/set" + Math.floor(Math.random() * parts), "r");
    fs.readSync(f, buf, 0, MIB, Math.floor(Math.random() * PART) * MIB); n++;
  },
  wdb(id) { fs.writeSync(get("/db/ring" + id, "w"), buf, 0, MIB, (n++ % 64) * MIB); },
  hash() { crypto.createHash("sha256").update(buf).digest(); n++; },
  wsync(id) { step.wfiles(id, true); },
  wfiles(id, sync) {
    const path = "/files/ring" + id + "-" + (n++ % 8);
    try { fs.unlinkSync(path); } catch {}
    const f = fs.openSync(path, "w");
    for (let i = 0; i < 8; i++) fs.writeSync(f, buf);
    if (sync === true) fs.fsyncSync(f);
    fs.closeSync(f);
  },
};
onmessage = async ({ data: { what, until, id, parts } }) => {
  n = 0;
  let why = "ok";
  try {
    while (Date.now() < until) {
      const slice = Date.now() + 50;
      while (Date.now() < slice) {
        if (what === "rfiles") step.read("/files", parts);
        else if (what === "rdb") step.read("/db", parts);
        else await step[what](id);
      }
      await new Promise((r) => setTimeout(r, 0));
    }
  } catch (e) { why = String(e.code ?? e); }
  postMessage({ n, why });
};
`;
const url = URL.createObjectURL(new Blob([body], { type: "application/javascript" }));
const cpus = Number(process.env.WORKERS ?? os.availableParallelism());
let count = 0;
let why = "ok";
const start = () => {
  const w = new Worker(url);
  w.onmessage = ({ data }) => {
    count += data.n;
    if (data.why !== "ok") why = data.why;
  };
  w.onerror = (e) => (why = String(e.message));
  return w;
};
const workers = Array.from({ length: Math.max(cpus, process.env.DISKS ? 4 : 1) }, start);
const blob = crypto.getRandomValues(new Uint8Array(1 << 20));
let parts = 0;

const prepare = async (mib) => {
  parts = Math.ceil(mib / PART);
  for (const dir of ["/files", "/db"]) {
    for (let p = 0; p < parts; p++) {
      const f = fs.openSync(`${dir}/set${p}`, "w");
      for (let i = 0; i < PART; i++) {
        fs.writeSync(f, blob);
        if (i % 8 === 0) await Bun.sleep(0);
      }
      fs.fsyncSync(f);
      fs.closeSync(f);
    }
  }
};
let ready = "none";

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 120,
  fetch(req) {
    const at = new URL(req.url);
    const q = (name) => at.searchParams.get(name);
    switch (at.pathname) {
      case "/do": {
        const what = q("what");
        const until = Date.now() + Number(q("s")) * 1000;
        const disk = /^[rw]/.test(what);
        workers.slice(0, disk ? workers.length : cpus).forEach((w, id) => w.postMessage({ what, until, id, parts }));
        return new Response("ok\n");
      }
      case "/prepare":
        ready = "busy";
        prepare(Number(q("mib"))).then(() => (ready = "done"), (e) => (ready = `failed ${e.code ?? e}`));
        return new Response("ok\n");
      case "/count": {
        const was = `${count} ${why} ${ready}\n`;
        [count, why] = [0, "ok"];
        return new Response(was);
      }
      case "/exit":
        process.exit(1);
      case "/blob":
        return new Response(blob);
    }
    return new Response("ok\n");
  },
});
console.log("respond-hog: listening");
