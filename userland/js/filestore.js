// Приложение проверки хранилища /files (этап 17, tools/test-files.sh).
//   PUT /up/ИМЯ?way=W  тело запроса — в /files/ИМЯ одним из способов: write
//                      (Bun.write), writer (Bun.file().writer()), stream
//                      (createWriteStream), sync (writeSync по 64 КиБ и
//                      fsync), copy (через /tmp и copyFile), temp (временное
//                      имя и rename). Ответ — когда файл на диске (saved)
//   POST /form         multipart/form-data: поле file — в /files/form-ИМЯ
//   GET /get/ИМЯ       файл (Bun отдаёт его через sendfile)
//   GET /send/ИМЯ      X-Accel-Redirect: файл шлёт входная точка
//   GET /sum/ИМЯ       sha256 чтением потоком
//   GET /ls?d=КАТАЛОГ  имена с длиной
//   GET /rules         правила записи и чтения: ok или что не так
//   GET /fill?kb=N[&from=I&count=C]  файлы fill-I… по N КиБ до ошибки: номер
//                      следующего и код; не больше C файлов — тогда код «more»
//   GET /names         пустые файлы до ошибки: число и код
//   GET /hold?name=F   открыть F на запись, записать и не закрывать
//   GET /held          fsync и закрытие последнего такого файла: ok или код
//   GET /saved/ИМЯ     fsync готового файла: ok или код ошибки
//   GET /moved?from=A&to=B  перенести и сохранить: ok или код ошибки
//   GET /fs?op=ИМЯ&a=P[&b=Q]  операция node:fs: результат, ok или код ошибки
import fs from "node:fs";
import fsp from "node:fs/promises";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";

const root = "/files";
const held = [];

const ways = {
  write: (path, body) => Bun.write(path, new Response(body)),
  async writer(path, body) {
    const w = Bun.file(path).writer();
    for await (const chunk of body) {
      w.write(chunk);
      await w.flush();
    }
    await w.end();
  },
  stream: (path, body) => pipeline(Readable.fromWeb(body), fs.createWriteStream(path)),
  async sync(path, body) {
    const fd = fs.openSync(path, "w");
    for await (const chunk of body)
      for (let at = 0; at < chunk.length; at += 65536) {
        let part = chunk.subarray(at, at + 65536);
        while (part.length) part = part.subarray(fs.writeSync(fd, part));
      }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
  },
  async copy(path, body) {
    const tmp = `/tmp/${crypto.randomUUID()}`;
    await Bun.write(tmp, new Response(body));
    await fsp.copyFile(tmp, path);
    await fsp.unlink(tmp);
  },
  async temp(path, body) {
    const tmp = `${path}.${crypto.randomUUID()}.part`;
    await Bun.write(tmp, new Response(body));
    await fsp.rename(tmp, path);
  },
};

// Bun закрывает файл в другом потоке, после ответа Bun.write; подтверждать
// запись клиенту можно после fsync.
async function saved(path) {
  const f = await fsp.open(path, "r");
  try {
    await f.sync();
  } finally {
    await f.close();
  }
}

const code = (f) => {
  try {
    f();
    return "ok";
  } catch (e) {
    return e.code ?? String(e);
  }
};

function rules() {
  const bad = [];
  const is = (what, got, want) => got === want || bad.push(`${what}: ${got}, а не ${want}`);
  const p = `${root}/rules`;
  fs.rmSync(p, { recursive: true, force: true });
  is("mkdir", code(() => fs.mkdirSync(p)), "ok");
  is("mkdir ещё раз", code(() => fs.mkdirSync(p)), "EEXIST");
  is("нет каталога", code(() => fs.writeFileSync(`${p}/no/a`, "x")), "ENOENT");
  const read = (name) => fs.readFileSync(`${p}/${name}`, "utf8");

  // Имя появляется при закрытии.
  let fd = fs.openSync(`${p}/a`, "w");
  fs.writeSync(fd, "hello ");
  is("незакрытый виден", code(() => fs.statSync(`${p}/a`)), "ENOENT");
  is("запись не в конец", code(() => fs.writeSync(fd, "x", 1)), "EPERM");
  is("запись в конец по месту", code(() => fs.writeSync(fd, "world", 6)), "ok");
  is("fstat недописанного", fs.fstatSync(fd).size, 11);
  is("усечение", code(() => fs.ftruncateSync(fd, 3)), "EPERM");
  fs.closeSync(fd);
  is("содержимое", read("a"), "hello world");

  // fsync завершает файл, дальше он неизменяем.
  fd = fs.openSync(`${p}/b`, "w");
  fs.writeSync(fd, "done");
  fs.fsyncSync(fd);
  is("после fsync виден", read("b"), "done");
  is("запись после fsync", code(() => fs.writeSync(fd, "x")), "EPERM");
  is("close после fsync", code(() => fs.closeSync(fd)), "ok");

  // Замена — атомарно, при закрытии; открытый прежний читается.
  const old = fs.openSync(`${p}/a`, "r");
  fd = fs.openSync(`${p}/a`, "w");
  fs.writeSync(fd, "new");
  is("прежний до закрытия", read("a"), "hello world");
  fs.closeSync(fd);
  is("новый", read("a"), "new");
  const buf = Buffer.alloc(32);
  is("открытый прежний", buf.toString("utf8", 0, fs.readSync(old, buf, 0, 32, 6)), "world");
  fs.closeSync(old);

  is("дописывание", code(() => fs.appendFileSync(`${p}/a`, "x")), "EPERM");
  is("truncate по имени", code(() => fs.truncateSync(`${p}/a`, 1)), "EPERM");
  fd = fs.openSync(`${p}/a`, "r+");
  fs.writeSync(fd, "N");
  is("r+ короче прежнего", code(() => fs.fsyncSync(fd)), "EPERM");
  fs.closeSync(fd);
  is("прежний цел", read("a"), "new");
  is("wx", code(() => fs.writeFileSync(`${p}/a`, "x", { flag: "wx" })), "EEXIST");
  is("запись открытого на чтение", code(() => {
    const r = fs.openSync(`${p}/a`, "r");
    try {
      fs.writeSync(r, "x");
    } finally {
      fs.closeSync(r);
    }
  }), "EBADF");

  // Имена.
  is("writeFile поверх каталога", code(() => fs.writeFileSync(`${p}`, "x")), "EISDIR");
  is("rename с заменой", code(() => fs.renameSync(`${p}/b`, `${p}/a`)), "ok");
  is("после rename", read("a"), "done");
  is("из /files в /data", code(() => fs.renameSync(`${p}/a`, "/data/a")), "EXDEV");
  is("symlink", code(() => fs.symlinkSync("a", `${p}/l`)), "EPERM");
  is("link", code(() => fs.linkSync(`${p}/a`, `${p}/l`)), "EPERM");
  is("chmod", code(() => fs.chmodSync(`${p}/a`, 0o600)), "ok");
  is("каталог как файл", code(() => fs.readFileSync(p)), "EISDIR");
  is("файл как каталог", code(() => fs.statSync(`${p}/a/b`)), "ENOTDIR");
  is("файл с / в конце", code(() => fs.statSync(`${p}/a/`)), "ENOTDIR");
  is("открыть файл с / в конце", code(() => fs.readFileSync(`${p}/a/`)), "ENOTDIR");
  is("удалить файл с / в конце", code(() => fs.unlinkSync(`${p}/a/`)), "ENOTDIR");
  is("каталог с / в конце", code(() => fs.statSync(`${p}/`)), "ok");
  is("rmdir непустого", code(() => fs.rmdirSync(p)), "ENOTEMPTY");
  fs.writeFileSync(`${p}/empty`, "");
  is("пустой файл", fs.statSync(`${p}/empty`).size, 0);
  for (let i = 0; i < 300; i++) fs.mkdirSync(`${p}/d/${i}/x`, { recursive: true });
  is("имён в каталоге", fs.readdirSync(`${p}/d`).length, 300);
  is("список", fs.readdirSync(p).sort().join(), "a,d,empty");
  is("корень", fs.readdirSync("/").includes("files"), true);
  is("..", code(() => fs.statSync(`${p}/../../files/rules/a`)), "ok");
  process.chdir(p);
  is("относительный путь", fs.readFileSync("a", "utf8"), "done");
  process.chdir("/");
  const when = new Date(1_600_000_000_000);
  fd = fs.openSync(`${p}/t`, "w");
  fs.futimesSync(fd, when, when);
  fs.closeSync(fd);
  is("mtime", fs.statSync(`${p}/t`).mtimeMs, when.getTime());
  is("rm -r", code(() => fs.rmSync(p, { recursive: true })), "ok");
  is("после rm", code(() => fs.statSync(p)), "ENOENT");
  return bad.length ? bad.join("\n") : "ok";
}

const until = (f, from = 0, count = Infinity) => {
  let n = from;
  for (; n - from < count; n++) {
    const r = code(() => f(n));
    if (r !== "ok") return `${n} ${r}`;
  }
  return `${n} more`;
};

const server = Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  hostname: "0.0.0.0",
  idleTimeout: 255,
  maxRequestBodySize: 1 << 30,
  async fetch(req) {
    const url = new URL(req.url);
    const q = url.searchParams;
    const [, op, ...rest] = url.pathname.split("/");
    const path = `${root}/${decodeURIComponent(rest.join("/"))}`;
    try {
      switch (op) {
        case "up":
          await ways[q.get("way") ?? "write"](path, req.body ?? new Blob([]).stream());
          await saved(path);
          return new Response("ok\n");
        case "form": {
          const file = (await req.formData()).get("file");
          await Bun.write(`${root}/form-${file.name}`, file);
          return new Response("ok\n");
        }
        case "get":
          return new Response(Bun.file(path));
        case "send":
          return new Response(null, {
            headers: {
              "X-Accel-Redirect": `${root}/${rest.join("/")}`,
              "Content-Disposition": "attachment",
            },
          });
        case "sum": {
          const h = new Bun.CryptoHasher("sha256");
          for await (const chunk of fs.createReadStream(path, { highWaterMark: 1 << 18 })) h.update(chunk);
          return new Response(h.digest("hex") + "\n");
        }
        case "ls": {
          const dir = `${root}/${q.get("d") ?? ""}`;
          const names = fs.readdirSync(dir).sort();
          return new Response(names.map((n) => `${n} ${fs.statSync(`${dir}/${n}`).size}\n`).join(""));
        }
        case "rules":
          return new Response(rules() + "\n");
        case "fill": {
          const data = new Uint8Array(Number(q.get("kb")) << 10).fill(7);
          const fill = (n) => fs.writeFileSync(`${root}/fill-${n}`, data);
          const from = Number(q.get("from") ?? 0);
          return new Response(until(fill, from, Number(q.get("count") ?? Infinity)) + "\n");
        }
        case "names":
          return new Response(until((n) => fs.writeFileSync(`${root}/name-${n}`, "")) + "\n");
        case "hold": {
          const fd = fs.openSync(`${root}/${q.get("name")}`, "w");
          fs.writeSync(fd, new Uint8Array(1 << 20));
          held.push(fd);
          return new Response("ok\n");
        }
        case "saved":
          await saved(path);
          return new Response("ok\n");
        case "moved": {
          const to = `${root}/${q.get("to")}`;
          fs.renameSync(`${root}/${q.get("from")}`, to);
          await saved(to);
          return new Response("ok\n");
        }
        case "held": {
          const fd = held.pop();
          const synced = code(() => fs.fsyncSync(fd));
          code(() => fs.closeSync(fd));
          return new Response(`${synced}\n`);
        }
        case "fs": {
          const r = fs[`${q.get("op")}Sync`](q.get("a"), ...(q.has("b") ? [q.get("b")] : []));
          return new Response(`${r === undefined ? "ok" : Array.isArray(r) ? r.join(" ") : r}\n`);
        }
      }
      return new Response("files app\n", { status: op ? 404 : 200 });
    } catch (e) {
      return new Response(`${e.code ?? e}\n`, { status: 500 });
    }
  },
});
console.log(`files app listening on ${server.port}`);
