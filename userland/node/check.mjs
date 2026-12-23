// Node.js на WS-OS: проверки стандартной библиотеки (tools/test-node.sh,
// трасса — tools/node-trace.sh). Строка на проверку, в конце — код выхода.
import assert from "node:assert/strict";
import child from "node:child_process";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import http2 from "node:http2";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import tls from "node:tls";
import { setTimeout as sleep } from "node:timers/promises";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import zlib from "node:zlib";
import { promisify } from "node:util";
import { DatabaseSync } from "node:sqlite";

if (!isMainThread) {
  // Поток: счёт и ответ, ожидание на общей памяти.
  const shared = new Int32Array(workerData);
  let x = 0;
  for (let i = 0; i < 3e6; i++) x = (x * 31 + i) >>> 0;
  Atomics.add(shared, 0, 1);
  Atomics.notify(shared, 0);
  parentPort.postMessage(x);
} else {
  const dir = process.env.CHECK_DIR ?? "/tmp";
  // На WS-OS порты — из манифеста (CHECK_PORT и следующие), на хосте — любые.
  let next = Number(process.env.CHECK_PORT ?? 0);
  const listen = (server) =>
    new Promise((ok, no) => server.once("error", no).listen(next && next++, "127.0.0.1", () => ok(server.address().port)));
  let bad = 0;
  const check = async (name, f) => {
    try {
      console.log(`ok ${name}: ${(await f()) ?? "ok"}`);
    } catch (e) {
      bad++;
      console.log(`FAIL ${name}: ${e?.stack?.split("\n").slice(0, 3).join(" | ") ?? e}${e?.cause ? ` | cause: ${e.cause.code ?? ""} ${e.cause.message ?? e.cause}` : ""}`);
    }
  };

  await check("version", () => `node ${process.version}, v8 ${process.versions.v8}, ${os.availableParallelism()} cpu, ${os.totalmem() >> 20} MiB`);
  await check("title", () => {
    // libuv пишет заголовок поверх строк argv: не подряд — затёр бы стек.
    process.title = "wsos-check";
    if (process.title !== "wsos-check") throw new Error(process.title);
    return process.title;
  });
  await check("jit", () => {
    let x = 0;
    for (let i = 0; i < 2e7; i++) x = (x + i * 7) | 0;
    return x;
  });
  await check("wasm", async () => {
    const bytes = Uint8Array.from([0, 97, 115, 109, 1, 0, 0, 0, 1, 7, 1, 96, 2, 127, 127, 1, 127, 3, 2, 1, 0, 7, 7, 1, 3, 97, 100, 100, 0, 0, 10, 9, 1, 7, 0, 32, 0, 32, 1, 106, 11]);
    const { instance } = await WebAssembly.instantiate(bytes);
    assert.equal(instance.exports.add(2, 40), 42);
  });
  await check("timers", async () => {
    const h = monitorEventLoopDelay({ resolution: 10 });
    h.enable();
    const t = performance.now();
    await sleep(100);
    const passed = performance.now() - t;
    h.disable();
    assert.ok(passed >= 98 && passed < 1000, `${passed}`);
    return `${passed.toFixed(1)} ms`;
  });
  await check("fs", async () => {
    const base = `${dir}/check-${process.pid}`;
    await fsp.mkdir(`${base}/a/b`, { recursive: true });
    await fsp.writeFile(`${base}/a/b/f`, "привет");
    await fsp.appendFile(`${base}/a/b/f`, " мир");
    assert.equal(await fsp.readFile(`${base}/a/b/f`, "utf8"), "привет мир");
    await fsp.copyFile(`${base}/a/b/f`, `${base}/copy`);
    await fsp.rename(`${base}/copy`, `${base}/moved`);
    await fsp.symlink("moved", `${base}/link`);
    assert.equal(await fsp.realpath(`${base}/link`), fs.realpathSync(`${base}/moved`));
    await fsp.chmod(`${base}/moved`, 0o600);
    await fsp.utimes(`${base}/moved`, 1, 2);
    assert.equal((await fsp.stat(`${base}/moved`)).mtimeMs, 2000);
    const f = await fsp.open(`${base}/moved`, "r+");
    await f.write("П", 0);
    await f.sync();
    await f.datasync();
    await f.truncate(4);
    await f.close();
    assert.equal(fs.readFileSync(`${base}/moved`, "utf8"), "Пр");
    assert.deepEqual((await fsp.readdir(base, { recursive: true })).sort(), ["a", "a/b", "a/b/f", "link", "moved"]);
    await fsp.cp(`${base}/a`, `${base}/c`, { recursive: true });
    await fsp.access(`${base}/c/b/f`);
    const tmp = await fsp.mkdtemp(`${base}/t-`);
    await fsp.rm(base, { recursive: true });
    assert.ok(!fs.existsSync(tmp));
  });
  await check("streams", async () => {
    const path = `${dir}/stream-${process.pid}`;
    const data = crypto.randomBytes(8 << 20);
    await pipeline(Readable.from([data]), zlib.createGzip({ level: 1 }), fs.createWriteStream(path));
    const h = crypto.createHash("sha256");
    await pipeline(fs.createReadStream(path), zlib.createGunzip(), h);
    fs.unlinkSync(path);
    assert.equal(h.digest("hex"), crypto.createHash("sha256").update(data).digest("hex"));
  });
  await check("zlib", async () => {
    const data = Buffer.from("текст ".repeat(10000));
    for (const [pack, unpack] of [["gzip", "gunzip"], ["brotliCompress", "brotliDecompress"], ["zstdCompress", "zstdDecompress"]])
      assert.ok((await promisify(zlib[unpack])(await promisify(zlib[pack])(data))).equals(data), pack);
  });
  await check("crypto", async () => {
    const key = await promisify(crypto.scrypt)("p", "salt", 32);
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", key, iv);
    const sealed = Buffer.concat([c.update("тайна"), c.final()]);
    const d = crypto.createDecipheriv("aes-256-gcm", key, iv).setAuthTag(c.getAuthTag());
    assert.equal(d.update(sealed, undefined, "utf8") + d.final("utf8"), "тайна");
    const pair = await promisify(crypto.generateKeyPair)("ed25519");
    assert.ok(crypto.verify(null, Buffer.from("x"), pair.publicKey, crypto.sign(null, Buffer.from("x"), pair.privateKey)));
    await crypto.subtle.digest("SHA-512", Buffer.from("x"));
    return crypto.randomUUID();
  });
  await check("workers", async () => {
    const shared = new SharedArrayBuffer(4);
    const run = () =>
      new Promise((ok, no) => {
        const w = new Worker(new URL(import.meta.url), { workerData: shared });
        w.once("message", ok).once("error", no);
      });
    const results = await Promise.all([run(), run(), run(), run()]);
    assert.equal(new Set(results).size, 1);
    assert.equal(new Int32Array(shared)[0], 4);
  });
  await check("http", async () => {
    const server = http.createServer(async (req, res) => {
      const body = [];
      for await (const chunk of req) body.push(chunk);
      res.setHeader("x-method", req.method);
      res.end(Buffer.concat(body));
    });
    const port = await listen(server);
    const url = `http://127.0.0.1:${port}/`;
    const answers = await Promise.all(
      Array.from({ length: 50 }, (_, i) => fetch(url, { method: "POST", body: `тело ${i}` }).then((r) => r.text())),
    );
    assert.equal(answers[49], "тело 49");
    const agent = new http.Agent({ keepAlive: true });
    const big = Buffer.alloc(3 << 20, 1);
    const size = await new Promise((ok, no) => {
      const req = http.request(url, { method: "PUT", agent }, async (res) => {
        let n = 0;
        for await (const chunk of res) n += chunk.length;
        ok(n);
      });
      req.on("error", no).end(big);
    });
    assert.equal(size, big.length);
    agent.destroy();
    server.closeAllConnections();
    server.close();
  });
  await check("sockets", async () => {
    const server = net.createServer((s) => s.pipe(s));
    const port = await listen(server);
    const s = net.connect(port, "localhost");
    s.setNoDelay(true).setKeepAlive(true);
    // end до соединения Node 24 теряет, если первый адрес localhost (::1)
    // отказал: сокет ждёт вечно, на Linux тоже.
    s.once("connect", () => s.end("эхо"));
    let out = "";
    for await (const chunk of s.setEncoding("utf8")) out += chunk;
    server.close();
    assert.equal(out, "эхо");
    await assert.rejects(new Promise((_, no) => net.connect(port, "127.0.0.1").on("error", no)), /ECONNREFUSED/);
  });
  await check("sqlite", () => {
    const path = `${dir}/check-${process.pid}.db`;
    const db = new DatabaseSync(path);
    if (process.env.CHECK_LOCKS === "0") db.exec("PRAGMA locking_mode = EXCLUSIVE");
    db.exec("PRAGMA journal_mode = WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    const insert = db.prepare("INSERT INTO t(v) VALUES (?)");
    db.exec("BEGIN");
    for (let i = 0; i < 1000; i++) insert.run(`v${i}`);
    db.exec("COMMIT");
    assert.equal(db.prepare("SELECT count(*) n FROM t").get().n, 1000);
    db.close();
    for (const end of ["", "-wal", "-shm"]) fs.rmSync(path + end, { force: true });
  });
  await check("tls", async () => {
    // Самоподписанный сертификат делает tools/test-node.sh.
    const at = new URL("./tls/", import.meta.url);
    const key = fs.readFileSync(new URL("key.pem", at));
    const cert = fs.readFileSync(new URL("cert.pem", at));
    const server = https.createServer({ key, cert }, (_, res) => res.end("по TLS"));
    const port = await listen(server);
    const text = await new Promise((ok, no) =>
      https.get({ port, host: "127.0.0.1", servername: "node.test", ca: cert }, async (res) => {
        let out = res.socket.getProtocol();
        for await (const chunk of res.setEncoding("utf8")) out += ` ${chunk}`;
        ok(out);
      }).on("error", no),
    );
    server.close();
    const two = http2.createSecureServer({ key, cert }, (_, res) => res.end("h2"));
    const p2 = await listen(two);
    const client = http2.connect(`https://127.0.0.1:${p2}`, { ca: cert, servername: "node.test" });
    const h2 = await new Promise((ok, no) => {
      client.on("error", no);
      const r = client.request({ ":path": "/" });
      let out = "";
      r.setEncoding("utf8").on("data", (c) => (out += c)).on("end", () => ok(out)).on("error", no);
    });
    client.close();
    two.close();
    assert.equal(h2, "h2");
    assert.ok(tls.rootCertificates.length > 100);
    return text;
  });
  await check("dns", async () => {
    assert.ok((await dns.lookup("localhost")).address);
    await assert.rejects(new dns.Resolver({ timeout: 500, tries: 1 }).resolve4("no-such-name.invalid"));
  });
  await check("intl", () => {
    const text = new Intl.DateTimeFormat("ru", { dateStyle: "long", timeZone: "Europe/Moscow" }).format(0);
    assert.equal(text, "1 января 1970 г.");
    return `${text}, ${new Intl.NumberFormat("de").format(1234.5)}`;
  });
  await check("signals", async () => {
    const got = new Promise((ok) => process.once("SIGUSR2", ok));
    process.kill(process.pid, "SIGUSR2");
    await Promise.race([got, sleep(2000).then(() => Promise.reject(new Error("no signal")))]);
  });
  await check("process", () => {
    process.cpuUsage();
    process.resourceUsage();
    process.hrtime.bigint();
    os.loadavg();
    if (dir === "/data") assert.equal(os.networkInterfaces().lo[0].address, "127.0.0.1");
    os.cpus();
    const m = process.memoryUsage();
    assert.ok(m.rss > 1 << 20);
    return `rss ${m.rss >> 20} MiB, heap ${m.heapUsed >> 20} MiB, cwd ${process.cwd()}`;
  });
  // Процессов слой Linux не создаёт: ошибка, а не падение.
  await check("no-processes", async () => {
    // Обработчику, а не исключением из самого вызова: его программы не ждут.
    const error = await new Promise((ok) => child.execFile("/bin/node", ["-v"], ok));
    if (process.env.CHECK_HOST) return "skipped on the host";
    assert.equal(error?.code, "EACCES");
    return error.code;
  });
  await check("gc", () => {
    let keep = [];
    for (let i = 0; i < 300; i++) {
      keep.push(Array.from({ length: 20000 }, (_, k) => ({ k })));
      if (keep.length > 20) keep = [];
    }
  });
  console.log(bad ? `node check FAILED: ${bad}` : "node check done");
  process.exit(bad ? 1 : 0);
}
