// Отдача файлов без копирования и файлы в памяти (tools/test-bun.sh, ONLY=files):
// sendfile (Response с Bun.file), copy_file_range (Bun.write, fs.copyFileSync),
// MAP_SHARED (Bun.mmap), файл больше кучи ядра (16 МиБ), /etc/passwd и /etc/group.
import {
  closeSync, copyFileSync, existsSync, ftruncateSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync,
  rmdirSync, statSync, symlinkSync, unlinkSync, writeFileSync, writeSync,
} from "node:fs";

const results = [];
const check = (ok, what) => {
  results.push(ok);
  console.log(`${ok ? "ok" : "FAIL"} ${what}`);
};
const attempt = async (what, f) => {
  try {
    await f();
  } catch (e) {
    check(false, `${what}: ${e?.code ?? ""} ${e?.message ?? e}`);
  }
};
const hash = (buf) => new Bun.CryptoHasher("sha256").update(buf).digest("hex");

// Детерминированные данные: длина не кратна странице.
const pattern = (n, seed) => {
  const b = new Uint8Array(n);
  let x = seed;
  for (let i = 0; i < n; i++) {
    x = (x * 1103515245 + 12345) >>> 0;
    b[i] = x >>> 24;
  }
  return b;
};

const big = pattern(3_000_123, 7);
const bigHash = hash(big);

await attempt("large file", async () => {
  // 40 МиБ — больше всей кучи ядра: файл лежит в кадрах памяти.
  const huge = pattern(40 << 20, 3);
  const t0 = performance.now();
  await Bun.write("/tmp/huge.bin", huge);
  const back = new Uint8Array(await Bun.file("/tmp/huge.bin").arrayBuffer());
  check(back.length === huge.length && hash(back) === hash(huge), `40 MiB file written and read back in ${Math.round(performance.now() - t0)} ms`);
  ftruncateSync(openSync("/tmp/huge.bin", "r+"), 0);
  check(statSync("/tmp/huge.bin").size === 0, "truncate 40 MiB file to 0");
});

await Bun.write("/tmp/big.bin", big);
const server = Bun.serve({
  port: 0,
  fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/mem") return new Response(Bun.file("/tmp/big.bin"));
    if (path === "/archive") return new Response(Bun.file("/app/test.js"));
    return new Response("?", { status: 404 });
  },
});
const local = `http://127.0.0.1:${server.port}`;

await attempt("sendfile mem", async () => {
  const buf = new Uint8Array(await (await fetch(`${local}/mem`)).arrayBuffer());
  check(buf.length === big.length && hash(buf) === bigHash, `Bun.file response from tmpfs: ${buf.length} bytes, sha256 matches`);
});
await attempt("sendfile parallel", async () => {
  const bodies = await Promise.all([1, 2, 3, 4].map(() => fetch(`${local}/mem`).then((r) => r.arrayBuffer())));
  check(bodies.every((b) => hash(new Uint8Array(b)) === bigHash), "4 parallel Bun.file responses");
});
await attempt("sendfile archive", async () => {
  const text = await (await fetch(`${local}/archive`)).text();
  check(text === readFileSync("/app/test.js", "utf8"), `Bun.file response from the rootfs archive: ${text.length} bytes`);
});

await attempt("copy_file_range", async () => {
  await Bun.write("/tmp/copy.bin", Bun.file("/tmp/big.bin"));
  check(hash(readFileSync("/tmp/copy.bin")) === bigHash, "Bun.write(file, Bun.file(src)) copies");
  copyFileSync("/tmp/big.bin", "/tmp/copy2.bin");
  check(hash(readFileSync("/tmp/copy2.bin")) === bigHash, "fs.copyFileSync copies");
  copyFileSync("/app/test.js", "/tmp/test-copy.js");
  check(readFileSync("/tmp/test-copy.js", "utf8") === readFileSync("/app/test.js", "utf8"), "fs.copyFileSync from the archive");
});

await attempt("mmap shared", async () => {
  await Bun.write("/tmp/map.bin", pattern(10_000, 1));
  const m = Bun.mmap("/tmp/map.bin");
  m[5000] = 0xab;
  m[9999] = 0xcd;
  const file = readFileSync("/tmp/map.bin");
  check(file[5000] === 0xab && file[9999] === 0xcd, "write through Bun.mmap is visible in the file");
  const fd = openSync("/tmp/map.bin", "r+");
  writeSync(fd, new Uint8Array([0x11, 0x22]), 0, 2, 4096);
  check(m[4096] === 0x11 && m[4097] === 0x22, "write to the file is visible through Bun.mmap");
  // Вторую страницу до нового роста файла не читать: за концом файла — SIGBUS,
  // как в Linux.
  ftruncateSync(fd, 100);
  check(m[50] === file[50] && m[100] === 0 && m[4095] === 0, "truncate under a mapping: the tail of the page reads zeros");
  ftruncateSync(fd, 10_000);
  check(m[5000] === 0 && m[9999] === 0, "a file grown again under a mapping reads zeros, not the old data");
  closeSync(fd);
});

// /etc/passwd и /etc/group подставляет ядро: их читает getpwuid и getgrgid libc
// (pwd в Python, os.userInfo() в Node, os/user в Go). Bun берёт имя из USER.
await attempt("/etc/passwd", async () => {
  check(/^root:x:0:0:root:\/:\/bin\/false$/m.test(readFileSync("/etc/passwd", "utf8")), "/etc/passwd has uid 0 with home /");
  check(/^root:x:0:$/m.test(readFileSync("/etc/group", "utf8")), "/etc/group has gid 0");
  check(statSync("/etc/passwd").isFile(), "stat /etc/passwd");
});

// `/` в конце пути — это каталог: `x.php/` не должен открыть `x.php` в обход
// правил по расширению. Коды — как в Linux.
await attempt("trailing slash", async () => {
  const code = (f) => {
    try {
      f();
      return "ok";
    } catch (e) {
      return e.code;
    }
  };
  const d = "/tmp/slash";
  mkdirSync(`${d}/dir`, { recursive: true });
  writeFileSync(`${d}/f`, "x");
  symlinkSync("f", `${d}/to-file`);
  symlinkSync("dir", `${d}/to-dir`);
  symlinkSync("f/", `${d}/to-slash`);
  const cases = [
    ["stat file/", () => statSync(`${d}/f/`), "ENOTDIR"],
    ["stat file/.", () => statSync(`${d}/f/.`), "ENOTDIR"],
    ["lstat file/", () => lstatSync(`${d}/f/`), "ENOTDIR"],
    ["open file/", () => openSync(`${d}/f/`, "r"), "ENOTDIR"],
    ["open release file/", () => openSync("/app/test.js/", "r"), "ENOTDIR"],
    ["stat /dev/null/", () => statSync("/dev/null/"), "ENOTDIR"],
    ["stat link to file/", () => statSync(`${d}/to-file/`), "ENOTDIR"],
    ["stat link whose target ends with /", () => statSync(`${d}/to-slash`), "ENOTDIR"],
    ["create file/", () => writeFileSync(`${d}/new/`, "x"), "EISDIR"],
    ["unlink file/", () => unlinkSync(`${d}/f/`), "ENOTDIR"],
    ["rename file/", () => renameSync(`${d}/f/`, `${d}/g`), "ENOTDIR"],
    ["rename file to new/", () => renameSync(`${d}/f`, `${d}/g/`), "ENOTDIR"],
    ["link to new/", () => linkSync(`${d}/f`, `${d}/g/`), "ENOENT"],
    ["symlink at new/", () => symlinkSync("f", `${d}/g/`), "ENOENT"],
    ["rmdir link to dir/", () => rmdirSync(`${d}/to-dir/`), "ENOTDIR"],
    ["stat dir/", () => statSync(`${d}/dir/`), "ok"],
    ["stat link to dir/", () => statSync(`${d}/to-dir/`), "ok"],
    ["mkdir new/", () => mkdirSync(`${d}/made/`), "ok"],
    ["rename dir/ to new/", () => renameSync(`${d}/made/`, `${d}/moved/`), "ok"],
    ["rmdir dir/", () => rmdirSync(`${d}/moved/`), "ok"],
  ];
  for (const [what, f, want] of cases) {
    const got = code(f);
    check(got === want, `${what}: ${got}${got === want ? "" : `, expected ${want}`}`);
  }
  check(lstatSync(`${d}/to-dir/`).isDirectory(), "lstat link to dir/ follows the link");
  check(existsSync(`${d}/dir`) && readFileSync(`${d}/f`, "utf8") === "x" && !existsSync(`${d}/g`) && !existsSync(`${d}/new`), "refused calls changed nothing");
});

server.stop(true);
console.log(results.every(Boolean) ? "files test done" : "files test FAILED");
process.exit(results.every(Boolean) ? 0 : 1);
