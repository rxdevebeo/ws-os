// Этап 5: Bun на WS-OS — асинхронность, таймеры (тайм-аут epoll), JSON,
// криптографически стойкие случайные числа, чтение файлов из rootfs.
import { readdirSync, mkdirSync, writeFileSync, appendFileSync, readFileSync, renameSync, unlinkSync, rmSync, existsSync, statSync } from "node:fs";
import os from "node:os";

const results = [];
const check = (ok, what) => {
  results.push(ok);
  console.log(`${ok ? "ok" : "FAIL"} ${what}`);
};

const t0 = performance.now();
await new Promise((resolve) => setTimeout(resolve, 50));
const waited = performance.now() - t0;
check(waited >= 45 && waited < 2000, `setTimeout 50 ms waited ${Math.round(waited)} ms`);

check(JSON.stringify(JSON.parse('{"a":[1,2,{"b":true}]}')) === '{"a":[1,2,{"b":true}]}', "JSON round trip");
const uuid = crypto.randomUUID();
check(/^[0-9a-f-]{36}$/.test(uuid), `crypto.randomUUID ${uuid}`);
const motd = await Bun.file("/etc/motd").text();
check(motd === "Hello from the WS-OS rootfs!\n", "Bun.file reads /etc/motd");
check(readdirSync("/").includes("bin"), "fs.readdirSync lists /");
let sum = 0;
for (let i = 0; i < 2_000_000; i++) sum += i % 3; // JIT
check(sum === 1999999, "hot loop (JIT)");
check(new Date().getFullYear() >= 2024, `Date ${new Date().toISOString()}`);

// Запись файлов (tmpfs): Bun.write, node:fs.
const tw = performance.now();
await Bun.write("/tmp/bun.txt", "written by Bun");
const wrote = Math.round(performance.now() - tw);
check((await Bun.file("/tmp/bun.txt").text()) === "written by Bun", `Bun.write and read back (write ${wrote} ms)`);
mkdirSync("/tmp/a/b/c", { recursive: true });
writeFileSync("/tmp/a/b/c/f.json", JSON.stringify({ x: 1 }));
appendFileSync("/tmp/a/b/c/f.json", "\n");
renameSync("/tmp/a/b", "/tmp/a/moved");
const moved = readFileSync("/tmp/a/moved/c/f.json", "utf8");
unlinkSync("/tmp/a/moved/c/f.json");
rmSync("/tmp/a", { recursive: true });
check(moved === '{"x":1}\n' && !existsSync("/tmp/a") && statSync("/tmp/bun.txt").size === 14,
  "mkdir -p, write, append, rename dir, unlink, rm -r");

// sysinfo и /proc/meminfo: память машины (тест запускает QEMU с 2 ГиБ).
const mib = (b) => Math.round(b / 1048576);
check(os.totalmem() > 1500 * 1048576 && os.freemem() > 256 * 1048576 && os.freemem() <= os.totalmem(),
  `memory total ${mib(os.totalmem())} MiB, free ${mib(os.freemem())} MiB`);

console.log(results.every(Boolean) ? "bun test done" : "bun test FAILED");
process.exit(results.every(Boolean) ? 0 : 1);
