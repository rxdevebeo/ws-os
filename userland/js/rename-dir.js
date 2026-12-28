// Программа проверки переноса больших каталогов (tools/test-rename-dir.sh,
// manifests/rename-dir.toml). D — /files или /db.
//   GET /make?dir=D&from=A&n=N  имена от A до N в D/old/sub: каждое десятое —
//                         файл, остальные — каталоги; ответ — "N ok"
//   GET /move?dir=D       21 перенос D/old в D/in/new и обратно (последний —
//                         туда) и правила; ответ — "ok МЕДИАНА НАИБОЛЬШЕЕ", мс
//   GET /check?dir=D&n=N  имена на новом месте и нигде больше, "ok" или причина
import fs from "node:fs";

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    return e.code ?? String(e);
  }
}

async function make(dir, from, n) {
  fs.mkdirSync(`${dir}/old/sub`, { recursive: true });
  fs.mkdirSync(`${dir}/in`, { recursive: true });
  for (let i = from; i < n; i++) {
    const path = `${dir}/old/sub/${i}`;
    // Очередь изменений имён до фиксации не бесконечна.
    for (let tries = 0; ; tries++) {
      const why = code(() => (i % 10 ? fs.mkdirSync(path) : fs.closeSync(fs.openSync(path, "w"))));
      if (why === "ok") break;
      if (why !== "ENOSPC" || tries === 100) return `${i} ${why}`;
      await Bun.sleep(100);
    }
    // Проверка здоровья не должна принять цикл за зависание.
    if (i % 200 === 0) await Bun.sleep(1);
  }
  return `${n} ok`;
}

function move(dir) {
  const [a, b] = [`${dir}/old`, `${dir}/in/new`];
  const took = [];
  for (let i = 0; i < 21; i++) {
    const start = performance.now();
    const why = code(() => (i % 2 ? fs.renameSync(b, a) : fs.renameSync(a, b)));
    took.push(performance.now() - start);
    if (why !== "ok") return `перенос ${i}: ${why}`;
  }
  // Пустой каталог на новом месте заменяется, занятый и свой — нет.
  fs.mkdirSync(a);
  const rules = [
    [code(() => fs.renameSync(b, a)), "ok"],
    [code(() => fs.renameSync(a, `${a}/sub/x`)), "EINVAL"],
    [code(() => fs.renameSync(`${dir}/in`, a)), "ENOTEMPTY"],
    [code(() => fs.renameSync(a, `${a}/sub/0/x`)), "EINVAL"],
    [code(() => fs.statSync(`${a}/sub/0/x`)), "ENOTDIR"],
    [code(() => fs.renameSync(a, b)), "ok"],
  ];
  const bad = rules.findIndex(([got, want]) => got !== want);
  if (bad >= 0) return `правило ${bad}: ${rules[bad]}`;
  took.sort((x, y) => x - y);
  return `ok ${took[10].toFixed(1)} ${took[20].toFixed(1)}`;
}

function check(dir, n) {
  const names = new Set(fs.readdirSync(`${dir}/in/new/sub`));
  if (names.size !== n) return `имён ${names.size}`;
  for (let i = 0; i < n; i++) if (!names.has(String(i))) return `нет ${i}`;
  const old = code(() => fs.statSync(`${dir}/old`));
  if (old !== "ENOENT") return `прежнее место: ${old}`;
  return code(() => fs.statSync(`${dir}/in/new/sub/${n - 1}`));
}

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 255,
  async fetch(req) {
    const url = new URL(req.url);
    const dir = url.searchParams.get("dir");
    const n = Number(url.searchParams.get("n"));
    if (url.pathname === "/make") return new Response(await make(dir, Number(url.searchParams.get("from")), n));
    if (url.pathname === "/move") return new Response(move(dir));
    if (url.pathname === "/check") return new Response(check(dir, n));
    return new Response("rename-dir\n");
  },
});
