// Нагрузка на сборщик мусора JavaScriptCore: большая куча, много коротко
// живущих объектов, полные сборки, Bun.serve под параллельными запросами,
// которые сами много выделяют. tools/test-bun.sh (ONLY=gc) шлёт запросы на /alloc.
const mib = (b) => Math.round(b / 1048576);
const t0 = performance.now();

// 1. Долгоживущая куча ~300 МиБ и постоянная замена её части.
const keep = [];
for (let i = 0; i < 300; i++) keep.push(new Array(128 * 1024).fill(i)); // ~1 МиБ каждый
let churn = 0;
for (let round = 0; round < 20; round++) {
  for (let i = 0; i < 200_000; i++) {
    const o = { a: i, b: "s" + i, c: [i, i + 1] };
    churn += o.c.length;
  }
  keep[round % keep.length] = new Array(128 * 1024).fill(round);
  if (round % 5 === 0) Bun.gc(true);
}
const mem1 = process.memoryUsage();
console.log(`gc phase 1 ok: churn ${churn}, rss ${mib(mem1.rss)} MiB, heap ${mib(mem1.heapUsed)} MiB, ${Math.round(performance.now() - t0)} ms`);

// 2. Строки и типизированные массивы, освобождение большой кучи.
let total = 0;
for (let i = 0; i < 2000; i++) {
  const s = "x".repeat(10_000) + i;
  const buf = new Uint8Array(64 * 1024);
  buf[i % buf.length] = 1;
  total += s.length + buf.length;
}
keep.length = 0;
Bun.gc(true);
const mem2 = process.memoryUsage();
console.log(`gc phase 2 ok: ${mib(total)} MiB allocated, rss ${mib(mem2.rss)} MiB, heap ${mib(mem2.heapUsed)} MiB`);

// 2b. Workers: сборщик мусора приостанавливает их потоки сигналом (SIGPWR,
// обработчик ждёт в sigsuspend), пока главный поток делает полные сборки.
{
  const src = `
    let rounds = 0;
    self.onmessage = (e) => {
      if (e.data === "stop") { postMessage({ rounds }); return; }
    };
    const tick = () => {
      const junk = [];
      for (let i = 0; i < 20000; i++) junk.push({ i, s: "w" + i });
      rounds++;
      setTimeout(tick, 0);
    };
    tick();`;
  const url = URL.createObjectURL(new Blob([src]));
  const workers = [new Worker(url), new Worker(url)];
  const t0 = performance.now();
  for (let i = 0; i < 15; i++) {
    const junk = [];
    for (let j = 0; j < 50000; j++) junk.push({ j });
    Bun.gc(true);
    await new Promise((r) => setTimeout(r, 20));
  }
  const counts = await Promise.all(
    workers.map((w) => new Promise((r) => { w.onmessage = (e) => r(e.data.rounds); w.postMessage("stop"); })),
  );
  workers.forEach((w) => w.terminate());
  console.log(`gc phase 2b ok: 2 workers, ${counts.join("+")} rounds during 15 full GCs, ${Math.round(performance.now() - t0)} ms`);
}

// 3. Сервер: каждый запрос выделяет ~1 МиБ мусора; сборки идут на фоне.
let served = 0;
const server = Bun.serve({
  port: 3000,
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/stop") {
      setTimeout(() => {
        Bun.gc(true);
        const m = process.memoryUsage();
        console.log(`gc phase 3 ok: ${served} requests, rss ${mib(m.rss)} MiB, heap ${mib(m.heapUsed)} MiB`);
        server.stop(true);
        process.exit(0);
      }, 100);
      return new Response("bye\n");
    }
    served++;
    const junk = [];
    for (let i = 0; i < 2000; i++) junk.push({ i, s: "v" + i, arr: new Array(50).fill(i) });
    if (served % 50 === 0) Bun.gc(true);
    return Response.json({ n: served, len: junk.length, sum: junk.reduce((a, o) => a + o.arr.length, 0) });
  },
});
console.log("gc serve listening");
