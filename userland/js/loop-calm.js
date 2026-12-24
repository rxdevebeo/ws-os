// Соседка hog (tools/test-loopback.sh): 5 запросов в секунду к app через
// входную точку и по одному новому соединению с базой и с front; в лог — раз в 5 с число
// ответов 200 и остальных, обменов с обоими и неудач. При старте — как её
// зовёт база.
import { exchange, who } from "./loop-net.js";

const seen = { ok: 0, other: 0 };
setInterval(async () => {
  for (let i = 0; i < 5; i++) {
    const status = await fetch("http://10.0.2.15:3000/", { signal: AbortSignal.timeout(5000) })
      .then((r) => r.status, () => 0);
    seen[status === 200 ? "ok" : "other"]++;
  }
}, 1000);
const base = { ok: 0, failed: 0, worst: 0 };
setInterval(async () => {
  const start = performance.now();
  // 30 с: Bun принимает весь залп соседки подряд и лишь потом читает; на
  // отладочном ядре в эмуляции это до 10 с.
  const got = await Promise.all([exchange(100, 30_000), exchange(100, 30_000, 8443)]);
  base[got.every((n) => n === 100) ? "ok" : "failed"]++;
  base.worst = Math.max(base.worst, Math.round(performance.now() - start));
}, 1000);
setInterval(() => {
  console.log(`calm: base ${base.ok} ok, ${base.failed} failed, worst ${base.worst} ms`);
  base.worst = 0;
}, 5000);
console.log(`calm: named ${await who("127.0.0.1")}, ${await who("::1")}`);
setInterval(() => console.log(`calm: ${seen.ok} ok, ${seen.other} refused`), 5000);
