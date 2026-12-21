// Соседка hog (tools/test-loopback.sh): 5 запросов в секунду к app через
// входную точку; в лог — раз в 5 с число ответов 200 и остальных.
const seen = { ok: 0, other: 0 };
setInterval(async () => {
  for (let i = 0; i < 5; i++) {
    const status = await fetch("http://10.0.2.15:3000/", { signal: AbortSignal.timeout(5000) })
      .then((r) => r.status, () => 0);
    seen[status === 200 ? "ok" : "other"]++;
  }
}, 1000);
setInterval(() => console.log(`calm: ${seen.ok} ok, ${seen.other} refused`), 5000);
