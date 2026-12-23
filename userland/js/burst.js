// Приложение и его соседи на одной машине (tools/test-burst.sh). ROLE=base
// слушает порт PORT (7000) и по просьбе занята 400 мс; приложение по
// GET /burst?n=N&to=ПОРТ открывает разом N соединений: "принято самое_долгое_мс".
const spin = (ms) => { for (const end = Date.now() + ms; Date.now() < end; ); };
if (process.env.ROLE === "base") {
  Bun.listen({ hostname: process.env.PORT ? "0.0.0.0" : "127.0.0.1", port: Number(process.env.PORT ?? 7000), backlog: 4096, socket: { open(s) { s.write("+"); }, data(s, d) { if (d.toString() === "stop") spin(400); } } });
} else {
  const open = (port, say) => new Promise((done) => {
    const t = Date.now();
    Bun.connect({ hostname: "127.0.0.1", port, socket: {
      data(s) { done([s, Date.now() - t]); },
      open(s) { if (say) s.write(say); },
      error() { done([null, -1]); }, connectError() { done([null, -1]); },
    } }).catch(() => done([null, -1]));
  });
  Bun.serve({ port: Number(process.env.PORT ?? 3000), idleTimeout: 60, async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname !== "/burst") return new Response("ok\n");
    const to = Number(url.searchParams.get("to") ?? 7000);
    const [busy] = await open(to, "stop");
    if (!busy) return new Response("0 -1\n");
    await new Promise((r) => setTimeout(r, 30));
    const all = await Promise.all(Array.from({ length: Number(url.searchParams.get("n")) }, () => open(to)));
    const good = all.filter(([s]) => s);
    for (const [s] of all) s?.end();
    busy.end();
    return new Response(`${good.length} ${Math.max(...good.map(([, ms]) => ms))}\n`);
  } });
}
