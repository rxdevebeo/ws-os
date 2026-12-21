// Демо-приложение для сервера: Bun.serve на порту 3000 (tools/hetzner.sh deploy с BUN=1).
// /json — сведения о Bun, /net — DNS и исходящее соединение с сервера,
// /loop — запрос к себе и к серверу ядра через 127.0.0.1.
import dns from "node:dns/promises";

const started = Date.now();
let hits = 0;
Bun.serve({
  port: 3000,
  fetch(req) {
    hits++;
    const url = new URL(req.url);
    if (url.pathname === "/json") {
      return Response.json({
        runtime: `Bun ${Bun.version}`,
        os: "WS-OS",
        uptime_s: Math.round((Date.now() - started) / 1000),
        hits,
        uuid: crypto.randomUUID(),
      });
    }
    if (url.pathname === "/net") {
      // DNS и исходящее соединение с сервера.
      return (async () => {
        const t0 = performance.now();
        const { address } = await dns.lookup("example.com", { family: 4 });
        const t1 = performance.now();
        const res = await fetch("http://example.com/");
        const text = await res.text();
        return Response.json({
          dns: { name: "example.com", address, ms: Math.round(t1 - t0) },
          fetch: { status: res.status, bytes: text.length, ms: Math.round(performance.now() - t1) },
        });
      })().catch((e) => Response.json({ error: `${e?.code ?? ""} ${e?.message ?? e}` }, { status: 502 }));
    }
    if (url.pathname === "/loop") {
      return (async () => {
        const t0 = performance.now();
        const self = await (await fetch("http://127.0.0.1:3000/json")).json();
        const t1 = performance.now();
        const kernel = await fetch("http://127.0.0.1:8080/healthz");
        await kernel.arrayBuffer();
        return Response.json({
          self: { runtime: self.runtime, ms: Math.round(t1 - t0) },
          kernel: { status: kernel.status, ms: Math.round(performance.now() - t1) },
        });
      })().catch((e) => Response.json({ error: `${e?.code ?? ""} ${e?.message ?? e}` }, { status: 502 }));
    }
    return new Response(`Hello from Bun ${Bun.version} on WS-OS! Request #${hits}\n`);
  },
});
console.log("demo listening on :3000");
