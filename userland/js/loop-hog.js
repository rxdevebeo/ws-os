// Программа, которая грузит соседей изнутри машины (tools/test-loopback.sh).
//   GET /http?n=N   N запросов к app через входную точку: «200 429 прочие мс»
//   GET /udp?s=S    S секунд лить UDP на 127.0.0.1:5300: сколько отправлено
//   GET /echo       64 КиБ базе по TCP и назад: мс
import net from "node:net";

const packet = Buffer.alloc(100, 121);

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    const n = Number(url.searchParams.get("n"));
    const start = performance.now();
    const ms = () => Math.round(performance.now() - start);
    switch (url.pathname) {
      case "/http": {
        const seen = { 200: 0, 429: 0, other: 0 };
        const one = async () => {
          const status = await fetch("http://10.0.2.15:3000/").then((r) => r.status, () => 0);
          seen[status in seen ? status : "other"]++;
        };
        for (let i = 0; i < n; i += 8) await Promise.all(Array.from({ length: 8 }, one));
        return new Response(`${seen[200]} ${seen[429]} ${seen.other} ${ms()}\n`);
      }
      case "/udp": {
        const until = start + 1000 * Number(url.searchParams.get("s"));
        const to = { connect: { hostname: "127.0.0.1", port: 5300 } };
        const all = await Promise.all(Array.from({ length: 16 }, () => Bun.udpSocket(to)));
        const batch = Array(64).fill(packet);
        let sent = 0;
        while (performance.now() < until) {
          for (const s of all) sent += s.sendMany(batch);
          await Bun.sleep(0);
        }
        for (const s of all) s.close();
        return new Response(`${sent}\n`);
      }
      case "/echo": {
        const want = 64 << 10;
        const got = await new Promise((resolve) => {
          let bytes = 0;
          const s = net.connect({ host: "127.0.0.1", port: 3306 }, () => s.write(Buffer.alloc(want)));
          s.on("data", (d) => (bytes += d.length) >= want && (s.end(), resolve(bytes)));
          s.on("error", () => resolve(0));
        });
        return new Response(`${got} ${ms()}\n`, { status: got >= want ? 200 : 500 });
      }
    }
    return new Response("hog\n");
  },
});
console.log("hog: ready");
