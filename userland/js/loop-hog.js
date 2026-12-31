// Программа, которая грузит соседей изнутри машины (tools/test-loopback.sh).
//   GET /http?n=N   N запросов к app через входную точку: «200 429 прочие мс»
//   GET /udp?s=S    S секунд лить UDP на 127.0.0.1:5300: сколько отправлено
//   GET /echo       64 КиБ базе по TCP и назад: мс
//   GET /turn?n=N   N обменов по 100 байт подряд, каждый — новое соединение: мс
//   GET /who        как её зовёт база (по IPv4 и IPv6)
//   GET /hold?n=N&port=P&host=H  N молчащих соединений с базой (или с портом
//                   P адреса H), пока не придёт /free
//   GET /churn?s=S  S секунд открывать и закрывать соединения с базой в 16
//                   потоков: сколько открыто
import net from "node:net";
import { exchange, who } from "./loop-net.js";

const held = [];
const silent = (done, port = 3306, host = "127.0.0.1") => {
  const s = net.connect({ host, port }, () => done?.(s, true));
  s.on("error", () => done?.(s, false));
  return s;
};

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
        const got = await exchange(want);
        return new Response(`${got} ${ms()}\n`, { status: got >= want ? 200 : 500 });
      }
      case "/turn":
        for (let i = 0; i < n; i++) {
          if ((await exchange(100)) !== 100) return new Response(`turn ${i} failed\n`, { status: 500 });
        }
        return new Response(`${ms()}\n`);
      case "/who":
        return new Response(`${await who("127.0.0.1")}, ${await who("::1")}\n`);
      case "/hold":
        for (let i = 0; i < n; i++) {
          const q = url.searchParams;
          held.push(silent(null, Number(q.get("port") ?? 3306), q.get("host") ?? undefined));
        }
        return new Response("ok\n");
      case "/free": {
        const open = held.filter((s) => s.readyState === "open").length;
        for (const s of held.splice(0)) s.destroy();
        return new Response(`${open}\n`);
      }
      case "/churn": {
        const until = start + 1000 * Number(url.searchParams.get("s"));
        let opened = 0;
        const loop = async () => {
          while (performance.now() < until) {
            await new Promise((next) => {
              silent((s, ok) => {
                opened += ok;
                s.destroy();
                next();
              });
            });
          }
        };
        await Promise.race([Promise.all(Array.from({ length: 16 }, loop)), Bun.sleep(until - start + 5000)]);
        return new Response(`${opened}\n`);
      }
    }
    return new Response("hog\n");
  },
});
console.log("hog: ready");
