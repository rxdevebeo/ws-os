// Программа, которая занимает канал и соединения (tools/test-net-budget.sh).
//   GET /start         лить без конца: два TCP-соединения и UDP на
//                      SINK_TCP и SINK_UDP узла SINK_HOST
//   GET /hold?n=N      открыть N соединений и держать: «открыто отказано»;
//                      &base — с «базой» на 127.0.0.1:3306
//   GET /release       закрыть удержанные
//   GET /churn?n=N     N раз открыть и закрыть по очереди: «открыто отказано»
//   GET /big?mb=N      ответ в N МиБ
import net from "node:net";

const host = process.env.SINK_HOST;
const tcpPort = Number(process.env.SINK_TCP);
const udpPort = Number(process.env.SINK_UDP);
const chunk = Buffer.alloc(64 << 10, 120);
let held = [];

const open = (to = { host, port: tcpPort }) =>
  new Promise((resolve) => {
    const s = net.connect(to);
    s.once("connect", () => resolve(s));
    s.once("error", () => resolve(null));
  });
const flood = async () => {
  const s = await open();
  if (!s) return setTimeout(flood, 1000);
  s.on("error", () => {});
  s.on("close", () => setTimeout(flood, 1000));
  const push = () => {
    while (s.write(chunk));
  };
  s.on("drain", push);
  push();
};
const udpFlood = async () => {
  const s = await Bun.udpSocket({ connect: { hostname: host, port: udpPort } });
  const packet = Buffer.alloc(1200, 121);
  setInterval(() => {
    for (let i = 0; i < 64; i++) if (!s.send(packet)) break;
  }, 5);
};
const count = (sockets) => `${sockets.filter(Boolean).length} ${sockets.filter((s) => !s).length}\n`;

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    const n = Number(url.searchParams.get("n"));
    switch (url.pathname) {
      case "/start":
        flood();
        flood();
        udpFlood();
        return new Response("ok\n");
      case "/hold": {
        const to = url.searchParams.has("base") ? { host: "127.0.0.1", port: 3306 } : undefined;
        const got = await Promise.all(Array.from({ length: n }, () => open(to)));
        held.push(...got);
        return new Response(count(got));
      }
      case "/release":
        for (const s of held) s?.destroy();
        held = [];
        return new Response("ok\n");
      case "/churn": {
        const all = [];
        for (let i = 0; i < n; i++) {
          const s = await open();
          all.push(s);
          s?.destroy();
        }
        return new Response(count(all));
      }
      case "/big":
        return new Response(new Uint8Array(Number(url.searchParams.get("mb")) << 20).fill(122));
      default:
        return new Response(`${process.env.PORT}\n`);
    }
  },
});
