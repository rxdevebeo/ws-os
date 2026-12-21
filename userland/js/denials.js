// Отказы в цикле и их счёт по программам (tools/test-denials.sh).
//   GET /bind?n=N           bind на порт соседа N раз
//   GET /listen?n=N         слушать свой порт 3200 и закрыть, N раз
//   GET /connect?to=IP:PORT&n=N  соединиться N раз
import net from "node:net";

const listen = (port) =>
  new Promise((done) => {
    const s = net.createServer();
    s.once("error", (e) => done(e.code ?? String(e)));
    s.listen(port, "127.0.0.1", () => s.close(() => done("ok")));
  });
const connect = (host, port) =>
  new Promise((done) => {
    const s = net.connect({ host, port });
    s.once("connect", () => (s.destroy(), done("ok")));
    s.once("error", (e) => done(e.code ?? String(e)));
  });

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    const n = Number(url.searchParams.get("n") ?? 1);
    const seen = {};
    for (let i = 0; i < n; i++) {
      let r;
      if (url.pathname === "/bind") r = await listen(Number(url.searchParams.get("port")));
      else if (url.pathname === "/listen") r = await listen(3200);
      else if (url.pathname === "/connect") {
        const [host, port] = url.searchParams.get("to").split(":");
        r = await connect(host, Number(port));
      } else return new Response("ready\n");
      seen[r] = (seen[r] ?? 0) + 1;
    }
    return new Response(`${JSON.stringify(seen)}\n`);
  },
});
