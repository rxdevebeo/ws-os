// Программа проверки частной сети (tools/test-private-net.sh): соединения с
// «базой» на другой машине. Ответ — текст или `error КОД`.
import net from "node:net";

const held = [];

// Соединение: приветствие сервера или код ошибки и сколько ждали.
function ask(host, port) {
  return new Promise((resolve) => {
    const started = Date.now();
    const s = net.connect({ host, port });
    const done = (text) => {
      s.destroy();
      resolve(`${text} ${Date.now() - started}`);
    };
    s.setTimeout(20_000, () => done("error timeout"));
    s.on("data", (d) => done(`ok ${d.toString().trim()} from ${s.localAddress}`));
    s.on("error", (e) => done(`error ${e.code}`));
    s.on("end", () => done("error end"));
  });
}

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 60,
  async fetch(req) {
    const url = new URL(req.url);
    const host = url.searchParams.get("host");
    const port = Number(url.searchParams.get("port") ?? 25432);
    switch (url.pathname) {
      case "/ask":
        return new Response(await ask(host, port));
      // Код ошибки connect: `net.connect` в Bun сводит его к ECONNREFUSED (и в
      // Linux), а `fetch` отдаёт как есть.
      case "/code": {
        const started = Date.now();
        const name = host.includes(":") ? `[${host}]` : host;
        const code = await fetch(`http://${name}:${port}/`).then(
          () => "ok",
          (e) => e.code,
        );
        return new Response(`${code} ${Date.now() - started}`);
      }
      // Сколько байт прислал сервер до конца соединения.
      case "/pull": {
        let bytes = 0;
        const started = Date.now();
        await new Promise((r) => {
          const s = net.connect({ host, port }, () => s.write("pull\n"));
          s.setTimeout(30_000, () => s.destroy());
          s.on("data", (d) => (bytes += d.length));
          s.on("error", () => {});
          s.on("close", r);
        });
        return new Response(`${bytes} ${Date.now() - started}`);
      }
      // Соединение остаётся открытым; /held — чем оно закончилось.
      case "/hold": {
        const h = { state: "open", at: 0 };
        const s = net.connect({ host, port });
        s.on("error", (e) => (h.state = `error ${e.code}`));
        s.on("close", () => {
          if (h.state === "open") h.state = "closed";
          h.at = Date.now();
        });
        // Запросы идут всё время: обрыв застаёт их в пути.
        setInterval(() => s.writable && s.write("ping\n"), 100);
        held.push(h);
        await new Promise((r) => s.once("data", r));
        return new Response("ok");
      }
      case "/held":
        return new Response(held.map((h) => h.state).join(","));
      default:
        return new Response("private-net\n");
    }
  },
});
