// Bun.serve на WS-OS: tools/test-bun.sh шлёт запросы на порт 3000 и ждёт ответы.
let hits = 0;
const server = Bun.serve({
  port: 3000,
  fetch(req) {
    const url = new URL(req.url);
    hits++;
    if (url.pathname === "/json") {
      return Response.json({ hits, path: url.pathname, ua: req.headers.get("user-agent") });
    }
    if (url.pathname === "/echo" && req.method === "POST") {
      return req.text().then((body) => new Response("echo:" + body));
    }
    if (url.pathname === "/big") {
      return new Response("x".repeat(1 << 20));
    }
    if (url.pathname === "/stop") {
      setTimeout(() => {
        console.log(`serve stopped after ${hits} requests`);
        server.stop(true);
        process.exit(0);
      }, 100);
      return new Response("bye\n");
    }
    return new Response(`Hello from Bun on WS-OS! #${hits}\n`);
  },
});
console.log(`serve listening on ${server.hostname}:${server.port}`);
