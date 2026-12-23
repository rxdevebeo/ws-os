import { createServer } from "node:http";

createServer((req, res) => {
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.end(req.url === "/healthz" ? "ok\n" : "It works\n");
}).listen(Number(process.env.PORT ?? 3000), "127.0.0.1");
