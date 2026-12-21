// Приложение проверки Node.js (tools/test-node.sh, manifests/node.toml):
// express на порту PORT (программа web) или fastify с WebSocket (FRAMEWORK=fastify).
import crypto from "node:crypto";
import fs from "node:fs";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { DatabaseSync } from "node:sqlite";

if (!isMainThread) {
  let x = 1;
  for (let i = 0; i < workerData; i++) x = (x * 48271) % 2147483647;
  parentPort.postMessage(x);
} else {
  const port = Number(process.env.PORT ?? 3000);
  const work = (n) =>
    new Promise((ok, no) =>
      new Worker(new URL(import.meta.url), { workerData: n }).once("message", ok).once("error", no),
    );
  const started = () => {
    console.log(`node app listening on ${port}`);
    process.once("SIGTERM", () => {
      console.log("SIGTERM: closing");
      server.close(() => process.exit(0));
    });
  };
  let server;
  if (process.env.FRAMEWORK === "fastify") {
    const { default: fastify } = await import("fastify");
    const { WebSocketServer } = await import("ws");
    const app = fastify({ bodyLimit: 8 << 20 });
    app.get("/", async () => ({ framework: "fastify", node: process.version }));
    app.post("/echo", {
      schema: { body: { type: "object", required: ["name"], properties: { name: { type: "string" } } } },
      handler: async (req) => ({ hello: req.body.name }),
    });
    server = app.server;
    new WebSocketServer({ server }).on("connection", (ws) => ws.on("message", (m) => ws.send(`echo ${m}`)));
    await app.listen({ port, host: "0.0.0.0" });
    started();
  } else {
    const { default: express } = await import("express");
    const db = new DatabaseSync("/data/app.db");
    db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000; CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, v TEXT)");
    const insert = db.prepare("INSERT INTO t(v) VALUES (?) RETURNING id");
    const app = express();
    app.get("/", (_, res) => res.json({ framework: "express", node: process.version, pid: process.pid, port }));
    app.get("/healthz", (_, res) => res.send("ok\n"));
    app.post("/rows", express.json(), (req, res) => res.json(insert.get(String(req.body.v))));
    app.get("/rows", (_, res) => res.json(db.prepare("SELECT count(*) n, max(id) last FROM t").get()));
    app.get("/work", async (req, res) => res.json({ x: await work(Number(req.query.n ?? 1e6)) }));
    app.post("/hash", async (req, res) => {
      const h = crypto.createHash("sha256");
      for await (const chunk of req) h.update(chunk);
      res.send(`${h.digest("hex")}\n`);
    });
    app.get("/file", (_, res) => res.sendFile("/app/big.bin"));
    app.get("/slow", (_, res) => setTimeout(() => res.send("slow\n"), 3000));
    app.get("/bad", () => {
      throw new Error("handler error");
    });
    app.get("/crash", () => setImmediate(() => { throw new Error("crash asked"); }));
    if (!fs.existsSync("/app/big.bin")) console.log("no /app/big.bin");
    server = app.listen(port, "0.0.0.0", started);
  }
}
