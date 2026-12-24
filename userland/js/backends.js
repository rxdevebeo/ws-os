// Клиенты настоящих баз и очередей на другой машине (tools/test-backends.sh,
// tools/hetzner-backends.sh): Bun.sql, pg, mysql2, amqplib, kafkajs. Ответ —
// JSON. Тот же файл запускается на Ubuntu для сравнения.
//
// BACKEND_HOST — адрес соседней машины. AUTOSTART=1 — экземпляр сам начинает
// запросы и потребление (волна переподключений).
import amqp from "amqplib";
import { Kafka, logLevel } from "kafkajs";
import mysql from "mysql2/promise";
import pg from "pg";

const host = process.env.BACKEND_HOST ?? "127.0.0.1";
const instance = process.env.WSOS_INSTANCE ?? "0";
const run = crypto.randomUUID().slice(0, 13);
const brokers = [19092, 19093, 19094].map((p) => `${host}:${p}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const code = (e) => String(e?.code ?? e?.errno ?? e?.message ?? e).slice(0, 80);

// ---- Базы: у всех драйверов одно лицо { query(sql, args), end() }.
const PULL = "SELECT id, body FROM big WHERE id <= ";
const drivers = {
  bun: (max) => sqlFace(new Bun.SQL({ url: `postgres://stand:stand@${host}:15432/stand`, max, connectionTimeout: 5, idleTimeout: 0 })),
  "bun-mysql": (max) =>
    sqlFace(new Bun.SQL({ url: `mysql://stand:stand@${host}:13306/stand`, max, connectionTimeout: 5, idleTimeout: 0 })),
  pg: (max) => {
    const pool = new pg.Pool({
      host, port: 15432, user: "stand", password: "stand", database: "stand", max,
      connectionTimeoutMillis: 5000, idleTimeoutMillis: 0, query_timeout: 10_000, keepAlive: true,
    });
    // Без обработчика обрыв простаивающего соединения завершает программу.
    pool.on("error", (e) => note("pg idle", e));
    return { query: async (q) => (await pool.query(q)).rows, pull: async (q) => (await pool.query({ text: q, query_timeout: 300_000 })).rows, end: () => pool.end() };
  },
  mysql2: (max) => {
    const pool = mysql.createPool({
      host, port: 13306, user: "stand", password: "stand", database: "stand", connectionLimit: max,
      connectTimeout: 5000, enableKeepAlive: true,
    });
    return {
      query: async (sql) => (await pool.query({ sql, timeout: 10_000 }))[0],
      pull: async (sql) => (await pool.query({ sql, timeout: 300_000 }))[0],
      end: () => pool.end(),
    };
  },
};
function sqlFace(sql) {
  const query = (q) => sql.unsafe(q);
  return { query, pull: query, end: () => sql.close({ timeout: 1 }) };
}

const errors = {};
function note(what, e) {
  const key = `${what}: ${code(e)}`;
  errors[key] = (errors[key] ?? 0) + 1;
  if (errors[key] <= 3) console.log(`${what}: ${e?.stack?.split("\n")[0] ?? code(e)} (${code(e)})`);
}
// Срок на обещание: зависший драйвер виден как отказ, а не как молчание.
function within(ms, promise, what) {
  let t;
  return Promise.race([promise, new Promise((_, no) => (t = setTimeout(() => no(new Error(`stuck: ${what}`)), ms)))]).finally(() =>
    clearTimeout(t),
  );
}

// Запись с последующим чтением по кругу: подтверждённая запись не теряется.
const sql = {};
function sqlStart(name, workers) {
  const s = (sql[name] = { pool: drivers[name](workers), ok: 0, failed: 0, stuck: 0, last: Date.now(), gap: 0, stop: false, written: 0, done: null });
  s.done = Promise.all(
    Array.from({ length: workers }, async (_, w) => {
      for (let i = 0; !s.stop; i++) {
        try {
          await within(15_000, s.pool.query(`INSERT INTO writes VALUES ('${name}/${run}/${w}/${i}')`), name);
          s.written++;
          await within(15_000, s.pool.query("SELECT 1 AS one"), name);
          s.ok++;
          const now = Date.now();
          s.gap = Math.max(s.gap, now - s.last);
          s.last = now;
          await sleep(20);
        } catch (e) {
          s.failed++;
          if (code(e).startsWith("stuck")) s.stuck++;
          note(name, e);
          await sleep(100 + Math.random() * 200);
        }
      }
    }),
  );
}
async function sqlStop(name) {
  const s = sql[name];
  s.stop = true;
  await s.done;
  const [{ n }] = await s.pool.query(`SELECT count(*) AS n FROM writes WHERE id LIKE '${name}/${run}/%'`);
  await within(5000, s.pool.end(), "end").catch((e) => note(`${name} end`, e));
  delete sql[name];
  return { ...sqlView(s), rows: Number(n) };
}
const sqlView = (s) => ({ ok: s.ok, failed: s.failed, stuck: s.stuck, written: s.written, gap: s.gap, idle: Date.now() - s.last });

// ---- Очереди: отправитель ждёт подтверждения каждой пачки, потребитель
// помнит всё, что видел. Потеряно — подтверждено, но не пришло.
function ledger() {
  return { confirmed: new Set(), seen: new Set(), again: 0, failed: 0, connects: 0, gap: 0, last: 0, stop: false, pause: false, sent: 0, n: 0 };
}
const mq = {};
function saw(m, id) {
  const now = Date.now();
  if (m.last) m.gap = Math.max(m.gap, now - m.last);
  m.last = now;
  if (m.seen.has(id)) m.again++;
  else m.seen.add(id);
}
function mqView(m) {
  let lost = 0;
  for (const id of m.confirmed) if (!m.seen.has(id)) lost++;
  return { confirmed: m.confirmed.size, seen: m.seen.size, waiting: lost, again: m.again, failed: m.failed, connects: m.connects, gap: m.gap, idle: Date.now() - m.last };
}

const amqpUrl = (heartbeat) => `amqp://stand:stand@${host}:15673?heartbeat=${heartbeat}`;
// Соединение живёт, пока не оборвалось; затем — снова, с разбросом.
async function amqpLoop(m, what, use) {
  while (!m.stop) {
    let conn;
    try {
      conn = await within(10_000, amqp.connect(amqpUrl(m.heartbeat), { timeout: 5000 }), "amqp connect");
      m.connects++;
      const closed = new Promise((r) => conn.on("close", r));
      conn.on("error", (e) => note(what, e));
      await use(conn, closed);
    } catch (e) {
      m.failed++;
      note(what, e);
    }
    conn?.close().catch(() => {});
    await sleep(200 + Math.random() * 800);
  }
}
function amqpStart(heartbeat = 10) {
  const m = (mq.amqp = Object.assign(ledger(), { heartbeat }));
  const queue = `q-${run}`;
  const declare = (ch) => ch.assertQueue(queue, { durable: true, arguments: { "x-queue-type": "quorum" } });
  amqpLoop(m, "amqp consumer", async (conn, closed) => {
    const ch = await conn.createChannel();
    ch.on("error", (e) => note("amqp channel", e));
    await declare(ch);
    await ch.prefetch(100);
    await ch.consume(queue, (msg) => {
      if (!msg) return;
      saw(m, msg.content.toString());
      ch.ack(msg);
    });
    await closed;
  });
  amqpLoop(m, "amqp producer", async (conn, closed) => {
    const ch = await conn.createConfirmChannel();
    ch.on("error", (e) => note("amqp channel", e));
    await declare(ch);
    let gone = false;
    closed.then(() => (gone = true));
    while (!m.stop && !gone) {
      if (m.pause) {
        await sleep(100);
        continue;
      }
      const ids = Array.from({ length: 10 }, () => `a${m.n++}`);
      for (const id of ids) ch.sendToQueue(queue, Buffer.from(id), { persistent: true });
      await Promise.race([within(15_000, ch.waitForConfirms(), "confirms"), closed.then(() => Promise.reject(new Error("closed")))]);
      for (const id of ids) m.confirmed.add(id);
      await sleep(50);
    }
  });
}
function kafkaClient() {
  return new Kafka({
    clientId: `stand-${instance}`, brokers, connectionTimeout: 5000, requestTimeout: 10_000, logLevel: logLevel.ERROR,
    retry: { initialRetryTime: 200, maxRetryTime: 3000, retries: 1000 },
    logCreator: () => ({ log }) => note("kafka", { code: `${log.message} ${log.error ?? ""}` }),
  });
}
async function kafkaStart(topic = "stand") {
  const m = (mq.kafka = ledger());
  const kafka = kafkaClient();
  const consumer = kafka.consumer({ groupId: `g-${run}`, sessionTimeout: 10_000, heartbeatInterval: 2000 });
  consumer.on(consumer.events.CONNECT, () => m.connects++);
  consumer.on(consumer.events.CRASH, ({ payload }) => note("kafka crash", payload.error));
  m.consumer = consumer;
  m.producer = kafka.producer({ allowAutoTopicCreation: false });
  await consumer.connect();
  await consumer.subscribe({ topic, fromBeginning: true });
  await consumer.run({ eachMessage: async ({ message }) => {
    const id = message.value.toString();
    if (id.startsWith(run)) saw(m, id);
  } });
  await m.producer.connect();
  (async () => {
    while (!m.stop) {
      if (m.pause) {
        await sleep(100);
        continue;
      }
      // Пачка — в один раздел (SPREAD=1 — во все). kafkajs 2.2.4 теряет
      // подтверждённое, если пачка шла двум брокерам и один из них умер, а
      // его раздел перешёл к ответившему: тому повтор уже не посылается.
      const partition = process.env.SPREAD ? undefined : (m.n / 10) % 3;
      const ids = Array.from({ length: 10 }, () => `${run}/${m.n++}`);
      try {
        await within(60_000, m.producer.send({ topic, acks: -1, messages: ids.map((value) => ({ value, partition })) }), "kafka send");
        for (const id of ids) m.confirmed.add(id);
      } catch (e) {
        m.failed++;
        note("kafka producer", e);
      }
      await sleep(50);
    }
  })();
}

// ---- Замеры: выборка и поток сообщений. Время — от запроса до последней строки.
async function pull(name, mb) {
  const pool = drivers[name](1);
  try {
    await pool.query("SELECT 1 AS one");
    const from = performance.now();
    const rows = await pool.pull(PULL + mb * 1000);
    const ms = performance.now() - from;
    let bytes = 0;
    for (const r of rows) bytes += r.body.length;
    return { bytes, ms: Math.round(ms) };
  } finally {
    await pool.end();
  }
}
// То же в другую сторону: запросы по 8 МБ, на каждый сервер отвечает числом —
// его диск в счёт не входит.
async function push(name, mb) {
  const pool = drivers[name](1);
  const query = `SELECT length('${"x".repeat(8e6)}') AS n`;
  try {
    await pool.query("SELECT 1 AS one");
    let bytes = 0;
    const from = performance.now();
    while (bytes < mb * 1e6) bytes += Number((await pool.pull(query))[0].n);
    return { bytes, ms: Math.round(performance.now() - from) };
  } finally {
    await pool.end();
  }
}
const FLOW = Buffer.alloc(4096, 120);
// Мелкие сообщения RabbitMQ читает с диска по одному и упирается в свой
// процессор (10 МБ/с): сеть видна только на крупных.
const BIG = Buffer.alloc(65536, 120);
async function amqpFlow(mb, fill) {
  const conn = await amqp.connect(amqpUrl(60));
  const queue = "flow";
  const want = mb * 16;
  try {
    const ch = await conn.createConfirmChannel();
    await ch.assertQueue(queue, { durable: true });
    if (fill) {
      await ch.purgeQueue(queue);
      const from = performance.now();
      for (let i = 0; i < want; i++) {
        if (!ch.sendToQueue(queue, BIG)) await new Promise((r) => ch.once("drain", r));
      }
      await ch.waitForConfirms();
      return { bytes: want * BIG.length, ms: Math.round(performance.now() - from) };
    }
    await ch.prefetch(2000);
    let got = 0;
    let bytes = 0;
    const from = performance.now();
    await new Promise((done) =>
      ch.consume(queue, (msg) => {
        if (!msg) return;
        bytes += msg.content.length;
        got++;
        if (got % 50 === 0 || got === want) ch.ack(msg, true);
        if (got === want) done();
      }),
    );
    return { bytes, ms: Math.round(performance.now() - from) };
  } finally {
    await conn.close();
  }
}
async function kafkaFlow(mb, fill) {
  const topic = "flow";
  const kafka = kafkaClient();
  const want = mb * 244;
  if (fill) {
    const producer = kafka.producer({ allowAutoTopicCreation: false });
    await producer.connect();
    const from = performance.now();
    for (let i = 0; i < want; i += 200)
      await producer.send({ topic, acks: -1, messages: Array.from({ length: Math.min(200, want - i) }, () => ({ value: FLOW })) });
    const ms = Math.round(performance.now() - from);
    await producer.disconnect();
    return { bytes: want * FLOW.length, ms };
  }
  const consumer = kafka.consumer({ groupId: `f-${Date.now()}`, maxBytes: 10 << 20, maxBytesPerPartition: 5 << 20 });
  await consumer.connect();
  await consumer.subscribe({ topic, fromBeginning: true });
  let got = 0;
  let bytes = 0;
  let from = 0;
  await new Promise((done) => {
    consumer.on(consumer.events.GROUP_JOIN, () => (from ||= performance.now()));
    consumer.run({ eachBatch: async ({ batch }) => {
      for (const m of batch.messages) bytes += m.value.length;
      got += batch.messages.length;
      if (got >= want) done();
    } });
  });
  const ms = Math.round(performance.now() - from);
  await consumer.disconnect();
  return { bytes, ms };
}

// ---- Соединения сверх предела: сколько открылось и чем отказано остальным.
const held = [];
async function hold(n) {
  const failed = {};
  const from = Date.now();
  await Promise.all(
    Array.from({ length: n }, async () => {
      const c = new pg.Client({ host, port: 15432, user: "stand", password: "stand", database: "stand", connectionTimeoutMillis: 60_000 });
      c.on("error", (e) => note("held", e));
      try {
        await c.connect();
        held.push(c);
      } catch (e) {
        failed[code(e)] = (failed[code(e)] ?? 0) + 1;
      }
    }),
  );
  return { open: held.length, failed, ms: Date.now() - from };
}

async function route(url) {
  const q = (k, d) => url.searchParams.get(k) ?? d;
  switch (url.pathname) {
    case "/start":
      for (const name of q("sql", "").split(",").filter(Boolean)) sqlStart(name, Number(q("n", "4")));
      if (q("amqp")) amqpStart(Number(q("heartbeat", "10")));
      if (q("kafka")) kafkaStart().catch((e) => note("kafka start", e));
      return "started";
    case "/state":
      return state();
    case "/reset": // начать новый счёт перерывов
      for (const s of [...Object.values(sql), ...Object.values(mq)]) s.gap = 0;
      return "ok";
    case "/pause":
      for (const m of Object.values(mq)) m.pause = q("on", "1") === "1";
      return "ok";
    case "/stop-sql": {
      const out = {};
      for (const name of Object.keys(sql)) out[name] = await sqlStop(name);
      return out;
    }
    case "/pull":
      return pull(q("driver"), Number(q("mb", "100")));
    case "/push":
      return push(q("driver"), Number(q("mb", "100")));
    case "/flow":
      return (q("kind") === "amqp" ? amqpFlow : kafkaFlow)(Number(q("mb", "100")), q("fill") === "1");
    case "/hold":
      return hold(Number(q("n")));
    case "/release":
      await Promise.all(held.splice(0).map((c) => c.end().catch(() => {})));
      return "ok";
    // Простой: один запрос каждым клиентом по соединениям, открытым раньше.
    case "/idle-open":
      for (const name of Object.keys(drivers)) (idle[name] = drivers[name](1)), (idle[name].pid = await pid(name));
      return "ok";
    case "/idle-check": {
      const out = {};
      for (const name of Object.keys(idle)) {
        const from = Date.now();
        out[name] = await within(20_000, pid(name), name).then((p) => ({ same: p === idle[name].pid, ms: Date.now() - from }), (e) => code(e));
      }
      return out;
    }
    default:
      return "backends";
  }
}
const idle = {};
const pid = async (name) => {
  const [r] = await idle[name].query(name.includes("mysql") ? "SELECT CONNECTION_ID() AS p" : "SELECT pg_backend_pid() AS p");
  return Number(r.p);
};
function state() {
  const out = { instance, errors, rss: process.memoryUsage.rss() };
  for (const [k, s] of Object.entries(sql)) out[k] = sqlView(s);
  for (const [k, m] of Object.entries(mq)) out[k] = mqView(m);
  return out;
}

process.on("unhandledRejection", (e) => note("unhandled", e));
process.on("uncaughtException", (e) => note("uncaught", e));
Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  idleTimeout: 0,
  async fetch(req) {
    try {
      return Response.json(await route(new URL(req.url)));
    } catch (e) {
      return Response.json({ error: code(e), stack: e?.stack }, { status: 500 });
    }
  },
});
if (process.env.AUTOSTART) {
  sqlStart("pg", 1);
  sqlStart("mysql2", 2);
  amqpStart();
  kafkaStart().catch((e) => note("kafka start", e));
}
console.log("backends listening");
