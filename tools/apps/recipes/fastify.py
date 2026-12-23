"""Fastify: запись — сообщением в RabbitMQ, в базу её пишет отдельная программа."""
from _js import JsApp

SERVER = r'''
import Fastify from 'fastify';
import amqp from 'amqplib';
import { readFileSync } from 'node:fs';
const db = await import(process.env.DB_MODULE);
const ca = process.env.DB_CA ? { ca: [readFileSync(process.env.DB_CA)] } : {};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let channel;
async function connect(use) {
  for (;;) {
    try {
      const c = await amqp.connect(process.env.AMQP_URL + '?heartbeat=10', { ...ca, timeout: 5000 });
      c.on('error', (e) => console.error('amqp:', e.message));
      const gone = new Promise((r) => c.on('close', r));
      const ch = await c.createConfirmChannel();
      ch.on('error', (e) => console.error('channel:', e.message));
      await ch.assertQueue('notes', { durable: true });
      await use(ch);
      await gone;
    } catch (e) { console.error('amqp:', e.message); }
    channel = undefined;
    await sleep(1000);
  }
}
if (process.env.ROLE === 'worker') {
  connect(async (ch) => {
    await ch.prefetch(8);
    await ch.consume('notes', async (m) => {
      if (!m) return;
      try { await db.add(JSON.parse(m.content).title); ch.ack(m); } catch (e) { console.error('worker:', e.message); await sleep(500); try { ch.nack(m); } catch {} }
    });
  });
} else {
  connect(async (ch) => { channel = ch; });
  const app = Fastify();
  app.get('/', async (q, r) => r.type('text/html').send(`<h1>notes: ${await db.count()}</h1>`));
  app.get('/api/notes', async (q) => db.find(q.query.title));
  app.post('/api/notes', async (q, r) => {
    if (!channel) return r.code(503).send({ error: 'no queue' });
    await Promise.race([
      new Promise((ok, no) => channel.sendToQueue('notes', Buffer.from(JSON.stringify(q.body)), { persistent: true }, (e) => (e ? no(e) : ok()))),
      sleep(5000).then(() => { throw new Error('no confirm'); })]);
    return { title: q.body.title };
  });
  await app.listen({ host: '127.0.0.1', port: Number(process.env.PORT) });
  process.on('SIGTERM', () => app.close().then(() => process.exit(0)));
}
'''


class Recipe(JsApp):
    services = ("pg", "rabbit")
    variants = ("p",)
    deps = {"fastify": "5.12.10", "amqplib": "2.4.4"}
    steps = "npm install --no-audit --no-fund"
    files = {"server.mjs": SERVER}
    command = ("/bin/node", "{HERE}/server.mjs")
    wait = 30

    def env(self, v):
        t = self.target
        return super().env(v) | {"AMQP_URL": f"amqp{'s' if t.public else ''}://stand:{self.pw}@{t.host}:{t.port('rabbit')}/{self.name}"}

    def programs(self, v):
        p = super().programs(v)
        return p | {"worker": dict(p[""], env=p[""]["env"] | {"ROLE": "worker"}, data=None)}
