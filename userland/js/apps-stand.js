// Видит ли машина WS-OS базы и очереди стенда (tools/hetzner-apps.sh).
// GET /check?via=private — по частной сети, via=public — по имени db.apps.test
// с TLS и проверкой сертификата; only=pg,valkey — часть служб. Ответ — JSON:
// служба → версия или ошибка.
import net from "node:net";
import tls from "node:tls";

const { STAND_HOST, STAND_PASSWORD: password, STAND_CA } = process.env;
const ca = STAND_CA ? Buffer.from(STAND_CA, "base64").toString() : undefined;
const NAME = "db.apps.test";
const secure = { ca, servername: NAME, rejectUnauthorized: true };

function within(ms, promise) {
  let t;
  return Promise.race([promise, new Promise((_, no) => (t = setTimeout(() => no(new Error("timeout")), ms)))]).finally(() => clearTimeout(t));
}
async function sql(adapter, port, username, database, host, pub) {
  const db = new Bun.SQL({ adapter, hostname: host, port, username, password, database, max: 1, connectionTimeout: 5, tls: pub ? secure : false });
  try {
    const [row] = await db.unsafe("SELECT version() AS v");
    return String(row.v).slice(0, 40);
  } finally {
    await db.close({ timeout: 0 }).catch(() => {});
  }
}
// Первые байты ответа: сервер говорит сам или отвечает на hello.
function banner(host, port, hello, pub) {
  return new Promise((yes, no) => {
    const s = pub ? tls.connect({ host, port, ...secure }) : net.connect({ host, port });
    s.on(pub ? "secureConnect" : "connect", () => hello && s.write(hello));
    s.once("data", (d) => (yes(d.toString("latin1")), s.destroy()));
    s.once("error", no);
    s.once("close", () => no(new Error("closed")));
  });
}
async function valkey(host, pub) {
  const auth = `*2\r\n$4\r\nAUTH\r\n$${password.length}\r\n${password}\r\n`;
  const got = await banner(host, pub ? 6380 : 6379, auth, pub);
  if (!got.startsWith("+OK")) throw new Error(got.slice(0, 60));
  return "AUTH OK";
}
async function rabbit(host, pub) {
  const got = await banner(host, pub ? 5671 : 5672, Buffer.from("AMQP\0\0\x09\x01", "latin1"), pub);
  const at = got.indexOf("versionS");
  if (at < 0) throw new Error("no Connection.Start");
  return "RabbitMQ " + got.slice(at + 12, at + 17);
}
async function mongo(host) {
  // OP_MSG с документом { hello: 1, $db: "admin" }.
  const doc = Buffer.from("\x10hello\0\x01\0\0\0\x02$db\0\x06\0\0\0admin\0\0", "latin1");
  const msg = Buffer.alloc(25 + doc.length);
  msg.writeInt32LE(msg.length, 0);
  msg.writeInt32LE(1, 4);
  msg.writeInt32LE(2013, 12);
  msg.writeInt32LE(doc.length + 4, 21);
  doc.copy(msg, 25);
  const got = await banner(host, 27017, msg);
  if (!got.includes("isWritablePrimary\0\x01")) throw new Error("not a writable primary");
  return "primary of " + (/setName\0....([a-z0-9]+)/s.exec(got)?.[1] ?? "no replica set");
}
async function search(host, port) {
  const { version } = await (await fetch(`http://${host}:${port}/`)).json();
  return `${version.distribution ?? "elasticsearch"} ${version.number}`;
}
// Поисковики, MongoDB и почта — без TLS, поэтому только в частной сети.
const checks = {
  pg: (h, p) => sql("postgres", 5432, "stand", "stand", h, p),
  mariadb: (h, p) => sql("mariadb", 3306, "probe", "probe", h, p),
  // Пароль MySQL 8.4 принимает только по TLS, поэтому TLS и в частной сети.
  mysql: (h) => sql("mysql", 3307, "probe", "probe", h, true),
  valkey,
  rabbit,
  mongo: (h, p) => (p ? null : mongo(h)),
  opensearch: (h, p) => (p ? null : search(h, 9200)),
  elastic: (h, p) => (p ? null : search(h, 9201)),
  mailpit: (h, p) => (p ? null : banner(h, 1025)),
};

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname !== "/check") return new Response("ok\n");
    const pub = url.searchParams.get("via") === "public";
    const only = url.searchParams.get("only")?.split(",") ?? Object.keys(checks);
    const out = {};
    await Promise.all(
      only.filter((n) => checks[n]).map(async (n) => {
        try {
          const v = await within(10_000, Promise.resolve(checks[n](pub ? NAME : STAND_HOST, pub)));
          if (v !== null) out[n] = { ok: true, v: v.trim() };
        } catch (e) {
          out[n] = { ok: false, v: String(e?.code ?? "") + " " + String(e?.message ?? e).slice(0, 120) };
        }
      }),
    );
    return Response.json(out);
  },
});
