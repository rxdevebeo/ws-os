// Проверка правила dns (tools/test-dns.sh).
//   GET /lookup?name=N&backend=libc|c-ares|system  адреса имени или код ошибки
//   GET /raw?hex=BYTES  датаграмма DNS-серверу: ok или код ошибки
//   GET /flood?name=N&n=K  K вопросов подряд: «отправлено отказано»
//   GET /tcp?hex=BYTES  то же соединением TCP (длина — в BYTES)
//   GET /get?url=U      ответ другого сервера или код ошибки
import fs from "node:fs";
import dgram from "node:dgram";
import net from "node:net";

const server = fs.readFileSync("/etc/resolv.conf", "utf8").match(/nameserver (\S+)/)[1];
const sock = dgram.createSocket("udp4");
sock.on("error", () => {});
await new Promise((ok) => sock.bind(0, "0.0.0.0", ok));
const send = (data) =>
  new Promise((resolve) => {
    try {
      sock.send(data, 53, server, (e) => resolve(e ? (e.code ?? String(e)) : "ok"));
    } catch (e) {
      resolve(e?.code ?? String(e));
    }
  });
const question = (name) =>
  Buffer.concat([
    Buffer.from([0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ...name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])),
    Buffer.from([0, 0, 1, 0, 1]),
  ]);

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    const q = (k) => url.searchParams.get(k);
    switch (url.pathname) {
      case "/lookup":
        try {
          const r = await Bun.dns.lookup(q("name"), { family: 4, backend: q("backend") });
          return new Response(`${r.map((a) => a.address).join(" ")}\n`);
        } catch (e) {
          return new Response(`${e?.code ?? e}\n`);
        }
      case "/raw":
        return new Response(`${await send(Buffer.from(q("hex"), "hex"))}\n`);
      case "/flood": {
        const data = question(q("name"));
        let ok = 0;
        const n = Number(q("n"));
        for (let i = 0; i < n; i++) if ((await send(data)) === "ok") ok++;
        return new Response(`${ok} ${n - ok}\n`);
      }
      case "/tcp":
        return new Response(
          await new Promise((resolve) => {
            const s = net.connect({ host: server, port: 53 });
            s.once("error", (e) => resolve(`${e.code}\n`));
            s.once("connect", () =>
              s.write(Buffer.from(q("hex"), "hex"), (e) => (s.destroy(), resolve(`${e ? e.code : "ok"}\n`))),
            );
          }),
        );
      case "/get":
        try {
          return new Response(await (await fetch(q("url"))).text());
        } catch (e) {
          return new Response(`${e?.code ?? e}\n`);
        }
      default:
        return new Response("ready\n");
    }
  },
});
