// Приложение проверки шлюза исходящего HTTP (tools/test-out.sh,
// tools/test-broker.sh): передаёт запрос проверки на ?to=АДРЕС и возвращает
// ответ; /stream?to=АДРЕС — части ответа и когда пришла каждая, мс;
// /upload?to=АДРЕС&mib=N — форма с файлом в N МиБ, ответ и sha256 файла;
// /live?to=АДРЕС&send=JSON — WebSocket: шлёт строки списка по одной на каждое
// полученное сообщение; длины или тексты ответов, код и причина закрытия;
// /burst?n=N — N одинаковых алертов; /many?to=АДРЕС&n=N — N запросов сразу,
// /many без адреса — их ответы; /secret — что видно в секретах;
// /exit — выход с кодом 1.
import { readFileSync } from "node:fs";

const gateway = "http://127.0.0.1:7001";

/// Шлёт N алертов по нескольким соединениям; сколько принято и за сколько мс.
async function burst(n) {
  const started = Date.now();
  let next = 0;
  let accepted = 0;
  const worker = async () => {
    while (next < n) {
      const body = `order ${next++} failed: no database`;
      const r = await fetch(`${gateway}/alerts`, { method: "POST", body });
      await r.arrayBuffer();
      if (r.status === 202) accepted++;
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  return { accepted, ms: Date.now() - started };
}
/// Соединение WebSocket до закрытия или до ответа на последнюю строку.
function live(to, lines) {
  return new Promise((done) => {
    const got = [];
    const ws = new WebSocket(to);
    ws.onmessage = ({ data }) => {
      got.push(data.length > 100 ? data.length : data);
      if (lines.length) ws.send(lines.shift());
      else ws.close(1000);
    };
    ws.onclose = ({ code, reason }) => done({ got, code, reason });
  });
}
let last = {};
let many = [];

Bun.serve({
  // Без KVM файл в 6 МиБ идёт дольше 10 с по умолчанию, и Bun закрыл бы
  // соединение без ответа.
  idleTimeout: 120,
  port: Number(process.env.PORT ?? 3000),
  fetch: async (req) => {
    const url = new URL(req.url);
    if (url.pathname === "/secret") {
      try {
        return new Response(readFileSync("/run/secrets/pay_key", "utf8"));
      } catch (e) {
        return new Response(`${e.code}\n`);
      }
    }
    if (url.pathname === "/exit") process.exit(1);
    if (url.pathname === "/burst") {
      // Дольше срока одного запроса: итог — отдельно, /burst без числа.
      const n = Number(url.searchParams.get("n"));
      if (n) {
        last = {};
        burst(n).then((r) => (last = r), (e) => (last = { error: String(e) }));
      }
      return Response.json(last);
    }
    const to = url.searchParams.get("to");
    if (url.pathname === "/many") {
      // Как /burst: предел запросов у входной точки тут ни при чём.
      if (to) {
        many = [];
        for (let i = 0; i < Number(url.searchParams.get("n")); i++) {
          fetch(to, { method: "POST", body: `${i}` })
            .then(async (r) => many.push(`${r.status} ${await r.text()}`.trim()))
            .catch((e) => many.push(`failed: ${e.code}`));
        }
      }
      return new Response(many.map((line) => `${line}\n`).join(""));
    }
    if (url.pathname === "/stream") {
      const started = Date.now();
      const parts = [];
      const text = new TextDecoder();
      for await (const part of (await fetch(to)).body) {
        parts.push({ ms: Date.now() - started, text: text.decode(part) });
      }
      return Response.json(parts);
    }
    if (url.pathname === "/live") {
      return Response.json(await live(to, JSON.parse(url.searchParams.get("send"))));
    }
    if (url.pathname === "/upload") {
      const form = new FormData();
      form.set("chat_id", url.searchParams.get("chat") ?? "42");
      const file = new Uint8Array(Number(url.searchParams.get("mib")) << 20);
      for (let i = 0; i < file.length; i += 997) file[i] = i;
      form.set("document", new Blob([file]), "файл.bin");
      const r = await fetch(to, { method: "POST", body: form });
      const sha256 = new Bun.CryptoHasher("sha256").update(file).digest("hex");
      return Response.json({ status: r.status, answer: await r.text(), sha256 });
    }
    if (!to) return new Response("ok\n");
    const headers = {};
    for (const name of ["content-type", "idempotency-key", "x-other"]) {
      if (req.headers.has(name)) headers[name] = req.headers.get(name);
    }
    try {
      const body = ["POST", "PUT"].includes(req.method) ? await req.arrayBuffer() : undefined;
      const r = await fetch(to, { method: req.method, headers, body });
      const etag = r.headers.get("etag") ?? "none";
      return new Response(await r.arrayBuffer(), { status: r.status, headers: { etag } });
    } catch (e) {
      return new Response(`failed: ${e.code}\n`, { status: 599 });
    }
  },
});
console.log("out app listening");
