// Приложение для сценариев нагрузки (tools/load.py, tools/test-load.sh).
//   GET /              короткий ответ
//   GET /work?ms=N     ответ через N мс (асинхронно, как запрос к БД)
//   GET /cpu?ms=N      N мс вычислений в обработчике (блокирует цикл событий)
//   GET /hash?n=N      N шагов вычислений без системных вызовов
//   GET /asset/N       статичный файл N КиБ (1..1024) с Cache-Control
//                      public: его отдаёт кэш входной точки (стенд этапа
//                      11а, tools/hetzner-bench.sh; у nginx — файл с диска)
//   GET /blob/N        те же байты без Cache-Control: каждый ответ — от
//                      программы
//   GET /chunked/N     те же байты потоком по 16 КиБ, длина неизвестна
//                      (Transfer-Encoding: chunked)
//   GET /degrade?ms=N  задержка всех следующих ответов на N мс (деградация
//                      апстрима; 0 — выключить)
//   GET /stats         счётчики приложения
//   GET /headers       заголовки запроса, как их видит приложение (JSON)
//   POST /login        200, если тело — right; иначе, как и на GET, 401
//   GET /verify         проверка входа по cookie who: имя — 200 и Remote-User, без неё — 302, broken — 500
//   /closed/            метод и Remote-User, каким его видит приложение
//   GET /public/ИМЯ     страница без разрешения кэшу: общая или, с cookie who, личная;
//                      private, cookie и strict (must-revalidate) — ответы, которые
//                      сами себя так называют
//   POST /upload/ИМЯ    байт тела и сколько мс приложение его ждало
//   GET /session/      Cookie, каким его видит приложение, и новая cookie sid
//   POST /echo         тело запроса обратно (длина и SHA-256)
//   POST /sink         читает тело и отвечает его длиной (загрузка на стенде)
//   GET /churn         мусор на каждый запрос: сборка мусора под нагрузкой
//   GET /stream?n=N    N порций ответом в формате chunked
//   GET /env-keys      имена переменных окружения (без значений): у
//                      приложения не должно быть ключа TLS (tools/test-tls.sh)
//   GET /whoami        номер экземпляра (WSOS_INSTANCE), pid и APP_NAME
//                      (домены, tools/test-domains.sh)
//   GET /fetch?url=U   fetch(U): статус или ошибка (правила outbound манифеста)
//   GET /listen?port=P Bun.listen на P: "ok" или ошибка (порты манифеста)
//   GET /sys-write     запись в /sys/wsos/params: у программы без control в
//                      манифесте — ошибка EACCES (tools/test-control.sh)
//   GET /cached?ttl=T&swr=S&ms=D&size=B&k=K
//                      ответ с Cache-Control: s-maxage=T (и
//                      stale-while-revalidate=S) через D мс, тело — номер
//                      вызова и B байт заполнения (кэш ответов, этап 9,
//                      tools/test-cache.sh); K — только для разных адресов;
//                      &etag=1 — с ETag, на If-None-Match с ним — 304
//   GET /private, /cookie, /vary   ответы, которые общий кэш хранить не должен
//   GET /site-headers  заголовки, которые действуют и на соседние поддомены
//   GET /purge?path=P  инвалидация кэша входной точки: «purge P» (или
//                      «prefix P», если P кончается на *) в /sys/wsos/cache
//   GET /cache-stats   /sys/wsos/cache
//   GET /bans?cmd=C    запись C в /sys/wsos/bans (если есть), затем его текст
//   GET /exit          завершает приложение с кодом 1 (автомат отключения
//                      входной точки, tools/test-gateway.sh)
//   GET /sse?gap=S&n=N поток событий (text/event-stream): событие сразу,
//                      затем ещё N-1 через S с (tools/test-sse.sh)
let broken = false;
let hits = 0;
let degrade = 0;
let cached = 0;
// Запросы /work, отменённые клиентом (входная точка сбрасывает соединение,
// когда клиент ушёл: req.signal).
let aborted = 0;
// Датаграммы по портам UDP (`/udp`).
const udpCounts = new Map();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Тела /asset/N: одинаковые у всех экземпляров и у файлов nginx на стенде
// (tools/hetzner-bench.sh пишет те же байты: буквы по номеру байта).
const assets = new Map();
const asset = (kb) => {
  if (!assets.has(kb)) {
    const b = new Uint8Array(kb * 1024);
    for (let i = 0; i < b.length; i++) b[i] = 97 + ((i * 7 + (i >> 10)) % 26);
    assets.set(kb, b);
  }
  return assets.get(kb);
};
// WebSocket, которым при SIGTERM прощаются кодом 1012 (/ws?bye).
const farewell = new Set();
const goodbye = () => {
  for (const ws of farewell) ws.close(1012, "restart");
  setTimeout(() => process.exit(0), 500);
};
const server = Bun.serve({
  // Порт экземпляра задаёт ядро (манифест: port + номер экземпляра).
  port: Number(process.env.PORT ?? 3000),
  // WebSocket через входную точку ядра: приветствие сразу после 101 и эхо.
  websocket: {
    open(ws) {
      ws.send("hello");
      if (ws.data?.bye) {
        if (farewell.size === 0) process.once("SIGTERM", goodbye);
        farewell.add(ws);
      }
    },
    message(ws, msg) {
      ws.send(msg);
    },
  },
  async fetch(req, srv) {
    const url = new URL(req.url);
    if (url.pathname === "/ws") {
      if (srv.upgrade(req, { data: { bye: url.searchParams.has("bye") } })) return;
      return new Response("upgrade failed\n", { status: 426 });
    }
    const ms = Math.min(Number(url.searchParams.get("ms") ?? 0) || 0, 600_000);
    hits++;
    if (url.pathname === "/degrade") {
      degrade = ms;
      return new Response(`degrade ${degrade} ms\n`);
    }
    if (url.pathname === "/stats") {
      return Response.json({ hits, degrade, cached, aborted, rss: process.memoryUsage().rss });
    }
    if (url.pathname === "/cached") {
      cached++;
      const n = cached;
      if (ms > 0) await sleep(ms);
      const ttl = url.searchParams.get("ttl") ?? "30";
      const swr = url.searchParams.get("swr");
      const size = Math.min(Number(url.searchParams.get("size") ?? 0) || 0, 4 << 20);
      const pad = size > 0 ? Buffer.alloc(size, (n % 26) + 97) : "";
      const cc = `s-maxage=${ttl}${swr ? `, stale-while-revalidate=${swr}` : ""}`;
      if (url.searchParams.has("etag")) {
        const headers = { "cache-control": cc, etag: '"v1"', "content-type": "text/css" };
        if (req.headers.get("if-none-match") === '"v1"') return new Response(null, { status: 304, headers });
        return new Response(`call ${n}\n`, { headers });
      }
      return new Response(Buffer.concat([Buffer.from(`call ${n}\n`), Buffer.from(pad)]), {
        headers: { "cache-control": `s-maxage=${ttl}${swr ? `, stale-while-revalidate=${swr}` : ""}` },
      });
    }
    if (url.pathname === "/break") {
      broken = url.searchParams.get("on") === "1";
      return new Response(`broken ${broken}\n`);
    }
    if (url.pathname === "/price") {
      cached++;
      if (broken) return new Response("oops\n", { status: 500 });
      return new Response(`call ${cached}\n`, { headers: { "cache-control": "s-maxage=1, stale-if-error=60" } });
    }
    if (url.pathname === "/compressed") {
      cached++;
      const gzip = /\bgzip\b/.test(req.headers.get("accept-encoding") ?? "");
      const headers = { "cache-control": "s-maxage=60", vary: "Accept-Encoding" };
      if (gzip) headers["content-encoding"] = "gzip";
      const text = `call ${cached}\n`;
      return new Response(gzip ? Bun.gzipSync(Buffer.from(text)) : text, { headers });
    }
    if (url.pathname === "/private" || url.pathname === "/cookie" || url.pathname === "/vary") {
      cached++;
      const headers = {
        "/private": { "cache-control": "private, max-age=60" },
        "/cookie": { "cache-control": "s-maxage=60", "set-cookie": "sid=1" },
        "/vary": { "cache-control": "s-maxage=60", vary: "accept-language" },
      }[url.pathname];
      return new Response(`call ${cached}\n`, { headers });
    }
    if (url.pathname === "/site-headers") {
      const headers = {
        "strict-transport-security": "max-age=600; includeSubDomains; preload",
        "clear-site-data": '"cookies"',
      };
      return new Response("site\n", { headers });
    }
    if (url.pathname === "/purge") {
      const p = url.searchParams.get("path") ?? "/";
      const soft = url.searchParams.has("soft") ? "soft " : "";
      const line = p === "all" ? "all" : p.endsWith("*") ? `prefix ${p.slice(0, -1)}` : `purge ${p}`;
      try {
        (await import("node:fs")).writeFileSync("/sys/wsos/cache", `${soft}${line}\n`);
        return new Response("purged\n");
      } catch (e) {
        return new Response(`error ${e?.code ?? e}\n`);
      }
    }
    if (url.pathname === "/bans") {
      // Решения по адресам (этап 5): ?cmd=… пишется в /sys/wsos/bans.
      const fs = await import("node:fs");
      const cmd = url.searchParams.get("cmd");
      try {
        if (cmd) fs.writeFileSync("/sys/wsos/bans", `${cmd}\n`);
        return new Response(fs.readFileSync("/sys/wsos/bans", "utf8"));
      } catch (e) {
        return new Response(`error ${e?.code ?? e}\n`);
      }
    }
    if (url.pathname === "/cache-stats") {
      return new Response((await import("node:fs")).readFileSync("/sys/wsos/cache", "utf8"));
    }
    if (url.pathname === "/whoami") {
      return Response.json({ instance: process.env.WSOS_INSTANCE ?? null, pid: process.pid, app: process.env.APP_NAME ?? null });
    }
    if (url.pathname === "/fetch") {
      try {
        const r = await fetch(url.searchParams.get("url"), { signal: AbortSignal.timeout(5000) });
        return new Response(`status ${r.status}\n`);
      } catch (e) {
        return new Response(`error ${e?.code ?? e?.name ?? e}\n`);
      }
    }
    if (url.pathname === "/listen") {
      try {
        const s = Bun.listen({ hostname: "0.0.0.0", port: Number(url.searchParams.get("port")), socket: { data() {} } });
        s.stop(true);
        return new Response("ok\n");
      } catch (e) {
        return new Response(`error ${e?.code ?? e?.name ?? e}\n`);
      }
    }
    if (url.pathname === "/udp") {
      // UDP на порту port (0 — эфемерный): ответ — занятый порт; с count —
      // сколько датаграмм пришло. Ответа отправителю нет (исходящие правила
      // программы его бы не пустили). Проверка фильтра кадров
      // (tools/test-filter.sh): извне доходят только датаграммы на
      // эфемерные порты.
      const port = Number(url.searchParams.get("port") ?? 0);
      if (url.searchParams.has("count")) return new Response(`count ${udpCounts.get(port) ?? 0}\n`);
      try {
        const dgram = await import("node:dgram");
        const sock = dgram.createSocket("udp4");
        await new Promise((ok, fail) => {
          sock.once("error", fail);
          sock.bind(port, "0.0.0.0", ok);
        });
        const bound = sock.address().port;
        udpCounts.set(bound, 0);
        sock.on("message", () => udpCounts.set(bound, udpCounts.get(bound) + 1));
        return new Response(`port ${bound}\n`);
      } catch (e) {
        return new Response(`error ${e?.code ?? e?.name ?? e}\n`);
      }
    }
    if (url.pathname === "/datagram") {
      // Датаграммы длиной sizes (через запятую) на host:port: что вернула
      // отправка каждой (tools/test-long-answers.sh).
      const dgram = await import("node:dgram");
      const [host, port] = [url.searchParams.get("host"), Number(url.searchParams.get("port"))];
      const sock = dgram.createSocket("udp4");
      sock.on("error", () => {});
      const lines = [];
      for (const size of url.searchParams.get("sizes").split(",").map(Number)) {
        const sent = await new Promise((done) => {
          sock.send(Buffer.alloc(size, 120), port, host, (e) => done(e ? (e.code ?? String(e)) : "sent"));
        }).catch((e) => e?.code ?? String(e));
        lines.push(`${size} ${sent}`);
      }
      sock.close();
      return new Response(lines.join("\n") + "\n");
    }
    if (url.pathname === "/sys-write") {
      try {
        (await import("node:fs")).writeFileSync("/sys/wsos/params", "gw_limit_max 28\n");
        return new Response("written\n");
      } catch (e) {
        return new Response(`error ${e?.code ?? e}\n`);
      }
    }
    if (url.pathname === "/throw") throw new Error("secret detail of the handler");
    if (url.pathname === "/env-keys") {
      return Response.json(Object.keys(process.env).sort());
    }
    if (url.pathname === "/exit") {
      setTimeout(() => process.exit(1), 50);
      return new Response("bye\n");
    }
    if (url.pathname === "/sse") {
      // Поток событий молчит дольше простоя Bun (idleTimeout, 10 с).
      srv.timeout(req, 0);
      const gap = Number(url.searchParams.get("gap") ?? 1) * 1000;
      const n = Number(url.searchParams.get("n") ?? 2);
      let i = 0;
      let timer;
      const stream = new ReadableStream({
        start(ctl) {
          const send = () => {
            ctl.enqueue(`data: event ${i++}\n\n`);
            if (i >= n) {
              ctl.close();
            } else {
              timer = setTimeout(send, gap);
            }
          };
          send();
        },
        cancel() {
          clearTimeout(timer);
        },
      });
      return new Response(stream, { headers: { "content-type": "text/event-stream", "cache-control": "no-cache" } });
    }
    if (url.pathname === "/headers") {
      return Response.json(Object.fromEntries(req.headers));
    }
    if (url.pathname === "/sink") {
      return new Response(`${(await req.arrayBuffer()).byteLength}\n`);
    }
    if (url.pathname === "/churn") {
      // Мусор на каждый запрос: мелкие объекты и буфер в 2 МиБ.
      let list = [];
      for (let i = 0; i < 2000; i++) list.push({ id: i, name: `item ${i}`, tags: [i, i + 1] });
      const buffer = new Uint8Array(2 << 20).fill(hits & 255);
      return new Response(`${JSON.stringify(list).length} ${buffer[hits % buffer.length]}\n`);
    }
    if (url.pathname.startsWith("/public/")) {
      if (broken) return new Response("oops\n", { status: 500 });
      const who = /(?:^|; )who=(\w+)/.exec(req.headers.get("cookie") ?? "")?.[1];
      const text = who ? `hello ${who}\n` : `page ${++cached} ${"x".repeat(40000)}\n`;
      const headers = { "content-type": "text/html" };
      if (url.pathname.endsWith("/private")) headers["cache-control"] = "private";
      if (url.pathname.endsWith("/cookie")) headers["set-cookie"] = "sid=1";
      if (url.pathname.endsWith("/strict")) headers["cache-control"] = "s-maxage=1, must-revalidate";
      if (!url.pathname.endsWith("/stream")) return new Response(text, { headers });
      // Длина неизвестна: тело — chunked, как у PHP и CMS.
      const parts = [text.slice(0, 7), text.slice(7)];
      const body = new ReadableStream({
        async pull(c) {
          await Bun.sleep(20);
          parts.length ? c.enqueue(new TextEncoder().encode(parts.shift())) : c.close();
        },
      });
      return new Response(body, { headers });
    }
    if (url.pathname.startsWith("/upload/")) {
      const start = performance.now();
      const size = (await req.arrayBuffer()).byteLength;
      return new Response(`${size} ${Math.round(performance.now() - start)}\n`);
    }
    if (url.pathname === "/verify") {
      const who = /(?:^|; )who=(\w+)/.exec(req.headers.get("cookie") ?? "")?.[1];
      if (who === "broken") return new Response("oops\n", { status: 500 });
      if (who === "exit") process.exit(1);
      if (who) return new Response("ok\n", { headers: { "remote-user": who, "set-cookie": `who=${who}` } });
      const back = encodeURIComponent(`${req.headers.get("x-original-method")} ${req.headers.get("x-original-url")}`);
      return new Response("no\n", { status: 302, headers: { location: `/login?back=${back}` } });
    }
    if (url.pathname.startsWith("/closed/")) {
      const seen = `${req.method} ${req.headers.get("remote-user") ?? "nobody"} ${(await req.text()).length}\n`;
      return new Response(seen, { headers: { "cache-control": "public, max-age=60" } });
    }
    if (url.pathname.startsWith("/session/")) {
      const headers = new Headers({ "cache-control": "max-age=60" });
      if (url.searchParams.has("set")) headers.append("set-cookie", "sid=new; Domain=blog.test; Path=/session; SameSite=Lax");
      return new Response(`${req.headers.get("cookie") ?? "none"}\n`, { headers });
    }
    if (url.pathname === "/login") {
      const ok = (await req.text()) === "right";
      return new Response(ok ? "welcome\n" : "who are you\n", { status: ok ? 200 : 401 });
    }
    if (url.pathname === "/echo") {
      const body = new Uint8Array(await req.arrayBuffer());
      const hash = new Bun.CryptoHasher("sha256").update(body).digest("hex");
      return new Response(`${body.length} ${hash}\n`);
    }
    if (url.pathname === "/big") {
      // Большой ответ одним телом: для клиента, который его не читает.
      const kb = Math.min(Number(url.searchParams.get("kb") ?? 1024) || 1024, 8192);
      return new Response(new Uint8Array(kb * 1024).fill(97));
    }
    if (url.pathname === "/stream") {
      const n = Math.min(Number(url.searchParams.get("n") ?? 3) || 3, 1000);
      let i = 0;
      return new Response(
        new ReadableStream({
          async pull(c) {
            if (i++ >= n) return c.close();
            await sleep(5);
            c.enqueue(new TextEncoder().encode(`part ${i}\n`));
          },
        }),
      );
    }
    if (degrade > 0) await sleep(degrade);
    if (url.pathname === "/work") {
      // Bun сам закрывает соединение после 10 с простоя (idleTimeout).
      if (ms >= 10000) srv.timeout(req, 0);
      const gone = new Promise((r) => req.signal.addEventListener("abort", () => r(true), { once: true }));
      if (await Promise.race([sleep(ms).then(() => false), gone])) {
        aborted++;
        return new Response("aborted\n", { status: 499 });
      }
      return new Response(`work ${ms} ms\n`);
    }
    if (url.pathname.startsWith("/asset/")) {
      const kb = Number(url.pathname.slice(7));
      if (!Number.isInteger(kb) || kb < 1 || kb > 1024) return new Response("asset: 1..1024 KiB\n", { status: 404 });
      return new Response(asset(kb), { headers: { "content-type": "text/plain", "cache-control": "public, max-age=300" } });
    }
    if (url.pathname.startsWith("/blob/")) {
      const kb = Number(url.pathname.slice(6));
      if (!Number.isInteger(kb) || kb < 1 || kb > 1024) return new Response("blob: 1..1024 KiB\n", { status: 404 });
      return new Response(asset(kb));
    }
    if (url.pathname.startsWith("/chunked/")) {
      const kb = Number(url.pathname.slice(9));
      if (!Number.isInteger(kb) || kb < 1 || kb > 1024) return new Response("chunked: 1..1024 KiB\n", { status: 404 });
      const body = asset(kb);
      let at = 0;
      return new Response(new ReadableStream({
        type: "direct",
        async pull(c) {
          for (; at < body.length; at += 16384) {
            c.write(body.subarray(at, at + 16384));
            await c.flush();
          }
          c.close();
        },
      }));
    }
    if (url.pathname === "/hash") {
      // Вычисления без системных вызовов (performance.now() в /cpu — вызов
      // clock_gettime: vDSO нет): n шагов перемешивания.
      const n = Math.min(Number(url.searchParams.get("n") ?? 1000000) || 0, 1e9);
      let x = 0x9e3779b9;
      for (let i = 0; i < n; i++) x = Math.imul(x ^ (x >>> 15), 0x85ebca6b) + i | 0;
      return new Response(`hash ${n} ${x >>> 0}\n`);
    }
    if (url.pathname === "/cpu") {
      const end = performance.now() + ms;
      let x = 0;
      while (performance.now() < end) x++;
      return new Response(`cpu ${ms} ms ${x}\n`);
    }
    return new Response(`ok #${hits}\n`);
  },
});
console.log(`load app listening on ${server.hostname}:${server.port}`);
