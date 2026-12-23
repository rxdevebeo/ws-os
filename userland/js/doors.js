// Программы проверки входной точки (tools/test-doors.sh, manifests/doors.toml).
//   GET /             "PORT\n"
//   GET /slow?ms=N    ответ через N мс, соединение закрывается, как у
//                     программ с одним запросом на рабочего (gunicorn sync)
//   GET /span?ms=N    ответ через N мс: "НАЧАЛО КОНЕЦ", мс
//   GET /peak         сколько /slow шло сразу, самое большее
//   POST /echo        "РАЗМЕР SHA256\n" тела
//   GET /big?kib=N    N КиБ, байт i — i % 251
//   GET /block?ms=N   N мс без цикла событий: новых соединений программа не
//                     принимает
let now = 0, peak = 0;
Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 255,
  async fetch(req) {
    const url = new URL(req.url);
    const ms = Number(url.searchParams.get("ms") ?? 0);
    if (url.pathname === "/block") Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    if (url.pathname === "/slow") {
      peak = Math.max(peak, ++now);
      await Bun.sleep(ms);
      now--;
      return new Response("slow\n", { headers: { connection: "close" } });
    }
    if (url.pathname === "/span") {
      const from = Date.now();
      await Bun.sleep(ms);
      return new Response(`${from} ${Date.now()}\n`);
    }
    if (url.pathname === "/peak") return new Response(`${peak}\n`);
    if (url.pathname === "/echo") {
      const body = await req.arrayBuffer();
      return new Response(`${body.byteLength} ${new Bun.CryptoHasher("sha256").update(body).digest("hex")}\n`);
    }
    if (url.pathname === "/big") {
      const n = Number(url.searchParams.get("kib")) * 1024;
      return new Response(Uint8Array.from({ length: n }, (_, i) => i % 251));
    }
    return new Response(`${process.env.PORT}\n`);
  },
});
