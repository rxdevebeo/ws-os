// Программы проверки входной точки (tools/test-doors.sh, manifests/doors.toml).
//   GET /             "PORT\n"
//   GET /slow?ms=N    ответ через N мс, соединение закрывается, как у
//                     программ с одним запросом на рабочего (gunicorn sync)
//   GET /block?ms=N   N мс без цикла событий: новых соединений программа не
//                     принимает
Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 255,
  async fetch(req) {
    const url = new URL(req.url);
    const ms = Number(url.searchParams.get("ms") ?? 0);
    if (url.pathname === "/block") Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    if (url.pathname === "/slow") {
      await Bun.sleep(ms);
      return new Response("slow\n", { headers: { connection: "close" } });
    }
    return new Response(`${process.env.PORT}\n`);
  },
});
