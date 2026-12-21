// Приложение проверки `after` и `health` (tools/test-services.sh).
//   START_DELAY_MS  пауза до начала прослушивания
//   GET /healthz    200; после /sick?ms=N — 500 (N мс), после /mute — без ответа
//   GET /pid        номер процесса
//   GET /fill?mb=N  N файлов по 1 МиБ в /tmp: "записано код_ошибки"
//   GET /crash      выход с кодом 1
//   MODE=job        задание: строка в лог и выход
import { writeFileSync } from "node:fs";
if (process.env.MODE === "job") {
  console.log("migrate ran");
  process.exit(0);
}
const port = Number(process.env.PORT ?? process.env.LISTEN_PORT);
const name = process.env.APP_NAME;
let state = "ok";
await Bun.sleep(Number(process.env.START_DELAY_MS ?? 0));
Bun.serve({
  port,
  fetch: async (req) => {
    const path = new URL(req.url).pathname;
    if (path === "/healthz") {
      if (state === "mute") await new Promise(() => {});
      return new Response(state, { status: state === "ok" ? 200 : 500 });
    }
    if (path === "/sick" || path === "/mute") state = path.slice(1);
    if (path === "/sick") setTimeout(() => (state = "ok"), Number(new URL(req.url).searchParams.get("ms")));
    if (path === "/fill") {
      const n = Number(new URL(req.url).searchParams.get("mb"));
      const mb = new Uint8Array(1 << 20).fill(1);
      let ok = 0;
      let err = "";
      for (let i = 0; i < n; i++) {
        try {
          writeFileSync(`/tmp/${name}-${process.pid}-${i}`, mb);
          ok++;
        } catch (e) {
          err = e.code ?? String(e);
          break;
        }
      }
      return new Response(`${ok} ${err}\n`);
    }
    if (path === "/crash") setTimeout(() => process.exit(1), 10);
    return new Response(`${name} ${process.pid} ${state}\n`);
  },
});
console.log(`${name} listening on ${port}`);
