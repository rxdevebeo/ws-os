// «Уязвимое» приложение проверок tools/test-breach.sh и tools/test-scanners.sh.
//   GET /, /actuator/health  есть; прочие пути — 404 (tools/test-scanners.sh)
//   GET /slow?ms=N          честный долгий запрос
//   GET /fetch?url=U        SSRF: соединяется, куда велел посетитель
//   GET /later?url=U        то же из таймера, уже после ответа
//   GET /run                чужой код: вызов вне профиля (setpriority)
//   GET /read?path=P        обход путей на чтение
//   GET /write?path=P       и на запись
//   GET /lock?path=P        открыть r+, как ради замка
import fs from "node:fs";
import os from "node:os";

const go = (url) => fetch(url, { signal: AbortSignal.timeout(3000) }).then(() => "ok", (e) => e.code ?? String(e));
const attempt = (f) => {
  try {
    f();
    return "ok";
  } catch (e) {
    return e.code ?? String(e);
  }
};

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  idleTimeout: 60,
  async fetch(req) {
    const url = new URL(req.url);
    const arg = (name) => url.searchParams.get(name);
    switch (url.pathname) {
      case "/slow":
        await Bun.sleep(Number(arg("ms")));
        return new Response("slow\n");
      case "/fetch":
        return new Response(`${await go(arg("url"))}\n`);
      case "/later":
        setTimeout(() => go(arg("url")), 1500);
        return new Response("later\n");
      case "/run":
        return new Response(`${attempt(() => os.setPriority(0, 5))}\n`);
      case "/read":
        return new Response(`${attempt(() => fs.readFileSync(arg("path")))}\n`);
      case "/write":
        return new Response(`${attempt(() => fs.writeFileSync(arg("path"), "x"))}\n`);
      case "/lock":
        return new Response(`${attempt(() => fs.closeSync(fs.openSync(arg("path"), "r+")))}\n`);
    }
    const known = url.pathname === "/" || url.pathname === "/actuator/health";
    return known ? new Response("ready\n") : new Response("no such page\n", { status: 404 });
  },
});
console.log("breach app listening");
