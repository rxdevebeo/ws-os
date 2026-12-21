// Приложение проверки лога и оповещений (tools/test-log.sh, tools/test-notify.sh):
// тело POST /out и /err — строкой в stdout или stderr, GET /spam?from=N&n=M —
// M длинных строк, /work?ms=N — ответ через N мс, /fds?n=N&ms=M — N открытых
// файлов на M мс (бюджет fds), /exit — выход с кодом 1.
import { closeSync, openSync, writeSync } from "node:fs";

const pad = "x".repeat(3000);
Bun.serve({
  port: 3000,
  fetch: async (req) => {
    const url = new URL(req.url);
    if (url.pathname === "/spam") {
      const from = Number(url.searchParams.get("from"));
      const n = Number(url.searchParams.get("n"));
      for (let i = from; i < from + n; i++) writeSync(1, `spam ${i} ${pad}\n`);
    } else if (url.pathname === "/work") {
      await Bun.sleep(Number(url.searchParams.get("ms")));
    } else if (url.pathname === "/fds") {
      const fds = [];
      for (let i = 0; i < Number(url.searchParams.get("n")); i++) {
        fds.push(openSync("/app/log.js", "r"));
      }
      setTimeout(() => fds.forEach((fd) => closeSync(fd)), Number(url.searchParams.get("ms")));
    } else if (url.pathname === "/exit") {
      process.exit(1);
    } else if (req.method === "POST") {
      writeSync(url.pathname === "/err" ? 2 : 1, `${await req.text()}\n`);
    }
    return new Response("ok\n");
  },
});
console.log("log app listening");
