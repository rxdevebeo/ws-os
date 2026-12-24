// Проверка хранилища секретов (tools/test-vault.sh): программа читает свои
// секреты из /run/secrets и окружения. Только для теста: настоящая
// программа значения секретов наружу не отдаёт.
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";

const PORT = Number(process.env.PORT ?? 3000);
// Неверный пароль базы: программа не стартует (откат restart, FAILURES В8).
if (process.env.DB_PASSWORD === "broken") {
  console.log("vault app: bad DB_PASSWORD, exiting");
  process.exit(1);
}

Bun.serve({
  port: PORT,
  hostname: "127.0.0.1",
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/secret") {
      try {
        return new Response(readFileSync(`/run/secrets/${url.searchParams.get("name")}`, "utf8"));
      } catch (e) {
        return new Response(`error ${e?.code ?? e}`);
      }
    }
    if (url.pathname === "/env") {
      return new Response(process.env[url.searchParams.get("name")] ?? "unset");
    }
    // Рабочий и домашний каталоги (workdir, HOME; tools/test-env.sh): был ли
    // файл прошлого запуска, затем новый.
    if (url.pathname === "/dirs") {
      const dir = `${homedir()}/.cache/app`;
      const old = existsSync(`${dir}/mark`);
      mkdirSync(dir, { recursive: true });
      writeFileSync(`${dir}/mark`, "x");
      return new Response(`${process.cwd()} ${existsSync("vault.js")} ${realpathSync(dir)} ${old}`);
    }
    // Пояс процесса (ключ timezone манифеста, tools/test-env.sh).
    if (url.pathname === "/tz") {
      const d = new Date(Date.UTC(2026, 6, 1, 12));
      return new Response(
        `${Intl.DateTimeFormat().resolvedOptions().timeZone} ${d.getTimezoneOffset()} ${d.getHours()}`,
      );
    }
    return new Response("vault test app\n");
  },
});
console.log(`vault app listening on ${PORT}`);
