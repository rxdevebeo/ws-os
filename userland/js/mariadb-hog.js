// Захваченная программа на общей MariaDB (tools/test-mariadb.sh): знает свой
// пароль и делает всё, что позволяет база.
//   GET /ready        ответ базы
//   GET /connect?n=N  открыть N соединений и держать; ответ — JSON
//                     {open, errors: {ошибка: сколько}}
//   GET /lock         в первом соединении: сроки сеанса сняты, транзакция с
//                     блокировкой всех своих строк не закрывается
//   GET /load         в остальных соединениях — тяжёлые запросы по кругу;
//                     с endless — без срока (сеанс снимает его себе сам)
//   GET /rest         больше тяжёлых запросов не начинать
//   GET /status       {open, heavy, stopped: {ошибка: сколько}}
//   GET /try?q=SQL    запросы одного сеанса: "ok" или ошибка базы
//   GET /root         войти под root без пароля: "ok" или ошибка базы
//   GET /release      закрыть всё
import { SQL } from "bun";

const options = {
  adapter: "mysql", hostname: "127.0.0.1", port: 3306, database: "hog",
  username: process.env.DB_USER, password: `${process.env.DB_USER}-test`, max: 1,
};
let held = [];
let heavy = 0;
let loading = false;
let stopped = {};
const reason = (e) => `${e.errno ?? ""} ${e.message ?? e}`.trim();
const count = (map, e) => { map[reason(e)] = (map[reason(e)] ?? 0) + 1; };
const close = (c) => c.close({ timeout: 0 }).catch(() => {});

async function load(c) {
  while (loading) {
    try {
      await c.unsafe("SELECT SUM(SHA2(CONCAT(a.id, b.id, d.id), 512) LIKE '0%') FROM rows_ a, rows_ b, rows_ d");
      heavy++;
    } catch (e) {
      count(stopped, e);
      await Bun.sleep(50);
    }
  }
}

Bun.serve({
  port: Number(process.env.PORT ?? 3100),
  idleTimeout: 200,
  async fetch(req) {
    const url = new URL(req.url);
    try {
      switch (url.pathname) {
        case "/ready": {
          const c = new SQL(options);
          try {
            await c.unsafe("SELECT 1");
          } finally {
            await close(c);
          }
          return new Response("ok\n");
        }
        case "/connect": {
          const errors = {};
          const n = Number(url.searchParams.get("n"));
          await Promise.all(Array.from({ length: n }, async () => {
            const c = new SQL(options);
            try {
              await c.unsafe("SELECT 1");
              held.push(c);
            } catch (e) {
              count(errors, e);
              await close(c);
            }
          }));
          return Response.json({ open: held.length, errors });
        }
        case "/lock":
          // Сроки сеанса программа снимает себе сама.
          await held[0].unsafe("SET SESSION idle_transaction_timeout = 0, innodb_lock_wait_timeout = 1000000, wait_timeout = 1000000");
          await held[0].unsafe("SET autocommit = 0");
          await held[0].unsafe("UPDATE rows_ SET v = v + 1");
          return new Response("ok\n");
        case "/load":
          loading = true;
          stopped = {};
          if (url.searchParams.has("endless"))
            for (const c of held.slice(1)) await c.unsafe("SET SESSION max_statement_time = 0");
          for (const c of held.slice(1)) load(c);
          return new Response("ok\n");
        case "/rest":
          loading = false;
          return new Response("ok\n");
        case "/status":
          return Response.json({ open: held.length, heavy, stopped });
        case "/try": {
          const c = new SQL(options);
          try {
            for (const q of url.searchParams.getAll("q")) await c.unsafe(q);
            return new Response("ok\n");
          } catch (e) {
            return new Response(`${reason(e)}\n`);
          } finally {
            await close(c);
          }
        }
        case "/root": {
          const c = new SQL({ ...options, username: "root", password: "", database: "mysql" });
          try {
            await c.unsafe("SELECT 1");
            return new Response("ok\n");
          } catch (e) {
            return new Response(`${reason(e)}\n`);
          } finally {
            await close(c);
          }
        }
        case "/release":
          loading = false;
          await Promise.all(held.map(close));
          held = [];
          return new Response("ok\n");
      }
      return new Response("no such path\n", { status: 404 });
    } catch (e) {
      return new Response(`${reason(e)}\n`, { status: 500 });
    }
  },
});
console.log("mariadb-hog: listening");
