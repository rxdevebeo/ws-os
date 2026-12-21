// Соседка захваченной программы на общей MariaDB (tools/test-mariadb.sh).
//   GET /ready    ответ базы
//   GET /lat?s=N  N секунд переводов (две записи и вставка в одной
//                 транзакции); ответ — "число p50 p99 max" (мс)
//   GET /sum      сумма остатков и число строк журнала
import { SQL } from "bun";

const sql = new SQL({
  adapter: "mysql", hostname: "127.0.0.1", port: 3306, database: "shop",
  username: process.env.DB_USER, password: `${process.env.DB_USER}-test`, max: 4,
});

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  idleTimeout: 200,
  async fetch(req) {
    const url = new URL(req.url);
    try {
      switch (url.pathname) {
        case "/ready":
          await sql`SELECT 1`;
          return new Response("ok\n");
        case "/lat": {
          const times = [];
          const end = performance.now() + Number(url.searchParams.get("s")) * 1000;
          while (performance.now() < end) {
            const a = 1 + Math.floor(Math.random() * 100);
            const b = 1 + (a % 100);
            const t = performance.now();
            await sql.begin(async (tx) => {
              await tx`UPDATE account SET balance = balance - 1 WHERE id = ${Math.min(a, b)}`;
              await tx`UPDATE account SET balance = balance + 1 WHERE id = ${Math.max(a, b)}`;
              await tx`INSERT INTO ledger (src, dst) VALUES (${a}, ${b})`;
            });
            times.push(performance.now() - t);
          }
          times.sort((x, y) => x - y);
          const at = (p) => times[Math.min(times.length - 1, Math.floor(times.length * p))].toFixed(1);
          return new Response(`${times.length} ${at(0.5)} ${at(0.99)} ${at(1)}\n`);
        }
        case "/sum": {
          const [row] = await sql`SELECT CAST(SUM(balance) AS CHAR) AS s, (SELECT COUNT(*) FROM ledger) AS n FROM account`;
          return new Response(`${row.s} ${row.n}\n`);
        }
      }
      return new Response("no such path\n", { status: 404 });
    } catch (e) {
      return new Response(`${e.code ?? ""} ${e.message}\n`, { status: 500 });
    }
  },
});
console.log("mariadb-shop: listening");
