import { SQL } from "bun";
import { readFileSync } from "node:fs";

const sql = new SQL({
  adapter: "mysql", hostname: "127.0.0.1", port: 3306, database: "app", username: "app",
  password: readFileSync("/run/secrets/db_password", "utf8").trim(), max: 8,
});
const table = () => sql`CREATE TABLE IF NOT EXISTS visits (id BIGINT AUTO_INCREMENT PRIMARY KEY, at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`;

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const { pathname } = new URL(req.url);
    try {
      if (pathname === "/healthz") {
        await sql`SELECT 1`;
        return new Response("ok\n");
      }
      await table();
      await sql`INSERT INTO visits () VALUES ()`;
      const [{ n }] = await sql`SELECT count(*) AS n FROM visits`;
      return new Response(`It works. Visits: ${n}\n`);
    } catch (e) {
      console.error(e);
      return new Response("the database does not answer\n", { status: 503 });
    }
  },
});
