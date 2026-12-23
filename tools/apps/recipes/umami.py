"""Umami: сайт, событие, статистика. Миграции — своим заданием: Prisma запускает для них отдельную программу."""
from _node import NodeApp

MIGRATE = r"""
import pg from 'pg'; import fs from 'node:fs';
const c = new pg.Client({ connectionString: process.env.DATABASE_URL }); await c.connect();
await c.query('CREATE TABLE IF NOT EXISTS stand_migrations (name text PRIMARY KEY)');
const dir = '/app/umami/prisma/migrations';
for (const n of fs.readdirSync(dir).filter((n) => fs.existsSync(`${dir}/${n}/migration.sql`)).sort()) {
  if ((await c.query('SELECT 1 FROM stand_migrations WHERE name = $1', [n])).rowCount) continue;
  const sql = fs.readFileSync(`${dir}/${n}/migration.sql`, 'utf8');
  if (/^[^-]*CONCURRENTLY/im.test(sql)) { // такой индекс в транзакции не создают
    for (const part of sql.split(/;\s*$/m)) if (part.replace(/--.*$/gm, '').trim()) await c.query(part);
    await c.query('INSERT INTO stand_migrations VALUES ($1)', [n]);
  } else {
    await c.query('BEGIN'); await c.query(sql); await c.query('INSERT INTO stand_migrations VALUES ($1)', [n]); await c.query('COMMIT');
  }
  console.log('migration', n);
}
await c.end();
"""


class Recipe(NodeApp):
    versions = ("3.5.0", "3.5.1")
    services = ("pg",)
    variants = ("p",)
    entry = "server.js"

    def build(self, b):
        b.sh("""docker pull -q ghcr.io/umami-software/umami:$V >/dev/null; c=$(docker create ghcr.io/umami-software/umami:$V); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/app/. $OUT/; mkdir $OUT/lib""")
        self.launcher(b)
        self.node(b, "cd lib && npm init -y >/dev/null && npm install --no-audit --no-fund pg@8.23.1")
        (b.out / "lib/migrate.mjs").write_text(MIGRATE)

    def programs(self, v):
        env = {"DATABASE_URL": f"postgresql://umami:{self.pw}@{self.target.host}:5432/umami", "APP_SECRET": self.pw, "HOSTNAME": "127.0.0.1", "DISABLE_TELEMETRY": "1", "DISABLE_UPDATES": "1", "NEXT_TELEMETRY_DISABLED": "1"}
        return {"": self.run(env, writable=["/app/umami/.next"]), "migrate": dict(job=True, command=["/bin/node", "/app/umami/lib/migrate.mjs"], env=env)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/api/auth/login", {"username": "admin", "password": "umami"}).json["token"]

    def main(self, s):
        import time
        site = s.http("POST", "/api/websites", {"name": "hello", "domain": "example.com"}).json["id"]
        s.http("POST", "/api/send", {"type": "event", "payload": {"website": site, "url": "/x", "hostname": "example.com", "language": "en", "screen": "800x600", "title": "x"}},
               headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"})
        now = int(time.time() * 1000)
        a = s.http("GET", f"/api/websites/{site}/stats?startAt={now - 3600000}&endAt={now + 60000}").text
        assert '"pageviews":1' in a.replace(" ", "") or '"value":1' in a.replace(" ", ""), a[:200]
        s.http("GET", "/login").find("(<html)")
        s.http("GET", "/script.js").find("(umami)")

    def write(self, s, mark):
        s.http("POST", "/api/websites", {"name": mark, "domain": "example.com"}, timeout=15)

    def has(self, s, mark):
        return mark in s.http("GET", f"/api/websites?pageSize=500&search={mark}").text
