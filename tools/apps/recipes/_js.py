"""Образцы на Node и Bun: одна страница и одно API заметок поверх разных каркасов."""
import json, time
from group import App, Failed

# База — отдельным модулем вне сборщика каркаса: SQLite у варианта l, PostgreSQL у p.
DB = r'''
const url = process.env.DATABASE_URL;
let run;
if (url) {
  const { default: pg } = await import('pg');
  const ssl = process.env.DB_CA ? { ca: (await import('node:fs')).readFileSync(process.env.DB_CA, 'utf8') } : undefined;
  const pool = new pg.Pool({ connectionString: url, max: 6, ssl, connectionTimeoutMillis: 5000, keepAlive: true });
  pool.on('error', (e) => console.error('pool:', e.message));
  run = async (sql, args = []) => (await pool.query(sql, args)).rows;
} else {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync('/data/app.db');
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000');
  run = async (sql, args = []) => db.prepare(sql.replace(/\$\d/g, '?')).all(...args);
}
let ready;
const init = () => (ready ??= (async () => {
  await run('CREATE TABLE IF NOT EXISTS notes (title TEXT PRIMARY KEY, body TEXT)');
  if (process.env.APP_VERSION === '2') await run('ALTER TABLE notes ADD COLUMN extra TEXT').catch(() => {});
})().catch((e) => { ready = undefined; throw e; }));
export const add = async (title) => { await init(); await run('INSERT INTO notes (title, body) VALUES ($1, $2) ON CONFLICT (title) DO NOTHING', [title, title]); return { title }; };
export const find = async (title) => { await init(); return run('SELECT title FROM notes WHERE title = $1', [title]); };
export const count = async () => { await init(); return Number((await run('SELECT count(*) AS n FROM notes'))[0].n); };
export const query = async (sql, args) => { await init(); return run(sql, args); };
'''


class JsApp(App):
    profile = "node"
    versions = ("1", "2")
    services = ("pg",)
    public = True
    image = "node:24-alpine"
    deps, dev, files = {}, {}, {}
    lib = {"pg": "8.23.1"}
    scripts = {}
    steps = "npm install --no-audit --no-fund && npm run build && npm prune --omit=dev --no-audit --no-fund"
    after = ""
    command = ()
    memory = 256
    more = {}
    health = "/"

    def build(self, b):
        def put(path, text):
            (b.out / path).parent.mkdir(parents=True, exist_ok=True)
            (b.out / path).write_text(text)
        put("package.json", json.dumps({"name": self.name + "-sample", "version": f"{b.v}.0.0", "private": True, "type": "module", "scripts": self.scripts,
                                       "dependencies": self.deps, "devDependencies": self.dev}))
        put("lib/package.json", json.dumps({"name": "lib", "private": True, "type": "module", "dependencies": self.lib}))
        put("lib/db.mjs", DB)
        for path, text in self.files.items():
            put(path, text)
        self.node(b, "(cd lib && npm install --no-audit --no-fund) && " + self.steps)
        if self.after:
            b.sh(self.after)

    def node(self, b, command):
        b.sh(f'docker run --rm -e npm_config_cache=/cache -e NEXT_TELEMETRY_DISABLED=1 -e NUXT_TELEMETRY_DISABLED=1 -e ASTRO_TELEMETRY_DISABLED=1 -v /srv/apps/npm:/cache '
             f'-v "$OUT":/app/{self.name} -w /app/{self.name} {self.image} sh -c {json.dumps(command)}')

    def env(self, v):
        t = self.target
        here = f"/app/{self.name}"
        e = {"NODE_ENV": "production", "HOST": "127.0.0.1", "HOSTNAME": "127.0.0.1", "DB_MODULE": here + "/lib/db.mjs", "APP_VERSION": self.version, "ORIGIN": self.site, "TMPDIR": "/tmp"}
        if v == "p":
            e["DATABASE_URL"] = f"postgres://{self.name}:{self.pw}@{t.host}:5432/{self.name}"
            if t.public:
                e["DB_CA"] = "/etc/stand-ca.pem"
        return e

    def programs(self, v):
        return {"": dict(command=[c.replace("{HERE}", f"/app/{self.name}") for c in self.command], env=self.env(v), memory_mib=self.memory, file_locks=True, **self.more)}

    def setup(self, s): ...

    def main(self, s):
        self.write(s, "hello")
        a = s.http("GET", "/")
        a.find(r"(notes: ?(?:<!-- -->)?\d+)")
        import re
        for src in re.findall(r'(?:src|href)="(/[^"]+\.(?:js|css|mjs)[^"]*)"', a.text)[:3]:
            assert s.http("GET", src).body

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"title": mark}, timeout=10)

    def has(self, s, mark):
        for _ in range(self.wait):
            if s.http("GET", f"/api/notes?title={mark}").json:
                return True
            time.sleep(0.5)
        return False

    wait = 1
