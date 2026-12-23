"""Payload CMS: чистый образец (Next.js) с базой на выбор."""
import json
from _node import NodeApp

CONFIG = """import { sqliteAdapter } from '@payloadcms/db-sqlite'
import { postgresAdapter } from '@payloadcms/db-postgres'
import { lexicalEditor } from '@payloadcms/richtext-lexical'
import path from 'path'
import { buildConfig } from 'payload'
import { fileURLToPath } from 'url'
import { Users } from './collections/Users'
MIGRATIONS
const dirname = path.dirname(fileURLToPath(import.meta.url))
const pg = process.env.DB_KIND === 'pg'
export default buildConfig({
  admin: { user: Users.slug, importMap: { baseDir: path.resolve(dirname) } },
  collections: [{ ...Users, auth: { tokenExpiration: 86400 } }, { slug: 'notes', access: { read: () => true }, fields: [{ name: 'title', type: 'text' }] }],
  editor: lexicalEditor(),
  secret: process.env.PAYLOAD_SECRET || 'build',
  telemetry: false,
  typescript: { autoGenerate: false },
  db: pg
    ? postgresAdapter({ pool: { connectionString: process.env.DATABASE_URL }, push: false, migrationDir: path.resolve(dirname, 'migrations-pg'), PGMOVE })
    : sqliteAdapter({ client: { url: process.env.DATABASE_URL || 'file:/tmp/build.db' }, push: false, migrationDir: path.resolve(dirname, 'migrations-lite'), LITEMOVE }),
})
"""

# В имени миграции — время создания: у отдельно собранной новой версии оно
# другое, и она создавала бы таблицы заново. У проекта эти файлы в репозитории.
RENAME = """import fs from 'node:fs'
for (const d of ['src/migrations-pg', 'src/migrations-lite']) {
  for (const f of fs.readdirSync(d)) {
    const to = f.replace(/^[0-9]{8}_[0-9]{6}_start/, '20260101_000000_start')
    fs.renameSync(d + '/' + f, d + '/' + to)
    if (to.endsWith('.ts')) fs.writeFileSync(d + '/' + to, fs.readFileSync(d + '/' + to, 'utf8').replace(/[0-9]{8}_[0-9]{6}_start/g, '20260101_000000_start'))
  }
}
"""


class Recipe(NodeApp):
    versions = ("3.96.0", "3.97.0")
    services = ("pg",)
    entry = "server.js"
    memory = 768
    health = "/api/notes"

    def build(self, b):
        b.unpack(f"https://github.com/payloadcms/payload/archive/refs/tags/v{b.v}.tar.gz", to="p", strip=1)
        w = b.tmp / "p/templates/blank"
        plain = CONFIG.replace("MIGRATIONS\n", "").replace(", PGMOVE", "").replace(", LITEMOVE", "")
        full = CONFIG.replace("MIGRATIONS", "import { migrations as moves } from './migrations-pg'\nimport { migrations as steps } from './migrations-lite'").replace("PGMOVE", "prodMigrations: moves").replace("LITEMOVE", "prodMigrations: steps")
        (w / "src/payload.config.ts").write_text(plain)
        (w / "full.ts").write_text(full)
        (w / "rename.mjs").write_text(RENAME)
        b.sh(r"""cd p/templates/blank; rm -rf 'src/app/(frontend)' src/app/my-route tests .npmrc .yarnrc playwright.config.ts vitest.config.mts vitest.setup.ts
sed -i "s/const nextConfig: NextConfig = {/&\n  output: 'standalone',/" next.config.ts; grep -q standalone next.config.ts""")
        p = json.loads((w / "package.json").read_text())
        keep = ("typescript", "tsx", "@types/node", "@types/react", "@types/react-dom")
        deps = {k.replace("mongodb", "sqlite"): x.replace("workspace:*", b.v) for k, x in p["dependencies"].items()} | {"@payloadcms/db-postgres": b.v}
        (w / "package.json").write_text(json.dumps({"name": "stand", "version": "1.0.0", "type": "module", "dependencies": deps, "devDependencies": {k: x for k, x in p["devDependencies"].items() if k in keep}}))
        self.node(b, "cd /w && npm install --no-audit --no-fund --legacy-peer-deps && export NODE_OPTIONS=--no-deprecation PAYLOAD_SECRET=build NEXT_TELEMETRY_DISABLED=1 && "
                     "DB_KIND=pg DATABASE_URL=postgres://x npx payload migrate:create start --skip-empty && DB_KIND=lite npx payload migrate:create start --skip-empty && node rename.mjs && cat src/migrations-pg/index.ts && mv full.ts src/payload.config.ts && npx payload generate:importmap && npx next build && "
                     "cp -a .next/standalone/. /app/payload/ && mkdir -p /app/payload/.next && cp -a .next/static /app/payload/.next/ && ls -a /app/payload", args='-v "$PWD/p/templates/blank":/w')
        self.launcher(b)

    def programs(self, v):
        env = {"PORT": "{PORT}", "HOSTNAME": "127.0.0.1", "PAYLOAD_SECRET": self.pw, "NEXT_TELEMETRY_DISABLED": "1"}
        env |= {"DB_KIND": "lite", "DATABASE_URL": "file:/data/data.db"} if v == "l" else {"DB_KIND": "pg", "DATABASE_URL": f"postgresql://payload:{self.pw}@{self.target.host}:5432/payload"}
        return {"": self.run(env, writable=["/app/payload/.next"])}

    def setup(self, s):
        who = {"email": "root@example.com", "password": s.pw}
        s.http.jar.clear()
        if not s.memo.get("user"):
            s.http("POST", "/api/users/first-register", who | {"confirm-password": s.pw}, ok=None, timeout=60)
            s.memo["user"] = 1
        s.http.headers["Authorization"] = "JWT " + s.http("POST", "/api/users/login", who, timeout=60).json["token"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/admin/login", timeout=60).find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"title": mark}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", f"/api/notes?where[title][equals]={mark}").json["totalDocs"] > 0
