"""Medusa: магазин; события, замки и сценарии — через Valkey."""
import json
from _node import NodeApp

CONFIG = """import { defineConfig } from '@medusajs/framework/utils'
const redis = process.env.REDIS_URL
module.exports = defineConfig({
  admin: { disable: false },
  projectConfig: {
    databaseUrl: process.env.DATABASE_URL, databaseDriverOptions: { ssl: false, sslmode: 'disable' }, redisUrl: redis,
    http: { storeCors: process.env.SITE_URL!, adminCors: process.env.SITE_URL!, authCors: process.env.SITE_URL!, jwtSecret: process.env.SECRET || 'build', cookieSecret: process.env.SECRET || 'build', jwtExpiresIn: '7d' },
  },
  modules: [
    { resolve: '@medusajs/medusa/event-bus-redis', options: { redisUrl: redis } },
    { resolve: '@medusajs/medusa/workflow-engine-redis', options: { redis: { redisUrl: redis } } },
    { resolve: '@medusajs/medusa/cache-redis', options: { redisUrl: redis } },
    { resolve: '@medusajs/medusa/file', options: { providers: [{ resolve: '@medusajs/medusa/file-local', id: 'local', options: { upload_dir: '/data/static', backend_url: process.env.SITE_URL + '/static' } }] } },
  ],
})
"""

# Задание идёт при каждом старте, а команда user не терпит, если он уже есть.
USER = """const { Client } = require('pg');
(async () => {
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  const { rowCount } = await c.query('select 1 from "user" where email = $1', ['root@example.com']);
  await c.end();
  if (rowCount) return;
  process.argv[1] = require.resolve('./node_modules/@medusajs/cli/cli.js');
  require(process.argv[1]);
})().catch((e) => { console.error(e); process.exit(1); });
"""


class Recipe(NodeApp):
    versions = ("2.25.1", "2.25.2")
    services = ("pg", "valkey")
    variants = ("p",)
    entry = "node_modules/@medusajs/cli/cli.js"
    memory = 1024
    health = "/health"

    def build(self, b):
        w = b.tmp / "m"
        (w / "src").mkdir(parents=True)
        (w / "medusa-config.ts").write_text(CONFIG)
        (w / "tsconfig.json").write_text(json.dumps({"compilerOptions": {"target": "ES2021", "esModuleInterop": True, "module": "Node16", "moduleResolution": "Node16", "emitDecoratorMetadata": True, "experimentalDecorators": True, "skipLibCheck": True, "skipDefaultLibCheck": True, "declaration": False, "sourceMap": False,
                                               "outDir": "./.medusa/server", "rootDir": "./", "jsx": "react-jsx", "forceConsistentCasingInFileNames": True, "resolveJsonModule": True}, "ts-node": {"swc": True}, "include": ["**/*"], "exclude": ["node_modules", ".medusa/server", ".medusa/admin", ".cache"]}))
        (w / "package.json").write_text(json.dumps({"name": "stand", "version": "1.0.0", "private": True, "dependencies": {f"@medusajs/{x}": b.v for x in ("admin-sdk", "cli", "framework", "medusa")},
                                                    "devDependencies": {"@swc/core": "^1.7.28", "@types/node": "^20.12.11", "@types/react": "^19.0.0", "react": "^19.3.1", "react-dom": "^19.3.1", "ts-node": "^10.9.2", "typescript": "^5.6.2", "vite": "^8.3.8", "prop-types": "^15.8.1"}}))
        self.node(b, "cd /w && npm install --no-audit --no-fund --legacy-peer-deps && npx medusa build && cp -a .medusa/server/. /app/medusa/ && npm prune --omit=dev --legacy-peer-deps --no-audit --no-fund && cp -a node_modules /app/medusa/ && ls -a /app/medusa", args='-v "$PWD/m":/w')
        b.sh("find $OUT/node_modules \\( -name '*.map' -o -name '*.d.ts' \\) -type f -delete")
        self.launcher(b)
        (b.out / "user.cjs").write_text(USER)

    def programs(self, v):
        t = self.target
        env = {"DATABASE_URL": f"postgres://medusa:{self.pw}@{t.host}:5432/medusa", "REDIS_URL": f"redis://:{self.pw}@{t.host}:6379/{self.db}", "SITE_URL": self.site, "SECRET": self.pw, "PORT": "{PORT}", "HOST": "127.0.0.1", "MEDUSA_DISABLE_TELEMETRY": "true", "MEDUSA_FF_ANALYTICS": "false"}
        web = self.run(env)
        call = lambda *a: web | {"command": [*web["command"], *a], "job": True, "kernel_heap_kib": 8192}  # у задания по умолчанию 2 МиБ: ENOBUFS
        return {"migrate": call("db:migrate"), "user": call("user", "-e", "root@example.com", "-p", self.pw) | {"command": [*web["command"][:-1], "user.cjs", "user", "-e", "root@example.com", "-p", self.pw]}, "": web | {"command": [*web["command"], "start"]}}

    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/auth/user/emailpass", {"email": "root@example.com", "password": s.pw}).json["token"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/app").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/admin/products", {"title": mark, "options": [{"title": "size", "values": ["m"]}]}, timeout=20, ok=None if mark == "hello" else (200, 201))

    def has(self, s, mark):
        return any(p["title"] == mark for p in s.http("GET", f"/admin/products?q={mark}&fields=title").json["products"])
