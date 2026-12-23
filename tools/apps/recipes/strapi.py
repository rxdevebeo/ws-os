"""Strapi 5: приложение по образцу с одним видом записей."""
import json
from _node import NodeApp

FILES = {
    "config/server.js": "module.exports = ({ env }) => ({ host: '127.0.0.1', port: env.int('PORT', 1337), url: env('SITE_URL'), app: { keys: [env('SECRET')] }, telemetryDisabled: true });\n",
    "config/admin.js": "module.exports = ({ env }) => ({ auth: { secret: env('SECRET') }, apiToken: { salt: env('SECRET') }, transfer: { token: { salt: env('SECRET') } }, secrets: { encryptionKey: env('SECRET') }, flags: { nps: false, promoteEE: false } });\n",
    "config/api.js": "module.exports = { rest: { defaultLimit: 25, maxLimit: 100 } };\n",
    "config/plugins.js": "module.exports = ({ env }) => ({ 'users-permissions': { config: { jwtSecret: env('SECRET') } } });\n",
    "config/middlewares.js": "module.exports = ['strapi::logger', 'strapi::errors', 'strapi::security', 'strapi::cors', 'strapi::poweredBy', 'strapi::query', 'strapi::body', 'strapi::session', 'strapi::favicon', 'strapi::public'];\n",
    "config/database.js": """module.exports = ({ env }) => ({ connection: env('DB_HOST')
  ? { client: 'postgres', connection: { host: env('DB_HOST'), port: 5432, database: 'strapi', user: 'strapi', password: env('DB_PASSWORD') }, pool: { min: 0, max: 10 } }
  : { client: 'sqlite', connection: { filename: env('DB_FILE', '/tmp/build.db') }, useNullAsDefault: true } });
""",
    "database/migrations/.gitkeep": "",
    "src/index.js": "module.exports = { register() {}, bootstrap() {} };\n",
    "src/api/note/controllers/note.js": "module.exports = require('@strapi/strapi').factories.createCoreController('api::note.note');\n",
    "src/api/note/services/note.js": "module.exports = require('@strapi/strapi').factories.createCoreService('api::note.note');\n",
    "src/api/note/routes/note.js": "module.exports = require('@strapi/strapi').factories.createCoreRouter('api::note.note');\n",
    "src/api/note/content-types/note/schema.json": json.dumps({"kind": "collectionType", "collectionName": "notes", "info": {"singularName": "note", "pluralName": "notes", "displayName": "Note"}, "options": {"draftAndPublish": False}, "attributes": {"title": {"type": "string"}}}),
    "stand.cjs": "require('node:fs').mkdirSync('/data/uploads', { recursive: true });\nconst dir = process.cwd();\nrequire('@strapi/strapi').createStrapi({ appDir: dir, distDir: dir }).start();\n",
}


class Recipe(NodeApp):
    versions = ("5.66.0", "5.67.0")
    services = ("pg",)
    entry = "stand.cjs"
    memory = 768
    health = "/_health"
    synced = "last"
    usual = r"\.strapi-updater\.json"  # отметка о проверке обновлений рядом с кодом

    def build(self, b):
        for path, text in FILES.items():
            (b.out / path).parent.mkdir(parents=True, exist_ok=True)
            (b.out / path).write_text(text)
        (b.out / "package.json").write_text(json.dumps({"name": "stand", "version": "1.0.0", "private": True, "strapi": {"uuid": False}, "engines": {"node": ">=20"}, "dependencies": {
            "@strapi/strapi": b.v, "@strapi/plugin-users-permissions": b.v, "better-sqlite3": "12.8.0", "pg": "8.20.0", "react": "^18.0.0", "react-dom": "^18.0.0", "react-router-dom": "^6.0.0", "styled-components": "^6.0.0"}}))
        self.node(b, "mkdir -p public && npm install --no-audit --no-fund --legacy-peer-deps && SECRET=build STRAPI_TELEMETRY_DISABLED=true npx strapi build && rm -rf public/uploads && ln -s /data/uploads public/uploads && ls")
        b.sh("find $OUT/node_modules \\( -name '*.map' -o -name '*.d.ts' \\) -type f -delete")
        self.launcher(b)

    def programs(self, v):
        env = {"PORT": "{PORT}", "SITE_URL": self.site, "SECRET": self.pw, "STRAPI_TELEMETRY_DISABLED": "true", "STRAPI_DISABLE_UPDATE_NOTIFICATION": "true", "BROWSER": "false"}
        env |= {"DB_FILE": "/data/data.db"} if v == "l" else {"DB_HOST": self.target.host, "DB_PASSWORD": self.pw}
        return {"": self.run(env)}

    def setup(self, s):
        who = {"email": "root@example.com", "password": s.pw[:40] + "Aa1"}
        if not s.http("GET", "/admin/init").json["data"]["hasAdmin"]:
            s.http("POST", "/admin/register-admin", who | {"firstname": "R", "lastname": "S"}, timeout=60)
        s.http.headers.pop("Authorization", None)
        # Сеанс панели короткий: для нагрузки — ключ API.
        if "key" not in s.memo:
            a = s.http("POST", "/admin/login", who).json["data"]
            s.http.headers["Authorization"] = "Bearer " + (a.get("accessToken") or a["token"])
            s.memo["key"] = s.http("POST", "/admin/api-tokens", {"name": "stand", "description": "", "type": "full-access", "lifespan": None}).json["data"]["accessKey"]
        s.http.headers["Authorization"] = "Bearer " + s.memo["key"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/admin/").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"data": {"title": mark}}, timeout=15)

    def has(self, s, mark):
        return bool(s.http("GET", f"/api/notes?filters[title][$eq]={mark}").json["data"])
