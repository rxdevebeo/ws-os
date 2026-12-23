"""Cal.com: виды встреч через tRPC, публичная страница. Миграции — своим заданием (Prisma запускает для них отдельную программу)."""
from _node import NodeApp
from umami import MIGRATE

SITE = "http://10.78.1.10:3001"  # адрес вшит в собранные страницы: вариант один, порт первый в группе


class Recipe(NodeApp):
    versions = ("6.1.16", "6.2.0")
    services = ("pg", "smtp")
    variants = ("p",)
    entry = "server.js"
    where = "/apps/web"
    memory = 1536
    health = "/auth/login"

    def build(self, b):
        b.sh("""docker image inspect calcom/cal.com:v$V >/dev/null 2>&1 || docker pull -q calcom/cal.com:v$V; c=$(docker create calcom/cal.com:v$V); trap 'docker rm $c >/dev/null' EXIT
w=/calcom/apps/web; docker cp -q $c:$w/.next/standalone/. $OUT/; docker cp -q $c:$w/.next/static $OUT/apps/web/.next/static; docker cp -q $c:$w/public $OUT/apps/web/; mkdir -p $OUT/lib; docker cp -q $c:/calcom/packages/prisma/migrations $OUT/lib/migrations
grep -rlI http://localhost:3000 $OUT/apps/web | xargs -r sed -i 's|http://localhost:3000|%s|g'
find $OUT -name '*.map' -type f -delete""" % SITE)
        self.launcher(b)
        # Образ собран под glibc, база группы — под musl: библиотека картинок своя.
        (b.out / "lib/build.sh").write_text("""set -e
v=$(node -p "require('/app/calcom/node_modules/sharp/package.json').version"); mkdir /tmp/s; cd /tmp/s; npm init -y >/dev/null; npm install --no-audit --no-fund sharp@$v; cp -a node_modules/@img/. /app/calcom/node_modules/@img/
cd /app/calcom/lib; npm init -y >/dev/null; npm install --no-audit --no-fund pg@8.23.1
""")
        self.node(b, "sh lib/build.sh")
        (b.out / "lib/migrate.mjs").write_text(MIGRATE.replace("/app/umami/prisma/migrations", "/app/calcom/lib/migrations"))

    def programs(self, v):
        t = self.target
        url = f"postgresql://calcom:{self.pw}@{t.host}:5432/calcom"
        env = {"DATABASE_URL": url, "DATABASE_DIRECT_URL": url, "NEXTAUTH_SECRET": self.pw, "CALENDSO_ENCRYPTION_KEY": self.pw[:32], "NEXTAUTH_URL": self.site + "/api/auth", "NEXT_PUBLIC_WEBAPP_URL": self.site, "NEXT_PUBLIC_WEBSITE_URL": self.site,
               "ALLOWED_HOSTNAMES": '"10.78.1.10:3001"', "HOSTNAME": "127.0.0.1", "PORT": "{PORT}", "CALCOM_TELEMETRY_DISABLED": "1", "NEXT_TELEMETRY_DISABLED": "1", "EMAIL_FROM": "cal@example.com", "EMAIL_SERVER_HOST": t.host, "EMAIL_SERVER_PORT": "1025", "CRON_API_KEY": self.pw}
        return {"": self.run(env, writable=["/app/calcom/apps/web/.next"]), "migrate": dict(job=True, command=["/bin/node", "/app/calcom/lib/migrate.mjs"], env=env)}

    def setup(self, s):
        who = {"username": "root1", "full_name": "Root One", "email_address": "root@example.com", "password": s.pw[:40] + "Aa1"}
        s.http.jar.clear()
        s.http("POST", "/api/auth/setup", who, ok=None, timeout=60)
        token = s.http("GET", "/api/auth/csrf").json["csrfToken"]
        s.http("POST", "/api/auth/callback/credentials?json=true", form={"email": who["email_address"], "password": who["password"], "csrfToken": token, "callbackUrl": self.site, "json": "true", "totpCode": ""}, timeout=60)
        assert s.http("GET", "/api/auth/session").json.get("user"), "сеанса нет"

    def main(self, s):
        if not self.has(s, "hello"):
            self.write(s, "hello")
        s.http("GET", "/root1/hello", timeout=60).find("(<html)")
        s.http("GET", "/root1", timeout=60).find("(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/trpc/eventTypesHeavy/create?batch=1", {"0": {"json": {"title": mark, "slug": mark, "length": 15, "description": "", "locations": [{"type": "integrations:daily"}]}}}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/root1/{mark}", ok=None, timeout=30).status == 200
