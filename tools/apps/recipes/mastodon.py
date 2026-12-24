"""Mastodon: веб, Sidekiq и потоковый сервер на своём Node — отдельными программами."""
import time, urllib.request
from _rb import RbApp

READY = """require 'fileutils'
FileUtils.mkdir_p(%w[/data/system])
require '/app/mastodon/config/application'
Rails.application.load_tasks
Rake::Task['environment'].invoke
Rake::Task['db:prepare'].invoke
ActiveRecord::Base.descendants.each(&:reset_column_information)
unless User.exists?(email: 'root@example.com')
  a = Account.new(username: 'stand'); a.save!(validate: false)
  u = User.new(email: 'root@example.com', password: ENV['ADMIN_PASSWORD'], agreement: true, approved: true, role: UserRole.find_by(name: 'Owner'), account: a, confirmed_at: Time.now.utc)
  u.bypass_registration_checks = true if u.respond_to?(:bypass_registration_checks=)
  u.save!(validate: false); u.update_columns(approved: true)
end
u = User.find_by!(email: 'root@example.com')
app = Doorkeeper::Application.find_or_create_by!(name: 'stand') { |x| x.redirect_uri = 'urn:ietf:wg:oauth:2.0:oob'; x.scopes = 'read write follow push' }
t = Doorkeeper::AccessToken.find_by(application_id: app.id, resource_owner_id: u.id) || Doorkeeper::AccessToken.create!(application_id: app.id, resource_owner_id: u.id, scopes: 'read write follow push')
t.update_column(:token, ENV['API_KEY'])
"""


class Recipe(RbApp):
    versions = ("5.0.3", "5.0.4")
    services = ("pg", "valkey")
    variants = ("p",)
    ref = "ghcr.io/mastodon/mastodon:v{V}"
    at = "/opt/mastodon"
    gems = "/usr/local/bundle"
    libs = ("libvips.so.42", "libglib-2.0.so.0", "libgobject-2.0.so.0", "libjemalloc.so.2")
    flat = True
    memory = 768
    health = "/health"

    def build(self, b):
        self.image(b, extra="rm -rf /out/spec /out/docs; find /out/public -name '*.map' -delete\n")
        i = "ghcr.io/mastodon/mastodon-streaming:v$V"
        b.sh(f"docker image inspect {i} >/dev/null 2>&1 || docker pull -q {i} >/dev/null; rm -rf $OUT/streaming; "
             f"docker run --rm --user 0 --entrypoint sh -v \"$OUT\":/out {i} -c 'cp -a /opt/mastodon/streaming /out/; [ -e /out/streaming/node_modules ] || cp -a /opt/mastodon/node_modules /out/streaming/; cp /opt/mastodon/package.json /out/streaming.json; cp -L $(command -v node) /out/_node; ldd /out/_node | sed -n \"s/.*=> \\(\\/[^ ]*\\) .*/\\1/p\" | grep -vE \"/(libc|libm|libdl|libpthread|librt)\\.\" | while read -r f; do cp -Ln $f /out/_lib/ || true; done'")
        (b.out / "ready.rb").write_text(READY)
        # TLS завершает входная точка; на стенде запросы идут без него.
        b.sh("sed -i 's/config.force_ssl = true/config.force_ssl = false/' $OUT/config/environments/production.rb")
        self.link(b, **{"tmp": "/tmp", "log": "/tmp", "public/system": "/data/system"})

    def programs(self, v):
        t, key = self.target, (self.pw * 2)[:64]
        db = {"DB_HOST": t.host, "DB_PORT": "5432", "DB_NAME": self.name, "DB_USER": self.name, "DB_PASS": self.pw, "REPLICA_DB_TASKS": "false", "REDIS_URL": f"redis://:{self.pw}@{t.host}:{t.port('valkey')}/{self.db}"}
        env = db | {"SECRET_KEY_BASE": key, "OTP_SECRET": key, "LOCAL_DOMAIN": self.site.split("//")[1], "SINGLE_USER_MODE": "false", "ADMIN_PASSWORD": self.pw, "API_KEY": self.pw[:40], "WEB_CONCURRENCY": "0", "MAX_THREADS": "8", "BIND": "127.0.0.1",
                    "ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY": key[:32], "ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY": key[:32], "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT": key[:32],
                    "STREAMING_API_BASE_URL": f"ws://{self.site.split('//')[1].split(':')[0]}:{self.port + 2}", "SMTP_DELIVERY_METHOD": "test", "MASTODON_SIDEKIQ_READY_FILENAME": "sidekiq_ready"}
        stream = dict(command=["/app/mastodon/_node", "/app/mastodon/streaming/index.js"], profile="node", memory_mib=256, file_locks=True, port=self.port + 2, health="/api/v1/streaming/health",
                      env=db | {"NODE_ENV": "production", "BIND": "127.0.0.1", "LD_LIBRARY_PATH": "/app/mastodon/_lib", "TMPDIR": "/tmp"})
        return {"ready": self.run("ready.rb", env=env, job=True), "": self.run(self.bin("puma"), "-C", "config/puma.rb", env=env | {"PORT": "{PORT}"}),
                "sidekiq": self.run(self.bin("sidekiq"), "-c", "5", env=env), "stream": stream}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.pw[:40]

    def main(self, s):
        # Поток событий: запись должна прийти и туда (Sidekiq → Valkey → Node).
        host, port = s.http.base.rsplit(":", 1)
        stream = urllib.request.urlopen(urllib.request.Request(f"{host}:{int(port) + 2}/api/v1/streaming/user", headers=s.http.headers), timeout=60)
        mark = f"hello {time.time_ns()}"
        s.http("POST", "/api/v1/statuses", {"status": mark})
        end = time.time() + 60
        while mark.encode() not in (line := stream.readline()):
            assert line and time.time() < end, "в потоке записи нет"
        stream.close()
        assert mark in s.http("GET", "/api/v1/timelines/home").text
        s.http("GET", "/@stand").find("(<html|<!DOCTYPE html|<!doctype html)")

    # Записей разрешено 300 за три часа, поэтому нагрузка — фильтрами.
    def write(self, s, mark):
        s.http("POST", "/api/v2/filters", {"title": mark, "context": ["home"]}, timeout=15)

    def has(self, s, mark):
        # Запросов — не больше 300 за 5 минут: список один на проверку всех записей.
        at, titles = getattr(s, "filters", (0, set()))
        if time.time() - at > 10 or mark not in titles:
            titles = {x["title"] for x in s.http("GET", "/api/v2/filters").json}
            s.filters = time.time(), titles
        return mark in titles
