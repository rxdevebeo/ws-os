"""Zammad: заявки через REST; рабочий и WebSocket — отдельные программы, поиск — Elasticsearch."""
import time
from _rb import RbApp

READY = """require 'fileutils'
FileUtils.mkdir_p(%w[/data/storage])
require '/app/zammad/config/application'
Rails.application.load_tasks
Rake::Task['environment'].invoke
Rake::Task['db:migrate'].invoke
fresh = !User.exists?
Rake::Task['db:seed'].invoke if fresh
UserInfo.current_user_id = 1
Setting.set('es_url', ENV['ES_URL']); Setting.set('es_index', ENV['ES_INDEX'])
Setting.set('system_init_done', true); Setting.set('api_token_access', true); Setting.set('websocket_port', ENV['WS_PORT'])
u = User.find_by(login: 'root@example.com') || User.create!(login: 'root@example.com', email: 'root@example.com', firstname: 'Root', lastname: 'One', password: ENV['ADMIN_PASSWORD'], active: true, roles: Role.where(name: %w[Admin Agent]), groups: Group.all, updated_by_id: 1, created_by_id: 1)
t = Token.find_by(action: 'api', user_id: u.id) || Token.create!(action: 'api', persistent: true, user_id: u.id, name: 'stand', preferences: { permission: %w[admin ticket.agent] })
t.update_column(:token, ENV['API_KEY'])
Rake::Task['zammad:searchindex:rebuild'].invoke if fresh
"""
DATABASE = 'production:\n  adapter: postgresql\n  encoding: utf8\n  pool: 40\n  connect_timeout: 5\n'


class Recipe(RbApp):
    # Запрос, у которого при выходе Puma ошибка базы случилась в ensure, приказ
    # завершиться теряет, и Ruby ждёт его вечно (на Linux тоже) — отсюда health.
    # Без Redis программы Zammad выходят (abort_on_exception) и ждут перезапуска.
    usual = r"zammad-.(-worker|-ws)?(\[\d+\])?:? (exited with code 1\b|is in a crash loop)|health /favicon.ico failed|boot not confirmed|trial release not confirmed automatically|write to /app/zammad/_boot\b.* refused"
    versions = ("7.3.0", "7.3.1")
    services = ("pg", "valkey", "elastic")
    variants = ("p",)
    ref = "ghcr.io/zammad/zammad:{V}"
    at = "/opt/zammad"
    gems = "/usr/local/bundle"
    libs = ("libjemalloc.so.2",)
    abi = "3.4.0"
    memory = 1280
    health = "/api/v1/getting_started"

    def build(self, b):
        self.image(b, extra="rm -rf /out/spec /out/doc /out/.codex; find /out/public -name '*.map' -delete\n")
        (b.out / "ready.rb").write_text(READY)
        (b.out / "config/database.yml").write_text(DATABASE)
        self.link(b, tmp="/tmp", log="/tmp", storage="/data/storage")

    def programs(self, v):
        t = self.target
        env = {"SECRET_KEY_BASE": self.pw * 2, "DATABASE_URL": f"postgres://{self.name}:{self.pw}@{t.host}:5432/{self.name}?pool=40", "REDIS_URL": f"redis://:{self.pw}@{t.host}:{t.port('valkey')}/{self.db}", "ES_URL": f"http://{t.host}:9201", "ES_INDEX": f"zammad{self.db}",
               "ADMIN_PASSWORD": "Aa1!" + self.pw[:30], "API_KEY": self.pw[:40], "WS_PORT": str(self.port + 2), "ZAMMAD_DISABLE_YJIT": "true", "ZAMMAD_DOCKER": "true", "MAX_THREADS": "10", "ZAMMAD_WEB_CONCURRENCY": "0"}
        return {"ready": self.run("ready.rb", env=env, job=True), "": self.run(self.bin("puma"), "-C", "config/puma.rb", "-b", "tcp://127.0.0.1:{PORT}", env=env, health="/favicon.ico"),
                "worker": self.run("script/background-worker.rb", "start", env=env),
                "ws": self.run("script/websocket-server.rb", "-b", "127.0.0.1", "-p", str(self.port + 2), "start", env=env, port=self.port + 2, memory_mib=768)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Token token=" + s.pw[:40]

    def main(self, s):
        mark = f"hello{time.time_ns()}"
        self.write(s, mark)
        assert self.has(s, mark)
        # В поиск заявку кладёт рабочий: имя берётся из Elasticsearch.
        for _ in range(90):
            if s.http("GET", f"/api/v1/tickets/search?query=title:{mark}").json:
                break
            time.sleep(1)
        else:
            raise AssertionError("поиск заявку не нашёл")
        s.http("GET", "/").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        a = s.http("POST", "/api/v1/tickets", {"title": mark, "group": "Users", "customer": "root@example.com", "article": {"subject": mark, "body": "text", "type": "note", "internal": False}}, timeout=20).json
        s.memo.setdefault("numbers", {})[mark] = a["id"]

    def has(self, s, mark):
        i = s.memo.get("numbers", {}).get(mark)
        return bool(i) and s.http("GET", f"/api/v1/tickets/{i}").json["title"] == mark
