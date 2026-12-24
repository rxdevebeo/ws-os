"""Chatwoot: обращения через API; Sidekiq — отдельная программа."""
import time
from _rb import RbApp

READY = """require 'fileutils'
FileUtils.mkdir_p(%w[/data/storage])
require '/app/chatwoot/config/application'
Rails.application.load_tasks
Rake::Task['environment'].invoke
Rake::Task['db:chatwoot_prepare'].invoke
ActiveRecord::Base.descendants.each(&:reset_column_information)
unless User.exists?(email: 'root@example.com')
  account = Account.create!(name: 'Stand')
  u = User.new(name: 'Root', email: 'root@example.com', password: ENV['ADMIN_PASSWORD'], password_confirmation: ENV['ADMIN_PASSWORD'], type: 'SuperAdmin')
  u.skip_confirmation!; u.save!
  AccountUser.create!(account_id: account.id, user_id: u.id, role: :administrator)
  Inbox.create!(name: 'api', account_id: account.id, channel: Channel::Api.create!(account_id: account.id))
end
User.find_by!(email: 'root@example.com').access_token.update_column(:token, ENV['API_KEY'])
Redis::Alfred.delete(Redis::Alfred::CHATWOOT_INSTALLATION_ONBOARDING)
"""


class Recipe(RbApp):
    versions = ("4.20.3", "4.21.0")
    services = ("pg", "valkey")
    variants = ("p",)
    ref = "chatwoot/chatwoot:v{V}"
    gems = "/gems"
    abi = "3.4.0"
    arch = "x86_64-linux-musl"
    memory = 896
    health = "/health"

    def build(self, b):
        self.image(b, extra="rm -rf /out/spec /out/node_modules /out/swagger; find /out/public -name '*.map' -delete\n")
        (b.out / "ready.rb").write_text(READY)
        # Это расширение PostgreSQL ставит только его администратор.
        b.sh("sed -i '/enable_extension.*pg_stat_statements/d' $OUT/db/schema.rb")
        self.link(b, tmp="/tmp", log="/tmp", storage="/data/storage")

    def programs(self, v):
        t, key = self.target, (self.pw * 2)[:64]
        env = {"SECRET_KEY_BASE": key, "FRONTEND_URL": self.site, "POSTGRES_HOST": t.host, "POSTGRES_PORT": "5432", "POSTGRES_DATABASE": self.name, "POSTGRES_USERNAME": self.name, "POSTGRES_PASSWORD": self.pw,
               "REDIS_URL": f"redis://{t.host}:{t.port('valkey')}/{self.db}", "REDIS_PASSWORD": self.pw, "ADMIN_PASSWORD": "Aa1!" + self.pw[:30], "API_KEY": self.pw[:24], "ENABLE_RACK_ATTACK": "false", "RAILS_MAX_THREADS": "8", "SIDEKIQ_CONCURRENCY": "5",
               "DISABLE_TELEMETRY": "true", "DISABLE_SIDEKIQ_ALIVE": "true", "ACTIVE_STORAGE_SERVICE": "local", "RAILS_LOG_LEVEL": "warn", "INSTALLATION_ENV": "docker", "EXECJS_RUNTIME": "Disabled"}
        return {"ready": self.run("ready.rb", env=env, job=True), "": self.run(self.bin("puma"), "-C", "config/puma.rb", "-b", "tcp://127.0.0.1:{PORT}", env=env | {"PORT": "{PORT}", "PIDFILE": "/tmp/puma.pid"}),
                "sidekiq": self.run(self.bin("sidekiq"), "-C", "config/sidekiq.yml", env=env)}

    def setup(self, s):
        s.http.headers["api_access_token"] = s.pw[:24]
        s.api = f"/api/v1/accounts/{s.http('GET', '/api/v1/profile').json['accounts'][0]['id']}"

    def main(self, s):
        inbox = s.http("GET", s.api + "/inboxes").json["payload"][0]["id"]
        # Правило срабатывает в Sidekiq: метка появится, только если он работает.
        if not s.http("GET", s.api + "/automation_rules").json["payload"]:
            s.http("POST", s.api + "/labels", {"title": "stand", "color": "#ff0000", "show_on_sidebar": True})
            s.http("POST", s.api + "/automation_rules", {"name": "stand", "description": "stand", "event_name": "conversation_created", "active": True, "conditions": [{"attribute_key": "status", "filter_operator": "equal_to", "values": ["open"], "query_operator": None}], "actions": [{"action_name": "add_label", "action_params": ["stand"]}]})
        a = s.http("POST", s.api + "/contacts", {"name": "hello", "inbox_id": inbox}).json["payload"]
        c = s.http("POST", s.api + "/conversations", {"source_id": a["contact_inbox"]["source_id"], "inbox_id": inbox, "contact_id": a["contact"]["id"], "status": "open", "message": {"content": "text"}}).json["id"]
        for _ in range(60):
            if "stand" in s.http("GET", f"{s.api}/conversations/{c}/labels").json["payload"]:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("Sidekiq не поставил метку")
        s.http("GET", "/app/login").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", s.api + "/contacts", {"name": mark}, timeout=15)

    def has(self, s, mark):
        return bool(s.http("GET", f"{s.api}/contacts/search?q={mark}").json["payload"])
