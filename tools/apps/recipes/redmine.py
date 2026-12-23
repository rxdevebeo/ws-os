"""Redmine: задачи через REST, вложение, поиск."""
from _rb import RbApp

# Пакеты для баз Gemfile выбирает по этому файлу; в Gemfile.lock образа — все четыре.
DATABASE = """production:
<% if ENV["DB_HOST"] %>
  adapter: postgresql
  host: <%= ENV["DB_HOST"] %>
  database: redmine
  username: redmine
  password: <%= ENV["DB_PASSWORD"] %>
  connect_timeout: 5
<% else %>
  adapter: sqlite3
  database: /data/redmine.db
  timeout: 10000
<% end %>
  pool: 12
other1:
  adapter: postgresql
other2:
  adapter: sqlite3
other3:
  adapter: mysql2
other4:
  adapter: sqlserver
"""
PUMA = 'threads 3, 8\nport ENV.fetch("PORT"), "127.0.0.1"\nworkers 0\n'
READY = """require 'fileutils'
FileUtils.mkdir_p(%w[/data/files])
require '/app/redmine/config/application'
Rails.application.load_tasks
Rake::Task['environment'].invoke
ActiveRecord.dump_schema_after_migration = false
ActiveRecord::Tasks::DatabaseTasks.migrate
ActiveRecord::Base.descendants.each(&:reset_column_information)
Redmine::DefaultData::Loader.load('en') if Redmine::DefaultData::Loader.no_data?
Setting.rest_api_enabled = 1
u = User.find_by_login('admin')
u.password = u.password_confirmation = ENV['ADMIN_PASSWORD']; u.must_change_passwd = false; u.save!
t = Token.find_or_initialize_by(user_id: u.id, action: 'api'); t.save!; t.update_column(:value, ENV['API_KEY'])
unless Project.find_by_identifier('stand')
  p = Project.new(name: 'Stand', identifier: 'stand'); p.trackers = Tracker.all; p.enabled_module_names = %w[issue_tracking files wiki]; p.save!
end
"""


class Recipe(RbApp):
    versions = ("7.0.3", "7.0.4")
    synced = False  # SQLite в Rails: WAL и synchronous = NORMAL
    services = ("pg",)
    ref = "redmine:{V}-alpine"
    at = "/usr/src/redmine"
    gems = "/usr/local/bundle"
    arch = "x86_64-linux-musl"
    memory = 512
    flat = True
    health = "/login"

    def build(self, b):
        self.image(b)
        for name, text in {"config/database.yml": DATABASE, "config/puma.rb": PUMA, "ready.rb": READY}.items():
            (b.out / name).write_text(text)
        self.link(b, tmp="/tmp", log="/tmp", files="/data/files")
        self.inside(b, "ruby bin/rails assets:precompile && ls public/assets | head -3; rm -f /tmp/*.log", env="-e SECRET_KEY_BASE=x -e BUNDLE_FROZEN=false")

    def programs(self, v):
        env = {"SECRET_KEY_BASE": self.pw * 2, "ADMIN_PASSWORD": self.pw, "API_KEY": self.pw[:40]} | ({"DB_HOST": self.target.host, "DB_PASSWORD": self.pw} if v == "p" else {})
        return {"ready": self.run("ready.rb", env=env, job=True), "": self.run(self.bin("puma"), "-C", "config/puma.rb", env=env | {"PORT": "{PORT}"})}

    def setup(self, s):
        s.http.headers["X-Redmine-API-Key"] = s.pw[:40]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        up = s.http("POST", "/uploads.json?filename=a.txt", raw=b"text", headers={"Content-Type": "application/octet-stream"}).json["upload"]["token"]
        i = s.http("POST", "/issues.json", {"issue": {"project_id": "stand", "subject": "with file", "uploads": [{"token": up, "filename": "a.txt", "content_type": "text/plain"}]}}).json["issue"]["id"]
        a = s.http("GET", f"/issues/{i}.json?include=attachments").json["issue"]["attachments"][0]
        assert s.http("GET", f"/attachments/download/{a['id']}/a.txt").body == b"text"
        s.http("GET", "/projects/stand/issues").find("(with file)")

    def write(self, s, mark):
        s.http("POST", "/issues.json", {"issue": {"project_id": "stand", "subject": mark}}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", f"/issues.json?status_id=*&subject={mark}").json["total_count"] > 0
