"""Rails 8: заметки; подсчёт слов — заданием Solid Queue, очередь — отдельная программа."""
import json, time
from _rb import RbApp

DATABASE = """production:
<% if ENV["DB_HOST"] %>
  adapter: postgresql
  host: <%= ENV["DB_HOST"] %>
  database: <%= ENV["DB_NAME"] %>
  username: <%= ENV["DB_NAME"] %>
  password: <%= ENV["DB_PASSWORD"] %>
  connect_timeout: 5
<% else %>
  adapter: sqlite3
  database: /data/production.sqlite3
  timeout: 10000
  pragmas:
    synchronous: full  # умолчание Rails (normal) теряет последние записи при сбросе питания
<% end %>
  max_connections: 12
"""
CONTROLLER = """class NotesController < ActionController::Base
  skip_forgery_protection
  def index = render(json: params[:title] ? Note.where(title: params[:title]) : Note.order(:id).last(20))
  def create
    note = Note.create!(title: params.require(:title))
    CountWordsJob.perform_later(note)
    render json: note, status: :created
  end
end
"""
ROUTES = 'Rails.application.routes.draw { resources :notes, only: %i[index create]; root "notes#index"; get "up" => "rails/health#show" }\n'
PUMA = 'threads 3, 8\nport ENV.fetch("PORT"), "127.0.0.1"\nworkers 0\n'
BUILD = r"""set -e
apk add -q --no-cache ruby ruby-dev ruby-bundler build-base yaml-dev tzdata linux-headers libpq-dev git >/dev/null
export HOME=/tmp BUNDLE_PATH=/app/rails/vendor/bundle BUNDLE_JOBS=8
mkdir -p /tmp/g; cd /tmp/g; printf 'source "https://rubygems.org"\ngem "rails", "%s"\n' "$V" >Gemfile; BUNDLE_PATH=/tmp/new bundle install --quiet
BUNDLE_PATH=/tmp/new bundle exec rails new /app/rails --force --name=site --database=sqlite3 --skip-bundle --skip-git --skip-docker --skip-kamal --skip-thruster --skip-ci --skip-dev-gems --skip-rubocop --skip-brakeman --skip-bundler-audit --skip-test --skip-system-test --skip-javascript --skip-solid
cd /app/rails; sed -i "s/^gem \"rails\".*/gem \"rails\", \"$V\"/" Gemfile; printf 'gem "pg"\ngem "solid_queue"\n' >>Gemfile
bundle install --quiet
rm -rf vendor/bundle/ruby/*/cache; find vendor/bundle \( -name '*.[ocha]' -o -name '*.cc' -o -name '*.cpp' \) -type f -delete
export RAILS_ENV=production SECRET_KEY_BASE_DUMMY=1
bin/rails generate model note title:string words:integer --no-test-framework
mv db/migrate/*_create_notes.rb db/migrate/20260101000001_create_notes.rb
bin/rails solid_queue:install
(echo 'class SolidQueueTables < ActiveRecord::Migration[8.0]'; echo '  def change'; sed -n '/^ActiveRecord::Schema/,$p' db/queue_schema.rb | sed '1d; $d'; echo '  end'; echo end) >db/migrate/20260101000000_solid_queue_tables.rb
sed -i 's/force: :cascade/if_not_exists: true/' db/migrate/20260101000000_solid_queue_tables.rb
cp /w/config/* config/; cp /w/notes_controller.rb app/controllers/
echo 'class CountWordsJob < ApplicationJob; def perform(note) = note.update!(words: note.title.split.size); end' >app/jobs/count_words_job.rb
sed -i 's/^ *config.assume_ssl = true/  config.assume_ssl = false/; s/^ *config.force_ssl = true/  config.force_ssl = false/; s/^ *config.solid_queue.connects_to.*//; s/^ *# config.active_job.queue_adapter.*/  config.active_job.queue_adapter = :solid_queue/; s/^ *config.active_record.dump_schema_after_migration.*/  config.active_record.dump_schema_after_migration = false/' config/environments/production.rb
grep -q 'queue_adapter = :solid_queue' config/environments/production.rb
rm -rf log tmp storage; mkdir tmp
bin/rails assets:precompile
find /usr/lib/ruby -type f -exec touch -d @0 {} +
BOOTSNAP_CACHE_DIR=/app/rails/_boot bundle exec bootsnap precompile --gemfile app/ lib/ config/
rm -rf log tmp storage db/*_schema.rb config/master.key
"""


class Recipe(RbApp):
    versions = ("8.1.4", "8.1.4.1")
    services = ("pg",)
    own = False
    abi = "3.4.0"
    memory = 512
    health = "/up"

    def build(self, b):
        (b.tmp / "config").mkdir()
        for name, text in {"config/database.yml": DATABASE, "config/routes.rb": ROUTES, "config/puma.rb": PUMA, "notes_controller.rb": CONTROLLER, "build.sh": BUILD}.items():
            (b.tmp / name).write_text(text)
        b.sh('docker run --rm --network host -e V=$V -v "$PWD":/w -v "$OUT":/app/rails alpine:3.24 sh /w/build.sh')
        self.link(b, tmp="/tmp", log="/tmp", storage="/data")
        (b.out / "stand.rb").write_text("")

    def ruby(self):
        return super().ruby() | {"BUNDLE_PATH": "/app/rails/vendor/bundle", "LD_PRELOAD": "/usr/lib/libjemalloc.so.2"}

    def programs(self, v):
        env = {"SECRET_KEY_BASE": self.pw * 2, "SOLID_QUEUE_SUPERVISOR_MODE": "async"}
        if v == "p":
            env |= {"DB_HOST": self.target.host, "DB_NAME": self.name, "DB_PASSWORD": self.pw}
        return {"ready": self.run("bin/rails", "db:migrate", env=env, job=True), "": self.run(f"vendor/bundle/ruby/{self.abi}/bin/puma", "-C", "config/puma.rb", env=env | {"PORT": "{PORT}"}),
                "jobs": self.run("bin/jobs", "start", "--mode", "async", env=env)}

    def main(self, s):
        n = s.http("POST", "/notes", {"title": "one two three"}).json
        for _ in range(40):
            if any(x["id"] == n["id"] and x["words"] == 3 for x in s.http("GET", "/notes?title=one+two+three").json):
                return
            time.sleep(0.5)
        raise AssertionError("задание не выполнено")

    def write(self, s, mark):
        s.http("POST", "/notes", {"title": mark}, timeout=10)

    def has(self, s, mark):
        return bool(s.http("GET", f"/notes?title={mark}").json)
