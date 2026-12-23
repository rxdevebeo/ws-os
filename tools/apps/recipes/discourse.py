"""Discourse: форум на Puma в одном процессе, Sidekiq — отдельная программа."""
import hashlib, time
from _rb import RbApp

# Sass в Discourse — отдельный процесс Dart, а процессов программа не создаёт. Поэтому
# всё, что собрано из Sass и JavaScript тем, при сборке складывается в _made по входу.
# Там же V8 работает с JIT (сборщику нужен WebAssembly), в WS-OS — без него.
MADE = """return if defined?(StandMade)
require 'digest'
module StandMade
  DIR = '/app/discourse/_made'
  # Имя сервера, временные каталоги и отпечатки в именах на сам стиль не влияют.
  def self.key(input) = input.gsub(/discourse_theme_\\h+/, '').gsub(/_\\h{40}/, '').gsub(/\\?__ws=[\\w.:-]*/, '')
  def self.fetch(kind, input)
    input = key(input)
    f = "#{DIR}/#{kind}-#{Digest::SHA1.hexdigest(input)}"
    return Marshal.load(File.binread(f)) if File.exist?(f)
    STDERR.puts "stand: #{kind} не из сборки" unless ENV['STAND_MAKE']
    v = yield
    File.binwrite(f, Marshal.dump(v)) if ENV['STAND_MAKE']
    v
  end
  module Sass
    def initialize(text, options = {})
      text = text.gsub(%r{https?://[^/"]+/(images|fonts)}) { "/#{$1}" }
      @stand = [text, options.to_a.sort_by { |k, _| k.to_s }].inspect
      super(text, options)
    end
    def render
      css, @stand_map = StandMade.fetch('sass', @stand) { r = super; [r, method(:source_map).super_method.call] }
      css
    end
    def source_map = @stand_map
  end
  module V8
    def v8_call(*args) = StandMade.fetch('v8', args.inspect) { super }
  end
end
require 'sassc-embedded'
SassC::Engine.prepend(StandMade::Sass)
Rails.application.config.to_prepare { AssetProcessor.singleton_class.prepend(StandMade::V8) }
"""
# Команды (git, uname) Discourse зовёт и при запуске; без процессов ответ — пустой.
STAND_MORE = """module Kernel
  alias_method :stand_command, :`
  def `(command)
    stand_command(command)
  rescue SystemCallError
    ''
  end
end
"""
WEB = "require 'puma'\nrequire 'puma/cli'\nPuma::CLI.new(ARGV).run\n"
READY = """require 'fileutils'
FileUtils.mkdir_p(%w[/data/uploads /data/backups])
require '/app/discourse/config/application'
Rails.application.load_tasks
Rake::Task['environment'].invoke
# Начальную схему Rails отдаёт команде psql; здесь её выполняет само соединение.
ActiveRecord::Tasks::PostgreSQLDatabaseTasks.class_eval do
  def structure_load(file, _flags)
    sql = File.read(file).gsub(/^\\\\.*$/, '').gsub(/^COMMENT ON EXTENSION.*$/, '').gsub(/^SELECT pg_catalog.set_config\\('search_path'.*$/, '')
    ActiveRecord::Base.lease_connection.raw_connection.exec(sql)
  end
end
Rake::Task['db:migrate'].invoke
{ 'root' => true, 'second' => false }.each do |name, admin|
  next if User.exists?(username: name)
  u = User.new(username: name, email: "#{name}@example.com", password: ENV['ADMIN_PASSWORD'], active: true, approved: true, trust_level: 2)
  u.save!(validate: false)
  u.email_tokens.update_all(confirmed: true)
  u.grant_admin! if admin
end
k = ApiKey.find_by(description: 'stand') || ApiKey.create!(description: 'stand', created_by_id: -1)
k.update_columns(key_hash: ApiKey.hash_key(ENV['API_KEY']), truncated_key: ENV['API_KEY'][0, 4])
"""
WARM = """load '/app/discourse/ready.rb'
s = ActionDispatch::Integration::Session.new(Rails.application)
s.host! 'discourse.example.com'
key = { 'Api-Key' => ENV['API_KEY'], 'Api-Username' => 'root' }
browser = { 'User-Agent' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36' }
[{}, key, browser, browser.merge(key)].each do |h|
  %w[/ /latest /categories /login /about /admin /u/root].each { |path| puts "#{path} #{s.get(path, headers: h)}" }
end
raise 'главная страница' unless s.get('/', headers: browser) == 200
"""
BUILD = r"""set -eu
cd /app/discourse
rm -rf _made && mkdir _made
export SKIP_EMBER_CLI_COMPILE=1 STAND_MAKE=1 SKIP_OPTIMIZE_ICONS=1
for i in $(seq 60); do psql -h 127.0.0.1 -U postgres -c 'select 1' >/dev/null 2>&1 && break; sleep 1; done
_rb/bin/ruby -S _gems/rake db:migrate >/w/migrate.log 2>&1 || { tail -40 /w/migrate.log; exit 1; }
_rb/bin/ruby -S _gems/rake assets:precompile >/w/assets.log 2>&1 || { tail -40 /w/assets.log; exit 1; }
# Стили цветовых схем зависят от страницы: каждую открываем один раз.
_rb/bin/ruby warm.rb >/w/warm.log 2>&1 || { tail -40 /w/warm.log; exit 1; }
rm -rf warm.rb public/uploads/*
"""


class Recipe(RbApp):
    versions = ("2026.11.0", "2026.12.0")
    services = ("pg", "valkey")
    variants = ("p",)
    at = "/var/www/discourse"
    memory = 1152
    health = "/srv/status"
    TAGS = {"2026.11.0": "2026.11.0-latest.2", "2026.12.0": "2026.12.0-latest"}

    def bin(self, name):
        return f"vendor/bundle/ruby/{self.abi}/bin/{name}"

    def ruby(self):
        e = super().ruby()
        # Puma в пакетах выпуска нет: он нужен Discourse только при разработке.
        for g in ("puma", "nio4r"):
            e["RUBYLIB"] += f":/app/discourse/_puma/lib/{g}"
        return e | {"BUNDLE_PATH": "/app/discourse/vendor/bundle"}

    def build(self, b):
        ref = "discourse/discourse:" + self.TAGS[b.v]
        self.image(b, ref=ref, extra="rm -rf /out/spec /out/test /out/tmp /out/log /out/node_modules /out/public/uploads /out/public/backups; mkdir -p /out/tmp /out/log\n"
                   "find /out -type l -lname '/var/www/discourse/*' | while read -r l; do ln -sfn \"/app/discourse$(readlink \"$l\" | sed 's#^/var/www/discourse##')\" \"$l\"; done\n"
                   "cp -a /var/www/discourse/tmp/asset-processor /var/www/discourse/tmp/pretty-text-processor /out/vendor/\n")
        (b.out / "ready.rb").write_text(READY)
        (b.out / "stand.rb").open("a").write(STAND_MORE)
        (b.out / "web.rb").write_text(WEB)
        (b.out / "warm.rb").write_text(WARM)
        (b.out / "config/initializers/001-stand.rb").write_text(MADE)
        (b.out / "config/initializers/000-mini_racer.rb").open("a").write("MiniRacer::Platform.set_flags!(:jitless) unless ENV['STAND_MAKE']\n")
        b.sh("cd $OUT; sed -i 's#\"tmp/asset-processor\"#\"vendor/asset-processor\"#' lib/asset_processor.rb; sed -i 's/rescue Errno::ENOENT$/rescue Errno::ENOENT, Errno::EROFS, Errno::EACCES, Errno::EPERM/; s/^\\( *Discourse::Utils.atomic_write_file(extra_js_file_path.*\\)$/\\1 unless File.exist?(extra_js_file_path)/' lib/plugin/instance.rb; grep -rl '\"tmp/pretty-text-processor\"' lib app | xargs sed -i 's#\"tmp/pretty-text-processor\"#\"vendor/pretty-text-processor\"#'")
        (b.tmp / "make.sh").write_text(BUILD.replace("_rb/bin/ruby -S _gems/rake", "_rb/bin/ruby " + self.bin("rake")))
        env = {k: v for k, v in self.ruby().items() if k != "BOOTSNAP_READONLY"} | self.env("127.0.0.1", 6379, 0, "postgres", "postgres", "") | {"HOME": "/tmp", "ADMIN_PASSWORD": "build-only-1", "API_KEY": "0" * 40}
        (b.tmp / "make.env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
        # Компилятора в образе нет; тот же Ruby 4.0 и та же glibc, что в образе Mastodon, — Puma оттуда.
        b.sh("docker run --rm --user 0 --entrypoint sh -v $OUT:/out ghcr.io/mastodon/mastodon:v5.0.4 -c 'set -e; mkdir -p /out/_puma/lib; for g in puma nio4r; do cp -a /usr/local/bundle/gems/$g-[0-9]*/lib /out/_puma/lib/$g; done'")
        # Стили и темы собираются только при живой базе: на время сборки — своя.
        b.sh(f"""N=rb-make-$V; docker rm -f $N-pg $N-kv >/dev/null 2>&1 || true
trap 'docker rm -f $N-pg $N-kv >/dev/null 2>&1' EXIT
docker run -d --name $N-pg -e POSTGRES_HOST_AUTH_METHOD=trust pgvector/pgvector:0.8.7-pg16 >/dev/null
docker run -d --name $N-kv --network container:$N-pg valkey/valkey:9.2.2 >/dev/null
docker run --rm --user 0 --network container:$N-pg --env-file "$PWD/make.env" --entrypoint bash -v "$PWD":/w -v "$OUT":/app/discourse {ref} -c 'exec bash /w/make.sh'""")
        b.sh("cd $OUT; find public/assets frontend/discourse/dist -name '*.map' -delete; rm -rf vendor/bundle/ruby/*/cache; find vendor/bundle -name '*.[oa]' -delete; ls _made | cut -d- -f1 | sort | uniq -c")
        # Выпуск лежит в памяти: данные ИИ и распознавания речи стенду не нужны, наборов эмодзи — один.
        b.sh("cd $OUT/vendor/bundle/ruby/*/gems; rm -rf discourse_voice_assets-*/vendor/* discourse_ai-tokenizers-*/vendor/*; rm -rf tiktoken_ruby-*/lib/tiktoken_ruby/3.* tokenizers-*/lib/tokenizers/3.* stripe-*/rbi; "
             "cd discourse-emojis-*/dist/emoji; for d in *; do [ -L $d ] || [ $d = twemoji ] || [ $d = unicode ] || rm -rf $d; done; find . -xtype l -delete; cd $OUT; rm -rf docs frontend/discourse/tests frontend/discourse-types")
        self.link(b, **{"tmp": "/tmp", "log": "/tmp", "public/uploads": "/data/uploads", "public/backups": "/data/backups"})

    def env(self, host, port, db, name, user, password):
        return {"DISCOURSE_DB_HOST": host, "DISCOURSE_DB_PORT": "5432", "DISCOURSE_DB_NAME": name, "DISCOURSE_DB_USERNAME": user, "DISCOURSE_DB_PASSWORD": password, "DISCOURSE_REDIS_HOST": host, "DISCOURSE_REDIS_PORT": str(port), "DISCOURSE_REDIS_DB": str(db),
                "DISCOURSE_HOSTNAME": "discourse.example.com", "DISCOURSE_SERVE_STATIC_ASSETS": "true", "DISCOURSE_LOAD_MINI_PROFILER": "false", "DISCOURSE_MAX_REQS_PER_IP_MODE": "none", "DISCOURSE_MAX_ADMIN_API_REQS_PER_MINUTE": "1000000",
                "DISCOURSE_SECRET_KEY_BASE": hashlib.sha512(self.name.encode()).hexdigest(), "DISCOURSE_DISABLE_SEARCH_QUEUE_THRESHOLD": "0", "SKIP_OPTIMIZE_ICONS": "1"}

    def programs(self, v):
        t = self.target
        env = self.env(t.host, t.port("valkey"), self.db, self.name, self.name, self.pw) | {"DISCOURSE_HOSTNAME": self.site.split("//")[1].split(":")[0], "DISCOURSE_REDIS_PASSWORD": self.pw, "ADMIN_PASSWORD": self.pw, "API_KEY": self.pw[:40]}
        return {"ready": self.run("ready.rb", env=env, job=True), "": self.run("web.rb", "-t", "4:4", "-e", "production", "-b", "tcp://127.0.0.1:{PORT}", "config.ru", env=env),
                "sidekiq": self.run(self.bin("sidekiq"), "-c", "5", "-q", "critical,8", "-q", "default,4", "-q", "low,2", "-q", "ultra_low", env=env)}

    def setup(self, s):
        s.http.headers.update({"Api-Key": s.pw[:40], "Api-Username": "root"})

    def main(self, s):
        c = s.http("POST", "/categories.json", {"name": f"c{time.time_ns()}", "color": "0088CC", "text_color": "FFFFFF", "permissions": {"everyone": 1}}).json["category"]["id"]
        p = s.http("POST", "/posts.json", {"category": c, "title": f"hello topic {time.time_ns()}", "raw": "text with **bold** words", "skip_validations": True}).json
        assert "<strong>bold</strong>" in p["cooked"], p["cooked"]
        # Уведомление об ответе создаёт Sidekiq.
        s.http("POST", "/posts.json", {"topic_id": p["topic_id"], "raw": f"reply number {time.time_ns()}", "skip_validations": True}, headers={"Api-Username": "second"})
        for _ in range(60):
            if any(n.get("topic_id") == p["topic_id"] for n in s.http("GET", "/notifications.json").json["notifications"]):
                break
            time.sleep(1)
        else:
            raise AssertionError("уведомления нет")
        css = s.http("GET", "/").find(r'href="([^"]*/stylesheets/[^"]+\.css[^"]*)"').replace("&amp;", "&")
        assert len(s.http("GET", css[css.index("/stylesheets/"):]).text) > 1000, css

    def write(self, s, mark):
        p = s.http("POST", "/posts.json", {"title": f"topic {mark}", "raw": f"text of the topic {mark}", "skip_validations": True}, timeout=20).json
        s.memo.setdefault("topics", {})[mark] = p["topic_id"]

    # По внешнему номеру Discourse перенаправляет на адрес без порта, поэтому — по своему.
    def has(self, s, mark):
        i = s.memo.get("topics", {}).get(mark)
        return bool(i) and s.http("GET", f"/t/{i}.json").json["title"].lower().endswith(mark.lower())
