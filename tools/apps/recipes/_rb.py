"""Готовые сервисы на Ruby: файлы, свой Ruby, пакеты и библиотеки — из образа сервиса."""
import json
from group import App

# Выполняется в образе: Ruby с пакетами — в _rb, библиотеки (кроме самой libc) —
# в _lib; каталоги приложения копирует рецепт.
TAKE = r'''set -eu
O=/out; mkdir -p $O/_rb/bin $O/_rb/lib $O/_lib
B=$(dirname "$(readlink -f "$(command -v ruby)")")/..; B=$(readlink -f "$B")
cp -L $B/bin/ruby $O/_rb/bin/; cp -a $B/lib/ruby $O/_rb/lib/; cp -L $B/lib/libruby*.so* $O/_lib/
[ -z "$GEMS" ] || cp -a "$GEMS" $O/_gems
rm -rf $O/_gems/cache $O/_gems/doc $O/_gems/ruby/*/cache $O/_gems/ruby/*/doc $O/_rb/lib/ruby/gems/*/cache $O/_rb/lib/ruby/gems/*/doc
find $O/_rb $O/_gems -type f \( -name '*.[ocha]' -o -name '*.cc' -o -name '*.cpp' -o -name '*.hpp' -o -name mkmf.log -o -name gem_make.out \) -delete 2>/dev/null || true
# Исходники собранных расширений лежат в корне пакета; глубже ext — уже код (rake/ext).
for d in $O/_gems/gems/*/ext $O/_gems/ruby/*/gems/*/ext; do
  [ ! -d "$d" ] || find "$d" -name '*.so' | grep -q . || rm -rf "$d"
done
# Собранное расширение лежит дважды: в extensions и в lib пакета.
find $O -path '*/extensions/*' -name '*.so' | while read -r f; do
  g=${f%%/extensions/*}; r=${f#*/extensions/*/*/}; n="$g/gems/${r%%/*}/lib/${r#*/}"
  [ ! -f "$n" ] || ! cmp -s "$f" "$n" || rm "$f"
done
# Одна libruby под тем именем, которое просят программы.
for l in $O/_lib/libruby*.so.*.*.*; do n=$(basename "$l"); ln -sf "$n" "$O/_lib/${n%.*}"; ln -sf "$n" "$O/_lib/${n%%.so*}.so"; done
for l in $LIBS; do cp -L $(find / -xdev -name "$l" -not -path "$O/*" 2>/dev/null | head -1) $O/_lib/; done
{ echo $O/_rb/bin/ruby; find $O -name '*.so' -o -name '*.so.*'; } | while read -r f; do LD_LIBRARY_PATH=$O/_lib ldd "$f" 2>/dev/null || true; done |
  sed -n 's/.*=> \(\/[^ ]*\) .*/\1/p' | sort -u | grep -vE '^/out/|/(ld-|libc\.|libm\.|libdl\.|libpthread\.|librt\.|libresolv\.|libutil\.)' | while read -r f; do cp -Ln "$f" $O/_lib/ || true; done
'''
# Чего нельзя в WS-OS и что Rails включает сам: код, собранный на ходу.
# Свой Ruby собран под /usr/local и находит себя через RUBYLIB; его библиотека должна
# стоять после пакетов, иначе вместо выбранной версии пакета грузится встроенная.
STAND = '''own = ENV['RUBYLIB'].to_s.split(':')
$LOAD_PATH.replace(($LOAD_PATH - own) + own)
RubyVM::YJIT.define_singleton_method(:enable) { |*, **| false } if defined?(RubyVM::YJIT)
'''


class RbApp(App):
    profile = "ruby"
    usual = r"write to /app/\w+/_boot\b.* refused"  # Bootsnap при промахе кэша пишет и с BOOTSNAP_READONLY
    memory = 768
    ref = ""                  # образ; {V} — версия
    at = "/app"               # каталог приложения в нём
    gems = ""                 # пакеты вне него
    libs = ()                 # библиотеки, которые открывают по имени
    abi = "4.0.0"
    arch = "x86_64-linux"
    own = True                # Ruby из образа, а не из базы
    flat = False              # пакеты лежат прямо в каталоге (GEM_HOME), без ruby/3.4.0

    def image(self, b, extra="", ref=None):
        """Забрать сервис из образа; extra выполняется там же, приложение — в /out."""
        i = (ref or self.ref).replace("{V}", b.v)
        copy = f"cp -a {self.at}/. /out/\n"
        (b.tmp / "take.sh").write_text(copy + (TAKE if self.own else "set -eu\n") + extra)
        b.sh(f"docker image inspect {i} >/dev/null 2>&1 || docker pull -q {i} >/dev/null; "
             f'docker run --rm --user 0 --network host --entrypoint sh -e GEMS={self.gems} -e LIBS="{" ".join(self.libs)}" -v "$PWD":/w -v "$OUT":/out {i} /w/take.sh')
        (b.out / "stand.rb").write_text(STAND)

    def inside(self, b, command, env="", ref=None):
        """Команда в том же образе над собранным каталогом — уже по его месту в WS-OS."""
        i = (ref or self.ref).replace("{V}", b.v)
        e = " ".join(f"-e {k}={json.dumps(str(x))}" for k, x in self.ruby().items() if k not in ("LD_PRELOAD", "BOOTSNAP_READONLY"))
        b.sh(f'docker run --rm --user 0 --network host --entrypoint sh {e} -e HOME=/tmp -e PATH=/app/{self.name}/_rb/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin {env} -v "$OUT":/app/{self.name} -w /app/{self.name} {i} -c {json.dumps(command)}')

    def ruby(self):
        """Окружение самого Ruby."""
        here = f"/app/{self.name}"
        e = {"RAILS_ENV": "production", "RACK_ENV": "production", "BUNDLE_GEMFILE": here + "/Gemfile", "BUNDLE_WITHOUT": "development:test", "BUNDLE_FROZEN": "true", "BUNDLE_VERSION": "system", "BOOTSNAP_READONLY": "1", "BOOTSNAP_CACHE_DIR": here + "/_boot",
             "RAILS_LOG_TO_STDOUT": "1", "RAILS_SERVE_STATIC_FILES": "true", "TMPDIR": "/tmp", "LANG": "C.UTF-8", "MALLOC_ARENA_MAX": "2"}
        if self.own:
            lib = f"{here}/_rb/lib/ruby"
            e |= {"LD_LIBRARY_PATH": here + "/_lib", "RUBYLIB": f"{lib}/{self.abi}:{lib}/{self.abi}/{self.arch}", "GEM_PATH": f"{lib}/gems/{self.abi}", "GEM_HOME": f"{lib}/gems/{self.abi}"}
            if self.gems and not self.flat:
                e["BUNDLE_PATH"] = here + "/_gems"
            if self.flat:
                e |= {"GEM_HOME": here + "/_gems", "GEM_PATH": here + "/_gems:" + e["GEM_PATH"], "BUNDLE_PATH__SYSTEM": "true"}
        return e | {"RUBYOPT": f"-r{here}/stand.rb -rbundler/setup"}

    def bin(self, name):
        return f"_gems/bin/{name}" if self.flat else f"_gems/ruby/{self.abi}/bin/{name}"

    def link(self, b, **places):
        """Каталоги, куда сервис пишет, — ссылками: {путь: место}."""
        for path, to in places.items():
            b.sh(f'rm -rf "$OUT/{path}"; mkdir -p "$(dirname "$OUT/{path}")"; ln -s {to} "$OUT/{path}"')

    def run(self, *command, env=None, job=False, **keys):
        ruby = f"/app/{self.name}/_rb/bin/ruby" if self.own else "/usr/bin/ruby"
        p = dict(command=[ruby, "-C", f"/app/{self.name}", *command], env=self.ruby() | (env or {}), file_locks=True, memory_mib=self.memory, data_files=20000)
        return p | ({"job": True, "timeout_s": 1200} if job else {}) | keys
