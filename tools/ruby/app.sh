#!/usr/bin/env bash
# Приложение Rails с SQLite под musl: Ruby из Alpine, пакеты из
# tools/ruby/Gemfile.lock (с суммами), сайт — `rails new` и scaffold статей.
#   tools/ruby/app.sh [КАТАЛОГ]   по умолчанию ~/.cache/wsos/ruby
# Собирается в chroot с Alpine без прав root: часть пакетов — на C, нужен
# компилятор с musl. Печатает путь chroot; приложение в нём — /app, пакеты —
# /app/vendor/bundle: выпуск приложения несёт их с собой, база — только Ruby
# (tools/ruby-rootfs.sh). Готовое не пересобирается.
# Статьи — с вложением (Active Storage), подсчётом слов в очереди (Solid
# Queue) и живым списком (Turbo Streams по WebSocket, Solid Cable).
#   LOCK=1  обновить Gemfile.lock и выйти
set -euo pipefail
cd "$(dirname "$0")/../.."
src=$PWD/tools/ruby
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
out=${1:-$cache/ruby}
ALPINE=3.24
MINIROOT=alpine-minirootfs-3.24.4-x86_64.tar.gz
MINIROOT_SHA256=cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012
RUBY=3.4.13-r0
root=$out/root
frozen=1 # пакеты — строго по Gemfile.lock
[[ -z ${LOCK:-} ]] || frozen=0
mkdir -p "$out"

# inside КОМАНДА… — в chroot, от root своего пространства имён.
inside() {
    unshare -rmpf --kill-child bash -c 'mount --rbind /dev "$1/dev"; mount --rbind /proc "$1/proc"; r=$1; shift
        exec env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/root LANG=C.UTF-8 BUNDLE_GEMFILE=/src/Gemfile \
            BUNDLE_PATH=/bundle BUNDLE_FROZEN='"$frozen"' BUNDLE_JOBS=4 MAKEFLAGS=-j4 chroot "$r" "$@"' _ "$root" "$@" >&2
}

if [[ ! -e $out/tools.ok ]]; then
    [[ ! -e $root ]] || { echo "$root недособран: удалите его" >&2; exit 1; }
    curl --proto '=https' --tlsv1.2 -sSfL -o "$out/$MINIROOT" \
        "https://dl-cdn.alpinelinux.org/alpine/v$ALPINE/releases/x86_64/$MINIROOT"
    echo "$MINIROOT_SHA256  $out/$MINIROOT" | sha256sum -c --quiet
    mkdir "$root"
    tar -xzf "$out/$MINIROOT" -C "$root" --no-same-owner
    cp -L /etc/resolv.conf "$root/etc/resolv.conf"
    # Подписи пакетов сверяет apk ключами из закреплённого minirootfs.
    # Сначала — обновить пакеты самого образа: apk add их не трогает, и openssl
    # с zlib остались бы такими, какими были в день его выпуска.
    inside sh -c 'apk add --upgrade --no-chown --no-progress $(apk info -q)'
    inside apk add --no-chown --no-progress "ruby=$RUBY" "ruby-dev=$RUBY" ruby-bundler jemalloc build-base yaml-dev tzdata linux-headers
    touch "$out/tools.ok"
fi
mkdir -p "$root/src"
cp -r "$src"/. "$root/src/"
if [[ -n ${LOCK:-} ]]; then
    rm -f "$root/src/Gemfile.lock"
    inside sh -ec 'bundle lock --add-checksums --add-platform x86_64-linux-musl
        bundle lock --remove-platform aarch64-linux-gnu aarch64-linux-musl arm-linux-gnu arm-linux-musl \
            arm64-darwin x86_64-darwin x86_64-linux-gnu'
    cp "$root/src/Gemfile.lock" "$src/"
    exit 0
fi
stamp=$(cat "$src/Gemfile.lock" "$src/database.yml" "$src"/app/* "$src/app.sh" | sha256sum | cut -c1-16)
if [[ ! -e $out/app-$stamp.ok ]]; then
    inside bundle install
    rm -rf "$root/app"
    inside bundle exec rails new /app --name=site --database=sqlite3 --skip-bundle --skip-git --skip-docker --skip-kamal \
        --skip-thruster --skip-ci --skip-dev-gems --skip-rubocop --skip-brakeman --skip-bundler-audit --skip-test --skip-system-test
    cp "$root/src/Gemfile" "$root/src/Gemfile.lock" "$root/app/"
    # Пути пакетов входят в кеш bootsnap: дальше — только из /app.
    mkdir -p "$root/app/vendor"
    cp -a "$root/bundle" "$root/app/vendor/bundle"
    rm -rf "$root"/app/vendor/bundle/ruby/*/{cache,doc,build_info}
    inside sh -ec 'cd /app; export BUNDLE_GEMFILE=/app/Gemfile BUNDLE_PATH=/app/vendor/bundle
        bin/rails importmap:install turbo:install stimulus:install
        bin/rails solid_cache:install solid_queue:install solid_cable:install
        cp /src/database.yml config/database.yml
        # Без этого плагин Puma запускает очередь через fork: нужны потоки.
        sed -i "s/^plugin :solid_queue if .*/&\\nsolid_queue_mode :async if ENV[\"SOLID_QUEUE_IN_PUMA\"]/" config/puma.rb
        grep -q "^solid_queue_mode :async" config/puma.rb
        bin/rails active_storage:install
        bin/rails generate scaffold post title:string body:text words:integer file:attachment --no-test-framework
        cp /src/app/post.rb app/models/post.rb
        cp /src/app/count_words_job.rb app/jobs/
        cp /src/app/index.html.erb app/views/posts/index.html.erb
        echo "Rails.application.routes.draw { resources :posts; root \"posts#index\"; get \"up\" => \"rails/health#show\", as: :rails_health_check }" >config/routes.rb
        # За входной точкой TLS завершает WS-OS; трасса ходит без него.
        sed -i "s/^ *config.assume_ssl = true/  config.assume_ssl = false/; s/^ *config.force_ssl = true/  config.force_ssl = false/" config/environments/production.rb
        # Каталоги нужны в образе: там их не создать.
        rm -rf storage; ln -s /data storage
        export RAILS_ENV=production SECRET_KEY_BASE_DUMMY=1
        bin/rails assets:precompile
        bundle exec bootsnap precompile --gemfile app/ lib/ config/
        rm -rf log/* tmp/pids/* tmp/cache/assets'
    touch "$out/app-$stamp.ok"
fi
echo "$root"
