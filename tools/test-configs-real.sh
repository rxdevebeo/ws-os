#!/usr/bin/env bash
# Правка конфигов настоящих программ с консоли (config set) в QEMU, по машине
# на программу: MariaDB (my.cnf), PHP (php.ini), Caddy (Caddyfile, сборка с
# FrankenPHP). Исправный файл проходит config_check, и программа работает по
# нему; испорченный — отказ с её же сообщением, программа не тронута.
#   tools/test-configs-real.sh [mariadb] [php] [caddy]
# Чего нет в кэше (tools/fetch-php.sh, tools/fetch-frankenphp.sh), то пропускается.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
work=out/test-configs-real
rm -rf "$work"
mkdir -p "$work/ssh"
keys=$work/ssh
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
cleanup() {
    kill "${qemu:-}" 2>/dev/null || true
    wait "${qemu:-}" 2>/dev/null || true
    rm -rf "$keys"
}
trap cleanup EXIT
console() {
    timeout 300 ssh -F /dev/null -p $((HOST_PORT + 1)) -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" wsos@127.0.0.1 "$@"
}
app=http://127.0.0.1:$((HOST_PORT + 2))
says() { # says ТЕКСТ [СЕКУНД] — ответ программы
    local end=$((SECONDS + ${2:-120})) got
    until got=$(curl -s --max-time 10 "$app/") && [[ $got == "$1" ]]; do
        ((SECONDS < end)) || fail "$name: ответ «$got» вместо «$1»: $(tr -d '\r' <"$log" | grep -a ' user: ' | tail -5 | cut -c1-300)"
        sleep 0.5
    done
}
pool() { # pool МИБ [СЕКУНД] — буфер, с которым MariaDB запустилась последний раз
    local end=$((SECONDS + ${2:-180}))
    until [[ $(tr -d '\r' <"$log" | grep -a -o "innodb_buffer_pool_size=[0-9]*m\|ready for connections" | tail -2 | paste -sd' ') == \
        "innodb_buffer_pool_size=${1}m ready for connections" ]]; do
        ((SECONDS < end)) || fail "MariaDB не поднялась с буфером $1 МиБ: $(tr -d '\r' <"$log" | grep -a 'mariadb' | tail -5 | cut -c1-300)"
        sleep 0.5
    done
}
starts() { grep -ac " user: $name\[[0-9]*\]: started at" "$log" || true; }
accepted() { # accepted ФАЙЛ — новый текст со стандартного ввода
    local out
    out=$(console config set "$name" "$1") || fail "$name: исправный файл не принят: $out"
    [[ $out == *"config_check: ok"*"$name restarted with it"* ]] || fail "$name: $out"
}
refused() { # refused ФАЙЛ СООБЩЕНИЕ — то же, но файл испорчен
    local out before
    before=$(starts)
    out=$(console config set "$name" "$1") && fail "$name: испорченный файл принят: $out"
    [[ $out == *"config_check refused the file"*"$2"* ]] || fail "$name: отказ без «$2»: $out"
    log_settled
    ((before > 0)) && [[ $(starts) == "$before" ]] || fail "$name: отказ перезапустил программу"
}
boot() { # boot КАТАЛОГ_ROOTFS
    [[ -z ${qemu:-} ]] || { kill "$qemu" 2>/dev/null || true; wait "$qemu" 2>/dev/null || true; }
    truncate -s 0 "$work/data.img"
    truncate -s 1G "$work/data.img"
    export ROOTFS=$1 MANIFEST=$work/$name.toml MEMORY=3G CPU=max SMP=2 TIMEOUT=900 APP_PORT=3000 DATA_DISK=$work/data.img WSOS_RESTART=1
    start_server "configs-real-$name"
    trap cleanup EXIT
}
clean_log() {
    ! tr -d '\r' <"$log" | grep -a "outside profile\|not in the profile\|unknown syscall\|EXCEPTION\|panicked" | head -5 | grep . ||
        fail "$name: вызов вне профиля или падение"
}

mariadb() {
    local bun=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun} rootfs cnf=tools/mariadb/my.cnf
    [[ -x $bun ]] || { echo "skip configs-real mariadb: нет $bun"; return; }
    rootfs=$(BUN=$bun tools/mariadb-rootfs.sh)
    cat >"$work/$name.toml" <<'TOML'
volume = true

[job.seed]
data = "mariadb"
command = ["/bin/bun", "/app/mariadb-seed.js"]
profile = "bun"
before = "mariadb"

[program.mariadb]
command = ["/bin/mariadbd", "--defaults-file=/app/my.cnf", "--basedir=/", "--lc-messages-dir=/share", "--character-sets-dir=/share/charsets", "--datadir=/data/mysql", "--tmpdir=/tmp", "--port=3306", "--user=root", "--pid-file=/tmp/mariadbd.pid"]
profile = "mariadb"
file_locks = true
listen = ["3306"]
memory_mib = 768
threads = 128
config = ["/app/my.cnf"]
config_check = ["/bin/mariadbd", "--defaults-file=/app/my.cnf", "--verbose", "--help"]
config_check_error = "[ERROR]"
TOML
    boot "$rootfs"
    pool 64 300
    sed 's/^innodb_buffer_pool_size .*/innodb_buffer_pool_size = 80M/' "$cnf" | accepted /app/my.cnf
    pool 80
    { cat "$cnf"; echo "innodb_bufer_pool_size = 96M"; } | refused /app/my.cnf "unknown variable 'innodb_bufer_pool_size=96M'"
    # С неверным значением сервер завершает проверку с кодом 0.
    sed 's/^innodb_buffer_pool_size .*/innodb_buffer_pool_size = lots/' "$cnf" | refused /app/my.cnf "[ERROR]"
    pool 80 1
}

php() {
    local site=$work/site rootfs ini=userland/php/php.ini
    [[ -x ${XDG_CACHE_HOME:-$HOME/.cache}/wsos/dl-php/root/usr/bin/php84 ]] || { echo "skip configs-real php: нет PHP (tools/fetch-php.sh)"; return; }
    mkdir -p "$site"
    echo '<?php echo ini_get("user_agent");' >"$site/index.php"
    { cat "$ini"; echo 'user_agent = "release"'; } >"$site/php.ini"
    rootfs=$(PHP_APP=$site tools/php-rootfs.sh)
    cat >"$work/$name.toml" <<'TOML'
volume = true

[program.php]
command = ["/bin/php", "-c", "/app/site/php.ini", "-S", "127.0.0.1:{PORT}", "-t", "/app/site"]
profile = "php"
file_locks = true
port = 3000
memory_mib = 320
config = ["/app/site/php.ini"]
config_check = ["/bin/php", "-c", "/app/site/php.ini", "-v"]
config_check_error = "syntax error"
TOML
    boot "$rootfs"
    says release 300
    { cat "$ini"; echo 'user_agent = "edited"'; } | accepted /app/site/php.ini
    says edited
    # PHP пропускает файл с ошибкой и завершает проверку с кодом 0.
    { cat "$ini"; echo 'user_agent = "broken'; } | refused /app/site/php.ini "syntax error"
    says edited 10
}

caddy() {
    local rootfs cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
    [[ -x $cache/dl-frankenphp/frankenphp-gnu && -d $cache/dl-php/root ]] ||
        { echo "skip configs-real caddy: нет FrankenPHP (tools/fetch-frankenphp.sh, tools/fetch-php.sh)"; return; }
    file() { printf '{\n\tadmin off\n\tauto_https off\n\tpersist_config off\n}\n:{$PORT:3000} {\n\t%s\n}\n' "$1"; }
    mkdir -p "$work/caddy"
    file 'respond "release"' >"$work/caddy/Caddyfile"
    rootfs=$(PHP_APP=$work/caddy tools/frankenphp-rootfs.sh)
    cat >"$work/$name.toml" <<'TOML'
volume = true

[program.caddy]
command = ["/bin/frankenphp", "run", "--config", "/app/caddy/Caddyfile"]
profile = "frankenphp"
file_locks = true
port = 3000
memory_mib = 512
env = ["OPENSSL_CONF=/etc/ssl/openssl.cnf"]
config = ["/app/caddy/Caddyfile"]
config_check = ["/bin/frankenphp", "validate", "--config", "/app/caddy/Caddyfile"]
TOML
    boot "$rootfs"
    says release 300
    file 'respond "edited"' | accepted /app/caddy/Caddyfile
    says edited
    file 'respnd "broken"' | refused /app/caddy/Caddyfile "unrecognized directive: respnd"
    says edited 10
}

(($#)) || set -- mariadb php caddy
for name in "$@"; do
    [[ $name =~ ^(mariadb|php|caddy)$ ]] || { echo "нет случая $name: mariadb, php, caddy" >&2; exit 2; }
    log=
    "$name"
    [[ -n $log ]] || continue
    clean_log
    echo "ok   $name: исправный файл применён, испорченный отклонён с сообщением программы"
done
