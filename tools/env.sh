# Общие переменные для скриптов. Подключается через `source`.
#
# Каталог сборки вынесен из репозитория: репозиторий может лежать на общей
# папке VirtualBox, где сборка медленная и ненадёжная. Каталог передаётся
# флагом --target-dir, а не переменной CARGO_TARGET_DIR: переменную унаследует
# вложенный `cargo install` из build.rs крейта bootloader и зависнет на
# блокировке того же каталога.
# Здесь же всё, что тесты пересобирают с нуля (rootfs-*, php-site): в общем
# ~/.cache/wsos параллельный прогон подменил бы файлы между двумя загрузками.
# Там остаётся только скачанное.
WSOS_TARGET_DIR=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}
unset CARGO_TARGET_DIR

# number ЗНАЧЕНИЕ — целое из чужого ответа. В (( )), $(( )) и [[ -lt ]] bash
# исполняет подстановку команды из индекса массива (`a[$(cmd)]`): всё, что
# прислали сервер или программа, проходит здесь до счёта.
number() {
    [[ ${1:-} =~ ^[0-9]{1,18}$ ]] || { echo "не число: '$(head -c 200 <<<"${1:-}" | tr -cd '[:print:]')'" >&2; return 1; }
    echo $((10#$1))
}

# metric_of ИМЯ — значение счётчика из текста /metrics; не число — пусто.
metric_of() { awk -v name="$1" '$1 == name && $2 ~ /^-?[0-9]+$/ && length($2) < 19 { print $2 }'; }

# free_port ПОРТ... — порт хоста занят: сказать это, а не ждать ответа чужой
# программы. Порты теста считаются от HOST_PORT: у параллельных прогонов он свой.
free_port() {
    local port
    for port in "$@"; do
        ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null ||
            { echo "FAIL: порт $port на 127.0.0.1 занят: задайте другой HOST_PORT" >&2; return 1; }
    done
}

# manifest_ports МАНИФЕСТ БЫЛО СТАЛО... — манифест с портами этого прогона.
manifest_ports() {
    local text
    text=$(<"$1") || return
    shift
    while (($# > 1)); do
        [[ $text == *":$1"* ]] || { echo "FAIL: в манифесте нет порта $1" >&2; return 1; }
        text=${text//":$1"/":$2"}
        shift 2
    done
    printf '%s\n' "$text"
}

# Сборка ramdisk-контейнера и выпуска командой wsos (крейт cli/, `wsos
# bundle`): побайтно то же, что tools/bundle.py. Бинарь собирается при первом
# вызове в процессе скрипта.
wsos_bundle() {
    if [[ -z ${WSOS_CLI_BUILT:-} ]]; then
        local repo
        repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
        cargo build -q --release -p wsos-cli --manifest-path "$repo/Cargo.toml" \
            --target-dir "$WSOS_TARGET_DIR/host" >&2 || return
        WSOS_CLI_BUILT=1
    fi
    "$WSOS_TARGET_DIR/host/release/wsos" bundle "$@"
}
