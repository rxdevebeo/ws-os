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
