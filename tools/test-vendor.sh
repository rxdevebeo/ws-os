#!/usr/bin/env bash
# Тесты изменённых копий зависимостей в vendor/ (vendor/README.md): наши
# правки в smoltcp, picoserve, sunset и virtio-drivers проверяются их же
# тестами и нашими регрессионными тестами рядом с ними.
#
# Крейты вне рабочего пространства (exclude в корневом Cargo.toml), и прямо в
# vendor/ их не собираем: cargo положил бы туда Cargo.lock, а tools/lock.sh
# считает сумму всего дерева копии. Поэтому каждый крейт копируется в
# $WSOS_TARGET_DIR/vendor-test и тестируется там как отдельное пространство.
#   VENDOR_CRATES  какие крейты, по умолчанию все с тестами
#   RUN_NETSIM=1   короткие сценарии интеграционной модели smoltcp в release
#   RUN_NETSIM=full  полный набор снимков smoltcp в release
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh

crates=${VENDOR_CRATES:-smoltcp picoserve sunset sunset-async virtio-drivers bootloader/common}
work=$WSOS_TARGET_DIR/vendor-test
prepare_crate() {
    local c=$1
    [[ -f vendor/$c/Cargo.toml ]] || { echo "нет vendor/$c" >&2; exit 2; }
    rm -rf "${work:?}/src/$c"
    mkdir -p "$work/src"
    mkdir -p "$(dirname "$work/src/$c")"
    cp -r "vendor/$c" "$work/src/$c"
    rm -rf "$work/src/$c/target"
    # Отдельное пространство, а не часть чужого (иначе cargo ищет корень выше).
    grep -q '^\[workspace\]' "$work/src/$c/Cargo.toml" || printf '\n[workspace]\n' >>"$work/src/$c/Cargo.toml"
}
fail=0
for c in $crates; do
    echo "== vendor/$c"
    # Для отдельного запуска sunset-async тоже нужна наша версия Runner.
    if [[ $c == sunset-async ]]; then prepare_crate sunset; fi
    prepare_crate "$c"
    # Возможности ядра, которых нет среди включённых по умолчанию.
    features=()
    [[ $c == smoltcp ]] && features=(--features socket-tcp-reno,socket-tcp-cubic,segmentation-offload,assembler-max-segment-count-32)
    if ! cargo test -q --manifest-path "$work/src/$c/Cargo.toml" --target-dir "$work/target" --lib "${features[@]}"; then
        echo "FAIL: vendor/$c"
        fail=1
    fi
    # Время ответа далёкому клиенту на модели канала и цена постороннего
    # сегмента при тысячах сокетов.
    if [[ $c == smoltcp ]] && ! cargo test -q --release --manifest-path "$work/src/$c/Cargo.toml" \
        --target-dir "$work/target" --test far_client --test stray --test stray_udp "${features[@]}"; then
        echo "FAIL: vendor/$c far_client, stray, stray_udp"
        fail=1
    fi
    if [[ $c == smoltcp && ${RUN_NETSIM:-0} != 0 ]]; then
        net_args=()
        [[ $RUN_NETSIM == full ]] || net_args=(wsos_net_smoke --exact)
        # С возможностями ядра: без CUBIC и сегментации модель
        # описывала бы не тот TCP, который работает на сервере.
        if ! cargo test -q --release --manifest-path "$work/src/$c/Cargo.toml" \
            --target-dir "$work/target" "${features[@]}" --features _netsim --test netsim -- "${net_args[@]}"; then
            echo "FAIL: vendor/$c netsim"
            fail=1
        fi
    fi
done
((fail == 0)) && echo "test-vendor: ok"
exit $fail
