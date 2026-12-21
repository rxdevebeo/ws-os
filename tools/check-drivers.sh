#!/usr/bin/env bash
# Сборки ядра с разными наборами драйверов:
#   - каждая платформа `platform-*` из kernel/Cargo.toml;
#   - все драйверы, кроме одного — для каждого драйвера из `all-drivers`
#     (заглушка `src/off/` и `cfg` не отстали от драйвера);
#   - каждый сетевой драйвер один (без сети ядро не собирается);
#   - все драйверы и программа из сборки (`user-init`) или одна из проверочных
#     фич (`*-test`): их код обычная сборка не видит.
# Плюс согласованность реестра: каждая фича `drv-*` есть в `all-drivers` и
# в таблице `kernel/src/drivers.rs`. Списки берутся из Cargo.toml, так что
# новый драйвер проверяется без правки скрипта.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh

toml=kernel/Cargo.toml
# Значение массива фичи: `name = ["a", "b"]` -> a b.
feature_list() {
    sed -n "s/^$1 = \[\(.*\)\]$/\1/p" "$toml" | tr -d '", ' | tr ',' ' ' | sed 's/drv-/ drv-/g'
}
all=$(feature_list all-drivers)
declared=$(sed -n 's/^\(drv-[a-z0-9-]*\) = .*/\1/p' "$toml")
platforms=$(sed -n 's/^\(platform-[a-z0-9-]*\) = .*/\1/p' "$toml")

fail=0
for drv in $declared; do
    if ! grep -qw -- "$drv" <<<"$all"; then
        echo "FAIL: $drv is not in all-drivers ($toml)"
        fail=1
    fi
    if ! grep -q "feature: \"$drv\"" kernel/src/drivers.rs; then
        echo "FAIL: $drv has no entry in kernel/src/drivers.rs"
        fail=1
    fi
done
((fail == 0)) || exit 1

# Только код ядра: предупреждение в kernel/src — провал. Clippy всего
# рабочего пространства с полным набором драйверов — в tools/ci.sh.
build() {
    local name=$1 features=$2 out
    echo "== $name: ${features:-<none>}"
    if ! out=$(cargo check -p wsos-kernel --target x86_64-unknown-none --target-dir "$WSOS_TARGET_DIR" \
        --no-default-features --features "$features" --message-format short 2>&1); then
        echo "$out" | grep -E '(error|warning)' | head -20
        echo "FAIL: $name"
        fail=1
    elif grep -E '^kernel/src/[^:]+:[0-9]+:[0-9]+: (warning|error)' <<<"$out"; then
        echo "FAIL: $name (warnings)"
        fail=1
    fi
}

for p in $platforms; do
    build "$p" "$p"
done
for drv in $all; do
    rest=$(tr ' ' '\n' <<<"$all" | grep -vx -- "$drv" | grep . | paste -sd, -)
    build "without $drv" "$rest"
done
for nic in drv-virtio-net drv-ena drv-gve drv-e1000 drv-netvsc; do
    build "only $nic" "$nic"
done
build "GCE with MSI-X" "platform-gce,gve-msix"
build "GCE with RSS and MSI-X" "platform-gce,gve-msix,gve-rss"
build "GCE with AP completions" "platform-gce,gve-ap"

# Содержимое программы для сборки не важно.
export WSOS_USER_INIT=$PWD/tools/check-drivers.sh WSOS_USER_INIT_NAME=init
for f in user-init single-cpu short-trial \
    $(sed -n 's/^\([a-z0-9-]*-test\(-irqoff\)\?\) = .*/\1/p' "$toml"); do
    build "with $f" "all-drivers,$f"
done

((fail == 0)) && echo "check-drivers: ok"
exit "$fail"
