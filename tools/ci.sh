#!/usr/bin/env bash
# Обязательные проверки перед слиянием (то же запускает CI,
# .github/workflows/ci.yml). Шаги отдельные: по выводу видно, что сломалось.
#   0. зависимости: файлы Cargo.lock и image.lock соответствуют дереву;
#   1. хостовые крейты: cargo test (default-members, без ядра), тесты
#      терминатора TLS (userland/tls-rs) и изменённых копий зависимостей
#      в vendor/ (tools/test-vendor.sh), Python-тесты;
#   2. clippy с -D warnings: крейты хоста, ядро и тестовые программы
#      userland (для x86_64-unknown-none);
#   3. ядро для x86_64-unknown-none: сборка dev и release (хостовые проверки
#      его не собирают, см. Cargo.toml) и наборы драйверов платформ
#      (tools/check-drivers.sh);
#   4. короткий smoke в QEMU (tools/test-boot.sh): загрузка, самопроверка,
#      намеренный page fault; лог QEMU — в out/test-*.log;
#   5. быстрые сценарии WS-OS в QEMU (tools/wsos dev test --wsos --quick
#      --strict): 10 сценариев, пропуск считается ошибкой; нужны Bun
#      (tools/fetch-musl.sh), tcpdump и пространства имён пользователя;
#   6. фаззинг-смоук: 30 целей tools/fuzz.sh и syscalls в QEMU по
#      FUZZ_SECONDS (по умолчанию 30 с); нужен cargo-fuzz. Крейты фаззеров
#      (*/fuzz, vendor/*/fuzz) собираются всегда, и с SKIP_FUZZ=1: иначе
#      фаззер отстаёт от поменявшегося кода и это видно только в CI.
# Длительные сценарии (ночной фаззинг, нагрузка, TLS, том) — отдельно:
# tools/test-*.sh по изменяемой области.
#   SKIP_QEMU=1  без шагов 4–5 и syscalls
#   SKIP_FUZZ=1  без запуска фаззеров (сборка их крейтов остаётся)
#   FUZZ_SECONDS=60  длительность одной цели фаззинга
#   REQUIRE_TLS=1  отсутствие зависимостей TLS в кэше считается ошибкой
#   REQUIRE_TPM=1  отсутствие программного TPM (SWTPM — путь к swtpm)
#                  считается ошибкой
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
FUZZ_SECONDS=${FUZZ_SECONDS:-30}
[[ $FUZZ_SECONDS =~ ^[1-9][0-9]*$ ]] || {
    echo "FUZZ_SECONDS: expected a positive number of seconds" >&2
    exit 2
}

step() (
    local name=$1 started=$SECONDS
    shift
    printf '== %s\n' "$name"
    trap 'printf "== %s: %ss (exit %s)\n" "$name" "$((SECONDS - started))" "$?"' EXIT
    "$@"
)

python_tests() {
    local test
    for test in test-audit-monitor test-cache-check test-cloud-api test-evidence test-hetzner-sweep test-log-helpers test-request-evidence test-vhd test-web-compare; do
        python3 "tools/$test.py"
    done
    python3 -I tools/audit.py --self-test
    python3 -I tools/components.py --self-test
    python3 -I tools/respond/verdict.py --self-test
}

# Состав образа записан: ни один файл блокировки сборка не изменит, а
# image.lock совпадает с деревом (аудит 2026-12-21, И-4).
locked() {
    local dir
    for dir in . userland/tls-rs userland/native userland/wasm; do
        cargo metadata --locked --format-version 1 --manifest-path "$dir/Cargo.toml" >/dev/null
    done
    tools/lock.sh check
}

# `--cfg fuzzing` ставит и cargo fuzz: без него проверялся бы не тот код, а
# то, что крейты открывают только фаззеру, не нашлось бы.
fuzz_build() {
    local manifest
    for manifest in */fuzz/Cargo.toml vendor/*/fuzz/Cargo.toml; do
        RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg fuzzing" \
            cargo check -q --bins --manifest-path "$manifest" --target-dir "$WSOS_TARGET_DIR/fuzz-check"
    done
}
fuzz_smoke() {
    local target
    local -a targets=(
        areas tables tree frame elf http proxy control gateway manifest plan store files
        tar fat sntp log h2 dhcp6 ena ssh ssh-packet respcache runq sshmon gve vault web cli
    )
    for target in "${targets[@]}"; do
        printf '.. фаззинг %s: %s с\n' "$target" "$FUZZ_SECONDS"
        tools/fuzz.sh "$target" "$FUZZ_SECONDS"
    done
    if [[ ${SKIP_QEMU:-0} == 1 ]]; then
        echo "skip: фаззинг syscalls — нет QEMU (SKIP_QEMU=1)"
    else
        printf '.. фаззинг syscalls: %s с\n' "$FUZZ_SECONDS"
        DURATION=$FUZZ_SECONDS tools/test-sysfuzz.sh
    fi
}

# Терминатор TLS — отдельное рабочее пространство (цель Linux): проверка
# ядра рукопожатием против rustls (userland/tls-rs/tests/probe.rs).
tls_tests() {
    local manifest=userland/tls-rs/Cargo.toml
    if [[ ${REQUIRE_TLS:-0} != 1 ]] &&
        ! cargo fetch -q --manifest-path "$manifest" --target x86_64-unknown-linux-gnu --offline 2>/dev/null; then
        echo "skip: TLS dependencies are not in the cargo cache (cargo fetch --manifest-path $manifest --target x86_64-unknown-linux-gnu)"
        return
    fi
    cargo test -q --offline --manifest-path "$manifest" --target-dir "$WSOS_TARGET_DIR/tls-host"
    cargo clippy -q --offline --all-targets --manifest-path "$manifest" --target-dir "$WSOS_TARGET_DIR/tls-host" -- -D warnings
}

step "locked dependencies (image.lock, Cargo.lock)" locked
step "host tests" cargo test -q --target-dir "$WSOS_TARGET_DIR/host"
step "gVNIC driver with two queue pairs" cargo test -q -p wsos-kernel-tests --features gve-ap --test gve --target-dir "$WSOS_TARGET_DIR/host"
step "Python tests" python_tests
step "tls terminator tests" tls_tests
step "tls terminator: the same bytes in any folder" bash tools/test-tls-same.sh
step "vendor tests (smoltcp, picoserve, sunset, virtio-drivers)" tools/test-vendor.sh
step "TLA+ models (skipped without java)" tools/test-models.sh

step "host clippy" cargo clippy -q --all-targets --target-dir "$WSOS_TARGET_DIR/host" -- -D warnings
step "kernel and userland clippy" cargo clippy -q -p wsos-kernel -p wsos-userland \
    --target x86_64-unknown-none --target-dir "$WSOS_TARGET_DIR" -- -D warnings

for profile in dev release; do
    step "kernel build ($profile)" cargo --config kernel/mitigations.toml build -q -p wsos-kernel --target x86_64-unknown-none \
        --profile "$profile" --target-dir "$WSOS_TARGET_DIR"
done

step "kernel driver sets (platforms, each driver off)" tools/check-drivers.sh
step "fuzz targets compile" fuzz_build

if [[ ${SKIP_QEMU:-0} != 1 ]]; then
    step "QEMU smoke" tools/test-boot.sh
    step "QEMU quick scenarios" tools/wsos dev test --wsos --quick --strict
fi
if [[ ${SKIP_FUZZ:-0} != 1 ]]; then
    step "fuzz smoke" fuzz_smoke
fi
echo "ci: ok"
