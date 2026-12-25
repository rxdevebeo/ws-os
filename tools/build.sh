#!/usr/bin/env bash
# Собирает ядро и загрузочный образ.
#   PROFILE   dev (по умолчанию) или release
#   FEATURES  фичи ядра через запятую, например qemu-exit,fault-test
#   PLATFORM  набор драйверов `platform-*` из kernel/Cargo.toml: qemu, hetzner,
#             aws, gce, azure. По умолчанию — все драйверы; с PLATFORM прочие в ядро не попадают
#   FIRMWARE  uefi (по умолчанию) или bios: тип загрузочного образа
#   SECURE_BOOT  каталог ключей Secure Boot (tools/secure-boot-keys.sh): загрузчик
#             UEFI подписывается db.key, а суммы ядра и ramdisk — в нём;
#             нужен sbsign (пакет sbsigntool)
#   OUT       путь к образу, по умолчанию out/wsos-uefi.img (out/wsos-bios.img для bios)
#             рядом — OUT без .img с .kernel: то же ядро без отладочных данных,
#             его несёт выпуск (wsos deploy --kernel)
#   WSOS_SSH_DIR  каталог ключей SSH-консоли (по умолчанию ~/.config/wsos/ssh):
#             host_ed25519 — ключ хоста, authorized_keys — кому разрешён вход.
#             Без них SSH работает, только если ключи есть в секретах или
#             манифест велит взять их при первой загрузке (ssh_keys): тогда по
#             умолчанию они и не встраиваются. Ключи попадают в образ ядра.
#   ROOTFS    каталог с файлами программ (слой Linux): ramdisk становится
#             контейнером (tools/bundle.py) из RAMDISK (сайт, если задан) и
#             архива cpio этого каталога
#   BASE      каталог слоя базы (этап 15, tools/rootfs-layers.sh): дописывается
#             в ramdisk за контейнером, ROOTFS — поверх неё. Выпуск с той же
#             базой заливается без неё (release set берёт её из памяти)
#   MANIFEST  манифест образа (программы, профили вызовов, порты, исходящие,
#             бюджеты, задания; kernel/src/apps.rs, крейт manifest) — раздел
#             manifest ramdisk; проверяется при сборке
#   WSOS_INIT без MANIFEST: программа из ROOTFS с аргументами ("/bin/prog арг");
#             build.sh синтезирует манифест (tools/manifest.py) с профилем
#             unrestricted и портом WSOS_PUBLIC_PORTS; с WSOS_RESTART=0
#             (тесты, где программа завершается намеренно) ядро не
#             перезапускает программы такого манифеста (WSOS_MANIFEST_NORESTART)
#   RAMDISK   образ, который загрузчик передаст ядру как ramdisk; по умолчанию
#             без ramdisk: контент читается с диска AHCI на порту 1
#   WSOS_TRUST_GATEWAY  1 (по умолчанию при PROFILE=dev) — лимиты на адрес не применяются к
#             шлюзу: за NAT QEMU и VirtualBox все клиенты приходят с его адреса.
#             0 (по умолчанию при PROFILE=release) — шлюз как любой адрес
#             (сервер; tools/hetzner.sh и test-guard)
#   SECRETS   каталог секретов развёртывания (раздел secrets ramdisk; в ядро
#             не встраиваются): ssh/host_ed25519 (зерно ключа хоста, hex),
#             tls/cert.pem и tls/key.pem (терминатор TLS)
#   SEAL=1    машина с TPM и томом держит секреты у себя: в
#             образ не попадают ключ хоста и закрытые секреты из SECRETS
#             (vault/, audit/, tls/, program/); их после первой загрузки
#             передаёт tools/secrets-send.sh. Манифесту нужен volume = true
#   WSOS_TLS_INIT  без MANIFEST: терминатор TLS из ROOTFS (/bin/wsos-tls);
#             слушает WSOS_TLS_PORT (по умолчанию 443) снаружи, ключ — из SECRETS
#   WSOS_TEST_ROUTES  1 (по умолчанию при PROFILE=dev) — тестовая сборка: /test/stream и
#             /metrics с любого адреса. 0 (по умолчанию при PROFILE=release) — рабочая:
#             /test/stream нет, /metrics только с loopback, счётчики — в SSH
#             (`ssh HOST metrics`). В тестовой запрос /test/kill-http к программе за
#             входной точкой завершает процесс HTTP, который его принял
#   WSOS_HTTP_PROCS  процессов HTTP у входной точки, 1..8 (по умолчанию 1). Больше
#             одного — только для опытов: limit_req и limit_conn считает каждый
#             процесс сам, а команда сброса кэша доходит до одного из них
#   WSOS_PUBLIC_PORTS  без MANIFEST: внешний порт программы (по умолчанию 3000):
#             его обслуживает входная точка ядра, программа — на 127.0.0.1
#
# Образ контента out/content.img (tools/content.sh) пересобирается всегда.
#
# Каталог сборки Cargo вынесен из репозитория, см. tools/env.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh

PROFILE=${PROFILE:-dev}
# Тестовые послабления — по умолчанию только в отладочной сборке: рабочая
# (PROFILE=release) без явного WSOS_TEST_ROUTES/WSOS_TRUST_GATEWAY их не получает.
test_default=1
[[ $PROFILE == release ]] && test_default=0
export WSOS_TRUST_GATEWAY=${WSOS_TRUST_GATEWAY:-$test_default}
export WSOS_TEST_ROUTES=${WSOS_TEST_ROUTES:-$test_default}
FEATURES=${FEATURES:-}
platform_flags=()
if [[ -n ${PLATFORM:-} ]]; then
    grep -q "^platform-$PLATFORM = " kernel/Cargo.toml || {
        echo "PLATFORM=$PLATFORM: нет фичи platform-$PLATFORM в kernel/Cargo.toml" >&2
        exit 1
    }
    platform_flags=(--no-default-features)
    FEATURES=platform-$PLATFORM${FEATURES:+,$FEATURES}
fi
FIRMWARE=${FIRMWARE:-uefi}
case $FIRMWARE in
    uefi) image_flag=() ;;
    bios) image_flag=(--bios) ;;
    *) echo "FIRMWARE: uefi или bios, а не $FIRMWARE" >&2; exit 2 ;;
esac
if [[ -n ${SECURE_BOOT:-} ]]; then
    [[ $FIRMWARE == uefi ]] || { echo "SECURE_BOOT: с BIOS Secure Boot невозможен" >&2; exit 2; }
    image_flag+=(--secure-boot "$SECURE_BOOT")
fi
OUT=${OUT:-out/wsos-$FIRMWARE.img}
RAMDISK=${RAMDISK:-}
mkdir -p "$(dirname "$OUT")"
[[ $PROFILE == dev ]] && profile_dir=debug || profile_dir=$PROFILE

# OUT above names the boot image. The content disk has its own path.
OUT=out/content.img tools/content.sh >/dev/null

# Разрешённые ключи SSH (открытые) встраиваются в ядро (option_env! в
# kernel/src/ssh.rs). Ключ хоста — секрет: при развёртывании он идёт в
# SECRETS (ssh/host_ed25519), а в ядро встраивается только для локальных
# сборок (WSOS_SSH_EMBED_HOST_KEY=0 — не встраивать; находка 17).
#
# Манифест с `ssh_keys` — общий образ: ключи машина берёт при первой загрузке
# (kernel/src/firstboot.rs), и ключи владельца из ~/.config в него не
# попадают. Явный WSOS_SSH_DIR встраивает их и тогда.
ssh_dir=${WSOS_SSH_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/ssh}
if [[ -z ${WSOS_SSH_DIR:-} && -n ${MANIFEST:-} ]] && grep -qE '^[[:space:]]*ssh_keys[[:space:]]*=' "$MANIFEST"; then
    echo "SSH: ssh_keys в манифесте, ключи в образ не встраиваются" >&2
    ssh_dir=/nonexistent
fi
unset WSOS_SSH_HOST_KEY WSOS_SSH_AUTHORIZED_KEYS
sealed=()
if [[ ${SEAL:-0} == 1 ]]; then
    [[ -n ${MANIFEST:-} ]] && grep -qE '^[[:space:]]*volume[[:space:]]*=[[:space:]]*true' "$MANIFEST" ||
        { echo "SEAL=1: ключ машины живёт на томе — нужен MANIFEST с volume = true" >&2; exit 2; }
    sealed=(--sealed)
    WSOS_SSH_EMBED_HOST_KEY=0
fi
# С SEAL=1 ключ хоста делает машина: для входа довольно authorized_keys.
if [[ -f $ssh_dir/authorized_keys && ( -f $ssh_dir/host_ed25519 || ${SEAL:-0} == 1 ) ]]; then
    [[ ${WSOS_SSH_EMBED_HOST_KEY:-1} == 1 ]] &&
        WSOS_SSH_HOST_KEY=$(python3 -I tools/ssh-keys.py host-seed "$ssh_dir/host_ed25519")
    WSOS_SSH_AUTHORIZED_KEYS=$(python3 -I tools/ssh-keys.py authorized "$ssh_dir/authorized_keys")
    export WSOS_SSH_HOST_KEY WSOS_SSH_AUTHORIZED_KEYS
fi

# Манифест: свой или синтезированный из WSOS_INIT; проверяется тем же
# разбором, что в ядре.
manifest=${MANIFEST:-}
# Программа с портом в манифесте перезапускается всегда (FAILURES П3); только
# тестовый образ с синтезированным манифестом и WSOS_RESTART=0 — без
# перезапуска. Явный манифест флаг не трогает.
export WSOS_MANIFEST_NORESTART=0
if [[ -z $manifest && -n ${WSOS_INIT:-} ]]; then
    [[ ${WSOS_RESTART:-1} == 0 ]] && WSOS_MANIFEST_NORESTART=1
    manifest=${OUT%.img}.manifest
    port=${WSOS_PUBLIC_PORTS:-3000}
    python3 -I tools/manifest.py --init "$WSOS_INIT" ${WSOS_TLS_INIT:+--tls-init "$WSOS_TLS_INIT"} \
        --port "${port%%,*}" --tls-port "${WSOS_TLS_PORT:-443}" --restart "${WSOS_RESTART:-1}" \
        ${WSOS_PROFILE:+--profile "$WSOS_PROFILE"} ${WSOS_GATEWAY:+--gateway "$WSOS_GATEWAY"} >"$manifest"
fi
if [[ -n $manifest ]]; then
    cargo run -q -p wsos-manifest --example check --target-dir "$WSOS_TARGET_DIR/host" -- "$manifest" ||
        { echo "манифест $manifest с ошибкой" >&2; exit 1; }
fi

if [[ -n ${ROOTFS:-} || -n ${SECRETS:-} || -n $manifest ]]; then
    bundle=${OUT%.img}.ramdisk
    python3 -I tools/bundle.py "$bundle" ${RAMDISK:+--site "$RAMDISK"} ${ROOTFS:+--rootfs "$ROOTFS"} \
        ${SECRETS:+--secrets "$SECRETS"} "${sealed[@]}" ${manifest:+--manifest "$manifest"} \
        ${BASE:+--base "$BASE" --append-base} >&2
    RAMDISK=$bundle
fi

# Ключ хоста SSH встроен в ядро, а секреты — в образ: эти файлы, и сам файл
# ядра в каталоге сборки, — только для владельца. Права прежнего файла остались
# бы, поэтому он удаляется.
if [[ -n ${SECRETS:-} || -n ${WSOS_SSH_HOST_KEY:-} ]]; then
    rm -f -- "$OUT" "${OUT%.img}.kernel"
    umask 077
fi
source tools/build-id.sh
cargo --config kernel/mitigations.toml build -p wsos-kernel --target x86_64-unknown-none --profile "$PROFILE" \
    --target-dir "$WSOS_TARGET_DIR" \
    "${platform_flags[@]}" ${FEATURES:+--features "$FEATURES"}
# Ядро без отладочных данных (их 80 МБ) — в образ и для выпуска (wsos deploy
# --kernel). Загрузчик читает файл целиком и держит его в памяти.
"$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy --strip-all \
    "$WSOS_TARGET_DIR/x86_64-unknown-none/$profile_dir/wsos-kernel" "${OUT%.img}.kernel"
# Первая сборка wsos-image собирает загрузчики UEFI и BIOS (пять вложенных
# cargo install с -Zbuild-std): несколько минут без вывода, это не зависание.
cargo run -q -p wsos-image --release --target-dir "$WSOS_TARGET_DIR" -- "${image_flag[@]}" \
    "${OUT%.img}.kernel" "$OUT" ${RAMDISK:+"$RAMDISK"}
echo "образ: $OUT"
