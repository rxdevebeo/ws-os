# Сборка образа для записи на сервер: общая часть tools/hetzner.sh deploy и
# tools/vps-deploy.sh deploy. Подключается через source из корня репозитория.
#
# build_deploy_image FIRMWARE IMG — собрать release-образ с ramdisk сайта и
# секретами (ключ хоста SSH, TLS, секреты владельца) в IMG. Каталог секретов
# и сам образ удаляются при выходе из скрипта: образ содержит секреты. Ловушка
# EXIT у скрипта одна: свои временные файлы он кладёт в массив deploy_trash.
#
# Переменные окружения те же, что у tools/hetzner.sh deploy: BUN, APP,
# MANIFEST, HOSTILE, WSOS_TLS_CERT, WSOS_TLS_KEY, WSOS_SSH_DIR,
# WSOS_SECRETS_DIR, SEAL, WSOS_PROFILE, WSOS_TEST_ROUTES, NET_IPV4 (файл секрета
# net/ipv4: адрес машины без DHCP). SEAL=1 — машина с TPM и томом: закрытых
# секретов в образе нет, после первой загрузки их передаёт
# tools/secrets-send.sh; манифест — с tpm = "required", чтобы
# без TPM программы не заработали с пустыми секретами.

# Переменные окружения, которые меняют само ядро: забытая от прогона тестов
# открыла бы на сервере тестовые маршруты.
kernel_settings() {
    comm -12 <(compgen -e | LC_ALL=C sort) \
        <(grep -rhoE 'option_env!\("WSOS_[A-Z0-9_]+"' kernel/src | cut -d'"' -f2 | LC_ALL=C sort -u)
    [[ -z ${FEATURES:-} ]] || echo "FEATURES=$FEATURES"
}

build_deploy_image() {
    local firmware=$1
    img=$2
    local settings
    settings=$(kernel_settings | tr '\n' ' ')
    [[ -z $settings ]] || echo "ВНИМАНИЕ: ядро собирается с настройками из окружения: $settings" >&2
    if [[ ${SEAL:-0} == 1 ]]; then
        [[ $firmware == uefi ]] ||
            { echo "SEAL=1: с BIOS загрузчик ничего не измеряет, ключ под такие значения не запечатать — нужна прошивка uefi" >&2; exit 2; }
        [[ -n ${MANIFEST:-} ]] && grep -qE '^[[:space:]]*tpm[[:space:]]*=[[:space:]]*"required"' "$MANIFEST" ||
            { echo "SEAL=1: нужен MANIFEST с volume = true и tpm = \"required\"" >&2; exit 2; }
    fi
    tools/content.sh >/dev/null
    # Release: в отладочной сборке обработка запроса занимает до 600 КиБ стека
    # (вложенные poll без оптимизации), в release — около 75 КиБ.
    if [[ ${BUN:-} == 1 ]]; then
        local tls_bin=
        # Терминатор, клиент ACME и шлюз — одна сборка: по сертификату из
        # WSOS_TLS_CERT или по манифесту, который их запускает (сертификат — потом, ssh HOST tls set).
        if [[ -n ${WSOS_TLS_CERT:-} || ( -n ${MANIFEST:-} && $(grep -cE '"/bin/wsos-(tls|acme|out)"' "$MANIFEST") != 0 ) ]]; then
            tls_bin=$(tools/tls-rs.sh)
        fi
        local rootfs
        rootfs=$(BUN= TLS_BIN=$tls_bin tools/runtime-rootfs.sh "${MANIFEST:-}")
        # База (Bun, библиотеки) — отдельным слоем: выпуски tools/wsos deploy
        # с той же базой заливают только /app.
        { read -r BASE; read -r ROOTFS; } < <(tools/rootfs-layers.sh "$rootfs")
        export BASE ROOTFS WSOS_INIT="/bin/bun /app/${APP:-demo.js}"
    fi
    if [[ -n ${HOSTILE:-} ]]; then
        source tools/env.sh
        cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
        export FEATURES=user-init WSOS_USER_INIT=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hostile \
            WSOS_USER_INIT_NAME=$HOSTILE
    fi
    # Секреты (находка 17): ключ хоста SSH и, если заданы WSOS_TLS_CERT и
    # WSOS_TLS_KEY, сертификат и ключ TLS — в разделе secrets ramdisk, не в
    # ядре. Каталог — во временном каталоге, образ с секретами после записи
    # удаляется.
    secrets=$(mktemp -d)
    trap 'rm -rf "$secrets" "$img" "${img%.img}.ramdisk" "${deploy_trash[@]}"' EXIT
    local ssh_dir=${WSOS_SSH_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/ssh}
    if [[ -f $ssh_dir/host_ed25519 ]]; then
        mkdir -p "$secrets/ssh"
        python3 -I tools/ssh-keys.py host-seed "$ssh_dir/host_ed25519" >"$secrets/ssh/host_ed25519"
    fi
    local tls=()
    if [[ -n ${WSOS_TLS_CERT:-} || -n ${WSOS_TLS_KEY:-} ]]; then
        [[ -f ${WSOS_TLS_CERT:-} && -f ${WSOS_TLS_KEY:-} ]] || { echo "WSOS_TLS_CERT и WSOS_TLS_KEY — файлы PEM" >&2; exit 2; }
        [[ ${BUN:-} == 1 ]] || { echo "терминатор TLS собирается вместе с rootfs: BUN=1" >&2; exit 2; }
        mkdir -p "$secrets/tls"
        cp "$WSOS_TLS_CERT" "$secrets/tls/cert.pem"
        cp "$WSOS_TLS_KEY" "$secrets/tls/key.pem"
        tls=(WSOS_TLS_INIT=/bin/wsos-tls)
    fi
    # Адрес машины без DHCP: файл NET_IPV4 — секрет net/ipv4 (ключи
    # ipv4_address, ipv4_gateway, dns, dhcp, как в манифесте).
    if [[ -n ${NET_IPV4:-} ]]; then
        [[ -f $NET_IPV4 ]] || { echo "NET_IPV4: нет файла $NET_IPV4" >&2; exit 2; }
        mkdir -p "$secrets/net"
        cp "$NET_IPV4" "$secrets/net/ipv4"
    fi
    # Остальные секреты владельца — каталог WSOS_SECRETS_DIR (по умолчанию
    # ~/.config/wsos/secrets, если есть) как есть: audit/key, vault/key,
    # program/ПРОГРАММА/ИМЯ (секреты программ, kernel/src/vault.rs).
    local owner_secrets=${WSOS_SECRETS_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/secrets}
    if [[ -d $owner_secrets ]]; then
        cp -r "$owner_secrets"/. "$secrets"/
        if [[ ${SEAL:-0} == 1 ]]; then
            echo "SEAL=1: закрытые секреты в образ не идут; после первой загрузки — tools/secrets-send.sh"
        else
            echo "секреты из $owner_secrets: $(cd "$owner_secrets" && find . -type f | sed 's|^\./||' | sort | tr '\n' ' ')"
        fi
    elif [[ -n ${WSOS_SECRETS_DIR:-} ]]; then
        echo "WSOS_SECRETS_DIR: нет каталога $WSOS_SECRETS_DIR" >&2
        exit 2
    fi
    # Без NAT: шлюз не освобождается от лимитов на адрес (находка 11).
    # Манифест: MANIFEST или синтезированный из APP с профилем bun (этап 7).
    env "${tls[@]}" WSOS_PROFILE=${WSOS_PROFILE:-bun} WSOS_SSH_EMBED_HOST_KEY=0 SECRETS=$secrets WSOS_TRUST_GATEWAY=0 WSOS_TEST_ROUTES=${WSOS_TEST_ROUTES:-0} \
        PROFILE=release FIRMWARE=$firmware OUT=$img RAMDISK=out/content.img tools/build.sh >/dev/null
}
