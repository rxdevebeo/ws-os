#!/usr/bin/env bash
# Образ Docker wsos-dev (этап 19, блок Г, шаг 5; tools/docker/Dockerfile).
#
#   tools/docker-image.sh stage [DIR]   контекст сборки (по умолчанию
#                                       ~/.cache/wsos/docker-wsos-dev): /opt/wsos — wsos,
#                                       wsos-image, ядра release и отладочное
#                                       без вшитых ключей консоли, базы Bun под
#                                       musl и glibc с терминатором TLS, tools/qemu.sh и tools/netlab.py,
#                                       image.lock (версии и SHA-256)
#   tools/docker-image.sh build [TAG]   stage здесь и docker build с ним (TAG — wsos-dev):
#                                       быстрее на машине разработчика WS-OS. Без Linux и
#                                       Rust — тот же Dockerfile сам: docker build -t wsos-dev
#                                       -f tools/docker/Dockerfile .
#   tools/docker-image.sh check [DIR]   контекст без Docker: /opt/wsos из DIR
#                                       в песочнице bwrap (корень хоста только
#                                       на чтение, без репозитория), переменные
#                                       как в Dockerfile; там — wsos dev test
#                                       --quick с проектом Bun, как
#                                       tools/test-dev-scenarios.sh: на базе
#                                       musl, затем на glibc с отладочным ядром
#                                       (CHECKS="musl glibc" — какие)
#   tools/docker-image.sh test [TAG]    собранный образ: тот же проект и
#                                       wsos dev test --quick в docker run
#
# Ядро в образе общее: ключ консоли разработчика оно берёт из секретов
# ramdisk (ssh/authorized_keys, их пишет wsos из .wsos/keys), а не из сборки.
# Загрузочный образ собирает wsos-image из готового ядра — без Rust и cargo
# в контейнере.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
source tools/env.sh
# Контекст — вне репозитория: на общей папке VirtualBox нет символьных ссылок,
# а в базе Bun они есть.
default_ctx=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/docker-wsos-dev

stage() {
    local ctx=${1:-$default_ctx}
    local opt=$ctx/opt/wsos
    rm -rf "$ctx"
    mkdir -p "$opt/bin" "$opt/kernel" "$opt/tools"
    cp tools/docker/entry.sh "$opt/bin/wsos-entry"
    chmod 755 "$opt/bin/wsos-entry"

    echo "stage: wsos, wsos-image" >&2
    cargo build -q --release -p wsos-cli --target-dir "$WSOS_TARGET_DIR/host" >&2
    cp "$WSOS_TARGET_DIR/host/release/wsos" "$opt/bin/wsos"
    cargo build -q --release -p wsos-image --target-dir "$WSOS_TARGET_DIR" >&2
    cp "$WSOS_TARGET_DIR/release/wsos-image" "$opt/bin/wsos-image"

    # Копия без .git (сборка внутри Docker) коммита не знает: unknown.
    source tools/build-id.sh
    # Ядро как у wsos dev (release, шлюз QEMU доверенный, без тестовых
    # маршрутов), но без ключей SSH: их даст ramdisk.
    (
        unset WSOS_SSH_HOST_KEY WSOS_SSH_AUTHORIZED_KEYS
        export WSOS_TRUST_GATEWAY=1 WSOS_TEST_ROUTES=0 WSOS_MANIFEST_NORESTART=0
        for profile in release dev; do
            echo "stage: kernel, profile $profile: takes minutes" >&2
            cargo --config kernel/mitigations.toml build -q -p wsos-kernel --target x86_64-unknown-none --profile $profile \
                --target-dir "$WSOS_TARGET_DIR/docker" >&2
        done
    )
    # Без отладочных данных, как в tools/build.sh.
    local objcopy
    objcopy=$(echo "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy)
    "$objcopy" --strip-all "$WSOS_TARGET_DIR/docker/x86_64-unknown-none/release/wsos-kernel" "$opt/kernel/wsos-kernel"
    "$objcopy" --strip-all "$WSOS_TARGET_DIR/docker/x86_64-unknown-none/debug/wsos-kernel" "$opt/kernel/wsos-kernel-debug"

    echo "stage: TLS terminator, Bun bases" >&2
    local tls_bin rootfs base libc dir
    tools/cache-check.sh tools/fetch-bun-glibc.sh "${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun" 2>/dev/null || tools/fetch-bun-glibc.sh >&2
    tls_bin=$(tools/tls-rs.sh)
    for libc in musl glibc; do
        dir=$opt/base
        [[ $libc == musl ]] || dir=$opt/base-glibc
        rootfs=$(LIBC=$libc BUN= TLS_BIN=$tls_bin tools/bun-rootfs.sh)
        { read -r base; read -r _; } < <(tools/rootfs-layers.sh "$rootfs")
        mkdir -p "$dir"
        cp -a "$base/." "$dir/"
        cp "$base.components" "$dir.components"
    done

    cp tools/qemu.sh tools/netlab.py "$opt/tools/"
    {
        echo "# wsos-dev: версии содержимого (tools/docker-image.sh stage)"
        echo "wsos_commit ${WSOS_COMMIT:-unknown}"
        for f in bin/wsos bin/wsos-image kernel/wsos-kernel kernel/wsos-kernel-debug; do
            echo "$f $(sha256sum "$opt/$f" | cut -d' ' -f1)"
        done
        for dir in base base-glibc; do
            echo "$dir $(cd "$opt/$dir" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
        done
    } >"$opt/image.lock"
    # Копии с общей папки VirtualBox — 770: в контейнере под другим
    # пользователем (docker run --user) их не прочесть и не запустить.
    chmod -R a+rX "$opt"
    echo "контекст: $ctx ($(du -sh "$ctx" | cut -f1))" >&2
    echo "$ctx"
}

# Проект проверки: одна программа Bun и том.
check_app() { # check_app КАТАЛОГ
    local work=$1
    rm -rf "$work"
    mkdir -p "$work/app" "$work/tmp"
    cat >"$work/app/server.js" <<'EOF'
Bun.serve({ port: 3000, fetch() { return new Response("ok"); } });
EOF
    cat >"$work/app/wsos.toml" <<'EOF'
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
EOF
}

check() {
    local ctx=${1:-$default_ctx}
    [[ -d $ctx/opt/wsos ]] || { echo "нет $ctx/opt/wsos: сначала stage" >&2; exit 1; }
    local work=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/docker-check libc debug
    # Как в контейнере: /opt/wsos, /app и /tmp — свои, репозитория и
    # ~/.cache не видно; сдвиг портов — как у проверки, а не 0 (порты 22 и
    # 3000 хоста могут быть заняты).
    local kvm=()
    [[ -e /dev/kvm ]] && kvm=(--dev-bind /dev/kvm /dev/kvm)
    for libc in ${CHECKS:-musl glibc}; do
        debug=0
        [[ $libc == musl ]] || debug=1
        echo "== база $libc, WSOS_DEBUG=$debug"
        check_app "$work"
        bwrap --ro-bind / / --dev /dev "${kvm[@]}" --proc /proc \
            --tmpfs "$HOME" \
            --bind "$work/tmp" /tmp --tmpfs /opt --ro-bind "$ctx/opt/wsos" /opt/wsos \
            --tmpfs /mnt --bind "$work/app" /mnt/app \
            --chdir /mnt/app --unsetenv WSOS_TARGET_DIR \
            --setenv WSOS_REPO /opt/wsos --setenv WSOS_KERNEL /opt/wsos/kernel/wsos-kernel \
            --setenv WSOS_IMAGE_TOOL /opt/wsos/bin/wsos-image --setenv WSOS_BASE /opt/wsos/base \
            --setenv WSOS_LISTEN 127.0.0.1 --setenv WSOS_PORT_OFFSET "${PORT_OFFSET:-23000}" \
            --setenv HOME /mnt/app --setenv WSOS_LIBC "$libc" --setenv WSOS_DEBUG "$debug" \
            /opt/wsos/bin/wsos-entry dev test --manifest wsos.toml --quick
    done
}

# Собранный образ: тот же проект и сценарии в настоящем контейнере.
test_image() {
    local tag=${1:-wsos-dev} work=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/docker-test
    check_app "$work"
    local kvm=()
    [[ -e /dev/kvm ]] && kvm=(--device /dev/kvm)
    docker run --rm "${kvm[@]}" --user "$(id -u):$(id -g)" -e HOME=/app \
        -v "$work/app:/app" "$tag" dev test --manifest wsos.toml --quick
}

case ${1:-} in
stage) stage "${2:-}" >/dev/null ;;
build)
    ctx=$(stage)
    # Каталог — вместо этапа staged: в нём то же /staged.
    root=$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/wsos/docker-staged.XXXXXX")
    trap 'rm -rf -- "$root"' EXIT
    cp -al "$ctx" "$root/staged"
    docker build -t "${2:-wsos-dev}" -f tools/docker/Dockerfile --build-context staged="$root" .
    ;;
check) check "${2:-}" ;;
test) test_image "${2:-}" ;;
*)
    sed -n '1d;/^#/!q;p' "$0" >&2
    exit 2
    ;;
esac
