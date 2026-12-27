#!/usr/bin/env bash
# Места на общем порту в QEMU без NAT (tools/netlab.py sharedport и sharedtls,
# manifests/shared-port.toml): два сайта за разными именами делят порты 80 и 443.
# У каждого случая (CASES, через пробел) своя машина; http и https идут
# одновременно, h2 — после них: три сразу не укладываются в сроки ответов.
#   http   - медленного сайта ждут сто посетителей с двадцати адресов, получившие
#            отказ приходят снова: соседний сайт отвечает на всё и быстро;
#          - туннели WebSocket медленного сайта заняли всё, что им дают, по
#            одному с адреса: соседний сайт свой туннель получает;
#          - ответы медленного сайта, которые клиенты не читают, заняли кэш:
#            ответ соседа в него попадает;
#   https    посетителей медленного сайта больше, чем мест у терминатора TLS:
#            соседний сайт отвечает на всё и быстро;
#   h2       посетители медленного сайта заняли потоками HTTP/2 всю кучу ядра
#            терминатора: страница соседа открывается целиком.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
export WSOS_TEST_ROUTES=1
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip shared-port: нет $BUN"; exit 0; }
read -ra cases <<<"${CASES:-http https h2}"
lab=${LAB_PORT:-$((${HOST_PORT:-19250} + 60))}
common=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0 MEMORY=2G CPU=max)
secrets=out/test-shared-port-secrets
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$secrets"' EXIT
tools/content.sh >/dev/null

# build СЛУЧАЙ — образ случая.
build() {
    local rootfs tls_bin manifest=manifests/shared-port.toml
    if [[ $1 == http ]]; then
        rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
        # 64 места и очередь 32 — наименьший пул: занять его хватает ста посетителей.
        env "${common[@]}" WSOS_GATEWAY_CONNS=64 MANIFEST=$manifest ROOTFS="$rootfs" OUT=out/test-shared-port-http.img tools/build.sh >/dev/null
        return
    fi
    tls_bin=$(tools/tls-rs.sh) || return
    rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
    rm -rf "$secrets"
    mkdir -p "$secrets/tls"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=near.test \
        -addext subjectAltName=DNS:near.test,DNS:slow.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
    # У терминатора мест меньше, чем у входной точки: её доля программы (три
    # четверти) больше всех его мест и его не бережёт.
    local limit='env = ["MAX_CONNS=64"]' conns=128
    [[ $1 == https ]] || limit='kernel_heap_kib = 8192' conns=512
    {
        cat "$manifest"
        printf '\n[program.tls]\ncommand = ["/bin/wsos-tls"]\nprofile = "tls"\ntls = true\nseal = true\n%s\n' "$limit"
    } >"out/test-shared-port-$1.toml"
    env "${common[@]}" WSOS_GATEWAY_CONNS=$conns MANIFEST="out/test-shared-port-$1.toml" SECRETS="$secrets" ROOTFS="$rootfs" \
        OUT="out/test-shared-port-$1.img" tools/build.sh >/dev/null
}

# run СЛУЧАЙ ПОРТ — машина и проверки.
run() {
    local case=$1 lab=$2 status=0 kind=sharedport
    local log=out/test-shared-port-$case.log img=out/test-shared-port-$case.img
    case $case in
        https) kind=sharedtls ;;
        h2) kind=sharedh2 ;;
    esac
    : >"$log" # не принять прошлый лог за нынешний
    env "${common[@]}" IMG="$img" NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$((lab + 1)),remote.type=inet,remote.host=127.0.0.1,remote.port=$lab" \
        tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    trap 'kill $qemu 2>/dev/null || true' EXIT
    python3 -I tools/netlab.py $kind hetzner "$lab" $((lab + 1)) || { echo "     лог: $log"; status=1; }
    if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL shared-port: ошибка в логе ядра: $log"; status=1; fi
    grep -a -o "tls stats: .*" "$log" | tail -1 | tr -d '\r' | sed 's/^/     /' || true
    return $status
}

ready=()
status=0
for case in "${cases[@]}"; do
    code=0
    build "$case" || code=$?
    if ((code == 3)); then
        echo "skip shared-port $case: зависимости tls-rs не в кэше cargo"
    elif ((code)); then
        echo "FAIL shared-port $case: сборка образа"
        status=1
    else
        ready+=("$case")
    fi
done
for case in "${ready[@]}"; do
    if [[ $case == h2 ]]; then
        for p in "${pids[@]}"; do wait "$p" || status=1; done
    fi
    (run "$case" "$lab") >"out/test-shared-port-$case.out" 2>&1 &
    pids+=($!)
    lab=$((lab + 2))
done
for p in "${pids[@]}"; do wait "$p" || status=1; done
for case in "${ready[@]}"; do
    echo "-- $case"
    cat "out/test-shared-port-$case.out"
done
exit $status
