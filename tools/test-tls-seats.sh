#!/usr/bin/env bash
# Места терминатора TLS в QEMU без NAT (tools/netlab.py tlsseats): чужие адреса
# держат терминатор занятым, а новые клиенты получают ответ, начатый запрос и
# поток событий не рвутся. Случаи (CASES, через пробел):
#   seats    160 адресов: keep-alive с редкими запросами, заняты все места
#   many     200 адресов без ключа kernel_heap_kib: мест хватает всем, никто не
#            вытеснен
#   crowd    то же с 1000 адресов: таблица терминатора в тысячу мест, машина с 8 ГБ;
#            только по имени (CASES=crowd)
#   low      60 адресов без ключа на машине с 1 ГБ, программа с портом — с
#            полной кучей
#   heap     то же, что seats, при куче ядра 8 МиБ: она кончается раньше мест
#   events   160 адресов: по потоку событий
#   streams  8 адресов по 80 потоков событий HTTP/2
#   one      один адрес с 80 потоками HTTP/2: кончается куча самой программы
#   few      один адрес с 80 потоками HTTP/2 при куче 8 МиБ
#   tunnels  без TLS: 150 адресов держат по потоку событий, а новому нужен WebSocket
# Машины случаев работают одновременно (PARALLEL=0 — по очереди); порты стенда —
# по два подряд с LAB_PORT.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip tls-seats: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL tls-seats: userland/tls-rs не собирается"; exit 1; }; echo "skip tls-seats: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
secrets=out/test-tls-seats-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$secrets"' EXIT
env=(FIRMWARE=bios MACHINE=hetzner WSOS_TRUST_GATEWAY=0 WSOS_TEST_ROUTES=1 MEMORY=4G CPU=max)
small=out/test-tls-seats-small.toml
sed 's/^kernel_heap_kib = .*/kernel_heap_kib = 8192/' manifests/tls-seats.toml >"$small"
auto=out/test-tls-seats-auto.toml
sed -e '/^kernel_heap_kib = /d' -e '/^env = \["MAX_CONNS=/d' manifests/tls-seats.toml >"$auto"

# run СЛУЧАЙ ПОРТ — машина и проверки, вывод — в out/test-tls-seats-СЛУЧАЙ.out
run() {
    local case=$1 lab=$2 status=0 seats=160 addrs=8 kind=$1
    local memory=4G
    local log=out/test-tls-seats-$case.log img=out/test-tls-seats-$case.img
    case $case in
        many) seats=200 ;;
        crowd) seats=1000 kind=many memory=8G ;;
        low) seats=60 kind=many memory=1G ;;
        tunnels) seats=150 ;;
        one | few) addrs=1 kind=streams ;;
    esac
    : >"$log" # не принять прошлый лог за нынешний
    env "${env[@]}" MEMORY=$memory IMG="$img" NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$((lab + 1)),remote.type=inet,remote.host=127.0.0.1,remote.port=$lab" \
        tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    trap 'kill $qemu 2>/dev/null || true' EXIT
    TLS_CASE=$kind TLS_SEATS=$seats TLS_ADDRS=$addrs \
        python3 -I tools/netlab.py tlsseats hetzner "$lab" $((lab + 1)) || { echo "     лог: $log"; status=1; }
    grep -a -o "tls stats: .*" "$log" | tail -1 | tr -d '\r' | sed 's/^/     /' || true
    grep -a -o "TLS terminator: .*\|programs with a port share.*" "$log" | tr -d '\r' | sed 's/^/     /' || true
    if [[ $case == low ]] && grep -aq "programs with a port share" "$log"; then echo "FAIL tls-seats: куча программы урезана"; status=1; fi
    if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL tls-seats: ошибка в логе ядра: $log"; status=1; fi
    kill $qemu 2>/dev/null || true
    wait $qemu 2>/dev/null || true
    rm -f "$img"
    return $status
}

read -ra cases <<<"${CASES:-seats many low heap events streams one few tunnels}"
for case in "${cases[@]}"; do
    manifest=manifests/tls-seats.toml
    case $case in
        many | crowd | low) manifest=$auto ;;
        heap | few) manifest=$small ;;
    esac
    env "${env[@]}" SECRETS="$secrets" ROOTFS="$rootfs" MANIFEST=$manifest OUT=out/test-tls-seats-$case.img tools/build.sh >/dev/null ||
        { echo "FAIL tls-seats: сборка образа"; exit 1; }
done
lab=${LAB_PORT:-19170}
status=0
for case in "${cases[@]}"; do
    (run "$case" "$lab") >"out/test-tls-seats-$case.out" 2>&1 &
    pids+=($!)
    lab=$((lab + 2))
    [[ ${PARALLEL:-1} != 0 ]] || wait $! || true
done
for i in "${!cases[@]}"; do
    wait "${pids[$i]}" || status=1
    echo "-- ${cases[$i]}"
    cat "out/test-tls-seats-${cases[$i]}.out"
done
exit $status
