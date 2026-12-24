#!/usr/bin/env bash
# Справедливая доля входной точки (этап 4) в QEMU без NAT (tools/netlab.py fair):
# клиенты видны гостю со своими адресами, за входной точкой — Bun
# (userland/js/load.js). Сеть как у Hetzner Cloud (DHCP, /32), шлюз без
# исключения из лимитов.
#   - «офис за NAT»: 12 одновременных запросов с одного адреса — все проходят
#     (прежний лимит был 8 на адрес);
#   - «один против многих»: 40 тяжёлых запросов с одного адреса и по одному с
#     10 честных — честные проходят, отказы (429 за долю, 503 за очередь) — у нарушителя;
#   - удержание мест: один адрес держит свои 48 соединений, два — все 96
#     молча или после ответа; другому адресу отвечают без отказов;
#   - то же по HTTP/2 (этап 13; если терминатор на Rust собрался): 40 потоков
#     одного соединения TLS у wsos-tls на 443 — доля по адресу клиента из
#     PROXY, честные 10 адресов проходят, отказы — у потоков нарушителя.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
# Метрики стенд читает по HTTP: при PROFILE=release маршрута сам по себе нет.
export WSOS_TEST_ROUTES=1
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip fair: нет $BUN"; exit 0; }
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19050} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
# Терминатор TLS с HTTP/2 — для третьей проверки; без него — только HTTP/1.1.
secrets=out/test-fair-secrets
rm -rf "$secrets"
if tls_bin=$(tools/tls-rs.sh 2>/dev/null); then
    mkdir -p "$secrets/tls"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
        -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
    rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
    tls=(SECRETS=$secrets WSOS_TLS_INIT=/bin/wsos-tls)
    export FAIR_H2=1
else
    echo "     HTTP/2: терминатор на Rust не собрался — только HTTP/1.1"
    rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
    tls=()
fi
log=out/test-fair.log
img=out/test-fair.img
# Предел к программе — 16, меньше 40 запросов нарушителя: без него предел
# дорастает до числа обработчиков, и нарушитель обслуживается целиком (честные
# проходят и так, но проверить отказы у нарушителя нечем). Мест на порту —
# 96 (64 обработчика и очередь 32), наименьший пул: его занимают два адреса.
env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0 MEMORY=2G CPU=max
    WSOS_GATEWAY="gateway_limit_max = 16" WSOS_GATEWAY_CONNS=64)
tools/content.sh >/dev/null
env "${env[@]}" "${tls[@]}" ROOTFS="$rootfs" WSOS_INIT="/bin/bun /app/load.js" OUT=$img tools/build.sh >/dev/null ||
    { echo "FAIL fair: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true; rm -rf "$secrets"' EXIT
status=0
python3 -I tools/netlab.py fair hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL fair: ошибка в логе ядра: $log"; status=1; fi
# Для сведения; прогон короче 10 с — строки счётчиков ещё нет.
{ grep -a "metrics:" "$log" | tail -1 | grep -o "gw_[a-z_]*=[0-9]*\|conn_evicted=[0-9]*" | paste -sd' ' | sed 's/^/     /'; } || true
exit $status
