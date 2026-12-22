#!/usr/bin/env bash
# Манифест с 32 программами (наибольшее число) в QEMU, MEMORY=4G:
#   - все 32 отвечают, у каждой свой порт входной точки; сумма куч ядра
#     программ помещается в кучу: предупреждения о ней нет;
#   - память ядра на программу — против загрузки с одной программой;
#   - release live: 64 программы двух поколений рядом, все ответы новые;
#     rollback во время пробы — снова прежние;
#   - 33-я программа — ошибка манифеста до выкатки.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18980} WSOS_RESTART=1
source tools/qemu-server.sh
most=32
work=out/test-many-programs
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$work/base/bin" "$work/v1" "$work/v2"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
gcc -Wall -Wextra -Werror -O2 -static userland/c/tiny-http.c -o "$work/base/bin/tiny-http"
for v in v1 v2; do echo "$v" >"$work/$v/version"; done
manifest() { # manifest ЧИСЛО
    echo "volume = true"
    for ((i = 0; i < $1; i++)); do
        printf '[program.p%d]\ncommand = ["/bin/tiny-http", "p%d"]\nprofile = "python"\nport = %d\nmemory_mib = 16\n' $i $i $((3000 + i))
    done
}
manifest 1 >"$work/one.toml"
manifest $most >"$work/m.toml"
manifest $((most + 1)) >"$work/over.toml"
layer=$work/layer
mkdir -p "$layer"
cp -a "$work/v1" "$layer/app"
truncate -s 160M "$work/data.img"
truncate -s 200M "$work/releases.img"
export ROOTFS=$layer BASE=$work/base SECRETS=$secrets MEMORY=4G CPU=max SMP=2 TIMEOUT=900 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
cleanup() {
    kill "${qemu:-}" 2>/dev/null || true
    wait "${qemu:-}" 2>/dev/null || true
    rm -rf "$keys"
}
console() {
    timeout 120 ssh -F /dev/null -p $((HOST_PORT + 1)) -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
deploy() { # deploy МАНИФЕСТ ВЕРСИЯ
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --live --manifest "$1" --base "$work/base" --app "$work/$2" 2>&1
}
first=$((HOST_PORT + 20))
boot() { # boot МАНИФЕСТ ПРОГРАММ
    MANIFEST=$1 start_server many-programs
    trap cleanup EXIT
    for ((i = 0; i < $2; i++)); do
        qmp human-monitor-command "{\"command-line\": \"hostfwd_add n0 tcp:127.0.0.1:$((first + i))-10.0.2.15:$((3000 + i))\"}" >/dev/null || fail "hostfwd_add"
    done
}
answers() { # answers ВЕРСИЯ ПРОГРАММ СЕКУНД — все отвечают этой версией
    local end=$((SECONDS + $3)) i got
    for ((i = 0; i < $2; i++)); do
        until got=$(curl -s --max-time 5 "http://127.0.0.1:$((first + i))/") && [[ $got == "p$i $1" ]]; do
            ! grep -a "outside profile .*: killed" "$log" || fail "программе не хватает профиля"
            ((SECONDS < end)) || fail "p$i: «$got» вместо «p$i $1»"
            sleep 1
        done
    done
}
heap() { # занятая куча ядра после паузы, КиБ
    sleep 5
    echo $(($(metric heap_used) / 1024))
}

boot "$work/one.toml" 1
answers v1 1 200
one=$(heap)
kill "$qemu"
wait "$qemu" 2>/dev/null || true

boot "$work/m.toml" $most
answers v1 $most 300
many=$(heap)
grep -a "kernel_heap_kib of all instances" "$log" && fail "кучи программ не помещаются в кучу ядра"
grep -aq "programs with a port share the kernel heap: [0-9]* KiB" "$log" || fail "нет строки о доле кучи"
echo "     $(grep -ao 'programs with a port share the kernel heap: [0-9]* KiB' "$log" | head -1); куча ядра: одна программа — $one КиБ, $most — $many КиБ, на программу $(((many - one) / (most - 1))) КиБ"
console status >/dev/null || fail "status"
(($(console ps | grep -c "p[0-9]") >= most)) || fail "ps: $(console ps)"
[[ $(console budgets | grep -c "^p[0-9]") -ge $most ]] || echo "     budgets: $(console budgets | head -3)"
echo "ok   $most программы отвечают, их кучи помещаются в кучу ядра"

out=$(deploy "$work/over.toml" v2) && fail "33 программы приняты: $out"
[[ $out == *"more than $most programs"* ]] || fail "33 программы: $out"
echo "ok   33-я программа — ошибка манифеста"

out=$(deploy "$work/m.toml" v2) || fail "deploy --live: $out"
answers v2 $most 120
echo "     два поколения рядом: пик кучи $(($(metric heap_peak) / 1024)) КиБ"
out=$(console release rollback) || fail "rollback: $out"
answers v1 $most 120
grep -aq "EXCEPTION\|panicked\|heap exhausted" "$log" && fail "ошибка в логе ядра"
echo "ok   release live и откат на ходу с $most программами"
