#!/usr/bin/env bash
# Запечатывание после старта в QEMU (manifests/seal.toml, seal = true;
# kernel/src/user/mod.rs, files.rs; manifest/src/profile.rs):
#   - программа начала слушать порт — запечатана: профиль bun без вызовов,
#     нужных только при старте (BUN_STARTUP_ONLY);
#   - после этого работают SQLite на томе и запись в /data и /tmp, а запись
#     в /app и /etc — EACCES (user_seal_denied);
#   - обходы печати: жёсткая ссылка на файл выпуска из /tmp — EACCES, файл
#     через символьную ссылку на каталог не создаётся (не только EACCES);
#   - гибрид (FAILURES П7): ioctl после старта — ENOSYS, процесс жив;
#     chdir из seal_keep работает; seal app drop chdir с консоли — снова
#     ENOSYS; seal strict app — ioctl завершает процесс; seal reset;
#   - вызов вне профиля bun вообще (setpriority) вне пробы выпуска
#     завершает процесс;
#   - новый слушающий порт (listen после старта) завершает процесс; надзор
#     перезапускает его, и он снова запечатан, данные тома на месте.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip seal: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
data=out/test-seal-data.img
rm -f "$data"
mkdir -p out
truncate -s 160M "$data"
# Перезапуск после падения нужен этой проверке.
export WSOS_RESTART=1
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/seal.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 DATA_DISK=$data
app=http://127.0.0.1:$((HOST_PORT + 2))
keys=out/test-seal-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
# После перезапуска — пока экземпляр не отвечает через входную точку.
answers() {
    for ((i = 0; i < 60; i++)); do
        curl -sf --max-time 10 "$app/count" >/dev/null && return 0
        sleep 1
    done
    fail "после перезапуска не отвечает"
}
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --max-time 60 "$app$1"; }
wait_log() {
    for ((i = 0; i < $2; i++)); do
        [[ $(grep -ac "$1" "$log") -ge ${3:-1} ]] && return 0
        sleep 1
    done
    return 1
}

start_server seal
wait_log "app\[[0-9]*\]: listening: sealed: profile bun [0-9]* -> [0-9]* calls, files read-only outside /data and /tmp" 180 ||
    fail "нет запечатывания: $(grep -a 'app\[' "$log" | tail -4)"
line=$(grep -a "listening: sealed" "$log" | head -1)
calls=$(grep -o "profile bun [0-9]* -> [0-9]*" <<<"$line")
echo "ok   программа запечатана после начала слушания: $calls вызовов"

out=$(get /init) && grep -q '"wal"' <<<"$out" || fail "/init: $out"
for k in 1 2 3; do get "/insert?k=$k" >/dev/null || fail "вставка $k"; done
out=$(get "/write?path=/data/ok.txt&data=1") && [[ $out == ok ]] || fail "запись в /data: $out"
out=$(get "/write?path=/tmp/ok.txt&data=1") && [[ $out == ok ]] || fail "запись в /tmp: $out"
for p in /app/evil.js /etc/evil /bin/bun; do
    out=$(get "/write?path=$p&data=x") || true
    [[ $out == EACCES ]] || fail "запись в $p после запечатывания: $out"
done
wait_log "sealed: write to /app/evil.js refused (EACCES)" 10 || fail "нет строки об отказе"
denied=$(metric user_seal_denied)
[[ $denied -ge 3 ]] || fail "user_seal_denied $denied"
echo "ok   после запечатывания: SQLite и запись в /data, /tmp работают; /app, /etc, /bin — EACCES (user_seal_denied $denied)"
for p in /data/ok.txt /tmp/ok.txt /dev/null; do
    out=$(get "/access?path=$p") && [[ $out == ok ]] || fail "access W_OK $p: $out"
done
for p in /app/volume.js /etc /bin/bun; do
    out=$(get "/access?path=$p") || true
    [[ $out == EACCES ]] || fail "access W_OK $p после запечатывания: $out"
done
out=$(get "/access?path=/app/none") || true
[[ $out == ENOENT ]] || fail "access W_OK несуществующего: $out"
[[ $(metric user_seal_denied) == "$denied" ]] || fail "проверка access считалась отказом в записи"
echo "ok   access W_OK по правилам печати: /data, /tmp — ok; /app, /etc, /bin — EACCES"

for p in /app/volume.js /bin/bun; do
    out=$(get "/link?from=$p&to=/tmp/hard") || true
    [[ $out == EACCES ]] || fail "жёсткая ссылка на $p из /tmp: $out"
done
[[ $(get "/exists?path=/tmp/hard") == no ]] || fail "жёсткая ссылка /tmp/hard осталась"
out=$(get "/link?from=/tmp/ok.txt&to=/tmp/ok2.txt") && [[ $out == ok ]] || fail "жёсткая ссылка внутри /tmp: $out"
out=$(get "/symlink?from=/etc&to=/tmp/out") && [[ $out == ok ]] || fail "символьная ссылка в /tmp: $out"
out=$(get "/write?path=/tmp/out/planted&data=x") || true
[[ $out == EACCES ]] || fail "запись через ссылку на /etc: $out"
[[ $(get "/exists?path=/etc/planted") == no ]] || fail "отказ оставил файл /etc/planted"
echo "ok   обходы печати: жёсткая ссылка на файл выпуска и файл через ссылку на каталог — EACCES, следов в дереве нет"

# Гибрид: снятый печатью вызов — ENOSYS, процесс жив (FAILURES П7).
out=$(get /isatty) && [[ $out == false ]] || fail "/isatty после запечатывания: $out"
wait_log "app\[[0-9]*\]: syscall 16 (ioctl) is outside profile bun (sealed): ENOSYS" 10 || fail "нет строки об ENOSYS: $(grep -a 'app\[' "$log" | tail -3)"
out=$(get /count) || fail "после ENOSYS процесс не отвечает: $out"
[[ $(grep -ac "listening: sealed" "$log") == 1 ]] || fail "после ENOSYS процесс перезапускался"
out=$(get /chdir) && [[ $out == ok ]] || fail "chdir из seal_keep: $out"
grep -q "app: sealed after start; removed calls: ENOSYS.*seal_keep: chdir" <<<"$(console seal)" || fail "seal: $(console seal)"
echo "ok   гибрид: ioctl после печати — ENOSYS, процесс жив; chdir из seal_keep работает"

out=$(console seal app drop chdir) || fail "seal app drop chdir: $out"
out=$(get /chdir) || true
[[ $out == ENOSYS ]] || fail "chdir после seal drop: $out"
out=$(console seal app drop ioctl) && fail "seal drop вне seal_keep принят: $out"
out=$(console seal strict app) || fail "seal strict: $out"
get /isatty >/dev/null || true
wait_log "app\[[0-9]*\]: syscall 16 (ioctl) is outside profile bun (sealed): killed" 30 || fail "seal strict: ioctl не завершил процесс: $(grep -a 'app\[' "$log" | tail -3)"
wait_log "listening: sealed" 120 2 || fail "после seal strict не перезапущена"
answers
grep -q "end the process (seal strict).*dropped from the console: chdir" <<<"$(console seal)" || fail "seal после перезапуска: $(console seal)"
console seal reset >/dev/null
out=$(get /isatty) && [[ $out == false ]] || fail "после seal reset: $out"
out=$(get /chdir) && [[ $out == ok ]] || fail "chdir после seal reset: $out"
echo "ok   seal app drop chdir — снова ENOSYS, seal strict app — ioctl завершает процесс, seal reset — как в манифесте"

get /nice >/dev/null || true
wait_log "app\[[0-9]*\]: syscall 141 (setpriority) is outside profile bun (sealed): killed" 30 || fail "вызов вне профиля не завершил процесс: $(grep -a 'app\[' "$log" | tail -3)"
wait_log "listening: sealed" 120 3 || fail "после setpriority не перезапущена"
answers
echo "ok   вызов вне профиля bun (setpriority) вне пробы выпуска — процесс завершён"

get "/listen?port=3001" >/dev/null || true
wait_log "app\[[0-9]*\]: syscall 50 (listen) is outside profile bun (sealed): killed" 30 || fail "listen после старта не завершил процесс: $(grep -a 'app\[' "$log" | tail -3)"
wait_log "listening: sealed" 120 4 || fail "после перезапуска не запечатана"
out=$(get /count) || fail "/count после перезапуска: $out"
grep -q "3" <<<"$out" || fail "данные тома после перезапуска: $out"
echo "ok   listen после старта — процесс завершён (sealed), надзор перезапустил его, снова запечатан, данные тома на месте"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   seal: user_seal_denied $(metric user_seal_denied), user_syscall_denied $(metric user_syscall_denied)"
