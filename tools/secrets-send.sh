#!/usr/bin/env bash
# Передаёт секреты машине, ключ которой запечатан в TPM:
# в образе с SEAL=1 их нет, после первой загрузки она их ждёт.
#
#   tools/secrets-send.sh HOST [КАТАЛОГ]
#
# КАТАЛОГ (WSOS_SECRETS_DIR, по умолчанию ~/.config/wsos/secrets) — тот же, что
# у tools/deploy-image.sh:
#   program/ПРОГРАММА/ИМЯ        secret set ПРОГРАММА ИМЯ
#   tls/cert.pem, tls/key.pem    tls set
#   tls/СЕРВЕР/cert.pem, key.pem tls set СЕРВЕР
#   audit/key                    audit rekey
# vault/key и ключ хоста не передаются: у машины свои. Повторный запуск задаёт
# всё заново и начинает новую эпоху журнала. ONLY=program,tls,audit — не всё.
#
# HOST_FINGERPRINT=SHA256:… — отпечаток ключа хоста, который машина сделала при
# первой загрузке: он в логе последовательной консоли, строка «host key
# ed25519». Сверка обязательна: по этому соединению уходят секреты. Ключ
# закрепляется в WSOS_KNOWN_HOSTS (~/.config/wsos/ssh/known_hosts), дальше
# отпечаток не нужен, а заданный сверяется с закреплённым. WSOS_SSH_KEY — ключ входа (роль admin), WSOS_SSH_PORT — порт.
set -euo pipefail

host=${1:-}
dir=${2:-${WSOS_SECRETS_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/secrets}}
[[ -n $host ]] || { sed -n '1d;/^#/!q;p' "$0"; exit 2; }
[[ $host =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || { echo "адрес: имя или IP" >&2; exit 2; }
[[ -d $dir ]] || { echo "нет каталога $dir" >&2; exit 2; }
port=${WSOS_SSH_PORT:-22}
[[ $port =~ ^[0-9]+$ ]] || { echo "WSOS_SSH_PORT: число" >&2; exit 2; }
known=${WSOS_KNOWN_HOSTS:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/ssh/known_hosts}
name=$host
((port == 22)) || name="[$host]:$port"

if ! ssh-keygen -F "$name" -f "$known" >/dev/null 2>&1; then
    [[ ${HOST_FINGERPRINT:-} == SHA256:* ]] || {
        echo "ключ хоста $name не закреплён: укажите HOST_FINGERPRINT=SHA256:… из последовательной консоли машины" >&2
        exit 2
    }
    scan=$(mktemp)
    trap 'rm -f "$scan"' EXIT
    ssh-keyscan -T 20 -p "$port" -t ed25519 "$host" >"$scan" 2>/dev/null
    got=$(ssh-keygen -lf "$scan" 2>/dev/null | cut -d' ' -f2)
    [[ -n $got && $got == "$HOST_FINGERPRINT" ]] ||
        { echo "ключ хоста $name: ${got:-нет ответа}, ожидался $HOST_FINGERPRINT — отказ" >&2; exit 1; }
    mkdir -p "$(dirname "$known")"
    cat "$scan" >>"$known"
elif [[ -n ${HOST_FINGERPRINT:-} ]]; then
    # Закреплён мог быть и ключ прежней машины на этом адресе.
    got=$(ssh-keygen -l -F "$name" -f "$known" 2>/dev/null | awk '/ED25519/ { print $3; exit }')
    [[ $got == "$HOST_FINGERPRINT" ]] || {
        echo "ключ хоста $name: закреплён ${got:-другой}, ожидался $HOST_FINGERPRINT — отказ (забыть прежний: ssh-keygen -R '$name' -f '$known')" >&2
        exit 1
    }
fi

console() {
    timeout 120 ssh -F /dev/null -p "$port" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known" \
        -o HostKeyAlgorithms=ssh-ed25519 -o LogLevel=ERROR -o BatchMode=yes \
        ${WSOS_SSH_KEY:+-i "$WSOS_SSH_KEY" -o IdentitiesOnly=yes} "wsos@$host" "$@"
}
want() { [[ ,${ONLY:-program,tls,audit}, == *",$1,"* ]]; }
sent=0
# send ЧТО КОМАНДА… : значение — со стандартного ввода
send() {
    local what=$1 out
    shift
    out=$(console "$@") || { echo "$what: $out" >&2; exit 1; }
    echo "$what: ${out%%$'\n'*}"
    sent=$((sent + 1))
}

if want program && [[ -d $dir/program ]]; then
    while IFS= read -r -d '' file; do
        rel=${file#"$dir"/program/}
        # Имена уходят словами команды консоли.
        [[ $rel =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "program/$rel: не ПРОГРАММА/ИМЯ" >&2; exit 2; }
        send "program/$rel" secret set "${rel%/*}" "${rel#*/}" <"$file"
    done < <(find -L "$dir/program" -type f -print0 | sort -z)
fi
if want tls && [[ -d $dir/tls ]]; then
    while IFS= read -r -d '' cert; do
        at=${cert%/cert.pem}
        server=${at#"$dir"/tls}
        server=${server#/}
        [[ $server =~ ^[A-Za-z0-9_.-]*$ && -f $at/key.pem ]] || { echo "tls/$server: нужны cert.pem и key.pem" >&2; exit 2; }
        send "tls/$server" tls set ${server:+"$server"} < <(cat "$cert"; echo; cat "$at/key.pem")
    done < <(find -L "$dir/tls" -name cert.pem -print0 | sort -z)
fi
if want audit && [[ -f $dir/audit/key ]]; then
    send "audit/key" audit rekey <"$dir/audit/key"
fi
((sent > 0)) || { echo "в $dir нечего передавать" >&2; exit 1; }
if grep -q '"spare_taken":false' <<<"$(console status --json </dev/null)"; then
    echo "запасной ключ не забран: ssh wsos@$host vault spare — сохраните его вне этой машины"
fi
