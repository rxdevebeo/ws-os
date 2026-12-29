#!/usr/bin/env bash
# Ключи входа SSH во время работы (kernel/src/keys.rs) в QEMU:
#   - последний ключ не удалить;
#   - key add: вход новым ключом без нового образа;
#   - key del: вход отозванным ключом закрыт, открытый сеанс с ним
#     обрывается в течение секунды;
#   - изменения на томе: после перезагрузки отзыв ключа образа действует;
#   - новый образ с новой меткой rules_reset отбрасывает изменения;
#   - каждое изменение и вход (с отпечатком ключа) — в защищённом журнале;
#   - права (can=), адреса (from=) и срок (expires=): отказ по каждому и при
#     неверных часах; конец срока и смена прав обрывают открытый сеанс; за
#     неделю до конца срока — предупреждение в логе;
#   - сеанс не длиннее предела;
#   - два сеанса одновременно: у каждой команды в журнале — ключ и номер
#     своего сеанса.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
keys=out/test-keys-ssh
secrets=out/test-keys-secrets
data=out/test-keys-data.img
rm -rf "$keys" "$secrets" "$data"
mkdir -p "$keys" "$secrets/audit" "$secrets/vault"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C owner -f "$keys/client"
ssh-keygen -q -t ed25519 -N "" -C second@laptop -f "$keys/second"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"
# Ключ файлов тома: новый ключ журнала хранится на томе только зашифрованным.
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/vault/key"
truncate -s 160M "$data"
ssh-keygen -q -t ed25519 -N "" -C ci -f "$keys/ci"
fp_ci=$(ssh-keygen -lf "$keys/ci.pub" | awk '{print $2}')
fp_client=$(ssh-keygen -lf "$keys/client.pub" | awk '{print $2}')
fp_second=$(ssh-keygen -lf "$keys/second.pub" | awk '{print $2}')

source tools/qemu-server.sh
export SECRETS=$secrets MANIFEST=manifests/keys.toml TIMEOUT=120 DATA_DISK=$data
trap 'rm -rf "$keys" "$secrets"; kill ${follower:-} 2>/dev/null || true; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
follower=
# as КЛЮЧ команда… — команда консоли со входом ключом КЛЮЧ.
as() {
    local key=$1
    shift
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
reboot_with() {
    log_settled
    kill $qemu
    wait $qemu 2>/dev/null || true
    cp "$log" "$log.boot$1"
    start_server keys
}

start_server keys
out=$(as client keys) || fail "keys: $out"
grep -q "^$fp_client  (image)  (this session)$" <<<"$out" || fail "отпечаток ключа образа не как у ssh-keygen: $out"
out=$(as client key del "$fp_client") && fail "удалён последний ключ: $out"
grep -q "the last admin key" <<<"$out" || fail "нет отказа на последний ключ: $out"
as second version >/dev/null 2>&1 && fail "вход ключом не из списка"
echo "ok   последний ключ не удалить; ключ не из списка не пускается"

out=$(as client key add "$(cat "$keys/second.pub")") || fail "key add: $out"
grep -q "saved on the data volume" <<<"$out" || fail "изменение не сохранено на томе: $out"
out=$(as second keys) || fail "вход новым ключом не удался"
grep -q "^$fp_second  second@laptop  (this session)$" <<<"$out" || fail "keys: $out"
echo "ok   key add: вход новым ключом без нового образа"

# Два открытых сеанса разных ключей вперемежку: чья команда — видно по
# отпечатку, из какого сеанса — по номеру его входа.
shell() { # shell КЛЮЧ ТАКТ — оболочка: uptime и version с ответами через такт
    { for word in uptime version uptime; do sleep 2; sleep "$2"; echo "$word"; done; sleep 4; echo exit; } |
        timeout 90 ssh -T -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$1" wsos@127.0.0.1 >/dev/null
}
mark=$(wc -l <"$log")
shell client 0 &
one=$!
shell second 1 &
two=$!
wait $one && wait $two || fail "две оболочки одновременно"
as client tls reset nosuch >/dev/null && fail "tls reset nosuch принят"
wait_log "ssh-command session=[0-9]* $fp_client tls reset nosuch" 30 || fail "команды нет в журнале"
tail -n +"$((mark + 1))" "$log" | python3 -I -c '
import re, sys
login, commands = {}, {}
for line in sys.stdin:
    if m := re.search(r" ssh-login \S+ (\S+) session=(\d+)", line):
        login[m[2]] = m[1]
    m = re.search(r" ssh-command session=(\d+) (\S+) (.*?)(?: [0-9a-f]{64})?\s*$", line)
    # Вход до отметки: последняя команда прошлого сеанса дошла до файла позже.
    if m and m[1] in login:
        assert login[m[1]] == m[2], f"сеанс {m[1]} вошёл ключом {login[m[1]]}: {line}"
        commands.setdefault((m[2], m[1]), []).append(m[3].split()[0])
for key in sys.argv[1:]:
    runs = [c for (k, _), c in commands.items() if k == key]
    assert ["uptime", "version", "uptime"] in runs, f"{key}: {commands}"
' "$fp_client" "$fp_second" || fail "команды двух сеансов в журнале"
echo "ok   два сеанса разных ключей одновременно: у каждой команды в журнале — ключ и номер сеанса"

# Открытый сеанс ключом образа, затем его отзыв другим ключом.
as client log -f >/dev/null 2>&1 &
follower=$!
wait_log "ssh: login from 10.0.2.2 with $fp_client" 10 || fail "нет записи о входе"
sleep 1
kill -0 $follower 2>/dev/null || fail "сеанс log -f закончился сам"
out=$(as second key del "$fp_client") || fail "key del: $out"
grep -q "sessions with this key are closed" <<<"$out" || fail "key del: $out"
for ((i = 0; i < 5; i++)); do
    kill -0 $follower 2>/dev/null || break
    sleep 1
done
kill -0 $follower 2>/dev/null && fail "открытый сеанс отозванного ключа не оборван"
follower=
wait_log "ssh: session closed: this key is no longer authorized" 10 || fail "нет записи об обрыве сеанса"
as client version >/dev/null 2>&1 && fail "вход отозванным ключом"
echo "ok   key del: открытый сеанс отозванного ключа оборван, вход им закрыт"

reboot_with 1
wait_log "keys: 2 changes over the image keys from the volume, 0 skipped" 5 || fail "изменения не прочитаны с тома: $(grep -a 'keys:' "$log" | head -3)"
as client version >/dev/null 2>&1 && fail "после перезагрузки вошёл отозванный ключ образа"
out=$(as second keys) || fail "после перезагрузки новый ключ не пускается"
grep -q "^  del $fp_client  (image)$" <<<"$out" || fail "keys: $out"
echo "ok   после перезагрузки отзыв ключа образа действует (с тома)"
wait_log "audit: [0-9]* [0-9]* [0-9]* ssh-login 10.0.2.2 $fp_second" 30 || fail "нет записи входа в журнале"
cp "$log" "$log.boot2"

# Ключ потерян или украден, и злоумышленник поменял ключи: новый образ с
# новой меткой rules_reset — снова только ключи образа.
reset_manifest=out/test-keys-reset.toml
{ echo 'rules_reset = "after-incident-1"'; cat manifests/keys.toml; } >"$reset_manifest"
export MANIFEST=$reset_manifest
kill $qemu
wait $qemu 2>/dev/null || true
start_server keys
wait_log "keys: 0 changes over the image keys from the volume, 2 skipped" 5 || fail "изменения не сброшены: $(grep -a 'keys' "$log" | head -3)"
as client version >/dev/null || fail "после сброса ключ образа не пускается"
as second version >/dev/null 2>&1 && fail "после сброса пускается ключ, добавленный с консоли"
wait_log "audit: [0-9]* [0-9]* [0-9]* keys 2 changes dropped: rules_reset of the manifest is new" 30 || fail "нет записи о сбросе в журнале"
echo "ok   новый образ с новой меткой rules_reset отбросил изменения ключей"

for log_file in "$log.boot1" "$log.boot2" "$log"; do
    python3 -I tools/audit-verify.py "$audit_key" "$log_file" >/dev/null || fail "цепочка журнала $log_file"
done
grep -aq "audit: [0-9]* [0-9]* [0-9]* keys key add $fp_second second@laptop" "$log.boot1" || fail "нет записи key add в журнале"
grep -aq "audit: [0-9]* [0-9]* [0-9]* keys key del $fp_client (image)" "$log.boot1" || fail "нет записи key del в журнале"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log" "$log.boot1" "$log.boot2" || fail "ошибка в логе ядра"
echo "ok   keys: изменения и входы — в защищённом журнале, цепочка цела"

# Смена ключа журнала с консоли (audit rekey): старая цепочка замыкается
# записью с идентификатором нового ключа, новый — на томе, после
# перезагрузки действует он.
new_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
out=$(timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 audit rekey <<<"$new_key") ||
    fail "audit rekey: $out"
grep -q "saved on the data volume (encrypted)" <<<"$out" || fail "audit rekey: $out"
id=$(sed -n 's/^journal key \([0-9a-f]*\)$/\1/p' <<<"$out")
wait_log "audit: [0-9]* [0-9]* 0 audit-key key $id " 30 || fail "нет записи новым ключом"
log_has "audit: [0-9]* [0-9]* [0-9]* audit-rekey next key $id " || fail "нет записи audit-rekey"
python3 -I tools/audit-verify.py "$audit_key,$new_key" "$log" >"$log.audit" || fail "цепочка со сменой ключа: $(cat "$log.audit")"
grep -q "смен ключа 1" "$log.audit" || fail "проверка не увидела смену ключа: $(cat "$log.audit")"
python3 -I tools/audit-verify.py "$audit_key" "$log" >/dev/null && fail "после смены ключа цепочка сошлась со старым"
cp "$log" "$log.boot3"
kill $qemu
wait $qemu 2>/dev/null || true
# Начальный ключ переподписывает весь журнал: на диске его нет открытым текстом.
grep -aq "$new_key" "$data" && fail "ключ журнала лежит на томе открытым текстом"
start_server keys
wait_log "audit: key $id from the volume" 5 || fail "после перезагрузки ключ журнала не с тома: $(grep -a 'audit:' "$log" | head -2)"
wait_log "audit: [0-9]* [0-9]* [0-9]* boot " 10 || fail "нет записи boot"
python3 -I tools/audit-verify.py "$new_key" "$log" >/dev/null || fail "после перезагрузки цепочка не сходится с новым ключом"
python3 -I tools/audit-verify.py "$audit_key" "$log" >/dev/null && fail "после перезагрузки сошёлся старый ключ"
echo "ok   audit rekey: цепочка замкнута на новый ключ ($id), проверка с двумя ключами, после перезагрузки — ключ с тома"

# Права, срок и адреса. Время — только по RTC: серверов времени нет, иначе
# часы поправились бы сами.
limits=out/test-keys-limits.toml
{ echo 'ntp = []'; cat "$reset_manifest"; } >"$limits"
export MANIFEST=$limits
boot_at() { # boot_at ВРЕМЯ_RTC — перезагрузка с такими часами
    kill $qemu
    wait $qemu 2>/dev/null || true
    RTC=$1 start_server keys
}
rtc() { date -u -d "${1:-now}" +%Y-%m-%dT%H:%M:%S; }
ci_pub=$(cat "$keys/ci.pub")
limit() { as client key add "$* $ci_pub"; }
refused() { # refused ЧТО ПРИЧИНА — вход ключом ci не пускает, причина в логе
    local lines
    lines=$(wc -l <"$log")
    sleep 11 # строка об отказе — не чаще раза в 10 с
    as ci version >/dev/null 2>&1 && fail "$1: ключ пущен"
    # Лог пишется вслед за отказом: строке дать дойти до порта.
    for _ in {1..20}; do
        grep -q "login refused with $fp_ci: $2" <(tail -n +"$((lines + 1))" "$log") && return 0
        sleep 0.5
    done
    fail "$1: нет причины в логе"
}
boot_at "$(rtc)"
for options in "role=deploy" "can=log" "can=keys expires=1d" "expires=1d can=nosuch" "role=agent expires=2020-01-01"; do
    out=$(limit "$options") && fail "принят ключ: $options"
done
out=$(limit "can=status,release expires=30d from=10.0.2.0/24") || fail "key add: $out"
grep -q "^key add can=status,release expires=.*Z from=10.0.2.0/24 $fp_ci ci$" <<<"$out" || fail "key add: $out"
out=$(as client keys)
grep -q "^$fp_ci  ci  \[can=status,release\]  until 20.*Z ([23][09]d left)  from 10.0.2.0/24$" <<<"$out" || fail "keys: $out"
as ci status >/dev/null || fail "can=status: status"
as ci release >/dev/null || fail "can=release: release"
for command in "log 5" keys "key add $ci_pub" "secret set a b" "volume export" "env set a A=1" "reboot now"; do
    out=$(as ci "$command" 2>&1) && fail "can=status,release: разрешено $command"
    grep -q "no right to this command (can=status,release)" <<<"$out" || fail "$command: $out"
done
wait_log "ssh-denied session=[0-9]* $fp_ci log 5" 30 || fail "отказа нет в журнале"
as ci commands --json | python3 -I tools/console-schema.py commands || fail "commands --json"
as client keys --json | python3 -I tools/console-schema.py keys || fail "keys --json"
grep -q "secret\|log" <<<"$(as ci commands)" && fail "commands показывает чужие команды"
echo "ok   can=status,release: свои команды — да, остальные — отказ с кодом и записью в журнале"

limit "can=log expires=30d from=203.0.113.7" >/dev/null || fail "key add from="
refused "чужой адрес" "this key is not accepted from this address"
echo "ok   from=: с другого адреса вход закрыт, причина — в логе"

# Открытый сеанс: смена прав и конец срока его обрывают.
cut_by() { # cut_by ПРИЧИНА СЕКУНД — сеанс log -f оборван
    for ((i = 0; i < $2; i++)); do
        kill -0 $follower 2>/dev/null || break
        sleep 1
    done
    kill -0 $follower 2>/dev/null && fail "сеанс не оборван: $1"
    follower=
    wait_log "ssh: session closed: $1" 10 || fail "нет записи: $1"
}
follow() {
    local before
    before=$(grep -ac "ssh: login from 10.0.2.2 with $fp_ci" "$log" || true)
    as ci log -f >/dev/null 2>&1 &
    follower=$!
    for ((i = 0; i < 20; i++)); do
        (($(grep -ac "ssh: login from 10.0.2.2 with $fp_ci" "$log") > before)) && break
        sleep 1
    done
    sleep 2
    kill -0 $follower 2>/dev/null || fail "сеанс log -f закончился сам"
}
out=$(limit "can=log expires=never") || fail "key add: $out"
grep -q "^note: log reads requests of visitors" <<<"$out" || fail "нет пометки об опасной группе: $out"
follow
limit "can=status expires=never" >/dev/null || fail "смена прав"
cut_by "the rights of its key have changed" 5
# То же в первую секунду сеанса, до первой сверки прав: вторая команда ждёт
# входа внутри открытого сеанса администратора.
limit "can=log expires=never" >/dev/null || fail "key add"
mkfifo "$keys/fifo"
timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" wsos@127.0.0.1 \
    <"$keys/fifo" >"$keys/shell.txt" 2>&1 &
shell=$!
exec 7>"$keys/fifo"
echo version >&7
for _ in {1..100}; do [[ -s $keys/shell.txt ]] && break; sleep 0.2; done
[[ -s $keys/shell.txt ]] || fail "сеанс администратора не открылся"
before=$(grep -ac "ssh: login from 10.0.2.2 with $fp_ci" "$log" || true)
as ci log -f >/dev/null 2>&1 &
follower=$!
for _ in {1..1000}; do
    (($(grep -ac "ssh: login from 10.0.2.2 with $fp_ci" "$log") > before)) && break
    sleep 0.02
done
echo "key add can=status expires=never $ci_pub" >&7
for _ in {1..20}; do kill -0 $follower 2>/dev/null || break; sleep 0.5; done
kill -0 $follower 2>/dev/null && fail "права сменились в первую секунду сеанса, а он не оборван: $(cat "$keys/shell.txt")"
follower=
exec 7>&-
wait $shell 2>/dev/null || true
as ci status >/dev/null || fail "права в первую секунду сеанса не сменились: $(cat "$keys/shell.txt")"
limit "can=log expires=25s" >/dev/null || fail "key add expires=25s"
follow
cut_by "this key has expired" 40
refused "истёкший ключ" "this key has expired"
echo "ok   смена прав и конец срока обрывают открытый сеанс; истёкший ключ не пускается"

# Последнего постоянного администратора не ограничить.
out=$(as client key add "expires=30d $(cat "$keys/client.pub")") && fail "последнему администратору назначен срок"
grep -q "the last admin key without a term" <<<"$out" || fail "key add: $out"

# Часы ушли в прошлое: срок не проверить — ключ не пускается, а постоянный
# администратор входит.
limit "role=agent" >/dev/null || fail "key add role=agent"
as ci status >/dev/null || fail "role=agent: status"
as ci release confirm >/dev/null && fail "role=agent подтвердил выпуск"
as ci log 5 >/dev/null && fail "role=agent прочитал лог"
boot_at 2020-01-01T00:00:00
refused "неверные часы" "this key has a term, and the clock of the machine is not set"
out=$(as client keys) || fail "администратор не вошёл при неверных часах"
grep -q "^the clock is not set" <<<"$out" || fail "keys: $out"
out=$(limit "role=agent") && fail "срок отсчитан от неверных часов"
grep -q "the clock of the machine is not set" <<<"$out" || fail "key add: $out"
echo "ok   неверные часы: ключ со сроком не пускается, постоянный администратор входит"

boot_at "$(rtc)"
limit "role=deploy expires=5d" >/dev/null || fail "key add expires=5d"
wait_log "WARNING: key $fp_ci ci expires .*, 4d left" 70 || fail "нет предупреждения о сроке"
boot_at "$(rtc '+6 days')"
wait_log "WARNING: key $fp_ci ci expired .*: no longer accepted" 70 || fail "нет записи о конце срока"
refused "срок вышел, пока машина работала" "this key has expired"
echo "ok   за неделю до конца срока — предупреждение; role=agent — сутки по умолчанию"

export WSOS_SSH_SESSION_MAX_S=15
boot_at "$(rtc)"
as client log -f >/dev/null 2>&1 &
follower=$!
sleep 8
kill -0 $follower 2>/dev/null || fail "сеанс оборван раньше предела"
cut_by "it has lasted too long" 25
echo "ok   сеанс не длиннее предела"
