#!/usr/bin/env bash
# Тесты в QEMU с KVM на выделенном сервере Cherry Servers (голое железо,
# почасовая оплата): там, где своего /dev/kvm нет (VirtualBox без вложенной
# виртуализации, Hetzner Cloud).
#
#   tools/cherry-kvm.sh up              создать сервер, поставить QEMU и Rust
#   tools/cherry-kvm.sh test НАБОР...   перенести дерево и прогнать наборы
#                                       (test-swap test-slots ...); логи — в out/cherry/
#   tools/cherry-kvm.sh down            удалить сервер (оплата останавливается)
#   tools/cherry-kvm.sh status          сервер из out/cherry/server и его состояние
#
# Токен — CHERRY_AUTH_TOKEN в окружении или в .env (не выводится). Ключ SSH —
# SSH_KEY (по умолчанию ~/.ssh/wsos_cherry), его открытая часть должна быть
# добавлена в Cherry Servers. Проект — CHERRY_PROJECT, план — CHERRY_PLAN
# (e3-1240v3: Xeon E3-1240 v3 с AVX2 — Bun в госте его требует), регион —
# CHERRY_REGION, образ — CHERRY_IMAGE.
#
# На сервер уходят дерево (без target и out) и кэш Bun и библиотек Alpine
# (~/.cache/wsos/bun*, dl-musl). Ключи ~/.config/wsos (секреты образов) не
# уходят: тесты делают свои. Сервер платный: создавать с согласия владельца,
# удалять сразу.
set -euo pipefail
cd "$(dirname "$0")/.."

cmd=${1:-}
[[ -n $cmd ]] || { sed -n '1d;/^#/!q;p' "$0"; exit 2; }
shift
SSH_KEY=${SSH_KEY:-$HOME/.ssh/wsos_cherry}
CHERRY_PROJECT=${CHERRY_PROJECT:-299898}
CHERRY_PLAN=${CHERRY_PLAN:-e3-1240v3}
CHERRY_REGION=${CHERRY_REGION:-LT-Siauliai}
CHERRY_IMAGE=${CHERRY_IMAGE:-ubuntu_24_04_64bit}
state=out/cherry/server
mkdir -p out/cherry
# Ключ хоста закрепляется при первом входе в новый сервер (свой файл на
# сервер, `up` его заводит заново), дальше — строгая проверка: исходники и
# кэши не уйдут подменённому хосту (аудит 2026-12-17, P2-H8).
known=out/cherry/known_hosts
ssh_opts=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known"
    -o HashKnownHosts=no -o LogLevel=ERROR -o ServerAliveInterval=30)

# capi МЕТОД ПУТЬ [JSON] — запрос к API Cherry Servers; токен не выводится.
capi() {
    # .env не исполняется: из него берётся только значение CHERRY_AUTH_TOKEN.
    [[ -n ${CHERRY_AUTH_TOKEN:-} || ! -f .env ]] || CHERRY_AUTH_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?CHERRY_AUTH_TOKEN=["'\'']\?\([A-Za-z0-9._~+/=-]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
    [[ -n ${CHERRY_AUTH_TOKEN:-} ]] || { echo "нет CHERRY_AUTH_TOKEN (окружение или .env)" >&2; exit 1; }
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$CHERRY_AUTH_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.cherryservers.com/v1$2"
}

# Поле JSON со stdin: json 'выражение над d' [АРГУМЕНТ...]; значения — через
# sys.argv, не подстановкой в код.
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)" "${@:2}"; }

server_id() { [[ -f $state ]] && cut -d' ' -f1 "$state"; }
server_ip() { [[ -f $state ]] && cut -d' ' -f2 "$state"; }
rsh() { ssh "${ssh_opts[@]}" "root@$(server_ip)" "$@"; }

case $cmd in
up)
    if [[ -f $state ]]; then
        echo "сервер уже есть: $(cat "$state") (tools/cherry-kvm.sh down — удалить)" >&2
        exit 1
    fi
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY.pub" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(capi GET /ssh-keys | json "next(k['id'] for k in d if k['fingerprint'] == sys.argv[1])" "$fp") ||
        { echo "ключ $SSH_KEY ($fp) не добавлен в Cherry Servers" >&2; exit 1; }
    body=$(printf '{"plan":"%s","region":"%s","image":"%s","hostname":"wsos-kvm","ssh_keys":[%s]}' \
        "$CHERRY_PLAN" "$CHERRY_REGION" "$CHERRY_IMAGE" "$key")
    id=$(capi POST "/projects/$CHERRY_PROJECT/servers" "$body" | json "d['id']")
    echo "$id -" >"$state"
    rm -f "$known"
    echo "сервер $id ($CHERRY_PLAN, $CHERRY_REGION): ставится..."
    ip=
    for _ in $(seq 120); do
        info=$(capi GET "/servers/$id")
        status=$(json "d.get('status')" <<<"$info")
        ip=$(json "next((a['address'] for a in d.get('ip_addresses', []) if a.get('type') == 'primary-ip' and a.get('address_family') == 4), '')" <<<"$info")
        [[ $status == deployed && -n $ip ]] && break
        sleep 15
    done
    [[ $status == deployed && -n $ip ]] || { echo "сервер $id не готов за 30 минут (состояние $status)" >&2; exit 1; }
    echo "$id $ip" >"$state"
    for _ in $(seq 60); do
        # Подключение во время установки ОС может повиснуть навсегда.
        timeout 20 ssh "${ssh_opts[@]}" -o ConnectTimeout=10 "root@$ip" true 2>/dev/null && break
        sleep 5
    done
    rsh 'set -e
        test -e /dev/kvm || { echo "нет /dev/kvm" >&2; exit 1; }
        export DEBIAN_FRONTEND=noninteractive
        apt-get -qq update >/dev/null
        apt-get -qq install -y qemu-system-x86 ovmf dosfstools mtools cpio rsync python3 curl build-essential >/dev/null
        command -v rustup >/dev/null && exit 0
        dir=$(mktemp -d) && cd "$dir"
        curl --proto =https --tlsv1.2 -sSfO https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init
        echo "dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13  rustup-init" | sha256sum -c --quiet
        chmod +x rustup-init && ./rustup-init -y --profile minimal --default-toolchain none >/dev/null'
    echo "сервер $id готов: $ip, /dev/kvm есть"
    ;;
test)
    (($# > 0)) || { echo "какие наборы: tools/cherry-kvm.sh test test-swap ..." >&2; exit 2; }
    [[ -f $state ]] || { echo "сервера нет: tools/cherry-kvm.sh up" >&2; exit 1; }
    host=root@$(server_ip)
    # Корпуса фаззеров меняются на ходу и тестам не нужны; код 24 — файл
    # пропал во время копирования (идёт фаззер или сборка).
    rsync -az --delete -e "ssh ${ssh_opts[*]}" --exclude target --exclude /out --exclude /output --exclude /dev-docs --exclude .git --exclude .env \
        --exclude 'fuzz/corpus' --exclude 'fuzz/artifacts' ./ "$host:wsos/" || (($? == 24))
    cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
    rsh 'mkdir -p .cache/wsos'
    for d in bun bun-musl dl-musl; do
        [[ -d $cache/$d ]] && rsync -az -e "ssh ${ssh_opts[*]}" "$cache/$d" "$host:.cache/wsos/"
    done
    # Тулчейн из rust-toolchain.toml (первый раз — несколько минут).
    # Образ контента (out/content.img) — часть наборов ждёт его готовым.
    rsh 'cd wsos && . $HOME/.cargo/env && rustup toolchain install >/dev/null && tools/content.sh >/dev/null'
    rc=0
    for t in "$@"; do
        t=${t#tools/}; t=${t%.sh}
        # Имя идёт в команду на сервере: только имя сценария из tools/.
        [[ $t =~ ^[A-Za-z0-9_-]+$ && -f tools/$t.sh ]] || { echo "нет сценария tools/$t.sh" >&2; rc=1; continue; }
        echo "== $t"
        if rsh "cd wsos && . \$HOME/.cargo/env && tools/$t.sh" >"out/cherry/$t.out" 2>&1; then
            echo "PASS $t"
        else
            echo "FAIL $t: $(grep -a FAIL "out/cherry/$t.out" | tail -2 | tr '\n' ' ')"
            rc=1
        fi
        rsync -az -e "ssh ${ssh_opts[*]}" "$host:wsos/out/$t.log" "out/cherry/" 2>/dev/null || true
    done
    exit $rc
    ;;
down)
    id=$(server_id) || { echo "сервера нет" >&2; exit 0; }
    capi DELETE "/servers/$id" >/dev/null
    rm -f "$state" "$known"
    echo "сервер $id удалён"
    ;;
status)
    id=$(server_id) || { echo "сервера нет"; exit 0; }
    capi GET "/servers/$id" | json "f\"{d['id']} {d.get('status')} {d.get('plan', {}).get('slug')}\""
    echo "адрес: $(server_ip)"
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
