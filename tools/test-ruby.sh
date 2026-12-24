#!/usr/bin/env bash
# Ruby на WS-OS в QEMU, профиль ruby (manifests/ruby.toml), два
# ядра, Puma под печатью:
#   - самопроверка (tools/ruby/check.rb): расширения, потоки, Ractor,
#     сигналы, SQLite с WAL, YJIT, отказ в запуске программ;
#   - Rails с SQLite на томе (tools/ruby/site.py): задание готовит базы, статья
#     через форму с CSRF и вложением, JSON, стили, 30 страниц в 8 соединений;
#     слова в статье считает Solid Queue в потоках Puma, готовая статья
#     приходит открытой странице по WebSocket (Action Cable);
#   - сброс машины: статья и вложение на месте;
#   - новый выпуск с миграцией: пробная загрузка, мягкая остановка прежнего,
#     страница и столбец новые, данные на месте.
# Вызовов вне профиля быть не должно. Без KVM — минут двадцать.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v unshare >/dev/null || { echo "skip ruby: нет unshare"; exit 0; }
rootfs=$(tools/ruby-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh
work=out/test-ruby
rm -rf "$work"
mkdir -p "$work"/{ssh,secrets/release}
keys=$work/ssh
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$work/secrets/release/ed25519.pub"
secret=$(head -c 64 /dev/urandom | od -An -vtx1 | tr -d ' \n')
for p in prepare web; do
    mkdir -p "$work/secrets/program/$p"
    printf %s "$secret" >"$work/secrets/program/$p/secret_key_base"
done
truncate -s 1G "$work/data.img"
truncate -s 1G "$work/releases.img"
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs")
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=${WSOS_TEST_SLOW:-8}
hold=
if ((slow > 1)); then
    # Миграция и загрузка Rails идут дольше 5 минут, отведённых пробе выпуска.
    hold=--hold
    # Без KVM одна транзакция Solid Queue идёт до 20 с, а ждут её 5 с (timeout).
    cp -al "$layer" "$work/layer" 2>/dev/null || { rm -rf "$work/layer"; cp -a "$layer" "$work/layer"; }
    layer=$work/layer
    sed 's/timeout: 5000/timeout: 120000/' "$layer/app/config/database.yml" >"$work/database.yml"
    mv "$work/database.yml" "$layer/app/config/database.yml"
    grep -q "timeout: 120000" "$layer/app/config/database.yml"
fi

# Второй выпуск: столбец в базе и другая страница. Файлы слоя — жёсткие
# ссылки на rootfs, поэтому меняются только свои копии.
next=$work/app
cp -a "$layer/app" "$next"
# Номер — следующий за последним: даты из будущего Rails не принимает.
last=$(ls "$next/db/migrate" | sort | tail -1)
cat >"$next/db/migrate/$((${last%%_*} + 1))_add_note_to_posts.rb" <<'R'
class AddNoteToPosts < ActiveRecord::Migration[8.1]
  def change = add_column(:posts, :note, :string, default: "added by release 2")
end
R
echo '<p id="release">release 2: <%= @posts.map(&:note).uniq.join %></p>' >>"$next/app/views/posts/index.html.erb"

# Без KVM первая страница Rails идёт десятки секунд: срок ответа (504) и
# перезапуск по health там сработали бы не по существу. Остановка Puma с
# очередью задач — до 10 с.
manifest=$work/ruby.toml
if ((slow > 1)); then
    { echo "gateway_deadline_ms = 0"; sed '/^health = /d; s/^\[program\.web\]$/&\nstop_timeout_s = 60/' manifests/ruby.toml; } >"$manifest"
else
    cp manifests/ruby.toml "$manifest"
fi
export ROOTFS=$layer BASE=$base SECRETS=$work/secrets MANIFEST=$manifest WSOS_SSH_DIR=$keys \
    MEMORY=${MEMORY:-4G} SMP=${SMP:-2} CPU=max TIMEOUT=$((150 * slow)) APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img WSOS_RESTART=1
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-6}"; }
console() {
    timeout 300 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() { # wait_log ОБРАЗЕЦ СЕКУНД_С_KVM
    for ((i = 0; i < $2 * slow; i++)); do
        ! grep -aq "$1" "$log" || return 0
        kill -0 "$qemu" 2>/dev/null || return 1
        sleep 1
    done
    return 1
}
site() { python3 -I tools/ruby/site.py "$app" "$@" || fail "$1: $(said 'web\[' 12)"; }
clean_log() {
    ! tr -d '\r' <"$log" | grep -a "outside profile\|logged only\|unsupported syscall\|EXCEPTION\|panic\|killed by\|event loop busy\|Errno::\|SQLite3::" |
        head -5 | grep . || fail "в логе: вызов вне профиля, падение программы или ошибка"
    [[ $(metric user_syscall_denied) == 0 ]] || fail "user_syscall_denied = $(metric user_syscall_denied)"
}
boot() { # boot [готовый образ]
    local start=$SECONDS
    start_server ruby "$@"
    wait_log "job prepare: exited with code" 60 || fail "db:prepare не завершилось: $(said 'prepare\[' 8)"
    grep -aq "job prepare: exited with code 0" "$log" || fail "db:prepare: $(said 'prepare\[' 12)"
    wait_log "web\[[0-9]*\]: listening: sealed" 60 || fail "web не слушает: $(said 'web\[' 12)"
    curl -sf -o /dev/null --max-time $((20 * slow)) "$app/up" || fail "/up: $(said 'web\[' 12)"
    took=$((SECONDS - start))
    # Без KVM первая страница идёт 45 с и под чужой нагрузкой не укладывается
    # в 60 с входной точки (proxy_read_timeout): прогрев с повторами.
    ((slow == 1)) || curl -sf -o /dev/null --retry 5 --retry-delay 5 --max-time 160 "$app/posts" ||
        fail "/posts: $(said 'web\[' 12)"
}

boot
wait_log "check: exited with code\|check\[[0-9]*\]: exited with code\|check\[[0-9]*\]: OK" 60 || fail "check.rb: $(said 'check\[' 8)"
checks=$(tr -d '\r' <"$log" | grep -ac "check\[[0-9]*\]: ok ")
((checks == 21)) && grep -aq "check\[[0-9]*\]: yjit true" "$log" && grep -aq "check\[[0-9]*\]: OK" "$log" ||
    fail "check.rb: $checks проверок из 21: $(said 'check\[' 8)"
echo "ok   check.rb: $checks проверок, YJIT работает"

id=$(site new "Привет")
echo "ok   Rails: CSRF, вложение 1 МиБ, JSON, очередь в потоках Puma, живая страница по WebSocket"
echo "ok   Rails: $(site load 30)"
grep -a "compile-cache" "$log" | grep -aq "refused" && fail "Bootsnap пишет в файлы выпуска: $(said compile-cache 1)"
clean_log
echo "ok   Puma под печатью, вызовов вне профиля нет, тихих ENOSYS $(metric user_syscall_quiet); память программ $(($(metric user_pages) / 256)) МиБ, до первого ответа $took с"

kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
cp "$log" "$log.boot1"
boot out/test-ruby.img
site show "$id" "Привет"
clean_log
echo "ok   сброс машины: статья и вложение на месте"

out=$(WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$MANIFEST" --base "$base" --app "$next" --no-reboot $hold 2>&1) || fail "deploy: $out"
console reboot >/dev/null || true
for ((i = 0; i < 60 * slow; i++)); do kill -0 "$qemu" 2>/dev/null || break; sleep 1; done
# Puma доделывает начатое и повторяет себе SIGTERM: код 143, а не 137 (SIGKILL).
grep -aq "web\[[0-9]*\]: - Gracefully stopping" "$log" && grep -aq "web: stopped with code 143" "$log" ||
    fail "Puma не остановилась по SIGTERM: $(said 'web' 6)"
cp "$log" "$log.boot2"
# С KVM выкладка не должна задерживать транзакции дольше 5 с (timeout в
# database.yml); без KVM ожидание базы только печатается.
busy=$(grep -ac "Error.*SQLite3::BusyException" "$log" || true)
((busy == 0 || slow > 1)) || fail "во время выкладки $busy раз «database is locked»: $(said 'SQLite3::BusyException' 4)"
((busy == 0)) || echo "note во время выкладки $busy раз «database is locked» (без KVM)"
boot out/test-ruby.img
grep -aq "trial boot 1 of 2" "$log" || fail "новый выпуск не загружен: $(said 'release:' 4)"
grep -q "release 2: added by release 2" <<<"$(curl -s --max-time $((20 * slow)) "$app/")" || fail "страница нового выпуска: $(said 'web\[' 8)"
site show "$id" "Привет"
second=$(site new "Второй выпуск")
[[ $second == $((id + 1)) ]] || fail "номер новой статьи $second"
clean_log
# За 5 минут работы выпуск подтверждается сам: без KVM сценарий столько и идёт.
console release confirm >/dev/null || grep -aq "release .* confirmed: it is in effect" "$log" || fail "release confirm"
echo "ok   новый выпуск: Puma остановлена мягко, миграция применена, прежняя статья на месте, новая создана"
qmp quit >/dev/null || true
wait "$qemu" 2>/dev/null || true
