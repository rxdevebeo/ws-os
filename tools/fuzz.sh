#!/usr/bin/env bash
# Фаззинг крейтов, собираемых на хосте (cargo-fuzz, libFuzzer), и системных
# вызовов ядра в QEMU; ночная матрица — цель nightly.
#   tools/fuzz.sh [цель] [секунды]   по умолчанию: areas, 60
# Цели:
#   areas — список областей памяти против модели (vmarea/fuzz);
#   tables — таблицы страниц процесса против модели (vmarea/fuzz);
#   buddy — склейка свободных кадров против модели (vmarea/fuzz);
#   tree  — дерево файлов и разбор cpio, инварианты (tmpfs/fuzz);
#   frame — кадр сигнала: rt_sigreturn с произвольным ucontext (sigframe/fuzz).
#   elf   — загрузчик ELF ядра: заголовки, сегменты, PT_INTERP, AT_PHDR и
#           таблица RELA на испорченных файлах (elf/fuzz).
#   http  — разбор HTTP/1.1 входной точки: chunked, перезапись заголовков (http1/fuzz).
#   proxy — разбор PROXY v1/v2 и TLV от терминатора и балансировщика (http1/fuzz).
#   control — реактивный контур: предел, очередь, доля, автомат (control/fuzz).
#   gateway — автомат соединения входной точки против модели клиента и
#           программы: порядок и байты ответов, тела, повтор, keep-alive,
#           свободные соединения, кэш, живость (gateway/fuzz).
#   manifest — разбор манифеста образа и его инварианты (manifest/fuzz).
#   plan  — разбор плана задачи и его правила (approval/fuzz).
#   store — новое хранилище /data и /db: любые метаданные, чтение, правки и
#           фиксации поверх них (store/fuzz).
#   files — хранилище /files: запись журнала каталога, изменения и повторное
#           монтирование (files/fuzz).
#   tar   — архив загрузки тома (volume import), любыми кусками (tar/fuzz).
#   fat   — образ FAT32: MBR, геометрия, каталоги, цепочки и данные (fat/fuzz).
#   sntp  — ответ сервера времени и подстройка часов по нему (clock/fuzz).
#   log   — записи лога: разбор с тома, экранирование в JSON и logfmt (logrec/fuzz).
#   dhcp6 — клиент DHCPv6 против сервера, который отвечает чем угодно:
#           сроки, адреса, оборванные опции (dhcp6/fuzz).
#   ena   — очереди ENA против устройства, пишущего что угодно в очереди
#           завершений: номера в полёте, длины, ответы админ-команд (ena/fuzz).
#   h2    — HTTP/2 на краю: кадры клиента, перевод в HTTP/1.1 (h2/fuzz).
#   tcp   — стек TCP/IP ядра против второго такого же: потери, повторы,
#           подделка кадров, чужой узел, SYN cookies, IPv4 и IPv6; целостность
#           потока и отсутствие зависших соединений (vendor/smoltcp/fuzz).
#   ssh   — SSH-сервер консоли с анонимного адреса: версия, KEX, вход, каналы
#           (vendor/sunset/fuzz; корпус — python3 vendor/sunset/fuzz/seed.py).
#   ssh-packet — разбор одного пакета SSH любого типа (vendor/sunset/fuzz).
#   respcache — кэш ответов: поиск, запись, инвалидация и уборка против учёта
#           значений, бюджет кадров, `Cache-Control`/`Age` (respcache/fuzz).
#   runq  — очереди потоков: переходы состояний на четырёх ядрах, `check`
#           после каждого шага (runq/fuzz).
#   sshmon — кадры и порядок запросов SSH-процесса консоли (sshmon/fuzz).
#   gve   — дескриптор устройства GVE и завершения очередей (gve/fuzz).
#   hyperv — VMBus (Hyper-V, Azure): сообщения хоста и кольца каналов, в которые
#           хост пишет что угодно (hyperv/fuzz).
#   vault — том секретов: AEAD, файл тома, разбор и сборка записей (vault/fuzz).
#   web   — веб-сервис: путь, имя 8.3, дата, `ETag`, ведро, таблица адресов,
#           очередь петли и гистограмма задержек (web/fuzz).
#   cli   — `wsos dev report` и формат открытого ключа OpenSSH (cli/fuzz).
#   syscalls — системные вызовы из программы в кольце 3 под QEMU: случайные и
#           структурированные аргументы (пути, iovec, msghdr, sockaddr,
#           ioctl, mmap); ядро не должно паниковать (tools/test-sysfuzz.sh,
#           userland/src/bin/sysfuzz.rs).
#   nightly — ночная матрица: все цели выше по очереди, каждая — [секунды]
#           (по умолчанию 600); FUZZ_TARGETS="tree h2 …" — только эти. Лог
#           каждой цели — out/fuzz-nightly/ЦЕЛЬ.log, в конце сводка; код
#           выхода 1, если хоть одна цель нашла падение.
# Корпус — в <крейт>/fuzz/corpus, найденные падения — в <крейт>/fuzz/artifacts.
# Нужен cargo-fuzz: cargo install cargo-fuzz.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
# Тулчейн проекта (nightly: -Zsanitizer), а не stable из rust-toolchain.toml
# vendor/sunset.
RUSTUP_TOOLCHAIN=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
export RUSTUP_TOOLCHAIN
target=${1:-areas}
secs=${2:-60}
all="areas tables buddy tree frame elf http proxy control gateway manifest plan store files tar fat sntp log h2 dhcp6 ena tcp ssh ssh-packet respcache runq sshmon gve hyperv vault web cli syscalls"

if [[ $target == nightly ]]; then
    secs=${2:-600}
    mkdir -p out/fuzz-nightly
    failed=()
    for t in ${FUZZ_TARGETS:-$all}; do
        start=$(date +%s)
        if tools/fuzz.sh "$t" "$secs" >"out/fuzz-nightly/$t.log" 2>&1; then
            echo "ok   fuzz $t: $(($(date +%s) - start)) с"
        else
            failed+=("$t")
            echo "FAIL fuzz $t: $(grep -a -m1 -E 'SUMMARY|panicked|FAIL|Test unit written' "out/fuzz-nightly/$t.log" || tail -1 "out/fuzz-nightly/$t.log"), лог out/fuzz-nightly/$t.log"
        fi
    done
    ((${#failed[@]} == 0)) || { echo "fuzz nightly: падения в ${failed[*]}"; exit 1; }
    echo "fuzz nightly: все цели без падений"
    exit 0
fi
if [[ $target == syscalls ]]; then
    DURATION=$secs exec tools/test-sysfuzz.sh
fi

case $target in
    areas|tables|buddy) dir=vmarea ;;
    tree) dir=tmpfs ;;
    frame) dir=sigframe ;;
    elf) dir=elf ;;
    http|proxy) dir=http1 ;;
    control) dir=control ;;
    gateway) dir=gateway ;;
    manifest) dir=manifest ;;
    plan) dir=approval ;;
    store) dir=store ;;
    files) dir=files ;;
    tar) dir=tar ;;
    fat) dir=fat ;;
    sntp) dir=clock ;;
    log) dir=logrec ;;
    h2) dir=h2 ;;
    dhcp6) dir=dhcp6 ;;
    ena) dir=ena ;;
    tcp) dir=vendor/smoltcp ;;
    ssh|ssh-packet) dir=vendor/sunset ;;
    respcache) dir=respcache ;;
    runq) dir=runq ;;
    sshmon) dir=sshmon ;;
    gve) dir=gve ;;
    hyperv) dir=hyperv ;;
    vault) dir=vault ;;
    web) dir=web ;;
    cli) dir=cli ;;
    *) echo "неизвестная цель $target" >&2; exit 2 ;;
esac
# Последовательность кадров HTTP/2 длиннее одного запроса HTTP/1.1.
max_len=2048
[[ $target == h2 || $target == ssh || $target == files || $target == elf || $target == tar ]] && max_len=8192
cd "$dir"
if [[ ($target == ssh || $target == ssh-packet) && ! -d fuzz/corpus/$target ]]; then
    mkdir -p fuzz/corpus/ssh fuzz/corpus/ssh-packet
    python3 fuzz/seed.py fuzz/corpus
fi
if [[ $target == elf || $target == tar || $target == sntp ]] && [[ ! -d fuzz/corpus/$target ]]; then
    mkdir -p "fuzz/corpus/$target"
    python3 fuzz/seed.py "fuzz/corpus/$target"
fi
# Всегда: в сохранённом корпусе (CI) начального может не быть.
[[ $target != tcp ]] || python3 fuzz/seed.py fuzz/corpus/tcp
CARGO_TARGET_DIR=$WSOS_TARGET_DIR/fuzz cargo fuzz run "$target" -- -max_total_time="$secs" -max_len="$max_len"
