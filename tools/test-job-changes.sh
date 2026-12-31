#!/usr/bin/env bash
# Какие действия задания `before` ядро считает изменением данных
# (userland/c/job-changes.c, kernel/src/user/changes.rs): от этого зависит,
# останется ли снимок тома перед миграцией. Чтение базы и /tmp — не изменение;
# запись через mprotect, перенос базы в имя журнала, обрезка и удаление
# непустого журнала — изменение.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-job-changes.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/job-changes.c -o "$root/bin/job-changes"
truncate -s 160M "$work/data.img" "$work/db.img"
changing="setup protect map-shm remove-shm rename back empty remove dots shorten"
{
    printf 'volume = true\n\n[program.app]\ncommand = ["/bin/job-changes", "app"]\nprofile = "unrestricted"\ndb = true\n'
    for job in setup reads protect map-shm remove-shm rename back empty remove dots shorten; do
        printf '\n[job.%s]\ncommand = ["/bin/job-changes", "%s"]\nprofile = "unrestricted"\nbefore = "app"\ndb = true\ndata = "app"\n' "$job" "$job"
    done
} >"$work/manifest.toml"
(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M SMP=${SMP:-2}
    export DISK= RELEASE_DISK= DATA_DISK=$work/data.img DB_DISK=$work/db.img
    start_server job-changes
    for ((i = 0; i < 180; ++i)); do
        grep -aq 'job shorten: exited with code' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    sleep 1
    for job in reads $changing; do
        log_has "job $job: exited with code 0" || fail "$job: $(grep -a "$job" "$log" | tail -3)"
    done
    log_has "job reads: changed no data" || fail "чтение принято за изменение"
    for job in $changing; do
        log_lacks "job $job: changed no data" || fail "$job: изменение не замечено"
    done
    log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
    echo 'ok   job changes: чтение — не изменение, остальное замечено'
)
