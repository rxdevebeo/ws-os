/* Таблицы страниц из бюджета memory_mib (tools/test-page-tables.sh, аудит
 * 2026-12-16, H6): процесс с memory_mib = 16 касается байта через каждые
 * 2 МиБ огромной области и сразу отдаёт страницу (MADV_DONTNEED). Страниц
 * у него почти нет, но каждое касание занимает кадр таблицы L1. Ядро
 * должно отказать (EFAULT у read), когда таблицы выберут бюджет, а
 * свободная память машины — почти не уменьшиться. Когда бюджет выбран,
 * процесс не подкачает и новой страницы своего кода: всё, что нужно
 * после цикла (snprintf, write, выход), прогрето до него. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#define MIB (1024UL * 1024)
#define STEP (2 * MIB)
#define SPAN (32UL * 1024 * MIB)

static char line[256];

static unsigned long free_bytes(void) {
    struct sysinfo info;
    if (sysinfo(&info) != 0)
        return 0;
    return info.freeram * info.mem_unit;
}

static void say(const char *what, unsigned long a, unsigned long b, unsigned long c) {
    int n = snprintf(line, sizeof line, "page-tables: %s, %lu touches of %lu, %lu KiB of machine memory used\n",
                     what, a, b, c);
    if (n > 0)
        if (write(1, line, (size_t)n) < 0)
            return;
}

static void leave(int code) {
    syscall(SYS_exit_group, code);
}

int main(void) {
    int zero = open("/dev/zero", O_RDONLY);
    char *area = mmap(NULL, SPAN, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (zero < 0 || area == MAP_FAILED) {
        say("FAIL setup", (unsigned long)errno, 0, 0);
        leave(1);
    }
    unsigned long before = free_bytes();
    /* Прогрев: те же функции с теми же путями, что после цикла. */
    say("start", 0, SPAN / STEP, before / 1024);
    syscall(SYS_getpid);
    /* Память каждый раз на новом месте с munmap: таблицы возвращаются, и
     * бюджета хватает на сколько угодно повторов (здесь — на втрое больше
     * таблиц, чем в нём кадров); в каждом — переезд mremap. */
    unsigned long cycles = 0;
    for (unsigned long at = 0; at < 12288 * STEP; at += STEP, cycles++) {
        char *want = (char *)0x100000000000UL + at;
        char *page = mmap(want, 8192, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (page != want || read(zero, page, 1) != 1)
            break;
        /* Следующая страница занята: рост первой — переезд. */
        char *to = mremap(page, 4096, 8192, MREMAP_MAYMOVE);
        if (to == MAP_FAILED || to == page || munmap(to, 8192) != 0 || munmap(page + 4096, 4096) != 0)
            break;
    }
    unsigned long kept = free_bytes();
    kept = before > kept ? before - kept : 0;
    say(cycles == 12288 && kept < MIB ? "ok cycles" : "FAIL cycles", cycles, 12288, kept / 1024);
    if (cycles != 12288 || kept >= MIB)
        leave(2);
    unsigned long touched = 0;
    for (unsigned long at = 0; at < SPAN; at += STEP) {
        if (read(zero, area + at, 1) != 1)
            break;
        madvise(area + at, 4096, MADV_DONTNEED);
        touched++;
    }
    unsigned long after = free_bytes();
    unsigned long used = before > after ? before - after : 0;
    /* Бюджет 16 МиБ — 4096 кадров: касаний не больше, памяти — около 16 МиБ. */
    int ok = touched < SPAN / STEP && used <= 24 * MIB;
    say(ok ? "ok" : "FAIL", touched, SPAN / STEP, used / 1024);
    leave(ok ? 0 : 1);
    return 0;
}
