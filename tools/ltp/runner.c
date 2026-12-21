// Все отобранные тесты LTP в одной программе (tools/ltp-build.sh). На WS-OS
// нет fork и execve, поэтому каждый запуск процесса выполняет один тест:
//   ltp ИМЯ     этот тест
//   ltp --next  следующий по счёту: номер хранится в /data/next
// Итог LTP печатает процесс-родитель, которого здесь нет: строки TPASS,
// TFAIL, TBROK и TCONF разбирает tools/ltp/compare.py.
#define _GNU_SOURCE
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct entry {
    const char *name;
    int (*main)(int, char **);
};
#define T(id, name) int ltp_main_##id(int, char **);
#include "list.h"
#undef T
static const struct entry tests[] = {
#define T(id, name) {name, ltp_main_##id},
#include "list.h"
};
enum { COUNT = sizeof tests / sizeof *tests };

// Тест, который сняли по сроку, своего каталога не убирает, а место в /tmp общее.
static int drop(const char *path, const struct stat *st, int kind, struct FTW *at) {
    (void)st, (void)kind;
    if (at->level > 0)
        remove(path);
    return 0;
}

static int run(int i) {
    char *argv[] = {(char *)tests[i].name, NULL};
    fprintf(stderr, "LTP-BEGIN %s\n", tests[i].name);
    // TMPDIR: каталог теста — в /tmp процесса.
    return tests[i].main(1, argv);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--next") == 0) {
        char text[16] = "";
        int fd = open("/data/next", O_RDWR | O_CREAT, 0600);
        if (fd < 0 || pread(fd, text, sizeof text - 1, 0) < 0)
            return 9;
        int i = atoi(text);
        if (i >= COUNT) {
            fprintf(stderr, "LTP-END\n");
            return 0;
        }
        int n = snprintf(text, sizeof text, "%d\n", i + 1);
        if (pwrite(fd, text, n, 0) != n)
            return 9;
        close(fd);
        nftw("/tmp", drop, 16, FTW_DEPTH | FTW_PHYS);
        return run(i);
    }
    if (argc == 2 && strcmp(argv[1], "--list") == 0) {
        for (int i = 0; i < COUNT; i++)
            puts(tests[i].name);
        return 0;
    }
    for (int i = 0; argc == 2 && i < COUNT; i++)
        if (strcmp(argv[1], tests[i].name) == 0)
            return run(i);
    fprintf(stderr, "usage: ltp NAME | --next | --list\n");
    return 2;
}
