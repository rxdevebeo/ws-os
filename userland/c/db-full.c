/* Полное хранилище /db (tools/test-db-full.sh): запись, принятую ядром,
 * обязан сохранить fsync. Места нет — отказывает сама запись.
 *
 *   db-full big     заполняет /db разными способами, после каждого — fsync
 *   db-full small   всё это время пишет своё и ждёт fsync */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096
#define MIB (1L << 20)

static char block[MIB];
static int bad;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void keep(int fd, const char *what) {
    if (!fsync(fd))
        return;
    if (bad++ < 10)
        printf("FAIL fsync, %s: %s\n", what, strerror(errno));
}

static int file(const char *name) {
    int fd = open(name, O_RDWR | O_CREAT, 0600);
    if (fd < 0)
        printf("open %s: %s\n", name, strerror(errno));
    return fd;
}

/* Дописывает по `piece`, пока есть место; сколько вышло, байт. */
static long fill(int fd, long piece, const char *what) {
    long done = 0;
    for (long n; (n = write(fd, block, (size_t)piece)) > 0; done += n)
        ;
    if (errno != ENOSPC)
        printf("FAIL %s: %s\n", what, strerror(errno)), bad++;
    keep(fd, what);
    return done;
}

/* `count` страниц вразброс, каждая под своим листом дерева. */
static long scatter(int fd, long len, int count, int step, const char *what) {
    long refused = 0;
    for (int i = 0; i < count; i++) {
        long at = (random() % (len / PAGE)) * PAGE;
        if (pwrite(fd, block, PAGE, at) != PAGE)
            refused++;
        if (i % step == step - 1)
            keep(fd, what);
    }
    keep(fd, what);
    return refused;
}

static int big(void) {
    char name[64];
    double start = now();
    int fd = file("/db/data");
    if (fd < 0)
        return 1;
    long len = fill(fd, MIB, "fill");
    printf("fill %ld MiB, %.0f s\n", len / MIB, now() - start);
    printf("overwrite: %ld of 20000 refused, %.0f s\n", scatter(fd, len, 20000, 2000, "overwrite"), now() - start);
    printf("overwrite by one: %ld of 500 refused, %.0f s\n", scatter(fd, len, 500, 1, "overwrite by one"), now() - start);
    /* Половину места — мелким файлам. */
    if (ftruncate(fd, len / 2))
        printf("FAIL truncate: %s\n", strerror(errno)), bad++;
    keep(fd, "truncate");
    /* Дыры: страница почти на каждый лист дерева, служебных блоков — больше
       всего. Длина — из освобождённого, и отказа быть не должно. */
    int holes = file("/db/holes");
    if (holes < 0 || ftruncate(holes, len / 4))
        return printf("FAIL holes: %s\n", strerror(errno)), 1;
    long refused = scatter(holes, len / 4, 4000, 4000, "holes");
    printf("holes: %ld of 4000 refused, %.0f s\n", refused, now() - start);
    bad += refused != 0;
    unlink("/db/holes");
    close(holes);
    keep(fd, "unlink");
    int files = 0, last = -1;
    for (; files < 60000; files++) {
        snprintf(name, sizeof name, "/db/small-%d", files);
        int f = open(name, O_RDWR | O_CREAT, 0600);
        if (f < 0)
            break;
        int ok = write(f, block, PAGE) == PAGE;
        if (last >= 0)
            close(last);
        last = f;
        if (!ok)
            break;
        if (files % 1000 == 999)
            keep(f, "small files");
    }
    printf("small files %d: %s, %.0f s\n", files, strerror(errno), now() - start);
    if (last >= 0)
        keep(last, "small files");
    for (int i = 0; i <= files; i++) {
        snprintf(name, sizeof name, "/db/small-%d", i);
        unlink(name);
    }
    keep(fd, "unlink");
    printf("again %ld MiB\n", (lseek(fd, 0, SEEK_END), fill(fd, MIB, "again")) / MIB);
    printf("done big, %d failed, %.0f s\n", bad, now() - start);
    return bad != 0;
}

static int small(void) {
    int fd = file("/db/own"), rounds = 0, refused = 0;
    double worst = 0;
    if (fd < 0)
        return 1;
    /* Большая не дольше: соседка видит всю её работу. */
    for (double end = now() + 60; now() < end; rounds++) {
        double since = now();
        if (pwrite(fd, block, PAGE, rounds % 1000 * PAGE) != PAGE)
            refused++;
        keep(fd, "neighbour");
        worst = now() - since > worst ? now() - since : worst;
        usleep(100000);
    }
    printf("done small, %d rounds, %d refused, %d failed, worst %.0f ms\n", rounds, refused, bad, worst * 1000);
    return bad != 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    memset(block, 'x', sizeof block);
    srandom(1);
    return argc == 2 && !strcmp(argv[1], "small") ? small() : big();
}
