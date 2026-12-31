/* Большие файлы в памяти: усечение и удаление идут порциями, и соседний поток
   просыпается вовремя; содержимое — как в Linux.
     big-files КАТАЛОГ МЕГАБАЙТ КРУГОВ */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("FAIL %s:%d %s: %s\n", __FILE__, __LINE__, #x, strerror(errno)); fflush(stdout); exit(1); } } while (0)
#define PIECE (1 << 20)

static char a[256], b[256], buf[PIECE];
static atomic_int stop, syncing;
static atomic_long worst;

static long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

static void *sleeper(void *arg) {
    (void)arg;
    while (!stop) {
        long t = now_us();
        usleep(1000);
        t = now_us() - t - 1000;
        if (t > worst) worst = t;
    }
    return 0;
}

static void *syncer(void *arg) {
    int fd = *(int *)arg;
    while (!stop) {
        if (syncing) fsync(fd);
        usleep(20000);
    }
    return 0;
}

static void fill(int fd, long size, int seed) {
    for (long at = 0; at < size; at += PIECE) {
        for (long i = 0; i < PIECE; i += 512) *(long *)(buf + i) = at + i + seed;
        CHECK(pwrite(fd, buf, PIECE, at) == PIECE);
    }
}

/* В [from, to) — заполненное fill или нули (seed < 0). */
static void same(int fd, long from, long to, int seed) {
    for (long at = from; at < to; at += PIECE) {
        CHECK(pread(fd, buf, PIECE, at) == PIECE);
        for (long i = 0; i < PIECE; i += 512) CHECK(*(long *)(buf + i) == (seed < 0 ? 0 : at + i + seed));
    }
}

/* Отображение появляется и уходит посреди усечения, а фиксация идёт: ни один
   кадр не теряется (tmpfs_bytes сверяет tools/test-big-files.sh). */
#define LEAF (2L << 20)
#define LEAVES 64

static void *mapper(void *arg) {
    int fd = *(int *)arg;
    while (!stop) {
        char *map = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
        CHECK(map != MAP_FAILED && !munmap(map, 4096));
        sched_yield();
    }
    return 0;
}

static void *committer(void *arg) {
    while (!stop) CHECK(!fsync(*(int *)arg));
    return 0;
}

static void race(int fd, int seconds) {
    pthread_t one, two;
    stop = 0;
    CHECK(!pthread_create(&one, 0, mapper, &fd) && !pthread_create(&two, 0, committer, &fd));
    long until = now_us() + seconds * 1000000L, n = 0;
    for (; now_us() < until; n++) {
        for (long at = 0; at < LEAVES * LEAF; at += LEAF) CHECK(pwrite(fd, buf, 8 * 4096, at) == 8 * 4096);
        CHECK(!ftruncate(fd, 0));
    }
    stop = 1;
    CHECK(!pthread_join(one, 0) && !pthread_join(two, 0));
    CHECK(!fsync(fd));
    printf("race: %ld truncations\n", n);
}

/* Начало файла from — в to через канал. */
static void piped(int from, int to, long size) {
    int ends[2];
    CHECK(!pipe(ends));
    for (long at = 0; at < size;) {
        ssize_t n = pread(from, buf, 65536, at);
        CHECK(n > 0 && write(ends[1], buf, n) == n);
        at += n;
        for (ssize_t m; n > 0; n -= m) CHECK((m = splice(ends[0], 0, to, 0, n, 0)) > 0);
    }
    CHECK(!close(ends[0]) && !close(ends[1]));
}

static void timed(const char *what, int r, long t) {
    long took = now_us() - t;
    CHECK(r == 0);
    usleep(20000); /* сосед просыпается после операции и только тогда записывает, сколько ждал */
    printf("%s: %ld ms, neighbour waited up to %ld ms\n", what, took / 1000, atomic_exchange(&worst, 0) / 1000);
    fflush(stdout);
}

int main(int argc, char **argv) {
    CHECK(argc == 4);
    long size = atol(argv[2]) << 20;
    int rounds = atoi(argv[3]);
    snprintf(a, sizeof a, "%s/a", argv[1]);
    snprintf(b, sizeof b, "%s/b", argv[1]);
    pthread_t one, two;
    int fd = open(a, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    CHECK(!pthread_create(&one, 0, sleeper, 0) && !pthread_create(&two, 0, syncer, &fd));

    for (int r = 0; r < rounds; r++) {
        syncing = r % 2;
        /* Отображённый файл. */
        fill(fd, size, r + 1);
        char *map = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, size - 4096);
        CHECK(map != MAP_FAILED && *(long *)map == size - 4096 + r + 1);
        worst = 0;
        long t = now_us();
        timed("truncate mapped", ftruncate(fd, 0), t);
        CHECK(!ftruncate(fd, size));
        CHECK(*(long *)map == 0);
        *(long *)map = 7;
        same(fd, 0, size - PIECE, -1);
        CHECK(!ftruncate(fd, size - 4000) && !ftruncate(fd, size) && *(long *)map == 7);
        CHECK(!munmap(map, 4096));
        /* Неотображённый: половина остаётся, хвост после роста — нули. */
        fill(fd, size, r + 2);
        worst = 0;
        t = now_us();
        timed("truncate to a half", ftruncate(fd, size / 2), t);
        CHECK(!ftruncate(fd, size));
        same(fd, 0, size / 2, r + 2);
        same(fd, size / 2, size, -1);
        /* Отображён при усечении, снят после. */
        fill(fd, size, r + 3);
        map = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
        CHECK(map != MAP_FAILED && !ftruncate(fd, 0) && !munmap(map, 4096) && !ftruncate(fd, size));
        same(fd, 0, size, -1);
        /* Удаление и замена: место возвращается, файл влезает снова. Файл уже
           на диске: только тогда его место ждёт фиксации удаления. */
        fill(fd, size, r + 4);
        syncing = 0;
        CHECK(!fsync(fd) && !close(fd));
        worst = 0;
        t = now_us();
        timed("unlink", unlink(a), t);
        fd = open(a, O_RDWR | O_CREAT | O_EXCL, 0600);
        CHECK(fd >= 0);
        fill(fd, size, r + 5);
        CHECK(!fsync(fd));
        int small = open(b, O_RDWR | O_CREAT | O_TRUNC, 0600);
        CHECK(small >= 0 && !close(fd));
        worst = 0;
        t = now_us();
        timed("rename over", rename(b, a), t);
        fd = small;
        fill(fd, size, r + 6);
        same(fd, 0, size, r + 6);
        CHECK(!ftruncate(fd, 0));
        /* То же место — отображению и копированию. */
        fill(fd, size, r + 7);
        CHECK(!fsync(fd) && !close(fd) && !unlink(a));
        fd = open(a, O_RDWR | O_CREAT | O_EXCL, 0600);
        CHECK(fd >= 0 && !ftruncate(fd, size));
        map = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        CHECK(map != MAP_FAILED);
        for (long at = 0; at < size; at += 512) *(long *)(map + at) = at % PIECE + at / PIECE * PIECE + r + 8;
        CHECK(!munmap(map, size));
        same(fd, 0, size, r + 8);
        long part = size / 8;
        small = open(b, O_RDWR | O_CREAT | O_TRUNC, 0600);
        CHECK(small >= 0);
        fill(small, part, r + 9);
        CHECK(!fsync(fd) && !close(fd) && !unlink(a));
        fd = open(a, O_RDWR | O_CREAT | O_EXCL, 0600);
        CHECK(fd >= 0);
        long from = 0;
        while (from < part) CHECK(copy_file_range(small, &from, fd, 0, part - from, 0) > 0);
        same(fd, 0, part, r + 9);
        /* И sendfile, и splice из канала: рядом с целым файлом part не помещается. */
        for (int pipes = 0; pipes < 2; pipes++) {
            CHECK(!ftruncate(fd, 0));
            fill(fd, size, r + 10);
            CHECK(!fsync(fd) && !close(fd) && !unlink(a));
            fd = open(a, O_RDWR | O_CREAT | O_EXCL, 0600);
            CHECK(fd >= 0);
            if (pipes) piped(small, fd, part);
            else for (off_t at = 0; at < part;) CHECK(sendfile(fd, small, &at, part - at) > 0);
            same(fd, 0, part, r + 9);
        }
        CHECK(!close(small) && !unlink(b) && !ftruncate(fd, 0));
    }
    stop = 1;
    CHECK(!pthread_join(one, 0) && !pthread_join(two, 0));
    race(fd, 20);
    CHECK(!close(fd) && !unlink(a));
    printf("done\n");
    return 0;
}
