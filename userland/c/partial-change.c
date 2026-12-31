// Задание, которое меняет данные вызовом без удачного ответа
// (tools/test-migrate.sh, ONLY=partial).
//   mprotect — диапазон с пропуском: ответ ENOMEM, но страница до пропуска
//              доступна для записи; в /data/schema пишется «2»;
//   exit     — процесс завершается, пока другой его поток пишет в /db/base.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

// Запись в /db длится секунды: BULK × PARTS байт, один вызов.
enum { PAGE = 4096, BULK = 8 << 20, PARTS = 12 };

static void require(int ok, const char *what) {
    if (!ok) {
        printf("FAIL %s (errno %d)\n", what, errno);
        exit(1);
    }
}

static void with_a_hole(void) {
    int fd = open("/data/schema", O_RDWR);
    require(fd >= 0, "open /data/schema");
    char *map = mmap(NULL, 2 * PAGE, PROT_READ, MAP_SHARED, fd, 0);
    require(map != MAP_FAILED, "mmap");
    require(munmap(map + PAGE, PAGE) == 0, "munmap");
    int r = mprotect(map, 2 * PAGE, PROT_READ | PROT_WRITE);
    require(r == -1 && errno == ENOMEM, "mprotect over a hole is ENOMEM");
    *(volatile char *)map = '2';
    puts("mprotect: ENOMEM, the page is written");
}

static int base;
static char *bulk;
static atomic_int returned;

static void *writer(void *arg) {
    struct iovec parts[PARTS];
    for (int i = 0; i < PARTS; i++)
        parts[i] = (struct iovec){bulk, BULK};
    ssize_t n = pwritev(base, parts, PARTS, 0);
    printf("pwritev: %zd (errno %d)\n", n, errno);
    returned = 1;
    return arg;
}

static void cut_short(void) {
    char was, now;
    base = open("/db/base", O_RDWR);
    require(base >= 0 && pread(base, &was, 1, 0) == 1, "open /db/base");
    bulk = malloc(BULK);
    require(bulk != NULL, "malloc");
    memset(bulk, was ^ 0x55, BULK);
    pthread_t thread;
    require(pthread_create(&thread, NULL, writer, NULL) == 0, "pthread_create");
    // Первые байты уже в файле, а вызов ещё идёт.
    do
        require(pread(base, &now, 1, 0) == 1, "pread");
    while (now == was && !returned);
    if (returned) {
        puts("FAIL the write is over");
        fflush(stdout);
        _exit(1);
    }
    struct stat st;
    require(fstat(base, &st) == 0, "fstat");
    require(st.st_size < (off_t)BULK * PARTS, "the write goes on");
    printf("exit: the write is cut short, the file has %lld KiB\n", (long long)st.st_size >> 10);
    fflush(stdout);
    _exit(0);
}

int main(int argc, char **argv) {
    require(argc == 2, "one argument");
    if (strcmp(argv[1], "mprotect") == 0)
        with_a_hole();
    else
        cut_short();
    return 0;
}
