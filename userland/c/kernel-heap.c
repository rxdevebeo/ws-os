// Память ядра, которую занимает программа, ограничена (tools/test-kernel-heap.sh):
//   waiters — короткие потоки ждут одни и те же 1000 eventfd с тайм-аутом:
//             подписки завершившихся потоков ядро не копит;
//   links   — тысячи символических ссылок в /data одной фиксацией: по блоку
//             диска на каждую;
//   names   — имена в /db с путём почти в 4096 байт: место кончается раньше,
//             чем куча ядра.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

#define FDS 1000
#define THREADS 3000
#define LINKS 7000

static struct pollfd set[FDS];

static void die(const char *what) {
    printf("FAIL %s: %s\n", what, strerror(errno));
    exit(1);
}

static void *wait_once(void *arg) {
    (void)arg;
    struct pollfd mine[FDS];
    memcpy(mine, set, sizeof mine);
    if (poll(mine, FDS, 1) < 0) die("poll");
    return NULL;
}

static void waiters(void) {
    for (int i = 0; i < FDS; i++) {
        set[i].fd = eventfd(0, EFD_CLOEXEC);
        set[i].events = POLLIN;
        if (set[i].fd < 0) die("eventfd");
    }
    for (int i = 0; i < THREADS; i++) {
        pthread_t t;
        if ((errno = pthread_create(&t, NULL, wait_once, NULL))) die("pthread_create");
        pthread_join(t, NULL);
    }
    // Живой ждущий по-прежнему просыпается.
    uint64_t one = 1;
    if (write(set[FDS - 1].fd, &one, sizeof one) != sizeof one) die("write");
    if (poll(set, FDS, 10000) != 1) die("poll after the threads");
    printf("waiters: %d threads\n", THREADS);
    // Тест читает размер кучи ядра.
    sleep(5);
}

static void links(void) {
    char path[64], to[64], back[64];
    if (mkdir("/data/links", 0755) && errno != EEXIST) die("mkdir");
    int made = 0;
    for (; made < LINKS; made++) {
        snprintf(path, sizeof path, "/data/links/%d", made);
        snprintf(to, sizeof to, "target-%d", made);
        if (symlink(to, path)) {
            if (errno == ENOSPC || errno == ENOMEM) break;
            die("symlink");
        }
    }
    int fd = open("/data/links", O_RDONLY | O_DIRECTORY);
    if (fd < 0) die("open");
    int saved = fsync(fd) == 0;
    if (!saved && errno != ENOMEM && errno != ENOSPC) die("fsync");
    for (int i = 0; i < made; i++) {
        snprintf(path, sizeof path, "/data/links/%d", i);
        snprintf(to, sizeof to, "target-%d", i);
        ssize_t n = readlink(path, back, sizeof back - 1);
        if (n < 0) die("readlink");
        back[n] = 0;
        if (strcmp(back, to)) die("another target");
    }
    printf("links: %d, saved %d\n", made, saved);
}

static void names(void) {
    static char path[4096];
    strcpy(path, "/db");
    size_t len = strlen(path);
    while (len < 3800) {
        path[len] = '/';
        memset(path + len + 1, 'd', 200);
        len += 201;
        path[len] = 0;
        if (mkdir(path, 0755) && errno != EEXIST) die("mkdir in /db");
    }
    int made = 0;
    for (; made < 70000; made++) {
        snprintf(path + len, sizeof path - len, "/%d", made);
        int fd;
        // Очередь изменений полна — её разберёт фиксация; место под имена
        // само не появится.
        for (int turn = 0; (fd = open(path, O_CREAT | O_WRONLY, 0644)) < 0 && turn < 50; turn++) {
            if (errno != ENOSPC && errno != ENOMEM) die("open in /db");
            usleep(100000);
        }
        if (fd < 0) break;
        close(fd);
    }
    printf("names: %d\n", made);
    // Удаление возвращает место.
    snprintf(path + len, sizeof path - len, "/%d", 0);
    if (unlink(path)) die("unlink");
    int fd = open(path, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) die("open after unlink");
    close(fd);
    // На машине с 256 МиБ мест 16 384, такое имя занимает их пятнадцать.
    if (made > 16384 / 15) die("too many long names");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    waiters();
    links();
    names();
    puts("done");
    sleep(100000);
}
