// Память ядра, которую занимает программа, ограничена (tools/test-kernel-heap.sh):
//   waiters — короткие потоки ждут одни и те же 1000 eventfd с тайм-аутом:
//             подписки завершившихся потоков ядро не копит;
//   links   — тысячи символических ссылок в /data одной фиксацией: по блоку
//             диска на каждую;
//   names   — имена в /db с путём почти в 4096 байт: место кончается раньше,
//             чем куча ядра.
// С доводом `hold` занимает кучу ядра именами `-shm` в /db и держит её.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

// Отображение держит файл, у которого нет уже ни имени, ни дескриптора: такие
// файлы записаны на программу, и munmap запись снимает.
static void *deleted(int shared) {
    int fd = open("/tmp/mapped", O_CREAT | O_RDWR, 0600);
    if (fd < 0) die("open in /tmp");
    void *p = mmap(NULL, 4096, PROT_READ, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
    int e = errno;
    if (close(fd) || unlink("/tmp/mapped")) die("close and unlink");
    errno = e;
    return p;
}

static void mapped(void) {
    enum { MOST = 12000 };
    static void *maps[MOST];
    int made[2];
    for (int round = 0; round < 2; round++) {
        int n = 0;
        while (n < MOST && (maps[n] = deleted((n + round) % 2)) != MAP_FAILED) n++;
        if (n < MOST && errno != ENOMEM) die("mmap");
        made[round] = n;
        // Обычной программе предел не мешает.
        if (n < 1500) die("too few mappings");
        while (n > 0)
            if (munmap(maps[--n], 4096)) die("munmap");
    }
    printf("mapped: %d, then %d\n", made[0], made[1]);
    if (made[0] == MOST) die("mappings of deleted files are not charged");
    if (made[1] + 200 < made[0]) die("munmap does not return the charge");
}

// Имя `-shm` живёт в куче ядра, пока файл открыт, и записано на программу.
static void hold(void) {
    char path[4096], part[201];
    memset(part, 'n', 200);
    part[200] = 0;
    int len = snprintf(path, sizeof path, "/db");
    while (len < 3700) {
        len += snprintf(path + len, sizeof path - len, "/%s", part);
        if (mkdir(path, 0755) && errno != EEXIST) die("mkdir in /db");
    }
    int held = 0;
    for (; held < 1000; held++) {
        snprintf(path + len, sizeof path - len, "/%d-shm", held);
        if (open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0644) < 0) break;
    }
    printf("held: %d names, %s\n", held, strerror(errno));
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "hold")) {
        hold();
        sleep(100000);
    }
    waiters();
    links();
    mapped();
    names();
    puts("done");
    sleep(100000);
}
