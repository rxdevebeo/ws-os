// Что ядро считает изменением данных (tools/test-job-changes.sh): каждое
// задание делает одно действие над /data и возвращает всё как было — кроме
// самого действия.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int check(int ok, const char *what) {
    if (!ok)
        printf("FAIL %s: %s\n", what, strerror(errno));
    return !ok;
}
#define TRY(e) do { if (check((e), #e)) return 1; } while (0)

static int put(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    TRY(fd >= 0);
    TRY(write(fd, "data", 4) == 4);
    return close(fd);
}

int main(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "";
    char *map, byte;
    int fd;
    setvbuf(stdout, 0, _IONBF, 0);
    if (!strcmp(what, "app"))
        for (;;)
            pause();
    if (!strcmp(what, "setup"))
        return put("/data/db") || put("/data/a-wal") || put("/data/b-wal");
    if (!strcmp(what, "reads")) {
        // Так базу открывает на чтение SQLite.
        TRY((fd = open("/data/db", O_RDWR | O_CREAT, 0600)) >= 0);
        TRY(read(fd, &byte, 1) == 1 && byte == 'd');
        TRY((map = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0)) != MAP_FAILED);
        TRY(map[1] == 'a' && munmap(map, 4096) == 0);
        close(fd);
        TRY((fd = open("/data/db-wal", O_RDWR | O_CREAT, 0600)) >= 0);
        close(fd);
        TRY(unlink("/data/db-wal") == 0);
        TRY(mkdir("/data", 0700) == -1 && errno == EEXIST);
        // Своё и временное.
        TRY(put("/tmp/x") == 0 && rename("/tmp/x", "/tmp/y") == 0 && unlink("/tmp/y") == 0);
    } else if (!strcmp(what, "protect")) {
        TRY((fd = open("/data/db", O_RDWR)) >= 0);
        TRY((map = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0)) != MAP_FAILED);
        TRY(mprotect(map, 4096, PROT_READ | PROT_WRITE) == 0);
        map[0] = 'd';
    } else if (!strcmp(what, "rename")) {
        TRY(rename("/data/db", "/data/db-wal") == 0);
    } else if (!strcmp(what, "back")) {
        TRY(rename("/data/db-wal", "/data/db") == 0);
    } else if (!strcmp(what, "empty")) {
        TRY((fd = open("/data/a-wal", O_WRONLY | O_TRUNC)) >= 0);
    } else if (!strcmp(what, "remove")) {
        TRY(unlink("/data/b-wal") == 0);
    } else if (!strcmp(what, "dots")) {
        TRY(mkdir("/tmp/../data/dir", 0700) == 0);
    } else if (!strcmp(what, "shorten")) {
        TRY(truncate("/data/db", 1) == 0);
    } else {
        return 2;
    }
    printf("%s: done\n", what);
    return 0;
}
