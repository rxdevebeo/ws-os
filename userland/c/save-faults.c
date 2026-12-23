/* Results of fsync and syncfs for tools/test-save-faults.sh, a line per round. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static int code(int r) { return r == 0 ? 0 : errno; }

/* Commits of names alone, all the time: their success says nothing about a file. */
static void *names(void *dir) {
    for (;;) {
        int fd = open("/db/name", O_CREAT | O_WRONLY, 0600);
        if (fd >= 0)
            close(fd);
        (void)fsync(*(int *)dir);
        unlink("/db/name");
        usleep(1000);
    }
    return NULL;
}

int main(void) {
    static char page[65536];
    int db = open("/db/file", O_CREAT | O_RDWR, 0600);
    int data = open("/data/file", O_CREAT | O_RDWR, 0600);
    int dir = open("/db", O_RDONLY | O_DIRECTORY);
    pthread_t thread;
    if (db < 0 || data < 0 || dir < 0 || pthread_create(&thread, NULL, names, &dir) != 0) {
        perror("save-faults");
        return 1;
    }
    for (unsigned round = 1;; ++round) {
        page[0] = (char)round;
        if (pwrite(db, page, sizeof(page), 0) < 0 || pwrite(data, page, sizeof(page), 0) < 0)
            perror("pwrite");
        int file = code(fsync(db));
        int dbfs = code(syncfs(db));
        int data_file = code(fsync(data));
        int datafs = code(syncfs(data));
        int bad = code(syncfs(900));
        printf("saved %u db=%d dbfs=%d data=%d datafs=%d bad=%d;\n", round, file, dbfs, data_file, datafs, bad);
        fflush(stdout);
        usleep(200000);
    }
}
