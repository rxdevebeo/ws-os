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

/* One number stands for a file with O_DSYNC or for a file in /tmp, and changes
 * while a write to it is in progress. */
static int shared, synced, plain;

static void *flips(void *arg) {
    for (int i = 0;; ++i) {
        dup2(i % 2 ? synced : plain, shared);
        usleep(50);
    }
    return arg;
}

/* A write that reached the file with O_DSYNC while the disk failed is an error. */
static void flipped(unsigned round, int data) {
    static unsigned big[3 << 18];
    unsigned found = 0;
    big[0] = round;
    int failed = fsync(data) != 0;
    ssize_t n = pwrite(shared, big, sizeof(big), 0);
    failed = fsync(data) != 0 && failed;
    int landed = pread(synced, &found, sizeof(found), 0) == sizeof(found) && found == round;
    printf("dsync landed=%d lost=%d;\n", landed && failed, landed && failed && n > 0);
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
    synced = open("/data/synced", O_CREAT | O_RDWR | O_DSYNC, 0600);
    plain = open("/tmp/plain", O_CREAT | O_RDWR, 0600);
    shared = dup(plain);
    if (synced < 0 || plain < 0 || shared < 0 || pthread_create(&thread, NULL, flips, NULL) != 0) {
        perror("flips");
        return 1;
    }
    /* A byte per start: a restore of /data would take the later ones away. */
    int starts = open("/data/starts", O_CREAT | O_RDWR | O_APPEND, 0600);
    if (starts < 0 || write(starts, "x", 1) != 1 || fsync(starts) != 0) {
        perror("starts");
        return 1;
    }
    printf("start %ld;\n", (long)lseek(starts, 0, SEEK_END));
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
        flipped(round, data);
        fflush(stdout);
        usleep(200000);
    }
}
