/* Changes of files while the kernel saves the volume or shortens a log, for
 * tools/test-save-races.sh. The kernel is built with save-race-test: it waits
 * or refuses in the middle of the work while a file fault-... or pause-... is
 * in /data. Every check runs: a failed one is a line of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define KIB 1024
#define PAGE 4096

static int failed;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL %s (errno %d)\n", what, errno);
        failed = 1;
    }
}

static void make(const char *name) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    check(fd >= 0, name);
    close(fd);
}

static int save(void) {
    int fd = open("/data", O_RDONLY | O_DIRECTORY);
    int r = syncfs(fd);
    close(fd);
    return r;
}

static void at(const char *name, long seconds) {
    struct timespec t[2] = {{.tv_sec = seconds}, {.tv_sec = seconds}};
    check(utimensat(AT_FDCWD, name, t, 0) == 0, "utimensat");
}

/* The volume gives the number of a deleted file back, and then the commit
 * fails. The directory that gets the number keeps its own times. */
static void erased(void) {
    make("/data/empty");
    at("/data/empty", 1000);
    check(save() == 0, "save the empty file");
    make("/data/fault-erase");
    check(save() == 0, "save the mark");
    at("/data/empty", 2000);
    check(unlink("/data/empty") == 0, "unlink");
    check(save() != 0, "the commit was not refused");
    check(mkdir("/data/dir", 0750) == 0, "mkdir");
    at("/data/dir", 3000);
    unlink("/data/fault-erase");
    check(save() == 0, "the commit after a refused one");
}

static void *saver(void *arg) {
    (void)arg;
    check(save() == 0, "save of many names");
    return NULL;
}

/* 32 pages change after the names are read: the same commit writes and counts
 * them. */
static void late(void) {
    static char data[32 * PAGE];
    char name[40];
    int fd = open("/data/pages", O_RDWR | O_CREAT, 0600);
    check(write(fd, data, sizeof data) == sizeof data && save() == 0, "save the pages");
    make("/data/pause-names");
    check(mkdir("/data/many", 0700) == 0 && save() == 0, "save the directory");
    for (int i = 0; i < 600; ++i) {
        snprintf(name, sizeof name, "/data/many/%d", i);
        make(name);
    }
    pthread_t t;
    pthread_create(&t, NULL, saver, NULL);
    sleep(1);
    memset(data, 'x', sizeof data);
    puts("late: write");
    check(pwrite(fd, data, sizeof data, 0) == sizeof data, "write in the pause");
    pthread_join(t, NULL);
    puts("late: saved");
    unlink("/data/pause-names");
    close(fd);
    check(save() == 0, "save after the pause");
}

static off_t size(const char *name) {
    struct stat st;
    return stat(name, &st) == 0 ? st.st_size : -1;
}

static void lines(const char *name, size_t len) {
    char line[65];
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    for (size_t i = 0; i < len / 64; ++i) {
        snprintf(line, sizeof line, "%063zu\n", i);
        check(write(fd, line, 64) == 64, "write a line");
    }
    close(fd);
}

/* Pages the program may still take. */
static long left(void) {
    struct statvfs v;
    return statvfs("/data", &v) == 0 ? (long)v.f_bfree : -1;
}

/* Renames the log to `name` when the kernel has copied a part of it. */
static void rename_in_copy(const char *name) {
    long before = left();
    int i;
    for (i = 0; i < 600 && left() > before - 16; ++i)
        usleep(100000);
    check(i < 600, "the kernel does not copy the log");
    check(rename("/data/log/app.log", name) == 0, "rename the log");
    sleep(8);
}

/* A copy that got no name is not a change of the program. */
static void dropped_copy(void) {
    lines("/data/log/app.log", 300 * KIB);
    check(save() == 0, "save the log");
    puts("dropped: copy");
    rename_in_copy("/data/log/moved");
    check(size("/data/log/moved") == 300 * KIB && size("/data/log/app.log.1") == -1, "the renamed log is not whole");
    int fd = open("/data/one", O_WRONLY | O_CREAT, 0600);
    check(write(fd, "1", 1) == 1 && save() == 0, "save one page");
    close(fd);
    puts("dropped: saved");
    unlink("/data/log/moved");
}

/* No room for the copy, and the program itself gives the log the name of the
 * older part: that is the only copy of these lines. */
static void own_old_part(void) {
    static char page[PAGE] = "x";
    lines("/data/log/app.log", 300 * KIB);
    check(save() == 0, "save the log");
    int fd = open("/data/fill", O_WRONLY | O_CREAT, 0600);
    while (write(fd, page, PAGE) == PAGE)
        ;
    off_t end = lseek(fd, 0, SEEK_END) & -PAGE;
    check(end > 128 * KIB && ftruncate(fd, end - 128 * KIB) == 0 && save() == 0, "fill");
    close(fd);
    rename_in_copy("/data/log/app.log.1");
    check(size("/data/log/app.log.1") == 300 * KIB, "the log renamed by the program is lost");
    unlink("/data/fill");
}

int main(void) {
    struct stat st;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (access("/data/again", F_OK) == 0) {
        check(stat("/data/dir", &st) == 0 && S_ISDIR(st.st_mode), "no directory after the reboot");
        check((st.st_mode & 07777) == 0750, "the directory has another mode");
        check(st.st_mtime == 3000, "the directory has the time of a deleted file");
        check(size("/data/empty") == -1, "the deleted file is back");
        check(size("/data/log/app.log.1") == 300 * KIB, "the log is lost after the reboot");
        puts(failed ? "again: failed" : "again: ok");
        return failed;
    }
    mkdir("/data/log", 0700);
    erased();
    late();
    make("/data/pause-copy");
    dropped_copy();
    own_old_part();
    make("/data/again");
    check(save() == 0, "the last save");
    make("/data/fault-heap");
    puts(failed ? "first: failed" : "first: ok");
    pause();
}
