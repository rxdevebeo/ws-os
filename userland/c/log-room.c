/* Logs of a program whose part of /data is nearly full, and a log that is
 * mapped into memory, for tools/test-log.sh. The kernel looks at the logs every
 * 30 seconds. Every check runs: a failed one is a line of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIB 1024
#define PAGE 4096
#define PASS 35 /* one look of the kernel, s */

static int failed;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("room: FAIL %s (errno %d)\n", what, errno);
        failed = 1;
    }
}

/* `len` bytes of lines of 64 bytes; the first word is the mark. */
static void lines(const char *name, char mark, size_t len) {
    char line[65];
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    for (size_t i = 0; i < len / 64; ++i) {
        snprintf(line, sizeof line, "%c %061zu\n", mark, i);
        if (write(fd, line, 64) != 64) {
            printf("room: FAIL write %s: %s\n", name, strerror(errno));
            exit(1);
        }
    }
    fsync(fd);
    close(fd);
}

static off_t size(const char *name) {
    struct stat st;
    return stat(name, &st) == 0 ? st.st_size : -1;
}

static char mark(const char *name) {
    char c = 0;
    int fd = open(name, O_RDONLY);
    if (fd >= 0) {
        (void)!read(fd, &c, 1);
        close(fd);
    }
    return c;
}

/* Takes all the room but `left` bytes. */
static void fill(off_t left) {
    static char page[PAGE] = "x";
    int fd = open("/data/fill", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    while (write(fd, page, PAGE) == PAGE)
        ;
    off_t end = lseek(fd, 0, SEEK_END) & -PAGE;
    check(end > left && ftruncate(fd, end - left) == 0, "fill");
    fsync(fd);
    close(fd);
}

/* A write that fails takes no room: the last page goes to another file. */
static void last_page(void) {
    int hole = open("/data/hole", O_RDWR | O_CREAT | O_TRUNC, 0600);
    int empty = open("/data/empty", O_RDWR | O_CREAT | O_TRUNC, 0600);
    check(pwrite(hole, "a", 1, 0) == 1 && ftruncate(hole, 2 * PAGE) == 0, "a file with a hole");
    fill(PAGE);
    check(pwrite(empty, "b", 1, 0) == -1 && errno == ENOSPC, "a new file does not need two pages");
    check(size("/data/empty") == 0, "a refused write changed the size");
    check(pwrite(hole, "c", 1, PAGE) == 1, "a refused write took the last page");
    close(hole);
    close(empty);
    unlink("/data/hole");
    unlink("/data/empty");
    unlink("/data/fill");
}

/* The old part gives its room to the new one. */
static void old_part(void) {
    lines("/data/log/app.log.1", 'o', 256 * KIB);
    lines("/data/log/app.log", 'n', 300 * KIB);
    fill(128 * KIB);
    sleep(PASS);
    check(size("/data/log/app.log") == 0, "the long log is not begun anew");
    check(mark("/data/log/app.log.1") == 'n' && size("/data/log/app.log.1") >= 200 * KIB,
          "the end of the log is lost with the old part");
    printf("room: app.log %ld, app.log.1 %ld bytes\n", (long)size("/data/log/app.log"), (long)size("/data/log/app.log.1"));
    unlink("/data/log/app.log");
    unlink("/data/log/app.log.1");
    unlink("/data/fill");
    sync();
}

/* A mapped log keeps its pages without a name too, so it keeps the name. */
static void mapped(void) {
    lines("/data/log/mapped.log", 'm', 960 * KIB);
    int fd = open("/data/log/mapped.log", O_RDWR);
    char *at = mmap(NULL, 960 * KIB, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    check(at != MAP_FAILED, "mmap");
    sleep(2);
    lines("/data/log/small.log", 's', 128 * KIB);
    sleep(PASS);
    check(size("/data/log/mapped.log") == 960 * KIB, "a mapped log is deleted");
    munmap(at, 960 * KIB);
    sleep(PASS);
    check(size("/data/log/mapped.log") == 0, "the log is not begun anew after munmap");
    check(size("/data/log/small.log") == 128 * KIB, "the newest log is touched");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    mkdir("/data/log", 0700);
    last_page();
    old_part();
    mapped();
    if (!failed)
        puts("room: no log and no page is lost");
    puts("room: done");
    fflush(stdout);
    _exit(failed);
}
