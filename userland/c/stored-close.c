/* Closing and metadata of a file in /files that is still being written, for
 * tools/test-files.sh. Every check runs: a failed one is a line of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define NAME "/files/stored-close"
#define NEXT "/files/stored-close-2"
#define OLD (8u << 20)
/* More than the kernel writes behind at once with 1 GiB of memory. */
#define NEW (6u << 20)
#define ROUNDS 12
#define PARTS 4

static int failed;
static char old_data[OLD], new_data[NEW], back[OLD + 1];

static void check(int ok, const char *what) {
    if (!ok) {
        printf("stored: FAIL %s (errno %d)\n", what, errno);
        failed = 1;
    }
}

static int start(const char *name, int flags) {
    int fd = open(name, O_WRONLY | O_CREAT | flags, 0600);
    if (fd < 0) {
        printf("stored: FAIL open %s: %s\n", name, strerror(errno));
        exit(1);
    }
    return fd;
}

static int holds(const char *name, const char *data, size_t len) {
    int fd = open(name, O_RDONLY);
    size_t got = 0;
    ssize_t n = 0;
    while (fd >= 0 && got < sizeof(back) && (n = read(fd, back + got, sizeof(back) - got)) > 0)
        got += (size_t)n;
    if (fd >= 0)
        close(fd);
    return fd >= 0 && n >= 0 && got == len && memcmp(back, data, len) == 0;
}

static int in_time(pthread_t thread) {
    struct timespec end;
    clock_gettime(CLOCK_REALTIME, &end);
    end.tv_sec += 15;
    return pthread_timedjoin_np(thread, NULL, &end) == 0;
}

static void *one_stat(void *arg) {
    struct stat st;
    (void)!stat(NAME, &st);
    return arg;
}

static atomic_int stop;

static void *many_stats(void *arg) {
    struct stat st;
    while (!stop)
        (void)!stat(NAME, &st);
    return arg;
}

/* The last descriptor goes away without close(). */
static void other_closes(void) {
    int fd = start(NAME, O_TRUNC), second = start(NEXT, O_TRUNC);
    check(write(fd, "range", 5) == 5 && write(second, "second", 6) == 6, "write");
    unsigned low = fd < second ? fd : second, high = fd < second ? second : fd;
    check(syscall(SYS_close_range, low, high, 0) == 0, "close_range");
    check(holds(NAME, "range", 5) && holds(NEXT, "second", 6), "close_range keeps the files");

    int null = open("/dev/null", O_RDWR);
    fd = start(NAME, O_TRUNC);
    check(write(fd, "dup2", 4) == 4 && dup2(null, fd) == fd, "dup2");
    check(holds(NAME, "dup2", 4), "dup2 keeps the file");
    close(fd);
    fd = start(NAME, O_TRUNC);
    check(write(fd, "dup3!", 5) == 5 && dup3(null, fd, O_CLOEXEC) == fd, "dup3");
    check(holds(NAME, "dup3!", 5), "dup3 keeps the file");
    close(fd);
    close(null);
}

static void waiting_stats(void) {
    pthread_t thread;
    int fd = start(NAME, O_TRUNC);
    check(write(fd, "one", 3) == 3, "write");
    int copy = dup(fd);
    check(copy >= 0 && close(fd) == 0, "close one of two");
    pthread_create(&thread, NULL, one_stat, NULL);
    check(in_time(thread), "stat does not wait for the other descriptor");
    check(write(copy, "two", 3) == 3 && close(copy) == 0, "close the other");
    check(holds(NAME, "onetwo", 6), "the last descriptor finishes the file");

    pthread_create(&thread, NULL, many_stats, NULL);
    for (int i = 0; i < 60; ++i) {
        fd = start(NAME, 0);
        usleep(3000);
        check(close(fd) == 0, "close an untouched file");
    }
    stop = 1;
    check(in_time(thread), "stat ends when an untouched file is closed");
    check(holds(NAME, "onetwo", 6), "an untouched file stays");
}

static void size_and_times(void) {
    struct timespec at[2] = {{.tv_nsec = UTIME_OMIT}, {.tv_sec = 1234}};
    struct timespec now[2] = {{.tv_nsec = UTIME_NOW}, {.tv_nsec = UTIME_OMIT}};
    struct stat st;
    int fd = start(NAME, O_TRUNC);
    check(fallocate(fd, 0, 0, 4096) == -1 && errno == EOPNOTSUPP, "fallocate past the end is refused");
    check(write(fd, "data", 4) == 4 && fallocate(fd, 0, 0, 4) == 0, "fallocate of written bytes");
    check(futimens(fd, at) == 0 && futimens(fd, now) == 0, "futimens");
    check(fstat(fd, &st) == 0 && st.st_mtime == 1234, "UTIME_OMIT keeps the time of an open file");
    check(close(fd) == 0 && stat(NAME, &st) == 0 && st.st_mtime == 1234, "the time is kept at close");

    fd = start(NAME, 0);
    at[1].tv_sec = 99;
    check(futimens(fd, at) == -1 && errno == EPERM, "the time of an untouched file is refused");
    check(close(fd) == 0 && stat(NAME, &st) == 0 && st.st_mtime == 1234, "its time stays");
}

static struct writer {
    int fd, parts;
    atomic_int begun, ended;
    ssize_t written;
} job;

static void *writes(void *arg) {
    struct iovec parts[PARTS];
    for (int i = 0; i < PARTS; ++i)
        parts[i] = (struct iovec){new_data + i * (NEW / PARTS), NEW / PARTS};
    job.begun = 1;
    job.written = job.parts ? writev(job.fd, parts, PARTS) : write(job.fd, new_data, NEW);
    job.ended = 1;
    return arg;
}

/* close() in one thread while another one writes: both may not report success
 * when the data is dropped. The script slows the disk down: the write waits for
 * it, and close() comes in the middle. How long the write takes depends on the
 * disk, so a close that met it is followed by a later one, a late close by an
 * earlier one. */
static void close_during_write(int flags, int parts) {
    int met = 0;
    unsigned pause = 0; /* us */
    for (int i = 0; i < ROUNDS; ++i) {
        pthread_t thread;
        int fd = start(NAME, O_TRUNC);
        check(write(fd, old_data, OLD) == OLD && close(fd) == 0, "the old file");
        job.fd = start(NAME, flags);
        job.parts = parts;
        job.begun = job.ended = 0;
        pthread_create(&thread, NULL, writes, NULL);
        while (!job.begun)
            sched_yield();
        usleep(pause);
        int early = !job.ended;
        pause = !early ? pause / 4 : pause < 10000 ? pause * 2 + 100 : pause;
        int closed = close(job.fd), error = errno;
        pthread_join(thread, NULL);
        if (job.written != NEW)
            continue; /* The descriptor was closed first. */
        met += early;
        errno = error;
        if (flags & O_TRUNC)
            check(closed == 0 && holds(NAME, new_data, NEW), "close waits for the write");
        else
            check(closed == -1 && error == EPERM && holds(NAME, old_data, OLD),
                  "close reports that a shorter file was not kept");
    }
    printf("stored: %d of %d closes met a write (flags %d, parts %d)\n", met, ROUNDS, flags & O_TRUNC, parts);
    check(met >= ROUNDS / 4, "too few closes met a write");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    memset(old_data, 'o', OLD);
    for (unsigned i = 0; i < NEW; ++i)
        new_data[i] = (char)('a' + i % 23);
    other_closes();
    size_and_times();
    for (int parts = 0; parts < 2; ++parts) {
        close_during_write(0, parts);
        close_during_write(O_TRUNC, parts);
    }
    waiting_stats();
    unlink(NAME);
    unlink(NEXT);
    if (!failed)
        puts("stored: every close kept its file");
    puts("stored: done");
    fflush(stdout);
    _exit(failed);
}
