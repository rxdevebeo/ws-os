/* Calls that wait in the middle of a transfer while another thread moves the
 * shared position of the file or puts another file under its number, for
 * tools/test-files.sh and tools/test-db.sh. The argument is the directory of
 * the source files. Every check runs: a failed one is a line of its own.
 *
 * Linux itself fails four of these checks: its sendfile and splice do not take
 * turns, and it finds out that the offset is read-only after the transfer.
 *
 * A word of a source file is its own place in the file and the mark of the
 * file, so the data tells where it came from. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define MOST (24u << 20)
#define PIECE (64u << 10)
#define LONG (4u << 20)

static int failed;
static const char *dir;
static char first[64], second[64];
static uint64_t words[MOST / 8 + 1];
/* Of a source file: /tmp is smaller. */
static size_t size = MOST;

static void check(int ok, const char *what, const char *how) {
    if (!ok) {
        printf("position: FAIL %s %s: %s (errno %d)\n", dir, how, what, errno);
        failed = 1;
    }
}

static void make(const char *name, uint64_t mark) {
    for (uint64_t i = 0; i < size / 8; ++i)
        words[i] = mark << 56 | i * 8;
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    size_t done = 0;
    ssize_t n = 0;
    while (fd >= 0 && done < size && (n = write(fd, (char *)words + done, size - done)) > 0)
        done += (size_t)n;
    if (fd < 0 || done != size || close(fd) != 0) {
        printf("position: FAIL make %s: %s\n", name, strerror(errno));
        exit(1);
    }
}

/* Where `len` bytes of `data` start in the file `mark`; -1: not one piece. */
static int64_t place(const uint64_t *data, size_t len, uint64_t mark) {
    for (size_t i = 0; i < len / 8; ++i)
        if (data[i] != data[0] + i * 8)
            return -1;
    return len && data[0] >> 56 == mark ? (int64_t)(data[0] & 0xffffffffffffff) : -1;
}

enum how { SENDFILE, SPLICE };
static const char *const names[] = {"sendfile", "splice"};

static struct send {
    enum how how;
    int out, in, named;
    ssize_t sent;
    int error;
    atomic_int begun, ended;
} jobs[2];

static void *sends(void *arg) {
    struct send *s = arg;
    off64_t at = 0, *ptr = s->named ? &at : NULL;
    s->begun = 1;
    s->sent = s->how == SENDFILE ? sendfile(s->out, s->in, ptr, PIECE)
                                 : splice(s->in, ptr, s->out, NULL, PIECE, 0);
    s->error = errno;
    s->ended = 1;
    return NULL;
}

/* A full socket or pipe: the transfer waits until drain(). */
static size_t full(enum how how, int ends[2]) {
    static const char junk[4096];
    size_t total = 0;
    ssize_t n;
    if ((how == SENDFILE ? socketpair(AF_UNIX, SOCK_STREAM, 0, ends) : pipe(ends)) != 0)
        exit(2);
    int out = how == SENDFILE ? ends[0] : ends[1];
    int in = how == SENDFILE ? ends[1] : ends[0];
    ends[0] = out;
    ends[1] = in;
    fcntl(out, F_SETFL, O_NONBLOCK);
    while ((n = write(out, junk, sizeof junk)) > 0)
        total += (size_t)n;
    fcntl(out, F_SETFL, 0);
    return total;
}

static int drain(int fd, void *to, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, (char *)to + done, len - done);
        if (n <= 0)
            return 0;
        done += (size_t)n;
    }
    return 1;
}

enum change { SEEK, REPLACE };

/* The position moves, or the number goes to another file, while the transfer
 * waits for its reader. */
static void waiting_send(enum how how, enum change change, int named) {
    pthread_t thread;
    int ends[2], in = open(first, O_RDONLY);
    size_t junk = full(how, ends);
    struct send *s = &jobs[0];
    *s = (struct send){.how = how, .out = ends[0], .in = in, .named = named};
    pthread_create(&thread, NULL, sends, s);
    usleep(300000);
    check(!s->ended, "the transfer does not wait", names[how]);
    int keep = dup(in);
    if (change == SEEK) {
        /* A place that is not in memory yet. */
        off_t far = (off_t)(size / 12 * (10 + how));
        check(lseek(in, far, SEEK_SET) == far, "lseek", names[how]);
    } else {
        int other = open(second, O_RDONLY);
        check(dup2(other, in) == in, "dup2", names[how]);
        close(other);
    }
    check(drain(ends[1], words, junk), "drain", names[how]);
    pthread_join(thread, NULL);
    errno = s->error;
    check(s->sent > 0, change == SEEK ? "it fails after lseek" : "it fails after dup2", names[how]);
    if (s->sent > 0 && drain(ends[1], words, (size_t)s->sent)) {
        int64_t from = place(words, (size_t)s->sent, 1);
        check(from >= 0, change == SEEK ? "the data is not one piece" : "the data is of another file", names[how]);
        check(named || lseek(keep, 0, SEEK_CUR) == from + s->sent, "the position is not after the data", names[how]);
    }
    close(keep);
    close(in);
    close(ends[0]);
    close(ends[1]);
}

/* Two transfers with one position never send the same bytes. */
static void two_sends(enum how how) {
    pthread_t threads[2];
    int ends[2][2], in = open(first, O_RDONLY);
    size_t junk[2];
    int64_t from[2] = {-1, -1};
    for (int i = 0; i < 2; ++i) {
        junk[i] = full(how, ends[i]);
        jobs[i] = (struct send){.how = how, .out = ends[i][0], .in = in};
        pthread_create(&threads[i], NULL, sends, &jobs[i]);
    }
    usleep(300000);
    for (int i = 0; i < 2; ++i) {
        check(drain(ends[i][1], words, junk[i]), "drain", names[how]);
        pthread_join(threads[i], NULL);
        errno = jobs[i].error;
        check(jobs[i].sent > 0, "one of two transfers fails", names[how]);
        if (jobs[i].sent > 0 && drain(ends[i][1], words, (size_t)jobs[i].sent))
            from[i] = place(words, (size_t)jobs[i].sent, 1);
        close(ends[i][0]);
        close(ends[i][1]);
    }
    check(from[0] >= 0 && from[1] >= 0 && from[0] != from[1], "two transfers sent the same bytes", names[how]);
    check(lseek(in, 0, SEEK_CUR) == jobs[0].sent + jobs[1].sent, "the position lost a transfer", names[how]);
    close(in);
}

/* A slow disk: the number goes to another file while the call reads it. */
static struct cold {
    int in, out;
    off64_t at;
    ssize_t got;
    int error;
    atomic_int begun, ended;
} cold;

static void *cold_reads(void *arg) {
    cold.begun = 1;
    cold.got = cold.out < 0 ? read(cold.in, words, PIECE)
                            : copy_file_range(cold.in, NULL, cold.out, NULL, PIECE, 0);
    cold.error = errno;
    cold.ended = 1;
    return arg;
}

static void waiting_read(int copies) {
    const char *how = copies ? "copy_file_range" : "read";
    int met = 0;
    for (int i = 0; i < 8; ++i) {
        pthread_t thread;
        int other = open(second, O_RDONLY);
        cold = (struct cold){.in = open(first, O_RDONLY), .out = -1, .at = (off64_t)(size / 20 * (1 + 2 * i + copies)) & -4096};
        if (copies)
            cold.out = open("/tmp/shared-position", O_RDWR | O_CREAT | O_TRUNC, 0600);
        lseek(cold.in, cold.at, SEEK_SET);
        lseek(other, cold.at, SEEK_SET);
        pthread_create(&thread, NULL, cold_reads, NULL);
        while (!cold.begun)
            usleep(100);
        usleep(2000);
        int early = !cold.ended;
        dup2(other, cold.in);
        early = early && !cold.ended;
        pthread_join(thread, NULL);
        met += early;
        errno = cold.error;
        check(cold.got > 0, "it fails after dup2", how);
        if (copies && cold.got > 0)
            check(pread(cold.out, words, (size_t)cold.got, 0) == cold.got, "read the copy", how);
        if (early && cold.got > 0)
            check(place(words, (size_t)cold.got, 1) == cold.at, "the data is of another file", how);
        close(other);
        close(cold.in);
        if (copies)
            close(cold.out);
    }
    printf("position: %s %s: %d of 8 met a read of the disk\n", dir, how, met);
}

/* Copies into files that are being written: these calls wait for the disk
 * between the data and the position. */
static int shared;

static void *copies(void *arg) {
    ssize_t n;
    while ((n = sendfile(*(int *)arg, shared, NULL, 1 << 20)) > 0)
        ;
    check(n == 0, "a copy fails", "sendfile");
    return NULL;
}

static void *long_reads(void *arg) {
    ssize_t *got = arg;
    *got = read(shared, words, LONG);
    return NULL;
}

static void two_copies(const char *source, int reader) {
    static char seen[MOST / 4096], part[4096];
    const char *how = reader ? "sendfile and read" : "two of sendfile";
    const char *out_names[2] = {"/files/copy-1", "/files/copy-2"};
    int out[2];
    ssize_t got = 0;
    pthread_t threads[2];
    size_t total = 0, twice = 0;
    memset(seen, 0, sizeof seen);
    shared = open(source, O_RDONLY);
    for (int i = 0; i < 2; ++i)
        out[i] = open(out_names[i], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pthread_create(&threads[0], NULL, copies, &out[0]);
    if (reader)
        usleep(20000);
    pthread_create(&threads[1], NULL, reader ? long_reads : copies, reader ? (void *)&got : &out[1]);
    for (int i = 0; i < 2; ++i)
        pthread_join(threads[i], NULL);
    for (int i = 0; i < 2; ++i) {
        check(close(out[i]) == 0, "close", how);
        int fd = open(out_names[i], O_RDONLY);
        while (read(fd, part, sizeof part) == sizeof part) {
            int64_t at = place((uint64_t *)part, sizeof part, 1);
            total += sizeof part;
            twice += at < 0 || seen[at / 4096]++;
        }
        close(fd);
        unlink(out_names[i]);
    }
    if (reader && got > 0) {
        check(place(words, (size_t)got, 1) >= 0, "a copy took bytes out of the middle of a read", how);
        total += (size_t)got;
    }
    check(twice == 0, "bytes were copied twice", how);
    check(total == size, "bytes were lost", how);
    close(shared);
}

/* A call that fails leaves the position where it was. */
static void refused(void) {
    char *page = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(page + 8192, 4096, PROT_NONE);
    int fd = open(first, O_RDONLY);
    struct iovec parts[2] = {{page, 4096}, {page + 4096, 8192}};
    /* Linux gives the part that fits, WS-OS gives nothing. */
    ssize_t n = read(fd, page + 4096, 8192);
    check(lseek(fd, 0, SEEK_CUR) == (n > 0 ? n : 0), "a failed read moved the position", "read");
    lseek(fd, 0, SEEK_SET);
    n = readv(fd, parts, 2);
    check(n > 0 && lseek(fd, 0, SEEK_CUR) == n, "the position is not after the data", "readv");

    int ends[2];
    char byte;
    socketpair(AF_UNIX, SOCK_STREAM, 0, ends);
    *(off64_t *)page = 0;
    mprotect(page, 4096, PROT_READ);
    check(sendfile(ends[0], fd, (off64_t *)page, 4096) == -1 && errno == EFAULT, "a read-only offset is taken", "sendfile");
    check(recv(ends[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN, "it failed after the data was sent", "sendfile");
    close(ends[0]);
    close(ends[1]);
    close(fd);

    mkdir("/tmp/names", 0700);
    for (int i = 0; i < 20; ++i) {
        char name[32];
        snprintf(name, sizeof name, "/tmp/names/%d", i);
        close(open(name, O_WRONLY | O_CREAT, 0600));
    }
    fd = open("/tmp/names", O_RDONLY | O_DIRECTORY);
    check(syscall(SYS_getdents64, fd, page, 4096) == -1 && errno == EFAULT, "a read-only buffer is taken", "getdents64");
    int count = 0;
    DIR *names_dir = fdopendir(fd);
    while (names_dir && readdir(names_dir))
        ++count;
    check(count == 22, "a failed call lost names", "getdents64");
    closedir(names_dir);
    munmap(page, 3 * 4096);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    dir = argc > 1 ? argv[1] : "/tmp";
    int files = strcmp(dir, "/files") == 0, db = strcmp(dir, "/db") == 0;
    snprintf(first, sizeof first, "%s/position-1", dir);
    snprintf(second, sizeof second, "%s/position-2", dir);
    if (!files && !db)
        size = 6u << 20;
    make(first, 1);
    make(second, 2);
    if (!db) {
        waiting_read(0);
        waiting_read(1);
    }
    for (enum how how = SENDFILE; how <= (db ? SENDFILE : SPLICE); ++how) {
        waiting_send(how, SEEK, 0);
        waiting_send(how, REPLACE, 0);
        waiting_send(how, REPLACE, 1);
        two_sends(how);
    }
    if (files) {
        two_copies(first, 0);
        two_copies(first, 1);
        size = 12u << 20;
        make("/tmp/position", 1);
        two_copies("/tmp/position", 0);
        two_copies("/tmp/position", 1);
        unlink("/tmp/position");
    }
    refused();
    unlink(first);
    unlink(second);
    if (!failed)
        printf("position: %s: every call kept its file and place\n", dir);
    puts("position: done");
    fflush(stdout);
    _exit(failed);
}
