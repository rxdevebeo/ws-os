// File calls answered on the core of the program: same answers as on CPU 0,
// no damage from a neighbour that renames and deletes, and their speed.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x)                                                              \
    do {                                                                      \
        if (!(x)) {                                                           \
            printf("FAIL %s:%d: %s (errno %d)\n", __func__, __LINE__, #x, errno); \
            fflush(stdout);                                                   \
            _exit(1);                                                         \
        }                                                                     \
    } while (0)

enum { OUT = 32768, FILES = 200, PAYLOAD = 9000 };
static const char *top;
static char base[256];

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void make(const char *name, size_t len) {
    char path[512], data[PAYLOAD];
    for (size_t i = 0; i < sizeof data; ++i)
        data[i] = (char)('a' + i % 23);
    snprintf(path, sizeof path, "%s/%s", base, name);
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0640);
    CHECK(fd >= 0);
    CHECK(write(fd, data, len) == (ssize_t)len);
    CHECK(close(fd) == 0);
}

// Names of one file share its number and mode, and the count follows them.
static void hard_links(void) {
    struct stat a, b;
    make("one", 10);
    int fd = open("one", O_RDWR);
    CHECK(fd >= 0 && link("one", "zero") == 0);
    CHECK(chmod("one", 0751) == 0);
    CHECK(stat("one", &a) == 0 && stat("zero", &b) == 0);
    CHECK(a.st_ino == b.st_ino && a.st_nlink == 2 && b.st_nlink == 2 && b.st_mode == a.st_mode);
    struct statx x;
    CHECK(statx(AT_FDCWD, "zero", 0, STATX_BASIC_STATS, &x) == 0);
    CHECK(x.stx_ino == a.st_ino && x.stx_nlink == 2 && x.stx_mode == a.st_mode);
    CHECK(unlink("one") == 0 && fstat(fd, &a) == 0 && a.st_nlink == 1);
    // The name it was opened by is gone.
    CHECK(fchmod(fd, 0640) == 0 && stat("zero", &b) == 0 && (b.st_mode & 07777) == 0640);
    CHECK(rename("zero", "two") == 0 && stat("two", &b) == 0 && b.st_nlink == 1 && b.st_ino == a.st_ino);
    CHECK(unlink("two") == 0 && fstat(fd, &a) == 0 && a.st_nlink == 0 && a.st_ino == b.st_ino);
    CHECK(close(fd) == 0);
}

static int listed(int dir, const char *name) {
    char buf[1024];
    int found = 0;
    long n;
    CHECK(lseek(dir, 0, SEEK_SET) == 0);
    while ((n = syscall(SYS_getdents64, dir, buf, sizeof buf)) > 0)
        for (long at = 0; at < n; at += *(unsigned short *)(buf + at + 16))
            found |= strcmp(buf + at + 19, name) == 0;
    return n < 0 ? -errno : found;
}

// An open directory is the same one after a rename, whatever has its old name.
static void moved_directory(void) {
    struct stat held, now;
    CHECK(mkdir("work", 0700) == 0);
    make("work/old", 10);
    int dir = open("work", O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0 && rename("work", "done") == 0 && mkdir("work", 0755) == 0);
    make("work/new", 20);
    CHECK(listed(dir, "old") == 1 && listed(dir, "new") == 0);
    CHECK(faccessat(dir, "new", F_OK, 0) == -1 && errno == ENOENT);
    CHECK(fstatat(dir, "old", &now, 0) == 0 && now.st_size == 10);
    CHECK(fstat(dir, &held) == 0 && stat("done", &now) == 0);
    CHECK(held.st_ino == now.st_ino && held.st_mode == now.st_mode);
    CHECK(unlinkat(dir, "old", 0) == 0 && access("done/old", F_OK) == -1);
    int fd = openat(dir, "made", O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0 && close(fd) == 0 && access("done/made", F_OK) == 0);
    CHECK(unlink("done/made") == 0 && rmdir("done") == 0);
    CHECK(listed(dir, "new") == -ENOENT);
    CHECK(fstat(dir, &held) == 0 && held.st_mtime != 0);
    CHECK(fchmod(dir, 0750) == 0 && fstat(dir, &held) == 0 && (held.st_mode & 07777) == 0750);
    struct timespec set[2] = {{.tv_sec = 5}, {.tv_sec = 1234567890, .tv_nsec = 7000}};
    CHECK(futimens(dir, set) == 0 && fstat(dir, &held) == 0);
    CHECK(held.st_mtim.tv_sec == 1234567890 && held.st_mtim.tv_nsec == 7000 && held.st_ctime != 1234567890);
    set[1].tv_nsec = UTIME_OMIT;
    CHECK(futimens(dir, set) == 0 && fstat(dir, &held) == 0 && held.st_mtime == 1234567890);
    CHECK(utimensat(dir, "new", NULL, 0) == -1 && errno == ENOENT);
    CHECK(openat(dir, "new", O_RDONLY) == -1 && errno == ENOENT);
    CHECK(close(dir) == 0 && unlink("work/new") == 0 && rmdir("work") == 0);
}

// ---- Same answers on both paths -------------------------------------------
// The answer goes to a page the kernel has to provide first: CPU 0 does that,
// so the call runs there. The next one, to the same page, stays on the core.

struct call {
    long nr, a, b, c, d, e;
    int out;      // which argument is the buffer, -1 for none
};

static long run(const struct call *c, unsigned char *buf, int *err) {
    long v[5] = {c->a, c->b, c->c, c->d, c->e};
    if (c->out >= 0)
        v[c->out] = (long)buf;
    errno = 0;
    long r = syscall(c->nr, v[0], v[1], v[2], v[3], v[4]);
    *err = r < 0 ? errno : 0;
    return r;
}

static int compared;

static void same(const struct call *c, const char *what, int fd) {
    static unsigned char *cold, *warm;
    if (!cold) {
        cold = mmap(NULL, 2 * OUT, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(cold != MAP_FAILED);
        warm = cold + OUT;
    }
    CHECK(madvise(cold, OUT, MADV_DONTNEED) == 0);
    memset(warm, 0, OUT);
    int e1, e2;
    off_t at = fd >= 0 ? lseek(fd, 0, SEEK_CUR) : 0;
    long r1 = run(c, cold, &e1);
    off_t p1 = fd >= 0 ? lseek(fd, 0, SEEK_CUR) : 0;
    if (fd >= 0)
        CHECK(lseek(fd, at, SEEK_SET) == at);
    long r2 = run(c, warm, &e2);
    off_t p2 = fd >= 0 ? lseek(fd, 0, SEEK_CUR) : 0;
    if (r1 != r2 || e1 != e2 || p1 != p2 || memcmp(cold, warm, OUT) != 0) {
        printf("FAIL answers differ: call %ld %s: %ld/%d at %ld and %ld/%d at %ld\n",
               c->nr, what, r1, e1, (long)p1, r2, e2, (long)p2);
        fflush(stdout);
        _exit(1);
    }
    ++compared;
}

// /proc/self/fd/N is a link to the open file: realpath of Bun asks for it.
static void descriptor_link(const char *name, int flags, const char *after) {
    char link[64], want[512], got[512];
    int fd = open(name, flags);
    CHECK(fd >= 0);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    snprintf(want, sizeof want, "%s/%s%s", base, name, after);
    if (*after)
        CHECK(unlink(name) == 0);
    ssize_t n = readlink(link, got, sizeof got);
    CHECK(n == (ssize_t)strlen(want) && memcmp(got, want, (size_t)n) == 0);
    CHECK(readlink(link, got, 3) == 3 && memcmp(got, want, 3) == 0);
    CHECK(close(fd) == 0);
    CHECK(readlink(link, got, sizeof got) == -1 && errno == ENOENT);
}

static void descriptor_links(void) {
    descriptor_link("sub", O_RDONLY | O_DIRECTORY, "");
    descriptor_link("sub/inner", O_PATH, "");
    descriptor_link("file", O_RDWR, "");
    make("gone", 10);
    descriptor_link("gone", O_RDONLY, " (deleted)");
    char got[8];
    CHECK(readlink("/proc/self/fd/x", got, sizeof got) == -1 && errno == ENOENT);
}

// /proc/self/io: rchar, wchar, syscr, syscw. The file itself is read with one
// call, which the next reading of the counters includes.
static long io_counts(long v[4]) {
    char text[512];
    int fd = open("/proc/self/io", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, text, sizeof text - 1);
    CHECK(n > 0 && close(fd) == 0);
    text[n] = 0;
    long rest[3];
    CHECK(sscanf(text, "rchar: %ld\nwchar: %ld\nsyscr: %ld\nsyscw: %ld\nread_bytes: %ld\nwrite_bytes: %ld\ncancelled_write_bytes: %ld",
                 v, v + 1, v + 2, v + 3, rest, rest + 1, rest + 2) == 7);
    return n;
}

static void read_and_written(void) {
    static char buf[1000];
    long was[4], now[4];
    int p[2], a = open("counted", O_RDWR | O_CREAT | O_TRUNC, 0600);
    int b = open("counted2", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(a >= 0 && b >= 0 && pipe2(p, O_NONBLOCK) == 0);
    long own = io_counts(was);
    struct iovec two[] = {{buf, 5}, {buf, 7}};
    CHECK(write(a, buf, 1000) == 1000 && pwrite(a, buf, 10, 0) == 10 && writev(a, two, 2) == 12);
    CHECK(pread(a, buf, 500, 0) == 500 && read(a, buf, 100) == 0 && preadv(a, two, 2, 0) == 12);
    off_t from = 0;
    CHECK(sendfile(b, a, &from, 300) == 300);
    CHECK(write(p[1], buf, 3) == 3 && read(p[0], buf, 100) == 3);
    CHECK(read(p[0], buf, 100) == -1 && errno == EAGAIN);
    io_counts(now);
    CHECK(now[0] - was[0] == own + 500 + 12 + 300 + 3);
    CHECK(now[1] - was[1] == 1000 + 10 + 12 + 300 + 3);
    CHECK(now[2] - was[2] == 1 + 6 && now[3] - was[3] == 5);
    CHECK(close(a) == 0 && close(b) == 0 && close(p[0]) == 0 && close(p[1]) == 0);
}

static void *unwatch(void *fd) {
    usleep(50000);
    CHECK(inotify_rm_watch(*(int *)fd, 1) == 0);
    return NULL;
}

// inotify on files that nobody changes: silence, and IN_IGNORED for a removed
// watch (.NET ends its thread with it).
static void watches(void) {
    const char *file = "/lib64/ld-linux-x86-64.so.2";
    char buf[256];
    struct inotify_event e;
    int left = -1, p[2], fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    CHECK(inotify_init1(1) == -1 && errno == EINVAL);
    CHECK(inotify_add_watch(fd, "/bin", IN_CREATE | IN_MODIFY | IN_ONLYDIR) == 1);
    CHECK(inotify_add_watch(fd, "/bin/", IN_DELETE) == 1);
    CHECK(inotify_add_watch(fd, "/bin", IN_DELETE | IN_MASK_CREATE) == -1 && errno == EEXIST);
    CHECK(inotify_add_watch(fd, file, IN_MODIFY) == 2);
    CHECK(inotify_add_watch(fd, file, IN_MODIFY | IN_ONLYDIR) == -1 && errno == ENOTDIR);
    CHECK(inotify_add_watch(fd, "/bin/no-such-file", IN_MODIFY) == -1 && errno == ENOENT);
    CHECK(inotify_add_watch(fd, "/bin", 0) == -1 && errno == EINVAL);
    CHECK(inotify_add_watch(-1, "/bin", IN_MODIFY) == -1 && errno == EBADF);
    CHECK(pipe(p) == 0 && inotify_add_watch(p[0], "/bin", IN_MODIFY) == -1 && errno == EINVAL);
    CHECK(inotify_rm_watch(p[0], 1) == -1 && errno == EINVAL && inotify_rm_watch(fd, 9) == -1 && errno == EINVAL);
    struct pollfd want = {fd, POLLIN, 0};
    CHECK(read(fd, buf, sizeof buf) == -1 && errno == EAGAIN && poll(&want, 1, 0) == 0);
    CHECK(inotify_rm_watch(fd, 1) == 0 && inotify_rm_watch(fd, 1) == -1 && errno == EINVAL);
    CHECK(poll(&want, 1, 0) == 1 && want.revents == POLLIN);
    CHECK(ioctl(fd, FIONREAD, &left) == 0 && left == sizeof e);
    CHECK(read(fd, buf, 8) == -1 && errno == EINVAL && write(fd, buf, 8) == -1 && errno == EBADF);
    CHECK(read(fd, buf, sizeof buf) == sizeof e);
    memcpy(&e, buf, sizeof e);
    CHECK(e.wd == 1 && e.mask == IN_IGNORED && e.cookie == 0 && e.len == 0);
    CHECK(inotify_add_watch(fd, "/bin", IN_CREATE) == 3);
    struct utsname os;
    CHECK(uname(&os) == 0);
    if (strstr(os.release, "wsos")) {
        // Changes are not reported there: a refusal instead of silence.
        CHECK(inotify_add_watch(fd, "/tmp", IN_CREATE) == -1 && errno == ENOSYS);
        CHECK(inotify_add_watch(fd, "/bin", IN_OPEN) == -1 && errno == ENOSYS);
    }
    CHECK(close(fd) == 0 && close(p[0]) == 0 && close(p[1]) == 0);
    // A thread asleep in read wakes up for the removed watch.
    pthread_t other;
    CHECK((fd = inotify_init()) >= 0 && inotify_add_watch(fd, "/bin", IN_CREATE) == 1);
    CHECK(pthread_create(&other, NULL, unwatch, &fd) == 0);
    CHECK(read(fd, buf, sizeof buf) == sizeof e);
    memcpy(&e, buf, sizeof e);
    CHECK(e.wd == 1 && e.mask == IN_IGNORED);
    CHECK(pthread_join(other, NULL) == 0 && close(fd) == 0);
}

static void answers(int dir) {
    static char deep[5000], name300[320];
    memset(name300, 'n', 300);
    memset(deep, '/', 4500);
    // On Linux the link count of /proc is the number of processes: any of them
    // that starts between two calls changes the answer.
    const char *proc = access("/proc/1/ns", F_OK) == 0 ? "/proc/sys" : "/proc";
    const char *paths[] = {
        "", ".", "..", "/", "/tmp", "/tmp/", "file", "file/", "file/x", "file/.",
        "sub", "sub/", "sub/.", "sub/..", "sub/../file", "sub/inner", "./sub//inner",
        "missing", "missing/", "missing/x", "link", "link/", "tolink", "todir",
        "todir/", "todir/inner", "dangling", "dangling/", "loop", "loop/x",
        "empty", "/bin", "/lib64/ld-linux-x86-64.so.2", "/etc/passwd", "/etc/hosts",
        "/etc", "/proc/self/exe", "/dev/null", "/dev/zero", "/run", "/run/x",
        "/sys/wsos/nothing", proc, name300, deep, "../../../../tmp",
    };
    int fds[] = {AT_FDCWD, dir, -1, 0, 9999};
    for (size_t p = 0; p < sizeof paths / sizeof *paths; ++p) {
        const char *path = paths[p];
        long a = (long)path;
        for (int follow = 0; follow < 2; ++follow) {
            struct call c = {follow ? SYS_stat : SYS_lstat, a, 0, 0, 0, 0, 1};
            same(&c, path, -1);
        }
        for (size_t f = 0; f < sizeof fds / sizeof *fds; ++f)
            for (int flags = 0; flags < 4; ++flags) {
                long at = (flags & 1 ? AT_SYMLINK_NOFOLLOW : 0) |
                          (flags & 2 ? AT_EMPTY_PATH : 0);
                struct call c = {SYS_newfstatat, fds[f], a, 0, at, 0, 2};
                same(&c, path, -1);
                struct call x = {SYS_statx, fds[f], a, at, STATX_BASIC_STATS, 0, 4};
                same(&x, path, -1);
            }
        for (int size = -1; size < 9; size += 4) {
            struct call c = {SYS_readlink, a, 0, size, 0, 0, 1};
            same(&c, path, -1);
            struct call d = {SYS_readlinkat, dir, a, 0, size, 0, 2};
            same(&d, path, -1);
        }
        // No buffer: the second answer is compared with stat instead.
        struct stat st;
        int there = stat(path, &st) == 0;
        for (int i = 0; i < 2; ++i) {
            CHECK((access(path, F_OK) == 0) == there);
            if (there && !S_ISDIR(st.st_mode) && !(st.st_mode & 0111))
                CHECK(access(path, X_OK) == -1 && errno == EACCES);
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            CHECK((fd >= 0) == there);
            if (fd < 0)
                continue;
            CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
            struct stat now;
            CHECK(fstat(fd, &now) == 0 && now.st_mode == st.st_mode);
            CHECK(close(fd) == 0 && close(fd) == -1 && errno == EBADF);
            fd = open(path, O_RDONLY | O_DIRECTORY);
            CHECK((fd >= 0) == S_ISDIR(st.st_mode));
            if (fd >= 0)
                close(fd);
            else
                CHECK(errno == ENOTDIR);
        }
    }
    for (int i = 0; i < 2; ++i)
        CHECK(open("link", O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);

    const char *files[] = {"file", "empty", "/lib64/ld-linux-x86-64.so.2", "sub", "."};
    long sizes[] = {0, 1, 100, 4096, 9000, OUT};
    long from[] = {0, 1, 4095, 8999, 9000, 100000, -1, INT64_MAX};
    for (size_t f = 0; f < sizeof files / sizeof *files; ++f) {
        int fd = open(files[f], O_RDONLY);
        CHECK(fd >= 0);
        struct call st = {SYS_fstat, fd, 0, 0, 0, 0, 1};
        same(&st, files[f], -1);
        for (size_t p = 0; p < sizeof from / sizeof *from; ++p)
            for (size_t s = 0; s < sizeof sizes / sizeof *sizes; ++s) {
                struct call pr = {SYS_pread64, fd, 0, sizes[s], from[p], 0, 1};
                same(&pr, files[f], fd);
                lseek(fd, from[p] < 0 ? 0 : from[p], SEEK_SET);
                struct call rd = {SYS_read, fd, 0, sizes[s], 0, 0, 1};
                same(&rd, files[f], fd);
            }
        CHECK(lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL);
        CHECK(lseek(fd, 0, 77) == -1 && errno == EINVAL);
        struct termios tio;
        CHECK(ioctl(fd, TCGETS, &tio) == -1 && errno == ENOTTY);
        CHECK(lseek(fd, 0, SEEK_SET) == 0);
        for (int i = 0; i < 20; ++i) {
            struct call ls = {SYS_getdents64, fd, 0, i % 2 ? 300 : 90, 0, 0, 1};
            same(&ls, files[f], fd);
        }
        CHECK(lseek(fd, 0, SEEK_SET) == 0);
        struct call tiny = {SYS_getdents64, fd, 0, 8, 0, 0, 1};
        same(&tiny, files[f], fd);
        close(fd);
    }
    for (int size = 0; size < 64; size += 9) {
        struct call c = {SYS_getcwd, 0, size, 0, 0, 0, 0};
        same(&c, "cwd", -1);
    }
    int wr = open("file", O_WRONLY);
    char byte;
    for (int i = 0; i < 2; ++i)
        CHECK(read(wr, &byte, 1) == -1 && errno == EBADF);
    close(wr);
    // An open file outlives its name, and so does what it reports.
    make("gone", 5000);
    int fd = open("gone", O_RDONLY);
    CHECK(fd >= 0 && unlink("gone") == 0);
    struct call st = {SYS_fstat, fd, 0, 0, 0, 0, 1};
    same(&st, "deleted", -1);
    struct call rd = {SYS_read, fd, 0, 8000, 0, 0, 1};
    same(&rd, "deleted", fd);
    CHECK(close(fd) == 0);
}

// A directory that changes between two portions of its list: every name that
// stays is reported once.
static void portions(void) {
    enum { N = 60 };
    char name[64], buf[200];
    int seen[N] = {0};
    CHECK(mkdir("scan", 0755) == 0);
    for (int i = 0; i < N; ++i) {
        snprintf(name, sizeof name, "scan/n%02d", i);
        make(name, 1);
    }
    int fd = open("scan", O_RDONLY | O_DIRECTORY), extra = 0;
    CHECK(fd >= 0);
    for (long n; (n = syscall(SYS_getdents64, fd, buf, sizeof buf)) != 0;) {
        CHECK(n > 0);
        for (long at = 0; at < n;) {
            // struct linux_dirent64: d_reclen at 16, d_name at 19.
            unsigned short len;
            memcpy(&len, buf + at + 16, sizeof len);
            const char *found = buf + at + 19;
            at += len;
            int i;
            if (sscanf(found, "n%02d", &i) != 1)
                continue;
            CHECK(++seen[i] == 1);
            // Names before this place go away and appear.
            if (i % 3 == 0) {
                snprintf(name, sizeof name, "scan/n%02d", i);
                CHECK(unlink(name) == 0);
            }
            if (i % 10 == 0)
                for (int k = 0; k < 7; ++k) {
                    snprintf(name, sizeof name, "scan/a%03d", extra++);
                    make(name, 1);
                }
        }
    }
    for (int i = 0; i < N; ++i)
        CHECK(seen[i] == 1);
    close(fd);
}

// ---- One position in two threads --------------------------------------------
// A long write goes in pieces, but nobody sees or moves the position between
// them: neither lseek nor read, wherever they are served.

// Together they fit in the half of /tmp a program gets with 1 GiB of memory.
enum { LONG = 5 << 19, WRITES = 2, HOLE = 24 << 20, ROUNDS = 20 };
static int one_fd, one_reads, one_round;
static atomic_int written;

static void *long_writer(void *arg) {
    char *data = arg;
    for (int i = 0; i < WRITES; ++i) {
        ssize_t n = write(one_fd, data, LONG);
        if (n != LONG) {
            printf("FAIL a write of %d bytes returned %zd (errno %d), round %d, write %d\n",
                   LONG, n, errno, one_round, i);
            fflush(stdout);
            _exit(1);
        }
    }
    atomic_store(&written, 1);
    return NULL;
}

static void shared_position(void) {
    char *data = malloc(LONG), byte;
    CHECK(data);
    memset(data, 'w', LONG);
    for (int round = 0; round < ROUNDS; ++round) {
        int reading = round % 2;
        one_round = round;
        CHECK((one_fd = open("position", O_CREAT | O_TRUNC | O_RDWR, 0600)) >= 0);
        CHECK(ftruncate(one_fd, HOLE) == 0);
        atomic_store(&written, 0);
        pthread_t t;
        CHECK(pthread_create(&t, NULL, long_writer, data) == 0);
        one_reads = 0;
        while (!atomic_load(&written))
            if (!reading) {
                off_t at = lseek(one_fd, 0, SEEK_CUR);
                if (at % LONG != 0) {
                    printf("FAIL position %ld in the middle of a write, round %d\n", (long)at, round);
                    fflush(stdout);
                    usleep(200000);
                    _exit(1);
                }
            } else if (one_reads < 1 << 20) {
                byte = 1;
                CHECK(read(one_fd, &byte, 1) == 1 && byte == 0);
                ++one_reads;
            }
        CHECK(pthread_join(t, NULL) == 0);
        off_t end = lseek(one_fd, 0, SEEK_CUR);
        CHECK(end == (off_t)LONG * WRITES + one_reads);
        // The bytes of one write lie together.
        long together = 0;
        for (off_t at = 0; at < end;) {
            ssize_t n = pread(one_fd, data, LONG, at);
            CHECK(n > 0);
            for (ssize_t i = 0; i < n && at < end; ++i, ++at)
                if (data[i] == 'w') {
                    ++together;
                } else {
                    CHECK(together % LONG == 0);
                    together = 0;
                }
        }
        CHECK(together % LONG == 0);
        memset(data, 'w', LONG);
        CHECK(close(one_fd) == 0 && unlink("position") == 0);
    }
    free(data);
}

// ---- Next to a neighbour that changes names --------------------------------

static atomic_int stop;
static atomic_long reads, lists;

static void *changer(void *arg) {
    (void)arg;
    for (int i = 0; !atomic_load(&stop); ++i) {
        CHECK(rename("busy/moving", "busy/moved") == 0);
        CHECK(rename("busy/moved", "busy/moving") == 0);
        int fd = open("busy/new", O_CREAT | O_WRONLY | O_TRUNC, 0600);
        CHECK(fd >= 0 && write(fd, "0123456789", 10) == 10 && close(fd) == 0);
        CHECK(rename("busy/new", "busy/stable") == 0);
        CHECK(unlink("busy/moving/victim") == 0);
        CHECK(link("file", "busy/moving/victim") == 0);
    }
    return NULL;
}

static void *reader(void *arg) {
    unsigned seed = (unsigned)(uintptr_t)arg;
    static const char *names[] = {"busy/stable", "busy/moving/victim",
                                  "busy/moved/victim", "busy/moving/kept",
                                  "busy/moved/kept"};
    char data[PAYLOAD + 1];
    while (!atomic_load(&stop)) {
        const char *name = names[rand_r(&seed) % 5];
        struct stat st;
        if (stat(name, &st) == 0)
            CHECK(st.st_size == 10 || st.st_size == 100 || st.st_size == PAYLOAD);
        else
            CHECK(errno == ENOENT && name != names[0]);
        int fd = open(name, O_RDONLY);
        if (fd < 0) {
            CHECK(errno == ENOENT && name != names[0]);
        } else {
            CHECK(fstat(fd, &st) == 0);
            ssize_t n = read(fd, data, sizeof data);
            CHECK(n == st.st_size);
            for (ssize_t i = 0; i < n && n != 10; ++i)
                CHECK(data[i] == (char)('a' + i % 23));
            CHECK(n != 10 || memcmp(data, "0123456789", 10) == 0);
            CHECK(close(fd) == 0);
            atomic_fetch_add(&reads, 1);
        }
        DIR *d = opendir("busy");
        CHECK(d);
        int stable = 0;
        for (struct dirent *e; (e = readdir(d));)
            stable += strcmp(e->d_name, "stable") == 0;
        CHECK(stable == 1);
        CHECK(closedir(d) == 0);
        atomic_fetch_add(&lists, 1);
    }
    return NULL;
}

// A lock taken while another thread closes the descriptor must not stay.
static void *locker(void *arg) {
    (void)arg;
    while (!atomic_load(&stop)) {
        int fd = open("locked", O_RDWR);
        CHECK(fd >= 0);
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        int r = fcntl(fd, F_SETLK, &l);
        CHECK(r == 0 || errno == EBADF);
        CHECK(close(fd) == 0);
    }
    return NULL;
}

// One directory descriptor in two threads: here the list goes to pages that
// are not there yet, so CPU 0 answers, and in `mover` to a page that is.
static int common;
static void *filler(void *arg) {
    (void)arg;
    enum { SIZE = 1 << 20 };
    while (!atomic_load(&stop)) {
        char *map = mmap(NULL, SIZE, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(map != MAP_FAILED);
        for (int i = 0; i < SIZE && !atomic_load(&stop); i += 4096) {
            long n = syscall(SYS_getdents64, common, map + i, 100);
            CHECK(n >= 0);
            if (n == 0)
                CHECK(lseek(common, 0, SEEK_SET) == 0);
        }
        CHECK(munmap(map, SIZE) == 0);
    }
    return NULL;
}

static void *mover(void *arg) {
    (void)arg;
    char buf[100];
    while (!atomic_load(&stop)) {
        CHECK(lseek(common, 0, SEEK_CUR) >= 0);
        CHECK(syscall(SYS_getdents64, common, buf, sizeof buf) >= 0);
    }
    return NULL;
}

static void races(int seconds) {
    CHECK(mkdir("busy", 0755) == 0 && mkdir("busy/moving", 0755) == 0);
    make("busy/stable", 100);
    make("busy/moving/kept", 100);
    make("locked", 1);
    CHECK(link("file", "busy/moving/victim") == 0);
    CHECK((common = open("many", O_RDONLY | O_DIRECTORY)) >= 0);
    pthread_t t[7];
    CHECK(pthread_create(&t[0], NULL, changer, NULL) == 0);
    for (uintptr_t i = 1; i < 4; ++i)
        CHECK(pthread_create(&t[i], NULL, reader, (void *)i) == 0);
    CHECK(pthread_create(&t[4], NULL, locker, NULL) == 0);
    CHECK(pthread_create(&t[5], NULL, filler, NULL) == 0);
    CHECK(pthread_create(&t[6], NULL, mover, NULL) == 0);
    sleep((unsigned)seconds);
    atomic_store(&stop, 1);
    for (int i = 0; i < 7; ++i)
        CHECK(pthread_join(t[i], NULL) == 0);
    close(common);
    int fd = open("file", O_RDONLY);
    CHECK(fd >= 0 && fd < 10); // no descriptor was lost
    close(fd);
    printf("races ok: %ld reads, %ld lists\n", atomic_load(&reads), atomic_load(&lists));
}

// ---- Speed ------------------------------------------------------------------

enum kind { STAT, MISS, ACCESS, OPEN, READ, LIST, STATAT, KINDS };
static const char *kinds[KINDS] = {"stat", "stat-missing", "access",
                                   "open-fstat-close", "pread-4k", "list-200",
                                   "fstatat-dir"};
static pthread_barrier_t line;
static int kind, millis;
static atomic_long done;

static void *speed(void *arg) {
    int me = (int)(uintptr_t)arg;
    char path[64], buf[OUT];
    struct stat st;
    memset(buf, 1, sizeof buf);
    int fd = open("file", O_RDONLY), dir = open("many", O_RDONLY);
    CHECK(fd >= 0 && dir >= 0);
    pthread_barrier_wait(&line);
    uint64_t end = now_ns() + (uint64_t)millis * 1000000u;
    long n = 0;
    for (; n % 16 || now_ns() < end; ++n) {
        snprintf(path, sizeof path, "many/f%d", (int)((n * 7 + me * 31) % FILES));
        switch (kind) {
        case STAT: CHECK(stat(path, &st) == 0); break;
        case MISS: path[0] = 'x'; CHECK(stat(path, &st) == -1); break;
        case ACCESS: CHECK(access(path, R_OK) == 0); break;
        case OPEN: {
            int f = open(path, O_RDONLY);
            CHECK(f >= 0 && fstat(f, &st) == 0 && close(f) == 0);
            break;
        }
        case READ: CHECK(pread(fd, buf, 4096, 0) == 4096); break;
        case LIST:
            CHECK(lseek(dir, 0, SEEK_SET) == 0);
            while (syscall(SYS_getdents64, dir, buf, sizeof buf) > 0) {}
            break;
        case STATAT:
            CHECK(fstatat(dir, path + sizeof "many", &st, 0) == 0);
            break;
        }
    }
    atomic_fetch_add(&done, n);
    close(fd);
    close(dir);
    return NULL;
}

static double metric(const char *name) {
    static char text[1 << 18];
    int fd = open("/sys/wsos/metrics", O_RDONLY);
    if (fd < 0)
        return 0;
    size_t len = 0;
    for (ssize_t n; (n = read(fd, text + len, sizeof text - 1 - len)) > 0;)
        len += (size_t)n;
    text[len] = 0;
    close(fd);
    char *at = strstr(text, name);
    while (at && at[strlen(name)] != ' ')
        at = strstr(at + 1, name);
    return at ? strtod(at + strlen(name), NULL) : 0;
}

static void measure(int threads) {
    for (kind = 0; kind < KINDS; ++kind) {
        pthread_t t[8];
        pthread_barrier_init(&line, NULL, (unsigned)threads);
        atomic_store(&done, 0);
        double all = metric("user_syscalls"), ap = metric("ap_syscalls");
        for (int i = 0; i < threads; ++i)
            CHECK(pthread_create(&t[i], NULL, speed, (void *)(uintptr_t)i) == 0);
        for (int i = 0; i < threads; ++i)
            CHECK(pthread_join(t[i], NULL) == 0);
        all = metric("user_syscalls") - all;
        ap = metric("ap_syscalls") - ap;
        long n = atomic_load(&done);
        printf("speed threads=%d %s: %ld ns each, %ld per second, on own core %d%%\n",
               threads, kinds[kind], (long)millis * 1000000 * threads / n,
               n * 1000 / millis, all > 0 ? (int)(ap * 100 / all) : -1);
        fflush(stdout);
        pthread_barrier_destroy(&line);
    }
}

// Closing the last descriptor drops the locks of the open file. PHP keeps its
// session file locked this way: a lock left behind stops the next request.
static void locks_end_with_file(void) {
    for (int i = 0; i < 4; ++i) {
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        int fd = open("file", O_RDWR);
        CHECK(fd >= 0);
        CHECK((i & 1 ? fcntl(fd, F_OFD_SETLK, &l) : flock(fd, LOCK_EX | LOCK_NB)) == 0);
        int other = open("file", O_RDWR);
        CHECK(other >= 0);
        CHECK((i & 1 ? fcntl(other, F_OFD_SETLK, &l) : flock(other, LOCK_EX | LOCK_NB)) == -1);
        CHECK(errno == EAGAIN);
        CHECK(close(fd) == 0);
        CHECK((i & 1 ? fcntl(other, F_OFD_SETLK, &l) : flock(other, LOCK_EX | LOCK_NB)) == 0);
        CHECK(close(other) == 0);
    }
}

int main(int argc, char **argv) {
    top = argc > 1 ? argv[1] : "/tmp";
    int seconds = argc > 2 ? atoi(argv[2]) : 5;
    millis = argc > 3 ? atoi(argv[3]) : 500;
    snprintf(base, sizeof base, "%s/file-calls", top);
    CHECK(mkdir(base, 0755) == 0 && chdir(base) == 0);
    CHECK(mkdir("sub", 0755) == 0 && mkdir("many", 0755) == 0);
    make("file", PAYLOAD);
    make("empty", 0);
    make("sub/inner", 10);
    CHECK(symlink("file", "link") == 0 && symlink("link", "tolink") == 0);
    CHECK(symlink("sub", "todir") == 0 && symlink("nowhere", "dangling") == 0);
    CHECK(symlink("loop", "loop") == 0);
    for (int i = 0; i < FILES; ++i) {
        char name[32];
        snprintf(name, sizeof name, "many/f%d", i);
        make(name, 100);
    }
    if (seconds) { // 0: speed only
        int dir = open("sub", O_RDONLY | O_DIRECTORY);
        CHECK(dir >= 0);
        // Twice: the first call of each number may still go to CPU 0.
        answers(dir);
        answers(dir);
        descriptor_links();
        for (int i = 0; i < 2; ++i) {
            hard_links();
            moved_directory();
        }
        watches();
        // Twice, for the same reason.
        read_and_written();
        read_and_written();
        portions();
        shared_position();
        locks_end_with_file();
        close(dir);
        printf("answers ok: %d compared\n", compared);
        fflush(stdout);
        races(seconds);
    }
    measure(1);
    measure(2);
    measure(3);
    puts("file calls: done");
    return 0;
}
