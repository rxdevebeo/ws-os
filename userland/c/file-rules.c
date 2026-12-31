// Rules of names, directories, pipes and epoll that programs take for granted:
// which file a name leads to after a rename, what an error leaves behind, who
// gets the bytes of a pipe. For tools/test-file-rules.sh: the program passes on
// Linux as it is. Every rule is checked: a broken one is a line of its own.
//   file-rules DIRECTORY...   (a tree of Linux, /files or /db)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int bad;
static const char *area = "";
static int links, stored; // links: has symbolic and hard links; stored: /files

#define RULE(x)                                                                  \
    do {                                                                         \
        errno = 0;                                                               \
        if (!(x)) {                                                              \
            printf("WRONG %s %s:%d: %s (errno %d)\n", area, __func__, __LINE__, #x, errno); \
            fflush(stdout);                                                      \
            bad++;                                                               \
        }                                                                        \
    } while (0)
#define FAILS(x, e) RULE((x) == -1 && errno == (e))

static void put(int dir, const char *name, const char *text) {
    int fd = openat(dir, name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text) || close(fd)) {
        printf("WRONG %s cannot write %s (errno %d)\n", area, name, errno);
        bad++;
    }
}

static int holds(int dir, const char *name, const char *text) {
    char got[64] = "";
    int fd = openat(dir, name, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, got, sizeof got - 1);
    close(fd);
    return n == (ssize_t)strlen(text) && !memcmp(got, text, n);
}

static int listed(int dir, const char *name) {
    char buf[4096];
    int found = 0;
    lseek(dir, 0, SEEK_SET);
    for (long n; (n = syscall(SYS_getdents64, dir, buf, sizeof buf)) > 0;)
        for (long at = 0; at < n;) {
            struct dirent64 *d = (void *)(buf + at);
            found |= !strcmp(d->d_name, name);
            at += d->d_reclen;
        }
    return found;
}

// Taking every free number; returns how many were taken.
static int fill_numbers(int from, int *taken, int max) {
    int n = 0;
    while (n < max && (taken[n] = dup(from)) >= 0) n++;
    return n;
}

static int numbers[1 << 20];

// An open that fails for want of a number changes nothing.
static void no_number_left(void) {
    struct stat st;
    put(AT_FDCWD, "report", "keep me");
    int fd = open("report", O_RDONLY);
    int n = fill_numbers(fd, numbers, 1 << 20);
    RULE(n > 0);
    FAILS(open("report", O_WRONLY | O_TRUNC), EMFILE);
    RULE(fstat(fd, &st) == 0 && st.st_size == 7);
    FAILS(open("fresh", O_WRONLY | O_CREAT | O_EXCL, 0600), EMFILE);
    if (!stored) FAILS(open("fresh-shm", O_RDWR | O_CREAT | O_EXCL, 0600), EMFILE);
    while (n > 0) close(numbers[--n]);
    FAILS(stat("fresh", &st), ENOENT);
    FAILS(stat("fresh-shm", &st), ENOENT);
    RULE(holds(AT_FDCWD, "report", "keep me"));
    int again = open("fresh", O_WRONLY | O_CREAT | O_EXCL, 0600);
    RULE(again >= 0);
    close(again);
    close(fd);
    unlink("fresh");
    unlink("report");
}

// A connection that finds no free number waits in the queue.
static void no_number_for_a_connection(void) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                             .sin_port = htons(8099)};
    int on = 1, listener = socket(AF_INET, SOCK_STREAM, 0), out = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    RULE(bind(listener, (void *)&at, sizeof at) == 0 && listen(listener, 8) == 0);
    RULE(connect(out, (void *)&at, sizeof at) == 0);
    int n = fill_numbers(out, numbers, 1 << 20);
    FAILS(accept(listener, 0, 0), EMFILE);
    while (n > 0) close(numbers[--n]);
    int in = accept4(listener, 0, 0, SOCK_NONBLOCK | SOCK_CLOEXEC);
    RULE(in >= 0 && fcntl(in, F_GETFD) == FD_CLOEXEC && fcntl(in, F_GETFL) & O_NONBLOCK);
    char got[4];
    RULE(write(out, "hi", 2) == 2);
    struct pollfd p = {.fd = in, .events = POLLIN};
    RULE(poll(&p, 1, 2000) == 1 && read(in, got, 4) == 2);
    close(in);
    close(out);
    close(listener);
}

// A position taken from d_off leads back to the same entry.
static void directory_positions(void) {
    char names[8][256], buf[4096];
    long offs[8];
    int n = 0;
    mkdir("list", 0755);
    put(AT_FDCWD, "list/a", "1");
    put(AT_FDCWD, "list/b", "2");
    put(AT_FDCWD, "list/c", "3");
    int d = open("list", O_RDONLY | O_DIRECTORY);
    for (long got; (got = syscall(SYS_getdents64, d, buf, 32)) > 0;)
        for (long at = 0; at < got && n < 8; n++) {
            struct dirent64 *e = (void *)(buf + at);
            snprintf(names[n], sizeof names[n], "%s", e->d_name);
            offs[n] = e->d_off;
            at += e->d_reclen;
        }
    RULE(n == 5);
    int other = open("list", O_RDONLY | O_DIRECTORY);
    for (int pass = 0; pass < 2; pass++)
        for (int i = n - 2; i >= 0; i--) {
            int from = pass ? other : d;
            RULE(lseek(from, offs[i], SEEK_SET) == offs[i]);
            long got = syscall(SYS_getdents64, from, buf, 32);
            RULE(got > 0 && !strcmp(((struct dirent64 *)buf)->d_name, names[i + 1]));
        }
    RULE(listed(d, "a"));
    // The number of an entry is the number of the file.
    struct stat st;
    lseek(d, 0, SEEK_SET);
    for (long got; (got = syscall(SYS_getdents64, d, buf, 32)) > 0;) {
        struct dirent64 *e = (void *)buf;
        if (e->d_name[0] == '.') continue;
        RULE(fstatat(d, e->d_name, &st, 0) == 0 && st.st_ino == e->d_ino);
    }
    close(other);
    close(d);
}

// Names below an open or current directory follow it when it moves.
static void moved(int parent) {
    char was[512], now[700];
    struct stat st;
    mkdir("old", 0755);
    if (parent) mkdir("old/sub", 0755);
    mkdir("out", 0755);
    const char *dir = parent ? "old/sub" : "old", *to = parent ? "done/sub" : "done";
    char item[64], marker[64], path[700];
    snprintf(item, sizeof item, "%s/item", dir);
    snprintf(marker, sizeof marker, "%s/marker", dir);
    put(AT_FDCWD, item, "A");
    int top = open(".", O_RDONLY | O_DIRECTORY);
    int d = open(dir, O_RDONLY | O_DIRECTORY);
    int out = open("out", O_RDONLY | O_DIRECTORY);
    int f = open(item, O_RDONLY);
    RULE(top >= 0 && d >= 0 && out >= 0 && f >= 0);
    RULE(getcwd(was, sizeof was) && chdir(dir) == 0);
    RULE(renameat(top, "old", top, "done") == 0);
    snprintf(path, sizeof path, "%s/%s", was, to);
    RULE(getcwd(now, sizeof now) && !strcmp(now, path));
    FAILS(stat("../nothing", &st), ENOENT);
    RULE(holds(AT_FDCWD, "item", "A") && holds(d, "item", "A"));
    mkdirat(top, "old", 0755);
    if (parent) mkdirat(top, "old/sub", 0755);
    put(top, item, "B");
    put(top, marker, "B");
    RULE(!listed(d, "marker") && listed(d, "item"));
    RULE(holds(AT_FDCWD, "item", "A") && holds(d, "item", "A"));
    struct stat one, two;
    RULE(fstat(d, &one) == 0 && fstatat(top, dir, &two, 0) == 0 && one.st_ino != two.st_ino);
    RULE(fstatat(top, to, &two, 0) == 0 && one.st_ino == two.st_ino);
    // The link of an open file follows a parent that moved.
    char link[64], target[700];
    for (int i = 0; i < 2; i++) {
        snprintf(link, sizeof link, "/proc/self/fd/%d", i ? d : f);
        ssize_t n = readlink(link, target, sizeof target - 1);
        target[n < 0 ? 0 : n] = 0;
        snprintf(now, sizeof now, "%s/%s%s", was, to, i ? "" : "/item");
        errno = 0;
        if (strcmp(target, now)) {
            printf("WRONG %s moved: %s is %s, not %s\n", area, link, target, now);
            bad++;
        }
    }
    put(d, "made", "D");
    put(AT_FDCWD, "here", "C");
    snprintf(path, sizeof path, "%s/made", to);
    RULE(holds(top, path, "D"));
    snprintf(path, sizeof path, "%s/here", to);
    RULE(holds(top, path, "C"));
    RULE(renameat(d, "made", out, "made") == 0 && holds(out, "made", "D"));
    RULE(renameat(AT_FDCWD, "here", out, "here") == 0 && holds(out, "here", "C"));
    RULE(renameat(out, "made", d, "back") == 0 && holds(d, "back", "D"));
    RULE(mkdirat(d, "dir", 0755) == 0 && unlinkat(d, "dir", AT_REMOVEDIR) == 0);
    RULE(unlinkat(parent ? AT_FDCWD : d, "item", 0) == 0);
    RULE(holds(top, item, "B"));
    FAILS(fstatat(d, "item", &st, 0), ENOENT);
    unlinkat(d, "back", 0);
    // A removed directory has no names, also when its old name is taken again.
    RULE(unlinkat(top, to, AT_REMOVEDIR) == 0);
    mkdirat(top, to, 0755);
    snprintf(path, sizeof path, "%s/item", to);
    put(top, path, "E");
    FAILS(fstatat(d, "item", &st, 0), ENOENT);
    FAILS(fstatat(AT_FDCWD, "item", &st, 0), ENOENT);
    FAILS(openat(d, "new", O_CREAT | O_WRONLY, 0600), ENOENT);
    FAILS(openat(AT_FDCWD, "new", O_CREAT | O_WRONLY, 0600), ENOENT);
    RULE(!getcwd(now, sizeof now) && errno == ENOENT);
    RULE(!listed(d, "item"));
    RULE(fchdir(top) == 0);
    unlinkat(top, path, 0);
    unlinkat(top, to, AT_REMOVEDIR);
    if (parent) unlinkat(top, "done", AT_REMOVEDIR);
    unlinkat(top, marker, 0);
    unlinkat(top, item, 0);
    if (parent) unlinkat(top, "old/sub", AT_REMOVEDIR);
    unlinkat(top, "old", AT_REMOVEDIR);
    unlinkat(top, "out/here", 0);
    unlinkat(top, "out", AT_REMOVEDIR);
    close(f), close(out), close(d), close(top);
}

// Two descriptors of one removed directory show one mode and one time.
static void removed_directory(void) {
    struct stat a, b;
    struct timespec t[2] = {{1000, 0}, {2000, 0}};
    mkdir("gone", 0755);
    int f = open("gone", O_RDONLY | O_DIRECTORY), g = open("gone", O_RDONLY | O_DIRECTORY);
    RULE(fchmod(f, 0700) == 0 && utimensat(AT_FDCWD, "gone", t, 0) == 0);
    RULE(rmdir("gone") == 0);
    RULE(fstat(f, &a) == 0 && fstat(g, &b) == 0);
    RULE((a.st_mode & 07777) == 0700 && (b.st_mode & 07777) == 0700);
    RULE(a.st_mtime == 2000 && b.st_mtime == 2000);
    RULE(fchmod(f, 0710) == 0 && fstat(g, &b) == 0 && (b.st_mode & 07777) == 0710);
    t[1].tv_sec = 3000;
    RULE(futimens(g, t) == 0 && fstat(f, &a) == 0 && a.st_mtime == 3000);
    close(f), close(g);
}

// Every part of a path is looked up in its turn.
static void path_parts(void) {
    struct stat st;
    int d = open(".", O_RDONLY | O_DIRECTORY);
    mkdir("a", 0755), mkdir("b", 0755), mkdir("b/sub", 0755);
    put(AT_FDCWD, "a/item", "A");
    put(AT_FDCWD, "b/item", "B");
    FAILS(stat("missing/../a/item", &st), ENOENT);
    FAILS(stat("a/item/../item", &st), ENOTDIR);
    FAILS(stat("a/item/.", &st), ENOTDIR);
    FAILS(open("missing/../a/new", O_CREAT | O_WRONLY, 0600), ENOENT);
    FAILS(mkdir("a/item/../new", 0700), ENOTDIR);
    RULE(stat("a/./../b/sub/../item", &st) == 0 && stat("b/sub/.", &st) == 0);
    if (links) {
        char full[600];
        RULE(getcwd(full, 500) != NULL);
        strcat(full, "/b/sub");
        RULE(symlink("../b/sub", "a/go") == 0 && symlink(full, "a/far") == 0);
        RULE(holds(AT_FDCWD, "a/go/../item", "B") && holds(AT_FDCWD, "a/far/../item", "B"));
        put(AT_FDCWD, "a/go/../made", "M");
        RULE(holds(AT_FDCWD, "b/made", "M"));
        RULE(mkdir("a/go/../new", 0700) == 0 && rmdir("b/new") == 0);
        RULE(rename("a/go/../made", "a/far/../moved") == 0 && holds(AT_FDCWD, "b/moved", "M"));
        RULE(symlink("go/../item", "a/chain") == 0 && holds(AT_FDCWD, "a/chain", "B"));
        RULE(chdir("a/go/..") == 0 && holds(AT_FDCWD, "item", "B") && fchdir(d) == 0);
        RULE(unlink("a/go/../item") == 0);
        RULE(holds(AT_FDCWD, "a/item", "A"));
        FAILS(stat("b/item", &st), ENOENT);
        put(AT_FDCWD, "b/item", "B");
        // A hard link to a link or to the file it leads to.
        RULE(symlink("item", "a/ref") == 0);
        RULE(linkat(AT_FDCWD, "a/ref", AT_FDCWD, "b/copy", AT_SYMLINK_FOLLOW) == 0);
        RULE(lstat("b/copy", &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 2);
        RULE(holds(AT_FDCWD, "b/copy", "A"));
        RULE(linkat(AT_FDCWD, "a/ref", AT_FDCWD, "b/same", 0) == 0);
        struct stat ref;
        RULE(lstat("b/same", &st) == 0 && S_ISLNK(st.st_mode) && lstat("a/ref", &ref) == 0 && st.st_ino == ref.st_ino);
        FAILS(linkat(AT_FDCWD, "a/ref", AT_FDCWD, "b/no", 0x8000), EINVAL);
        RULE(link("a/item", "a/second") == 0);
        FAILS(renameat2(AT_FDCWD, "a/item", AT_FDCWD, "a/second", RENAME_NOREPLACE), EEXIST);
        unlink("a/ref"), unlink("a/go"), unlink("a/far"), unlink("a/chain");
        unlink("b/copy"), unlink("b/same"), unlink("a/second"), unlink("b/moved");
    }
    // The last part of a name that is changed.
    int work = open("b", O_RDONLY | O_DIRECTORY);
    FAILS(renameat(work, "", d, "saved"), ENOENT);
    FAILS(renameat(d, "a/item", work, ""), ENOENT);
    FAILS(unlinkat(work, "", AT_REMOVEDIR), ENOENT);
    RULE(holds(AT_FDCWD, "b/item", "B"));
    FAILS(rmdir("b/sub/."), EINVAL);
    int sub = open("b/sub", O_RDONLY | O_DIRECTORY);
    FAILS(unlinkat(sub, ".", AT_REMOVEDIR), EINVAL);
    FAILS(rmdir("b/sub/.."), ENOTEMPTY);
    FAILS(rename("b/sub/.", "c"), EBUSY);
    FAILS(rename("b/sub", "b/."), EBUSY);
    FAILS(rename("b/sub/..", "c"), EBUSY);
    RULE(stat("b/sub", &st) == 0);
    FAILS(mkdir("new/.", 0700), ENOENT);
    FAILS(mkdir("b/.", 0700), EEXIST);
    FAILS(mkdir("b/..", 0700), EEXIST);
    FAILS(stat("new", &st), ENOENT);
    RULE(mkdir("new/", 0700) == 0 && rmdir("new/") == 0);
    FAILS(renameat2(d, "a/item", d, "a/item", RENAME_NOREPLACE), EEXIST);
    FAILS(renameat2(d, "a/item", d, "a/./item", RENAME_NOREPLACE), EEXIST);
    FAILS(renameat2(d, "a/none", d, "a/none", RENAME_NOREPLACE), ENOENT);
    RULE(rename("a/item", "a/./item") == 0 && holds(AT_FDCWD, "a/item", "A"));
    close(sub), close(work), close(d);
    unlink("a/item"), unlink("b/item"), rmdir("a"), rmdir("b/sub"), rmdir("b");
}

// Files that change in place: an empty append, names that end like the shared
// memory of SQLite, the count of names.
static void changed_in_place(void) {
    char c = 0;
    struct stat a, b;
    if (stored) return;
    put(AT_FDCWD, "item", "ABCDEFGH");
    int f = open("item", O_RDWR | O_APPEND), g = dup(f);
    RULE(lseek(f, 2, SEEK_SET) == 2 && write(g, "", 0) == 0);
    RULE(lseek(f, 0, SEEK_CUR) == 2 && read(f, &c, 1) == 1 && c == 'C');
    RULE(write(g, "I", 1) == 1 && lseek(f, 0, SEEK_CUR) == 9);
    RULE(fstat(f, &a) == 0 && a.st_nlink == 1);
    RULE(unlink("item") == 0 && fstat(f, &a) == 0 && a.st_nlink == 0);
    close(f), close(g);
    put(AT_FDCWD, "one", "1"), put(AT_FDCWD, "two", "2");
    f = open("two", O_RDONLY);
    RULE(rename("one", "two") == 0 && fstat(f, &a) == 0 && a.st_nlink == 0);
    close(f);
    unlink("two");

    mkdir("work", 0755);
    put(AT_FDCWD, "work/main", "M");
    f = open("work/main-shm", O_RDWR | O_CREAT | O_EXCL, 0600);
    RULE(f >= 0 && write(f, "A", 1) == 1 && fstat(f, &a) == 0 && a.st_nlink == 1);
    int d = open("work", O_RDONLY | O_DIRECTORY);
    RULE(listed(d, "main-shm"));
    RULE(rename("work", "done") == 0);
    RULE(holds(AT_FDCWD, "done/main-shm", "A"));
    FAILS(open("work/main-shm", O_RDWR), ENOENT);
    FAILS(open("done/main-shm", O_RDWR | O_CREAT | O_EXCL, 0600), EEXIST);
    RULE(unlink("done/main") == 0);
    FAILS(rmdir("done"), ENOTEMPTY);
    RULE(unlink("done/main-shm") == 0 && fstat(f, &a) == 0 && a.st_nlink == 0);
    g = open("done/main-shm", O_RDWR | O_CREAT | O_EXCL, 0600);
    RULE(g >= 0 && fstat(g, &b) == 0 && a.st_ino != b.st_ino);
    int h = open("done/main-shm", O_RDWR);
    RULE(fstat(h, &a) == 0 && a.st_ino == b.st_ino && stat("done/main-shm", &a) == 0 && a.st_ino == b.st_ino && a.st_nlink == 1);
    FAILS(open("done/main-shm", O_RDONLY | O_DIRECTORY), ENOTDIR);
    FAILS(mkdir("done/main-shm", 0700), EEXIST);
    RULE(unlink("done/main-shm") == 0 && mkdir("done/main-shm", 0700) == 0);
    FAILS(open("done/main-shm", O_RDWR | O_CREAT | O_EXCL, 0600), EEXIST);
    FAILS(open("done/main-shm", O_RDWR | O_CREAT, 0600), EISDIR);
    int s = open("done/main-shm", O_RDONLY | O_DIRECTORY);
    RULE(s >= 0);
    close(s), close(f), close(g), close(h), close(d);
    RULE(rmdir("done/main-shm") == 0 && rmdir("done") == 0);
}

static int moving_in[2];
static atomic_int round_no, taken_round;
static char taken[8];
static ssize_t taken_len;

static void *second_reader(void *arg) {
    (void)arg;
    for (int seen = 0;;) {
        int now = atomic_load(&round_no);
        if (now < 0) return NULL;
        if (now == seen) continue;
        seen = now;
        taken_len = read(moving_in[0], taken, 4);
        atomic_store(&taken_round, seen);
    }
}

// Two readers of a pipe never get the same bytes.
static void two_readers(void) {
    pthread_t thread;
    int file = open("copy", O_CREAT | O_RDWR | O_TRUNC, 0600), wrong = 0;
    RULE(pipe2(moving_in, O_NONBLOCK) == 0);
    RULE(pthread_create(&thread, NULL, second_reader, NULL) == 0);
    for (int i = 1; i <= 20000; i++) {
        char got[8] = "";
        loff_t at = 0;
        if (write(moving_in[1], "AAAABBBB", 8) != 8) break;
        atomic_store(&round_no, i);
        for (int spin = i % 64; spin; spin--) atomic_signal_fence(memory_order_seq_cst);
        ssize_t n = splice(moving_in[0], NULL, file, &at, 4, SPLICE_F_NONBLOCK);
        while (atomic_load(&taken_round) != i) sched_yield();
        int whole = n == 4 && taken_len == 4 && pread(file, got, 4, 0) == 4;
        wrong += !whole || !memcmp(got, taken, 4);
        while (read(moving_in[0], got, 8) > 0) {}
    }
    atomic_store(&round_no, -1);
    pthread_join(thread, NULL);
    if (wrong) printf("     %d of 20000 rounds\n", wrong);
    RULE(wrong == 0);
    close(moving_in[0]), close(moving_in[1]), close(file);
    unlink("copy");
}

static void pipes(void) {
    static char page[4096];
    int p[2], pair[2];
    char got[64] = "";
    // The room that a reader of a full pipe gives is there at once.
    RULE(pipe2(p, O_NONBLOCK) == 0);
    while (write(p[1], page, sizeof page) > 0) {}
    struct pollfd out = {p[1], POLLOUT, 0};
    RULE(poll(&out, 1, 0) == 0);
    int ep = epoll_create1(0);
    struct epoll_event e = {EPOLLOUT | EPOLLET, {0}}, seen[4];
    RULE(epoll_ctl(ep, EPOLL_CTL_ADD, p[1], &e) == 0 && epoll_wait(ep, seen, 4, 0) == 0);
    RULE(read(p[0], page, sizeof page) == sizeof page);
    RULE(poll(&out, 1, 0) == 1 && out.revents == POLLOUT);
    RULE(epoll_wait(ep, seen, 4, 0) == 1);
    RULE(write(p[1], page, 1) == 1);
    close(ep), close(p[0]), close(p[1]);
    // Between the ends of one pipe nothing moves.
    RULE(pipe2(p, O_NONBLOCK) == 0 && write(p[1], "ABCDEFGH", 8) == 8);
    FAILS(splice(p[0], NULL, p[1], NULL, 4, 0), EINVAL);
    int other = dup(p[0]);
    FAILS(splice(other, NULL, p[1], NULL, 4, 0), EINVAL);
    RULE(read(p[0], got, 8) == 8 && !memcmp(got, "ABCDEFGH", 8));
    close(other);
    // The wrong end.
    put(AT_FDCWD, "one", "1");
    int in = open("one", O_RDONLY);
    for (int i = 0; i < 2; i++) {
        FAILS(read(p[1], got, 1), EBADF);
        FAILS(write(p[0], got, 1), EBADF);
        FAILS(sendfile(p[0], in, NULL, 1), EBADF);
    }
    RULE(sendfile(p[1], in, NULL, 1) == 1 && read(p[0], got, 8) == 1 && got[0] == '1');
    // Nothing left to send: no wait for room.
    RULE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0);
    while (write(pair[0], page, sizeof page) > 0) {}
    RULE(sendfile(pair[0], in, NULL, 4) == 0);
    off_t end = 1;
    RULE(sendfile(pair[0], in, &end, 4) == 0);
    // A side that is closed for writing never gets room.
    signal(SIGPIPE, SIG_IGN);
    RULE(shutdown(pair[0], SHUT_WR) == 0);
    RULE(lseek(in, 0, SEEK_SET) == 0);
    FAILS(sendfile(pair[0], in, NULL, 1), EPIPE);
    close(pair[0]), close(pair[1]), close(in);
    unlink("one");
    // A pipe is not a socket.
    struct sockaddr_storage name;
    socklen_t size = sizeof name;
    for (int i = 0; i < 2; i++) {
        FAILS(send(p[1], got, 1, 0), ENOTSOCK);
        FAILS(recv(p[0], got, 1, 0), ENOTSOCK);
        FAILS(getsockname(p[0], (void *)&name, &size), ENOTSOCK);
    }
    // A buffer that ends in the middle: what it cannot take stays.
    char *map = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(map + 4096, 4096);
    RULE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0);
    for (int i = 0; i < 4; i++) {
        int from = i & 1 ? pair[0] : p[0], to = i & 1 ? pair[1] : p[1];
        RULE(write(to, "ABCD", 4) == 4);
        ssize_t n = read(from, map + 4094, 4);
        int why = errno;
        RULE(n == 2 || (n == -1 && why == EFAULT));
        memset(got, 0, sizeof got);
        if (n < 0) n = 0;
        RULE(read(from, got, 8) == 4 - n && !strcmp(got, "ABCD" + n));
    }
    // The same for the calls that read into parts and for a peek.
    for (int i = 0; i < 4; i++) {
        struct iovec parts[2] = {{map + 4092, 2}, {map + 4094, 4}};
        struct msghdr m = {.msg_iov = parts, .msg_iovlen = 2};
        int from = i ? pair[0] : p[0], to = i ? pair[1] : p[1];
        RULE(write(to, "ABCDEF", 6) == 6);
        if (i > 1) RULE(recv(from, got, 6, MSG_PEEK) == 6);
        ssize_t n = i == 3 ? recv(from, map + 4094, 6, 0) : i == 2 ? recvmsg(from, &m, 0) : readv(from, parts, 2);
        int why = errno;
        RULE(n == 2 || n == 4 || (n == -1 && why == EFAULT));
        memset(got, 0, sizeof got);
        if (n < 0) n = 0;
        RULE(read(from, got, 8) == 6 - n && !strcmp(got, "ABCDEF" + n));
    }
    munmap(map, 4096);
    close(pair[0]), close(pair[1]);
    // An empty datagram is taken like any other.
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof to;
    int udp = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    RULE(bind(udp, (void *)&to, sizeof to) == 0 && getsockname(udp, (void *)&to, &len) == 0);
    RULE(sendto(udp, "", 0, 0, (void *)&to, sizeof to) == 0 && sendto(udp, "DATA", 4, 0, (void *)&to, sizeof to) == 4);
    struct pollfd ready = {udp, POLLIN, 0};
    RULE(poll(&ready, 1, 2000) == 1);
    ssize_t n = splice(udp, NULL, p[1], NULL, 4, SPLICE_F_NONBLOCK);
    int why = errno;
    if (n == 0) {
        n = splice(udp, NULL, p[1], NULL, 4, SPLICE_F_NONBLOCK);
        RULE(n == 4 && read(p[0], got, 8) == 4 && !memcmp(got, "DATA", 4));
        // No room for the whole of it: it waits.
        while (write(p[1], page, sizeof page) > 0) {}
        RULE(read(p[0], page, sizeof page) == sizeof page && write(p[1], page, 4094) == 4094);
        RULE(sendto(udp, "DATA", 4, 0, (void *)&to, sizeof to) == 4 && poll(&ready, 1, 2000) == 1);
        FAILS(splice(udp, NULL, p[1], NULL, 4, SPLICE_F_NONBLOCK), EAGAIN);
        while (read(p[0], page, sizeof page) > 0) {}
        RULE(splice(udp, NULL, p[1], NULL, 4, SPLICE_F_NONBLOCK) == 4);
        RULE(read(p[0], got, 8) == 4 && !memcmp(got, "DATA", 4));
    } else {
        RULE(n == -1 && why == EINVAL); // Linux before 6.5
    }
    close(udp), close(p[0]), close(p[1]);
}

// An event that did not reach the program is not lost, and an epoll is ready
// only while it has something to say.
static void epolls(void) {
    struct epoll_event e, seen[4];
    char *map = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(map + 4096, 4096);
    for (int i = 0; i < 3; i++) {
        uint32_t how = i == 0 ? EPOLLONESHOT : i == 1 ? EPOLLET : 0;
        int ep = epoll_create1(0), a = eventfd(1, EFD_NONBLOCK), b = eventfd(1, EFD_NONBLOCK);
        e = (struct epoll_event){EPOLLIN | how, {.u32 = 1}};
        RULE(epoll_ctl(ep, EPOLL_CTL_ADD, a, &e) == 0);
        FAILS(epoll_wait(ep, (void *)(map + 4096), 1, 0), EFAULT);
        RULE(epoll_wait(ep, seen, 1, 0) == 1 && seen[0].data.u32 == 1);
        // Two events, room for one.
        e.data.u32 = 1;
        RULE(epoll_ctl(ep, EPOLL_CTL_MOD, a, &e) == 0);
        e.data.u32 = 2;
        RULE(epoll_ctl(ep, EPOLL_CTL_ADD, b, &e) == 0);
        struct epoll_event *edge = (void *)(map + 4096 - sizeof e);
        RULE(epoll_wait(ep, edge, 2, 0) == 1);
        uint32_t first = edge->data.u32;
        int n = epoll_wait(ep, seen, 4, 0);
        RULE(how ? n == 1 && seen[0].data.u32 == 3 - first : n == 2);
        close(a), close(b), close(ep);
    }
    munmap(map, 4096);
    for (int et = 0; et < 2; et++) {
        uint64_t v = 1;
        int ep = epoll_create1(0), outer = epoll_create1(0), a = eventfd(1, EFD_NONBLOCK);
        e = (struct epoll_event){EPOLLIN | (et ? EPOLLET : 0), {0}};
        RULE(epoll_ctl(ep, EPOLL_CTL_ADD, a, &e) == 0);
        e.events = EPOLLIN;
        RULE(epoll_ctl(outer, EPOLL_CTL_ADD, ep, &e) == 0);
        struct pollfd p = {ep, POLLIN, 0};
        RULE(poll(&p, 1, 0) == 1 && poll(&p, 1, 0) == 1 && epoll_wait(outer, seen, 4, 0) == 1);
        RULE(epoll_wait(ep, seen, 4, 0) == 1);
        RULE(poll(&p, 1, 0) == !et && epoll_wait(outer, seen, 4, 0) == !et);
        RULE(epoll_wait(ep, seen, 4, 0) == !et);
        RULE(read(a, &v, 8) == 8 && poll(&p, 1, 0) == 0);
        RULE(write(a, &v, 8) == 8 && poll(&p, 1, 0) == 1 && epoll_wait(ep, seen, 4, 0) == 1);
        close(a), close(outer), close(ep);
    }
}

#define OPENERS 4
static atomic_int open_round, opened;
static int open_flags, got[OPENERS];

// Spins first: threads that wake up one by one never meet in the kernel.
static void together(atomic_int *v, int n) {
    for (int i = 0; atomic_load(v) < n; i++)
        if (i > 200000) sched_yield();
}

static void *opener(void *arg) {
    int me = (int)(intptr_t)arg;
    for (int n = 1; n <= 2000; n++) {
        together(&open_round, n);
        got[me] = open("race-shm", O_RDWR | O_CREAT | open_flags, 0600);
        atomic_fetch_add(&opened, 1);
    }
    return NULL;
}

// Several threads open one new name at the same moment: the file is one for
// all, and O_EXCL lets exactly one of them create it.
static void one_new_name(void) {
    pthread_t threads[OPENERS - 1];
    int split = 0, winners = 0;
    atomic_store(&open_round, 0);
    for (int i = 1; i < OPENERS; i++)
        RULE(pthread_create(&threads[i - 1], NULL, opener, (void *)(intptr_t)i) == 0);
    for (int n = 1; n <= 2000; n++) {
        struct stat st;
        ino_t first = 0;
        int made = 0;
        open_flags = n % 2 ? 0 : O_EXCL;
        atomic_store(&opened, 1);
        atomic_store(&open_round, n);
        got[0] = open("race-shm", O_RDWR | O_CREAT | open_flags, 0600);
        together(&opened, OPENERS);
        for (int i = 0; i < OPENERS; i++) {
            if (got[i] < 0) continue;
            made++;
            if (fstat(got[i], &st)) st.st_ino = 0;
            if (!first) first = st.st_ino;
            split += st.st_ino != first;
            close(got[i]);
        }
        winners += made != (open_flags ? 1 : OPENERS);
        unlink("race-shm");
    }
    for (int i = 1; i < OPENERS; i++) pthread_join(threads[i - 1], NULL);
    if (split || winners) printf("%s: one new name: %d other files, %d rounds with a wrong count\n", area, split, winners);
    RULE(split == 0);
    RULE(winners == 0);
}

int main(int argc, char **argv) {
    char base[512];
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 1; i < argc; i++) {
        area = argv[i];
        stored = !strncmp(area, "/files", 6);
        snprintf(base, sizeof base, "%s/file-rules", area);
        if (mkdir(base, 0755) || chdir(base)) {
            printf("WRONG %s: no directory (errno %d)\n", area, errno);
            bad++;
            continue;
        }
        links = symlink("x", "probe") == 0;
        unlink("probe");
        no_number_left();
        directory_positions();
        moved(0);
        moved(1);
        if (links) removed_directory();
        path_parts();
        changed_in_place();
        // In /files a name appears when its file is closed: each opener has its own.
        if (!stored) one_new_name();
        if (i == 1) {
            no_number_for_a_connection();
            two_readers();
            pipes();
            epolls();
        }
        if (chdir("/")) bad++;
        printf("%s: looked at\n", area);
    }
    printf("file-rules done: %d wrong\n", bad);
    return bad != 0;
}
