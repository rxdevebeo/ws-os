// Names that move while the volume is being committed. Threads move files
// between two directories and turn a large directory over; the test cuts the
// power at any moment. Every commit is one instant of the tree, so after the
// restart each file is in exactly one place and the large directory is whole.
//   volume-names DIR FILES
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { TOKENS = 1500, PER_DIR = 200 };
static const char *top;
static int files;

#define DIE(...) do { printf("bad: " __VA_ARGS__); printf(" (%s)\n", strerror(errno)); exit(1); } while (0)

static void make_file(const char *path, int value) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0 || write(fd, &value, sizeof value) != sizeof value || close(fd))
        DIE("create %s", path);
}

static int value_of(const char *path) {
    int value = -1, fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    if (read(fd, &value, sizeof value) != sizeof value)
        value = -2;
    close(fd);
    return value;
}

static void settle(void) {
    int fd = open(top, O_RDONLY | O_DIRECTORY);
    if (fd < 0 || fsync(fd) || close(fd))
        DIE("fsync");
}

static void prepare(void) {
    char p[128];
    for (const char *const *d = (const char *const[]){"x", "y", "big", 0}; *d; ++d) {
        snprintf(p, sizeof p, "%s/%s", top, *d);
        if (mkdir(p, 0700))
            DIE("mkdir %s", p);
    }
    for (int i = 0; i < TOKENS; ++i) {
        snprintf(p, sizeof p, "%s/x/%d", top, i);
        make_file(p, i);
    }
    for (int i = 0; i < files; ++i) {
        snprintf(p, sizeof p, "%s/big/%d", top, i / PER_DIR);
        if (i % PER_DIR == 0 && mkdir(p, 0700))
            DIE("mkdir %s", p);
        snprintf(p, sizeof p, "%s/big/%d/%d", top, i / PER_DIR, i);
        make_file(p, i);
    }
    settle();
}

static void check(void) {
    char p[128];
    int seen[2] = {0, 0}, moved = 0;
    for (int i = 0; i < TOKENS; ++i) {
        int here[2];
        for (int s = 0; s < 2; ++s) {
            snprintf(p, sizeof p, "%s/%c/%d", top, "xy"[s], i);
            here[s] = value_of(p) == i;
            seen[s] += here[s];
        }
        if (here[0] + here[1] != 1)
            DIE("file %d is in %d places", i, here[0] + here[1]);
        moved += here[1];
    }
    const char *names[2] = {"big", "gib"}, *big = 0;
    for (int s = 0; s < 2; ++s) {
        struct stat st;
        snprintf(p, sizeof p, "%s/%s", top, names[s]);
        if (stat(p, &st) == 0) {
            if (big)
                DIE("the large directory is in two places");
            big = names[s];
        }
    }
    if (!big)
        DIE("no large directory");
    for (int i = 0; i < files; ++i) {
        snprintf(p, sizeof p, "%s/%s/%d/%d", top, big, i / PER_DIR, i);
        if (value_of(p) != i)
            DIE("no file %s", p);
    }
    printf("whole: %d files, %d of %d moved, the large directory is %s\n", files, moved, TOKENS, big);
}

static void *move_files(void *arg) {
    unsigned seed = (unsigned)time(0);
    (void)arg;
    for (;;) {
        char a[128], b[128];
        int i = rand_r(&seed) % TOKENS;
        snprintf(a, sizeof a, "%s/x/%d", top, i);
        snprintf(b, sizeof b, "%s/y/%d", top, i);
        if (rename(a, b) && rename(b, a))
            DIE("rename %d", i);
    }
}

static void *turn_directory(void *arg) {
    char a[128], b[128];
    (void)arg;
    snprintf(a, sizeof a, "%s/big", top);
    snprintf(b, sizeof b, "%s/gib", top);
    for (;;) {
        if (rename(a, b) && rename(b, a))
            DIE("rename of the directory");
        usleep(30000);
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc != 3)
        return 2;
    top = argv[1];
    files = atoi(argv[2]);
    char p[128];
    snprintf(p, sizeof p, "%s/ready", top);
    if (value_of(p) == 1) {
        check();
    } else {
        prepare();
        make_file(p, 1);
        settle();
        puts("prepared");
    }
    pthread_t t[2];
    pthread_create(&t[0], 0, move_files, 0);
    pthread_create(&t[1], 0, turn_directory, 0);
    for (int n = 1;; ++n) {
        settle();
        printf("commit %d\n", n);
    }
}
