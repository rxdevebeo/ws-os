/* Functional fixture for the isolated Vault audit image. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <unistd.h>

static const char path[] = "/run/secrets/canary";

static int expect_missing(const char *name)
{
    int fd = open(name, O_RDONLY);
    if (fd < 0)
        return errno == ENOENT;
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "denied") == 0) {
        for (int i = 0; i < 128; ++i)
            if (!expect_missing(path) || !expect_missing("/run/secrets/unknown-input"))
                return 1;
        return write(STDOUT_FILENO, "vault-audit denied ok\n", 22) != 22;
    }

    const char *expected = getenv("WSOS_MONITOR_CANARY");
    if (expected == NULL || !expect_missing("/run/secrets/empty"))
        return 2;
    size_t len = strlen(expected);
    char buf[64];
    if (len < 2 || len > sizeof(buf))
        return 3;
    int fd = open(path, O_RDONLY);
    if (fd < 0 || read(fd, buf, 1) != 1 || read(fd, buf + 1, len - 1) != (ssize_t)(len - 1)
        || memcmp(buf, expected, len) != 0)
        return 4;
    void *mapped = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED || memcmp(mapped, expected, len) != 0)
        return 5;
    munmap(mapped, len);
    close(fd);

    fd = open(path, O_RDONLY);
    int sink = open("/dev/null", O_WRONLY);
    if (fd < 0 || sink < 0 || sendfile(sink, fd, NULL, len) != (ssize_t)len)
        return 6;
    close(fd);
    close(sink);

    fd = open(path, O_RDONLY);
    sink = open("/tmp/vault-audit-copy", O_CREAT | O_RDWR, 0600);
    if (fd < 0 || sink < 0 || copy_file_range(fd, NULL, sink, NULL, len, 0) != (ssize_t)len
        || pread(sink, buf, len, 0) != (ssize_t)len || memcmp(buf, expected, len) != 0)
        return 7;
    close(fd);
    close(sink);
    unlink("/tmp/vault-audit-copy");
    return write(STDOUT_FILENO, "vault-audit owner ok\n", 21) != 21;
}
