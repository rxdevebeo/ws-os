/* Crashes in a known call chain (tools/test-crash-report.sh): the stack in the
 * kernel report must lead back to these functions. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define KEEP __attribute__((noinline, noclone, noipa))

static volatile int sink;
static volatile int *volatile bad = (volatile int *)8;

KEEP static void level3(const char *how) {
    if (strcmp(how, "segv") == 0 || strcmp(how, "reraise") == 0)
        sink = *bad;
    else if (strcmp(how, "abort") == 0)
        abort();
    else if (strcmp(how, "denied") == 0)
        syscall(SYS_fork);
    sink++;
}

/* Listens, so that the kernel seals the process, and goes on at the first
 * request; a connection without data is not one. */
static void wait_for_client(void) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(3000)};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || bind(s, (struct sockaddr *)&at, sizeof at) || listen(s, 8))
        _exit(4);
    char byte;
    int c;
    do {
        c = accept(s, NULL, NULL);
        if (c < 0)
            _exit(4);
    } while (recv(c, &byte, 1, 0) != 1);
}

/* A lock without file_locks: denied before the seal and after it. */
KEEP static void lock(void) {
    struct flock all = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    fcntl(0, F_SETLK, &all);
}

KEEP static void level2(const char *how) {
    /* The report must carry code addresses only, never this text. */
    char secret[32];
    strcpy(secret, "stack-secret-");
    strncat(secret, how, 8);
    level3(how);
    sink += secret[3];
}

KEEP static void level1(const char *how) {
    level2(how);
    sink++;
}

static void again(int sig) {
    signal(sig, SIG_DFL);
    raise(sig);
}

int main(int argc, char **argv) {
    const char *how = argc > 1 ? argv[1] : "exit";
    if (strcmp(how, "reraise") == 0)
        signal(SIGSEGV, again);
    printf("crash-fixture: %s\n", how);
    fflush(stdout);
    if (strcmp(how, "ok") == 0)
        return 0;
    if (strcmp(how, "hang") == 0)
        for (;;)
            sleep(60);
    if (strcmp(how, "lock") == 0) {
        wait_for_client();
        lock();
        return 5;
    }
    if (strcmp(how, "exit") != 0)
        level1(how);
    return 3;
}
