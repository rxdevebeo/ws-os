/* Crashes in a known call chain (tools/test-crash-report.sh): the stack in the
 * kernel report must lead back to these functions. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    if (strcmp(how, "exit") != 0)
        level1(how);
    return 3;
}
