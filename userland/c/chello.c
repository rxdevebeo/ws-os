/* Этап 5: динамическая программа на C с glibc — интерпретатор ld-linux,
 * libc.so.6, printf, malloc, pthread, stdio, часы, плавающая точка. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void *worker(void *arg) {
    long n = (long)arg, s = 0;
    for (long i = 0; i < 1000000; i++) s += i % 7;
    printf("thread %ld sum %ld\n", n, s);
    return (void *)s;
}

int main(int argc, char **argv) {
    printf("hello from glibc: argc=%d argv0=%s\n", argc, argv[0]);
    char *p = malloc(10 << 20);
    memset(p, 1, 10 << 20);
    printf("malloc 10 MiB: %s\n", p[(10 << 20) - 1] == 1 ? "ok" : "FAIL");
    free(p);
    pthread_t t[3];
    for (long i = 0; i < 3; i++) pthread_create(&t[i], NULL, worker, (void *)i);
    long total = 0;
    for (int i = 0; i < 3; i++) {
        void *r;
        pthread_join(t[i], &r);
        total += (long)r;
    }
    printf("threads joined: %s\n", total == 3 * 2999997 ? "ok" : "FAIL");
    FILE *f = fopen("/etc/motd", "r");
    char buf[64] = "";
    if (f && fgets(buf, sizeof buf, f)) printf("motd: %s", buf);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    printf("realtime: %s\n", ts.tv_sec > 1700000000 ? "ok" : "FAIL");
    double x = 0;
    for (int i = 1; i <= 1000; i++) x += 1.0 / i;
    printf("harmonic(1000) = %.6f\n", x);
    printf("chello done\n");
    return 3;
}
