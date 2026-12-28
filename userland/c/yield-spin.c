// Поток, который ждёт на sched_yield, не обходит того, кого ждёт, и соседей
// (tools/test-yield-spin.sh). Одна программа, два запуска:
//   yield-spin work  — поток делает кусок счёта один, затем рядом с ним главный
//                      поток крутится на sched_yield, пока тот не закончит;
//   yield-spin calc  — сосед считает и раз в секунду пишет, сколько успел.
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static atomic_int done;
static volatile uint64_t sink;

static double now(clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void chunk(void) {
    uint64_t x = sink;
    for (int i = 0; i < 200000; i++) x = x * 31 + i;
    sink = x;
}

// Две секунды процессора, сколько бы ни прошло времени.
static void *work(void *arg) {
    (void)arg;
    double until = now(CLOCK_THREAD_CPUTIME_ID) + 2;
    while (now(CLOCK_THREAD_CPUTIME_ID) < until) chunk();
    atomic_store(&done, 1);
    return NULL;
}

static double run(int spin) {
    pthread_t t;
    double start = now(CLOCK_MONOTONIC);
    atomic_store(&done, 0);
    if (pthread_create(&t, NULL, work, NULL)) return -1;
    while (spin && !atomic_load(&done)) sched_yield();
    pthread_join(t, NULL);
    return now(CLOCK_MONOTONIC) - start;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "calc")) {
        for (;;) {
            double until = now(CLOCK_MONOTONIC) + 1;
            int n = 0;
            while (now(CLOCK_MONOTONIC) < until) chunk(), n++;
            printf("calc %d\n", n);
        }
    }
    sleep(3);
    printf("phase alone\n");
    printf("took alone %.2f\n", run(0));
    printf("phase spin\n");
    printf("took spin %.2f\n", run(1));
    printf("done\n");
    for (;;) pause();
}
