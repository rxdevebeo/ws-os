/* Программа, которая живёт одними исключениями (tools/test-fault-budget.sh).
 * Сколько исключений она успевает за секунду часов, считает она сама: по
 * счёту ядра доля всегда в пределах, даже если исключения в него не попали.
 *
 *   fault-budget ПАУЗА СЕКУНД
 *
 * ill — запрещённая команда, обработчик её перешагивает: исключение, кадр
 * сигнала и возврат; pages — первое обращение к странице. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define PAGES 4096UL

static volatile unsigned long caught;

static void skip(int sig, siginfo_t *info, void *context) {
    ucontext_t *u = context;
    (void)sig;
    (void)info;
    u->uc_mcontext.gregs[REG_RIP] += 2; /* длина ud2 */
    caught++;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void report(const char *kind, unsigned long count, double since) {
    printf("%s %.0f per second\n", kind, (double)count / (now() - since));
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    double seconds = atof(argv[2]);
    struct sigaction sa = {.sa_sigaction = skip, .sa_flags = SA_SIGINFO};
    if (sigaction(SIGILL, &sa, NULL))
        return 3;
    sleep((unsigned)atoi(argv[1]));

    double since = now();
    while (now() - since < seconds)
        for (int i = 0; i < 16; i++)
            __asm__ volatile("ud2" ::: "memory");
    report("ill", caught, since);

    char *area = mmap(NULL, PAGES * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED)
        return 4;
    unsigned long touched = 0;
    since = now();
    while (now() - since < seconds) {
        for (unsigned long i = 0; i < PAGES; i++, touched++) {
            area[i * 4096] = 1;
            if (i % 64 == 0 && now() - since >= seconds)
                break;
        }
        if (madvise(area, PAGES * 4096, MADV_DONTNEED))
            return 5;
    }
    report("pages", touched, since);
    puts("done");
    fflush(stdout);
    for (;;)
        pause();
}
