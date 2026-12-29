// Задания и квота процессора (tools/test-job-races.sh).
#define _GNU_SOURCE
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static void futex(int *word, int op, int value) {
    syscall(SYS_futex, word, op | FUTEX_PRIVATE_FLAG, value, 0, 0, 0);
}

// Пара потоков будит друг друга и считает понемногу: на ядре каждый раз
// меньше тика.
static int turns[4];

static void *bounce(void *arg) {
    int n = (int)(long)arg, side = n % 2, *turn = &turns[n / 2];
    volatile unsigned sink = 0;
    for (;;) {
        while (__atomic_load_n(turn, __ATOMIC_ACQUIRE) != side)
            futex(turn, FUTEX_WAIT, !side);
        for (unsigned i = 0; i < 20000; i++)
            sink += i;
        __atomic_store_n(turn, !side, __ATOMIC_RELEASE);
        futex(turn, FUTEX_WAKE, 1);
    }
    return 0;
}

static volatile sig_atomic_t asked;

static void on_term(int sig) {
    asked = sig;
}

int main(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, 0, _IONBF, 0);
    if (!strcmp(what, "bounce")) {
        for (long n = 0; n < 8; n++) {
            pthread_t t;
            if (pthread_create(&t, 0, bounce, (void *)n))
                return 1;
        }
        for (;;)
            pause();
    }
    if (!strcmp(what, "debt")) {
        // Долгие вызовы при квоте 1%: долг на много периодов вперёд.
        printf("debt: started\n");
        for (;;) {
            void *p = mmap(0, 128 << 20, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
            if (p == MAP_FAILED)
                return 1;
            munmap(p, 128 << 20);
        }
    }
    if (!strcmp(what, "migrate")) {
        // Миграция: по SIGTERM доделывает начатое.
        signal(SIGTERM, on_term);
        printf("migrate: started\n");
        while (!asked)
            usleep(100000);
        sleep(3);
        printf("migrate: finished\n");
        return 0;
    }
    if (!strcmp(what, "stubborn")) {
        // Убитый отдаёт ядру много памяти: выход не мгновенный.
        signal(SIGTERM, SIG_IGN);
        void *p = mmap(0, 384 << 20, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
        printf("stubborn: %s\n", p == MAP_FAILED ? "no memory" : "ready");
        for (;;)
            pause();
    }
    printf("%s: ran\n", what);
    if (!strcmp(what, "long"))
        sleep(12);
    return 0;
}
