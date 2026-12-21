/* Сигналы (glibc): обработчик с siginfo, блокировка и sigpending, SIGSEGV с
 * выходом через siglongjmp, альтернативный стек, сохранность FPU, EINTR у
 * poll, приостановка потока как у JavaScriptCore (сигнал, sigsuspend, второй
 * сигнал) с перезапуском прерванного nanosleep (SA_RESTART), таймеры
 * timer_create с сигналом своему потоку (как у PHP с потоками), и в конце —
 * завершение по SIGTERM с действием по умолчанию (код 143). */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, what)                                   \
    do {                                                    \
        int ok_ = (cond);                                   \
        printf("%s %s\n", ok_ ? "ok" : "FAIL", what);       \
        if (!ok_) failures++;                               \
    } while (0)

static volatile sig_atomic_t got_sig, got_code, got_pid;
static void on_usr1(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    got_sig = sig;
    got_code = si->si_code;
    got_pid = si->si_pid;
}

static volatile uintptr_t bad_addr = 16;
static sigjmp_buf segv_jump;
static volatile void *segv_addr;
static void on_segv(int sig, siginfo_t *si, void *uc) {
    (void)sig, (void)uc;
    segv_addr = si->si_addr;
    siglongjmp(segv_jump, 1);
}

static char altstack[64 * 1024];
static volatile int on_alt;
static void on_alt_handler(int sig) {
    char local;
    (void)sig;
    on_alt = &local >= altstack && &local < altstack + sizeof altstack;
}

static volatile double fpu_handler_result;
static void on_fpu(int sig) {
    volatile double x = sig;
    for (int i = 0; i < 100; i++) x = x * 1.5 + 0.25;
    fpu_handler_result = x;
}

static void on_alarm(int sig) { (void)sig; }

/* Приостановка потока, как в JavaScriptCore: SIGUSR2 — «остановись», обработчик
 * подтверждает и ждёт второго SIGUSR2 в sigsuspend. */
static sem_t ack;
static atomic_long counter;
static atomic_int suspended_handler_runs;
static void on_suspend(int sig) {
    (void)sig;
    if (atomic_fetch_add(&suspended_handler_runs, 1) % 2 == 0) {
        sem_post(&ack);
        sigset_t wait;
        sigfillset(&wait);
        sigdelset(&wait, SIGUSR2);
        sigsuspend(&wait); /* до второго SIGUSR2 */
        sem_post(&ack);
    }
}
static atomic_int stop_target, sleeps_done;
/* Работает, пока её не остановят: считает и спит. nanosleep, прерванный
 * сигналом, отвечает EINTR с остатком (как в Linux, даже с SA_RESTART). */
static void *suspend_target(void *arg) {
    (void)arg;
    while (!atomic_load(&stop_target)) {
        for (int i = 0; i < 10000; i++) atomic_fetch_add(&counter, 1);
        struct timespec ts = {0, 2 * 1000 * 1000}, rem;
        while (nanosleep(&ts, &rem) == -1 && errno == EINTR) ts = rem;
        atomic_fetch_add(&sleeps_done, 1);
    }
    return NULL;
}

static void *poke_main(void *arg) {
    usleep(100 * 1000);
    pthread_kill(*(pthread_t *)arg, SIGALRM);
    return NULL;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000ull + ts.tv_nsec / 1000000;
}

/* Таймер с сигналом потоку: прямые вызовы, как у PHP под musl. */
struct thread_event {
    uint64_t value;
    int signo, notify, tid, pad[11];
};
static _Thread_local volatile int timer_hits;
static _Thread_local volatile uint64_t timer_value;
static _Thread_local volatile int timer_code;
static void on_timer(int sig, siginfo_t *si, void *uc) {
    (void)sig, (void)uc;
    timer_hits++;
    timer_code = si->si_code;
    timer_value = (uint64_t)si->si_value.sival_ptr;
}
static int timer_new(int clock, int notify, int tid, int sig, uint64_t value, int *id) {
    struct thread_event ev = {.value = value, .signo = sig, .notify = notify, .tid = tid};
    return (int)syscall(SYS_timer_create, clock, &ev, id);
}
static int timer_arm(int id, long ms, struct itimerspec *old) {
    struct itimerspec ts = {.it_value = {ms / 1000, ms % 1000 * 1000000}};
    return (int)syscall(SYS_timer_settime, id, 0, &ts, old);
}
/* Два потока со своими таймерами: один считает, другой спит в poll. */
static atomic_int timer_failures;
static void *timer_thread(void *arg) {
    int spins = arg != NULL, id = -1;
    uint64_t value = 0x1122334455667700ull + (uint64_t)spins;
    if (timer_new(CLOCK_BOOTTIME, 4, (int)syscall(SYS_gettid), SIGRTMIN + 3, value, &id) != 0) {
        atomic_fetch_add(&timer_failures, 100);
        return NULL;
    }
    uint64_t t0 = now_ms();
    timer_arm(id, 200, NULL);
    if (spins) {
        while (!timer_hits && now_ms() - t0 < 5000) {}
    } else if (poll(NULL, 0, 5000) != -1 || errno != EINTR) {
        atomic_fetch_add(&timer_failures, 1);
    }
    uint64_t took = now_ms() - t0;
    if (timer_hits != 1 || timer_value != value || timer_code != SI_TIMER || took < 199 || took > 3000)
        atomic_fetch_add(&timer_failures, 1);
    /* Снятый и удалённый таймер молчит. */
    timer_arm(id, 50, NULL);
    timer_arm(id, 0, NULL);
    usleep(120 * 1000);
    timer_arm(id, 50, NULL);
    syscall(SYS_timer_delete, id);
    usleep(120 * 1000);
    if (timer_hits != 1) atomic_fetch_add(&timer_failures, 1);
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    /* 1. Обработчик с siginfo. */
    struct sigaction sa = {0};
    sa.sa_sigaction = on_usr1;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    CHECK(got_sig == SIGUSR1 && got_code == SI_TKILL && got_pid == getpid(), "handler gets siginfo (SI_TKILL, pid)");

    /* 2. Блокировка: сигнал ждёт, пока не снимут маску. */
    got_sig = 0;
    sigset_t set, pending;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    kill(getpid(), SIGUSR1);
    sigpending(&pending);
    CHECK(got_sig == 0 && sigismember(&pending, SIGUSR1), "blocked signal stays pending");
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    CHECK(got_sig == SIGUSR1 && got_code == SI_USER, "unblocking delivers it (SI_USER)");

    /* 3. SIGSEGV: обращение к невыделенной памяти. */
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    if (sigsetjmp(segv_jump, 1) == 0) {
        *(volatile int *)bad_addr = 1;
        CHECK(0, "SIGSEGV handler");
    } else {
        CHECK(segv_addr == (void *)16, "SIGSEGV handler gets the fault address");
    }
    signal(SIGSEGV, SIG_DFL);

    /* 4. Альтернативный стек. */
    stack_t ss = {.ss_sp = altstack, .ss_size = sizeof altstack, .ss_flags = 0};
    sigaltstack(&ss, NULL);
    struct sigaction alt = {0};
    alt.sa_handler = on_alt_handler;
    alt.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &alt, NULL);
    raise(SIGUSR2);
    CHECK(on_alt, "SA_ONSTACK handler runs on the alternate stack");

    /* 5. FPU: значения в регистрах переживают обработчик, считающий своё. */
    struct sigaction fpu = {0};
    fpu.sa_handler = on_fpu;
    sigaction(SIGUSR1, &fpu, NULL);
    volatile double a = 1.0 / 3.0, b = a * 7.0;
    raise(SIGUSR1);
    double c = a * 7.0;
    CHECK(c == b && fpu_handler_result > 1000.0, "FPU state survives a handler");

    /* 6. EINTR: poll прерывается сигналом с обработчиком. */
    struct sigaction al = {0};
    al.sa_handler = on_alarm;
    sigaction(SIGALRM, &al, NULL);
    pthread_t self = pthread_self(), poker;
    pthread_create(&poker, NULL, poke_main, &self);
    uint64_t t0 = now_ms();
    int r = poll(NULL, 0, 5000);
    int e = errno;
    uint64_t waited = now_ms() - t0;
    pthread_join(poker, NULL);
    CHECK(r == -1 && e == EINTR && waited < 3000, "poll is interrupted with EINTR");

    /* 7. Приостановка потока (как сборщик мусора JavaScriptCore). */
    struct sigaction sus = {0};
    sus.sa_handler = on_suspend;
    sus.sa_flags = SA_RESTART;
    sigaddset(&sus.sa_mask, SIGUSR2);
    sigaction(SIGUSR2, &sus, NULL);
    sem_init(&ack, 0, 0);
    pthread_t target;
    pthread_create(&target, NULL, suspend_target, NULL);
    int rounds_ok = 1;
    for (int round = 0; round < 5; round++) {
        usleep(20 * 1000);
        pthread_kill(target, SIGUSR2);
        sem_wait(&ack); /* поток остановлен в обработчике */
        long before = atomic_load(&counter);
        usleep(30 * 1000);
        if (atomic_load(&counter) != before) rounds_ok = 0;
        pthread_kill(target, SIGUSR2); /* продолжить */
        sem_wait(&ack);
    }
    long after = atomic_load(&counter);
    usleep(30 * 1000);
    int progressed = atomic_load(&counter) > after;
    atomic_store(&stop_target, 1);
    pthread_join(target, NULL);
    CHECK(rounds_ok, "thread stays stopped while suspended (5 rounds)");
    CHECK(progressed && atomic_load(&sleeps_done) > 0, "resumed thread keeps working and sleeping");

    /* 8. Таймеры с сигналом потоку. */
    struct sigaction ta = {0};
    ta.sa_sigaction = on_timer;
    ta.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigaction(SIGRTMIN + 3, &ta, NULL);
    pthread_t timed[2];
    pthread_create(&timed[0], NULL, timer_thread, NULL);
    pthread_create(&timed[1], NULL, timer_thread, &timed);
    pthread_join(timed[0], NULL);
    pthread_join(timed[1], NULL);
    CHECK(atomic_load(&timer_failures) == 0, "timer_create signals its own thread once, running or waiting");
    CHECK(timer_hits == 0, "timer signals do not reach another thread");
    int me = (int)syscall(SYS_gettid), id = -1, id2 = -1;
    struct itimerspec left = {0};
    CHECK(timer_new(CLOCK_MONOTONIC, 4, me, SIGRTMIN + 3, 7, &id) == 0 && timer_arm(id, 60000, NULL) == 0 &&
              timer_arm(id, 0, &left) == 0 && left.it_value.tv_sec >= 50 && left.it_value.tv_sec < 60 &&
              timer_arm(id, 0, &left) == 0 && left.it_value.tv_sec == 0 && left.it_value.tv_nsec == 0,
          "timer_settime returns the time left");
    struct timespec past;
    clock_gettime(CLOCK_MONOTONIC, &past);
    struct itimerspec at = {.it_value = past};
    syscall(SYS_timer_settime, id, TIMER_ABSTIME, &at, NULL);
    usleep(20 * 1000);
    CHECK(timer_hits == 1 && timer_value == 7, "an absolute time in the past fires at once");
    struct itimerspec bad = {.it_value = {0, 1000000000}};
    int wrong = syscall(SYS_timer_settime, id, 0, &bad, NULL) == -1 && errno == EINVAL;
    wrong &= timer_new(99, 4, me, SIGUSR1, 0, &id2) == -1 && errno == EINVAL;
    wrong &= timer_new(CLOCK_MONOTONIC, 4, 1 << 30, SIGUSR1, 0, &id2) == -1 && errno == EINVAL;
    wrong &= timer_new(CLOCK_MONOTONIC, 4, me, 65, 0, &id2) == -1 && errno == EINVAL;
    wrong &= syscall(SYS_timer_create, CLOCK_MONOTONIC, (void *)8, &id2) == -1 && errno == EFAULT;
    wrong &= syscall(SYS_timer_settime, 12345, 0, &at, NULL) == -1 && errno == EINVAL;
    wrong &= syscall(SYS_timer_delete, id) == 0;
    wrong &= syscall(SYS_timer_delete, id) == -1 && errno == EINVAL;
    CHECK(wrong, "timer errors are the ones of Linux");
    /* Взведённый таймер ушедшего процесса никого не будит. */
    timer_new(CLOCK_MONOTONIC, 4, me, SIGRTMIN + 3, 0, &id);
    timer_arm(id, 300, NULL);

    printf("signals done (%d failures)\n", failures);
    fflush(stdout);
    if (failures) return 1;
    /* 9. Действие по умолчанию: завершение процесса (код 128 + 15). */
    raise(SIGTERM);
    printf("FAIL SIGTERM did not terminate\n");
    return 1;
}
