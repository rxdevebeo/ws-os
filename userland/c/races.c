/* Гонки системных вызовов (tools/test-races.sh): потоки на нескольких ядрах
 * нарочно сталкивают вызовы над одним дескриптором, файлом, страницей или
 * потоком, а итог сверяется с правилами Linux: ничего не потеряно, не
 * задвоено, не прочитано чужого, никто не уснул навсегда. Фаззер вызовов
 * (sysfuzz) тоже сталкивает их, но смотрит только, что ядро живо.
 *   races [СЕКУНД_НА_ПРОВЕРКУ] [ИМЯ…]
 * Работает и на Linux: там проверяются сами проверки. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define THREADS 4
#define PAGE 4096
#define HANG 60 /* с сверх срока проверки */

static const char *name = "start";
static double seconds = 2;
static double deadline;
static atomic_int stop;
static atomic_ulong done;
static atomic_ulong beat;

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

#define FAIL(...)                                                              \
    do {                                                                       \
        char text[300];                                                        \
        snprintf(text, sizeof text, __VA_ARGS__);                              \
        printf("races %s: FAIL %s\n", name, text);                             \
        fflush(stdout);                                                        \
        _exit(1);                                                              \
    } while (0)
#define MUST(x)                                                                \
    do {                                                                       \
        if (!(x))                                                              \
            FAIL("%s: %s (line %d)", #x, strerror(errno), __LINE__);           \
    } while (0)

static int running(void) {
    if (now() >= deadline)
        atomic_store(&stop, 1);
    return !atomic_load(&stop);
}

/* Для сторожа: мьютекс PI и где стоит каждый его соперник — 1 захват со сроком,
 * 2 захват, 3 владеет, 4 отпускает, 5 отпустил, 6 закончил. */
static pthread_mutex_t handed;
static atomic_int present, where[THREADS];

static void *watchdog(void *arg) {
    (void)arg;
    for (;;) {
        unsigned long was = atomic_load(&beat);
        for (int i = 0; i < HANG + seconds; i++) {
            sleep(1);
            if (atomic_load(&beat) != was)
                break;
        }
        if (atomic_load(&beat) == was)
            FAIL("a thread never woke up (pi-mutex: word %x, present %d, at %d %d %d %d)",
                 (unsigned)handed.__data.__lock, atomic_load(&present), atomic_load(&where[0]),
                 atomic_load(&where[1]), atomic_load(&where[2]), atomic_load(&where[3]));
    }
}

/* Одна и та же работа в THREADS потоках; номер — в аргументе. */
static void crew(void *(*work)(void *)) {
    pthread_t t[THREADS];
    for (long i = 0; i < THREADS; i++)
        MUST(!pthread_create(&t[i], 0, work, (void *)i));
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], 0);
}

static int all(const void *buf, size_t len, unsigned char byte) {
    const unsigned char *p = buf;
    for (size_t i = 0; i < len; i++)
        if (p[i] != byte)
            return 0;
    return 1;
}

static int filled(const char *path, char byte, size_t len) {
    char buf[PAGE];
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    MUST(fd >= 0);
    memset(buf, byte, sizeof buf);
    for (size_t at = 0; at < len; at += sizeof buf)
        MUST(write(fd, buf, sizeof buf) == sizeof buf);
    return fd;
}

/* dup2 меняет дескриптор целиком: читающий видит один файл или другой, но не
 * пустое место. */
static int shared, file_a, file_b;

static void *dup2_side(void *arg) {
    char buf[PAGE];
    for (unsigned long i = 0; running(); i++) {
        if (arg == 0) {
            MUST(dup2(i % 2 ? file_a : file_b, shared) == shared);
        } else {
            ssize_t n = pread(shared, buf, sizeof buf, 0);
            if (n != sizeof buf)
                FAIL("pread: %zd, %s", n, strerror(errno));
            if ((buf[0] != 'a' && buf[0] != 'b') || !all(buf, sizeof buf, buf[0]))
                FAIL("half of one file, half of the other");
        }
        atomic_fetch_add(&done, 1);
    }
    return 0;
}

static void dup2_read(void) {
    file_a = filled("races-a", 'a', PAGE);
    file_b = filled("races-b", 'b', PAGE);
    MUST((shared = dup(file_a)) >= 0);
    crew(dup2_side);
    close(shared), close(file_a), close(file_b);
}

/* close против read: чужой номер — EBADF, пустой канал — EAGAIN, данные —
 * только те, что в каналы писали. */
static atomic_int open_fd;

static void *close_side(void *arg) {
    uint64_t v;
    while (running()) {
        if (arg == 0) {
            int p[2];
            MUST(!pipe2(p, O_NONBLOCK));
            v = 0x5ace5ace5ace5aceull;
            MUST(write(p[1], &v, sizeof v) == sizeof v);
            atomic_store(&open_fd, p[0]);
            sched_yield();
            MUST(!close(p[0]));
            MUST(!close(p[1]));
        } else {
            v = 0;
            ssize_t n = read(atomic_load(&open_fd), &v, sizeof v);
            /* Номер мог достаться пишущему концу: тоже EBADF. */
            if (n < 0 ? errno != EBADF && errno != EAGAIN : n != 0 && (n != 8 || v != 0x5ace5ace5ace5aceull))
                FAIL("read: %zd, value %#lx, %s", n, (unsigned long)v, strerror(errno));
        }
        atomic_fetch_add(&done, 1);
    }
    return 0;
}

static void close_read(void) {
    atomic_store(&open_fd, 1000);
    crew(close_side);
}

/* Спящего в read будит закрытие другого конца — всегда. */
static void *sleeper(void *arg) {
    char c;
    ssize_t n = read((int)(long)arg, &c, 1);
    if (n != 0)
        FAIL("read after the last writer left: %zd", n);
    return 0;
}

static void *hangup_side(void *arg) {
    for (unsigned i = 0; running(); i++) {
        int p[2];
        pthread_t t;
        if ((long)arg % 2)
            MUST(!pipe2(p, O_CLOEXEC));
        else
            MUST(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, p));
        MUST(!pthread_create(&t, 0, sleeper, (void *)(long)p[0]));
        for (volatile unsigned spin = 0; spin < i % 64 * 500; spin++)
            ;
        MUST(!close(p[1]));
        pthread_join(t, 0);
        MUST(!close(p[0]));
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
    }
    return 0;
}

static void hangup(void) { crew(hangup_side); }

/* O_APPEND: записи разных потоков не затирают и не режут друг друга. */
#define RECORD 97
static void *append_side(void *arg) {
    char rec[RECORD];
    unsigned long n = 0;
    int fd = open("races-append", O_WRONLY | O_APPEND);
    MUST(fd >= 0);
    memset(rec, 'A' + (int)(long)arg, sizeof rec);
    for (; n < 20000 && running(); n++)
        MUST(write(fd, rec, sizeof rec) == sizeof rec);
    close(fd);
    atomic_fetch_add(&done, n);
    return 0;
}

static void append(void) {
    char rec[RECORD];
    close(filled("races-append", 0, 0));
    crew(append_side);
    int fd = open("races-append", O_RDONLY);
    struct stat st;
    MUST(!fstat(fd, &st));
    if (st.st_size != (off_t)(atomic_load(&done) * RECORD))
        FAIL("%lu records, file of %ld bytes", atomic_load(&done), (long)st.st_size);
    while (read(fd, rec, sizeof rec) == sizeof rec)
        if (rec[0] < 'A' || rec[0] >= 'A' + THREADS || !all(rec, sizeof rec, rec[0]))
            FAIL("a torn record");
    close(fd);
    unlink("races-append");
}

/* rename поверх файла: имя есть всегда, а за ним — целый файл. */
static void *rename_side(void *arg) {
    char buf[2 * PAGE], tmp[32];
    snprintf(tmp, sizeof tmp, "races-new-%ld", (long)arg);
    for (unsigned i = 0; running(); i++) {
        if ((long)arg < 2) {
            close(filled(tmp, 'a' + i % 26, 2 * PAGE));
            MUST(!rename(tmp, "races-name"));
        } else {
            int fd = open("races-name", O_RDONLY);
            if (fd < 0)
                FAIL("the name is gone: %s", strerror(errno));
            ssize_t n = read(fd, buf, sizeof buf);
            if (n != sizeof buf || !all(buf, sizeof buf, buf[0]))
                FAIL("a file of %zd bytes, first %#x", n, buf[0]);
            close(fd);
        }
        atomic_fetch_add(&done, 1);
    }
    return 0;
}

static void rename_open(void) {
    close(filled("races-name", 'x', 2 * PAGE));
    crew(rename_side);
    unlink("races-name");
}

/* O_EXCL: из всех, кто создаёт одно имя, удаётся одному. */
static pthread_barrier_t line;
static atomic_int winners;

static void *excl_side(void *arg) {
    int go = 1;
    while (go) {
        pthread_barrier_wait(&line);
        int fd = open("races-excl", O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd >= 0) {
            atomic_fetch_add(&winners, 1);
            close(fd);
        } else if (errno != EEXIST) {
            FAIL("open: %s", strerror(errno));
        }
        pthread_barrier_wait(&line);
        if (arg == 0) {
            if (atomic_exchange(&winners, 0) != 1)
                FAIL("not one thread created the file");
            MUST(!unlink("races-excl"));
            atomic_fetch_add(&done, 1);
            atomic_fetch_add(&beat, 1);
            running();
        }
        pthread_barrier_wait(&line);
        go = !atomic_load(&stop);
        pthread_barrier_wait(&line);
    }
    return 0;
}

static void excl(void) {
    pthread_barrier_init(&line, 0, THREADS);
    crew(excl_side);
    pthread_barrier_destroy(&line);
}

/* Записи до PIPE_BUF неделимы: каждая прочитана целиком и один раз. */
struct message {
    uint64_t number, sum;
    char body[240];
};
static int channel[2];
static atomic_ulong written, sum_in, sum_out;

static void *pipe_side(void *arg) {
    struct message m;
    if ((long)arg % 2) {
        while (running()) {
            m.number = atomic_fetch_add(&written, 1) + 1;
            m.sum = ~m.number;
            memset(m.body, (int)m.number, sizeof m.body);
            MUST(write(channel[1], &m, sizeof m) == sizeof m);
            atomic_fetch_add(&sum_in, m.number * m.number);
        }
        m.number = 0;
        MUST(write(channel[1], &m, sizeof m) == sizeof m);
        return 0;
    }
    for (;;) {
        ssize_t n = read(channel[0], &m, sizeof m);
        if (n != sizeof m)
            FAIL("read %zd of %zu bytes", n, sizeof m);
        if (!m.number)
            return 0;
        if (m.sum != ~m.number || !all(m.body, sizeof m.body, (unsigned char)m.number))
            FAIL("a message mixed with another");
        atomic_fetch_add(&sum_out, m.number * m.number);
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
    }
}

static void pipe_records(void) {
    MUST(!pipe2(channel, 0));
    atomic_store(&written, 0), atomic_store(&sum_in, 0), atomic_store(&sum_out, 0);
    crew(pipe_side);
    if (atomic_load(&written) != atomic_load(&done) || atomic_load(&sum_in) != atomic_load(&sum_out))
        FAIL("%lu messages written, %lu read", atomic_load(&written), atomic_load(&done));
    close(channel[0]), close(channel[1]);
}

/* Замок и условие на futex: пробуждение не теряется. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t turned = PTHREAD_COND_INITIALIZER;
static unsigned long turn;

static void *futex_side(void *arg) {
    unsigned long mine = (unsigned long)arg;
    pthread_mutex_lock(&lock);
    for (;;) {
        while (turn % THREADS != mine && !atomic_load(&stop))
            pthread_cond_wait(&turned, &lock);
        if (atomic_load(&stop))
            break;
        turn++;
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
        running();
        pthread_cond_broadcast(&turned);
    }
    pthread_mutex_unlock(&lock);
    return 0;
}

static void futex_turns(void) {
    turn = 0;
    crew(futex_side);
    if (turn != atomic_load(&done))
        FAIL("%lu turns, %lu counted", turn, atomic_load(&done));
}

/* Мьютекс с наследованием приоритета передаёт ядро: владелец всегда один, а
 * сигнал без SA_RESTART и вышедший срок не дают ни второго владельца, ни
 * вечного сна. */
static pthread_t rivals[THREADS];
static atomic_int holders;

static void on_poke(int sig) { (void)sig; }

static void *pi_side(void *arg) {
    long mine = (long)arg;
    rivals[mine] = pthread_self();
    atomic_fetch_add(&present, 1);
    while (atomic_load(&present) < THREADS)
        sched_yield();
    for (unsigned long i = mine; running(); i++) {
        if (i % 4 == 3) {
            struct timespec at;
            clock_gettime(CLOCK_REALTIME, &at);
            at.tv_nsec += 20000;
            if (at.tv_nsec >= 1000000000)
                at.tv_nsec -= 1000000000, at.tv_sec++;
            atomic_store(&where[mine], 1);
            int r = pthread_mutex_timedlock(&handed, &at);
            if (r == ETIMEDOUT)
                continue;
            if (r)
                FAIL("timedlock: %s", strerror(r));
        } else {
            atomic_store(&where[mine], 2);
            int r = pthread_mutex_lock(&handed);
            if (r)
                FAIL("lock: %s", strerror(r));
        }
        atomic_store(&where[mine], 3);
        if (atomic_fetch_add(&holders, 1))
            FAIL("two owners of one mutex");
        turn++;
        if (i % 8 == 0)
            pthread_kill(rivals[(mine + 1 + i / 8 % (THREADS - 1)) % THREADS], SIGUSR2);
        atomic_fetch_sub(&holders, 1);
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
        atomic_store(&where[mine], 4);
        int r = pthread_mutex_unlock(&handed);
        atomic_store(&where[mine], 5);
        if (r)
            FAIL("unlock: %s", strerror(r));
    }
    /* Сигнал ушедшему потоку — ошибка самой проверки: уходят вместе. */
    atomic_store(&where[mine], 6);
    atomic_fetch_sub(&present, 1);
    while (atomic_load(&present) > 0)
        sched_yield();
    return 0;
}

static void mutex_kind(pthread_mutex_t *m, int protocol, int robust) {
    pthread_mutexattr_t a;
    int r = pthread_mutexattr_init(&a);
    if (!r)
        r = pthread_mutexattr_setprotocol(&a, protocol);
    if (!r)
        r = pthread_mutexattr_setrobust(&a, robust);
    if (!r)
        r = pthread_mutex_init(m, &a);
    if (r)
        FAIL("mutex: %s", strerror(r));
}

static void pi_mutex(void) {
    struct sigaction act = {.sa_handler = on_poke};
    MUST(!sigaction(SIGUSR2, &act, 0));
    mutex_kind(&handed, PTHREAD_PRIO_INHERIT, PTHREAD_MUTEX_STALLED);
    turn = 0;
    crew(pi_side);
    if (turn != atomic_load(&done))
        FAIL("%lu turns, %lu counted", turn, atomic_load(&done));
    int r = pthread_mutex_trylock(&handed);
    if (r)
        FAIL("the mutex stayed locked: %s", strerror(r));
    pthread_mutex_unlock(&handed);
}

/* Слово мьютекса ядро читает целиком: хозяин меняет его без вызова, и половины
 * двух значений — номер потока, которого нет (ESRCH) или который просит сам
 * (EDEADLK). glibc после такого ответа засыпает навсегда. */
static atomic_int pi_word;

static void *nothing(void *arg) { return arg; }

static void *pi_word_side(void *arg) {
    if ((long)arg > 1)
        return 0;
    int me = (int)syscall(SYS_gettid);
    while (running()) {
        int was = 0;
        if (arg) {
            if (syscall(SYS_futex, &pi_word, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0, 0, 0)) {
                if (errno != EAGAIN)
                    FAIL("trylock: %s", strerror(errno));
                atomic_fetch_add(&done, 1);
                continue;
            }
        } else if (!atomic_compare_exchange_strong(&pi_word, &was, me)) {
            continue;
        }
        was = me;
        if (!atomic_compare_exchange_strong(&pi_word, &was, 0))
            MUST(!syscall(SYS_futex, &pi_word, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0));
    }
    return 0;
}

static void pi_torn(void) {
    /* Номера потоков — больше байта: иначе половина слова не видна. */
    for (int i = 0; i < 600; i++) {
        pthread_t t;
        MUST(!pthread_create(&t, 0, nothing, 0));
        pthread_join(t, 0);
    }
    crew(pi_word_side);
}

/* Поток завершается с мьютексом: следующий узнаёт об этом (EOWNERDEAD), и
 * никто не ждёт умершего вечно. */
static atomic_int clean;

static void *heir_side(void *arg) {
    pthread_mutex_t *m = arg;
    int r = pthread_mutex_lock(m);
    if (r == EOWNERDEAD)
        pthread_mutex_consistent(m);
    else if (r)
        FAIL("lock: %s", strerror(r));
    else
        atomic_fetch_add(&clean, 1);
    if (atomic_fetch_add(&holders, 1))
        FAIL("two owners of one mutex");
    atomic_fetch_sub(&holders, 1);
    return 0;
}

static void owner_dies(void) {
    for (unsigned long i = 0; running(); i++) {
        pthread_mutex_t m;
        mutex_kind(&m, i % 2 ? PTHREAD_PRIO_INHERIT : PTHREAD_PRIO_NONE, PTHREAD_MUTEX_ROBUST);
        atomic_store(&clean, 0);
        pthread_t t[THREADS];
        for (int k = 0; k < THREADS; k++)
            MUST(!pthread_create(&t[k], 0, heir_side, &m));
        for (int k = 0; k < THREADS; k++)
            pthread_join(t[k], 0);
        if (atomic_load(&clean) != 1)
            FAIL("%d threads found the mutex clean", atomic_load(&clean));
        int r = pthread_mutex_lock(&m);
        if (r != EOWNERDEAD)
            FAIL("after the last owner: %s", strerror(r));
        pthread_mutex_consistent(&m);
        pthread_mutex_unlock(&m);
        pthread_mutex_destroy(&m);
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
    }
}

/* Права и подмена страницы видны всем ядрам к возврату из вызова: устаревшая
 * запись TLB дала бы дописать в страницу только для чтения или в чужую. */
static char *arena;
static __thread sigjmp_buf back;
static atomic_ulong faults;

static void on_fault(int sig) {
    (void)sig;
    atomic_fetch_add(&faults, 1);
    siglongjmp(back, 1);
}

/* Пишущих двое: права снимает поток, которому не ждать за ними ядра, — иначе
 * устаревшая запись исчезла бы раньше, чем он посмотрит. */
#define WRITERS 2

static void *tlb_side(void *arg) {
    if ((long)arg > WRITERS)
        return 0;
    volatile uint64_t *cell = (uint64_t *)arena + (long)arg;
    uint64_t was[8];
    uint64_t v = 1;
    if (arg) {
        while (!atomic_load(&stop))
            /* Внутри — без вызовов: с ними поток не уходил бы на другое ядро. */
            if (!sigsetjmp(back, 1))
                while (!atomic_load_explicit(&stop, memory_order_relaxed))
                    *cell = v++;
        return 0;
    }
    for (unsigned i = 0; running(); i++) {
        if (i % 2) {
            MUST(!mprotect(arena, PAGE, PROT_READ));
        } else {
            MUST(mmap(arena, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == arena);
            if (!all(arena, PAGE, 0))
                FAIL("a new page is not empty");
        }
        memcpy(was, arena, sizeof was);
        for (volatile int spin = 0; spin < 3000; spin++)
            ;
        if (memcmp(was, arena, sizeof was))
            FAIL("a write went through after the page became read-only (%s)", i % 2 ? "mprotect" : "mmap");
        MUST(!mprotect(arena, PAGE, PROT_READ | PROT_WRITE));
        /* Снимать права есть смысл, только когда все снова пишут: пока поток
         * разбирает прошлый отказ, записи TLB у него нет. */
        for (int k = 1; k <= WRITERS; k++) {
            volatile uint64_t *cell = (uint64_t *)arena + k;
            uint64_t before = *cell;
            while (*cell == before && running())
                ;
        }
        /* После отказа поток идёт там же, где ядро ОС, и уходит на своё ядро
         * процессора, только посчитав подольше. */
        usleep(5000);
        atomic_fetch_add(&done, 1);
    }
    return 0;
}

static void tlb(void) {
    struct sigaction sa = {.sa_handler = on_fault, .sa_flags = SA_NODEFER};
    MUST(!sigaction(SIGSEGV, &sa, 0));
    arena = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST(arena != MAP_FAILED);
    atomic_store(&faults, 0);
    crew(tlb_side);
    if (!atomic_load(&faults))
        FAIL("the writers never met a read-only page");
    munmap(arena, PAGE);
    signal(SIGSEGV, SIG_DFL);
}

/* Буфер снимают под вызовом: EFAULT или честный счёт, страницы вокруг целы. */
#define SPAN 16
static int source;

static void *unmap_side(void *arg) {
    char *area = arena + PAGE;
    for (unsigned i = 0; running(); i++) {
        if ((long)arg < 2) {
            ssize_t n = pread(source, area, SPAN * PAGE, 0);
            if (n < 0 ? errno != EFAULT : n == 0 || n > SPAN * PAGE)
                FAIL("pread: %zd, %s", n, strerror(errno));
        } else if ((long)arg == 2) {
            MUST(!munmap(area + i % SPAN * PAGE, PAGE));
            MUST(mmap(area + i % SPAN * PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != MAP_FAILED);
        } else {
            /* Соседний поток как раз снял страницу — ENOMEM, остальные отданы. */
            MUST(!madvise(area, SPAN * PAGE, MADV_DONTNEED) || errno == ENOMEM);
        }
        atomic_fetch_add(&done, 1);
    }
    return 0;
}

static void unmap_read(void) {
    source = filled("races-source", 's', SPAN * PAGE);
    arena = mmap(0, (SPAN + 2) * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST(arena != MAP_FAILED);
    memset(arena, 'g', PAGE);
    memset(arena + (SPAN + 1) * PAGE, 'g', PAGE);
    crew(unmap_side);
    if (!all(arena, PAGE, 'g') || !all(arena + (SPAN + 1) * PAGE, PAGE, 'g'))
        FAIL("a neighbour page changed");
    /* Страницу могли сменить посреди копии: начало ушло в прежнюю, и в новой
     * нули стоят рядом с прочитанным. Других байтов быть не может. */
    for (int i = PAGE; i < (SPAN + 1) * PAGE; i++)
        if (arena[i] != 0 && arena[i] != 's')
            FAIL("page %d holds something else: %#x", i / PAGE, (unsigned char)arena[i]);
    munmap(arena, (SPAN + 2) * PAGE);
    close(source);
    unlink("races-source");
}

/* EPOLLONESHOT: дескриптор обслуживает один поток за раз, события не пропадают. */
#define BELLS 8
static int poller, bells[BELLS];
static atomic_int serving[BELLS];
static atomic_ulong rung, heard;

static void *epoll_side(void *arg) {
    uint64_t v = 1;
    if (arg == 0) {
        for (unsigned i = 0; running(); i++) {
            atomic_fetch_add(&rung, 1);
            MUST(write(bells[i % BELLS], &v, sizeof v) == sizeof v);
            if (i % 64 == 0)
                sched_yield();
        }
        while (atomic_load(&heard) < atomic_load(&rung))
            usleep(1000);
        atomic_store(&stop, 2);
        return 0;
    }
    while (atomic_load(&stop) != 2) {
        struct epoll_event e;
        int n = epoll_wait(poller, &e, 1, 50);
        MUST(n >= 0);
        if (!n)
            continue;
        int k = e.data.fd;
        if (atomic_fetch_add(&serving[k], 1))
            FAIL("two threads serve one descriptor");
        /* Событие ещё не прочитано: без ONESHOT его получил бы и сосед. */
        for (volatile int spin = 0; spin < 20000; spin++)
            ;
        if (read(bells[k], &v, sizeof v) == sizeof v)
            atomic_fetch_add(&heard, v);
        else if (errno != EAGAIN)
            FAIL("eventfd: %s", strerror(errno));
        atomic_fetch_sub(&serving[k], 1);
        e.events = EPOLLIN | EPOLLONESHOT;
        MUST(!epoll_ctl(poller, EPOLL_CTL_MOD, bells[k], &e));
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
    }
    return 0;
}

static void epoll_oneshot(void) {
    MUST((poller = epoll_create1(0)) >= 0);
    atomic_store(&rung, 0), atomic_store(&heard, 0);
    for (int i = 0; i < BELLS; i++) {
        struct epoll_event e = {.events = EPOLLIN | EPOLLONESHOT, .data.fd = i};
        MUST((bells[i] = eventfd(0, EFD_NONBLOCK)) >= 0);
        MUST(!epoll_ctl(poller, EPOLL_CTL_ADD, bells[i], &e));
    }
    crew(epoll_side);
    if (atomic_load(&heard) != atomic_load(&rung))
        FAIL("%lu events of %lu", atomic_load(&heard), atomic_load(&rung));
    for (int i = 0; i < BELLS; i++)
        close(bells[i]);
    close(poller);
}

/* Сигнал умирающему потоку: доставлен или ESRCH, а завершение видно всегда. */
static atomic_int victim;
static atomic_ulong signals;

static void on_usr1(int sig) {
    (void)sig;
    atomic_fetch_add(&signals, 1);
}

static void *mayfly(void *arg) {
    atomic_store(&victim, (int)syscall(SYS_gettid));
    for (volatile long spin = 0; spin < (long)arg; spin++)
        ;
    return 0;
}

static void *exit_side(void *arg) {
    for (unsigned i = 0; running(); i++) {
        if ((long)arg < 2) {
            pthread_t t;
            MUST(!pthread_create(&t, 0, mayfly, (void *)(long)(i % 32 * 200)));
            MUST(!pthread_join(t, 0));
            atomic_fetch_add(&done, 1);
            atomic_fetch_add(&beat, 1);
        } else {
            int tid = atomic_load(&victim);
            if (tid && syscall(SYS_tgkill, getpid(), tid, SIGUSR1) && errno != ESRCH)
                FAIL("tgkill: %s", strerror(errno));
        }
    }
    return 0;
}

static void thread_exit(void) {
    struct sigaction sa = {.sa_handler = on_usr1, .sa_flags = SA_RESTART};
    MUST(!sigaction(SIGUSR1, &sa, 0));
    atomic_store(&victim, 0);
    crew(exit_side);
}

/* Одно слушающее гнездо на всех: каждое соединение принимает один поток. */
static int listener;
static struct sockaddr_in here;
static atomic_ulong dialed;

static void *accept_side(void *arg) {
    uint64_t v;
    if ((long)arg % 2) {
        while (running()) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            MUST(fd >= 0);
            MUST(!connect(fd, (struct sockaddr *)&here, sizeof here));
            uint64_t mine = atomic_fetch_add(&dialed, 1) + 1;
            MUST(write(fd, &mine, sizeof mine) == sizeof mine);
            MUST(recv(fd, &v, sizeof v, MSG_WAITALL) == sizeof v);
            if (v != ~mine)
                FAIL("an answer to someone else");
            close(fd);
            atomic_fetch_add(&done, 1);
            atomic_fetch_add(&beat, 1);
        }
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        MUST(!connect(fd, (struct sockaddr *)&here, sizeof here));
        v = 0;
        MUST(write(fd, &v, sizeof v) == sizeof v);
        MUST(recv(fd, &v, sizeof v, MSG_WAITALL) == sizeof v);
        close(fd);
        return 0;
    }
    for (int last = 0; !last;) {
        int fd = accept4(listener, 0, 0, SOCK_CLOEXEC);
        MUST(fd >= 0);
        MUST(recv(fd, &v, sizeof v, MSG_WAITALL) == sizeof v);
        last = v == 0;
        v = ~v;
        MUST(write(fd, &v, sizeof v) == sizeof v);
        close(fd);
    }
    return 0;
}

static void accept_one(void) {
    socklen_t len = sizeof here;
    MUST((listener = socket(AF_INET, SOCK_STREAM, 0)) >= 0);
    here = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    MUST(!bind(listener, (struct sockaddr *)&here, sizeof here));
    MUST(!listen(listener, 64));
    MUST(!getsockname(listener, (struct sockaddr *)&here, &len));
    atomic_store(&dialed, 0);
    crew(accept_side);
    close(listener);
}

/* Блокировка диапазона файла (OFD) — у одного владельца. */
static atomic_int inside;

static void *lock_side(void *arg) {
    (void)arg;
    int fd = open("races-lock", O_RDWR);
    MUST(fd >= 0);
    while (running()) {
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
        MUST(!fcntl(fd, F_OFD_SETLKW, &l));
        if (atomic_fetch_add(&inside, 1))
            FAIL("two owners of one range");
        atomic_fetch_sub(&inside, 1);
        l.l_type = F_UNLCK;
        MUST(!fcntl(fd, F_OFD_SETLK, &l));
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
    }
    close(fd);
    return 0;
}

static void file_lock(void) {
    close(filled("races-lock", 'l', PAGE));
    crew(lock_side);
    unlink("races-lock");
}

/* timerfd. Все читают один периодический таймер: каждое срабатывание сосчитано
 * один раз. Между этим каждый ждёт свой разовый — тот приходит всегда и не
 * раньше срока — и бросает заведённые таймеры. */
#define PERIOD 300000 /* нс */
static int metronome;
static atomic_ulong ticks;

static struct itimerspec in_ns(long value, long interval) {
    struct itimerspec s = {.it_value.tv_nsec = value, .it_interval.tv_nsec = interval};
    return s;
}

static void *timer_side(void *arg) {
    unsigned seed = (unsigned)(long)arg + 1;
    int mine = timerfd_create(CLOCK_MONOTONIC, 0), ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLIN | EPOLLET};
    uint64_t v;
    MUST(mine >= 0 && ep >= 0);
    MUST(!epoll_ctl(ep, EPOLL_CTL_ADD, mine, &e));
    while (running()) {
        long wait = 1 + rand_r(&seed) % 1500000;
        struct itimerspec s = in_ns(wait, 0);
        double from = now();
        MUST(!timerfd_settime(mine, 0, &s, 0));
        if (rand_r(&seed) % 2)
            MUST(epoll_wait(ep, &e, 1, -1) == 1);
        MUST(read(mine, &v, sizeof v) == sizeof v);
        /* Часы ядра — в микросекундах. */
        if (v != 1 || now() - from < wait / 1e9 - 2e-6)
            FAIL("%lu ticks after %.0f ns of %ld", (unsigned long)v, (now() - from) * 1e9, wait);
        if (read(metronome, &v, sizeof v) == sizeof v)
            atomic_fetch_add(&ticks, v);
        else if (errno != EAGAIN)
            FAIL("metronome: %s", strerror(errno));
        int left = timerfd_create(CLOCK_REALTIME, 0);
        MUST(left >= 0);
        s = in_ns(1 + rand_r(&seed) % 2000000, PERIOD);
        MUST(!timerfd_settime(left, 0, &s, 0));
        MUST(!close(left));
        atomic_fetch_add(&done, 1);
        atomic_fetch_add(&beat, 1);
    }
    close(ep);
    close(mine);
    return 0;
}

static void timers(void) {
    struct itimerspec s = in_ns(PERIOD, PERIOD);
    uint64_t v = 0;
    MUST((metronome = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK)) >= 0);
    atomic_store(&ticks, 0);
    double before = now();
    MUST(!timerfd_settime(metronome, 0, &s, 0));
    double after = now();
    crew(timer_side);
    double least = now() - after;
    if (read(metronome, &v, sizeof v) != sizeof v)
        MUST(errno == EAGAIN);
    double most = now() - before;
    unsigned long n = atomic_load(&ticks) + v;
    if (n + 1 < least * 1e9 / PERIOD || n > most * 1e9 / PERIOD + 1)
        FAIL("%lu ticks in %.6f s", n, most);
    close(metronome);
}

static const struct {
    const char *name;
    void (*run)(void);
} cases[] = {
    {"dup2-read", dup2_read},   {"close-read", close_read},       {"hangup", hangup},
    {"append", append},         {"rename-open", rename_open},     {"excl", excl},
    {"pipe-records", pipe_records}, {"futex-turns", futex_turns}, {"tlb", tlb},
    {"unmap-read", unmap_read}, {"epoll-oneshot", epoll_oneshot}, {"thread-exit", thread_exit},
    {"accept", accept_one},     {"file-lock", file_lock},
    {"pi-word", pi_torn},
    {"pi-mutex", pi_mutex},     {"owner-dies", owner_dies},       {"timers", timers},
};

int main(int argc, char **argv) {
    pthread_t dog;
    int ran = 0;
    if (argc > 1)
        seconds = atof(argv[1]);
    /* Свой каталог — чтобы прогоны рядом не портили файлы друг другу. */
    const char *dir = getenv("RACES_DIR");
    MUST(!chdir(dir ? dir : "/tmp"));
    signal(SIGPIPE, SIG_IGN);
    MUST(!pthread_create(&dog, 0, watchdog, 0));
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        int wanted = argc <= 2;
        for (int k = 2; k < argc; k++)
            wanted |= !strcmp(argv[k], cases[i].name);
        if (!wanted)
            continue;
        name = cases[i].name;
        atomic_store(&stop, 0);
        atomic_store(&done, 0);
        deadline = now() + seconds;
        cases[i].run();
        atomic_fetch_add(&beat, 1);
        if (!atomic_load(&done))
            FAIL("nothing happened");
        printf("races %s: ok %lu\n", name, atomic_load(&done));
        fflush(stdout);
        ran++;
    }
    printf("races done: %d\n", ran);
    return 0;
}
