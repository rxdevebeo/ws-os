// Случайные последовательности системных вызовов: одна программа с одним
// зерном выполняет одни и те же шаги на Linux и в WS-OS (tools/test-abi-diff.sh).
//   abi-diff КАТАЛОГ ЗЕРНО ЧИСЛО [РАЗДЕЛ]             распечатка шагов в stdout
//   abi-diff КАТАЛОГ ЗЕРНО ЧИСЛО РАЗДЕЛ|all ОБРАЗЕЦ  сверка с распечаткой Linux
// Выбор шагов не зависит от ответов ядра, поэтому строки двух прогонов идут в
// ногу; после первого расхождения остаток последовательности не сверяется:
// состояние уже разное. В строке — только то, что обещает Linux: без
// адресов, pid, порядка готовых событий и времени.
// signalfd и sigqueue в WS-OS нет намеренно.
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define STEPS 40
#define LINE 800

static uint64_t rng;
static uint32_t below(uint32_t n) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)((rng * 0x2545F4914F6CDD1DULL) >> 33) % n;
}

static FILE *sample;       // распечатка Linux; NULL — печатать свою
static const char *section;
static int sequence, step, broken, bad, shown, checked;
static char history[STEPS * 2][LINE];

static void line(const char *format, ...) __attribute__((format(printf, 1, 2)));
// Лишний фронт EPOLLET (" fd4:OUT~") — не ошибка, потерянный — ошибка:
// убирает из `text` те, которых нет в `want`.
static void drop_extra_edges(char *text, const char *want) {
    for (char *at = text; (at = strstr(at, " fd"));) {
        size_t len = 1 + strcspn(at + 1, " ");
        char token[80], name[16];
        snprintf(token, sizeof token, "%.*s", (int)len, at);
        snprintf(name, sizeof name, "%.*s", (int)strcspn(token, ":") + 1, token);
        if (token[len - 1] == '~' && !strstr(want, name)) memmove(at, at + len, strlen(at + len) + 1);
        else at += len;
    }
}

static void line(const char *format, ...) {
    char text[LINE], want[LINE];
    int n = snprintf(text, sizeof text, "%s %d.%d ", section, sequence, step);
    va_list args;
    va_start(args, format);
    vsnprintf(text + n, sizeof text - n, format, args);
    va_end(args);
    if (!sample) {
        puts(text);
        return;
    }
    if (!fgets(want, sizeof want, sample)) {
        printf("DIFF: sample ended at: %s\n", text);
        exit(1);
    }
    want[strcspn(want, "\n")] = 0;
    checked++;
    if (broken) return;
    if (strstr(text, " wait =")) drop_extra_edges(text, want);
    if (!strcmp(text, want)) {
        strcpy(history[step % (STEPS * 2)], text);
        return;
    }
    broken = 1;
    bad++;
    if (shown++ >= 6) return;
    for (int i = step > 14 ? step - 14 : 0; i < step; i++) printf("     %s\n", history[i]);
    printf("DIFF linux: %s\nDIFF wsos:  %s\n", want, text);
}

static const char *err(long r) {
    static char text[4][24];
    static int k;
    char *t = text[k++ % 4];
    if (r < 0) snprintf(t, 24, "%s", strerrorname_np(errno) ?: "?");
    else snprintf(t, 24, "%ld", r);
    return t;
}

static char base[200];
static char *path(const char *name) {
    static char text[4][256];
    static int k;
    char *t = text[k++ % 4];
    snprintf(t, 256, "%s/%s", base, name);
    return t;
}

// --- epoll, poll и готовность ------------------------------------------------

enum { FDS = 10 };
static int fds[FDS];

static void events_text(char *out, uint32_t e) {
    static const struct { uint32_t bit; const char *name; } names[] = {
        {EPOLLIN, "IN"}, {EPOLLPRI, "PRI"}, {EPOLLOUT, "OUT"}, {EPOLLERR, "ERR"}, {EPOLLHUP, "HUP"}, {EPOLLRDHUP, "RDHUP"},
        {EPOLLRDNORM, "RDN"}, {EPOLLWRNORM, "WRN"}, {EPOLLONESHOT, "ONESHOT"}, {EPOLLET, "ET"}};
    *out = 0;
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++)
        if (e & names[i].bit) {
            if (*out) strcat(out, "|");
            strcat(out, names[i].name);
        }
    if (!*out) strcpy(out, "0");
}

static int by_data(const void *a, const void *b) {
    const struct epoll_event *x = a, *y = b;
    return (x->data.u32 > y->data.u32) - (x->data.u32 < y->data.u32);
}

static void epoll_sequence(void) {
    // 0-1 канал, 2-3 канал, 4-5 пара сокетов, 6 eventfd, 7 он же счётчиком,
    // 8 — вложенный epoll, 9 — место для dup.
    int ep = epoll_create1(EPOLL_CLOEXEC);
    pipe2(fds, O_NONBLOCK);
    pipe2(fds + 2, O_NONBLOCK);
    socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds + 4);
    fds[6] = eventfd(0, EFD_NONBLOCK);
    fds[7] = eventfd(2, EFD_NONBLOCK | EFD_SEMAPHORE);
    fds[8] = epoll_create1(0);
    fds[9] = -1;
    int event9 = 0; // на месте 9 — копия eventfd
    char text[200];
    static char data[4096];
    int edge[FDS] = {0};
    for (step = 0; step < STEPS; step++) {
        int k = below(FDS), fd = fds[k];
        switch (below(12)) {
        case 0: case 1: case 2: {
            static const int ops[] = {EPOLL_CTL_ADD, EPOLL_CTL_ADD, EPOLL_CTL_MOD, EPOLL_CTL_DEL};
            static const char *names[] = {"add", "add", "mod", "del"};
            static const uint32_t bits[] = {EPOLLIN, EPOLLIN | EPOLLOUT, EPOLLOUT, EPOLLIN | EPOLLRDHUP, EPOLLRDHUP, 0};
            int o = below(4), inner = below(8) == 0;
            struct epoll_event e = {bits[below(6)] | (below(3) ? 0 : EPOLLET) | (below(4) ? 0 : EPOLLONESHOT), {.u32 = k}};
            // Лишний фронт снял бы и подписку на один раз.
            if (e.events & EPOLLET) e.events &= ~EPOLLONESHOT;
            events_text(text, e.events);
            int r = epoll_ctl(inner ? fds[8] : ep, ops[o], fd, &e);
            if (!r && !inner) edge[k] = !!(e.events & EPOLLET);
            line("ctl %s %s fd%d %s = %s", inner ? "inner" : "outer", names[o], k, text, err(r));
            break;
        }
        case 3: case 4: case 5: {
            struct epoll_event got[FDS * 2];
            char all[300] = "";
            int n = epoll_wait(ep, got, FDS * 2, 0);
            if (n > 0) qsort(got, n, sizeof *got, by_data);
            for (int i = 0; i < n; i++) {
                events_text(text, got[i].events);
                snprintf(all + strlen(all), sizeof all - strlen(all), " fd%u:%s%s", got[i].data.u32, text, edge[got[i].data.u32] ? "~" : "");
            }
            line("wait =%s%s", n < 0 ? err(n) : "", all);
            break;
        }
        case 6: case 7: {
            size_t n = 1 + below(400);
            if (k == 6 || k == 7) {
                uint64_t v = below(8) ? below(5) : UINT64_MAX - below(3);
                line("eventfd fd%d += %lld = %s", k, (long long)v, err(write(fd, &v, 8)));
            } else {
                // Больше 8 байт в eventfd: старые ядра Linux пишут первые 8,
                // новые отвечают EINVAL — сравнивать не с чем.
                if (k == 9 && event9 && n > 8) n = 8;
                line("write fd%d %zu = %s", k, n, err(write(fd, data, n)));
            }
            break;
        }
        case 8: case 9: {
            uint64_t v = 0;
            size_t n = 1 + below(600);
            if (k == 6 || k == 7) line("eventfd fd%d read = %s", k, err(read(fd, &v, 8) < 0 ? -1 : (long)v));
            else line("read fd%d %zu = %s", k, n, err(read(fd, data, n)));
            break;
        }
        case 10: {
            struct pollfd p[FDS];
            char all[300] = "";
            for (int i = 0; i < FDS; i++) p[i] = (struct pollfd){fds[i], (short)(below(2) ? POLLIN | POLLRDHUP : POLLOUT), 0};
            int n = poll(p, FDS, 0);
            for (int i = 0; i < FDS; i++)
                if (p[i].revents) {
                    events_text(text, p[i].revents & ~POLLNVAL);
                    snprintf(all + strlen(all), sizeof all - strlen(all), " fd%d:%s%s", i, text, p[i].revents & POLLNVAL ? "NVAL" : "");
                }
            line("poll = %s%s", err(n), all);
            break;
        }
        case 11:
            if (below(3) == 0 && fds[9] < 0 && k < 8) {
                fds[9] = dup(fd);
                event9 = k == 6 || k == 7;
                line("dup fd%d to fd9 = %s", k, fds[9] < 0 ? err(-1) : "ok");
            } else if (below(3) == 0 && (k == 4 || k == 5)) {
                int how = below(3);
                line("shutdown fd%d %d = %s", k, how, err(shutdown(fd, how)));
            } else if (below(2) && k != 8) {
                line("close fd%d = %s", k, err(close(fd)));
                fds[k] = -1;
            } else {
                line("nothing");
            }
            break;
        }
    }
    for (int i = 0; i < FDS; i++)
        if (fds[i] >= 0) close(fds[i]);
    close(ep);
}

// --- память --------------------------------------------------------------------

enum { PAGES = 24 };
static int probe[2];

// Страница: '-' — нет или не читается, иначе первый байт.
static void pages_text(char *out, unsigned char *region) {
    for (int i = 0; i < PAGES; i++) {
        unsigned char c = 0;
        if (write(probe[1], region + i * 4096, 1) == 1 && read(probe[0], &c, 1) == 1) out += sprintf(out, "%x", c & 15);
        else *out++ = '-';
    }
    *out = 0;
}

static void mmap_sequence(void) {
    unsigned char *region = mmap(NULL, (PAGES + 2) * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) exit(2);
    region += 4096;
    static char fill[4096 * 5 + 100];
    for (size_t i = 0; i < sizeof fill; i++) fill[i] = 8 + i / 4096;
    int file = open(path("mapped"), O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (write(file, fill, sizeof fill) != sizeof fill) exit(2);
    char state[PAGES + 1];
    // Общая анонимная память без fork у WS-OS — та же частная: `DONTNEED` её
    // обнуляет, а Linux оставляет. После неё таких шагов нет.
    int shared = 0;
    static const int prots[] = {PROT_READ | PROT_WRITE, PROT_READ, PROT_NONE, PROT_READ | PROT_WRITE, PROT_READ | PROT_WRITE};
    static const char *prot_names[] = {"rw", "r", "none", "rw", "rw"};
    for (step = 0; step < STEPS; step++) {
        int a = below(PAGES), n = 1 + below(below(3) ? 4 : PAGES), p = below(5);
        if (a + n > PAGES) n = PAGES - a;
        unsigned char *at = region + a * 4096;
        size_t len = n * 4096 - (below(6) ? 0 : 1 + below(4000));
        char what[120];
        long r;
#define PLACED(call) ({ void *m_ = (call); m_ == MAP_FAILED ? -1L : m_ == (void *)at ? 0L : 1L; })
        switch (below(11)) {
        case 0: case 1:
            r = PLACED(mmap(at, len, prots[p], MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
            sprintf(what, "mmap %d+%d %s", a, n, prot_names[p]);
            break;
        case 2:
            shared = 1;
            r = PLACED(mmap(at, len, prots[p], MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
            sprintf(what, "mmap shared %d+%d %s", a, n, prot_names[p]);
            break;
        case 3: {
            int off = below(3), count = n > 3 ? 3 : n;
            r = PLACED(mmap(at, count * 4096, prots[p], MAP_PRIVATE | MAP_FIXED, file, off * 4096));
            sprintf(what, "mmap file@%d %d+%d %s", off, a, count, prot_names[p]);
            break;
        }
        case 4:
            r = PLACED(mmap(at, len, prots[p], MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));
            sprintf(what, "mmap noreplace %d+%d %s", a, n, prot_names[p]);
            break;
        case 5:
            r = munmap(at, len);
            sprintf(what, "munmap %d+%d", a, n);
            break;
        case 6: case 7:
            r = mprotect(at, len, prots[p]);
            sprintf(what, "mprotect %d+%d %s", a, n, prot_names[p]);
            break;
        case 8:
            if (shared) {
                line("nothing");
                continue;
            }
            r = madvise(at, len, MADV_DONTNEED);
            sprintf(what, "dontneed %d+%d", a, n);
            break;
        case 9: {
            int m = 1 + below(5);
            if (a + m > PAGES) m = PAGES - a;
            if (n > 5) n = 5;
            // Рост общей анонимной памяти в Linux — страницы за концом её
            // файла (SIGBUS); у WS-OS без fork она та же, что частная.
            if (shared && m > n) m = n;
            r = PLACED(mremap(at, n * 4096, m * 4096, 0));
            // Склеил ли Linux соседние области, зависит от их прошлого.
            if (r < 0 && m > n && errno == EFAULT) errno = ENOMEM;
            sprintf(what, "mremap %d %d->%d", a, n, m);
            break;
        }
        default: {
            // Запись байта ядром: EFAULT, а не SIGSEGV.
            char c = 1 + below(7);
            if (write(probe[1], &c, 1) != 1) exit(2);
            r = read(probe[0], at, 1);
            int e = errno;
            if (r < 0 && read(probe[0], &c, 1) != 1) exit(2);
            errno = e;
            sprintf(what, "store %d %d", a, c);
        }
        }
        const char *result = err(r);
        pages_text(state, region);
        line("%s = %s %s", what, result, state);
    }
    munmap(region - 4096, (PAGES + 2) * 4096);
    close(file);
}

// --- блокировки ------------------------------------------------------------------

static void lock_sequence(void) {
    int f[4];
    for (int i = 0; i < 3; i++) f[i] = open(path("locked"), O_RDWR | O_CREAT, 0600);
    f[3] = dup(f[0]);
    static const short types[] = {F_RDLCK, F_WRLCK, F_UNLCK};
    static const char *names[] = {"read", "write", "unlock"};
    static const int flocks[] = {LOCK_SH, LOCK_EX, LOCK_UN};
    for (step = 0; step < STEPS; step++) {
        int k = below(4), t = below(3);
        struct flock l = {.l_type = types[t], .l_whence = SEEK_SET, .l_start = below(12), .l_len = below(5) ? 1 + below(6) : 0};
        switch (below(8)) {
        case 0: case 1: case 2: case 3:
            line("ofd f%d %s %ld+%ld = %s", k, names[t], (long)l.l_start, (long)l.l_len, err(fcntl(f[k], F_OFD_SETLK, &l)));
            break;
        case 4:
            if (t == 2) t = 1, l.l_type = F_WRLCK;
            int asked_start = l.l_start, asked_len = l.l_len, r = fcntl(f[k], F_OFD_GETLK, &l);
            line("ofd test f%d %s %d+%d = %s %s", k, names[t], asked_start, asked_len, err(r), l.l_type == F_UNLCK ? "free" : "busy");
            break;
        case 5: case 6:
            line("flock f%d %s = %s", k, names[t], err(flock(f[k], flocks[t] | LOCK_NB)));
            break;
        default:
            if (below(3)) {
                line("posix f%d %s %ld+%ld = %s", k, names[t], (long)l.l_start, (long)l.l_len, err(fcntl(f[k], F_SETLK, &l)));
            } else {
                close(f[k]);
                f[k] = open(path("locked"), O_RDWR);
                line("reopen f%d", k);
            }
        }
    }
    for (int i = 0; i < 4; i++) close(f[i]);
}

// --- сигналы ---------------------------------------------------------------------

static const int sigs[] = {SIGUSR1, SIGUSR2, SIGCHLD, SIGTERM, SIGURG, 40, 41};
enum { SIGS = sizeof sigs / sizeof *sigs };
static volatile int order_length, depth;
static char order[200];

static void took(int sig, siginfo_t *info, void *context) {
    (void)context;
    sigset_t now;
    sigprocmask(SIG_SETMASK, NULL, &now);
    int blocked = 0;
    for (int i = 0; i < SIGS; i++) blocked |= sigismember(&now, sigs[i]) << i;
    if (order_length < 150)
        order_length += snprintf(order + order_length, sizeof order - order_length, " %d/%d:%d@%x", sig, info->si_code,
                                 info->si_code == SI_QUEUE ? info->si_value.sival_int : 0, blocked);
}

static void mask_of(sigset_t *set, int bits) {
    sigemptyset(set);
    for (int i = 0; i < SIGS; i++)
        if (bits >> i & 1) sigaddset(set, sigs[i]);
}

static void signal_sequence(void) {
    sigset_t set, all;
    mask_of(&all, 0x7f);
    sigprocmask(SIG_SETMASK, &all, NULL);
    for (int i = 0; i < SIGS; i++) {
        struct sigaction a = {.sa_sigaction = took, .sa_flags = SA_SIGINFO};
        mask_of(&a.sa_mask, below(128));
        if (below(3) == 0) a.sa_flags |= SA_NODEFER;
        sigaction(sigs[i], &a, NULL);
    }
    for (step = 0; step < STEPS; step++) {
        int k = below(SIGS), v = below(100), bits = below(128);
        order_length = 0;
        *order = 0;
        switch (below(9)) {
        // Второй такой же, пока первый ждёт, Linux хранит (40, 41 и посланный
        // и потоку, и процессу), а WS-OS склеивает: таких шагов нет.
        case 0: case 1:
            sigpending(&set);
            if (sigismember(&set, sigs[k])) {
                line("already pending");
                break;
            }
            if (v & 1) {
                line("kill %d = %s%s", sigs[k], err(kill(getpid(), sigs[k])), order);
                break;
            }
            line("tgkill %d = %s%s", sigs[k], err(syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sigs[k])), order); break;
        case 2: case 3: {
            // SA_RESTART, SA_RESETHAND и игнорирование — на лету.
            struct sigaction act = {.sa_sigaction = took, .sa_flags = SA_SIGINFO}, old;
            mask_of(&act.sa_mask, bits);
            // После сброса второй сигнал убил бы процесс — кроме этих двух.
            if (v < 20 && (sigs[k] == SIGURG || sigs[k] == SIGCHLD)) act.sa_flags |= SA_RESETHAND;
            else if (v < 40) act.sa_flags |= SA_NODEFER;
            else if (v < 55) act.sa_flags = 0, act.sa_handler = SIG_IGN;
            const char *r = err(sigaction(sigs[k], &act, &old));
            line("action %d %d %x = %s old %s%s", sigs[k], v, bits, r,
                 old.sa_handler == SIG_IGN ? "ign" : old.sa_handler == SIG_DFL ? "dfl" : "set", order);
            break;
        }
        case 4: case 5: {
            static const int hows[] = {SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK};
            int how = below(3);
            mask_of(&set, bits);
            const char *r = err(sigprocmask(hows[how], &set, NULL));
            line("mask %d %x = %s%s", how, bits, r, order);
            break;
        }
        case 6: {
            int got = 0;
            sigpending(&set);
            for (int i = 0; i < SIGS; i++) got |= sigismember(&set, sigs[i]) << i;
            line("pending = %x", got);
            break;
        }
        case 7: {
            siginfo_t info = {0};
            struct timespec zero = {0, 0};
            mask_of(&set, bits);
            int r = sigtimedwait(&set, &info, &zero);
            const char *text = err(r);
            line("timedwait %x = %s code %d value %d%s", bits, text, r > 0 ? info.si_code : 0,
                 r > 0 && info.si_code == SI_QUEUE ? info.si_value.sival_int : 0, order);
            break;
        }
        default: {
            // Маска на время ожидания: ожидающий сигнал прерывает его сразу.
            struct timespec zero = {0, 0};
            struct pollfd p = {-1, POLLIN, 0};
            mask_of(&set, bits);
            const char *r = err(ppoll(&p, 1, &zero, &set));
            line("ppoll %x = %s%s", bits, r, order);
        }
        }
    }
    // Остатки — чтобы не достались следующей последовательности.
    for (int i = 0; i < SIGS; i++) signal(sigs[i], SIG_IGN);
    for (int i = 0; i < SIGS; i++) signal(sigs[i], SIG_DFL);
    sigemptyset(&set);
    sigprocmask(SIG_SETMASK, &set, NULL);
}

// --- часы и таймеры -----------------------------------------------------------------

static int64_t nanoseconds(struct timespec t) {
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void clock_sequence(void) {
    static const int ids[] = {CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_BOOTTIME, CLOCK_MONOTONIC_RAW, CLOCK_PROCESS_CPUTIME_ID,
                              CLOCK_THREAD_CPUTIME_ID, CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE, 77, -1};
    for (step = 0; step < STEPS; step++) {
        int id = ids[below(10)];
        struct timespec now = {0}, ts = {0};
        static const struct timespec values[] = {{0, 0}, {0, 1}, {0, 2000000}, {1, 1000000000}, {-1, 0}, {0, -1}};
        static const long spans[] = {0, 1000, 2000000};
        switch (below(7)) {
        case 0: line("clock %d = %s", id, err(clock_gettime(id, &now))); break;
        case 1: {
            const char *r = err(clock_getres(id, &ts));
            line("getres %d = %s %s", id, r, ts.tv_sec == 0 && ts.tv_nsec > 0 ? "fine" : "none");
            break;
        }
        case 2: case 3: {
            // Проспал не меньше, чем просили.
            int v = below(6), absolute = below(2), real = below(2);
            id = absolute ? (real ? CLOCK_REALTIME : CLOCK_MONOTONIC) : id;
            // Время процессора спящего процесса не идёт: сон без конца.
            if (id == CLOCK_PROCESS_CPUTIME_ID) id = CLOCK_MONOTONIC;
            ts = values[v];
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t from = nanoseconds(now);
            if (absolute && v < 3) {
                clock_gettime(id, &now);
                int64_t at = nanoseconds(now) + nanoseconds(ts);
                ts = (struct timespec){at / 1000000000, at % 1000000000};
            }
            int e = clock_nanosleep(id, absolute ? TIMER_ABSTIME : 0, &ts, NULL);
            clock_gettime(CLOCK_MONOTONIC, &now);
            // Часы реального времени подводят на ходу: запас. Сколько занял отказ,
            // не важно: на занятой машине он бывает дольше самого сна.
            int slept = nanoseconds(now) - from >= (v < 3 ? nanoseconds(values[v]) * 9 / 10 : 0);
            errno = e;
            line("nanosleep %d %s v%d = %s %s", id, absolute ? "abs" : "rel", v, e ? err(-1) : "0",
                 e ? "refused" : slept ? "slept" : "early");
            break;
        }
        case 4: {
            long span = spans[below(3)];
            struct pollfd p = {-1, POLLIN, 0};
            ts.tv_nsec = span;
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t from = nanoseconds(now);
            const char *r = err(ppoll(&p, 1, &ts, NULL));
            clock_gettime(CLOCK_MONOTONIC, &now);
            line("ppoll %ld = %s %s", span, r, nanoseconds(now) - from >= span ? "slept" : "early");
            break;
        }
        case 5: {
            // Часы одного времени не расходятся и не идут назад.
            int pair = below(3);
            static const int slow[] = {CLOCK_MONOTONIC_COARSE, CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC};
            static const int exact[] = {CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_BOOTTIME};
            clock_gettime(slow[pair], &ts);
            clock_gettime(exact[pair], &now);
            line("pair %d = %s", pair, nanoseconds(now) >= nanoseconds(ts) ? "in order" : "backwards");
            break;
        }
        default: {
            struct itimerval in = {0}, out = {0};
            int which = below(3) + (below(8) ? 0 : 5);
            const char *r = err(setitimer(which, &in, &out));
            line("setitimer off %d = %s", which, r);
        }
        }
    }
}

// --- timerfd ----------------------------------------------------------------

static const char *left_text(struct itimerspec v) {
    static char text[2][80];
    static int k;
    char *t = text[k++ % 2];
    // Остаток зависит от времени, период — нет.
    snprintf(t, 80, "%s/%ld.%09ld", v.it_value.tv_sec || v.it_value.tv_nsec ? "runs" : "off", (long)v.it_interval.tv_sec,
             v.it_interval.tv_nsec);
    return t;
}

static void timer_sequence(void) {
    // 0-2 таймеры, 3 eventfd, 4 — закрытый дескриптор.
    int t[5], ep = epoll_create1(EPOLL_CLOEXEC);
    static const int clocks[] = {CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_BOOTTIME};
    // Прошедший срок, далёкий и неверные. Период — 285 лет: число срабатываний
    // не зависит от времени.
    static const struct timespec values[] = {{0, 0}, {0, 1}, {0, 1}, {0, 1000}, {4000000000, 0}, {4000000000, 5}, {0, 1000000000}, {-1, 0}, {0, -1}};
    static const struct timespec periods[] = {{0, 0}, {0, 0}, {9000000000, 0}, {9000000000, 7}, {0, 1000000000}, {-1, 0}};
    static const int flags[] = {0, 0, TFD_TIMER_ABSTIME, TFD_TIMER_ABSTIME, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, TFD_TIMER_CANCEL_ON_SET, 4, -1};
    for (int i = 0; i < 3; i++) t[i] = timerfd_create(clocks[i], TFD_NONBLOCK);
    t[3] = eventfd(0, EFD_NONBLOCK);
    t[4] = dup(ep);
    close(t[4]);
    for (step = 0; step < STEPS; step++) {
        int k = below(3), f = below(12) ? k : 3 + (int)below(2);
        struct itimerspec new = {0}, old = {0};
        uint64_t v = 0;
        switch (below(10)) {
        case 0: {
            static const int odd[] = {CLOCK_PROCESS_CPUTIME_ID, CLOCK_MONOTONIC_RAW, CLOCK_MONOTONIC_COARSE, 77, -1, CLOCK_MONOTONIC, CLOCK_REALTIME};
            static const int how[] = {0, TFD_CLOEXEC, TFD_NONBLOCK, TFD_CLOEXEC | TFD_NONBLOCK, 1, -1};
            int id = odd[below(7)], flag = how[below(6)];
            int fd = timerfd_create(id, flag);
            line("create %d %#x = %s fl %#x cloexec %d", id, flag, fd < 0 ? err(-1) : "fd", fd < 0 ? 0 : fcntl(fd, F_GETFL),
                 fd < 0 ? 0 : fcntl(fd, F_GETFD));
            if (fd >= 0) close(fd);
            break;
        }
        case 1: case 2: case 3: {
            int a = below(9), b = below(6), c = below(8);
            // Настенные часы Linux подводят шагом: такой таймер отменяется, когда
            // придётся.
            if (f == 1 && c == 4) c = 3;
            new.it_value = values[a];
            new.it_interval = periods[b];
            const char *r = err(timerfd_settime(t[f], flags[c], &new, &old));
            // Прошедший срок срабатывает сразу, но по прерыванию.
            usleep(3000);
            line("settime %d v%d p%d f%d = %s was %s", f, a, b, c, r, left_text(old));
            break;
        }
        case 4: {
            const char *r = err(timerfd_gettime(t[f], &old));
            line("gettime %d = %s %s", f, r, left_text(old));
            break;
        }
        case 5: case 6: {
            int size = below(8) ? 8 : below(2) ? 4 : 16;
            char b[16] = {0};
            long n = read(t[f], b, size);
            memcpy(&v, b, 8);
            line("read %d of %d = %s %llu", size, f, err(n), (unsigned long long)v);
            break;
        }
        case 7: {
            struct pollfd p[4] = {{t[0], POLLIN | POLLOUT, 0}, {t[1], POLLIN, 0}, {t[2], POLLIN, 0}, {t[4], POLLIN, 0}};
            int n = poll(p, 4, 0);
            line("poll = %d %x %x %x %x", n, p[0].revents, p[1].revents, p[2].revents, p[3].revents);
            break;
        }
        case 8: {
            static const uint32_t kinds[] = {EPOLLIN, EPOLLIN | EPOLLET, EPOLLIN | EPOLLONESHOT, EPOLLOUT};
            uint32_t want = kinds[below(4)];
            struct epoll_event e = {.events = want, .data.u32 = k};
            static const int ops[] = {EPOLL_CTL_ADD, EPOLL_CTL_ADD, EPOLL_CTL_MOD, EPOLL_CTL_DEL};
            int op = ops[below(4)];
            line("ctl %d fd%d %#x = %s", op, k, want, err(epoll_ctl(ep, op, t[k], &e)));
            break;
        }
        default:
            if (below(4)) {
                struct epoll_event got[4];
                char text[200] = "";
                int n = epoll_wait(ep, got, 4, 0);
                qsort(got, n > 0 ? n : 0, sizeof *got, by_data);
                for (int i = 0; i < n; i++) {
                    char names[100];
                    events_text(names, got[i].events);
                    snprintf(text + strlen(text), sizeof text - strlen(text), " fd%u:%s", got[i].data.u32, names);
                }
                line("events%s", text);
            } else {
                // Порядок вызовов важен, а в аргументах он не задан.
                const char *w = err(write(t[f], &v, 8));
                line("write %d = %s, pread = %s", f, w, err(pread(t[f], &v, 8, 0)));
            }
        }
    }
    for (int i = 0; i < 4; i++) close(t[i]);
    close(ep);
}

// --- файлы ------------------------------------------------------------------------------

static void file_sequence(void) {
    static const char *names[] = {"a", "b", "d", "d/a", "d/e", "none/x"};
    static char data[9000];
    char dir[40];
    snprintf(dir, sizeof dir, "files%d", sequence);
    char root[256], kept[200];
    strcpy(kept, base);
    snprintf(root, sizeof root, "%s/%s", base, dir);
    mkdir(root, 0700);
    strcpy(base, root);
    mkdir(path("d"), 0700);
    int f[3] = {open(path("a"), O_RDWR | O_CREAT, 0600), open(path("d/a"), O_RDWR | O_CREAT, 0600),
                open(path("d"), O_RDONLY | O_DIRECTORY)};
    for (step = 0; step < STEPS; step++) {
        int k = below(3), i = below(6), j = below(6);
        long at = below(3) ? below(9000) : 0, n = 1 + below(below(2) ? 100 : 6000);
        switch (below(20)) {
        case 0: case 1: case 2: {
            static const int flags[] = {O_RDWR | O_CREAT, O_RDWR, O_RDONLY, O_WRONLY | O_CREAT | O_APPEND, O_RDWR | O_CREAT | O_EXCL,
                                        O_RDWR | O_CREAT | O_TRUNC, O_RDONLY | O_DIRECTORY, O_WRONLY | O_TRUNC};
            int m = below(8);
            if (below(2)) m = 0;
            if (f[k] >= 0) close(f[k]);
            f[k] = open(path(names[i]), flags[m], 0600);
            line("open f%d %s m%d = %s", k, names[i], m, f[k] < 0 ? err(-1) : "ok");
            break;
        }
        case 3: case 4:
            memset(data, 1 + below(200), n);
            line("write f%d %ld = %s", k, n, err(write(f[k], data, n)));
            break;
        case 5:
            memset(data, 1 + below(200), n);
            line("pwrite f%d %ld@%ld = %s", k, n, at, err(pwrite(f[k], data, n, at)));
            break;
        case 6: case 7: {
            memset(data, 0, sizeof data);
            long r = below(2) ? read(f[k], data, n) : pread(f[k], data, n, at);
            const char *text = err(r);
            unsigned sum = 0;
            for (long q = 0; q < r; q++) sum = sum * 31 + (unsigned char)data[q];
            line("read f%d %ld@%ld = %s sum %x", k, n, at, text, sum);
            break;
        }
        case 8: {
            int whence = below(5);
            long to = (long)below(9000) - 3000;
            struct stat kind;
            if (whence == 2 && !fstat(f[k], &kind) && S_ISDIR(kind.st_mode)) whence = 0; // у каждой ФС свой конец каталога
            line("seek f%d %ld %d = %s", k, to, whence == 3 || whence == 4 ? 9 : whence, err(lseek(f[k], to, whence == 3 || whence == 4 ? 9 : whence)));
            break;
        }
        case 9: line("ftruncate f%d %ld = %s", k, at, err(ftruncate(f[k], at))); break;
        case 10: line("rename %s %s = %s", names[i], names[j], err(rename(path(names[i]), path(names[j])))); break;
        case 11: line("unlink %s = %s", names[i], err(unlink(path(names[i])))); break;
        case 12:
            if (below(2)) line("mkdir %s = %s", names[i], err(mkdir(path(names[i]), 0700)));
            else line("rmdir %s = %s", names[i], err(rmdir(path(names[i]))));
            break;
        case 13: {
            struct stat s = {0};
            long r = below(2) ? stat(path(names[i]), &s) : fstat(f[k], &s);
            const char *text = err(r);
            // У каталога число ссылок и размер — дело файловой системы.
            int file = S_ISREG(s.st_mode), same = 0;
            for (int q = 0; q < 3; q++) {
                struct stat open = {0};
                same |= (r == 0 && f[q] >= 0 && fstat(f[q], &open) == 0 && open.st_ino == s.st_ino) << q;
            }
            line("stat %s/f%d = %s %s size %ld mode %o links %d same %d", names[i], k, text, S_ISDIR(s.st_mode) ? "dir" : file ? "file" : "none",
                 file ? (long)s.st_size : 0, s.st_mode & 07777, file ? (int)s.st_nlink : 0, same);
            break;
        }
        case 16: {
            // Владельцу — всё: у программы WS-OS права root, на Linux их может не быть.
            int mode = 0700 | below(64);
            if (below(3) == 0) {
                // Время задано: «сейчас» у двух прогонов разное.
                struct timespec set[2] = {{.tv_nsec = UTIME_OMIT}, {.tv_sec = 1000000 + below(1000)}};
                struct stat s = {0};
                const char *text = err(futimens(f[k], set));
                (void)!fstat(f[k], &s);
                line("futimens f%d %ld = %s mtime %ld", k, (long)set[1].tv_sec, text, (long)s.st_mtime);
            } else if (below(2)) line("chmod %s %o = %s", names[i], mode, err(chmod(path(names[i]), mode)));
            else line("fchmod f%d %o = %s", k, mode, err(fchmod(f[k], mode)));
            break;
        }
        case 17: {
            if (below(2)) k = 2; // чаще — каталог
            int inside = openat(f[k], "a", O_RDONLY);
            const char *text = inside < 0 ? err(-1) : "ok";
            struct stat s = {0};
            if (inside >= 0) fstat(inside, &s), close(inside);
            line("openat f%d a = %s size %ld", k, text, S_ISREG(s.st_mode) ? (long)s.st_size : 0);
            break;
        }
        case 18: {
            // Каталог дескриптора, где бы он теперь ни лежал.
            char all[600] = "";
            if (below(2)) k = 2;
            const char *found[16];
            int count = 0, copy = dup(f[k]);
            DIR *d = copy < 0 ? NULL : fdopendir(copy);
            const char *text = d ? "ok" : err(-1);
            if (d) rewinddir(d);
            for (struct dirent *e; d && count < 16 && (e = readdir(d));) found[count++] = e->d_name;
            for (int a = 0; a < count; a++)
                for (int b = a + 1; b < count; b++)
                    if (strcmp(found[a], found[b]) > 0) {
                        const char *t = found[a];
                        found[a] = found[b], found[b] = t;
                    }
            for (int q = 0; q < count; q++) snprintf(all + strlen(all), sizeof all - strlen(all), " %s", found[q]);
            line("list f%d = %s%s", k, text, all);
            // Позиция в конце каталога у каждой файловой системы своя.
            if (d) rewinddir(d), closedir(d);
            else if (copy >= 0) close(copy);
            break;
        }
        case 15: {
            int advice = below(8);
            long size = below(4) ? n : -1;
            line("fadvise f%d %ld %d = %s", k, size, advice, err(syscall(SYS_fadvise64, f[k], at, size, advice)));
            break;
        }
        case 14: case 19: line("link %s %s = %s", names[i], names[j], err(link(path(names[i]), path(names[j])))); break;
        default: {
            struct dirent **list;
            char all[600] = "";
            int count = scandir(path(below(2) ? "." : names[i]), &list, NULL, alphasort);
            const char *text = err(count);
            for (int q = 0; q < count; q++) {
                snprintf(all + strlen(all), sizeof all - strlen(all), " %s", list[q]->d_name);
                free(list[q]);
            }
            if (count >= 0) free(list);
            line("list = %s%s", text, all);
        }
        }
    }
    for (int k = 0; k < 3; k++)
        if (f[k] >= 0) close(f[k]);
    strcpy(base, kept);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } sections[] = {
        {"epoll", epoll_sequence}, {"mmap", mmap_sequence}, {"locks", lock_sequence},
        {"signals", signal_sequence}, {"clocks", clock_sequence}, {"files", file_sequence},
        {"timers", timer_sequence}};
    if (argc < 4) return 2;
    snprintf(base, sizeof base, "%s", argv[1]);
    mkdir(base, 0700);
    uint64_t seed = strtoull(argv[2], NULL, 0);
    int count = atoi(argv[3]);
    const char *only = argc > 4 && strcmp(argv[4], "all") ? argv[4] : NULL;
    if (argc > 5 && !(sample = fopen(argv[5], "r"))) return 2;
    if (pipe(probe)) return 2;
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, sample ? _IOLBF : _IOFBF, 1 << 16);
    for (unsigned s = 0; s < sizeof sections / sizeof *sections; s++) {
        if (only && strcmp(only, sections[s].name)) continue;
        section = sections[s].name;
        bad = shown = checked = 0;
        for (sequence = 0; sequence < count; sequence++) {
            // Своё зерно у каждой последовательности: повторить её можно одну.
            rng = (seed * 1000003 + sequence * 7919 + s) * 0x9E3779B97F4A7C15ULL | 1;
            for (int i = 0; i < 8; i++) below(2);
            broken = 0;
            sections[s].run();
        }
        if (sample) printf("ABIDIFF %s: %d sequences, %d steps, %d differ\n", section, count, checked, bad);
    }
    if (sample) puts("ABIDIFF done");
    return 0;
}
