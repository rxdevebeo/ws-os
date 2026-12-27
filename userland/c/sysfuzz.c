/* Фаззер системных вызовов ядра WS-OS через glibc (tools/test-sysfuzz-glibc.sh,
 * разбор атак 2026-12-15, п. 6; без glibc — userland/src/bin/sysfuzz.rs): программа в кольце 3 вызывает реализованные ядром
 * вызовы с полуслучайными аргументами. Критерий — ядро: ни исключения в
 * ядре, ни перезагрузки, ни долгого круга исполнителя. Падение самой
 * программы — не находка (кроме случаев, которые она проверяет сама).
 *
 * Аргументы — по типу (дескриптор, адрес, длина, путь, iovec, sockaddr,
 * timespec...), с выбросами: адреса — из своей «арены» (страницы RW,
 * сторожевая без доступа, страницы только для чтения), из своих отображений,
 * vDSO и враждебные: NULL, верхняя половина, неканонические, граница
 * пользовательской половины. Длины — 0, границы страниц, 2^31, 2^32, -1.
 *
 * Чтобы программа не убила себя сама, а прогон не встал:
 *   - вызовы, которые ждут, — без ожидания: свои дескрипторы неблокирующие,
 *     у poll/epoll/futex/nanosleep — короткий срок, flock — LOCK_NB;
 *   - stdin, stdout, stderr — /dev/null, журнал — дескриптор LOG_FD, его и 0..2
 *     вызовы не закрывают и не подменяют;
 *   - после rt_sigaction, rt_sigprocmask, sigaltstack — свои обработчики,
 *     пустая маска, без альтернативного стека; SIGSEGV и другие — выход
 *     через siglongjmp к следующему вызову;
 *   - MAP_FIXED, munmap, mprotect, mremap — только по арене, своим
 *     отображениям, vDSO и враждебным адресам: код, стек и куча glibc целы;
 *   - ARCH_SET_FS — только враждебный адрес (иначе пропал бы TLS);
 *   - пути — под /tmp/fz; адреса сокетов — петля этой машины.
 *
 * Прогон воспроизводим: всё решает генератор с начальным числом.
 *   sysfuzz СЕКУНД [SEED [ПОДРОБНО_С_ИТЕРАЦИИ]]
 * Строки журнала: "sysfuzz seed S iter I ok K fault F", в конце
 * "sysfuzz done ...", вызовы дольше 200 мс — "sysfuzz slow". С ПОДРОБНО_С_ИТЕРАЦИИ — каждый вызов с аргументами и
 * результатом начиная с неё (найти, на чём встало ядро). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define PAGE 4096UL
#define LOG_FD 900
#define ROUND 20000
#define MAX_FDS 64
#define MAX_MAPS 16

/* --- вызов без errno и без glibc -------------------------------------- */

static long raw(long n, long a, long b, long c, long d, long e, long f) {
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

/* Журнал: свой буфер, write на LOG_FD (stdout — /dev/null). */
static void say(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 1) n = sizeof buf - 1;
    raw(SYS_write, LOG_FD, (long)buf, n, 0, 0, 0);
}

static uint64_t now_ms(void) {
    struct timespec ts;
    raw(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0, 0, 0, 0);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* --- генератор ----------------------------------------------------------- */

static uint64_t rng;
static uint64_t next(void) { /* splitmix64 */
    uint64_t z = (rng += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static uint64_t below(uint64_t n) { return n ? next() % n : 0; }
static int chance(int percent) { return (int)below(100) < percent; }
#define PICK(arr) ((arr)[below(sizeof(arr) / sizeof((arr)[0]))])

/* --- арена ------------------------------------------------------------- */

/* Страницы 0..7 — места для структур (RW), 8 — без доступа, 9..11 — только
 * чтение, 12..63 — буферы (RW). */
#define ARENA_PAGES 64
static char *arena;
#define A_PATH1 0x0000
#define A_PATH2 0x1000
#define A_IOV 0x2000
#define A_SOCK 0x2400
#define A_TIME 0x2480
#define A_MSG 0x24c0
#define A_CMSG 0x2600
#define A_MMSG 0x2800
#define A_EPOLL 0x2c00
#define A_INTS 0x2d00
#define A_BUF 0x3000
#define A_GUARD 0x8000
#define A_RO 0x9000
#define A_BIG 0xc000

static void arena_map(void) {
    raw(SYS_mmap, (long)arena, ARENA_PAGES * PAGE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    raw(SYS_mprotect, (long)arena + A_GUARD, PAGE, PROT_NONE, 0, 0, 0);
    raw(SYS_mprotect, (long)arena + A_RO, 3 * PAGE, PROT_READ, 0, 0, 0);
}

static uintptr_t vdso;
static struct {
    uintptr_t addr;
    size_t len;
} maps[MAX_MAPS];
static int nmaps;

static const uint64_t hostile[] = {
    0, 1, 0xfff, 0x1000, 0x7ffffffff000ULL, 0x7fffffffffffULL, 0x7ffffffffff8ULL,
    0x800000000000ULL, 0x800000001000ULL, 0xffff800000000000ULL,
    0xffff800000001000ULL, 0xffffffff80000000ULL, 0xffffffffff600000ULL,
    0xfffffffffffff000ULL, 0xffffffffffffffffULL, 0x0000800000000000ULL - 8,
};

/* Адрес внутри арены: места структур, границы сторожевой страницы и страниц
 * только для чтения, конец арены. */
static uint64_t arena_addr(void) {
    static const unsigned edges[] = {A_GUARD, A_RO, A_BIG, ARENA_PAGES * PAGE};
    switch (below(4)) {
    case 0: return (uint64_t)arena + PICK(edges) - below(64);
    case 1: return (uint64_t)arena + A_BUF + below(A_GUARD - A_BUF);
    case 2: return (uint64_t)arena + A_BIG + below((ARENA_PAGES * PAGE) - A_BIG);
    default: return (uint64_t)arena + below(ARENA_PAGES * PAGE);
    }
}

/* Адрес для вызовов, которые меняют отображения: ничего, кроме арены, своих
 * отображений, vDSO и враждебных. */
static uint64_t vm_addr(void) {
    int k = (int)below(100);
    if (k < 35) return ((uint64_t)arena + below(ARENA_PAGES) * PAGE) + (chance(10) ? below(PAGE) : 0);
    if (k < 60 && nmaps) {
        int i = (int)below(nmaps);
        return maps[i].addr + below(maps[i].len / PAGE) * PAGE; /* не конец: там чужое */
    }
    /* Только первая страница vDSO: её длина неизвестна, а за ней в WS-OS —
     * ld.so и TLS (munmap(vdso + 4096) снимал TLS, программа падала). */
    if (k < 70 && vdso) return vdso;
    /* Только то, что ядро отвергнет при любой длине: неканонические, верхняя
     * половина, невыровненные. munmap(0x1000, 2 ГиБ) законно снял бы код. */
    static const uint64_t vm_hostile[] = {
        1, 0xfff, 0x1001, 0x7ffffffff001ULL, 0x800000000000ULL, 0x800000001000ULL,
        0xffff800000000000ULL, 0xffffffff80000000ULL, 0xffffffffff600000ULL,
        0xfffffffffffff000ULL, 0x8000000000000000ULL,
    };
    return PICK(vm_hostile);
}

static uint64_t any_addr(void) {
    int k = (int)below(100);
    if (k < 70) return arena_addr();
    if (k < 80 && nmaps) {
        int i = (int)below(nmaps);
        return maps[i].addr + below(maps[i].len + 1);
    }
    if (k < 85 && vdso) return vdso + below(2 * PAGE);
    return PICK(hostile);
}

static uint64_t len(void) {
    static const uint64_t l[] = {0, 1, 2, 7, 8, 15, 16, 63, 64, 127, 128, 255, 256, 4095, 4096, 4097,
                                 8191, 8192, 65535, 65536, 1 << 20, 0x7fffffffULL, 0x80000000ULL,
                                 0xffffffffULL, 0x100000000ULL, 0xffffffffffffffffULL,
                                 0x7fffffffffffffffULL, 0xfffffffffffff000ULL};
    return chance(80) ? PICK(l) : below(chance(50) ? 512 : 1 << 22);
}

static uint64_t num(void) {
    static const uint64_t v[] = {0, 1, 2, 3, 4, 0x7f, 0x80, 0xff, 0x7fff, 0xffff, 0x7fffffff, 0x80000000ULL,
                                 0xffffffffULL, 0x100000000ULL, 0xffffffffffffffffULL,
                                 0xfffffffffffffffeULL, 0x8000000000000000ULL};
    switch (below(4)) {
    case 0: return PICK(v);
    case 1: return below(64);
    case 2: return 1ULL << below(64);
    default: return next();
    }
}

static uint64_t flags(void) {
    if (chance(20)) return 0;
    uint64_t f = 0;
    int n = 1 + (int)below(4);
    for (int i = 0; i < n; i++) f |= 1ULL << below(chance(80) ? 24 : 64);
    return f;
}

/* Дескрипторы, созданные в этом круге. */
static int fds[MAX_FDS];
static int nfds;
static void fd_add(long fd) {
    if (fd < 3 || fd >= LOG_FD) return;
    for (int i = 0; i < nfds; i++)
        if (fds[i] == fd) return;
    if (nfds < MAX_FDS) fds[nfds++] = (int)fd;
    else fds[below(MAX_FDS)] = (int)fd;
}
static uint64_t fd(void) {
    if (nfds && chance(80)) return fds[below(nfds)];
    static const int64_t odd[] = {-1, -2, -100, 0, 1, 2, 63, 64, 1023, 1024, 65536, 0x7fffffff};
    return chance(50) ? (uint64_t)PICK(odd) : below(70);
}
static uint64_t dirfd(void) { return chance(60) ? (uint64_t)(int64_t)AT_FDCWD : fd(); }

/* --- содержимое арены перед вызовом -------------------------------------- */

static const char *const paths[] = {
    "/tmp/fz/a", "/tmp/fz/b", "/tmp/fz/d", "/tmp/fz/d/e", "/tmp/fz/l", "/tmp/fz/a/x", "/tmp/fz",
    "/tmp/fz/", "/tmp/fz/./a", "/tmp/fz/d/../b", "/tmp/fz/nonexistent", "/tmp", "/", "", ".",
    "..", "a", "d/e", "/dev/null", "/dev/zero", "/dev/urandom",
};

static void put_path(char *at) {
    switch (below(8)) {
    case 0: { /* длинный: до 4000 байт */
        size_t n = 1 + below(4000);
        memcpy(at, "/tmp/fz/", 8);
        for (size_t i = 8; i < n; i++) at[i] = (i % 200 == 0) ? '/' : 'a' + (char)below(26);
        at[n] = 0;
        break;
    }
    case 1: /* без нуля до конца страницы */
        memset(at, 'x', PAGE);
        break;
    default:
        strcpy(at, PICK(paths));
    }
}

static void put_sockaddr(char *at, int *outlen) {
    memset(at, 0, 128);
    switch (below(5)) {
    case 0: {
        struct sockaddr_in *s = (void *)at;
        s->sin_family = AF_INET;
        static const uint16_t ports[] = {0, 1, 22, 80, 443, 3000, 8080, 40000, 65535};
        s->sin_port = htons(chance(50) ? PICK(ports) : (uint16_t)below(65536));
        s->sin_addr.s_addr = chance(70) ? htonl(INADDR_LOOPBACK) : (chance(50) ? 0 : htonl(0x7f000000 | (uint32_t)below(1 << 24)));
        *outlen = sizeof *s;
        break;
    }
    case 1: {
        struct sockaddr_in6 *s = (void *)at;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons((uint16_t)below(65536));
        s->sin6_addr.s6_addr[15] = chance(70); /* ::1 или :: */
        if (chance(20)) { /* ::ffff:127.0.0.1 */
            s->sin6_addr.s6_addr[10] = s->sin6_addr.s6_addr[11] = 0xff;
            s->sin6_addr.s6_addr[12] = 127;
            s->sin6_addr.s6_addr[15] = 1;
        }
        *outlen = sizeof *s;
        break;
    }
    case 2: {
        struct sockaddr_un *s = (void *)at;
        s->sun_family = AF_UNIX;
        strcpy(s->sun_path, chance(50) ? "/tmp/fz/sock" : "");
        *outlen = (int)below(sizeof *s + 1);
        break;
    }
    default:
        for (int i = 0; i < 128; i++) at[i] = (char)next();
        *outlen = (int)len();
    }
}

static void put_iov(struct iovec *v, int n) {
    for (int i = 0; i < n; i++) {
        v[i].iov_base = (void *)(chance(80) ? arena_addr() : any_addr());
        v[i].iov_len = chance(70) ? below(PAGE * 2) : len();
    }
}

static void prepare(void) {
    put_path(arena + A_PATH1);
    put_path(arena + A_PATH2);
    put_iov((struct iovec *)(arena + A_IOV), 64);
    int slen;
    put_sockaddr(arena + A_SOCK, &slen);
    struct timespec *ts = (void *)(arena + A_TIME);
    /* Срок — не больше 1 мс или недопустимый (отрицательный, nsec вне
     * диапазона): вызов не ждёт дольше. */
    ts->tv_sec = chance(95) ? 0 : -1;
    ts->tv_nsec = chance(90) ? (long)below(1000000) : (chance(50) ? -1 : 1000000000);
    struct msghdr *m = (void *)(arena + A_MSG);
    m->msg_name = chance(70) ? arena + A_SOCK : (void *)any_addr();
    m->msg_namelen = chance(70) ? (socklen_t)slen : (socklen_t)num();
    m->msg_iov = chance(80) ? (void *)(arena + A_IOV) : (void *)any_addr();
    m->msg_iovlen = chance(80) ? below(65) : len();
    m->msg_control = chance(50) ? arena + A_CMSG : (chance(50) ? NULL : (void *)any_addr());
    m->msg_controllen = chance(70) ? below(257) : len();
    m->msg_flags = (int)flags();
    /* Управляющие данные: SCM_RIGHTS со своими и чужими номерами — или мусор. */
    if (chance(50)) {
        struct cmsghdr *c = (void *)(arena + A_CMSG);
        c->cmsg_len = chance(70) ? CMSG_LEN(sizeof(int) * (1 + below(8))) : len();
        c->cmsg_level = chance(80) ? SOL_SOCKET : (int)num();
        c->cmsg_type = chance(80) ? SCM_RIGHTS : (int)below(8);
        int *p = (int *)CMSG_DATA(c);
        for (int i = 0; i < 8; i++) p[i] = (int)fd();
    } else {
        for (int i = 0; i < 256; i++) arena[A_CMSG + i] = (char)next();
    }
    struct mmsghdr *mm = (void *)(arena + A_MMSG);
    for (int i = 0; i < 8; i++) {
        mm[i].msg_hdr = *m;
        mm[i].msg_len = (unsigned)num();
    }
    struct epoll_event *ev = (void *)(arena + A_EPOLL);
    for (int i = 0; i < 16; i++) {
        ev[i].events = (uint32_t)(chance(70) ? (EPOLLIN | EPOLLOUT | (chance(30) ? EPOLLET : 0) | (chance(20) ? EPOLLONESHOT : 0)) : flags());
        ev[i].data.u64 = next();
    }
    uint64_t *ints = (void *)(arena + A_INTS);
    for (int i = 0; i < 32; i++) ints[i] = chance(50) ? num() : below(4);
    if (chance(30))
        for (int i = 0; i < 256; i++) arena[A_BUF + below(A_GUARD - A_BUF)] = (char)next();
}

/* Указатель на подготовленную структуру нужного рода — или любой адрес. */
static uint64_t ptr(int off) { return chance(85) ? (uint64_t)arena + off : any_addr(); }

/* --- описание вызовов ----------------------------------------------------- */

/* Род аргумента:
 *   f — дескриптор, D — dirfd, a — буфер, p/P — путь (1/2), l — длина,
 *   n — число, F — флаги, o — смещение, s — sockaddr, L — длина sockaddr
 *   (указатель на socklen_t для accept/getsockname), v — iovec, c — число
 *   iovec, m — msghdr, M — mmsghdr, t — timespec, e — epoll_event, i —
 *   указатель на числа, A — адрес отображения, S — сигнал, I — pid. */
struct call {
    long nr;
    const char *name;
    const char *sig;
};

#define C(n, s) {SYS_##n, #n, s}
static const struct call calls[] = {
    C(read, "fal"), C(write, "fal"), C(open, "pFn"), C(close, "f"), C(stat, "pa"), C(fstat, "fa"),
    C(lstat, "pa"), C(poll, "inn"), C(lseek, "fon"), C(mmap, "AlnFfo"), C(mprotect, "Aln"),
    C(munmap, "Al"), C(brk, "A"), C(rt_sigaction, "Saan"), C(rt_sigprocmask, "naan"),
    C(ioctl, "fna"), C(pread64, "falo"), C(pwrite64, "falo"), C(readv, "fvc"), C(writev, "fvc"),
    C(access, "pn"), C(pipe, "i"), C(sched_yield, ""), C(mremap, "AllFA"), C(msync, "AlF"),
    C(madvise, "Aln"), C(dup, "f"), C(dup2, "ff"), C(nanosleep, "ta"), C(getpid, ""),
    C(sendfile, "ffil"), C(splice, "fifilF"), C(socket, "nFn"), C(connect, "fsL"), C(accept, "fsi"),
    C(sendto, "falFsL"), C(recvfrom, "falFsi"), C(sendmsg, "fmF"), C(recvmsg, "fmF"),
    C(shutdown, "fn"), C(bind, "fsL"), C(listen, "fn"), C(getsockname, "fsi"),
    C(getpeername, "fsi"), C(socketpair, "nFni"), C(setsockopt, "fnnal"), C(getsockopt, "fnnai"),
    C(kill, "IS"), C(uname, "a"), C(fcntl, "fnn"), C(flock, "fn"), C(fsync, "f"),
    C(fdatasync, "f"), C(truncate, "po"), C(ftruncate, "fo"), C(getcwd, "al"), C(chdir, "p"),
    C(rename, "pP"), C(mkdir, "pn"), C(rmdir, "p"), C(creat, "pn"), C(link, "pP"), C(unlink, "p"),
    C(symlink, "pP"), C(readlink, "pal"), C(chmod, "pn"), C(fchmod, "fn"), C(chown, "pnn"),
    C(fchown, "fnn"), C(lchown, "pnn"), C(umask, "n"), C(gettimeofday, "aa"), C(getrlimit, "na"),
    C(getrusage, "na"), C(sysinfo, "a"), C(getuid, ""), C(getgid, ""), C(geteuid, ""),
    C(getresuid, "aaa"), C(getresgid, "aaa"),
    C(getegid, ""), C(getppid, ""), C(rt_sigpending, "al"), C(sigaltstack, "aa"), C(utime, "pa"),
    C(statfs, "pa"), C(fstatfs, "fa"), C(prctl, "nnnnn"), C(arch_prctl, "na"), C(sync, ""),
    C(gettid, ""), C(time, "a"), C(futex, "anntan"), C(sched_getaffinity, "Ila"),
    C(epoll_create, "n"), C(getdents64, "fal"), C(set_tid_address, "a"), C(clock_gettime, "na"),
    C(clock_nanosleep, "nFta"), C(epoll_wait, "fenn"), C(epoll_ctl, "fnfe"), C(tgkill, "IIS"),
    C(utimes, "pa"), C(openat, "DpFn"), C(mkdirat, "Dpn"), C(fchownat, "DpnnF"),
    C(newfstatat, "DpaF"), C(unlinkat, "DpF"), C(renameat, "DpDP"), C(linkat, "DpDPF"),
    C(symlinkat, "pDP"), C(readlinkat, "Dpal"), C(fchmodat, "DpnF"), C(faccessat, "DpnF"),
    C(ppoll, "intan"), C(set_robust_list, "al"), C(splice, "fifilF"), C(utimensat, "DpaF"),
    C(epoll_pwait, "fennan"), C(eventfd, "n"), C(fallocate, "fnoo"), C(accept4, "fsiF"),
    C(eventfd2, "nF"), C(epoll_create1, "F"), C(inotify_init1, "F"),
    C(inotify_add_watch, "fpn"), C(inotify_rm_watch, "fn"), C(timerfd_create, "nF"),
    C(timerfd_settime, "fnta"), C(timerfd_gettime, "fa"), C(dup3, "ffF"), C(pipe2, "iF"), C(preadv, "fvco"),
    C(pwritev, "fvco"), C(recvmmsg, "fMnFt"), C(prlimit64, "Inaa"), C(syncfs, "f"),
    C(sendmmsg, "fMnF"), C(renameat2, "DpDPF"), C(getrandom, "alF"), C(membarrier, "nFn"),
    C(copy_file_range, "fifilF"), C(preadv2, "fvcoF"), C(pwritev2, "fvcoF"), C(statx, "DpFna"),
    C(rseq, "alnn"), C(close_range, "ffF"), C(epoll_pwait2, "fentan"), C(faccessat2, "DpnF"),
    C(fchmodat2, "DpnF"), C(tkill, "IS"),
};

static int self_pid;
static char rseq_area[64] __attribute__((aligned(32)));

static uint64_t arg(char kind, int *slen) {
    if (kind != 'A' && chance(5)) { /* выброс: любой род */
        static const char any[] = "faplnFsvt";
        kind = any[below(sizeof any - 1)];
    }
    switch (kind) {
    case 'f': return fd();
    case 'D': return dirfd();
    case 'a': return any_addr();
    case 'p': return ptr(A_PATH1);
    case 'P': return ptr(A_PATH2);
    case 'l': return len();
    case 'n': return num();
    case 'F': return flags();
    case 'o': return chance(60) ? below(1 << 20) : num();
    case 's': return ptr(A_SOCK);
    case 'L': return chance(80) ? (uint64_t)*slen : len();
    case 'v': return ptr(A_IOV);
    case 'c': return chance(70) ? below(65) : len();
    case 'm': return ptr(A_MSG);
    case 'M': return ptr(A_MMSG);
    case 't': return ptr(A_TIME);
    case 'e': return ptr(A_EPOLL);
    case 'i': return ptr(A_INTS);
    case 'A': return vm_addr();
    case 'S': return chance(80) ? 1 + below(64) : num();
    case 'I': {
        static const int64_t p[] = {0, -1, 1, 2, 3};
        return chance(60) ? (uint64_t)self_pid : (uint64_t)PICK(p);
    }
    }
    return num();
}

/* Поправки, без которых программа убила бы себя или встала (см. начало). */
/* Длина у вызовов, меняющих отображения: внутри области адреса (арена, своё
 * отображение, vDSO). Иначе munmap(арена, 2 ГиБ) снял бы соседей — libc и
 * стек — и программа умерла бы, не успев ничего проверить. Враждебный адрес —
 * с любой длиной: ядро обязано отказать. */
static void clamp_vm(uint64_t at, uint64_t *l) {
    uint64_t lo = 0, hi = 0;
    if (at >= (uint64_t)arena && at < (uint64_t)arena + ARENA_PAGES * PAGE)
        lo = (uint64_t)arena, hi = lo + ARENA_PAGES * PAGE;
    for (int i = 0; i < nmaps && !hi; i++)
        if (at >= maps[i].addr && at < maps[i].addr + maps[i].len) lo = maps[i].addr, hi = lo + maps[i].len;
    if (!hi && vdso && at >= vdso && at < vdso + PAGE) lo = vdso, hi = vdso + PAGE;
    (void)lo;
    if (hi && *l > hi - at) *l = chance(50) ? hi - at : below(hi - at + 1);
}

/* Вызовы без флагов, у которых дескриптор вышел бы блокирующим, — их
 * варианты с флагами (accept → accept4 и т. д.). Номер — что вызывать. */
static long nonblocking(long nr, uint64_t *a) {
    switch (nr) {
    case SYS_accept: a[3] = SOCK_NONBLOCK; return SYS_accept4;
    case SYS_pipe: a[1] = O_NONBLOCK; return SYS_pipe2;
    case SYS_eventfd: a[1] = EFD_NONBLOCK; return SYS_eventfd2;
    }
    return nr;
}

static void fix(long nr, uint64_t *a) {
#define NOT_OURS(x) ((int32_t)(x) <= 2 || (int32_t)(x) == LOG_FD)
    switch (nr) {
    case SYS_close:
        if (NOT_OURS(a[0])) a[0] = 3 + below(60);
        break;
    case SYS_close_range:
        a[0] = 3 + below(64);
        a[1] = a[0] + below(64);
        break;
    case SYS_dup2:
    case SYS_dup3:
        if ((int32_t)a[1] >= LOG_FD - 1 || (int32_t)a[1] <= 2) a[1] = 3 + below(60);
        break;
    /* Коды команд ядро читает как 32-битные: сравнение — по младшим битам. */
    case SYS_fcntl: {
        uint32_t cmd = (uint32_t)a[1];
        if (cmd == F_SETFL) a[2] |= O_NONBLOCK;
        if (cmd == F_SETLKW) a[1] = F_SETLK;
        if (cmd == F_OFD_SETLKW) a[1] = F_OFD_SETLK;
        if ((cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) && (uint32_t)a[2] >= LOG_FD - 64) a[2] = 3;
        if ((uint32_t)a[0] == LOG_FD) a[0] = 3;
        break;
    }
    case SYS_ioctl:
        if ((uint32_t)a[1] == FIONBIO) a[1] = FIONREAD;
        if ((uint32_t)a[0] == LOG_FD) a[0] = 3;
        break;
    case SYS_prctl:
        switch ((uint32_t)a[0]) {
        case PR_SET_TIMERSLACK: /* растянул бы каждый сон до часов */
        case PR_SET_SECCOMP:    /* строгий режим убил бы программу */
        case PR_SET_SYSCALL_USER_DISPATCH: /* вызовы — в SIGSYS */
        case PR_SET_TSC:        /* rdtsc — в SIGSEGV */
        case PR_SET_MM:
            a[0] = PR_GET_DUMPABLE;
        }
        break;
    case SYS_flock: a[1] |= LOCK_NB; break;
    case SYS_socket:
    case SYS_socketpair: a[1] |= SOCK_NONBLOCK; break;
    case SYS_accept4: a[3] |= SOCK_NONBLOCK; break;
    case SYS_pipe2: a[1] |= O_NONBLOCK; break;
    case SYS_eventfd2: a[1] |= EFD_NONBLOCK; break;
    case SYS_timerfd_create: a[1] |= TFD_NONBLOCK; break;
    case SYS_inotify_init1: a[0] |= O_NONBLOCK; break;
    case SYS_sendto:
    case SYS_recvfrom: a[3] |= MSG_DONTWAIT; break;
    case SYS_sendmsg:
    case SYS_recvmsg: a[2] |= MSG_DONTWAIT; break;
    case SYS_sendmmsg:
    case SYS_recvmmsg: a[3] |= MSG_DONTWAIT; a[4] = (uint64_t)arena + A_TIME; break;
    case SYS_poll: a[2] = below(3); break;
    case SYS_epoll_wait:
    case SYS_epoll_pwait: a[3] = below(3); break;
    case SYS_ppoll:
    case SYS_epoll_pwait2: a[nr == SYS_ppoll ? 2 : 3] = (uint64_t)arena + A_TIME; break;
    case SYS_nanosleep:
    case SYS_clock_nanosleep:
        a[nr == SYS_nanosleep ? 0 : 2] = (uint64_t)arena + A_TIME;
        /* Часы процессорного времени во сне не идут: относительный срок не
         * наступил бы никогда — только абсолютный (уже прошедший). */
        if (nr == SYS_clock_nanosleep && (int32_t)a[0] != CLOCK_REALTIME && (int32_t)a[0] != CLOCK_MONOTONIC)
            a[1] |= TIMER_ABSTIME;
        break;
    case SYS_futex: a[3] = (uint64_t)arena + A_TIME; break;
    case SYS_arch_prctl:
        /* ARCH_SET_FS — только адрес, который ядро обязано отвергнуть. */
        if ((uint32_t)a[0] == 0x1002) a[1] = 0x800000000000ULL + below(1 << 20) * PAGE;
        /* Теневой стек сломал бы siglongjmp. */
        if ((uint32_t)a[0] >= 0x5001 && (uint32_t)a[0] <= 0x5005) a[0] = 0x1003; /* ARCH_GET_FS */
        break;
    case SYS_kill:
    case SYS_tkill:
    case SYS_tgkill: {
        uint64_t *s = &a[nr == SYS_tgkill ? 2 : 1];
        /* 32 и 33 glibc держит за собой: обработчик на них не поставить. */
        if ((uint32_t)*s == SIGKILL || (uint32_t)*s == SIGSTOP || (uint32_t)*s == 32 || (uint32_t)*s == 33)
            *s = SIGUSR1;
        break;
    }
    case SYS_mmap:
        /* MAP_FIXED / MAP_FIXED_NOREPLACE — только по своим адресам (A). */
        a[3] &= ~(uint64_t)MAP_GROWSDOWN;
        if (a[1] > (64UL << 20)) a[3] &= ~(uint64_t)(MAP_POPULATE | MAP_LOCKED); /* часы заполнения */
        if (a[3] & (MAP_FIXED | MAP_FIXED_NOREPLACE)) clamp_vm(a[0], &a[1]);
        break;
    case SYS_munmap:
    case SYS_mprotect:
    case SYS_madvise:
    case SYS_msync:
        clamp_vm(a[0], &a[1]);
        break;
    case SYS_mremap:
        clamp_vm(a[0], &a[1]);
        if (a[3] & MREMAP_FIXED) clamp_vm(a[4], &a[2]);
        break;
    case SYS_rseq:
        /* Принятая область rseq — навсегда: ядро пишет в неё при каждом
         * переключении, и снятое отображение под ней — SIGSEGV без
         * обработчика. Значит, только своя статическая или враждебная. */
        a[0] = chance(70) ? (uint64_t)rseq_area + (chance(80) ? 0 : below(32)) : PICK(hostile);
        break;
    case SYS_prlimit64:
        /* Новый предел — только числу дескрипторов: маленький стек или CPU
         * убили бы программу без обработчика. */
        if ((uint32_t)a[1] != RLIMIT_NOFILE) a[2] = 0;
        break;
    case SYS_shutdown:
    case SYS_read:
    case SYS_write:
        if (a[0] == LOG_FD) a[0] = 3;
        break;
    }
}

/* --- состояние программы ---------------------------------------------------- */

static sigjmp_buf env;
static volatile sig_atomic_t in_call;
static unsigned long faults;

static long verbose_from = -1;
static unsigned long iter;

static void on_fault(int sig, siginfo_t *si, void *uc) {
    ucontext_t *u = uc;
    if (!in_call || (verbose_from >= 0 && (long)iter >= verbose_from))
        say("sysfuzz fault %lu sig %d addr %p rip %#llx in_call %d\n", iter, sig, si->si_addr,
            (unsigned long long)u->uc_mcontext.gregs[REG_RIP], (int)in_call);
    if (in_call) siglongjmp(env, 1);
    raw(SYS_exit_group, 99, 0, 0, 0, 0, 0);
}
static void on_signal(int sig) { (void)sig; }

static void handlers(void) {
    static const int fatal[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS};
    struct sigaction sa = {0};
    for (int s = 1; s < 65; s++) {
        if (s == SIGKILL || s == SIGSTOP) continue;
        int f = 0;
        for (size_t i = 0; i < sizeof fatal / sizeof fatal[0]; i++) f |= fatal[i] == s;
        if (f) sa.sa_sigaction = on_fault;
        else sa.sa_handler = on_signal;
        sa.sa_flags = SA_NODEFER | SA_RESTART | (f ? SA_SIGINFO : 0);
        sigaction(s, &sa, NULL);
    }
    sigset_t none;
    sigemptyset(&none);
    raw(SYS_rt_sigprocmask, SIG_SETMASK, (long)&none, 0, 8, 0, 0);
    stack_t off = {.ss_flags = SS_DISABLE};
    raw(SYS_sigaltstack, (long)&off, 0, 0, 0, 0, 0);
}

/* Начало круга: свои файлы, сокеты, каналы — чтобы вызовам было что трогать. */
static void round_start(void) {
    raw(SYS_close_range, 3, LOG_FD - 1, 0, 0, 0, 0);
    nfds = 0;
    for (int i = 0; i < nmaps; i++) raw(SYS_munmap, maps[i].addr, maps[i].len, 0, 0, 0, 0);
    nmaps = 0;
    arena_map();
    handlers();
    raw(SYS_chdir, (long)"/tmp/fz", 0, 0, 0, 0, 0);
    raw(SYS_umask, 022, 0, 0, 0, 0, 0);
    raw(SYS_mkdir, (long)"/tmp/fz/d", 0755, 0, 0, 0, 0);
    long f = raw(SYS_openat, AT_FDCWD, (long)"/tmp/fz/a", O_RDWR | O_CREAT, 0644, 0, 0);
    if (f >= 0) {
        memset(arena + A_BIG, 'z', 16 * PAGE);
        raw(SYS_pwrite64, f, (long)arena + A_BIG, 16 * PAGE, 0, 0, 0);
        fd_add(f);
    }
    fd_add(raw(SYS_openat, AT_FDCWD, (long)"/tmp/fz/d", O_RDONLY | O_DIRECTORY, 0, 0, 0));
    fd_add(raw(SYS_openat, AT_FDCWD, (long)"/dev/null", O_RDWR, 0, 0, 0));
    int p[2];
    if (raw(SYS_pipe2, (long)p, O_NONBLOCK, 0, 0, 0, 0) == 0) fd_add(p[0]), fd_add(p[1]);
    if (raw(SYS_socketpair, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, (long)p, 0, 0) == 0)
        fd_add(p[0]), fd_add(p[1]);
    long l = raw(SYS_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0);
    if (l >= 0) {
        struct sockaddr_in s = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        raw(SYS_bind, l, (long)&s, sizeof s, 0, 0, 0);
        raw(SYS_listen, l, 16, 0, 0, 0, 0);
        socklen_t sl = sizeof s;
        raw(SYS_getsockname, l, (long)&s, (long)&sl, 0, 0, 0);
        fd_add(l);
        long c = raw(SYS_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0);
        if (c >= 0) raw(SYS_connect, c, (long)&s, sizeof s, 0, 0, 0), fd_add(c);
    }
    fd_add(raw(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0, 0, 0, 0));
    fd_add(raw(SYS_socket, AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0));
    fd_add(raw(SYS_eventfd2, 0, EFD_NONBLOCK, 0, 0, 0, 0));
    fd_add(raw(SYS_timerfd_create, CLOCK_MONOTONIC, TFD_NONBLOCK, 0, 0, 0, 0));
    fd_add(raw(SYS_epoll_create1, 0, 0, 0, 0, 0, 0));
}

/* Что вызов создал: дескрипторы и отображения — в своих списках. */
static void after(long nr, const uint64_t *a, long ret) {
    switch (nr) {
    case SYS_open: case SYS_openat: case SYS_creat: case SYS_socket: case SYS_accept:
    case SYS_accept4: case SYS_dup: case SYS_dup2: case SYS_dup3: case SYS_epoll_create:
    case SYS_epoll_create1: case SYS_eventfd: case SYS_eventfd2:
    case SYS_timerfd_create: case SYS_inotify_init1:
        if (ret >= 0) fd_add(ret);
        break;
    case SYS_fcntl:
        if (ret >= 3 && (a[1] == F_DUPFD || a[1] == F_DUPFD_CLOEXEC)) fd_add(ret);
        break;
    case SYS_pipe: case SYS_pipe2: case SYS_socketpair: {
        uint64_t at = a[nr == SYS_socketpair ? 3 : 0];
        if (ret == 0 && at >= (uint64_t)arena && at + 8 <= (uint64_t)arena + A_GUARD) {
            int *p = (int *)at;
            fd_add(p[0]);
            fd_add(p[1]);
        }
        break;
    }
    case SYS_mmap:
    case SYS_mremap:
        if (ret > 0 && (uint64_t)ret < 0x800000000000ULL && !((uint64_t)ret >= (uint64_t)arena &&
                                                               (uint64_t)ret < (uint64_t)arena + ARENA_PAGES * PAGE)) {
            size_t l = (nr == SYS_mmap ? a[1] : a[2]);
            if (l > (1UL << 30)) l = 1UL << 30;
            if (nmaps == MAX_MAPS) {
                raw(SYS_munmap, maps[0].addr, maps[0].len, 0, 0, 0, 0);
                memmove(maps, maps + 1, sizeof maps[0] * (MAX_MAPS - 1));
                nmaps--;
            }
            maps[nmaps].addr = (uintptr_t)ret;
            maps[nmaps].len = (l + PAGE - 1) & ~(PAGE - 1);
            nmaps++;
        }
        break;
    case SYS_rt_sigaction: case SYS_rt_sigprocmask: case SYS_sigaltstack:
        handlers();
        break;
    case SYS_arch_prctl:
        if ((uint32_t)a[0] == 0x1002 && ret == 0) {
            /* TLS уже испорчен: только raw. */
            static const char m[] = "sysfuzz FINDING: arch_prctl ARCH_SET_FS accepted a non-canonical address\n";
            raw(SYS_write, LOG_FD, (long)m, sizeof m - 1, 0, 0, 0);
            raw(SYS_exit_group, 98, 0, 0, 0, 0, 0);
        }
        break;
    }
}

/* Касание своих отображений: страницы выделяются, права проверяются. */
static void touch(void) {
    if (!nmaps) return;
    int i = (int)below(nmaps);
    volatile char *p = (volatile char *)(maps[i].addr + below(maps[i].len ? maps[i].len : 1));
    if (chance(50)) *p = 1;
    else (void)*p;
}

int main(int argc, char **argv) {
    long seconds = argc > 1 ? atol(argv[1]) : 60;
    uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 0) : now_ms() ^ (uint64_t)raw(SYS_getpid, 0, 0, 0, 0, 0, 0) << 32;
    verbose_from = argc > 3 ? atol(argv[3]) : -1;

    /* Журнал — LOG_FD, стандартные — /dev/null: случайная запись в 1 не
     * попадёт в лог ядра и не изобразит его сообщение. */
    raw(SYS_dup2, 1, LOG_FD, 0, 0, 0, 0);
    long null = raw(SYS_openat, AT_FDCWD, (long)"/dev/null", O_RDWR, 0, 0, 0);
    for (int i = 0; i < 3; i++) raw(SYS_dup2, null, i, 0, 0, 0, 0);
    self_pid = (int)raw(SYS_getpid, 0, 0, 0, 0, 0, 0);
    vdso = getauxval(AT_SYSINFO_EHDR);
    /* Арена — вдали от библиотек и стека: её края не соседствуют с ними. */
    arena = (char *)raw(SYS_mmap, 0x200000000000L, ARENA_PAGES * PAGE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if ((long)arena < 0)
        arena = (char *)raw(SYS_mmap, 0, ARENA_PAGES * PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    raw(SYS_mkdir, (long)"/tmp", 01777, 0, 0, 0, 0);
    raw(SYS_mkdir, (long)"/tmp/fz", 0755, 0, 0, 0, 0);

    say("sysfuzz start seed %#llx seconds %ld calls %zu\n", (unsigned long long)seed, seconds,
        sizeof calls / sizeof calls[0]);
    if (verbose_from >= 0) { /* карта адресов: найти, чьё отображение задето */
        long m = raw(SYS_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
        char b[4096];
        long n;
        while (m >= 0 && (n = raw(SYS_read, m, (long)b, sizeof b, 0, 0, 0)) > 0) raw(SYS_write, LOG_FD, (long)b, n, 0, 0, 0);
        if (m >= 0) raw(SYS_close, m, 0, 0, 0, 0, 0);
    }
    rng = seed;
    uint64_t end = now_ms() + (uint64_t)seconds * 1000, last = now_ms();
    unsigned long ok = 0;
    for (;;) {
        if (iter % ROUND == 0) round_start();
        if (iter % 64 == 0 && now_ms() >= end) break;
        /* Подготовка: арена могла пропасть (munmap, mprotect) — восстановить. */
        in_call = 1;
        if (sigsetjmp(env, 0)) {
            in_call = 0;
            handlers();
            arena_map();
            iter++;
            continue;
        }
        prepare();
        const struct call *c = &calls[below(sizeof calls / sizeof calls[0])];
        uint64_t a[6] = {0};
        int slen = 16;
        for (int i = 0; c->sig[i] && i < 6; i++) a[i] = arg(c->sig[i], &slen);
        for (int i = (int)strlen(c->sig); i < 6; i++) a[i] = chance(10) ? num() : 0;
        volatile long nr = nonblocking(c->nr, a);
        fix(nr, a);
        if (verbose_from >= 0 && (long)iter >= verbose_from)
            say("sysfuzz call %lu %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)\n", iter, c->name,
                (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2],
                (unsigned long long)a[3], (unsigned long long)a[4], (unsigned long long)a[5]);
        long ret;
        if (sigsetjmp(env, 0)) {
            faults++;
            ret = -EFAULT;
            handlers();
        } else {
            uint64_t t0 = now_ms();
            ret = raw(nr, (long)a[0], (long)a[1], (long)a[2], (long)a[3], (long)a[4], (long)a[5]);
            /* Долгий вызов — круг исполнителя ядра стоит, пока он идёт. */
            uint64_t took = now_ms() - t0;
            if (took >= 200)
                say("sysfuzz slow %lu ms: %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx) = %ld\n", (unsigned long)took,
                    c->name, (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2],
                    (unsigned long long)a[3], (unsigned long long)a[4], (unsigned long long)a[5], ret);
        }
        if (verbose_from >= 0 && (long)iter >= verbose_from) say("sysfuzz ret %lu %ld\n", iter, ret);
        if (ret >= 0) ok++;
        /* after читает арену (её мог закрыть сам вызов): ещё под защитой. */
        after(nr, a, ret);
        /* Касание — только после after: вызов мог сбросить обработчик
         * SIGSEGV или заблокировать его, и ожидаемая ошибка доступа убила бы
         * программу. Ошибка здесь — переход к sigsetjmp вызова выше. */
        if (chance(10)) touch();
        in_call = 0;
        iter++;
        uint64_t t = now_ms();
        if (t - last >= 2000) {
            last = t;
            say("sysfuzz seed %#llx iter %lu ok %lu fault %lu\n", (unsigned long long)seed, iter, ok, faults);
        }
    }
    say("sysfuzz done seed %#llx iter %lu ok %lu fault %lu\n", (unsigned long long)seed, iter, ok, faults);
    raw(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    return 0;
}
