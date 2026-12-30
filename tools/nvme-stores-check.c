/* Программа для test-nvme-stores.sh и aws-stores.sh: пишет по файлу в /files и
 * /db, а при следующей загрузке сверяет их. */
static long call4(long n, long a, long b, long c, long d) {
    long result;
    register long r10 __asm__("r10") = d;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                      : "rcx", "r11", "memory");
    return result;
}
#define call(n, a, b, c) call4(n, a, b, c, 0)
#define SAY(text) call(1, 1, (long)(text), sizeof(text) - 1)
#define BLOCKS 512
static unsigned char page[4096];

static void fill(unsigned seed) {
    for (unsigned i = 0; i < sizeof(page); ++i) page[i] = (unsigned char)(seed * 31 + i * 7 + i / 256);
}

/* 0 — файл уже был и цел, 1 — записан сейчас, меньше нуля — ошибка. */
static long keep(const char *path, unsigned salt, int scattered) {
    long fd = call(2, (long)path, 0, 0);
    if (fd >= 0) {
        static unsigned char got[4096];
        for (unsigned b = 0; b < BLOCKS; ++b) {
            fill(b + salt);
            if (call4(17, fd, (long)got, sizeof(got), (long)b * 4096) != sizeof(got)) return -1000;
            for (unsigned i = 0; i < sizeof(got); ++i) if (got[i] != page[i]) return -1001;
        }
        call(3, fd, 0, 0);
        return 0;
    }
    if (fd != -2) return fd;
    fd = call(2, (long)path, 0101, 0600);
    if (fd < 0) return fd;
    for (unsigned n = 0; n < BLOCKS; ++n) {
        unsigned b = scattered ? n * 77 % BLOCKS : n;
        fill(b + salt);
        long r = scattered ? call4(18, fd, (long)page, sizeof(page), (long)b * 4096)
                           : call(1, fd, (long)page, sizeof(page));
        if (r != sizeof(page)) return -1002;
    }
    long r = call(74, fd, 0, 0);
    if (r != 0) return r;
    r = call(3, fd, 0, 0);
    return r == 0 ? 1 : r;
}

#define REPORT(name, r) do { \
    if (r == 0) SAY(name " restored\n"); \
    else if (r == 1) SAY(name " written\n"); \
    else if (r == -5) SAY(name " EIO\n"); \
    else SAY(name " wrong\n"); \
} while (0)

void _start(void) {
    long files = keep("/files/check", 1, 0), db = keep("/db/check", 1000, 1);
    REPORT("stores: files", files);
    REPORT("stores: db", db);
    SAY("stores: end\n");
    call(60, 0, 0, 0);
    __builtin_unreachable();
}
