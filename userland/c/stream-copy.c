/* Потоки через socketpair и TCP на 127.0.0.1 (tools/test-stream-copy.sh):
 * на других ядрах ядро копирует данные прямо между соединением и страницами
 * программы (user/fast.rs). Проверяется каждый байт: приёмник и источник —
 * с любого смещения, на страницах, которых ещё нет, частями writev (и пустыми,
 * и больше 64), с недоступной страницей посередине, пока третий поток
 * отображает и снимает память. То же идёт и на Linux. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096UL
#define FILE_SIZE (1UL << 20)
#define TOTAL (96UL << 20)

static int pattern_fd;
static const unsigned char *pattern;
static atomic_int stop;
/* Что делают потоки — сторожу (churn). */
static atomic_ulong sent, received, writing, reading;

static void require(int ok, const char *what) {
    if (!ok) {
        printf("stream-copy: FAIL %s (errno %d)\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

static uint32_t next(uint32_t *x) {
    *x ^= *x << 13;
    *x ^= *x >> 17;
    *x ^= *x << 5;
    return *x;
}

static size_t length(uint32_t *x) {
    switch (next(x) % 4) {
    case 0: return 1 + next(x) % 200;
    case 1: return 1 + next(x) % PAGE;
    case 2: return 1 + next(x) % (5 * PAGE);
    default: return 1 + next(x) % (40 * PAGE);
    }
}

/* Байт потока с номером n — байт образца n % FILE_SIZE. */
static void *writer(void *arg) {
    int fd = *(int *)arg;
    uint32_t x = 2463534242u;
    unsigned long at = 0, bad = 0;
    char *hole = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(hole != MAP_FAILED && mprotect(hole + PAGE, PAGE, PROT_NONE) == 0, "hole");
    while (at < TOTAL) {
        size_t from = at % FILE_SIZE, n = length(&x);
        if (n > FILE_SIZE - from)
            n = FILE_SIZE - from;
        if (n > TOTAL - at)
            n = TOTAL - at;
        ssize_t r;
        unsigned how = next(&x) % 8;
        writing = ((unsigned long)how << 32) | n;
        if (how == 0) {
            /* Страниц источника в таблице ещё нет. */
            size_t page = from & ~(PAGE - 1);
            char *fresh = mmap(NULL, from - page + n, PROT_READ, MAP_PRIVATE, pattern_fd, (off_t)page);
            require(fresh != MAP_FAILED, "map the pattern");
            r = send(fd, fresh + (from - page), n, 0);
            munmap(fresh, from - page + n);
        } else if (how == 1) {
            /* Вторая страница недоступна: уйти может только начало. */
            size_t k = 1 + next(&x) % 300;
            if (k > n)
                k = n;
            memcpy(hole + PAGE - k, pattern + from, k);
            r = send(fd, hole + PAGE - k, k + 100, 0);
            if (r < 0) {
                require(errno == EFAULT, "send from an unreadable page");
                bad++;
                continue;
            }
            require((size_t)r <= k, "bytes of an unreadable page were sent");
        } else if (how < 5) {
            struct iovec iov[100];
            int count = 1 + (int)(next(&x) % 100);
            size_t done = 0;
            for (int i = 0; i < count; i++) {
                size_t k = next(&x) % 5 == 0 ? 0 : next(&x) % (2 * n / (size_t)count + 2);
                if (k > n - done)
                    k = n - done;
                iov[i].iov_base = k == 0 ? NULL : (void *)(pattern + from + done);
                iov[i].iov_len = k;
                done += k;
            }
            r = writev(fd, iov, count);
            if (done == 0) {
                require(r == 0, "an empty writev");
                continue;
            }
            require(r <= (ssize_t)done, "writev");
        } else {
            r = send(fd, pattern + from, n, 0);
        }
        require(r > 0, "send");
        at += (unsigned long)r;
        sent = at;
    }
    writing = 100UL << 32;
    require(shutdown(fd, SHUT_WR) == 0, "shutdown");
    return (void *)bad;
}

static void *churn(void *arg) {
    (void)arg;
    unsigned long last = 0;
    time_t since = time(NULL);
    while (!stop) {
        if (last != sent + received) {
            last = sent + received;
            since = time(NULL);
        } else if (time(NULL) - since > 10) {
            printf("stream-copy: FAIL no progress: sent %lu (call %lu, %lu bytes), received %lu (call %lu, %lu bytes)\n",
                   sent, writing >> 32, writing & 0xffffffff, received, reading >> 32, reading & 0xffffffff);
            fflush(stdout);
            _exit(1);
        }
        char *p = mmap(NULL, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        require(p != MAP_FAILED, "churn");
        p[0] = p[5 * PAGE] = 1;
        munmap(p, 8 * PAGE);
        usleep(200);
    }
    return NULL;
}

static void transfer(const char *name, int from, int to) {
    static unsigned char steady[60 * PAGE];
    pthread_t w, c;
    uint32_t x = 88675123u;
    unsigned long at = 0;
    stop = 0;
    sent = received = 0;
    require(pthread_create(&w, NULL, writer, &to) == 0, "thread");
    require(pthread_create(&c, NULL, churn, NULL) == 0, "thread");
    for (;;) {
        size_t n = length(&x), skew = next(&x) % PAGE;
        int fresh = next(&x) % 6 == 0;
        unsigned char *area = steady;
        if (fresh) {
            area = mmap(NULL, n + skew, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            require(area != MAP_FAILED, "map a receive buffer");
        }
        unsigned char *buf = area + skew;
        if (!fresh)
            buf[n] = 0xA5;
        reading = ((unsigned long)fresh << 32) | n;
        ssize_t r = next(&x) % 2 ? recv(from, buf, n, 0) : read(from, buf, n);
        require(r >= 0 && (size_t)r <= n, "recv");
        require(fresh || buf[n] == 0xA5, "a byte after the buffer");
        for (size_t done = 0; done < (size_t)r;) {
            size_t p = (at + done) % FILE_SIZE, k = (size_t)r - done;
            if (k > FILE_SIZE - p)
                k = FILE_SIZE - p;
            require(memcmp(buf + done, pattern + p, k) == 0, "received bytes differ");
            done += k;
        }
        at += (unsigned long)r;
        received = at;
        if (fresh)
            munmap(area, n + skew);
        if (r == 0)
            break;
    }
    reading = 100UL << 32;
    void *bad;
    require(pthread_join(w, &bad) == 0, "join");
    stop = 1;
    pthread_join(c, NULL);
    require(at == TOTAL, "bytes are missing");
    printf("stream-copy: %s: %lu MiB intact\n", name, at >> 20);
    fflush(stdout);
    close(from);
    close(to);
}

int main(void) {
    unsigned char *data = malloc(FILE_SIZE);
    uint32_t x = 123456789u;
    for (size_t i = 0; i < FILE_SIZE; i++)
        data[i] = (unsigned char)(next(&x) >> 11);
    pattern = data;
    char name[] = "/tmp/stream-copy.XXXXXX";
    pattern_fd = mkstemp(name);
    require(pattern_fd >= 0, "create the pattern");
    for (size_t done = 0; done < FILE_SIZE;) {
        ssize_t r = write(pattern_fd, data + done, FILE_SIZE - done);
        require(r > 0, "write the pattern");
        done += (size_t)r;
    }

    int pair[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
    transfer("socketpair", pair[0], pair[1]);

    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    require(server >= 0 && client >= 0, "socket");
    require(bind(server, (struct sockaddr *)&addr, sizeof addr) == 0 && listen(server, 1) == 0, "listen");
    require(getsockname(server, (struct sockaddr *)&addr, &len) == 0, "getsockname");
    require(connect(client, (struct sockaddr *)&addr, sizeof addr) == 0, "connect");
    int peer = accept(server, NULL, NULL);
    require(peer >= 0, "accept");
    transfer("tcp", peer, client);
    unlink(name);
    puts("stream-copy: ok");
    return 0;
}
