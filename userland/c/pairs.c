/* Пары и каналы (этап 12): socketpair(AF_UNIX, SOCK_STREAM) и pipe2 на
 * glibc — то, что нужно asyncio Python, uvloop и Redis. Обмен в обе
 * стороны, epoll, shutdown, EOF после закрытия, EPIPE, неблокирующий режим,
 * заполнение буфера, пробуждение потока, ждущего в read. Заодно statfs и
 * fstatfs (Go, fontconfig). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, what)                                   \
    do {                                                    \
        int ok_ = (cond);                                   \
        printf("%s %s\n", ok_ ? "ok" : "FAIL", what);       \
        if (!ok_) failures++;                               \
    } while (0)

static int late_writer_fd;

static void *late_writer(void *arg) {
    (void)arg;
    struct timespec ts = {0, 50 * 1000 * 1000};
    nanosleep(&ts, NULL);
    write(late_writer_fd, "z", 1);
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    char buf[256];

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    CHECK(fcntl(sv[0], F_GETFD) & FD_CLOEXEC, "socketpair: SOCK_CLOEXEC");
    CHECK(write(sv[0], "ping", 4) == 4 && read(sv[1], buf, sizeof buf) == 4 && memcmp(buf, "ping", 4) == 0, "socketpair: a -> b");
    CHECK(write(sv[1], "pong", 4) == 4 && read(sv[0], buf, sizeof buf) == 4 && memcmp(buf, "pong", 4) == 0, "socketpair: b -> a");

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = sv[1]};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, sv[1], &ev) == 0, "epoll_ctl on a socketpair end");
    struct epoll_event out[4];
    CHECK(epoll_wait(ep, out, 4, 0) == 0, "epoll: nothing to read yet");
    write(sv[0], "x", 1);
    int n = epoll_wait(ep, out, 4, 1000);
    CHECK(n == 1 && (out[0].events & EPOLLIN) && out[0].data.fd == sv[1], "epoll: EPOLLIN after a write");
    read(sv[1], buf, sizeof buf);

    /* Поток ждёт в read: запись другого потока будит его. */
    late_writer_fd = sv[0];
    pthread_t th;
    pthread_create(&th, NULL, late_writer, NULL);
    CHECK(read(sv[1], buf, sizeof buf) == 1 && buf[0] == 'z', "blocking read woken by another thread");
    pthread_join(th, NULL);

    CHECK(shutdown(sv[0], SHUT_WR) == 0 && read(sv[1], buf, sizeof buf) == 0, "shutdown(SHUT_WR): peer reads EOF");
    CHECK(write(sv[1], "back", 4) == 4 && read(sv[0], buf, sizeof buf) == 4, "half-closed: other direction still works");
    close(sv[1]);
    CHECK(write(sv[0], "x", 1) == -1 && errno == EPIPE, "write after the peer closed: EPIPE");
    close(sv[0]);
    close(ep);

    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0, "socketpair SOCK_NONBLOCK");
    CHECK(read(sv[0], buf, sizeof buf) == -1 && errno == EAGAIN, "nonblocking: empty read is EAGAIN");
    static char big[16384];
    long total = 0;
    for (int i = 0; i < 64; i++) {
        ssize_t w = write(sv[0], big, sizeof big);
        if (w < 0) break;
        total += w;
    }
    CHECK(total > 0 && total < 64L * (long)sizeof big && errno == EAGAIN, "nonblocking: a full buffer is EAGAIN");
    close(sv[0]);
    close(sv[1]);

    CHECK(socketpair(AF_INET, SOCK_STREAM, 0, sv) == -1, "socketpair(AF_INET) is refused");

    // SO_RCVTIMEO: блокирующее чтение без данных — EAGAIN по сроку, а не
    // ожидание навсегда (Rust set_read_timeout, DNS клиента ACME).
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair for SO_RCVTIMEO");
    struct timeval tv = {.tv_sec = 0, .tv_usec = 200000}, got = {0};
    socklen_t tl = sizeof got;
    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0, "setsockopt SO_RCVTIMEO");
    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &got, &tl) == 0 && tl == sizeof got && got.tv_sec == 0 && got.tv_usec == 200000,
          "getsockopt SO_RCVTIMEO returns the timeout");
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    long r = read(sv[0], buf, sizeof buf);
    int err = errno;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK(r == -1 && err == EAGAIN && ms >= 150 && ms < 5000, "SO_RCVTIMEO: blocking read gives EAGAIN after the timeout");
    CHECK(write(sv[1], "t", 1) == 1 && read(sv[0], buf, sizeof buf) == 1, "SO_RCVTIMEO: data before the timeout is read");
    tv.tv_usec = 1000000;
    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == -1 && errno == EDOM, "SO_RCVTIMEO: tv_usec out of range is EDOM");
    close(sv[0]);
    close(sv[1]);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u >= 0) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        tv.tv_usec = 200000;
        CHECK(bind(u, (struct sockaddr *)&a, sizeof a) == 0 && setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0,
              "UDP: bind and SO_RCVTIMEO");
        clock_gettime(CLOCK_MONOTONIC, &t0);
        r = recvfrom(u, buf, sizeof buf, 0, NULL, NULL);
        err = errno;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        CHECK(r == -1 && err == EAGAIN && ms >= 150 && ms < 5000, "UDP: recvfrom without an answer gives EAGAIN after SO_RCVTIMEO");
        close(u);
    }

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && (fcntl(sv[0], F_GETFL) & O_ACCMODE) == O_RDWR, "socketpair: F_GETFL is O_RDWR");
    close(sv[0]);
    close(sv[1]);

    int p[2];
    CHECK(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0, "pipe2");
    CHECK(fcntl(p[0], F_GETFL) & O_NONBLOCK, "pipe2: O_NONBLOCK");
    CHECK((fcntl(p[0], F_GETFL) & O_ACCMODE) == O_RDONLY && (fcntl(p[1], F_GETFL) & O_ACCMODE) == O_WRONLY,
          "pipe2: F_GETFL tells the read end from the write end");
    CHECK(fcntl(p[1], F_SETFL, O_NONBLOCK) == 0 && fcntl(p[1], F_GETFL) == (O_WRONLY | O_NONBLOCK), "pipe2: F_SETFL keeps the access mode");
    CHECK(read(p[0], buf, sizeof buf) == -1 && errno == EAGAIN, "pipe2: empty read is EAGAIN");
    CHECK(write(p[1], "data", 4) == 4 && read(p[0], buf, sizeof buf) == 4 && memcmp(buf, "data", 4) == 0, "pipe2: write end -> read end");
    CHECK(write(p[0], "x", 1) == -1, "pipe2: the read end does not write");
    close(p[1]);
    CHECK(read(p[0], buf, sizeof buf) == 0, "pipe2: EOF after the write end closed");
    close(p[0]);

    CHECK(pipe(p) == 0 && write(p[1], "q", 1) == 1 && read(p[0], buf, 1) == 1 && buf[0] == 'q', "pipe");
    close(p[0]);
    close(p[1]);

    /* Канал берёт из кучи ядра программы столько, сколько в нём помещается:
     * 60 полных каналов — меньше 8 МиБ, а бесконечно их всё же не открыть. */
    static int many[1024][2];
    static char full[64 * 1024];
    int opened = 0, filled = 0, why = 0;
    while (opened < 1024) {
        if (pipe2(many[opened], O_NONBLOCK) != 0) {
            why = errno;
            break;
        }
        opened++;
    }
    for (int i = 0; i < opened; i++) filled += write(many[i][1], full, sizeof full) == (ssize_t)sizeof full;
    printf("pipes: %d opened, %d filled, errno %d\n", opened, filled, why);
    CHECK(opened >= 60 && filled == opened, "60 pipes at once, each takes 64 KiB");
    CHECK(why == ENOBUFS || why == EMFILE, "the number of pipes is limited");
    for (int i = 0; i < opened; i++) {
        close(many[i][0]);
        close(many[i][1]);
    }
    CHECK(pipe2(p, 0) == 0, "closed pipes give the memory back");
    close(p[0]);
    close(p[1]);

    struct statfs sf;
    CHECK(statfs("/", &sf) == 0 && sf.f_bsize == 4096 && sf.f_blocks > 0 && sf.f_bfree <= sf.f_blocks, "statfs /");
    struct sysinfo si;
    CHECK(sysinfo(&si) == 0 && sf.f_blocks == si.totalram / 4096, "statfs / shows the memory the program may use");
    CHECK(statfs("/no/such/path", &sf) == -1 && errno == ENOENT, "statfs of a missing path: ENOENT");
    int fd = open("/", O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0 && fstatfs(fd, &sf) == 0 && sf.f_namelen == 255, "fstatfs");
    close(fd);

    printf("pairs done (%d failures)\n", failures);
    return failures ? 1 : 0;
}
