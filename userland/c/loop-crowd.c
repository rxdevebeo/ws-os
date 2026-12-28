/* Петля под толпой соединений одной программы (tools/test-loop-crowd.sh).
 *
 *   loop-crowd base          порт 7000 — читает и выбрасывает, 7001 — эхо
 *   loop-crowd hog СЕКУНД    400 соединений с 7000, все пишут по 100 байт
 *   loop-crowd calm СЕКУНД   обмен по 64 байта с 7001, соединение — новое
 *                            на каждые десять; печатает p99 и худший */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CROWD 400

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int fail(const char *what) {
    printf("FAIL %s: %s\n", what, strerror(errno));
    return 1;
}

static struct sockaddr_in at(int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static int dial(int port) {
    struct sockaddr_in to = at(port);
    for (int i = 0; i < 200; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        if (fd < 0)
            return -1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (!connect(fd, (struct sockaddr *)&to, sizeof to))
            return fd;
        close(fd);
        usleep(50000);
    }
    return -1;
}

static int base(void) {
    static char data[65536];
    struct epoll_event e, got[64];
    int ep = epoll_create1(0), listeners[2];
    for (int i = 0; i < 2; i++) {
        struct sockaddr_in a = at(7000 + i);
        listeners[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (bind(listeners[i], (struct sockaddr *)&a, sizeof a) || listen(listeners[i], 512))
            return fail("listen");
        e = (struct epoll_event){.events = EPOLLIN, .data.u32 = (unsigned)i};
        epoll_ctl(ep, EPOLL_CTL_ADD, listeners[i], &e);
    }
    printf("ready\n");
    for (;;) {
        int n = epoll_wait(ep, got, 64, -1);
        for (int k = 0; k < n; k++) {
            unsigned who = got[k].data.u32;
            if (who < 2) {
                int fd = accept4(listeners[who], NULL, NULL, SOCK_NONBLOCK), one = 1;
                if (fd < 0)
                    continue;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                e = (struct epoll_event){.events = EPOLLIN, .data.u32 = (unsigned)fd * 2 + who + 2};
                epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
                continue;
            }
            int fd = (int)(who - 2) / 2;
            ssize_t len = read(fd, data, sizeof data);
            if (len == 0 || (len < 0 && errno != EAGAIN))
                close(fd);
            else if (len > 0 && who % 2 && write(fd, data, (size_t)len) != len)
                close(fd);
        }
    }
}

static int hog(double seconds) {
    static int fds[CROWD];
    char data[100] = {0};
    double sent = 0;
    for (int i = 0; i < CROWD; i++)
        if ((fds[i] = dial(7000)) < 0)
            return fail("hog connect");
    printf("connected\n");
    for (double end = now() + seconds; now() < end;)
        for (int i = 0; i < CROWD; i++)
            sent += send(fds[i], data, sizeof data, MSG_DONTWAIT) > 0;
    printf("sent %.0f\n", sent);
    return 0;
}

static int order(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static int calm(double seconds) {
    static double took[100000];
    int n = 0, fd = -1;
    sleep(6);
    for (double end = now() + seconds; now() < end && n < 100000; n++) {
        char data[64] = {1};
        double since = now();
        if (n % 10 == 0) {
            if (fd >= 0)
                close(fd);
            if ((fd = dial(7001)) < 0)
                return fail("calm connect");
        }
        if (write(fd, data, sizeof data) != sizeof data)
            return fail("calm write");
        for (size_t got = 0; got < sizeof data;) {
            ssize_t r = read(fd, data, sizeof data - got);
            if (r <= 0)
                return fail("calm read");
            got += (size_t)r;
        }
        took[n] = now() - since;
        usleep(5000);
    }
    qsort(took, (size_t)n, sizeof *took, order);
    printf("calm %d exchanges, p50 %.1f p99 %.1f worst %.1f ms\n", n, took[n / 2] * 1e3,
           took[n * 99 / 100] * 1e3, took[n - 1] * 1e3);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2)
        return 2;
    double seconds = argc > 2 ? atof(argv[2]) : 0;
    return !strcmp(argv[1], "base") ? base() : !strcmp(argv[1], "hog") ? hog(seconds) : calm(seconds);
}
