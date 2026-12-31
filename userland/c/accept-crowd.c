/* Толпа потоков в accept (tools/test-accept-crowd.sh). Соединение будит один
 * поток, и пробуждение не пропадает, даже если поток прервал сигнал:
 *   crowd — скорость коротких соединений с одним принимающим и с 240;
 *   lost  — то же под градом сигналов: каждое соединение обслужено;
 *   burst — 50 соединений сразу и тишина после них. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CROWD 240
static pthread_t crowd[CROWD];
static int listener, have;
static struct sockaddr_in at;
static atomic_int stop, interrupted;

static void die(const char *what) {
    printf("FAIL %s: %s\n", what, strerror(errno));
    exit(1);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void nothing(int sig) { (void)sig; }

static void *serve(void *arg) {
    char b[16];
    for (;;) {
        int c = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) {
            if (errno != EINTR) die("accept");
            interrupted++;
            continue;
        }
        ssize_t n;
        while ((n = read(c, b, sizeof b)) != 0) {
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 || write(c, b, (size_t)n) != n) break;
        }
        close(c);
    }
    return arg;
}

static void grow(int to) {
    for (; have < to; have++)
        if (pthread_create(&crowd[have], NULL, serve, NULL) != 0) die("pthread_create");
    usleep(300000);
}

static int dial(void) {
    struct timeval wait = {.tv_sec = 10};
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || connect(s, (struct sockaddr *)&at, sizeof at) != 0) die("connect");
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait) != 0) die("SO_RCVTIMEO");
    return s;
}

static void ask(int s) {
    char b[8] = "request";
    if (write(s, b, 8) != 8) die("write");
    if (read(s, b, 8) != 8) die("a connection nobody serves");
    close(s);
}

static void *client(void *arg) {
    long done = 0;
    while (!stop) {
        ask(dial());
        done++;
    }
    return (void *)(done + (long)arg);
}

static double rate(int clients, int seconds, int signals) {
    pthread_t t[8];
    double from = now();
    long done = 0;
    stop = 0;
    for (int i = 0; i < clients; i++)
        if (pthread_create(&t[i], NULL, client, NULL) != 0) die("pthread_create");
    unsigned seed = 1;
    while (now() - from < seconds) {
        if (signals) pthread_kill(crowd[rand_r(&seed) % (unsigned)have], SIGUSR1);
        usleep(signals ? 100 : 50000);
    }
    stop = 1;
    for (int i = 0; i < clients; i++) {
        void *n;
        pthread_join(t[i], &n);
        done += (long)n;
    }
    return done / (now() - from);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction sa = {.sa_handler = nothing}; // без SA_RESTART: accept — EINTR
    sigaction(SIGUSR1, &sa, NULL);
    listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    at.sin_family = AF_INET;
    at.sin_port = htons(7000);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(listener, 256) != 0) die("listen");

    grow(1);
    rate(1, 1, 0);
    double one = rate(1, 4, 0);
    grow(CROWD);
    double all = rate(1, 4, 0);
    printf("crowd: %.0f per second with 1 thread, %.0f with %d\n", one, all, CROWD);

    double under = rate(4, 6, 1);
    printf("lost: none at %.0f per second, %d accepts interrupted\n", under, interrupted);

    double worst = 0;
    for (int round = 0; round < 20; round++) {
        int s[50];
        double from = now();
        for (int i = 0; i < 50; i++) s[i] = dial();
        for (int i = 0; i < 50; i++) ask(s[i]);
        if (now() - from > worst) worst = now() - from;
        usleep(20000);
    }
    printf("burst: 50 connections in %.0f ms at most\n", worst * 1000);
    printf("%s\n", all * 10 < one * 7 ? "FAIL a crowd in accept slows every connection" : "PASS");
    return 0;
}
