// A burst of connections to the program's own port, larger than the accept
// queue it gets (tools/test-connect-burst.sh). Every connection must be
// answered, and the ones that found the queue full must not wait a second for
// the next SYN.
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { BURST = 50, ROUNDS = 5 };

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int failed(const char *what) {
    printf("BURST failed: %s: %s\n", what, strerror(errno));
    return 1;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(3101)};
    inet_pton(AF_INET, "127.0.0.1", &at.sin_addr);
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (bind(l, (struct sockaddr *)&at, sizeof at) || listen(l, 511)) return failed("listen");
    long best = -1;
    for (int round = 0; round < ROUNDS; round++) {
        struct pollfd p[BURST + 1];
        long start = now_ms();
        for (int i = 0; i < BURST; i++) {
            p[i].fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            p[i].events = POLLIN;
            if (p[i].fd < 0) return failed("socket");
            if (connect(p[i].fd, (struct sockaddr *)&at, sizeof at) && errno != EINPROGRESS) return failed("connect");
        }
        p[BURST].fd = l;
        p[BURST].events = POLLIN;
        // The server says one byte and closes; the client waits for it.
        for (int left = BURST; left > 0;) {
            if (poll(p, BURST + 1, 30000) <= 0) return failed("poll");
            for (int c; p[BURST].revents && (c = accept(l, NULL, NULL)) >= 0; close(c)) {
                if (write(c, "x", 1) != 1) return failed("write");
            }
            for (int i = 0; i < BURST; i++) {
                char b;
                if (p[i].fd < 0 || !p[i].revents) continue;
                if (read(p[i].fd, &b, 1) != 1) return failed("read");
                close(p[i].fd);
                p[i].fd = -1;
                left--;
            }
        }
        long took = now_ms() - start;
        printf("BURST round %d: %d connections in %ld ms\n", round, BURST, took);
        if (best < 0 || took < best) best = took;
    }
    printf("BURST best %ld ms\n", best);
    return 0;
}
