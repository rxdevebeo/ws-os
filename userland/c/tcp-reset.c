// What a program sees after its peer resets the connection
// (tools/test-tcp-reset.sh): the same binary runs on Linux and on WS-OS, and
// the lines must be equal. The peer is told by the first byte what to do:
// 'd' sends "partial" and resets half a second later, 'r' resets at once,
// 'f' sends "whole" and closes.
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in peer;

static int dial(char mode) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || connect(s, (struct sockaddr *)&peer, sizeof peer) || send(s, &mode, 1, 0) != 1) {
        printf("RESET no connection: %s\n", strerrorname_np(errno));
        exit(1);
    }
    return s;
}

static void said(const char *what, long r) {
    if (r < 0) printf("RESET %s: %s\n", what, strerrorname_np(errno));
    else printf("RESET %s: %ld\n", what, r);
}

static void take(int s, const char *what, int flags) {
    char b[64];
    said(what, recv(s, b, sizeof b, flags));
}

static void put(int s, const char *what) { said(what, send(s, "x", 1, MSG_NOSIGNAL)); }

static void ready(int s, const char *what) {
    struct pollfd p = {.fd = s, .events = POLLIN | POLLOUT | POLLRDHUP};
    poll(&p, 1, 0);
    printf("RESET %s:%s%s%s%s%s\n", what, p.revents & POLLIN ? " in" : "", p.revents & POLLOUT ? " out" : "",
           p.revents & POLLRDHUP ? " rdhup" : "", p.revents & POLLHUP ? " hup" : "",
           p.revents & POLLERR ? " err" : "");
}

static void error(int s, const char *what) {
    int e = -1;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    printf("RESET %s: %s\n", what, e ? strerrorname_np(e) : "0");
}

// Waits for the end of the connection without asking about it.
static int ended(char mode) {
    int s = dial(mode);
    struct pollfd p = {.fd = s};
    if (poll(&p, 1, 20000) != 1) printf("RESET the peer is silent\n");
    return s;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    peer.sin_family = AF_INET;
    peer.sin_port = htons(atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &peer.sin_addr);

    int s = dial('d');
    take(s, "waiting read, data", 0);
    take(s, "waiting read, reset", 0);
    take(s, "waiting read, after it", 0);
    close(s);

    s = ended('d');
    ready(s, "unread data, ready");
    take(s, "unread data, read", 0);
    take(s, "unread data, reset", 0);
    ready(s, "unread data, told");
    close(s);

    s = ended('r');
    ready(s, "error, ready");
    error(s, "error, first");
    error(s, "error, second");
    ready(s, "error, told");
    take(s, "error, read", 0);
    put(s, "error, write");
    close(s);

    s = ended('r');
    put(s, "write, first");
    put(s, "write, second");
    take(s, "write, read", 0);
    close(s);

    s = ended('r');
    take(s, "peek, first", MSG_PEEK);
    take(s, "peek, second", MSG_PEEK);
    take(s, "peek, read", 0);
    close(s);

    s = dial('f');
    take(s, "whole, data", 0);
    take(s, "whole, end", 0);
    error(s, "whole, error");
    close(s);
    printf("RESET done\n");
    return 0;
}
