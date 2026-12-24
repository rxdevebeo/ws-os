// A server that answers its first health check and dies in the middle of the
// second one, with its port open (tools/test-restart-port.sh). Every start is
// the same. With an argument the server lives on and, as DNS servers do, opens
// UDP and a moment later TCP on one more port.
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void require(int ok, const char *what) {
    if (!ok) {
        perror(what);
        exit(2);
    }
}

static void udp_then_tcp(void) {
    struct sockaddr_in a = {.sin_family = AF_INET,
                            .sin_port = htons(3101),
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int u = socket(AF_INET, SOCK_DGRAM, 0), l = socket(AF_INET, SOCK_STREAM, 0);
    require(u >= 0 && l >= 0, "sockets of the second port");
    require(bind(u, (struct sockaddr *)&a, sizeof a) == 0, "bind UDP");
    usleep(500000);
    require(bind(l, (struct sockaddr *)&a, sizeof a) == 0, "bind TCP");
    require(listen(l, 16) == 0, "listen on the second port");
    puts("CHECK both");
}

int main(int argc, char **argv) {
    (void)argv;
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("CHECK started");
    int l = socket(AF_INET, SOCK_STREAM, 0), on = 1;
    require(l >= 0, "socket");
    require(setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) == 0, "setsockopt");
    struct sockaddr_in a = {.sin_family = AF_INET,
                            .sin_port = htons(argc > 1 ? 3100 : 3000),
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    require(bind(l, (struct sockaddr *)&a, sizeof a) == 0, "bind");
    require(listen(l, 16) == 0, "listen");
    if (argc > 1) {
        udp_then_tcp();
        for (;;)
            sleep(1);
    }
    puts("CHECK listening");
    for (int checks = 0;;) {
        char request[2048];
        int c = accept(l, NULL, NULL);
        require(c >= 0, "accept");
        ssize_t n = read(c, request, sizeof request - 1);
        request[n > 0 ? n : 0] = 0;
        if (strncmp(request, "GET /health", 11) == 0 && ++checks == 2) {
            puts("CHECK dies in a check");
            _exit(1);
        }
        static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                     "Connection: close\r\n\r\nok";
        require(write(c, answer, sizeof answer - 1) == sizeof answer - 1, "write");
        close(c);
    }
}
