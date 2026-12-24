// A server that answers its first health check and dies in the middle of the
// second one, with its port open (tools/test-restart-port.sh). Every start is
// the same.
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

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("CHECK started");
    int l = socket(AF_INET, SOCK_STREAM, 0), on = 1;
    require(l >= 0, "socket");
    require(setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) == 0, "setsockopt");
    struct sockaddr_in a = {.sin_family = AF_INET,
                            .sin_port = htons(3000),
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    require(bind(l, (struct sockaddr *)&a, sizeof a) == 0, "bind");
    require(listen(l, 16) == 0, "listen");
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
