/* Крошечный сервер HTTP/1.1 для сценариев со многими программами
 * (tools/test-many-programs.sh): слушает 127.0.0.1:$PORT, на любой запрос
 * отвечает «ИМЯ ВЕРСИЯ». ИМЯ — первый аргумент, версия — файл /app/version. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char version[32] = "";
    FILE *f = fopen("/app/version", "r");
    if (f == NULL || fgets(version, sizeof version, f) == NULL) return 2;
    fclose(f);
    version[strcspn(version, "\n")] = 0;
    const char *port = getenv("PORT");
    if (argc < 2 || port == NULL) return 2;

    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(port))};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 64) != 0) {
        perror("listen");
        return 1;
    }
    char body[96], answer[256];
    snprintf(body, sizeof body, "%s %s", argv[1], version);
    int n = snprintf(answer, sizeof answer,
                     "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     strlen(body), body);
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        char in[4096];
        size_t got = 0;
        ssize_t r;
        while (got < sizeof in - 1 && (r = read(c, in + got, sizeof in - 1 - got)) > 0) {
            got += (size_t)r;
            in[got] = 0;
            if (strstr(in, "\r\n\r\n") != NULL) {
                if (write(c, answer, (size_t)n) < 0) perror("write");
                break;
            }
        }
        close(c);
    }
}
