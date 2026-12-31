/* Поток команд сброса кэша (tools/test-purge-flood.sh). Сервер HTTP/1.1 на
 * 127.0.0.1:$PORT: любой ответ хранится в кэше входной точки. Запрос /flood
 * запускает восемь потоков, которые без остановки пишут в /sys/wsos/cache,
 * /count отвечает, сколько команд принято и сколько отвергнуто. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static atomic_ulong taken, refused;

static void *flood(void *arg) {
    char lines[1024];
    int len = 0, n = 0;
    int fd = open("/sys/wsos/cache", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        perror("/sys/wsos/cache");
        return NULL;
    }
    // Пути, которых в кэше нет: каждая команда просматривает его целиком.
    for (; n < 16; n++)
        len += snprintf(lines + len, sizeof lines - len, "prefix /absent/%ld/%d/\n", (long)arg, n);
    for (;;) atomic_fetch_add(write(fd, lines, len) == len ? &taken : &refused, n);
    return NULL;
}

int main(void) {
    const char *port = getenv("PORT");
    if (port == NULL) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1, flooding = 0;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(port))};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 64) != 0) {
        perror("listen");
        return 1;
    }
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        char in[4096], body[96], answer[256];
        size_t got = 0;
        ssize_t r;
        while (got < sizeof in - 1 && (r = read(c, in + got, sizeof in - 1 - got)) > 0) {
            got += (size_t)r;
            in[got] = 0;
            if (strstr(in, "\r\n\r\n") == NULL) continue;
            int counts = !strncmp(in, "GET /count", 10);
            for (long i = 0; !flooding && !strncmp(in, "GET /flood", 10) && i < 8; i++) {
                pthread_t t;
                if (pthread_create(&t, NULL, flood, (void *)i) != 0) perror("pthread_create");
                if (i == 7) flooding = 1;
            }
            int n = snprintf(body, sizeof body, "%lu %lu", atomic_load(&taken), atomic_load(&refused));
            n = snprintf(answer, sizeof answer,
                         "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nCache-Control: %s\r\n"
                         "Connection: close\r\n\r\n%s",
                         n, counts ? "no-store" : "public, max-age=3600", body);
            if (write(c, answer, (size_t)n) < 0) perror("write");
            break;
        }
        close(c);
    }
}
