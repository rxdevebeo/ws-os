/* Сервер HTTP/1.1, который не читает тел (tools/test-unread-body.sh): остаток
 * соединения он разбирает как следующий запрос, пока не увидит
 * `Connection: close`. Так ведёт себя `http.server` в Python.
 * Ответ — путь запроса; /count — сколько раз спросили /smuggled. */
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static atomic_int smuggled;

static void *serve(void *arg) {
    int fd = (int)(long)arg;
    FILE *in = fdopen(fd, "r");
    char line[4096], path[1024], body[1100];
    int stop = 0;
    while (!stop && fgets(line, sizeof line, in)) {
        if (sscanf(line, "%*s %1023s HTTP/1.1", path) != 1)
            break;
        while (fgets(line, sizeof line, in) && strcmp(line, "\r\n"))
            stop |= !strncasecmp(line, "connection: close", 17);
        smuggled += !strcmp(path, "/smuggled");
        int n = strcmp(path, "/count") ? snprintf(body, sizeof body, "path=%s", path)
                                       : snprintf(body, sizeof body, "count=%d", smuggled);
        dprintf(fd, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", n, body);
    }
    fclose(in);
    return NULL;
}

int main(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(3000)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64))
        return 1;
    for (;;) {
        pthread_t t;
        int fd = accept(s, NULL, NULL);
        if (fd >= 0 && !pthread_create(&t, NULL, serve, (void *)(long)fd))
            pthread_detach(t);
    }
}
