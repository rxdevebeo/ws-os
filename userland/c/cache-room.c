/* A program behind the response cache, for tools/test-cache-room.sh.
 *   /s/HHHH/BBBBBB/MMMM  BBBBBB bytes with Content-Length and HHHH bytes of
 *                        padding in the header; the end comes after MMMM ms
 *   /c/HHHH/BBBBBB/MMMM  the same in chunks, without the length
 *   /f/HHHH/BBBBBB/MMMM  as /s, with permission to keep it for 10 minutes
 *   /purge               removes the answers of this program from the cache
 *   /stats               /sys/wsos/cache */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int all(int c, const char *data, size_t len) {
    while (len > 0) {
        ssize_t n = write(c, data, len);
        if (n <= 0) return 0;
        data += n;
        len -= (size_t)n;
    }
    return 1;
}

static void page(int c, char kind, size_t pad, size_t len, unsigned wait) {
    char *head = malloc(pad + 512), *body = malloc(len + 1);
    memset(body, 'b', len + 1);
    size_t n = (size_t)sprintf(head, "HTTP/1.1 200 OK\r\nX-Pad: ");
    memset(head + n, 'p', pad);
    n += pad;
    n += (size_t)sprintf(head + n, "\r\n%s", kind == 'f' ? "Cache-Control: s-maxage=600\r\n" : "");
    if (kind == 'c')
        n += (size_t)sprintf(head + n, "Transfer-Encoding: chunked\r\n\r\n%zx\r\n", len);
    else
        n += (size_t)sprintf(head + n, "Content-Length: %zu\r\n\r\n", len);
    if (all(c, head, n) && all(c, body, len)) {
        usleep(wait * 1000);
        if (kind == 'c') all(c, "\r\n0\r\n\r\n", 7);
    }
    free(head);
    free(body);
}

static void *serve(void *arg) {
    int c = (int)(long)arg;
    char in[8192], text[4096], head[160];
    size_t got = 0;
    ssize_t r;
    while (got < sizeof in - 1 && (r = read(c, in + got, sizeof in - 1 - got)) > 0) {
        got += (size_t)r;
        in[got] = 0;
        char *end = strstr(in, "\r\n\r\n");
        if (end == NULL) continue;
        size_t pad, len;
        unsigned wait;
        char kind;
        if (sscanf(in, "GET /%c/%zu/%zu/%u ", &kind, &pad, &len, &wait) == 4 && pad < 8000 && len < 1 << 20) {
            page(c, kind, pad, len, wait);
        } else {
            ssize_t n = 0;
            int purge = strncmp(in, "GET /purge ", 11) == 0;
            int fd = open("/sys/wsos/cache", purge ? O_WRONLY : O_RDONLY);
            if (purge)
                n = write(fd, "all\n", 4) == 4 ? sprintf(text, "purged\n") : sprintf(text, "refused\n");
            else
                n = read(fd, text, sizeof text);
            close(fd);
            if (n < 0) n = 0;
            int h = sprintf(head, "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: %zd\r\n\r\n", n);
            if (!all(c, head, (size_t)h) || !all(c, text, (size_t)n)) break;
        }
        got = 0;
    }
    close(c);
    return NULL;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const char *port = getenv("PORT");
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(port ? port : "0"))};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 64) != 0) {
        perror("listen");
        return 1;
    }
    for (;;) {
        int c = accept(s, NULL, NULL);
        pthread_t t;
        if (c < 0) continue;
        if (pthread_create(&t, NULL, serve, (void *)(long)c) != 0)
            close(c);
        else
            pthread_detach(t);
    }
}
