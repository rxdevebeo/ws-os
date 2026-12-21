// Программа для проверки повтора входной точки (tools/test-gateway.sh):
// однопоточный HTTP/1.1 сервер, соединения — по одному. Пути:
//   /hold   ответ, затем соединение 2 с не читается и закрывается: запрос,
//           который входная точка успела отправить по нему, программа не
//           прочла ни байта (такой повторяют на новом соединении);
//   /drop   ответ, затем следующий запрос читается целиком и соединение
//           закрывается без ответа (неидемпотентный не повторяют);
//   /count  сколько запросов с телом прочитано: "posts N"
//   иначе   "<метод> <длина тела>"
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static int posts;

// Читает запрос целиком в buf (без лишних байт за ним — следующие запросы
// входная точка шлёт только после ответа). 0 — соединение закрыто.
static int read_request(int c, char *buf, int cap, char *method, char *path, int *body) {
    int n = 0, head = -1;
    while (head < 0) {
        int r = read(c, buf + n, cap - 1 - n);
        if (r <= 0) return 0;
        n += r;
        buf[n] = 0;
        char *end = strstr(buf, "\r\n\r\n");
        if (end) head = end - buf + 4;
    }
    sscanf(buf, "%15s %255s", method, path);
    *body = 0;
    for (char *p = buf; p < buf + head; p = strstr(p, "\r\n") + 2) {
        if (strncasecmp(p, "Content-Length:", 15) == 0) *body = atoi(p + 15);
    }
    while (n < head + *body) {
        int r = read(c, buf + n, cap - 1 - n);
        if (r <= 0) return 0;
        n += r;
    }
    if (*body > 0) posts++;
    return 1;
}

static void reply(int c, const char *text) {
    char out[256];
    int n = snprintf(out, sizeof out, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(text), text);
    if (write(c, out, n) < 0) perror("upclose: write");
}

static void serve(int c) {
    static char buf[65536];
    char method[16], path[256], text[64];
    int body;
    while (read_request(c, buf, sizeof buf, method, path, &body)) {
#ifdef HTTP_WORKER_TEST
        if (strcmp(path, "/worker-hang") == 0) {
            // Wait for cancellation without sending a response.
            char byte;
            while (read(c, &byte, 1) > 0) {}
            break;
        }
        if (strcmp(path, "/worker-deadline") == 0) {
            reply(c, strcasestr(buf, "\r\nX-WSOS-Deadline: ") ? "deadline\n" : "missing\n");
            continue;
        }
        if (strcmp(path, "/worker-trace") == 0) {
            const char *id = strstr(buf, "\r\nX-Request-ID: ");
            if (!id) break;
            snprintf(text, sizeof text, "%.32s\n", id + strlen("\r\nX-Request-ID: "));
            reply(c, text);
            continue;
        }
        // Release this single-threaded fixture before a dedicated WS channel.
        if (strcmp(path, "/before-ws") == 0) {
            static const char done[] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            if (write(c, done, sizeof done - 1) < 0) perror("before-ws");
            break;
        }
        // Fixed RFC 6455 example key and one small masked text frame.
        if (strcmp(path, "/worker-ws") == 0) {
            static const char upgrade[] =
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
            if (write(c, upgrade, sizeof upgrade - 1) != sizeof upgrade - 1) break;
            unsigned char frame[11];
            size_t n = 0;
            while (n < sizeof frame) {
                ssize_t r = read(c, frame + n, sizeof frame - n);
                if (r <= 0) break;
                n += r;
            }
            if (n == sizeof frame && frame[0] == 0x81 && frame[1] == 0x85) {
                unsigned char echo[7] = {0x81, 5};
                for (int i = 0; i < 5; ++i) echo[i + 2] = frame[6 + i] ^ frame[2 + i % 4];
                if (write(c, echo, sizeof echo) < 0) perror("echo");
            }
            break;
        }
#endif
        if (strcmp(path, "/hold") == 0) {
            reply(c, "hold\n");
            usleep(2000000);
            break;
        }
        if (strcmp(path, "/drop") == 0) {
            reply(c, "drop\n");
            read_request(c, buf, sizeof buf, method, path, &body);
            break;
        }
        if (strcmp(path, "/count") == 0)
            snprintf(text, sizeof text, "posts %d\n", posts);
        else
            snprintf(text, sizeof text, "%s %d\n", method, body);
        reply(c, text);
    }
    close(c);
}

int main(void) {
    const char *port = getenv("PORT");
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port ? atoi(port) : 3000)};
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) < 0 || listen(s, 16) < 0) {
        perror("upclose");
        return 1;
    }
    printf("upclose: listening\n");
    fflush(stdout);
    for (;;) {
        int c = accept(s, 0, 0);
        if (c >= 0) serve(c);
    }
}
