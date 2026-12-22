/* Программа с конфигом для tools/test-configs.sh.
 *   config-app serve ИМЯ ФАЙЛ [ПОРТ]  печатает и отдаёт по HTTP первую строку
 *       файла; «crash» в нём — выход с кодом 3; ПОРТ — вместо $PORT
 *   config-app check ФАЙЛ  проверка: «bad» — код 1, «warn» — [ERROR] в длинном
 *       выводе и код 0; /data и /tmp должны быть пусты и доступны на запись,
 *       а сеть — закрыта */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int empty(const char *dir) {
    DIR *d = opendir(dir);
    int n = 0;
    if (d == NULL) return 0;
    for (struct dirent *e; (e = readdir(d)) != NULL;) n += e->d_name[0] != '.';
    closedir(d);
    return n == 0;
}

static int check(const char *text) {
    if (!empty("/data") || !empty("/tmp")) {
        fprintf(stderr, "the check sees files of the program\n");
        return 4;
    }
    int f = open("/data/probe", O_CREAT | O_WRONLY, 0600);
    if (f < 0) return 5;
    close(f);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    a.sin_addr.s_addr = htonl(0x0a000202); /* 10.0.2.2, разрешён программе */
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a) == 0 || errno != EACCES) {
        fprintf(stderr, "the check reaches the network: %s\n", strerror(errno));
        return 6;
    }
    close(s);
    if (strstr(text, "bad") != NULL) {
        fprintf(stderr, "unknown directive: %s\n", text);
        return 1;
    }
    for (int i = 0; i < 3000; i++) printf("setting-%d = 0\n", i);
    if (strstr(text, "warn") != NULL) printf("[ERROR] value out of range\n");
    for (int i = 0; i < 100; i++) printf("tail-%d\n", i);
    return 0;
}

int main(int argc, char **argv) {
    int checking = argc == 3 && strcmp(argv[1], "check") == 0;
    if (!checking && argc < 4) return 2;
    const char *path = argv[checking ? 2 : 3];
    char text[128] = "";
    FILE *f = fopen(path, "r");
    if (f == NULL || fgets(text, sizeof text, f) == NULL) return 2;
    fclose(f);
    text[strcspn(text, "\n")] = 0;
    if (checking) return check(text);

    int w = open(path, O_WRONLY | O_TRUNC);
    printf("%s: config \"%s\", write: %s\n", argv[2], text, w < 0 ? strerror(errno) : "allowed");
    fflush(stdout);
    f = fopen("/data/own", "w");
    if (f != NULL) fclose(f);
    if (strstr(text, "crash") != NULL) return 3;

    const char *port = argc > 4 ? argv[4] : getenv("PORT");
    if (port == NULL) return 2;
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(port))};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 64) != 0) {
        perror("listen");
        return 1;
    }
    char answer[256];
    int n = snprintf(answer, sizeof answer,
                     "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     strlen(text), text);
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
