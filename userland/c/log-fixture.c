/* Local HTTP fixture for the QEMU journal tests. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* N short lines at once, or one line of N bytes. */
static void print_many(unsigned count, int one) {
    if (one) {
        for (unsigned i = 0; i < count; ++i)
            putchar('a' + (int)(i % 26));
        putchar('\n');
    } else {
        for (unsigned i = 0; i < count; ++i)
            printf("flood %u GET /api/orders 200 12 ms\n", i);
    }
    fflush(stdout);
}

/* The log of the program itself: open from the first line on, as loggers do. */
static int own_log = -1;
static unsigned own_lines;

/* KIB of numbered lines of 64 bytes, one write each. */
static int append(int fd, unsigned kib, unsigned *number) {
    char text[80];
    for (unsigned i = 0; i < kib * 16; ++i) {
        snprintf(text, sizeof(text), "line %08u %49s\n", (*number)++, "x");
        if (write(fd, text, 64) != 64)
            return -1;
    }
    return 0;
}

static int make_file(const char *path, unsigned kib) {
    unsigned number = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    int result = append(fd, kib, &number);
    close(fd);
    return result;
}

static int files(const char *path) {
    unsigned kib;
    char name[32], full[64];
    if (sscanf(path, "/own?kib=%u", &kib) == 1) {
        if (own_log < 0)
            own_log = open("/data/log/app.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
        return append(own_log, kib, &own_lines);
    }
    if (sscanf(path, "/make?kib=%u&name=%31[a-z0-9./]", &kib, name) == 2) {
        snprintf(full, sizeof(full), "/data/%s", name);
        return make_file(full, kib);
    }
    return 0;
}

static void serve(FILE *input) {
    char line[1024], method[8], path[600];
    if (!fgets(line, sizeof(line), input) || sscanf(line, "%7s %599s", method, path) != 2)
        return;
    size_t length = 0;
    do {
        if (!fgets(line, sizeof(line), input))
            return;
        if (strncasecmp(line, "Content-Length:", 15) == 0)
            length = strtoul(line + 15, NULL, 10);
    } while (strcmp(line, "\r\n") != 0);

    char body[4096];
    if (length >= sizeof(body) || fread(body, 1, length, input) != length)
        return;
    if (strcmp(method, "POST") == 0) {
        int destination = strcmp(path, "/err") == 0 ? STDERR_FILENO : STDOUT_FILENO;
        body[length] = '\n';
        if (write(destination, body, length + 1) != (ssize_t)(length + 1))
            return;
    } else {
        unsigned first, count;
        if (files(path) != 0)
            return;
        if (sscanf(path, "/flood?n=%u", &count) == 1)
            print_many(count, 0);
        if (sscanf(path, "/long?n=%u", &count) == 1)
            print_many(count, 1);
        if (sscanf(path, "/spam?from=%u&n=%u", &first, &count) == 2 && count <= 12) {
            char padding[3001];
            memset(padding, 'x', sizeof(padding) - 1);
            padding[sizeof(padding) - 1] = '\0';
            for (unsigned i = 0; i < count; ++i) {
                int bytes = snprintf(body, sizeof(body), "spam %u %s\n", first + i, padding);
                if (bytes <= 0 || (size_t)bytes >= sizeof(body) ||
                        write(STDOUT_FILENO, body, (size_t)bytes) != bytes)
                    return;
            }
        }
    }
    static const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n";
    (void)send(fileno(input), response, sizeof(response) - 1, MSG_NOSIGNAL);
}

int main(void) {
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {
        .sin_family = AF_INET, .sin_port = htons(3000), .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    if (server < 0 || bind(server, (struct sockaddr *)&address, sizeof(address)) < 0 || listen(server, 8) < 0)
        return 1;
    mkdir("/data/log", 0755);
    mkdir("/data/keep", 0755);
    /* The path as the kernel sees it: the program itself has no such directory. */
    (void)!symlink("/data/.apps/app/keep", "/data/link");
    puts("log app listening");
    fflush(stdout);
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client >= 0) {
            FILE *input = fdopen(client, "r");
            if (input) {
                serve(input);
                fclose(input);
            } else {
                close(client);
            }
        }
    }
}
