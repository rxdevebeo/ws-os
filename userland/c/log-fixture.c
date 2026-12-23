/* Local HTTP fixture for the QEMU journal tests. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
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

static void serve(FILE *input) {
    char line[512], method[8], path[80];
    if (!fgets(line, sizeof(line), input) || sscanf(line, "%7s %79s", method, path) != 2)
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
