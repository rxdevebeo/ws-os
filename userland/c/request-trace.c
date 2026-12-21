/* Disposable HTTP fixture for the gateway trace and load checks. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static void field(const char *head, const char *name, char *out, size_t size)
{
    size_t len = strlen(name);
    for (const char *line = strstr(head, "\r\n"); line && line[2] != '\r'; line = strstr(line, "\r\n")) {
        line += 2;
        const char *end = strstr(line, "\r\n");
        if (!end)
            break;
        if (end - line > (ptrdiff_t)len && strncasecmp(line, name, len) == 0 && line[len] == ':') {
            const char *value = line + len + 1;
            while (value < end && (*value == ' ' || *value == '\t'))
                ++value;
            if ((size_t)(end - value) < size) {
                memcpy(out, value, end - value);
                out[end - value] = '\0';
            }
            break;
        }
    }
}

static void serve(int fd)
{
    char head[2048] = {0};
    size_t used = 0;
    while (!strstr(head, "\r\n\r\n") && used < sizeof(head) - 1) {
        ssize_t n = read(fd, head + used, sizeof(head) - used - 1);
        if (n <= 0)
            return;
        used += n;
    }
    char path[80];
    if (sscanf(head, "GET %79s", path) != 1)
        return;
    const char *status = "200 OK", *cache = "no-store", *body = "ok\n";
    char echo[224];
    if (strcmp(path, "/cache") == 0) {
        cache = "public, max-age=120";
        body = "cached body\n";
    } else if (strcmp(path, "/echo") == 0) {
        char id[40] = "", parent[64] = "", state[48] = "";
        field(head, "x-request-id", id, sizeof(id));
        field(head, "traceparent", parent, sizeof(parent));
        field(head, "tracestate", state, sizeof(state));
        snprintf(echo, sizeof(echo), "rid=%s\nparent=%s\nstate=%s\n", id, parent, state);
        body = echo;
    } else if (strcmp(path, "/slow") == 0) {
        usleep(15000);
    } else if (strcmp(path, "/fail") == 0) {
        status = "503 Service Unavailable";
        body = "fixture unavailable\n";
    } else if (strcmp(path, "/canary") == 0) {
        char id[40] = "", value[32];
        field(head, "x-request-id", id, sizeof(id));
        if (strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32) {
            dprintf(STDOUT_FILENO, "app request %s begin\n", id);
            int secret = open("/run/secrets/incident_canary", O_RDONLY);
            ssize_t count = secret < 0 ? -1 : read(secret, value, sizeof(value));
            if (secret >= 0)
                close(secret);
            dprintf(STDOUT_FILENO, "app request %s end\n", id);
            if (count == sizeof(value))
                body = "canary checked\n";
            else
                status = "503 Service Unavailable";
        } else {
            status = "400 Bad Request";
        }
    } else if (strcmp(path, "/drop") == 0) {
        return;
    }
    char response[512];
    int len = snprintf(response, sizeof(response),
        "HTTP/1.1 %s\r\nConnection: close\r\nContent-Type: text/plain\r\n"
        "X-Request-ID: app-first\r\nx-request-id: app-second\r\n"
        "Cache-Control: %s\r\nContent-Length: %zu\r\n\r\n%s",
        status, cache, strlen(body), body);
    if (len > 0 && (size_t)len < sizeof(response)) {
        for (int off = 0; off < len;) {
            ssize_t n = send(fd, response + off, len - off, MSG_NOSIGNAL);
            if (n <= 0)
                break;
            off += n;
        }
    }
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "check-isolation") == 0) {
        int secret = open("/run/secrets/incident_canary", O_RDONLY);
        if (secret >= 0) {
            close(secret);
            return 2;
        }
        if (errno != ENOENT)
            return 3;
        puts("vault isolation checked");
        return 0;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_port = htons(3000), .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}
    };
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 32) < 0)
        return 1;
    for (;;) {
        int client = accept(fd, NULL, NULL);
        if (client >= 0) {
            serve(client);
            close(client);
        }
    }
}
