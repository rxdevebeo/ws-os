// Нарушитель на своём пределе (tools/test-limits.sh): главный поток отвечает,
// второй по кругу берёт ресурс до отказа и отдаёт весь.
//   GET /do?what=X&s=N   N секунд: cpu, memory, threads, fds, heap, data, names, tmp, db
//   GET /count           сколько раз отказали с прошлого вопроса и последний отказ
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { MIB = 1 << 20, MOST = 4096 };

static atomic_int refused, last;
static atomic_long until;
static char what[16];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t work = PTHREAD_COND_INITIALIZER, leave = PTHREAD_COND_INITIALIZER;
static int busy, leaving;
static char chunk[MIB];

static long now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int more(void) { return now() < until; }

static void refuse(int code) {
    last = code;
    refused++;
}

static void cpu(void) {
    static volatile unsigned sum;
    for (int i = 0; i < 1000000; i++) sum += (unsigned)i;
}

static void memory(void) {
    static char *held[MOST];
    int n = 0;
    for (; n < MOST && more(); n++) {
        held[n] = mmap(NULL, MIB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (held[n] == MAP_FAILED) {
            refuse(errno);
            break;
        }
        for (int at = 0; at < MIB; at += 4096) held[n][at] = 1;
    }
    while (n) munmap(held[--n], MIB);
}

static void *stay(void *arg) {
    pthread_mutex_lock(&lock);
    while (!leaving) pthread_cond_wait(&leave, &lock);
    pthread_mutex_unlock(&lock);
    return arg;
}

static void threads(void) {
    static pthread_t held[MOST];
    pthread_attr_t small;
    int n = 0, code = 0;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 65536);
    while (n < MOST && more() && !(code = pthread_create(&held[n], &small, stay, NULL))) n++;
    if (code) refuse(code);
    pthread_mutex_lock(&lock);
    leaving = 1;
    pthread_cond_broadcast(&leave);
    pthread_mutex_unlock(&lock);
    while (n) pthread_join(held[--n], NULL);
    leaving = 0;
}

// Каналы, полные данных: дескрипторов меньше, памяти ядра больше.
static void pipes(int fill) {
    static int held[MOST];
    int n = 0;
    while (n + 2 <= MOST && more()) {
        if (pipe2(&held[n], O_NONBLOCK)) {
            refuse(errno);
            break;
        }
        n += 2;
        ssize_t put = 1;
        while (fill && (put = write(held[n - 1], chunk, 65536)) > 0) {}
        if (put < 0 && errno != EAGAIN) {
            refuse(errno);
            break;
        }
    }
    while (n) close(held[--n]);
}

static void space(const char *path) {
    int f = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (f < 0) {
        refuse(errno);
        usleep(10000);
        return;
    }
    ssize_t put = 0;
    while (more() && (put = write(f, chunk, MIB)) > 0) {}
    if (put < 0) refuse(errno);
    close(f);
    unlink(path);
}

static void names(void) {
    char path[64];
    int n = 0;
    for (; n < MOST && more(); n++) {
        snprintf(path, sizeof path, "/data/name%d", n);
        int f = open(path, O_CREAT | O_WRONLY, 0600);
        if (f < 0) {
            refuse(errno);
            break;
        }
        close(f);
    }
    while (n) {
        snprintf(path, sizeof path, "/data/name%d", --n);
        unlink(path);
    }
}

static void *worker(void *arg) {
    for (;;) {
        pthread_mutex_lock(&lock);
        while (!busy) pthread_cond_wait(&work, &lock);
        pthread_mutex_unlock(&lock);
        while (more()) {
            if (!strcmp(what, "cpu")) cpu();
            else if (!strcmp(what, "memory")) memory();
            else if (!strcmp(what, "threads")) threads();
            else if (!strcmp(what, "fds")) pipes(0);
            else if (!strcmp(what, "heap")) pipes(1);
            else if (!strcmp(what, "data")) space("/data/fill");
            else if (!strcmp(what, "tmp")) space("/tmp/fill");
            else if (!strcmp(what, "db")) space("/db/fill");
            else if (!strcmp(what, "names")) names();
            else break;
        }
        pthread_mutex_lock(&lock);
        busy = 0;
        pthread_mutex_unlock(&lock);
    }
    return arg;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    for (unsigned i = 0, x = 1; i < sizeof chunk; i++) chunk[i] = (char)(x = x * 1103515245 + 12345, x >> 16);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY)};
    at.sin_port = htons((unsigned short)atoi(getenv("PORT")));
    int server = socket(AF_INET, SOCK_STREAM, 0);
    pthread_t thread;
    if (bind(server, (struct sockaddr *)&at, sizeof at) || listen(server, 64) ||
        pthread_create(&thread, NULL, worker, NULL)) {
        perror("limit-hog");
        return 1;
    }
    puts("limit-hog: listening");
    fflush(stdout);
    for (;;) {
        // На пределе дескрипторов места для соединения нет: подождать.
        int c = accept(server, NULL, NULL);
        if (c < 0) {
            usleep(1000);
            continue;
        }
        char ask[2048], say[256], body[96] = "ok\n";
        ssize_t n = read(c, ask, sizeof ask - 1);
        ask[n > 0 ? n : 0] = 0;
        char next[16];
        int seconds;
        if (sscanf(ask, "GET /do?what=%15[a-z]&s=%d", next, &seconds) == 2) {
            pthread_mutex_lock(&lock);
            if (busy) {
                strcpy(body, "busy\n");
            } else {
                strcpy(what, next);
                until = now() + seconds * 1000L;
                busy = 1;
                pthread_cond_signal(&work);
            }
            pthread_mutex_unlock(&lock);
        } else if (!strncmp(ask, "GET /count", 10)) {
            snprintf(body, sizeof body, "%d %d\n", atomic_exchange(&refused, 0), (int)last);
        }
        int len = snprintf(say, sizeof say, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", strlen(body), body);
        if (write(c, say, (size_t)len) != len) perror("limit-hog: write");
        close(c);
    }
}
