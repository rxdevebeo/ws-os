/* Мёртвые адреса своей сети у одной программы и новые адреса у другой
 * (tools/test-dead-neighbours.sh). Адрес, который ещё не отвечал, сначала
 * спрашивают по ARP, и мест для таких запросов ограниченное число.
 *
 *   dead-neighbours flood СЕКУНД   датаграммы на 80 адресов, которых нет
 *   dead-neighbours visit ПАУЗА    первое соединение с каждым из 12 живых */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEAD 80
#define LIVE 12

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static struct sockaddr_in at(int host, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    a.sin_addr.s_addr = htonl(0x0a000200u + (unsigned)host);
    return a;
}

static int flood(double seconds) {
    int fds[DEAD];
    unsigned long sent = 0;
    for (int i = 0; i < DEAD; i++)
        if ((fds[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)) < 0)
            return printf("FAIL socket: %s\n", strerror(errno)), 1;
    for (double end = now() + seconds; now() < end; usleep(2000))
        for (int i = 0; i < DEAD; i++) {
            struct sockaddr_in to = at(20 + i, 9);
            if (sendto(fds[i], "x", 1, 0, (struct sockaddr *)&to, sizeof to) == 1)
                sent++;
            else if (errno != EAGAIN && errno != ENOBUFS)
                return printf("FAIL sendto: %s\n", strerror(errno)), 1;
        }
    printf("sent %lu\n", sent);
    return sent < DEAD;
}

static int visit(int pause) {
    double worst = 0;
    sleep((unsigned)pause);
    for (int i = 0; i < LIVE; i++) {
        struct sockaddr_in to = at(201 + i, 7);
        double since = now();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to))
            return printf("FAIL connect %d: %s\n", i, strerror(errno)), 1;
        double took = now() - since;
        worst = took > worst ? took : worst;
        close(fd);
        usleep(150000);
    }
    printf("worst %.0f ms\n", worst * 1000);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc != 3)
        return 2;
    return strcmp(argv[1], "flood") ? visit(atoi(argv[2])) : flood(atof(argv[2]));
}
