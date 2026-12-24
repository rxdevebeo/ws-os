// Sends as much as the peer asks for: tools/test-out-send.sh.
//   out-send ADDRESS PORT THREADS
// Every thread connects, reads how many 32-bit words to send, sends the words
// 0, 1, 2... in order by 16 KiB (they fill the send buffer to the byte), waits
// for the end of the stream and connects again. With the top bit set in the
// number the words go out in one write, as a large query does, and the program
// prints how much of it the first call took.
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in peer;

static int whole(int fd, void *data, size_t len, int out) {
    char *p = data;
    while (len) {
        ssize_t n = out ? send(fd, p, len, MSG_NOSIGNAL) : recv(fd, p, len, 0);
        if (n <= 0)
            return 0;
        p += n;
        len -= (size_t)n;
    }
    return 1;
}

static int at_once(int fd, uint32_t words) {
    size_t len = words * sizeof(uint32_t);
    uint32_t *all = malloc(len);
    if (!all)
        return 0;
    for (uint32_t i = 0; i < words; ++i)
        all[i] = i;
    ssize_t n = send(fd, all, len, MSG_NOSIGNAL);
    printf("one write: %zd of %zu\n", n, len);
    int ok = n > 0 && whole(fd, (char *)all + n, len - (size_t)n, 1);
    free(all);
    return ok;
}

static void *serve(void *arg) {
    enum { WORDS = 4 * 1024 };
    uint32_t *block = malloc(WORDS * sizeof *block), words, at;
    (void)arg;
    for (;;) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || connect(fd, (struct sockaddr *)&peer, sizeof peer) || !whole(fd, &words, 4, 0)) {
            close(fd);
            usleep(200000);
            continue;
        }
        if (words >> 31) {
            words &= 0x7fffffff;
            if (!at_once(fd, words))
                perror("send at once");
            at = words;
        } else {
            at = 0;
        }
        while (at < words) {
            uint32_t n = words - at < WORDS ? words - at : WORDS;
            for (uint32_t i = 0; i < n; ++i)
                block[i] = at + i;
            if (!whole(fd, block, n * sizeof *block, 1)) {
                perror("send");
                break;
            }
            at += n;
        }
        shutdown(fd, SHUT_WR);
        whole(fd, &words, 1, 0);
        close(fd);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4)
        return 2;
    setvbuf(stdout, 0, _IOLBF, 0);
    peer.sin_family = AF_INET;
    peer.sin_port = htons((uint16_t)atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &peer.sin_addr);
    pthread_t t;
    for (int i = 1; i < atoi(argv[3]); ++i)
        if (pthread_create(&t, 0, serve, 0))
            return 1;
    serve(0);
}
