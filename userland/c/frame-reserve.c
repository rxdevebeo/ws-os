#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <unistd.h>

enum { MIB = 1024 * 1024, RESERVE = 8 * MIB, VM_MEMORY = 128 * MIB };

static void require(int condition, const char *step) {
    if (!condition) {
        fprintf(stderr, "FAIL frame reserve: %s (errno %d)\n", step, errno);
        exit(1);
    }
}

static unsigned long free_bytes(void) {
    struct sysinfo info;
    require(sysinfo(&info) == 0 && info.mem_unit != 0, "read free memory");
    require(info.totalram <= VM_MEMORY / info.mem_unit, "expected a VM with at most 128 MiB");
    return info.freeram * info.mem_unit;
}

static char *map(size_t length) {
    char *pages = mmap(NULL, length, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(pages != MAP_FAILED, "map test pages");
    return pages;
}

static void health(void) {
    static const char request[] = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    static const char status[] = "HTTP/1.1 200";
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_port = htons(8080), .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    struct timeval timeout = {.tv_sec = 3};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    require(fd >= 0, "open health socket");
    require(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
            "set health timeout");
    require(connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0,
            "connect to the kernel HTTP listener");
    require(write(fd, request, sizeof(request) - 1) == (ssize_t)(sizeof(request) - 1),
            "send health request");
    char received[sizeof(status) - 1];
    size_t used = 0;
    while (used < sizeof(received)) {
        ssize_t n = read(fd, received + used, sizeof(received) - used);
        require(n > 0, "receive health status");
        used += (size_t)n;
    }
    require(memcmp(received, status, sizeof(received)) == 0 && close(fd) == 0, "HTTP health");
}

int main(void) {
    int zero = open("/dev/zero", O_RDONLY);
    require(zero >= 0, "open /dev/zero");
    long size = sysconf(_SC_PAGESIZE);
    require(size == 4096, "expected 4 KiB pages");
    size_t page = (size_t)size;
    health();
    unsigned long before = free_bytes();
    require(before > RESERVE + 4 * MIB && before <= VM_MEMORY, "enough initial free memory");

    // Allocate one user frame per read. The mapping never exceeds guest RAM.
    size_t length = before - before % page;
    char *pages = map(length);
    size_t allocated = 0;
    for (; allocated < length; allocated += page) {
        ssize_t n = read(zero, pages + allocated, 1);
        if (n == -1 && errno == EFAULT)
            break;
        require(n == 1, "read into the next page");
    }
    require(allocated >= 4 * MIB && allocated < length, "user allocation refused under pressure");
    unsigned long at_limit = free_bytes();
    health();
    require(munmap(pages, length) == 0, "unmap pressured region");
    printf("frame reserve: %lu bytes free at refusal\n", at_limit);
    require(at_limit >= RESERVE && at_limit <= RESERVE + 16 * page, "8 MiB remain for the kernel");
    require(free_bytes() >= before - MIB, "return user frames to the pool");

    pages = map(MIB);
    for (size_t offset = 0; offset < MIB; offset += page)
        require(read(zero, pages + offset, 1) == 1, "allocate again after reclaim");
    require(munmap(pages, MIB) == 0 && close(zero) == 0, "release the second mapping");
    puts("frame reserve: reclaimed frames and allocated again");
    return 0;
}
