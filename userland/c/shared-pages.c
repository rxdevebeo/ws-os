// Запись через MAP_SHARED в файлы тома (tools/test-shared-pages.sh). Первый
// запуск: файл с нулями зафиксирован, затем каждая страница отображения
// получает свой номер — одна фиксируется через msync, другая снимается
// munmap и фиксируется fsync. Второй, после сброса машины, сверяет номера.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

// Больше нескольких порций AddressSpace::harvest и не кратно им; отображение
// начинается не с начала файла.
enum { SIZE = 4096, SKIP = 5, PAGES = 333 };

static void require(int ok, const char *what) {
    if (!ok) {
        printf("shared-pages: FAIL %s (errno %d)\n", what, errno);
        exit(1);
    }
}

static void fill(const char *path, int unmap) {
    static char zero[SIZE];
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    require(fd >= 0, "create");
    for (int i = 0; i < SKIP + PAGES; i++)
        require(write(fd, zero, SIZE) == SIZE, "write zeros");
    require(fsync(fd) == 0, "fsync zeros");
    char *map = mmap(NULL, PAGES * SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, SKIP * SIZE);
    require(map != MAP_FAILED, "mmap");
    for (int i = 0; i < PAGES; i++)
        *(volatile uint64_t *)(map + i * SIZE) = i + 1;
    if (unmap) {
        require(munmap(map, PAGES * SIZE) == 0, "munmap");
        require(fsync(fd) == 0, "fsync");
    } else {
        require(msync(map, PAGES * SIZE, MS_SYNC) == 0, "msync");
    }
    close(fd);
}

static void verify(const char *path) {
    int fd = open(path, O_RDONLY);
    require(fd >= 0, "open after reset");
    for (int i = 0; i < SKIP + PAGES; i++) {
        uint64_t got = 0, want = i < SKIP ? 0 : i - SKIP + 1;
        require(pread(fd, &got, sizeof got, (off_t)i * SIZE) == sizeof got, "pread");
        if (got != want) {
            printf("shared-pages: FAIL %s page %d: %llu\n", path, i, (unsigned long long)got);
            exit(1);
        }
    }
    close(fd);
}

// mincore: страница, к которой обращались, — в памяти; за концом отображения —
// ENOMEM; негодный адрес ответа — EFAULT, а не падение.
static void in_memory(void) {
    enum { N = 300 };
    unsigned char seen[N];
    char *map = mmap(NULL, N * SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(map != MAP_FAILED, "mmap for mincore");
    map[0] = map[(N - 1) * SIZE] = 1;
    require(mincore(map, N * SIZE, seen) == 0, "mincore");
    require((seen[0] & 1) && (seen[N - 1] & 1), "mincore: touched pages");
    require(!(seen[N / 2] & 1), "mincore: untouched page");
    require(mincore(map + 1, SIZE, seen) == -1 && errno == EINVAL, "mincore: address");
    require(mincore(map, SIZE, (unsigned char *)8) == -1 && errno == EFAULT, "mincore: answer");
    require(munmap(map + (N - 1) * SIZE, SIZE) == 0, "munmap tail");
    require(mincore(map, N * SIZE, seen) == -1 && errno == ENOMEM, "mincore: hole");
    munmap(map, (N - 1) * SIZE);
}

int main(void) {
    in_memory();
    if (access("/data/done", F_OK) == 0) {
        verify("/data/msync");
        verify("/data/munmap");
        puts("shared-pages: verified");
        return 0;
    }
    fill("/data/msync", 0);
    fill("/data/munmap", 1);
    int fd = open("/data/done", O_WRONLY | O_CREAT, 0600);
    require(fd >= 0 && fsync(fd) == 0, "mark");
    puts("shared-pages: written");
    return 0;
}
