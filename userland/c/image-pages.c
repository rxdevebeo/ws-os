/* Общие страницы файлов выпуска (tools/test-image-pages.sh): три процесса с
 * memory_mib = 16 читают свою программу, в которой 24 МиБ данных, — это
 * возможно, только если страницы — кадры архива, а не копии. Запись видит
 * только тот, кто писал: ни файл, ни соседи не меняются. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096UL
#define WORDS (24UL * 1024 * 1024 / 8)

/* Слово i — i * GOLDEN; файл готовит сценарий. */
__asm__(".section .rodata\n.balign 4096\n.globl blob\nblob:\n.incbin \"" BLOB "\"\n.previous\n");
extern const uint64_t blob[WORDS];
#define GOLDEN 0x9E3779B97F4A7C15UL

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            printf("image-pages: FAIL line %d: %s (errno %d)\n", __LINE__, #cond, errno); \
            exit(1);                                                                 \
        }                                                                            \
    } while (0)

static int intact(const uint64_t *at) {
    for (unsigned long i = 0; i < WORDS; i++)
        if (at[i] != i * GOLDEN)
            return 0;
    return 1;
}

static void statm(long *all, long *shared) {
    FILE *f = fopen("/proc/self/statm", "r");
    long size;
    CHECK(f && fscanf(f, "%ld %ld %ld", &size, all, shared) == 3);
    fclose(f);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    setvbuf(stdout, NULL, _IOLBF, 0);
    int fd = open(argv[0], O_RDONLY);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0);
    CHECK(intact(blob));

    /* Файл целиком: те же кадры; за концом файла — нули, а не соседний файл. */
    size_t len = (size_t)st.st_size;
    size_t whole = (len + PAGE - 1) & ~(PAGE - 1);
    const unsigned char *map = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(map != MAP_FAILED);
    const uint64_t *twin = memmem(map, len, &blob[1], 64);
    CHECK(twin != NULL);
    twin -= 1;
    CHECK(intact(twin));
    size_t twin_at = (size_t)((const unsigned char *)twin - map);
    CHECK(len % PAGE != 0);
    for (size_t i = len; i < whole; i++)
        CHECK(map[i] == 0);
    long all, shared;
    statm(&all, &shared);
    CHECK(shared >= (long)(2 * WORDS * 8 / PAGE));
    CHECK(all - shared < 1024);

    /* Запись — в копию страницы. */
    uint64_t *mine = (uint64_t *)((uintptr_t)(twin + PAGE) & ~(PAGE - 1));
    unsigned long first = (unsigned long)(mine - twin);
    CHECK(read(fd, mine, 8) == -1 && errno == EFAULT);
    CHECK(mprotect(mine, 2 * PAGE, PROT_READ | PROT_WRITE) == 0);
    CHECK(mine[0] == first * GOLDEN);
    mine[0] = (uint64_t)getpid();
    CHECK(pread(fd, &mine[1], 8, 0) == 8);
    CHECK(mprotect(mine, 2 * PAGE, PROT_READ) == 0);
    CHECK(mine[0] == (uint64_t)getpid() && memcmp(&mine[1], "\177ELF", 4) == 0);
    CHECK(mine[PAGE / 8] == (first + PAGE / 8) * GOLDEN);
    CHECK(intact(blob));
    uint64_t word;
    CHECK(pread(fd, &word, 8, (const unsigned char *)mine - map) == 8 && word == first * GOLDEN);

    /* Запись сразу разрешена (всё 24 МиБ — больше бюджета). */
    unsigned char *rw = mmap(NULL, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(rw != MAP_FAILED);
    memset(rw, 0xee, 4 * PAGE);
    CHECK(memcmp(map, "\177ELF", 4) == 0 && pread(fd, &word, 8, 0) == 8 && memcmp(&word, "\177ELF", 4) == 0);
    CHECK(munmap(rw, 8 * PAGE) == 0);

    /* Отданная страница (MADV_DONTNEED) — снова из файла; переезд mremap. */
    CHECK(madvise(mine, PAGE, MADV_DONTNEED) == 0 && mine[0] == first * GOLDEN);
    /* Своё отображение: `map` уже разрезан mprotect, такое mremap не двигает. */
    map = mmap(NULL, whole, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(map != MAP_FAILED && intact((const uint64_t *)(const void *)(map + twin_at)));
    const unsigned char *grown = mremap((void *)(uintptr_t)map, whole, whole + PAGE, MREMAP_MAYMOVE);
    CHECK(grown != MAP_FAILED);
    CHECK(intact((const uint64_t *)(const void *)(grown + twin_at)));
    CHECK(munmap((void *)(uintptr_t)grown, whole + PAGE) == 0);

    /* Соседи всё это время пишут в свои копии. */
    for (int i = 0; i < 20; i++) {
        CHECK(intact(blob));
        usleep(100000);
    }
    statm(&all, &shared);
    printf("image-pages: ok %s: own %ld pages, shared %ld\n", argv[1], all - shared, shared);
    for (;;)
        pause();
}
