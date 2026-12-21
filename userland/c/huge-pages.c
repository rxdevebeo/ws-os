// Блоки по 2 МиБ в памяти программы (kernel/src/user/huge.rs). Программа
// заполняет память и правит её из двух потоков, пока ядро переносит её в
// блоки, а потом рвёт блоки всеми способами: munmap, mprotect, madvise,
// mremap. Ни одно слово не должно потеряться, а освобождённое — вернуться
// нулём. «huge-pages: settle» — просьба тесту подождать переносов (sleep).
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096ul
#define BLOCK (2ul << 20)
#define BLOCKS 12ul
#define CHECK(x) do { if (!(x)) { printf("huge-pages: FAIL %s:%d %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static uint64_t word(uint64_t i) { return i * 0x9E3779B97F4A7C15ul + 1; }
static uint64_t *mem;
static const uint64_t per_page = PAGE / 8;
static volatile int stop;

// Каждый поток ведёт свой счётчик в каждой странице: потерянная при переносе
// запись видна сразу.
static void *worker(void *arg) {
    uint64_t me = (uint64_t)arg, round = 0;
    while (!stop) {
        for (uint64_t p = 0; p < BLOCKS * 512; p++) {
            volatile uint64_t *at = &mem[p * per_page + 1 + me];
            CHECK(*at == round);
            *at = round + 1;
        }
        round++;
    }
    return (void *)round;
}

static void same(uint64_t *at, uint64_t from, uint64_t pages) {
    for (uint64_t p = 0; p < pages; p++)
        for (uint64_t i = 8; i < per_page; i += 7)
            CHECK(at[p * per_page + i] == word((from + p) * per_page + i));
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    char *raw = mmap(0, (BLOCKS + 1) * BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(raw != MAP_FAILED);
    mem = (uint64_t *)(((uintptr_t)raw + BLOCK - 1) & ~(BLOCK - 1));
    uint64_t pages = BLOCKS * 512;
    for (uint64_t p = 0; p < pages; p++)
        // Последний блок — с дырами: 20 страниц программа не трогала.
        if (p < pages - 512 || p % 512 < 492)
            for (uint64_t i = 8; i < per_page; i++) mem[p * per_page + i] = word(p * per_page + i);
    pthread_t t[2];
    for (uint64_t i = 0; i < 2; i++) CHECK(!pthread_create(&t[i], 0, worker, (void *)i));
    puts("huge-pages: settle");
    sleep(6);
    stop = 1;
    uint64_t rounds[2];
    for (int i = 0; i < 2; i++) CHECK(!pthread_join(t[i], (void **)&rounds[i]));
    for (uint64_t p = 0; p < pages; p++) {
        CHECK(mem[p * per_page + 1] == rounds[0]);
        CHECK(mem[p * per_page + 2] == rounds[1]);
    }
    same(mem, 0, pages - 512);
    same(mem + (pages - 512) * per_page, pages - 512, 492);
    for (uint64_t p = pages - 20; p < pages; p++) CHECK(mem[p * per_page + 100] == 0);

    char *b = (char *)mem;
    // Страница посреди блока уходит, соседи целы.
    CHECK(!munmap(b + 100 * PAGE, PAGE));
    same(mem, 0, 100);
    same(mem + 101 * per_page, 101, 411);
    // Права одной страницы.
    char *second = b + BLOCK;
    CHECK(!mprotect(second + 7 * PAGE, PAGE, PROT_READ));
    second[8 * PAGE] = 1;
    second[8 * PAGE] = 0;
    same((uint64_t *)second, 512, 8);
    // Отданные страницы — нули, остальные целы.
    char *third = b + 2 * BLOCK;
    CHECK(!madvise(third + 256 * PAGE, 256 * PAGE, MADV_DONTNEED));
    same((uint64_t *)third, 1024, 256);
    for (uint64_t i = 256 * per_page; i < 512 * per_page; i++) CHECK(((uint64_t *)third)[i] == 0);
    // Переезд целого блока и части соседнего.
    char *fourth = b + 3 * BLOCK;
    char *to = mmap(0, 3 * BLOCK, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(to != MAP_FAILED);
    char *moved = mremap(fourth, BLOCK + 10 * PAGE, 2 * BLOCK, MREMAP_MAYMOVE);
    CHECK(moved != MAP_FAILED);
    same((uint64_t *)moved, 3 * 512, 522);
    same(mem + (4 * 512 + 10) * per_page, 4 * 512 + 10, 502);
    // Целый блок — и заново нулями.
    char *sixth = b + 6 * BLOCK;
    CHECK(!munmap(sixth, BLOCK));
    CHECK(mmap(sixth, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == sixth);
    for (uint64_t i = 0; i < BLOCK / 8; i += 64) CHECK(((uint64_t *)sixth)[i] == 0);
    // Чтение и запись ядром через границу блоков.
    int pipes[2];
    CHECK(!pipe(pipes));
    char *edge = b + 8 * BLOCK - 1000;
    char copy[2000];
    CHECK(write(pipes[1], edge, 2000) == 2000 && read(pipes[0], copy, 2000) == 2000);
    CHECK(!memcmp(edge, copy, 2000));
    memset(copy, 0x5a, sizeof copy);
    CHECK(write(pipes[1], copy, 2000) == 2000 && read(pipes[0], edge, 2000) == 2000);
    CHECK(!memcmp(edge, copy, 2000));
    printf("huge-pages: ok rounds=%lu,%lu\n", rounds[0], rounds[1]);
    sleep(600);
}
