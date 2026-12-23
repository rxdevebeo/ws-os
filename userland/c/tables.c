/* Таблицы ядра у предела (tools/test-tables.sh): программа раздувает всё,
 * что растёт от её вызовов, — дескрипторы, созданные файлы, области памяти,
 * блокировки диапазонов — и затем гоняет операции, которые по этим таблицам
 * ищут. Ядро не должно держать ни одного лока (детектор взаимной блокировки
 * — 2 с) и ни одного круга исполнителя (сторож — 45 с) сколько-нибудь
 * близко к порогу: тест сверяет lock_hold_us_max и loop_us_max. Время
 * каждой фазы — для сведения (в QEMU без KVM всё в десятки раз медленнее). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096
#define ROUNDS 2000

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void phase(const char *what, int count, double t0) {
    printf("tables %s: %d, %.0f ms\n", what, count, (now() - t0) * 1000);
    fflush(stdout);
}

static void *idle(void *arg) {
    for (;;)
        sleep(60); /* pause() нет в ядре */
    return arg;
}

int main(void) {
    /* Пауза: тест обнуляет замер локов после загрузки (`locks reset`), чтобы
     * мерить только то, что растёт от программы и адресов. */
    printf("tables waiting\n");
    fflush(stdout);
    sleep(20);
    double t0 = now();
    /* Дескрипторы: до EMFILE. */
    int fds = 0;
    while (fds < 5000 && dup(1) >= 0)
        fds++;
    phase("fds", fds, t0);
    /* Половину — назад: дальше нужны дескрипторы для файлов. */
    for (int fd = 3 + fds / 2; fd < 3 + fds; fd++)
        close(fd);

    /* Созданные файлы: до ENOSPC (предел узлов на ядро), затем поиск. */
    t0 = now();
    mkdir("/tmp/t", 0700);
    /* Файл блокировок — до того, как узлы кончатся. */
    int lfd = open("/tmp/t/locks", O_CREAT | O_RDWR, 0600);
    char path[64];
    int files = 0;
    for (; files < 10000; files++) {
        snprintf(path, sizeof path, "/tmp/t/f%05d", files);
        int fd = open(path, O_CREAT | O_WRONLY, 0600);
        if (fd < 0)
            break;
        close(fd);
    }
    phase("files", files, t0);
    t0 = now();
    struct stat st;
    for (int i = 0; i < ROUNDS; i++) {
        snprintf(path, sizeof path, "/tmp/t/f%05d", (i * 7919) % (files ? files : 1));
        stat(path, &st);
        int fd = open(path, O_RDONLY);
        if (fd >= 0)
            close(fd);
    }
    stat("/tmp/t/missing", &st);
    phase("file lookups", ROUNDS, t0);

    /* Области памяти: чередование прав страниц режет одно отображение на
     * отдельные области — до ENOMEM (предел областей), затем операции в
     * середине. */
    t0 = now();
    size_t pages = 20000;
    char *base = mmap(NULL, pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int vmas = 0;
    if (base != MAP_FAILED) {
        for (size_t i = 0; i < pages; i += 2) {
            if (mprotect(base + i * PAGE, PAGE, PROT_READ) != 0)
                break;
            vmas += 2;
        }
    }
    if (vmas == 0)
        printf("tables vmas: errno %d\n", errno);
    phase("vmas", vmas, t0);
    t0 = now();
    if (base != MAP_FAILED && vmas > 4) {
        size_t mid = (size_t)vmas / 2;
        for (int i = 0; i < ROUNDS; i++) {
            size_t p = (mid + (size_t)(i % 64) * 2) % (size_t)vmas;
            mprotect(base + p * PAGE, PAGE, PROT_READ | PROT_WRITE);
            base[p * PAGE + 1] = (char)i; /* отказ страницы: поиск области */
            mprotect(base + p * PAGE, PAGE, PROT_READ);
        }
        munmap(base + mid * PAGE, PAGE);
        mmap(base + mid * PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    }
    phase("vma operations", ROUNDS, t0);

    /* Блокировки диапазонов одного файла: до ENOLCK, затем проверки. */
    t0 = now();
    int locks = 0;
    for (; lfd >= 0 && locks < 8192; locks++) {
        struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = (off_t)locks * 2, .l_len = 1};
        if (fcntl(lfd, F_SETLK, &fl) != 0)
            break;
    }
    if (lfd < 0 || locks == 0)
        printf("tables locks: FAIL %s\n", strerror(errno));
    phase("locks", locks, t0);
    t0 = now();
    for (int i = 0; lfd >= 0 && i < ROUNDS; i++) {
        struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = (off_t)locks * 2 + 1 + i, .l_len = 1};
        fcntl(lfd, F_GETLK, &fl);
        fl.l_type = F_WRLCK;
        fcntl(lfd, F_SETLK, &fl);
        fl.l_type = F_UNLCK;
        fcntl(lfd, F_SETLK, &fl);
    }
    phase("lock operations", ROUNDS, t0);

    /* Отказы, причину которых называет лог: память и потоки. */
    if (mmap(NULL, (size_t)1 << 40, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED)
        printf("tables memory: FAIL 1 TiB mapped\n");
    if (base != MAP_FAILED)
        munmap(base, pages * PAGE); /* стекам нужны области */
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 65536);
    int threads = 0;
    pthread_t id;
    while (threads < 5000 && pthread_create(&id, &attr, idle, NULL) == 0)
        threads++;
    printf("tables threads: %d\n", threads);

    /* Всё сразу при выходе: ядро снимает таблицы процесса. */
    printf("tables done\n");
    fflush(stdout);
    return 0;
}
