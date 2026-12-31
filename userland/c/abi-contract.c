#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <linux/close_range.h>
#include <sched.h>
#include <setjmp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void require(int condition, const char *step) {
    if (!condition) {
        fprintf(stderr, "FAIL ABI %s (errno %d)\n", step, errno);
        exit(1);
    }
}

extern void _start(void);

static void dynamic_elf(void) {
    const ElfW(Ehdr) *loader = (const ElfW(Ehdr) *)getauxval(AT_BASE);
    const ElfW(Phdr) *headers = (const ElfW(Phdr) *)getauxval(AT_PHDR);
    unsigned long count = getauxval(AT_PHNUM);
    require(loader != NULL && memcmp(loader->e_ident, ELFMAG, SELFMAG) == 0 &&
                loader->e_type == ET_DYN,
            "AT_BASE points to the ELF interpreter");
    require(headers != NULL && count != 0 && getauxval(AT_PHENT) == sizeof(*headers),
            "AT_PHDR describes the main program");
    require(getauxval(AT_ENTRY) == (uintptr_t)_start, "AT_ENTRY points to program startup");
    for (unsigned long i = 0; i < count; ++i) {
        if (headers[i].p_type == PT_INTERP) {
            puts("ABI ELF interpreter and auxiliary vector ok");
            return;
        }
    }
    require(0, "main program has a PT_INTERP header");
}

static void memory(void) {
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    char *page = mmap(NULL, size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(page != MAP_FAILED && page[0] == 0, "mmap zero page");
    page[0] = 'x';
    require(mprotect(page, size, PROT_READ) == 0 && page[0] == 'x', "mprotect read");
    require(mprotect(page, size, PROT_READ | PROT_WRITE) == 0, "mprotect write");
    page[0] = 'y';
    require(munmap(page, size) == 0, "munmap");
    puts("ABI mmap and mprotect ok");
}

static int map_lines(void) {
    FILE *maps = fopen("/proc/self/maps", "r");
    require(maps != NULL, "open /proc/self/maps");
    int lines = 0;
    for (int c; (c = fgetc(maps)) != EOF;)
        lines += c == '\n';
    fclose(maps);
    return lines;
}

static void mapping_rules(const char *self) {
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    for (int i = 0; i < 3; ++i) {
        // The second hint is above 2 GiB and cannot be used.
        void *hint = i == 1 ? (void *)0x500000000000 : NULL;
        char *low = mmap(hint, 4 * size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
        require(low != MAP_FAILED && (uintptr_t)low + 4 * size <= 1ul << 31, "MAP_32BIT is below 2 GiB");
        low[0] = 'x';
    }
    puts("ABI MAP_32BIT ok");

    int fd = open(self, O_RDONLY);
    require(fd >= 0, "open the program file");
    char *shared = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    char *own = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    require(shared != MAP_FAILED && own != MAP_FAILED && shared[1] == 'E', "map the program file");
    errno = 0;
    require(mprotect(shared, size, PROT_READ | PROT_WRITE) == -1 && errno == EACCES,
            "a shared mapping of a read-only file stays read-only");
    require(mprotect(own, size, PROT_READ | PROT_WRITE) == 0, "a private one becomes writable");
    own[1] = 'x';
    require(shared[1] == 'E', "a private write stays private");
    errno = 0;
    require(madvise(shared, size, MADV_FREE) == -1 && errno == EINVAL, "MADV_FREE of a shared file");
    errno = 0;
    require(madvise(own, size, MADV_FREE) == -1 && errno == EINVAL && own[1] == 'x',
            "MADV_FREE of a private file");
    close(fd);
    puts("ABI shared mapping of a read-only file ok");

    // Neighbours with equal rights are one mapping.
    (void)map_lines(); // the buffers of stdio are allocated
    char *area = mmap(NULL, 64 * size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(area != MAP_FAILED, "mmap area to split");
    int before = map_lines();
    for (int i = 1; i < 63; i += 2)
        require(mprotect(area + i * size, size, PROT_READ) == 0, "split");
    require(map_lines() >= before + 60, "rights split the mapping");
    for (int i = 1; i < 63; i += 2)
        require(mprotect(area + i * size, size, PROT_READ | PROT_WRITE) == 0, "join");
    require(map_lines() <= before, "equal rights join the mapping");
    for (int i = 0; i < 64; ++i)
        require(sbrk((intptr_t)size) != (void *)-1, "sbrk");
    require(map_lines() <= before + 1, "a growing heap is one mapping");
    munmap(area, 64 * size);
    puts("ABI neighbouring mappings join");
}

static volatile char *touch_pages(size_t length) {
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    volatile char *pages = mmap(NULL, length, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(pages != MAP_FAILED, "map memory budget fixture");
    for (size_t offset = 0; offset < length; offset += page_size) {
        require(pages[offset] == 0, "reclaimed pages are zeroed");
        pages[offset] = 'x';
    }
    return pages;
}

static void on_segv(int sig) {
    (void)sig;
    static const char caught[] = "memory budget: FAIL, the program caught a signal\n";
    if (write(1, caught, sizeof caught - 1) > 0)
        _exit(1);
    _exit(1);
}

static void *sleep_long(void *arg) {
    pause();
    return arg;
}

/* Refusals WS-OS has and Linux does not: the kernel says no instead of doing
   something else. */
static void refusals(void) {
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    int parent = 77;
    char *stack = malloc(65536);
    require(stack != NULL, "stack");
    errno = 0;
    require(syscall(SYS_clone, flags | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID, stack + 65536, &parent, (int *)16,
                    0) == -1 &&
                errno == EFAULT && parent == 77,
            "clone with a bad address starts no thread and writes nothing");
    errno = 0;
    require(syscall(SYS_clone, flags & ~CLONE_FILES, stack + 65536, NULL, NULL, 0) == -1 && errno == EINVAL,
            "a thread with files of its own is refused");
    free(stack);
    require(syscall(SYS_close_range, 900, 901, CLOSE_RANGE_UNSHARE) == 0, "CLOSE_RANGE_UNSHARE of the only thread");
    pthread_t thread;
    require(pthread_create(&thread, NULL, sleep_long, NULL) == 0, "second thread");
    errno = 0;
    require(syscall(SYS_close_range, 900, 901, CLOSE_RANGE_UNSHARE) == -1 && errno == EINVAL,
            "CLOSE_RANGE_UNSHARE with other threads is refused");
    puts("memory budget: clone and close_range refuse what they cannot do");
}

static void memory_budget(void) {
    const size_t mib = 1024 * 1024;
    refusals();
    for (int round = 0; round < 3; ++round) {
        volatile char *pages = touch_pages(10 * mib);
        require(munmap((void *)pages, 10 * mib) == 0, "release fixture memory");
    }
    puts("memory budget: reused 10 MiB in three rounds");
    // An allocator that keeps its mappings and gives pages back this way.
    void *kept[3];
    for (int round = 0; round < 3; ++round) {
        kept[round] = (void *)touch_pages(10 * mib);
        require(madvise(kept[round], 10 * mib, MADV_FREE) == 0, "MADV_FREE");
    }
    for (int round = 0; round < 3; ++round)
        require(munmap(kept[round], 10 * mib) == 0, "release kept memory");
    puts("memory budget: MADV_FREE gives pages back");
    // The WS-OS manifest limits the process to 16 MiB of resident pages: a
    // writable mapping or heap larger than that fails up front.
    errno = 0;
    void *big = mmap(NULL, 18 * mib, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(big == MAP_FAILED && errno == ENOMEM, "mmap over the budget is ENOMEM");
    errno = 0;
    require(sbrk(18 * mib) == (void *)-1 && errno == ENOMEM, "brk over the budget is ENOMEM");
    big = mmap(NULL, 18 * mib, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    require(big != MAP_FAILED && munmap(big, 18 * mib) == 0, "MAP_NORESERVE reservation is not charged");
    big = mmap(NULL, 18 * mib, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(big != MAP_FAILED && munmap(big, 18 * mib) == 0, "PROT_NONE reservation is not charged");
    puts("memory budget: mmap and brk over the budget are ENOMEM");
    fflush(stdout);
    // Each mapping fits; touching both does not. The program cannot catch it.
    signal(SIGSEGV, on_segv);
    signal(SIGBUS, on_segv);
    (void)touch_pages(10 * mib);
    (void)touch_pages(10 * mib);
    require(0, "memory budget was not enforced");
}

/* Демона рядом нет: сокет создаётся, а connect отвечает, как в Linux. */
static void local_sockets(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int kinds[] = {SOCK_STREAM, SOCK_DGRAM};
    for (int i = 0; i < 2; i++) {
        int s = socket(AF_UNIX, kinds[i] | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        require(s >= 0, "socket(AF_UNIX)");
        strcpy(a.sun_path, "/tmp/no-daemon.sock");
        require(connect(s, (void *)&a, sizeof a) == -1 && errno == ENOENT, "connect: no such socket");
        strcpy(a.sun_path, "/tmp/not-a-socket");
        int f = open(a.sun_path, O_CREAT | O_WRONLY, 0600);
        require(f >= 0 && close(f) == 0, "plain file");
        require(connect(s, (void *)&a, sizeof a) == -1 && errno == ECONNREFUSED, "connect to a plain file");
        memcpy(a.sun_path, "\0name", 5);
        require(connect(s, (void *)&a, 2 + 5) == -1 && errno == ECONNREFUSED, "connect to an abstract name");
        require(connect(s, (void *)&a, 2) == -1 && errno == EINVAL, "connect without a name");
        require(write(s, "x", 1) == -1 && errno == ENOTCONN, "write without a peer");
        require(close(s) == 0, "close");
    }
    require(unlink("/tmp/not-a-socket") == 0, "unlink");
    require(socket(AF_UNIX, SOCK_RAW + 7, 0) == -1 && errno == ESOCKTNOSUPPORT, "unknown kind");
}

static void socket_options(void) {
    int one = 1;
    int tcp = socket(AF_INET, SOCK_STREAM, 0), udp = socket(AF_INET, SOCK_DGRAM, 0);
    int six = socket(AF_INET6, SOCK_STREAM, 0);
    int pair[2];
    require(tcp >= 0 && udp >= 0 && six >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "sockets");
#define OPT(fd, level, name, want)                                                                  \
    do {                                                                                           \
        errno = 0;                                                                                 \
        int r = setsockopt(fd, level, name, &one, sizeof one);                                     \
        printf("ABI setsockopt %s %s %s: %s\n", #fd, #level, #name, r == 0 ? "ok" : strerror(errno));         \
        require((want) == 0 ? r == 0 : r == -1 && errno == (want), #fd " " #name);                 \
    } while (0)
    OPT(tcp, SOL_SOCKET, SO_REUSEADDR, 0);
    OPT(tcp, SOL_SOCKET, SO_REUSEPORT, 0);
    OPT(tcp, IPPROTO_TCP, TCP_NODELAY, 0);
    OPT(six, IPPROTO_IPV6, IPV6_V6ONLY, 0);
    OPT(tcp, SOL_SOCKET, 9999, ENOPROTOOPT);
    OPT(tcp, IPPROTO_TCP, 9999, ENOPROTOOPT);
    OPT(tcp, 999, 1, ENOPROTOOPT);
    OPT(tcp, IPPROTO_IPV6, IPV6_V6ONLY, ENOPROTOOPT);
    OPT(udp, IPPROTO_TCP, TCP_NODELAY, ENOPROTOOPT);
    OPT(pair[0], IPPROTO_TCP, TCP_NODELAY, EOPNOTSUPP);
    OPT(pair[0], SOL_SOCKET, SO_PASSCRED, 0);
#undef OPT
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in any = {.sin_family = AF_INET};
    require(server >= 0 && bind(server, (void *)&any, sizeof any) == 0 && listen(server, 1) == 0, "listen");
    /* An option the kernel does not know is an error, not a zero. */
#define GET(fd, level, name)                                                                        \
    do {                                                                                           \
        int got = -1;                                                                              \
        socklen_t len = sizeof got;                                                                \
        errno = 0;                                                                                 \
        int r = getsockopt(fd, level, name, &got, &len);                                           \
        if (r == 0)                                                                                \
            printf("ABI getsockopt %s %s %s: %d, %u bytes\n", #fd, #level, #name, got, len);       \
        else                                                                                       \
            printf("ABI getsockopt %s %s %s: %s\n", #fd, #level, #name, strerror(errno));          \
    } while (0)
    GET(tcp, SOL_SOCKET, SO_ACCEPTCONN);
    GET(server, SOL_SOCKET, SO_ACCEPTCONN);
    GET(tcp, SOL_SOCKET, SO_PROTOCOL);
    GET(udp, SOL_SOCKET, SO_PROTOCOL);
    GET(pair[0], SOL_SOCKET, SO_PROTOCOL);
    GET(tcp, SOL_SOCKET, SO_DOMAIN);
    GET(six, SOL_SOCKET, SO_DOMAIN);
    GET(pair[0], SOL_SOCKET, SO_DOMAIN);
    GET(tcp, SOL_SOCKET, SO_TYPE);
    GET(tcp, SOL_SOCKET, 9999);
    GET(tcp, IPPROTO_IP, 9999);
    GET(tcp, IPPROTO_TCP, 9999);
    GET(tcp, 999, 1);
    GET(udp, IPPROTO_TCP, TCP_NODELAY);
    GET(tcp, IPPROTO_IPV6, IPV6_V6ONLY);
    GET(six, 999, 1);
    GET(pair[0], IPPROTO_TCP, TCP_NODELAY);
#undef GET
    struct ucred peer = {-1, 5, 5};
    socklen_t size = sizeof peer;
    require(getsockopt(pair[0], SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && size == sizeof peer &&
                peer.pid == getpid() && peer.uid == getuid() && peer.gid == getgid(),
            "credentials of a socket pair");
    require(getsockopt(tcp, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.pid == 0 &&
                peer.uid == (uid_t)-1 && peer.gid == (gid_t)-1,
            "no credentials over TCP");
    unsigned char byte = 9;
    size = 1;
    require(getsockopt(tcp, SOL_SOCKET, SO_TYPE, &byte, &size) == 0 && size == 1 && byte == SOCK_STREAM,
            "a short buffer gets what fits");
    close(server);
    close(tcp);
    close(udp);
    close(six);
    close(pair[0]);
    close(pair[1]);
}

static void v6only(void) {
    int one = 1, got = -1;
    socklen_t len = sizeof got;
    struct timeval soon = {.tv_usec = 300000};
    struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_ANY_INIT};
    struct sockaddr_in four = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    char byte = 0;
    for (int only = 0; only <= 1; ++only) {
        int server = socket(AF_INET6, SOCK_DGRAM, 0), client = socket(AF_INET, SOCK_DGRAM, 0);
        require(server >= 0 && client >= 0, "UDP sockets");
        require(setsockopt(server, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only) == 0, "set IPV6_V6ONLY");
        require(getsockopt(server, IPPROTO_IPV6, IPV6_V6ONLY, &got, &len) == 0 && got == only,
                "get IPV6_V6ONLY");
        six.sin6_port = 0;
        require(bind(server, (struct sockaddr *)&six, sizeof six) == 0, "bind ::");
        errno = 0;
        require(setsockopt(server, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) == -1 && errno == EINVAL,
                "IPV6_V6ONLY after bind");
        struct sockaddr_in6 bound;
        len = sizeof bound;
        require(getsockname(server, (struct sockaddr *)&bound, &len) == 0, "getsockname");
        len = sizeof got;
        require(setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &soon, sizeof soon) == 0, "SO_RCVTIMEO");
        four.sin_port = bound.sin6_port;
        (void)sendto(client, "4", 1, 0, (struct sockaddr *)&four, sizeof four);
        ssize_t n = recv(server, &byte, 1, 0);
        require(only ? n == -1 && errno == EAGAIN : n == 1 && byte == '4', "IPv4 datagram to ::");

        struct sockaddr_in6 mapped = {.sin6_family = AF_INET6, .sin6_port = htons(9)};
        mapped.sin6_addr.s6_addr[10] = mapped.sin6_addr.s6_addr[11] = 0xff;
        mapped.sin6_addr.s6_addr[12] = 127;
        mapped.sin6_addr.s6_addr[15] = 1;
        errno = 0;
        int r = connect(server, (struct sockaddr *)&mapped, sizeof mapped);
        require(only ? r == -1 && errno == ENETUNREACH : r == 0, "connect to a mapped IPv4 address");
        close(server);
        close(client);
    }
    puts("ABI IPV6_V6ONLY hides IPv4");
}

// Внешний epoll следит за внутренним по фронту: событие в любом файле
// внутреннего — фронт, даже если внутренний уже был готов.
static void epoll_nested_edge(void) {
    int inner = epoll_create1(0), outer = epoll_create1(0);
    int first = eventfd(0, EFD_NONBLOCK), second = eventfd(0, EFD_NONBLOCK);
    struct epoll_event in = {.events = EPOLLIN}, edge = {.events = EPOLLIN | EPOLLET}, observed;
    uint64_t one = 1;
    require(inner >= 0 && outer >= 0 && first >= 0 && second >= 0, "nested epoll files");
    require(epoll_ctl(inner, EPOLL_CTL_ADD, first, &in) == 0 && epoll_ctl(inner, EPOLL_CTL_ADD, second, &in) == 0 &&
                epoll_ctl(outer, EPOLL_CTL_ADD, inner, &edge) == 0, "nested epoll add");
    require(epoll_wait(outer, &observed, 1, 0) == 0, "nested epoll empty");
    require(write(first, &one, 8) == 8 && epoll_wait(outer, &observed, 1, 0) == 1, "nested epoll first edge");
    require(epoll_wait(outer, &observed, 1, 0) == 0, "nested epoll reports an edge once");
    require(write(second, &one, 8) == 8 && epoll_wait(outer, &observed, 1, 0) == 1,
            "nested epoll edge while it is ready");
    require(epoll_wait(outer, &observed, 1, 0) == 0, "nested epoll second edge once");
    // Вычитан и снова готов до следующего внешнего ожидания.
    require(read(first, &one, 8) == 8 && read(second, &one, 8) == 8 && epoll_wait(inner, &observed, 1, 0) == 0,
            "nested epoll drained");
    one = 1;
    require(write(first, &one, 8) == 8 && epoll_wait(outer, &observed, 1, 1000) == 1,
            "nested epoll edge after a drain nobody saw");
    close(first);
    close(second);
    close(inner);
    close(outer);
}

static void epoll_oneshot(void) {
    int pipes[2];
    require(pipe2(pipes, O_NONBLOCK | O_CLOEXEC) == 0, "pipe2");
    int fd = epoll_create1(EPOLL_CLOEXEC);
    require(fd >= 0, "epoll_create1");
    struct epoll_event event = {.events = EPOLLIN | EPOLLONESHOT, .data.u64 = 123};
    struct epoll_event observed;
    require(epoll_ctl(fd, EPOLL_CTL_ADD, pipes[0], &event) == 0, "epoll add");
    require(epoll_wait(fd, &observed, 1, 0) == 0, "epoll empty");
    require(write(pipes[1], "ok", 2) == 2, "pipe write");
    require(epoll_wait(fd, &observed, 1, 0) == 1 && observed.events == EPOLLIN &&
                observed.data.u64 == 123, "epoll first delivery");
    require(epoll_wait(fd, &observed, 1, 0) == 0, "epoll disabled until MOD");
    require(epoll_ctl(fd, EPOLL_CTL_MOD, pipes[0], &event) == 0, "epoll rearm");
    require(epoll_wait(fd, &observed, 1, 0) == 1 && observed.data.u64 == 123,
            "epoll delivery after MOD");
    close(fd);
    close(pipes[0]);
    close(pipes[1]);
    puts("ABI EPOLLONESHOT ok");
}

/* Two different empty files of the image lock independently, two opens of
   one conflict: their data pointer is the same dangling 0x1, so it cannot be
   the lock key (third-pass audit, L3). `root` is argv[0] without
   /bin/abi-contract: the image root here and on the host. */
static void image_locks(const char *root) {
    char a_path[600], b_path[600];
    snprintf(a_path, sizeof a_path, "%s/etc/abi-empty-a", root);
    snprintf(b_path, sizeof b_path, "%s/etc/abi-empty-b", root);
    int a = open(a_path, O_RDONLY);
    int b = open(b_path, O_RDONLY);
    int again = open(a_path, O_RDONLY);
    require(a >= 0 && b >= 0 && again >= 0, "open empty image files");
    require(flock(a, LOCK_EX | LOCK_NB) == 0, "flock empty file a");
    require(flock(b, LOCK_EX | LOCK_NB) == 0, "flock another empty file");
    require(flock(again, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK,
            "flock same empty file conflicts");
    close(a);
    close(b);
    close(again);
    puts("ABI flock image files ok");
}

/* A blocked flock or F_OFD_SETLKW ends when the lock is released, and the
   waiter owns the lock then. */
static int wait_kind;
static void *wait_for_lock(void *arg) {
    int fd = *(int *)arg;
    struct flock whole = {.l_type = F_WRLCK};
    int r = wait_kind ? fcntl(fd, F_OFD_SETLKW, &whole) : flock(fd, LOCK_EX);
    return (void *)(long)(r == 0 ? 0 : errno);
}

static void blocked_locks(int a, int b) {
    for (wait_kind = 0; wait_kind < 2; wait_kind++) {
        struct flock whole = {.l_type = F_WRLCK};
        struct flock none = {.l_type = F_UNLCK};
        require((wait_kind ? fcntl(a, F_OFD_SETLK, &whole) : flock(a, LOCK_EX | LOCK_NB)) == 0,
                "take the lock");
        pthread_t thread;
        void *error = NULL;
        require(pthread_create(&thread, NULL, wait_for_lock, &b) == 0, "start a lock waiter");
        usleep(50000);
        require(pthread_tryjoin_np(thread, &error) == EBUSY, "the waiter waits");
        require((wait_kind ? fcntl(a, F_OFD_SETLK, &none) : flock(a, LOCK_UN)) == 0,
                "release the lock");
        require(pthread_join(thread, &error) == 0 && error == NULL, "the waiter gets the lock");
        whole.l_type = F_WRLCK;
        require((wait_kind ? fcntl(a, F_OFD_SETLK, &whole) : flock(a, LOCK_EX | LOCK_NB)) == -1 &&
                    errno == EAGAIN,
                "the waiter holds the lock");
        require((wait_kind ? fcntl(b, F_OFD_SETLK, &none) : flock(b, LOCK_UN)) == 0,
                "release the waiter's lock");
    }
    puts("ABI blocked locks ok");
}

/* fcntl byte ranges, the way SQLite takes them. Repeated: the first calls of a
   thread run on CPU 0, later ones on the CPU of the thread. */
static void range_locks(const char *path) {
    for (int round = 0; round < 300; round++) {
        int a = open(path, O_RDWR), b = open(path, O_RDWR), r = open(path, O_RDONLY);
        int w = open(path, O_WRONLY);
        require(a >= 0 && b >= 0 && r >= 0 && w >= 0, "open for range locks");
        struct flock l = {.l_type = F_WRLCK, .l_start = 100, .l_len = 10, .l_pid = 77};
        require(fcntl(a, F_GETLK, &l) == 0 && l.l_type == F_UNLCK && l.l_start == 100 &&
                    l.l_len == 10 && l.l_pid == 77,
                "F_GETLK of a free range changes only l_type");
        l = (struct flock){.l_type = F_WRLCK, .l_start = 100, .l_len = 10};
        require(fcntl(a, F_SETLK, &l) == 0, "F_SETLK");
        l = (struct flock){.l_type = F_RDLCK, .l_start = 109, .l_len = 1};
        require(fcntl(b, F_OFD_SETLK, &l) == -1 && errno == EAGAIN, "F_SETLK conflicts with OFD");
        l = (struct flock){.l_type = F_RDLCK, .l_start = 0, .l_len = 0};
        require(fcntl(b, F_OFD_GETLK, &l) == 0 && l.l_type == F_WRLCK && l.l_start == 100 &&
                    l.l_len == 10 && l.l_pid == getpid(),
                "F_OFD_GETLK shows the process");
        l = (struct flock){.l_type = F_RDLCK, .l_start = 110, .l_len = 0};
        require(fcntl(b, F_OFD_SETLK, &l) == 0, "the next byte is free");
        l = (struct flock){.l_type = F_WRLCK, .l_start = 200, .l_len = 5};
        require(fcntl(a, F_GETLK, &l) == 0 && l.l_type == F_RDLCK && l.l_start == 110 &&
                    l.l_len == 0 && l.l_pid == -1,
                "F_GETLK shows an OFD lock");
        l = (struct flock){.l_type = F_WRLCK};
        require(fcntl(r, F_SETLK, &l) == -1 && errno == EBADF, "write lock, read-only file");
        l = (struct flock){.l_type = F_RDLCK};
        require(fcntl(w, F_SETLK, &l) == -1 && errno == EBADF, "read lock, write-only file");
        l = (struct flock){.l_type = 9};
        require(fcntl(a, F_SETLK, &l) == -1 && errno == EINVAL, "bad l_type");
        l = (struct flock){.l_type = F_WRLCK, .l_start = -1};
        require(fcntl(a, F_SETLK, &l) == -1 && errno == EINVAL, "negative start");
        l = (struct flock){.l_type = F_WRLCK, .l_start = 5, .l_len = -5};
        require(fcntl(a, F_SETLK, &l) == 0, "negative length");
        require(fcntl(a, F_SETLK, (void *)8) == -1 && errno == EFAULT, "bad struct flock");
        /* Closing any descriptor of the file drops the locks of the process. */
        close(r);
        l = (struct flock){.l_type = F_WRLCK, .l_start = 0, .l_len = 110};
        require(fcntl(b, F_OFD_SETLK, &l) == 0, "close drops the locks of the process");
        close(b);
        l = (struct flock){.l_type = F_WRLCK};
        require(fcntl(a, F_GETLK, &l) == 0 && l.l_type == F_UNLCK, "close drops the OFD locks");
        close(a);
        close(w);
    }
    puts("ABI range locks ok");
}

static void locks(void) {
    char path[] = "/tmp/wsos-abi-XXXXXX";
    int a = mkstemp(path);
    require(a >= 0, "mkstemp");
    int b = open(path, O_RDWR);
    require(b >= 0 && flock(a, LOCK_EX | LOCK_NB) == 0, "flock first open");
    require(flock(b, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK, "flock conflicts");
    require(flock(a, LOCK_UN) == 0 && flock(b, LOCK_EX | LOCK_NB) == 0, "flock after unlock");
    require(flock(b, LOCK_UN) == 0, "unlock");
    blocked_locks(a, b);
    range_locks(path);
    close(a);
    close(b);
    require(unlink(path) == 0, "unlink lock fixture");
    puts("ABI flock ok");
    /* Слово фьютекса ядро читает целиком, поэтому адрес кратен 4. */
    static _Alignas(8) char words[8];
    require(syscall(SYS_futex, words + 1, 128 /* WAIT_PRIVATE */, 1, NULL, NULL, 0) == -1 &&
                errno == EINVAL,
            "FUTEX_WAIT of an unaligned word");
    require(syscall(SYS_futex, words + 4, 128, 1, NULL, NULL, 0) == -1 && errno == EAGAIN,
            "FUTEX_WAIT of another value");
}

static volatile sig_atomic_t delivered;

static void handler(int sig) {
    delivered = sig;
}

static void clocks_and_signals(void) {
    struct timespec a, b;
    for (int i = 0; i < 2; ++i) {
        clockid_t clock = i ? CLOCK_THREAD_CPUTIME_ID : CLOCK_PROCESS_CPUTIME_ID;
        require(clock_gettime(clock, &a) == 0 && clock_gettime(clock, &b) == 0 &&
                    (b.tv_sec > a.tv_sec || (b.tv_sec == a.tv_sec && b.tv_nsec >= a.tv_nsec)),
                "nondecreasing CPU clock");
    }
    puts("ABI CPU clocks ok");
    struct sigaction action = {.sa_handler = handler};
    sigemptyset(&action.sa_mask);
    require(sigaction(SIGUSR1, &action, NULL) == 0 && raise(SIGUSR1) == 0 && delivered == SIGUSR1,
            "local signal delivery");
    puts("ABI signal delivery ok");
}

static int64_t nanoseconds(struct timespec time);

static void resource_usage(void) {
    // Burn some CPU and touch memory so both the time and the peak are nonzero.
    volatile uint64_t sum = 0;
    struct timespec start, now;
    require(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &start) == 0, "process CPU clock");
    do {
        for (int i = 0; i < 100000; ++i)
            sum += (uint64_t)i;
        require(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &now) == 0, "process CPU clock");
    } while (nanoseconds(now) - nanoseconds(start) < 20000000);
    volatile char *pages = touch_pages(1 << 20);
    struct rusage self, thread, children;
    require(getrusage(RUSAGE_SELF, &self) == 0, "getrusage self");
    require(getrusage(RUSAGE_THREAD, &thread) == 0, "getrusage thread");
    require(getrusage(RUSAGE_CHILDREN, &children) == 0, "getrusage children");
    int64_t self_us = (int64_t)(self.ru_utime.tv_sec + self.ru_stime.tv_sec) * 1000000 +
                      self.ru_utime.tv_usec + self.ru_stime.tv_usec;
    require(self_us >= 10000, "getrusage self counts CPU time");
    require(self.ru_utime.tv_usec < 1000000 && self.ru_stime.tv_usec < 1000000,
            "getrusage normalized timeval");
    require(self.ru_maxrss >= 1024, "getrusage self counts the memory peak (KiB)");
    require(thread.ru_utime.tv_sec + thread.ru_stime.tv_sec +
                    thread.ru_utime.tv_usec + thread.ru_stime.tv_usec > 0,
            "getrusage thread counts CPU time");
    require(children.ru_utime.tv_sec == 0 && children.ru_utime.tv_usec == 0,
            "getrusage children without children");
    errno = 0;
    require(getrusage(5, &self) == -1 && errno == EINVAL, "getrusage invalid who");
    munmap((void *)pages, 1 << 20);
    puts("ABI getrusage ok");
}

static sigjmp_buf bus_jump;
static volatile sig_atomic_t bus_signal, bus_code;

static void bus_handler(int sig, siginfo_t *info, void *context) {
    (void)context;
    bus_signal = sig;
    bus_code = info->si_code;
    siglongjmp(bus_jump, 1);
}

static void shared_past_eof(void) {
    char path[] = "/tmp/abi-sigbus-XXXXXX";
    int fd = mkstemp(path);
    require(fd >= 0, "create mapped file");
    require(write(fd, "x", 1) == 1, "write mapped file");
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    volatile char *map = mmap(NULL, 2 * size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    require(map != MAP_FAILED, "mmap file over its end");
    require(map[0] == 'x' && map[size - 1] == 0, "page with the end of file is readable");
    struct sigaction action = {.sa_sigaction = bus_handler, .sa_flags = SA_SIGINFO};
    struct sigaction previous;
    sigemptyset(&action.sa_mask);
    require(sigaction(SIGBUS, &action, &previous) == 0 && sigaction(SIGSEGV, &action, NULL) == 0,
            "fault handlers");
    if (sigsetjmp(bus_jump, 1) == 0) {
        (void)map[size];
        require(0, "access past the end of a shared mapping faults");
    }
    require(bus_signal == SIGBUS && bus_code == BUS_ADRERR,
            "access past the end of a shared mapping is SIGBUS/BUS_ADRERR");
    signal(SIGSEGV, SIG_DFL);
    sigaction(SIGBUS, &previous, NULL);
    munmap((void *)map, 2 * size);
    close(fd);
    unlink(path);
    puts("ABI MAP_SHARED past end of file is SIGBUS");
}

/* ftruncate takes the pages past the new end out of every mapping, and what
   was there is gone when the file grows again. */
static void truncated_mapping(void) {
    char path[] = "/tmp/abi-truncate-XXXXXX";
    int fd = mkstemp(path);
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    require(fd >= 0 && ftruncate(fd, 4 * (off_t)size) == 0, "file to truncate");
    volatile char *map = mmap(NULL, 4 * size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    require(map != MAP_FAILED, "map a file to truncate");
    for (size_t i = 0; i < 4 * size; ++i)
        map[i] = 'x';
    struct sigaction action = {.sa_sigaction = bus_handler, .sa_flags = SA_SIGINFO};
    struct sigaction previous;
    sigemptyset(&action.sa_mask);
    require(sigaction(SIGBUS, &action, &previous) == 0, "SIGBUS handler");
    require(ftruncate(fd, (off_t)size + 100) == 0, "truncate a mapped file");
    bus_signal = 0;
    if (sigsetjmp(bus_jump, 1) == 0) {
        map[2 * size] = 'y';
        require(0, "write to a page cut off faults");
    }
    require(bus_signal == SIGBUS && bus_code == BUS_ADRERR, "a page cut off is SIGBUS/BUS_ADRERR");
    require(map[size + 99] == 'x', "what is left stays");
    map[size + 200] = 'y';
    require(ftruncate(fd, 4 * (off_t)size) == 0, "grow a mapped file");
    require(map[size + 100] == 0 && map[size + 200] == 0 && map[2 * size] == 0 && map[4 * size - 1] == 0,
            "a file grows with zeros");
    map[3 * size] = 'z';
    char byte = 0;
    require(pread(fd, &byte, 1, 3 * (off_t)size) == 1 && byte == 'z', "the mapping is of the same file");
    sigaction(SIGBUS, &previous, NULL);
    munmap((void *)map, 4 * size);
    close(fd);
    unlink(path);
    puts("ABI ftruncate revokes mapped pages");
}

static int64_t nanoseconds(struct timespec time) {
    require(time.tv_nsec >= 0 && time.tv_nsec < 1000000000L, "normalized timespec");
    return (int64_t)time.tv_sec * INT64_C(1000000000) + time.tv_nsec;
}

static void splices(void) {
    int in[2], out[2], pair[2];
    char path[] = "/tmp/abi-splice-XXXXXX", text[16] = {0};
    int fd = mkstemp(path);
    require(fd >= 0 && pipe(in) == 0 && pipe(out) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0,
            "create files to splice");
    errno = 0;
    require(splice(in[0], NULL, out[1], NULL, 8, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN, "splice empty pipe");
    require(write(in[1], "abcdef", 6) == 6, "fill pipe");
    require(splice(in[0], NULL, out[1], NULL, 2, 0) == 2, "splice pipe to pipe");
    loff_t at = 3;
    require(splice(in[0], NULL, fd, &at, 2, 0) == 2 && at == 5 && lseek(fd, 0, SEEK_CUR) == 0,
            "splice pipe to file at an offset");
    require(splice(in[0], NULL, pair[0], NULL, 100, 0) == 2, "splice pipe to socket");
    require(read(out[0], text, sizeof text) == 2 && !memcmp(text, "ab", 2), "pipe got its part");
    require(read(pair[1], text, sizeof text) == 2 && !memcmp(text, "ef", 2), "socket got its part");
    require(pread(fd, text, sizeof text, 0) == 5 && !memcmp(text, "\0\0\0cd", 5), "file got its part");
    at = 3;
    require(splice(fd, &at, in[1], NULL, 100, 0) == 2 && at == 5 && read(in[0], text, sizeof text) == 2 &&
                !memcmp(text, "cd", 2), "splice file to pipe");
    require(splice(fd, &at, in[1], NULL, 100, 0) == 0, "splice at the end of file");
    require(write(pair[1], "xyz", 3) == 3 && splice(pair[0], NULL, in[1], NULL, 100, 0) == 3 &&
                read(in[0], text, sizeof text) == 3 && !memcmp(text, "xyz", 3), "splice socket to pipe");
    errno = 0;
    require(splice(fd, NULL, pair[0], NULL, 1, 0) == -1 && errno == EINVAL, "splice without a pipe");
    errno = 0;
    require(splice(in[0], &at, out[1], NULL, 1, 0) == -1 && errno == ESPIPE, "splice pipe at an offset");
    errno = 0;
    require(splice(in[1], NULL, out[1], NULL, 1, 0) == -1 && errno == EBADF, "splice from the write end");
    // What the full output does not take stays in the input.
    static char block[4096];
    int flags = fcntl(out[1], F_GETFL);
    require(fcntl(out[1], F_SETFL, flags | O_NONBLOCK) == 0, "nonblocking pipe");
    while (write(out[1], block, sizeof block) > 0) {
    }
    require(write(in[1], "keep", 4) == 4, "fill pipe again");
    errno = 0;
    require(splice(in[0], NULL, out[1], NULL, 4, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN, "splice to a full pipe");
    require(read(in[0], text, sizeof text) == 4 && !memcmp(text, "keep", 4), "nothing is lost");
    require(close(in[1]) == 0 && splice(in[0], NULL, pair[0], NULL, 1, 0) == 0, "splice after the writer closed");
    close(in[0]);
    close(out[0]);
    close(out[1]);
    close(pair[0]);
    close(pair[1]);
    close(fd);
    unlink(path);
    puts("ABI splice moves data through pipes");
}

// How musl finds the end of the main stack (pthread_getattr_np): one page at a
// time, ENOMEM while the next page is taken, EFAULT below the area.
static void remap_probe(void) {
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    enum { COUNT = 2048 };
    char *area = mmap(NULL, (COUNT + 1) * size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    require(area != MAP_FAILED && munmap(area, size) == 0, "mmap area to probe");
    char *top = area + (COUNT + 1) * size;
    size_t pages = 1;
    while (mremap(top - (pages + 1) * size, size, 2 * size, 0) == MAP_FAILED && errno == ENOMEM)
        ++pages;
    require(errno == EFAULT && pages == COUNT, "mremap probe finds the end of the area");
    // Free room below a kept page: the probe grows it.
    require(munmap(top - 2 * size, size) == 0, "make room");
    char *kept = top - 3 * size;
    kept[0] = 'k';
    require(mremap(kept, size, 2 * size, 0) == kept && kept[0] == 'k' && kept[size] == 0,
            "mremap grows in place");
    require(munmap(area + size, COUNT * size) == 0, "munmap probed");
    puts("ABI mremap probe finds the end of an area");
}

static void remap_moves(void) {
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    // The rest of the mapping leaves no room to grow in place.
    char *area = mmap(NULL, 4 * size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(area != MAP_FAILED, "mmap area to move");
    for (size_t i = 0; i < 4; ++i)
        area[i * size] = (char)('a' + i);
    errno = 0;
    require(mremap(area, 2 * size, 8 * size, 0) == MAP_FAILED && errno == ENOMEM,
            "mremap without MAYMOVE does not move");
    char *moved = mremap(area, 2 * size, 1024 * size, MREMAP_MAYMOVE);
    require(moved != MAP_FAILED && moved != area, "mremap moves");
    require(moved[0] == 'a' && moved[size] == 'b' && moved[2 * size] == 0 && moved[1023 * size] == 0,
            "moved pages keep their data, new pages are zero");
    moved[1023 * size] = 'z';
    require(area[2 * size] == 'c' && area[3 * size] == 'd', "the rest stays");
    require(mprotect(area, size, PROT_READ) == -1 && errno == ENOMEM, "the old place is free");
    require(munmap(moved, 1024 * size) == 0 && munmap(area + 2 * size, 2 * size) == 0, "munmap moved");

    char path[] = "/tmp/abi-mremap-XXXXXX";
    int fd = mkstemp(path);
    require(fd >= 0 && ftruncate(fd, 3 * (off_t)size) == 0, "create file to remap");
    char *map = mmap(NULL, 2 * size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    require(map != MAP_FAILED, "mmap file");
    map[0] = '1';
    require(mmap(map + size, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == map + size,
            "block the place after the file mapping");
    char *wide = mremap(map, size, 3 * size, MREMAP_MAYMOVE);
    require(wide != MAP_FAILED && wide != map && wide[0] == '1', "mremap moves a file mapping");
    wide[2 * size] = '3';
    char byte = 0;
    require(pread(fd, &byte, 1, 2 * (off_t)size) == 1 && byte == '3', "a moved mapping writes to the file");
    munmap(wide, 3 * size);
    munmap(map + size, size);
    close(fd);
    unlink(path);
    // A range of two mappings is not one to move.
    map = mmap(NULL, 2 * size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(map != MAP_FAILED && mprotect(map + size, size, PROT_READ) == 0, "two kinds of pages side by side");
    map[0] = '1';
    errno = 0;
    require(mremap(map, 2 * size, 4 * size, MREMAP_MAYMOVE) == MAP_FAILED && errno == EFAULT && map[0] == '1',
            "mremap of two mappings is EFAULT");
    munmap(map, 2 * size);
    puts("ABI mremap moves memory");
}

static void on_tick(int sig) { (void)sig; }

static volatile int ticking;

static void *tick_main(void *to) {
    while (ticking) {
        pthread_kill(*(pthread_t *)to, SIGALRM);
        usleep(500);
    }
    return NULL;
}

// Long calls the kernel does in parts are not cut by a signal: a restarted
// mremap would lose the pages already moved, a restarted ftruncate the rest.
static void signals_in_long_calls(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE), size = 40u << 20, wide = size + (8u << 20);
    struct sigaction tick = {.sa_handler = on_tick, .sa_flags = SA_RESTART}, old;
    pthread_t self = pthread_self(), ticker;
    ticking = 1;
    require(sigaction(SIGALRM, &tick, &old) == 0 && pthread_create(&ticker, NULL, tick_main, &self) == 0, "tick");
    for (int round = 0; round < 3; ++round) {
        char *area = mmap(NULL, size + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        require(area != MAP_FAILED, "mmap dense area");
        for (size_t at = 0; at < size; at += page)
            *(size_t *)(area + at) = at + 1;
        char *moved = mremap(area, size, wide, MREMAP_MAYMOVE);
        require(moved != MAP_FAILED && moved != area, "mremap under signals");
        for (size_t at = 0; at < size; at += page)
            require(*(size_t *)(moved + at) == at + 1, "no page is lost under signals");
        require(mprotect(moved, size, PROT_READ) == 0 && munmap(moved, wide) == 0 &&
                    munmap(area + size, page) == 0,
                "mprotect and munmap under signals");
    }
    char path[] = "/tmp/abi-cut-XXXXXX";
    int fd = mkstemp(path);
    static char block[1 << 20];
    memset(block, 'x', sizeof block);
    require(fd >= 0, "create file to cut");
    for (int i = 0; i < 8; ++i)
        require(write(fd, block, sizeof block) == (ssize_t)sizeof block, "fill file to cut");
    require(ftruncate(fd, 1) == 0 && ftruncate(fd, sizeof block) == 0, "ftruncate under signals");
    require(pread(fd, block, sizeof block, 0) == (ssize_t)sizeof block && block[0] == 'x' && block[1] == 0 &&
                block[sizeof block - 1] == 0,
            "a grown file reads zeros");
    close(fd);
    unlink(path);
    ticking = 0;
    require(pthread_join(ticker, NULL) == 0 && sigaction(SIGALRM, &old, NULL) == 0, "stop tick");
    puts("ABI signals do not cut long calls");
}

static struct { char *at; size_t size; long wait_us; volatile int go; } guard;

static void *guard_main(void *unused) {
    (void)unused;
    while (!guard.go)
        ;
    usleep((useconds_t)guard.wait_us);
    // Too late for the old place is fine.
    mprotect(guard.at, guard.size, PROT_READ);
    return NULL;
}

// Another thread changes the protection of a part of the area during the move:
// the call moves everything or nothing, and no page is lost.
static void remap_under_mprotect(void) {
    enum { ROUNDS = 16 };
    size_t page = (size_t)sysconf(_SC_PAGESIZE), size = 40u << 20, wide = size + (8u << 20);
    long whole_us = 0;
    for (int round = 0; round <= ROUNDS; ++round) {
        char *area = mmap(NULL, size + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        require(area != MAP_FAILED, "mmap area to protect");
        for (size_t at = 0; at < size; at += page)
            *(size_t *)(area + at) = at + 1;
        // Round 0 is not disturbed: it shows how long the move takes.
        guard.size = round % 2 ? page : size / 2;
        guard.at = area + size - guard.size;
        guard.wait_us = whole_us * (round - 1) / ROUNDS;
        guard.go = 0;
        pthread_t thread;
        require(round == 0 || pthread_create(&thread, NULL, guard_main, NULL) == 0, "guard thread");
        struct timespec from, to;
        clock_gettime(CLOCK_MONOTONIC, &from);
        guard.go = 1;
        char *moved = mremap(area, size, wide, MREMAP_MAYMOVE);
        int error = errno;
        clock_gettime(CLOCK_MONOTONIC, &to);
        if (round == 0)
            whole_us = (long)((nanoseconds(to) - nanoseconds(from)) / 1000);
        else
            require(pthread_join(thread, NULL) == 0, "join guard");
        require(moved != MAP_FAILED || error == EFAULT, "mremap under mprotect");
        char *now = moved != MAP_FAILED ? moved : area;
        for (size_t at = 0; at < size; at += page)
            require(*(size_t *)(now + at) == at + 1, "no page is lost under mprotect");
        if (moved != MAP_FAILED)
            require(munmap(moved, wide) == 0, "munmap moved area");
        require(munmap(area, size + page) == 0, "munmap old area");
    }
    puts("ABI mremap under mprotect keeps every page");
}

static void vdso_clocks(void) {
    require(getauxval(AT_SYSINFO_EHDR) != 0, "AT_SYSINFO_EHDR");
    void *image = dlopen("linux-vdso.so.1", RTLD_NOW | RTLD_LOCAL);
    require(image != NULL, "open vDSO");
    int (*gettime)(clockid_t, struct timespec *) = dlvsym(image, "__vdso_clock_gettime", "LINUX_2.6");
    require(gettime != NULL, "versioned vDSO clock_gettime");

    int64_t previous = -1;
    const clockid_t clocks[] = {CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_THREAD_CPUTIME_ID};
    const int64_t tolerance = 1000000;
    for (int round = 0; round < 2; ++round) {
        for (size_t i = 0; i < sizeof(clocks) / sizeof(clocks[0]); ++i) {
            struct timespec before, via_vdso, after;
            require(syscall(SYS_clock_gettime, clocks[i], &before) == 0 &&
                        gettime(clocks[i], &via_vdso) == 0 &&
                        syscall(SYS_clock_gettime, clocks[i], &after) == 0,
                    "vDSO and syscall clock reads");
            int64_t value = nanoseconds(via_vdso);
            require(value >= nanoseconds(before) - tolerance && value <= nanoseconds(after) + tolerance,
                    "vDSO agrees with syscall");
            if (clocks[i] == CLOCK_MONOTONIC) {
                require(value > previous, "vDSO monotonic clock advances");
                previous = value;
            }
        }
        if (round == 0) {
            // Cross the regular vvar clock refresh without adding a VM boot.
            struct timespec delay = {.tv_sec = 1, .tv_nsec = 100000000};
            while (nanosleep(&delay, &delay) != 0)
                require(errno == EINTR, "wait across vvar refresh");
        }
    }
    struct timespec unused;
    require(gettime(-123, &unused) == -EINVAL, "vDSO invalid clock id");
    dlclose(image);
    puts("ABI vDSO clocks agree with syscall");
}

// An int argument is the low half of the register: MariaDB passes AT_FDCWD
// as 0xffffff9c, without sign extension.
static void int_arguments(void) {
    unsigned long cwd = 0xffffff9cUL, high = 0x700000000UL;
    char here[4096], there[4096];
    require(getcwd(here, sizeof here) != NULL && chdir("/tmp") == 0, "enter /tmp");
    syscall(SYS_unlinkat, cwd, "abi-int", 0);
    long fd = syscall(SYS_openat, cwd, "abi-int", O_RDWR | O_CREAT | O_EXCL, 0600);
    require(fd >= 0, "openat with a zero-extended AT_FDCWD");
    require(syscall(SYS_write, fd | high, "x", 1) == 1, "a descriptor is the low 32 bits");
    struct stat st;
    require(syscall(SYS_newfstatat, cwd, "abi-int", &st, 0) == 0 && st.st_size == 1,
            "newfstatat with a zero-extended AT_FDCWD");
    require(syscall(SYS_renameat, cwd, "abi-int", cwd, "abi-int2") == 0 &&
                syscall(SYS_unlinkat, cwd, "abi-int2", 0) == 0,
            "renameat and unlinkat with a zero-extended AT_FDCWD");
    close(fd);
    require(chdir(here) == 0 && getcwd(there, sizeof there) != NULL && strcmp(here, there) == 0,
            "return to the working directory");
    puts("ABI int arguments use the low 32 bits");
}

static void select_waits(void) {
    int p[2];
    require(pipe(p) == 0, "pipe for select");
    fd_set in, out, bad;
    FD_ZERO(&in);
    FD_ZERO(&out);
    FD_SET(p[0], &in);
    FD_SET(p[1], &out);
    struct timeval tv = {5, 0};
    require(select(p[1] + 1, &in, &out, NULL, &tv) == 1 && !FD_ISSET(p[0], &in) && FD_ISSET(p[1], &out),
            "select reports the writable end only");
    require(write(p[1], "x", 1) == 1, "fill the pipe");
    FD_ZERO(&in);
    FD_SET(p[0], &in);
    struct timespec ts = {5, 0};
    require(pselect(p[1] + 1, &in, NULL, NULL, &ts, NULL) == 1 && FD_ISSET(p[0], &in), "pselect reports data");
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    tv = (struct timeval){0, 30000};
    require(select(0, NULL, NULL, NULL, &tv) == 0, "select without descriptors sleeps");
    clock_gettime(CLOCK_MONOTONIC, &b);
    require((b.tv_sec - a.tv_sec) * 1000000000L + b.tv_nsec - a.tv_nsec >= 29000000L, "for the time given");
    close(p[0]);
    close(p[1]);
    FD_ZERO(&bad);
    FD_SET(p[0], &bad);
    tv = (struct timeval){0, 0};
    require(select(p[0] + 1, &bad, NULL, NULL, &tv) == -1 && errno == EBADF, "select rejects a closed descriptor");
    // The mask of pselect holds for the wait only: a pending signal interrupts it.
    sigset_t usr, old, now;
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR1);
    require(pthread_sigmask(SIG_BLOCK, &usr, &old) == 0, "block SIGUSR1");
    delivered = 0;
    require(raise(SIGUSR1) == 0 && delivered == 0, "SIGUSR1 stays pending");
    require(pselect(0, NULL, NULL, NULL, &ts, &old) == -1 && errno == EINTR && delivered == SIGUSR1,
            "pselect lets a masked signal in");
    require(pthread_sigmask(SIG_SETMASK, &old, &now) == 0 && sigismember(&now, SIGUSR1),
            "the mask is back after pselect");
    puts("ABI select and pselect wait");
}

// A server that waits for "writable" only must learn that the peer is gone:
// a dead connection is writable (the write fails at once), and a hangup that
// makes nothing writable must not end select before its time (PHP's built-in
// server spun in select on both).
static void select_after_hangup(void) {
    int p[2];
    require(pipe(p) == 0 && close(p[1]) == 0, "a pipe without writers");
    fd_set out;
    FD_ZERO(&out);
    FD_SET(p[0], &out);
    struct timeval tv = {0, 30000};
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    require(select(p[0] + 1, NULL, &out, NULL, &tv) == 0, "a read end is never writable");
    clock_gettime(CLOCK_MONOTONIC, &b);
    require((b.tv_sec - a.tv_sec) * 1000000000L + b.tv_nsec - a.tv_nsec >= 29000000L,
            "POLLHUP does not wake a select for writing");
    close(p[0]);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof to;
    require(bind(listener, (struct sockaddr *)&to, sizeof to) == 0 && listen(listener, 1) == 0 &&
                getsockname(listener, (struct sockaddr *)&to, &len) == 0,
            "listen for the hangup check");
    for (int full = 0; full < 2; ++full) {
        int s = socket(AF_INET, SOCK_STREAM, 0), peer;
        require(connect(s, (struct sockaddr *)&to, sizeof to) == 0 && (peer = accept(listener, NULL, NULL)) >= 0,
                "connect for the hangup check");
        static char block[65536];
        while (full && send(s, block, sizeof block, MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {
        }
        if (!full) {
            require(shutdown(s, SHUT_WR) == 0, "end our side");
        }
        close(peer);
        FD_ZERO(&out);
        FD_SET(s, &out);
        tv = (struct timeval){5, 0};
        require(select(s + 1, NULL, &out, NULL, &tv) == 1 && FD_ISSET(s, &out), "a dead connection is writable");
        // With unread data Linux resets the connection, WS-OS drains it and
        // closes gently: only the first case ends the same way.
        if (!full) {
            struct pollfd w = {.fd = s};
            require(poll(&w, 1, 5000) == 1, "POLLHUP comes unasked");
            w.events = POLLOUT;
            require(poll(&w, 1, 0) == 1 && (w.revents & (POLLOUT | POLLHUP)) == (POLLOUT | POLLHUP), "POLLOUT comes with POLLHUP");
            require(send(s, block, 1, MSG_DONTWAIT | MSG_NOSIGNAL) == -1 && errno != EAGAIN, "a write to it fails at once");
        }
        close(s);
    }
    close(listener);
    puts("ABI select sees hangups");
}

static void *read_one(void *arg) {
    char c;
    *((int *)arg + 1) = (int)read(*(int *)arg, &c, 1);
    return NULL;
}

// shutdown(SHUT_RD) ends a read another thread is blocked in: MariaDB
// releases the threads of idle connections this way.
static void shutdown_wakes_readers(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0), pair[2], tcp[2];
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof a;
    require(bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 1) == 0 &&
                getsockname(listener, (struct sockaddr *)&a, &len) == 0,
            "listen on loopback");
    tcp[0] = socket(AF_INET, SOCK_STREAM, 0);
    require(connect(tcp[0], (struct sockaddr *)&a, sizeof a) == 0 && (tcp[1] = accept(listener, NULL, NULL)) >= 0,
            "connect over loopback");
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
    int *sides[] = {tcp, pair};
    for (int i = 0; i < 2; ++i) {
        int *s = sides[i], job[2] = {s[0], -2};
        char got[4];
        pthread_t thread;
        require(pthread_create(&thread, NULL, read_one, job) == 0, "start a reader");
        struct timespec some = {0, 20000000};
        nanosleep(&some, NULL);
        require(shutdown(s[0], SHUT_RD) == 0 && pthread_join(thread, NULL) == 0 && job[1] == 0,
                "shutdown ends a blocked read");
        require(send(s[0], "ok", 2, MSG_NOSIGNAL) == 2 && read(s[1], got, 2) == 2, "the other direction works");
        close(s[0]);
        close(s[1]);
    }
    close(listener);
    puts("ABI shutdown ends a blocked read");
}

static void *poll_one(void *arg) {
    int *job = arg;
    struct epoll_event event;
    job[1] = epoll_wait(job[0], &event, 1, 10000);
    return NULL;
}

/* A call that waits keeps its file: the number may be closed and given to
   another one meanwhile. */
static void waits_keep_their_file(void) {
    struct timespec some = {0, 50000000};
    pthread_t thread;
    int pair[2], other[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0 && pipe(other) == 0, "files to swap");
    int job[2] = {pair[0], -2};
    require(pthread_create(&thread, NULL, read_one, job) == 0, "start a reader");
    nanosleep(&some, NULL);
    require(dup2(other[0], pair[0]) == pair[0], "take the number of a file being read");
    nanosleep(&some, NULL);
    require(write(pair[1], "x", 1) == 1 && pthread_join(thread, NULL) == 0 && job[1] == 1,
            "the reader gets the data of its own file");
    close(pair[0]);
    close(pair[1]);

    int poll_fd = epoll_create1(0);
    struct epoll_event event = {.events = EPOLLIN};
    require(poll_fd >= 0 && epoll_ctl(poll_fd, EPOLL_CTL_ADD, other[0], &event) == 0, "epoll to swap");
    int waiting[2] = {poll_fd, -2};
    require(pthread_create(&thread, NULL, poll_one, waiting) == 0, "start a waiter");
    nanosleep(&some, NULL);
    close(poll_fd);
    nanosleep(&some, NULL);
    require(write(other[1], "x", 1) == 1 && pthread_join(thread, NULL) == 0 && waiting[1] == 1,
            "epoll_wait ends with the event of its own epoll");
    close(other[0]);
    close(other[1]);
    puts("ABI a waiting call keeps its file");
}

static void *wait_for_term(void *out) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    siginfo_t info;
    int sig;
    do
        sig = sigwaitinfo(&set, &info);
    while (sig == -1 && errno == EINTR);
    if (sig == SIGTERM && info.si_code == SI_USER && info.si_pid == getpid()) *(int *)out = sig;
    return NULL;
}

// A thread takes a blocked signal with sigwait: MariaDB stops this way.
static void waits_for_signals(void) {
    sigset_t set, old, pending;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGUSR2);
    require(pthread_sigmask(SIG_BLOCK, &set, &old) == 0, "block signals");
    struct timespec none = {0, 0}, some = {0, 20000000};
    require(sigtimedwait(&set, NULL, &none) == -1 && errno == EAGAIN, "sigtimedwait polls");
    require(sigtimedwait(&set, NULL, &some) == -1 && errno == EAGAIN, "sigtimedwait times out");
    struct timespec bad = {0, 1000000000};
    require(sigtimedwait(&set, NULL, &bad) == -1 && errno == EINVAL, "sigtimedwait checks the time");
    // Sent before the wait: stays pending for the process, any thread takes it.
    pthread_t thread;
    int got = 0;
    require(kill(getpid(), SIGTERM) == 0 && sigpending(&pending) == 0 && sigismember(&pending, SIGTERM),
            "a blocked signal is pending");
    require(pthread_create(&thread, NULL, wait_for_term, &got) == 0 && pthread_join(thread, NULL) == 0 &&
                got == SIGTERM,
            "another thread takes a pending process signal");
    // Sent while the thread waits.
    got = 0;
    require(pthread_create(&thread, NULL, wait_for_term, &got) == 0, "create a waiting thread");
    nanosleep(&some, NULL);
    require(kill(getpid(), SIGTERM) == 0 && pthread_join(thread, NULL) == 0 && got == SIGTERM,
            "a waiting thread takes a process signal");
    require(sigpending(&pending) == 0 && !sigismember(&pending, SIGTERM), "the signal is consumed");
    siginfo_t info;
    require(pthread_kill(pthread_self(), SIGUSR2) == 0 && sigtimedwait(&set, &info, &none) == SIGUSR2 &&
                info.si_signo == SIGUSR2,
            "sigtimedwait takes a thread signal");
    require(pthread_sigmask(SIG_SETMASK, &old, NULL) == 0, "restore the mask");
    puts("ABI sigtimedwait takes blocked signals");
}

static int later(struct timespec a, struct timespec b) {
    return a.tv_sec > b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec > b.tv_nsec);
}

static void file_times(void) {
    char dir[] = "/tmp/abi-times-XXXXXX", file[64], link_name[64], soft[64];
    struct stat before, st, other;
    struct timespec pause = {0, 20000000};
    require(mkdtemp(dir) != NULL && stat(dir, &before) == 0, "directory for times");
    time_t now = time(NULL);
    require(before.st_mtime >= now - 5 && before.st_mtime <= now + 5, "a new directory has the current time");
    snprintf(file, sizeof file, "%s/f", dir);
    snprintf(link_name, sizeof link_name, "%s/g", dir);
    snprintf(soft, sizeof soft, "%s/s", dir);
    nanosleep(&pause, NULL);
    int fd = open(file, O_RDWR | O_CREAT, 0644);
    require(fd >= 0 && stat(dir, &st) == 0 && later(st.st_mtim, before.st_mtim), "a new name changes the directory");

    // Set by name, by descriptor, omit and now.
    struct timespec set[2] = {{1000000000, 7}, {1000000000, 123456789}};
    require(utimensat(AT_FDCWD, file, set, 0) == 0 && fstat(fd, &st) == 0, "utimensat");
    require(st.st_mtim.tv_sec == 1000000000 && st.st_mtim.tv_nsec == 123456789, "mtime is what was set");
    require(st.st_ctime >= now - 5, "ctime is the time of the change");
    struct stat opened;
    int again = open(file, O_RDWR);
    require(again >= 0 && fstat(again, &opened) == 0 && opened.st_mtime == 1000000000, "opening does not change mtime");
    close(again);
    require(chmod(file, 0600) == 0 && stat(file, &st) == 0 && st.st_mtime == 1000000000, "chmod keeps mtime");
    require(link(file, link_name) == 0 && stat(link_name, &other) == 0 && other.st_mtime == 1000000000,
            "a hard link shares mtime");
    set[1].tv_nsec = UTIME_OMIT;
    require(futimens(fd, set) == 0 && fstat(fd, &st) == 0 && st.st_mtim.tv_nsec == 123456789, "UTIME_OMIT");
    set[1].tv_nsec = 1000000000;
    require(futimens(fd, set) == -1 && errno == EINVAL, "bad nanoseconds");
    require(write(fd, "x", 1) == 1 && stat(link_name, &other) == 0 && other.st_mtime >= now - 5, "write changes mtime");
    struct timeval old[2] = {{1, 0}, {1234567890, 500000}};
    require(utimes(file, old) == 0 && stat(file, &st) == 0 && st.st_mtime == 1234567890 &&
                st.st_mtim.tv_nsec == 500000000,
            "utimes");
    require(futimens(fd, NULL) == 0 && fstat(fd, &st) == 0 && st.st_mtime >= now - 5, "no times means now");

    // The link itself, and a name that is not there.
    set[1] = set[0];
    require(symlink("f", soft) == 0 && utimensat(AT_FDCWD, soft, set, AT_SYMLINK_NOFOLLOW) == 0 &&
                lstat(soft, &st) == 0 && st.st_mtime == 1000000000 && stat(soft, &st) == 0 && st.st_mtime >= now - 5,
            "times of a symbolic link");
    struct statx x;
    require(statx(AT_FDCWD, soft, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &x) == 0 && x.stx_mtime.tv_sec == 1000000000 &&
                x.stx_mtime.tv_nsec == 7,
            "statx reports mtime");
    require(unlink(link_name) == 0 && unlink(soft) == 0 && unlink(file) == 0, "remove names");

    // A link to a name that is not there: O_CREAT makes the target, O_EXCL sees the link.
    require(symlink("g", soft) == 0 && open(soft, O_RDWR | O_CREAT | O_EXCL, 0600) == -1 && errno == EEXIST &&
                access(link_name, F_OK) == -1,
            "O_EXCL does not follow a link");
    require(open(soft, O_RDWR | O_CREAT | O_NOFOLLOW, 0600) == -1 && errno == ELOOP, "O_NOFOLLOW refuses a link");
    int made = open(soft, O_RDWR | O_CREAT, 0600);
    require(made >= 0 && write(made, "y", 1) == 1 && close(made) == 0 && stat(link_name, &st) == 0 && st.st_size == 1 &&
                lstat(soft, &st) == 0 && S_ISLNK(st.st_mode),
            "O_CREAT through a link makes its target");
    require(unlink(link_name) == 0 && unlink(soft) == 0, "remove the link and its target");
    set[1].tv_sec = 5;
    require(futimens(fd, set) == 0 && fstat(fd, &st) == 0 && st.st_mtime == 5, "times of a file without a name");
    require(utimensat(AT_FDCWD, file, set, 0) == -1 && errno == ENOENT, "times of a missing file");
    close(fd);
    require(utimensat(AT_FDCWD, dir, set, 0) == 0 && stat(dir, &st) == 0 && st.st_mtime == 5 && rmdir(dir) == 0,
            "times of a directory");
    puts("ABI files keep modification times");
}

/* fcntl(F_SETFL, O_APPEND): from now on every write goes to the end, pwrite
   included; without the flag the position works again. */
static void append_later(void) {
    char path[] = "/tmp/abi-append-XXXXXX", text[16] = {0};
    int fd = mkstemp(path);
    require(fd >= 0 && write(fd, "one", 3) == 3 && lseek(fd, 0, SEEK_SET) == 0, "file to append to");
    int flags = fcntl(fd, F_GETFL);
    require(flags >= 0 && !(flags & O_APPEND) && fcntl(fd, F_SETFL, flags | O_APPEND) == 0, "set O_APPEND");
    require(fcntl(fd, F_GETFL) == (flags | O_APPEND), "O_APPEND is reported");
    require(write(fd, "two", 3) == 3 && pwrite(fd, "3", 1, 0) == 1, "append");
    require(pread(fd, text, sizeof text - 1, 0) == 7 && strcmp(text, "onetwo3") == 0, "O_APPEND writes to the end");
    require(fcntl(fd, F_SETFL, flags) == 0 && fcntl(fd, F_GETFL) == flags, "clear O_APPEND");
    require(pwrite(fd, "O", 1, 0) == 1 && pread(fd, text, sizeof text - 1, 0) == 7 && strcmp(text, "Onetwo3") == 0,
            "position works again");
    close(fd);
    unlink(path);
    puts("ABI F_SETFL changes O_APPEND");
}

enum { PIECE = 300000, PIECES = 6 };

struct writer {
    int fd;
    char letter;
};

static void *write_pieces(void *arg) {
    const struct writer *w = arg;
    char *piece = malloc(PIECE);
    require(piece != NULL, "memory for a piece");
    memset(piece, w->letter, PIECE);
    for (int i = 0; i < PIECES; ++i)
        require(write(w->fd, piece, PIECE) == PIECE, "write a piece");
    free(piece);
    return NULL;
}

/* A large write is one: another one to the same file does not get into the
   middle of it, neither at the end (O_APPEND) nor at a shared position. */
static void whole_writes(void) {
    for (int shared = 0; shared < 2; ++shared) {
        char path[] = "/tmp/abi-whole-XXXXXX";
        int fd = mkstemp(path);
        require(fd >= 0, "file for two writers");
        struct writer w[2];
        pthread_t threads[2];
        for (int i = 0; i < 2; ++i) {
            w[i].letter = (char)('a' + i);
            w[i].fd = shared ? fd : open(path, O_WRONLY | O_APPEND);
            require(w[i].fd >= 0, "open for a writer");
        }
        for (int i = 0; i < 2; ++i)
            require(pthread_create(&threads[i], NULL, write_pieces, &w[i]) == 0, "start a writer");
        for (int i = 0; i < 2; ++i)
            pthread_join(threads[i], NULL);
        char *all = malloc(PIECE);
        int count[2] = {0, 0};
        require(all != NULL, "memory to check");
        for (int i = 0; i < 2 * PIECES; ++i) {
            require(pread(fd, all, PIECE, (off_t)i * PIECE) == PIECE, "read a piece");
            require(all[0] == 'a' || all[0] == 'b', "a piece of one of the writers");
            require(memcmp(all, all + 1, PIECE - 1) == 0, "a write is not torn by another one");
            ++count[all[0] - 'a'];
        }
        require(count[0] == PIECES && count[1] == PIECES && pread(fd, all, 1, 2 * PIECES * (off_t)PIECE) == 0,
                "no write is lost");
        free(all);
        for (int i = 0; i < 2 && !shared; ++i)
            close(w[i].fd);
        close(fd);
        unlink(path);
    }
    puts("ABI large writes of two threads are whole");
}

/* setproctitle, libuv and others write over argv[0]..end of the last string. */
static void argument_strings(int argc, char **argv) {
    char *at = argv[0];
    for (int i = 0; i < argc; i++) {
        require(argv[i] == at, "argv strings are adjacent, in order");
        at += strlen(at) + 1;
    }
    require(argv[argc] == NULL, "argv ends with NULL");
    for (char **e = argv + argc + 1; *e; e++) {
        require(*e == at, "environment strings follow argv, in order");
        at += strlen(at) + 1;
    }
    const char *exe = (const char *)getauxval(AT_EXECFN);
    require(exe && exe >= at, "AT_EXECFN is a copy above the environment");
    require(strlen(exe) > 0, "AT_EXECFN is not empty");
    printf("ABI argument strings: %d\n", argc);
}

static void *signal_soon(void *thread) {
    usleep(200000);
    pthread_kill(*(pthread_t *)thread, SIGUSR2);
    return NULL;
}

/* A sleep that a signal cut short says how much of it is left. */
static void sleep_remainder(void) {
    struct sigaction action = {.sa_handler = handler, .sa_flags = SA_RESTART};
    pthread_t self = pthread_self(), other;
    struct timespec want = {.tv_sec = 30}, left;
    require(sigaction(SIGUSR2, &action, NULL) == 0, "SIGUSR2 handler");
    for (int kind = 0; kind < 2; kind++) {
        left = (struct timespec){-1, -1};
        require(pthread_create(&other, NULL, signal_soon, &self) == 0, "thread");
        long r = kind ? syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &want, &left)
                      : syscall(SYS_nanosleep, &want, &left);
        require(r == -1 && errno == EINTR, "a signal cuts the sleep");
        require(left.tv_sec >= 5 && left.tv_sec <= 29 && left.tv_nsec >= 0 && left.tv_nsec < 1000000000,
                "the rest of the sleep is reported");
        pthread_join(other, NULL);
    }
    left = (struct timespec){-1, -1};
    want = (struct timespec){.tv_nsec = 1000000};
    require(nanosleep(&want, &left) == 0 && left.tv_sec == -1, "a whole sleep leaves the rest alone");
    puts("ABI interrupted sleep reports the rest");
}

/* Every write to a file opened with O_DSYNC is as if fdatasync followed. */
static void synchronous_writes(const char *dir) {
    char path[256], text[8] = {0};
    snprintf(path, sizeof path, "%s/abi-dsync-%d", dir, (int)getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_DSYNC, 0600);
    require(fd >= 0 && (fcntl(fd, F_GETFL) & O_DSYNC), "O_DSYNC is reported");
    struct iovec parts[2] = {{"cd", 2}, {"ef", 2}};
    require(write(fd, "ab", 2) == 2 && writev(fd, parts, 2) == 4 && pwrite(fd, "A", 1, 0) == 1, "O_DSYNC writes");
    require(fcntl(fd, F_SETFL, 0) == 0 && (fcntl(fd, F_GETFL) & O_DSYNC), "F_SETFL leaves O_DSYNC");
    require(pread(fd, text, sizeof text, 0) == 6 && strcmp(text, "Abcdef") == 0, "O_DSYNC contents");
    require(close(fd) == 0 && unlink(path) == 0, "remove");
    puts("ABI O_DSYNC writes");
}

/* One write with O_DSYNC, no fsync: the power is cut right after it, and the
   next start looks for it. */
static void synchronous_after_power_cut(void) {
    char text[8] = {0};
    int fd = open("/data/dsync", O_RDWR | O_CREAT | O_DSYNC, 0600);
    require(fd >= 0, "open /data/dsync");
    if (read(fd, text, sizeof text - 1) == 4 && strcmp(text, "kept") == 0) puts("DSYNC kept");
    else if (write(fd, "kept", 4) == 4) puts("DSYNC written");
    fflush(stdout);
    pause();
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--dsync") == 0) {
        synchronous_after_power_cut();
        return 1;
    }
    if (argc == 2 && strcmp(argv[1], "--memory-budget") == 0) {
        memory_budget();
        return 1;
    }
    argument_strings(argc, argv);
    dynamic_elf();
    memory();
    mapping_rules(argv[0]);
    epoll_oneshot();
    epoll_nested_edge();
    local_sockets();
    socket_options();
    v6only();
    locks();
    file_times();
    append_later();
    whole_writes();
    sleep_remainder();
    synchronous_writes("/tmp");
    {
        static const char self[] = "/bin/abi-contract";
        size_t n = strlen(argv[0]), k = sizeof self - 1;
        require(n >= k && strcmp(argv[0] + n - k, self) == 0, "argv[0] ends with /bin/abi-contract");
        char root[512];
        snprintf(root, sizeof root, "%.*s", (int)(n - k), argv[0]);
        image_locks(root);
    }
    clocks_and_signals();
    select_waits();
    select_after_hangup();
    shutdown_wakes_readers();
    waits_keep_their_file();
    waits_for_signals();
    resource_usage();
    shared_past_eof();
    truncated_mapping();
    remap_probe();
    signals_in_long_calls();
    remap_under_mprotect();
    remap_moves();
    splices();
    int_arguments();
    vdso_clocks();
    return 0;
}
