//! Профили системных вызовов: профиль программы — набор вызовов из её
//! трассы. Вызов вне профиля завершает процесс (SIGSYS); вызов из профиля,
//! которого нет в ядре, отвечает `ENOSYS`, как раньше.
//!
//! Вызов включается только тем, кому нужен: исключительные вызовы
//! ([`EXCLUSIVE`]) входят лишь в профиль своей программы, а «красные линии»
//! ([`NEVER`]) — ни в один (проверяют тесты крейта).
//!
//! Профили:
//! - `bun` — трасса Bun (musl) во всех тестах QEMU (`tools/test-bun.sh`,
//!   `test-gateway.sh`, `test-tls.sh`; команда консоли `syscalls`) и трасса
//!   glibc-сборки на Linux
//!   без `execve`, плюс вызовы за файловыми и процессными API Bun, до которых
//!   может дойти приложение (`fs.rmdir`, `fsync`, `dup`, `writev` и т. п.);
//!   блокировки `fcntl` и `flock` — только с `file_locks = true` (база SQLite
//!   в файле);
//! - `python` — CPython 3.12 (glibc) с uvicorn, uvloop, Django, SQLAlchemy,
//!   cryptography: трасса `tools/py-trace.sh`, `tools/pylibs-trace.sh` и
//!   `userland/python`, плюс вызовы стандартной библиотеки,
//!   до которых может дойти приложение. Попытки создать процесс
//!   (`subprocess`, `os.fork`, `multiprocessing`) и `io_uring` (uvloop) —
//!   тихий `ENOSYS` ([`PYTHON_QUIET`]): библиотеки обходятся без них;
//! - `node` — Node.js 24 (musl): трасса `tools/node-trace.sh` плюс вызовы за
//!   `fs`, `net`, `os`; `child_process`, `io_uring`, `fs.watch` — тихий
//!   `ENOSYS` ([`NODE_QUIET`]);
//! - `php` — PHP 8.4 (musl): трасса `tools/php-trace.sh` ([`PHP`]), запуск
//!   программ — тихий `EACCES`, `memfd_create` — `ENOSYS` ([`PHP_QUIET`]);
//! - `go` — статические программы на Go (без cgo): трасса `nats-server`,
//!   `caddy`, `litestream` плюс вызовы рантайма и стандартной библиотеки
//!   ([`GO`]); `statfs`/`fstatfs` — у него и у `native`. `os/exec` — тихий
//!   `EACCES` ([`GO_QUIET`]);
//! - `native` — статические программы musl на Rust, C, C++, Zig, Nim, Java
//!   (GraalVM native-image), C# (NativeAOT): трассы `tools/native-trace.sh`
//!   и `tools/aot-trace.sh` ([`NATIVE`]); как и `go`, без
//!   исполняемой памяти. Запуск программ — тихий `EACCES` ([`NATIVE_QUIET`]);
//! - `frankenphp` — Caddy и PHP с потоками ([`FRANKENPHP`]): вызовы `go` и `php` и таймеры с сигналом потоку;
//! - `ruby` — Ruby 3.4 (musl), Rails на Puma одним процессом ([`RUBY`]): трасса `tools/ruby-trace.sh`, исполняемая память для YJIT;
//!   запуск программ — тихий `EACCES` ([`RUBY_QUIET`]);
//! - `ssh` — процесс SSH консоли ядра; из манифеста не выбирается;
//! - `unrestricted` — без фильтра: сборки тестов (`tools/build.sh` без
//!   MANIFEST), где запускаются программы проверки слоя Linux.
//!
//! Профиль Redis (`pipe2`, `setitimer`) появится вместе с допуском Redis по
//! его трассе.

use alloc::string::String;

/// Номера и имена вызовов x86-64 (для сообщений и проверок).
pub const NAMES: &[(u16, &str)] = &[
    (0, "read"),
    (1, "write"),
    (2, "open"),
    (3, "close"),
    (4, "stat"),
    (5, "fstat"),
    (6, "lstat"),
    (7, "poll"),
    (8, "lseek"),
    (9, "mmap"),
    (10, "mprotect"),
    (11, "munmap"),
    (12, "brk"),
    (13, "rt_sigaction"),
    (14, "rt_sigprocmask"),
    (15, "rt_sigreturn"),
    (16, "ioctl"),
    (17, "pread64"),
    (18, "pwrite64"),
    (19, "readv"),
    (20, "writev"),
    (21, "access"),
    (22, "pipe"),
    (23, "select"),
    (24, "sched_yield"),
    (25, "mremap"),
    (26, "msync"),
    (27, "mincore"),
    (28, "madvise"),
    (29, "shmget"),
    (30, "shmat"),
    (31, "shmctl"),
    (32, "dup"),
    (33, "dup2"),
    (34, "pause"),
    (35, "nanosleep"),
    (36, "getitimer"),
    (37, "alarm"),
    (38, "setitimer"),
    (39, "getpid"),
    (40, "sendfile"),
    (41, "socket"),
    (42, "connect"),
    (43, "accept"),
    (44, "sendto"),
    (45, "recvfrom"),
    (46, "sendmsg"),
    (47, "recvmsg"),
    (48, "shutdown"),
    (49, "bind"),
    (50, "listen"),
    (51, "getsockname"),
    (52, "getpeername"),
    (53, "socketpair"),
    (54, "setsockopt"),
    (55, "getsockopt"),
    (56, "clone"),
    (57, "fork"),
    (58, "vfork"),
    (59, "execve"),
    (60, "exit"),
    (61, "wait4"),
    (62, "kill"),
    (63, "uname"),
    (64, "semget"),
    (65, "semop"),
    (66, "semctl"),
    (68, "msgget"),
    (69, "msgsnd"),
    (70, "msgrcv"),
    (71, "msgctl"),
    (72, "fcntl"),
    (73, "flock"),
    (74, "fsync"),
    (75, "fdatasync"),
    (76, "truncate"),
    (77, "ftruncate"),
    (78, "getdents"),
    (79, "getcwd"),
    (80, "chdir"),
    (81, "fchdir"),
    (82, "rename"),
    (83, "mkdir"),
    (84, "rmdir"),
    (85, "creat"),
    (86, "link"),
    (87, "unlink"),
    (88, "symlink"),
    (89, "readlink"),
    (90, "chmod"),
    (91, "fchmod"),
    (92, "chown"),
    (93, "fchown"),
    (94, "lchown"),
    (95, "umask"),
    (96, "gettimeofday"),
    (97, "getrlimit"),
    (98, "getrusage"),
    (99, "sysinfo"),
    (100, "times"),
    (101, "ptrace"),
    (102, "getuid"),
    (103, "syslog"),
    (104, "getgid"),
    (105, "setuid"),
    (106, "setgid"),
    (107, "geteuid"),
    (108, "getegid"),
    (109, "setpgid"),
    (110, "getppid"),
    (111, "getpgrp"),
    (112, "setsid"),
    (113, "setreuid"),
    (114, "setregid"),
    (115, "getgroups"),
    (116, "setgroups"),
    (117, "setresuid"),
    (118, "getresuid"),
    (119, "setresgid"),
    (120, "getresgid"),
    (121, "getpgid"),
    (122, "setfsuid"),
    (123, "setfsgid"),
    (124, "getsid"),
    (125, "capget"),
    (126, "capset"),
    (127, "rt_sigpending"),
    (128, "rt_sigtimedwait"),
    (129, "rt_sigqueueinfo"),
    (130, "rt_sigsuspend"),
    (131, "sigaltstack"),
    (132, "utime"),
    (133, "mknod"),
    (134, "uselib"),
    (135, "personality"),
    (136, "ustat"),
    (137, "statfs"),
    (138, "fstatfs"),
    (139, "sysfs"),
    (140, "getpriority"),
    (141, "setpriority"),
    (142, "sched_setparam"),
    (143, "sched_getparam"),
    (144, "sched_setscheduler"),
    (145, "sched_getscheduler"),
    (146, "sched_get_priority_max"),
    (147, "sched_get_priority_min"),
    (148, "sched_rr_get_interval"),
    (149, "mlock"),
    (150, "munlock"),
    (151, "mlockall"),
    (152, "munlockall"),
    (153, "vhangup"),
    (154, "modify_ldt"),
    (155, "pivot_root"),
    (156, "_sysctl"),
    (157, "prctl"),
    (158, "arch_prctl"),
    (159, "adjtimex"),
    (160, "setrlimit"),
    (161, "chroot"),
    (162, "sync"),
    (163, "acct"),
    (164, "settimeofday"),
    (165, "mount"),
    (166, "umount2"),
    (167, "swapon"),
    (168, "swapoff"),
    (169, "reboot"),
    (170, "sethostname"),
    (171, "setdomainname"),
    (172, "iopl"),
    (173, "ioperm"),
    (174, "create_module"),
    (175, "init_module"),
    (176, "delete_module"),
    (177, "get_kernel_syms"),
    (178, "query_module"),
    (179, "quotactl"),
    (180, "nfsservctl"),
    (181, "getpmsg"),
    (182, "putpmsg"),
    (183, "afs_syscall"),
    (184, "tuxcall"),
    (185, "security"),
    (186, "gettid"),
    (187, "readahead"),
    (188, "setxattr"),
    (189, "lsetxattr"),
    (190, "fsetxattr"),
    (191, "getxattr"),
    (192, "lgetxattr"),
    (193, "fgetxattr"),
    (194, "listxattr"),
    (195, "llistxattr"),
    (196, "flistxattr"),
    (197, "removexattr"),
    (198, "lremovexattr"),
    (199, "fremovexattr"),
    (200, "tkill"),
    (201, "time"),
    (202, "futex"),
    (203, "sched_setaffinity"),
    (204, "sched_getaffinity"),
    (205, "set_thread_area"),
    (206, "io_setup"),
    (207, "io_destroy"),
    (208, "io_getevents"),
    (209, "io_submit"),
    (210, "io_cancel"),
    (211, "get_thread_area"),
    (212, "lookup_dcookie"),
    (213, "epoll_create"),
    (214, "epoll_ctl_old"),
    (215, "epoll_wait_old"),
    (216, "remap_file_pages"),
    (217, "getdents64"),
    (218, "set_tid_address"),
    (219, "restart_syscall"),
    (220, "semtimedop"),
    (221, "fadvise64"),
    (222, "timer_create"),
    (223, "timer_settime"),
    (224, "timer_gettime"),
    (225, "timer_getoverrun"),
    (226, "timer_delete"),
    (227, "clock_settime"),
    (228, "clock_gettime"),
    (229, "clock_getres"),
    (230, "clock_nanosleep"),
    (231, "exit_group"),
    (232, "epoll_wait"),
    (233, "epoll_ctl"),
    (234, "tgkill"),
    (235, "utimes"),
    (236, "vserver"),
    (237, "mbind"),
    (238, "set_mempolicy"),
    (239, "get_mempolicy"),
    (240, "mq_open"),
    (241, "mq_unlink"),
    (242, "mq_timedsend"),
    (243, "mq_timedreceive"),
    (244, "mq_notify"),
    (245, "mq_getsetattr"),
    (246, "kexec_load"),
    (247, "waitid"),
    (248, "add_key"),
    (249, "request_key"),
    (250, "keyctl"),
    (251, "ioprio_set"),
    (252, "ioprio_get"),
    (253, "inotify_init"),
    (254, "inotify_add_watch"),
    (255, "inotify_rm_watch"),
    (256, "migrate_pages"),
    (257, "openat"),
    (258, "mkdirat"),
    (259, "mknodat"),
    (260, "fchownat"),
    (261, "futimesat"),
    (262, "newfstatat"),
    (263, "unlinkat"),
    (264, "renameat"),
    (265, "linkat"),
    (266, "symlinkat"),
    (267, "readlinkat"),
    (268, "fchmodat"),
    (269, "faccessat"),
    (270, "pselect6"),
    (271, "ppoll"),
    (272, "unshare"),
    (273, "set_robust_list"),
    (274, "get_robust_list"),
    (275, "splice"),
    (276, "tee"),
    (277, "sync_file_range"),
    (278, "vmsplice"),
    (279, "move_pages"),
    (280, "utimensat"),
    (281, "epoll_pwait"),
    (282, "signalfd"),
    (283, "timerfd_create"),
    (284, "eventfd"),
    (285, "fallocate"),
    (286, "timerfd_settime"),
    (287, "timerfd_gettime"),
    (288, "accept4"),
    (289, "signalfd4"),
    (290, "eventfd2"),
    (291, "epoll_create1"),
    (292, "dup3"),
    (293, "pipe2"),
    (294, "inotify_init1"),
    (295, "preadv"),
    (296, "pwritev"),
    (297, "rt_tgsigqueueinfo"),
    (298, "perf_event_open"),
    (299, "recvmmsg"),
    (300, "fanotify_init"),
    (301, "fanotify_mark"),
    (302, "prlimit64"),
    (303, "name_to_handle_at"),
    (304, "open_by_handle_at"),
    (305, "clock_adjtime"),
    (306, "syncfs"),
    (307, "sendmmsg"),
    (308, "setns"),
    (309, "getcpu"),
    (310, "process_vm_readv"),
    (311, "process_vm_writev"),
    (312, "kcmp"),
    (313, "finit_module"),
    (314, "sched_setattr"),
    (315, "sched_getattr"),
    (316, "renameat2"),
    (317, "seccomp"),
    (318, "getrandom"),
    (319, "memfd_create"),
    (320, "kexec_file_load"),
    (321, "bpf"),
    (322, "execveat"),
    (323, "userfaultfd"),
    (324, "membarrier"),
    (325, "mlock2"),
    (326, "copy_file_range"),
    (327, "preadv2"),
    (328, "pwritev2"),
    (329, "pkey_mprotect"),
    (330, "pkey_alloc"),
    (331, "pkey_free"),
    (332, "statx"),
    (333, "io_pgetevents"),
    (334, "rseq"),
    (424, "pidfd_send_signal"),
    (425, "io_uring_setup"),
    (426, "io_uring_enter"),
    (427, "io_uring_register"),
    (428, "open_tree"),
    (429, "move_mount"),
    (430, "fsopen"),
    (431, "fsconfig"),
    (432, "fsmount"),
    (433, "fspick"),
    (434, "pidfd_open"),
    (435, "clone3"),
    (436, "close_range"),
    (437, "openat2"),
    (438, "pidfd_getfd"),
    (439, "faccessat2"),
    (440, "process_madvise"),
    (441, "epoll_pwait2"),
    (442, "mount_setattr"),
    (443, "quotactl_fd"),
    (444, "landlock_create_ruleset"),
    (445, "landlock_add_rule"),
    (446, "landlock_restrict_self"),
    (447, "memfd_secret"),
    (448, "process_mrelease"),
    (449, "futex_waitv"),
    (450, "set_mempolicy_home_node"),
    (451, "cachestat"),
    (452, "fchmodat2"),
    (453, "map_shadow_stack"),
    (454, "futex_wake"),
    (455, "futex_wait"),
    (456, "futex_requeue"),
    (457, "statmount"),
    (458, "listmount"),
    (459, "lsm_get_self_attr"),
    (460, "lsm_set_self_attr"),
    (461, "lsm_list_modules"),
    (462, "mseal"),
    (463, "setxattrat"),
    (464, "getxattrat"),
    (465, "listxattrat"),
    (466, "removexattrat"),
];

/// Имя вызова по номеру.
pub fn name(nr: u64) -> Option<&'static str> {
    NAMES
        .iter()
        .find(|(n, _)| u64::from(*n) == nr)
        .map(|(_, s)| *s)
}

/// Номер вызова по имени.
pub fn number(name: &str) -> Option<u16> {
    NAMES.iter().find(|(_, s)| *s == name).map(|(n, _)| *n)
}

/// Вызовы, которые входят только в профили своих программ (у вызова может
/// быть несколько строк — несколько владельцев).
pub const EXCLUSIVE: &[(&str, &str)] = &[
    ("pipe2", "redis"),
    ("pipe", "redis"),
    // uvloop (libuv) будит цикл через pipe2.
    ("pipe2", "python"),
    ("pipe", "python"),
    // Каналы пробуждения Puma и `IO.pipe`.
    ("pipe2", "ruby"),
    ("pipe", "ruby"),
    ("setitimer", "redis"),
    ("socketpair", "python"),
    ("pipe2", "node"),
    ("socketpair", "node"),
    // tokio и signal-hook принимают сигналы через пару сокетов.
    ("socketpair", "native"),
    // .NET принимает сигналы через канал; cgroup v2 ищут Java и .NET.
    ("pipe2", "native"),
    ("pipe", "native"),
    ("statfs", "native"),
    ("fstatfs", "native"),
    ("statfs", "python"),
    ("fstatfs", "python"),
    // `shutil.copy2`, `copytree` спрашивают свойства файла.
    ("listxattr", "python"),
    ("llistxattr", "python"),
    ("flistxattr", "python"),
    ("statfs", "go"),
    ("pipe2", "go"),
    ("fstatfs", "go"),
    // `max_execution_time`; `disk_free_space`.
    ("setitimer", "php"),
    ("statfs", "php"),
    ("fstatfs", "php"),
    ("statfs", "frankenphp"),
    ("fstatfs", "frankenphp"),
    // Предел времени запроса у PHP с потоками.
    ("timer_create", "frankenphp"),
    ("timer_settime", "frankenphp"),
    ("timer_delete", "frankenphp"),
    // Поток сигналов и каналы внутри сервера; свободное место под ibtmp.
    ("pipe2", "mariadb"),
    ("pipe", "mariadb"),
    ("statfs", "mariadb"),
    ("fstatfs", "mariadb"),
];

/// Красные линии: ни в одном профиле (отдельное архитектурное решение).
pub const NEVER: &[&str] = &[
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "waitid",
    // Дескрипторы чужих процессов (`os/exec` Go): процессов нет.
    "pidfd_open",
    "pidfd_send_signal",
    "pidfd_getfd",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "shmget",
    "shmat",
    "shmctl",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "unshare",
    "setns",
    "bpf",
    "perf_event_open",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "iopl",
    "ioperm",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
];

/// Вызовы профиля `bun`.
pub const BUN: &[&str] = &[
    // Трасса (QEMU, musl) и трасса glibc-сборки на Linux.
    "read",
    "write",
    "open",
    "close",
    "stat",
    "fstat",
    "poll",
    "lseek",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "ioctl",
    "pread64",
    "pwrite64",
    "access",
    "sched_yield",
    "mremap",
    "madvise",
    "getpid",
    "sendfile",
    "socket",
    "connect",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "shutdown",
    "bind",
    "listen",
    "getsockname",
    "getpeername",
    "setsockopt",
    "getsockopt",
    "clone",
    "exit",
    "uname",
    "fcntl",
    "ftruncate",
    "getcwd",
    "rename",
    "mkdir",
    "unlink",
    "symlink",
    "readlink",
    "fchmod",
    "sysinfo",
    "getuid",
    "rt_sigsuspend",
    "sigaltstack",
    "prctl",
    "arch_prctl",
    "gettid",
    "tkill",
    "futex",
    "sched_getaffinity",
    "getdents64",
    "set_tid_address",
    "clock_gettime",
    "exit_group",
    "epoll_ctl",
    "tgkill",
    "openat",
    "mkdirat",
    "newfstatat",
    "unlinkat",
    "set_robust_list",
    "fallocate",
    "accept4",
    "eventfd2",
    "epoll_create1",
    "pwritev",
    "recvmmsg",
    "prlimit64",
    "getrandom",
    "memfd_create",
    "membarrier",
    "copy_file_range",
    "statx",
    "rseq",
    "clone3",
    "close_range",
    "epoll_pwait2",
    // API Bun, до которых может дойти приложение (не встретились в трассе).
    "readv",
    "writev",
    "dup",
    "dup2",
    "dup3",
    "lstat",
    "nanosleep",
    "clock_nanosleep",
    "getppid",
    "geteuid",
    "getgid",
    "getegid",
    "getrusage",
    "getrlimit",
    "kill",
    "fsync",
    "fdatasync",
    "sendmmsg",
    "ppoll",
    "epoll_wait",
    "epoll_pwait",
    "epoll_create",
    "eventfd",
    "utimensat",
    "readlinkat",
    "renameat",
    "renameat2",
    "rmdir",
    "faccessat",
    "faccessat2",
    "umask",
    "chdir",
    "truncate",
    "link",
    "linkat",
    "symlinkat",
    "fchmodat",
    "chmod",
    "sync",
    "syncfs",
    "splice",
    "time",
    "gettimeofday",
    "clock_getres",
    "creat",
    "accept",
    "msync",
    // SQLite (bun:sqlite) меняет владельца файлов -wal и -shm; у ядра один
    // пользователь, вызов ничего не делает.
    "fchown",
    // Запись и чтение массивом буферов по позиции (bun:sqlite, Bun.write).
    "preadv",
    "pwritev2",
    "preadv2",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
];

/// Вызовы, на которые профиль `bun` отвечает `ENOSYS` без записи в лог и без
/// завершения процесса: закрепление памяти (`sodium-native`,
/// `sodium_malloc`). Подкачки у WS-OS нет, страницы и так не уходят на диск;
/// без вызова libsodium работает дальше.
/// `mseal` здесь и у
/// остальных профилей: распределитель памяти (mimalloc 3) закрывает им от
/// изменений свои таблицы, а без вызова работает дальше.
pub const BUN_QUIET: &[&str] = &["mlock", "munlock", "mseal"];

/// Вызовы профиля `bun`, которые после запечатывания ([`Profile::sealed`],
/// `seal = true` в манифесте) завершают процесс: нужны только до того, как
/// программа начала слушать порт.
///
/// Список — по трассам после готовности (5 декабря 2026: ядро пишет в лог
/// первый вызов каждого номера после старта, `kernel/src/user/mod.rs`;
/// сценарии test-manifest, test-volume, test-cache, test-bun, test-gateway,
/// test-tls — Bun под нагрузкой, SQLite на томе, Worker'ы, GC, TLS): после
/// старта встретились 60 вызовов из 137. Из остальных сюда взяты только
/// заведомо стартовые; вызовы, до которых приложение может дойти позже
/// (файловые API, `uname`, `sysinfo`, обработчики сигналов, потоки glibc —
/// `set_robust_list`, `rseq`), остаются. `listen` — новый слушающий порт
/// после старта (сервер-лазейка после RCE); `bind` остаётся: его делает
/// резолвер DNS musl для каждого запроса.
/// Вызовы, снятые запечатыванием, которые и после него завершают процесс, а
/// не отвечают `ENOSYS` (FAILURES П7): новый слушающий порт и исполняемая
/// память без файла после старта — почти всегда RCE.
pub const SEAL_FATAL: &[&str] = &["listen", "memfd_create"];

pub const BUN_STARTUP_ONLY: &[&str] = &[
    "arch_prctl",
    "set_tid_address",
    "listen",
    "chdir",
    "umask",
    "prlimit64",
    "memfd_create",
    "ioctl",
];

/// Вызовы профиля `tls` — терминатора TLS (`userland/tls-rs`: статическая
/// программа на Rust, один поток, цикл событий `mio`). Своих файлов он не
/// пишет, потоков и исполняемой памяти не создаёт ([`Profile::exec`]).
/// Список — по трассам test-tls, test-tls-set и test-h2 в QEMU
/// (`ssh HOST syscalls`), плюс вызовы тех же функций std и glibc, до которых
/// трасса могла не дойти (короткие варианты, аварийный выход).
pub const TLS: &[&str] = &[
    // Старт: glibc и std.
    "arch_prctl",
    "set_tid_address",
    "set_robust_list",
    "rseq",
    "prlimit64",
    "sched_getaffinity",
    "readlinkat",
    "poll",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    // Память (realloc).
    "brk",
    "mmap",
    "munmap",
    "mremap",
    "mprotect",
    "madvise",
    // Набор сертификатов (`/run/wsos/tls`), перечитывается по SIGHUP; лог.
    "openat",
    "read",
    "readv",
    "pread64",
    "write",
    "writev",
    "close",
    "fstat",
    "newfstatat",
    "statx",
    "lseek",
    "fcntl",
    "ioctl",
    // Сеть.
    "socket",
    "bind",
    "listen",
    "accept4",
    "connect",
    "shutdown",
    "recvfrom",
    "sendto",
    "sendmsg",
    "recvmsg",
    "getsockname",
    "getpeername",
    "getsockopt",
    "setsockopt",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
    "epoll_pwait",
    // Время, случайные числа, блокировки std.
    "clock_gettime",
    "clock_nanosleep",
    "nanosleep",
    "gettimeofday",
    "getrandom",
    "futex",
    "sched_yield",
    // Выход, в том числе `abort` при панике.
    "getpid",
    "gettid",
    "tkill",
    "tgkill",
    "exit",
    "exit_group",
];

/// Вызовы профиля `tls`, которые после запечатывания завершают процесс.
/// `socket` и `connect` остаются: соединение с входной точкой — на каждого
/// клиента.
pub const TLS_STARTUP_ONLY: &[&str] = &[
    "arch_prctl",
    "set_tid_address",
    "set_robust_list",
    "rseq",
    "prlimit64",
    "sched_getaffinity",
    "readlinkat",
    "poll",
    "sigaltstack",
    "bind",
    "listen",
    "epoll_create1",
];

/// Что программам WS-OS `wsos-out` и `wsos-acme` нужно сверх [`TLS`]: потоки и
/// свои файлы на томе. Список — по трассе самих программ и их тестов на Linux
/// (`userland/tls-rs`, 30 декабря 2026); исполняемой памяти они не создают.
pub const WSOS: &[&str] = &[
    "clone",
    "clone3",
    "fsync",
    "fdatasync",
    "getdents64",
    "mkdir",
    "rename",
    "unlink",
    "unlinkat",
    "rmdir",
];

/// Вызовы профиля `wsos`, которые запечатывание снимает. Остальное из
/// [`TLS_STARTUP_ONLY`] нужно каждому новому потоку и каждому запросу DNS.
pub const WSOS_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address", "listen"];

/// Вызовы профиля `python` — CPython 3.12 под glibc (`tools/py-rootfs.sh`).
/// Трасса на Linux: `tools/py-trace.sh` (потоки, `sqlite3`, `asyncio`,
/// `http.server`), `tools/pylibs-trace.sh` (FastAPI на uvicorn с uvloop и
/// без, Django, SQLAlchemy, cryptography, клиенты) и `userland/python`
/// (`check.py`, `api.py`, Django с миграцией) — 15 декабря 2026; плюс
/// вызовы стандартной библиотеки (`os`, `shutil`, `socket`, `signal`,
/// `time`), до которых может дойти приложение. Нет `memfd_create` (Python
/// без JIT), `statfs` (`os.statvfs` — вызов Go), `flock` — только с
/// `file_locks`.
pub const PYTHON: &[&str] = &[
    // Трасса.
    "read",
    "write",
    "close",
    "fstat",
    "poll",
    "lseek",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "ioctl",
    "pread64",
    "pwrite64",
    "access",
    "madvise",
    "dup2",
    "getpid",
    "socket",
    "connect",
    "sendto",
    "recvfrom",
    "recvmsg",
    "bind",
    "listen",
    "getsockname",
    "getpeername",
    "socketpair",
    "setsockopt",
    "getsockopt",
    "clone3",
    "exit",
    "uname",
    "fcntl",
    "fdatasync",
    "ftruncate",
    "getcwd",
    "readlink",
    "unlink",
    "getrusage",
    "getuid",
    "getgid",
    "getresgid",
    "getresuid",
    "geteuid",
    "getegid",
    "getppid",
    "prctl",
    "arch_prctl",
    "gettid",
    "futex",
    "sched_getaffinity",
    "getdents64",
    "set_tid_address",
    "exit_group",
    "epoll_wait",
    "epoll_ctl",
    "tgkill",
    "openat",
    "newfstatat",
    "set_robust_list",
    "epoll_pwait",
    "accept4",
    "eventfd2",
    "epoll_create1",
    "pipe2",
    "prlimit64",
    "getrandom",
    "statx",
    "rseq",
    "close_range",
    "readlinkat",
    "faccessat2",
    // Стандартная библиотека, до которой может дойти приложение.
    "open",
    "stat",
    "lstat",
    "pipe",
    "readv",
    "writev",
    "preadv",
    "pwritev",
    "preadv2",
    "pwritev2",
    "dup",
    "dup3",
    "sendfile",
    "sendmsg",
    "sendmmsg",
    "recvmmsg",
    "shutdown",
    "accept",
    // Потоки: glibc создаёт их clone3, старые сборки — clone; без
    // CLONE_THREAD (fork) ядро отвечает ENOSYS.
    "clone",
    "sched_yield",
    "nanosleep",
    "clock_nanosleep",
    "clock_gettime",
    "clock_getres",
    "gettimeofday",
    "time",
    "kill",
    "tkill",
    "rt_sigsuspend",
    "sigaltstack",
    "mremap",
    "msync",
    "membarrier",
    "fsync",
    "sync",
    "syncfs",
    "fallocate",
    "copy_file_range",
    "truncate",
    "rename",
    "renameat",
    "renameat2",
    "mkdir",
    "mkdirat",
    "rmdir",
    "unlinkat",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchown",
    "utimensat",
    "faccessat",
    "chdir",
    "fchdir",
    "umask",
    "sysinfo",
    "ppoll",
    // `select.select` — модуль по умолчанию у старых библиотек.
    "select",
    "pselect6",
    "epoll_create",
    "epoll_pwait2",
    "eventfd",
    // `shutil.disk_usage`.
    "statfs",
    "fstatfs",
    // `shutil.copy2`, `copytree`: отказ, кроме ENOTSUP, — ошибка копирования.
    "listxattr",
    "llistxattr",
    "flistxattr",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
    "pause", // signal.pause
];

/// Вызовы, на которые профиль `python` отвечает `ENOSYS` без записи в лог и
/// без завершения процесса: попытки запустить программу (`subprocess`,
/// `platform.processor`, `uuid.getnode`, `ctypes.util.find_library`,
/// `git rev-parse` у sentry-sdk) и `io_uring` (libuv в uvloop пробует его
/// всегда). Библиотеки обходятся без них (проверено
/// внедрением ошибок и `userland/python/check.py`). Сами вызовы остаются
/// красными линиями ([`NEVER`]): ни один профиль их не исполняет.
pub const PYTHON_QUIET: &[&str] = &[
    "mseal",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "waitid",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    // Python 3.14 пробует pidfd_open при загрузке subprocess; alarm — предел
    // времени задания у RQ, сигнал по часам не приходит.
    "pidfd_open",
    "alarm",
    // Распределитель памяти в расширениях на Rust выбирает узел NUMA.
    "mbind",
    // libffi без исполняемой памяти ищет ей замену (обратные вызовы `ctypes`).
    "memfd_create",
];

/// Вызовы профиля `python`, которые после запечатывания завершают процесс.
/// `ioctl` остаётся: `open()` в буферизованном режиме спрашивает `isatty`;
/// потоки (`clone3`, `set_robust_list`, `rseq`) — пул потоков uvicorn и
/// `asyncio.to_thread` создаёт их по запросам.
pub const PYTHON_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address", "listen"];

/// Вызовы профиля `node` — Node.js 24 под musl (`tools/node-rootfs.sh`).
/// Трасса на Linux: `tools/node-trace.sh` (`userland/node/check.mjs`:
/// файлы, потоки, HTTP, HTTP/2, TLS, `node:sqlite`, `zlib`, `crypto`) — 19
/// декабря 2026; плюс вызовы за остальным `fs`, `net` и `os`, те же, что у
/// `bun`. Нет `memfd_create`: V8 держит код в обычной памяти.
pub const NODE: &[&str] = &[
    "read",
    "write",
    "open",
    "close",
    "stat",
    "fstat",
    "poll",
    "lseek",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "ioctl",
    "pread64",
    "pwrite64",
    "access",
    "sched_yield",
    "mremap",
    "madvise",
    "getpid",
    "sendfile",
    "socket",
    "connect",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "shutdown",
    "bind",
    "listen",
    "getsockname",
    "getpeername",
    "setsockopt",
    "getsockopt",
    "clone",
    "exit",
    "uname",
    "fcntl",
    "ftruncate",
    "getcwd",
    "rename",
    "mkdir",
    "unlink",
    "symlink",
    "readlink",
    "fchmod",
    "sysinfo",
    "getuid",
    "rt_sigsuspend",
    "sigaltstack",
    "prctl",
    "arch_prctl",
    "gettid",
    "tkill",
    "futex",
    "sched_getaffinity",
    "getdents64",
    "set_tid_address",
    "clock_gettime",
    "exit_group",
    "epoll_ctl",
    "tgkill",
    "openat",
    "mkdirat",
    "newfstatat",
    "unlinkat",
    "set_robust_list",
    "fallocate",
    "accept4",
    "eventfd2",
    "epoll_create1",
    "pwritev",
    "recvmmsg",
    "prlimit64",
    "getrandom",
    "membarrier",
    "copy_file_range",
    "statx",
    "rseq",
    "clone3",
    "close_range",
    "readv",
    "writev",
    "dup",
    "dup2",
    "dup3",
    "lstat",
    "nanosleep",
    "clock_nanosleep",
    "getppid",
    "geteuid",
    "getgid",
    "getegid",
    "getrusage",
    "getrlimit",
    "kill",
    "fsync",
    "fdatasync",
    "sendmmsg",
    "ppoll",
    "epoll_wait",
    "epoll_pwait",
    "utimensat",
    "readlinkat",
    "renameat",
    "renameat2",
    "rmdir",
    "faccessat",
    "faccessat2",
    "umask",
    "chdir",
    "truncate",
    "link",
    "linkat",
    "symlinkat",
    "fchmodat",
    "chmod",
    "sync",
    "syncfs",
    "gettimeofday",
    "clock_getres",
    "accept",
    "msync",
    "fchown",
    "preadv",
    "pwritev2",
    "preadv2",
    // Пробуждение цикла событий libuv и каналы; приоритет потоков.
    "pipe2",
    "socketpair",
    "sched_getparam",
    "sched_getscheduler",
    "fchdir",
    "getgroups",
    "getpgrp",
    "getpriority",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
];

/// Вызовы, на которые профиль `node` отвечает `ENOSYS` без записи в лог и без
/// завершения процесса. `child_process` и `cluster` получают ошибку, libuv без
/// `io_uring` работает через `epoll` и пул потоков, без `capget` считает, что
/// прав нет; `fs.watch` и `fs.statfs` отвечают ошибкой.
pub const NODE_QUIET: &[&str] = &[
    "mseal",
    "fork",
    "vfork",
    "execve",
    "wait4",
    "waitid",
    "pidfd_open",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "capget",
    "statfs",
    "mlock",
    "munlock",
];

/// Вызовы профиля `node`, которые после запечатывания завершают процесс.
/// `prlimit64` и `ioctl` остаются: их делают потоки `worker_threads` и каждый
/// новый сокет.
pub const NODE_STARTUP_ONLY: &[&str] = &[
    "arch_prctl",
    "set_tid_address",
    "listen",
    "chdir",
    "fchdir",
    "umask",
];

/// Вызовы профиля `php` — PHP 8.4 под musl без ZTS (`tools/php-rootfs.sh`),
/// `php -S` и задания. Трасса на Linux: `tools/php-trace.sh`
/// (`userland/php/check.php` и WordPress на SQLite: установка, вход, REST,
/// картинка) — 19 декабря 2026; плюс вызовы за остальными функциями файлов,
/// потоков, `posix`, `sockets` и `curl`. `setitimer` — `max_execution_time`.
/// Блокировки (`flock`, `fcntl`) — с `file_locks`; OPcache без них не
/// работает.
pub const PHP: &[&str] = &[
    // Трасса.
    "accept",
    "access",
    "arch_prctl",
    "bind",
    "brk",
    "chdir",
    "chmod",
    "close",
    "connect",
    "copy_file_range",
    "dup2",
    "eventfd2",
    "exit_group",
    "fchown",
    "fcntl",
    "fstat",
    "fsync",
    "ftruncate",
    "futex",
    "getcwd",
    "getdents64",
    "getegid",
    "geteuid",
    "getgid",
    "getpid",
    "getrandom",
    "getsockname",
    "getsockopt",
    "getuid",
    "ioctl",
    "listen",
    "lseek",
    "lstat",
    "madvise",
    "membarrier",
    "mkdir",
    "mmap",
    "mprotect",
    "mremap",
    "munmap",
    "open",
    "openat",
    "poll",
    "prctl",
    "pread64",
    "pwrite64",
    "pwritev2",
    "read",
    "readlink",
    "readv",
    "recvfrom",
    "rename",
    "rmdir",
    "rt_sigaction",
    "rt_sigprocmask",
    "select",
    "sendto",
    "set_tid_address",
    "setitimer",
    "setsockopt",
    "shutdown",
    "socket",
    "stat",
    "umask",
    "uname",
    "unlink",
    "utimensat",
    "write",
    "writev",
    // Вне трассы.
    "accept4",
    "chown",
    "clock_getres",
    "clock_gettime",
    "clock_nanosleep",
    "clone",
    "dup",
    "dup3",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "exit",
    "faccessat",
    "faccessat2",
    "fallocate",
    "fchmod",
    "fchmodat",
    "fchownat",
    "fdatasync",
    "fstatfs",
    "getpeername",
    "getppid",
    "getrlimit",
    "getrusage",
    "gettid",
    "gettimeofday",
    "kill",
    "lchown",
    "link",
    "linkat",
    "mkdirat",
    "nanosleep",
    "newfstatat",
    "ppoll",
    "preadv",
    "preadv2",
    "prlimit64",
    "pselect6",
    "pwritev",
    "readlinkat",
    "recvmsg",
    "renameat",
    "renameat2",
    "rseq",
    "rt_sigpending",
    "rt_sigreturn",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "sched_getaffinity",
    "sched_yield",
    "sendfile",
    "sendmsg",
    "set_robust_list",
    "sigaltstack",
    "statfs",
    "statx",
    "symlink",
    "symlinkat",
    "sync",
    "sysinfo",
    "tgkill",
    "time",
    "tkill",
    "truncate",
    "unlinkat",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
];

/// Вызовы, на которые профиль `php` отвечает `ENOSYS` без лога и без
/// завершения: запуск программ (`exec`, `proc_open`, `mail` через sendmail —
/// с `pipe2` перед ним), группы и сеансы `posix_*`,
/// `memfd_create` (OPcache берёт файл блокировки в `/tmp`).
pub const PHP_QUIET: &[&str] = &[
    "mseal",
    "alarm",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "waitid",
    "memfd_create",
    "pipe",
    "pipe2",
    "socketpair",
    "setsid",
    "setuid",
    "setgid",
    "setpgid",
    "setgroups",
    "setresuid",
    "setresgid",
    "setreuid",
    "setregid",
    "setpriority",
    "mknod",
    "mlock",
    "munlock",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "fchdir",
    "getgroups",
    "getpgid",
    "getpgrp",
    "getpriority",
    "getsid",
    "times",
];

/// Вызовы профиля `php`, которые после запечатывания завершают процесс.
pub const PHP_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address", "listen"];

/// Вызовы профиля `go`: статические программы на Go без cgo. Трасса
/// `nats-server` 2.15.3 (JetStream в файлах), `caddy` 2.11.9 (обратный
/// прокси, статика, gzip) и `litestream` 0.5.18 (реплика SQLite) — 15
/// декабря 2026, Go 1.26–1.27; плюс вызовы рантайма и стандартной
/// библиотеки, до которых может дойти программа (`os`, `net`, `io` с
/// `sendfile`/`splice`/`copy_file_range`, `syscall`) и SQLite на чистом Go.
/// Без `memfd_create`, `mprotect` (нет cgo и JIT; программы с cgo — [`CGO`]). `flock` и блокировки `fcntl` — только с `file_locks`.
pub const GO: &[&str] = &[
    // Трасса.
    "read",
    "write",
    "writev",
    "close",
    "open",
    "openat",
    "stat",
    "lstat",
    "fstat",
    "newfstatat",
    "lseek",
    "pread64",
    "pwrite64",
    "getdents64",
    "readlinkat",
    "mkdirat",
    "unlinkat",
    "renameat",
    "fchmod",
    "fchown",
    "fchownat",
    "utimensat",
    "fsync",
    "ftruncate",
    "copy_file_range",
    "statfs",
    "fcntl",
    "ioctl",
    "mmap",
    "munmap",
    "madvise",
    "prctl",
    "arch_prctl",
    "clone",
    "futex",
    "sched_yield",
    "sched_getaffinity",
    "nanosleep",
    "getpid",
    "gettid",
    "tgkill",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "eventfd2",
    "getrandom",
    "geteuid",
    "prlimit64",
    "sysinfo",
    "uname",
    "socket",
    "bind",
    "listen",
    "accept4",
    "connect",
    "getsockname",
    "getpeername",
    "getsockopt",
    "setsockopt",
    "recvfrom",
    "sendto",
    "exit_group",
    // Рантайм и стандартная библиотека вне трассы.
    "exit",
    "readv",
    "pwritev",
    "preadv",
    "sendfile",
    "splice",
    "recvmsg",
    "sendmsg",
    "shutdown",
    "dup",
    "dup3",
    "fstatfs",
    "fdatasync",
    "faccessat",
    "faccessat2",
    "fchmodat",
    "linkat",
    "symlinkat",
    "renameat2",
    "getcwd",
    "getuid",
    "getgid",
    "getegid",
    "getppid",
    "kill",
    "tkill",
    "epoll_wait",
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "gettimeofday",
    "getrlimit",
    // SQLite на чистом Go (modernc.org/sqlite — PocketBase, Memos, Grafana)
    // зовёт ядро именами libc, без `*at`; прочее — пакет `syscall`.
    "access",
    "unlink",
    "mkdir",
    "rmdir",
    "rename",
    "readlink",
    "chmod",
    "umask",
    "mremap",
    "msync",
    "fallocate",
    "getrusage",
    // `os.Pipe` и перекачка TCP → TCP через `splice` (обратный прокси).
    "pipe2",
    // Датаграммы пачками: `golang.org/x/net` (`ReadBatch`, `WriteBatch`), на
    // нём quic-go — без `recvmmsg` он закрывает сокет (Pocket ID с PostgreSQL).
    "recvmmsg",
    "sendmmsg",
    // Есть ли страница отображённого файла в памяти: VictoriaMetrics.
    "mincore",
];

/// Вызовы, на которые профиль `go` отвечает `ENOSYS` без записи в лог и без
/// завершения процесса: `os/exec` (проверка `pidfd`, `clone` без
/// `CLONE_THREAD`, `execve`, ожидание). `exec.Command` возвращает ошибку,
/// программа продолжает работу. Процессы — красная линия ([`NEVER`]).
pub const GO_QUIET: &[&str] = &[
    "mseal",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "waitid",
    "pidfd_open",
    "pidfd_send_signal",
];

/// Вызовы профиля `go`, которые после запечатывания завершают процесс. Потоки
/// Go получают TLS через `CLONE_SETTLS`, `arch_prctl` — только у первого.
/// `listen` — новые порты: перезагрузка настроек Caddy с новым адресом
/// требует `seal_keep = ["listen"]`.
pub const GO_STARTUP_ONLY: &[&str] = &["arch_prctl", "listen"];

/// Вызовы профиля `cgo` сверх `go` и `native`: программы на Go, собранные с
/// cgo (SQLite на C, `net` через libc), — динамические, под glibc или musl.
/// В них живут обе среды: рантайм Go и libc с её потоками, кучей и
/// загрузчиком. Нового исполняемого кода они не создают: `PROT_EXEC` —
/// только у отображения файлов выпуска ([`Profile::exec_files`]). Трасса —
/// Mattermost, Gotify, Authelia, Navidrome, 22 декабря 2026
/// (`tools/apps/group.py trace`).
/// Reth (27 декабря 2026) добавил вопросы о приоритете потока: ядро всегда
/// отвечает, что он обычный.
pub const CGO: &[&str] = &["rseq", "clone3", "sched_getparam", "sched_getscheduler"];

/// Вызовы профиля `native`: статические программы musl — Rust, C, C++, Zig,
/// Nim. Трасса `tools/native-trace.sh` — axum с SQLite (`userland/native`) и
/// Vaultwarden 1.37.5, 20 декабря 2026; плюс вызовы за
/// остальными функциями файлов, сокетов, потоков и сигналов libc. musl
/// пользуется старыми формами (`open`, `unlink`), Zig и `std` Rust — новыми.
/// `pwritev2` — начало каждого `pwrite` в musl. Трасса `tools/aot-trace.sh`
/// — Java (GraalVM native-image) и C# (NativeAOT), 22 декабря 2026 — добавила
/// `pipe2` (канал, через который .NET принимает сигналы: без него
/// `SIGTERM` не обработать) и `statfs` (обе среды так ищут cgroup v2). Без
/// `memfd_create`: в трассах его нет. `flock` и блокировки `fcntl` — только
/// с `file_locks`.
pub const NATIVE: &[&str] = &[
    // Трасса.
    "accept4",
    "access",
    "arch_prctl",
    "bind",
    "brk",
    "clone",
    "close",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "eventfd2",
    "exit",
    "exit_group",
    "fcntl",
    "fstat",
    "fsync",
    "ftruncate",
    "futex",
    "getcwd",
    "getegid",
    "geteuid",
    "getgid",
    "getpeername",
    "getpid",
    "getrandom",
    "getsockname",
    "gettid",
    "getuid",
    "ioctl",
    "listen",
    "lseek",
    "lstat",
    "madvise",
    "membarrier",
    "mkdir",
    "mmap",
    "mprotect",
    "munmap",
    "nanosleep",
    "open",
    "poll",
    "prctl",
    "pread64",
    "pwrite64",
    "pwritev2",
    "read",
    "readlink",
    "recvfrom",
    "rename",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sched_getaffinity",
    "sched_yield",
    "sendto",
    "set_tid_address",
    "setsockopt",
    "shutdown",
    "sigaltstack",
    "socket",
    "socketpair",
    "stat",
    "sysinfo",
    "unlink",
    "write",
    "writev",
    // Трасса Java и C#; `getcpu` на Linux идёт через vDSO и в трассу не
    // попадает (`sched_getcpu` в .NET).
    "getcpu",
    "pipe2",
    "statfs",
    // Вне трассы.
    "accept",
    "chdir",
    "chmod",
    "clock_getres",
    "clock_gettime",
    "clock_nanosleep",
    "connect",
    "copy_file_range",
    "dup",
    "dup2",
    "dup3",
    "epoll_wait",
    "faccessat",
    "faccessat2",
    "fallocate",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "fdatasync",
    "fstatfs",
    "getdents64",
    "getppid",
    "getrlimit",
    "getrusage",
    "getsockopt",
    "gettimeofday",
    "kill",
    "link",
    "linkat",
    "mkdirat",
    "mremap",
    "msync",
    "newfstatat",
    "openat",
    "pipe",
    "ppoll",
    "preadv",
    "preadv2",
    "prlimit64",
    "pselect6",
    "pwritev",
    "readlinkat",
    "readv",
    "recvmmsg",
    "recvmsg",
    "renameat",
    "renameat2",
    "rmdir",
    "rt_sigpending",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "select",
    "sendfile",
    "sendmmsg",
    "sendmsg",
    "set_robust_list",
    "splice",
    "statx",
    "symlink",
    "symlinkat",
    "tgkill",
    "time",
    // GHC с потоками держит на нём свои часы и без него не стартует
    // (cardano-node, 27 декабря 2026); Boost.Asio обходится.
    "timerfd_create",
    "timerfd_gettime",
    "timerfd_settime",
    "tkill",
    "truncate",
    "umask",
    "uname",
    "unlinkat",
    "utimensat",
    "pause",
];

/// Вызовы, на которые профиль `native` отвечает `ENOSYS` без лога и без
/// завершения: запуск программ (`std::process::Command`, `posix_spawn`,
/// `system`, `ProcessBuilder` и `Process.Start`; `clone` без `CLONE_THREAD`
/// — тоже, раз `fork` здесь), `io_uring`, слежение за файлами, закрепление
/// памяти, подсказки чтения, опрос NUMA (сборщик мусора .NET) и `openat2`:
/// wasmtime открывает им файлы модуля, а без него проходит путь по частям.
/// Ноды блокчейнов (`tools/wsos dev`, 26 декабря 2026): Bitcoin Core и его
/// ветви подмешивают в генератор случайных чисел номера группы и сеанса и
/// просят для фоновых потоков другой планировщик, `getpriority` — Stellar.
pub const NATIVE_QUIET: &[&str] = &[
    "mseal",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "waitid",
    "pidfd_open",
    "pidfd_send_signal",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "mlock",
    "munlock",
    "get_mempolicy",
    "openat2",
    "getpgid",
    "getsid",
    "getpriority",
    "sched_setscheduler",
];

/// Вызовы профиля `native`, которые после запечатывания завершают процесс или
/// отвечают `ENOSYS`: TLS первого потока и новые порты.
pub const NATIVE_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address", "listen"];

/// Вызовы профиля `frankenphp` — FrankenPHP 1.14: Caddy и PHP с потоками в
/// одном файле под glibc. Трасса `tools/frankenphp-trace.sh`
/// (WordPress, Laravel с Octane) — 24 декабря 2026; плюс
/// вызовы профилей `go` и `php` вне неё. `timer_create` с сигналом потоку —
/// предел времени запроса: без него PHP с потоками не стартует. Исполняемая
/// память — для JIT регулярных выражений.
pub const FRANKENPHP: &[&str] = &[
    // Трасса.
    "accept",
    "accept4",
    "access",
    "arch_prctl",
    "bind",
    "brk",
    "chdir",
    "chmod",
    "clone",
    "clone3",
    "close",
    "connect",
    "copy_file_range",
    "dup",
    "dup2",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "eventfd2",
    "exit",
    "exit_group",
    "fchmod",
    "fchown",
    "fcntl",
    "fstat",
    "fsync",
    "ftruncate",
    "futex",
    "getcwd",
    "getdents64",
    "getegid",
    "geteuid",
    "getgid",
    "getpid",
    "getrandom",
    "getsockname",
    "getsockopt",
    "gettid",
    "getuid",
    "ioctl",
    "listen",
    "lseek",
    "lstat",
    "madvise",
    "mkdir",
    "mkdirat",
    "mmap",
    "mprotect",
    "mremap",
    "munmap",
    "nanosleep",
    "newfstatat",
    "open",
    "openat",
    "poll",
    "prctl",
    "pread64",
    "prlimit64",
    "pwrite64",
    "read",
    "readlink",
    "readlinkat",
    "readv",
    "recvfrom",
    "rename",
    "renameat",
    "rmdir",
    "rseq",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sched_getaffinity",
    "sched_yield",
    "select",
    "sendto",
    "set_robust_list",
    "set_tid_address",
    "setsockopt",
    "sigaltstack",
    "socket",
    "stat",
    "statfs",
    "sysinfo",
    "tgkill",
    "timer_create",
    "timer_delete",
    "timer_settime",
    "umask",
    "uname",
    "unlink",
    "unlinkat",
    "utimensat",
    "write",
    "writev",
    // Вне трассы: `go` и `php`.
    "chown",
    "clock_getres",
    "clock_gettime",
    "clock_nanosleep",
    "dup3",
    "epoll_wait",
    "faccessat",
    "faccessat2",
    "fallocate",
    "fchmodat",
    "fchownat",
    "fdatasync",
    "fstatfs",
    "getpeername",
    "getppid",
    "getrlimit",
    "getrusage",
    "gettimeofday",
    "kill",
    "lchown",
    "link",
    "linkat",
    "membarrier",
    "ppoll",
    "preadv",
    "preadv2",
    "pselect6",
    "pwritev",
    "pwritev2",
    "recvmsg",
    "renameat2",
    "rt_sigpending",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "sendfile",
    "sendmsg",
    "shutdown",
    "splice",
    "statx",
    "symlink",
    "symlinkat",
    "sync",
    "time",
    "tkill",
    "truncate",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
];

/// Вызовы, на которые профиль `frankenphp` отвечает `ENOSYS` без лога и без
/// завершения: то же, что у `php` и `go` (`mail` через sendmail, `exec`,
/// файл блокировки OPcache, `times`).
pub const FRANKENPHP_QUIET: &[&str] = &[
    "mseal",
    "alarm",
    "execve",
    "execveat",
    "fchdir",
    "fork",
    "getgroups",
    "getpgid",
    "getpgrp",
    "getpriority",
    "getsid",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "memfd_create",
    "mknod",
    "mlock",
    "munlock",
    "pidfd_open",
    "pidfd_send_signal",
    "pipe",
    "pipe2",
    "setgid",
    "setgroups",
    "setpgid",
    "setpriority",
    "setregid",
    "setresgid",
    "setresuid",
    "setreuid",
    "setsid",
    "setuid",
    "socketpair",
    "times",
    "vfork",
    "wait4",
    "waitid",
];

/// Вызовы профиля `frankenphp`, которые после запечатывания завершают процесс
/// или отвечают `ENOSYS`.
pub const FRANKENPHP_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address", "listen"];

/// Вызовы профиля `ruby` — Ruby 3.4 под musl одним процессом с потоками
/// (`tools/ruby-rootfs.sh`). Трасса `tools/ruby-trace.sh` (расширения, `rails
/// db:prepare`, Puma, jemalloc, Solid Queue в потоках) — 21 декабря 2026;
/// плюс вызовы стандартной библиотеки (`File`, `IO`, `Socket`,
/// `Process`), до которых может дойти приложение. Исполняемая память — для
/// YJIT и загрузчика расширений. `flock` — только с `file_locks`.
pub const RUBY: &[&str] = &[
    // Трасса.
    "accept4",
    "access",
    "arch_prctl",
    "bind",
    "brk",
    "chdir",
    "clock_gettime",
    "clone",
    // Потоки у Ruby под glibc (сборки чужих образов).
    "clone3",
    "close",
    "connect",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "eventfd2",
    "exit",
    "exit_group",
    "faccessat2",
    "fchown",
    "fcntl",
    "fstat",
    "fsync",
    "ftruncate",
    "futex",
    "getcwd",
    "getdents64",
    "getegid",
    "geteuid",
    "getgid",
    "getresgid",
    "getresuid",
    "getpeername",
    "getpid",
    "getppid",
    "getrandom",
    "getsockname",
    "getsockopt",
    "gettid",
    "getuid",
    "ioctl",
    "listen",
    "lseek",
    "lstat",
    "madvise",
    "membarrier",
    "mkdir",
    "mmap",
    "mprotect",
    "mremap",
    "munmap",
    "open",
    "openat",
    "pipe",
    "pipe2",
    "poll",
    "ppoll",
    "prctl",
    "pread64",
    "prlimit64",
    "pwrite64",
    "pwritev2",
    "read",
    "readlink",
    "recvfrom",
    "rename",
    "rmdir",
    "rseq",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sched_getaffinity",
    "select",
    "sendto",
    "set_robust_list",
    "set_tid_address",
    "setsockopt",
    "sigaltstack",
    "socket",
    "stat",
    "tkill",
    "umask",
    "uname",
    "unlink",
    "write",
    "writev",
    // Стандартная библиотека.
    "accept",
    "chmod",
    "chown",
    "clock_getres",
    "clock_nanosleep",
    "close_range",
    "copy_file_range",
    "dup",
    "dup2",
    "dup3",
    "epoll_create",
    "epoll_wait",
    "eventfd",
    "faccessat",
    "fallocate",
    "fchdir",
    "fchmod",
    "fchmodat",
    "fchownat",
    "fdatasync",
    "getrusage",
    "gettimeofday",
    "kill",
    "lchown",
    "link",
    "linkat",
    "mkdirat",
    "msync",
    "nanosleep",
    "newfstatat",
    "preadv",
    "preadv2",
    "pselect6",
    "pwritev",
    "readlinkat",
    "readv",
    "recvmsg",
    "renameat",
    "renameat2",
    "rt_sigsuspend",
    "sched_yield",
    "sendfile",
    // DNS у glibc (Ruby из чужих образов): запросы A и AAAA разом.
    "sendmmsg",
    "sendmsg",
    "shutdown",
    "statx",
    "symlink",
    "symlinkat",
    "sync",
    "sysinfo",
    "tgkill",
    "time",
    "truncate",
    "unlinkat",
    "utimensat",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
];

/// Вызовы, на которые профиль `ruby` отвечает `ENOSYS` без лога и без
/// завершения: запуск программ (`Process.spawn`, `system`, `Process.daemon`),
/// `UNIXSocket.pair`, `Process.setpriority`, `Process.times` и другое, на что
/// Ruby бросает обычное исключение `Errno::ENOSYS`.
pub const RUBY_QUIET: &[&str] = &[
    "mseal",
    "alarm",
    "execve",
    "execveat",
    "fork",
    "fstatfs",
    "getgroups",
    "getpgid",
    "getpgrp",
    "getpriority",
    "getsid",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    // Discourse проверяет, есть ли песочница для подпроцессов.
    "landlock_create_ruleset",
    "memfd_create",
    "mlock",
    "munlock",
    "pidfd_open",
    "setgid",
    "setgroups",
    "setpgid",
    "setpriority",
    "setregid",
    "setresgid",
    "setresuid",
    "setreuid",
    "setsid",
    "setuid",
    "socketpair",
    "statfs",
    "times",
    "vfork",
    "wait4",
    "waitid",
];

/// Вызовы профиля `ruby`, которые после запечатывания завершают процесс или
/// отвечают `ENOSYS`. `listen` остаётся: Puma зовёт его дважды (`TCPServer.new`
/// и своя длина очереди), и печать успевала между ними. Чужой порт не даст
/// слушать манифест.
pub const RUBY_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address"];

/// Вызовы профиля `mariadb` — MariaDB 12.3 под glibc одним процессом с
/// потоками (`tools/mariadb-rootfs.sh`). Трасса `tools/test-mariadb.sh` от
/// пустого каталога до остановки по `SIGTERM` — 18 декабря 2026; плюс вызовы
/// InnoDB, репликации и glibc, до которых она не дошла (DDL, `ALTER`,
/// резервная копия, реплика). Блокировки файлов данных — с `file_locks`.
pub const MARIADB: &[&str] = &[
    // Трасса.
    "read",
    "write",
    "close",
    "stat",
    "fstat",
    "lstat",
    "poll",
    "lseek",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "ioctl",
    "pread64",
    "pwrite64",
    "access",
    "sched_yield",
    "msync",
    "madvise",
    "getpid",
    "socket",
    "sendto",
    "recvfrom",
    "shutdown",
    "bind",
    "listen",
    "getpeername",
    "setsockopt",
    "exit",
    "uname",
    "fcntl",
    "fdatasync",
    "getcwd",
    "chdir",
    "rename",
    "unlink",
    "readlink",
    "chmod",
    "chown",
    "umask",
    "geteuid",
    "rt_sigtimedwait",
    "prctl",
    "arch_prctl",
    "gettid",
    "futex",
    "sched_getaffinity",
    "epoll_create",
    "getdents64",
    "set_tid_address",
    "exit_group",
    "epoll_wait",
    "epoll_ctl",
    "openat",
    "newfstatat",
    "pselect6",
    "set_robust_list",
    "fallocate",
    "accept4",
    "dup3",
    "pipe2",
    "prlimit64",
    "getrandom",
    "rseq",
    "clone3",
    "faccessat2",
    // Вне трассы.
    "open",
    "readv",
    "writev",
    "preadv",
    "pwritev",
    "preadv2",
    "pwritev2",
    "fsync",
    "sync",
    "ftruncate",
    "truncate",
    "statx",
    "statfs",
    "fstatfs",
    "readlinkat",
    "faccessat",
    "mkdir",
    "mkdirat",
    "rmdir",
    "unlinkat",
    "renameat",
    "renameat2",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "utimensat",
    "copy_file_range",
    "sendfile",
    "mremap",
    "dup",
    "dup2",
    "pipe",
    "connect",
    "getsockname",
    "getsockopt",
    // DNS у glibc (источник репликации по имени): запросы A и AAAA разом.
    "sendmmsg",
    "sendmsg",
    "recvmsg",
    "accept",
    "epoll_create1",
    "epoll_pwait",
    "select",
    "ppoll",
    "eventfd2",
    "rt_sigreturn",
    "rt_sigpending",
    "rt_sigsuspend",
    "sigaltstack",
    "kill",
    "tkill",
    "tgkill",
    "clone",
    "nanosleep",
    "clock_nanosleep",
    "clock_gettime",
    "clock_getres",
    "gettimeofday",
    "time",
    "getrusage",
    "getrlimit",
    "getuid",
    "getgid",
    "getegid",
    "getppid",
    "sysinfo",
    "membarrier",
    // На Linux — vDSO, в трассу не попадает (`sched_getcpu`).
    "getcpu",
];

/// Вызовы, на которые профиль `mariadb` отвечает `ENOSYS` без записи в лог и
/// без завершения: асинхронный ввод-вывод InnoDB (сервер переходит на свои
/// потоки), запуск программ (`system()` у `wsrep` и обработчика падений).
pub const MARIADB_QUIET: &[&str] = &[
    "mseal",
    "times",
    "io_setup",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "waitid",
];

/// Вызовы профиля `mariadb`, которые после запечатывания завершают процесс:
/// потоки сервер создаёт по соединениям, остальное ему нужно всегда.
pub const MARIADB_STARTUP_ONLY: &[&str] = &["arch_prctl", "set_tid_address", "listen"];

/// Процесс SSH консоли ядра (`sshd`): его дескрипторы открыло ядро, своих он
/// не открывает и памяти не просит. Из манифеста профиль не выбирается.
pub const SSH: &[&str] = &[
    "read",
    "write",
    "poll",
    "shutdown",
    "getrandom",
    "exit_group",
];

/// Команды `fcntl` с блокировками и вызов `flock`: только с `file_locks`.
pub const FCNTL_LOCKS: &[u64] = &[5, 6, 7, 36, 37, 38];
const FLOCK: u64 = 73;
/// Подсказки о чтении файла: ничего не открывают, а отказ на них программа
/// принимает за сбой диска. Есть в каждом профиле программ. `readahead` зовут
/// RocksDB (Zcash) и Pebble (geth) — не при старте, а позже.
const READ_HINTS: &[&str] = &["fadvise64", "readahead"];
/// Слежение за файлами: в ядре — только за файлами выпуска (`inotify.rs`), где
/// событий не бывает. Есть в каждом профиле программ: ASP.NET Core, watchdog,
/// fsnotify и `fs.watch` просят его при старте.
const WATCHES: &[&str] = &["inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch"];
const FCNTL: u64 = 72;

/// Профиль процесса: битовая карта разрешённых номеров.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    /// `None` — без фильтра (`unrestricted`).
    allowed: Option<[u64; 8]>,
    pub file_locks: bool,
    /// Можно ли создавать исполняемую память (`PROT_EXEC` у `mmap` и
    /// `mprotect`): нужна JIT и динамическому загрузчику, не статической
    /// программе.
    pub exec: bool,
    /// Исполняемыми бывают только отображения файлов выпуска: динамическому
    /// загрузчику хватает, а новый код в памяти или в `/data` не запустить.
    /// Имеет смысл при `exec = false`.
    pub exec_files: bool,
    /// Вне профиля, но отказ без лога и без завершения ([`PYTHON_QUIET`]).
    quiet: [u64; 8],
}

/// Решение о вызове.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Вне профиля: процесс завершается (SIGSYS).
    Deny,
    /// Вне профиля, но программа обходится без вызова: `ENOSYS` без лога и
    /// без завершения ([`PYTHON_QUIET`]).
    Quiet,
}

fn bits(list: &[&str]) -> [u64; 8] {
    let mut bits = [0u64; 8];
    for n in list {
        let nr = number(n).expect("profile names are in NAMES");
        bits[usize::from(nr / 64)] |= 1 << (nr % 64);
    }
    bits
}

impl Profile {
    /// Профиль по имени из манифеста.
    pub fn named(name: &str, file_locks: bool) -> Option<Self> {
        match name {
            "bun" | "tls" | "wsos" | "python" | "node" | "php" | "go" | "cgo" | "native" | "frankenphp" | "ruby"
            | "mariadb" => {
                let (name, list, quiet) = match name {
                    "tls" => ("tls", TLS, &[][..]),
                    "wsos" => ("wsos", TLS, &[][..]),
                    "python" => ("python", PYTHON, PYTHON_QUIET),
                    "node" => ("node", NODE, NODE_QUIET),
                    "php" => ("php", PHP, PHP_QUIET),
                    "go" => ("go", GO, GO_QUIET),
                    "cgo" => ("cgo", CGO, GO_QUIET),
                    "native" => ("native", NATIVE, NATIVE_QUIET),
                    "frankenphp" => ("frankenphp", FRANKENPHP, FRANKENPHP_QUIET),
                    "ruby" => ("ruby", RUBY, RUBY_QUIET),
                    "mariadb" => ("mariadb", MARIADB, MARIADB_QUIET),
                    _ => ("bun", BUN, BUN_QUIET),
                };
                let (mut allowed, mut quiet) = (bits(list), bits(quiet));
                if name == "wsos" {
                    allowed.iter_mut().zip(bits(WSOS)).for_each(|(a, b)| *a |= b);
                } else if name != "tls" {
                    for more in [bits(READ_HINTS), bits(WATCHES)] {
                        allowed.iter_mut().zip(more).for_each(|(a, b)| *a |= b);
                    }
                }
                if name == "cgo" {
                    for more in [bits(GO), bits(NATIVE)] {
                        allowed.iter_mut().zip(more).for_each(|(a, b)| *a |= b);
                    }
                    quiet.iter_mut().zip(bits(NATIVE_QUIET)).for_each(|(a, b)| *a |= b);
                    // Тихий отказ одного списка не закрывает вызов другого.
                    quiet.iter_mut().zip(allowed).for_each(|(q, a)| *q &= !a);
                }
                if file_locks {
                    allowed[(FLOCK / 64) as usize] |= 1 << (FLOCK % 64);
                }
                Some(Self {
                    name,
                    allowed: Some(allowed),
                    file_locks,
                    exec: matches!(name, "bun" | "node" | "php" | "frankenphp" | "ruby"),
                    // Интерпретатору Python и MariaDB хватает библиотек выпуска;
                    // JIT регулярных выражений MariaDB заменяет обычный разбор.
                    exec_files: matches!(name, "cgo" | "python" | "mariadb"),
                    quiet,
                })
            }
            "unrestricted" => Some(Self::unrestricted()),
            _ => None,
        }
    }

    /// Профиль процесса SSH ([`SSH`]).
    pub fn ssh() -> Self {
        let mut bits = [0u64; 8];
        for n in SSH {
            let nr = number(n).expect("profile names are in NAMES");
            bits[usize::from(nr / 64)] |= 1 << (nr % 64);
        }
        Self {
            name: "ssh",
            allowed: Some(bits),
            file_locks: false,
            exec: false,
            exec_files: false,
            quiet: [0; 8],
        }
    }

    /// Процесс HTTP входной точки: его дескрипторы выдаёт ядро, остальное —
    /// вызов `service` (`wsos_gateway::ring3`).
    pub fn http(service: u64) -> Self {
        let mut bits = [0u64; 8];
        let calls = ["write", "epoll_wait", "mmap", "munmap", "exit_group"];
        let calls = calls.map(|c| u64::from(number(c).expect("profile names are in NAMES")));
        for nr in calls.into_iter().chain([service]) {
            bits[(nr / 64) as usize] |= 1 << (nr % 64);
        }
        Self {
            name: "http",
            allowed: Some(bits),
            file_locks: false,
            exec: false,
            exec_files: false,
            quiet: [0; 8],
        }
    }

    pub fn unrestricted() -> Self {
        Self {
            name: "unrestricted",
            allowed: None,
            file_locks: true,
            exec: true,
            exec_files: false,
            quiet: [0; 8],
        }
    }

    /// Профиль после запечатывания: без вызовов, нужных только при старте.
    /// `None` — у профиля нет запечатанного варианта (`unrestricted`).
    pub fn sealed(&self) -> Option<Self> {
        self.sealed_keeping(&[])
    }

    /// Вызовы, которые запечатывание у этого профиля снимает.
    pub fn startup_only(&self) -> &'static [&'static str] {
        match self.name {
            "bun" => BUN_STARTUP_ONLY,
            "tls" => TLS_STARTUP_ONLY,
            "wsos" => WSOS_STARTUP_ONLY,
            "python" => PYTHON_STARTUP_ONLY,
            "node" => NODE_STARTUP_ONLY,
            "php" => PHP_STARTUP_ONLY,
            "go" | "cgo" => GO_STARTUP_ONLY,
            "native" => NATIVE_STARTUP_ONLY,
            "frankenphp" => FRANKENPHP_STARTUP_ONLY,
            "ruby" => RUBY_STARTUP_ONLY,
            "mariadb" => MARIADB_STARTUP_ONLY,
            _ => &[],
        }
    }

    /// Профиль после запечатывания, но с вызовами `keep` (`seal_keep`
    /// программы, FAILURES П7).
    pub fn sealed_keeping(&self, keep: &[String]) -> Option<Self> {
        let mut bits = self.allowed?;
        for n in self
            .startup_only()
            .iter()
            .filter(|n| !keep.iter().any(|k| k == *n))
        {
            let nr = number(n).expect("profile names are in NAMES");
            bits[usize::from(nr / 64)] &= !(1 << (nr % 64));
        }
        Some(Self {
            name: self.name,
            allowed: Some(bits),
            file_locks: self.file_locks,
            exec: self.exec,
            exec_files: self.exec_files,
            quiet: self.quiet,
        })
    }

    /// Число разрешённых вызовов (`None` — без фильтра).
    pub fn count(&self) -> Option<u32> {
        self.allowed.map(|b| b.iter().map(|w| w.count_ones()).sum())
    }

    pub fn is_unrestricted(&self) -> bool {
        self.allowed.is_none()
    }

    /// Входит ли номер в профиль (без учёта аргументов).
    pub fn contains(&self, nr: u64) -> bool {
        match &self.allowed {
            None => true,
            Some(bits) => nr < 512 && bits[(nr / 64) as usize] & (1 << (nr % 64)) != 0,
        }
    }

    /// Решение о вызове `nr` с первыми аргументами (`fcntl`: команда — второй).
    pub fn check(&self, nr: u64, args: [u64; 2]) -> Verdict {
        if !self.contains(nr) {
            return if self.is_quiet(nr) {
                Verdict::Quiet
            } else {
                Verdict::Deny
            };
        }
        if nr == FCNTL && !self.file_locks && FCNTL_LOCKS.contains(&args[1]) {
            return Verdict::Deny;
        }
        Verdict::Allow
    }

    /// Снят ли вызов печатью: у профиля до неё (`self`) он разрешён с теми же
    /// аргументами. Блокировка `fcntl` без `file_locks` запрещена и до печати,
    /// хотя сам `fcntl` в профиле есть.
    pub fn dropped_by_seal(&self, nr: u64, args: [u64; 2]) -> bool {
        self.check(nr, args) == Verdict::Allow
    }

    /// Отвечает ли профиль на вызов вне себя тихим отказом ([`Verdict::Quiet`]):
    /// `EACCES` на новый процесс, на прочее `ENOSYS`.
    pub fn is_quiet(&self, nr: u64) -> bool {
        nr < 512 && self.quiet[(nr / 64) as usize] & (1 << (nr % 64)) != 0
    }

    /// Чего не хватает манифесту, если вызов `nr` вне профиля разрешает ключ:
    /// дописывается к строке об отказе.
    pub fn hint(&self, nr: u64) -> &'static str {
        if (nr == FCNTL || nr == FLOCK) && !self.file_locks {
            "; file locks need file_locks = true"
        } else {
            ""
        }
    }

    /// Номера профиля по возрастанию (для отчётов).
    pub fn numbers(&self) -> impl Iterator<Item = u64> + '_ {
        (0..512u64).filter(|&n| self.allowed.is_some() && self.contains(n))
    }
}
