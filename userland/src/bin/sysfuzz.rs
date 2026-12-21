//! Фаззер системных вызовов: случайные вызовы из реализованных ядром со
//! случайными аргументами. Ядро не должно паниковать ни на чём; сама
//! программа может упасть — ядро её перезапустит (сборка с WSOS_RESTART=1),
//! и новый запуск возьмёт новое зерно. `tools/test-sysfuzz.sh`.
//!
//! Аргументы — по категориям: ноль, малые числа, недавние дескрипторы,
//! указатели в рабочий буфер (в нём — слова, похожие на указатели, чтобы
//! ядро доходило до вложенных структур: iovec, msghdr), пути, края адресов,
//! указатели в код (только чтение).
//!
//! Половина вызовов — структурированные ([`structured`]): аргументы похожи на
//! настоящие, чтобы ядро проходило дальше проверки первого поля, —
//! `iovec` (до 1100 записей, длины до краёв, база у неотображённой
//! страницы), `msghdr` с `cmsg` (`SCM_RIGHTS`, неверные длины), `sockaddr`
//! (AF_INET, AF_INET6, AF_UNIX и чужие семейства, длины от 0 до 200), пути
//! из частей (`..`, `/proc/self`, длиннее `PATH_MAX`, без нуля у
//! неотображённой страницы), `ioctl` (FIONBIO, FIONREAD, терминальные),
//! `mmap`, `mremap`, `mprotect`, `munmap`, `madvise` в своей области
//! ([`ARENA`]) с флагами MAP_FIXED, MAP_SHARED, MAP_POPULATE, файлами и
//! смещениями. Сокеты создаются с верными тройками, чтобы было на чём
//! вызывать bind, connect, sendmsg.
//!
//! Сборка с `SYSFUZZ_THREADS=N`: вызывают N потоков сразу, каждый со своей
//! последовательностью, а дескрипторы, буферы аргументов и область памяти —
//! общие. На нескольких ядрах (`SMP=4`) так сталкиваются сами вызовы: файл
//! закрывают под чтением, область снимают под записью, структуру меняют,
//! пока ядро её разбирает.
//!
//! Чтобы программа не убивала себя сразу: нет exit, rt_sigreturn, clone;
//! вызовы памяти не задевают код, стек и буферы программы; stdout не
//! закрывается и в него не пишется; SIGUSR1 не перехватывается и не
//! блокируется. Сторожевой поток будит главный сигналом SIGUSR1 (EINTR),
//! если тот завис в ожидании (futex, poll, nanosleep со случайным временем);
//! остальных вызывающих — так же.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wsos_userland::*;

const SIGUSR1: usize = 10;
const SA_RESTORER: usize = 0x0400_0000;
const SYS_RT_SIGACTION: usize = 13;
const SYS_RT_SIGPROCMASK: usize = 14;
const SYS_NANOSLEEP: usize = 35;
const SYS_TGKILL: usize = 234;

/// Вызовы, которые реализует ядро (`kernel/src/user/syscall.rs`), кроме
/// exit, exit_group, rt_sigreturn, clone, clone3.
const CALLS: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 28, 32,
    33, 35, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 54, 55, 62, 63, 72, 74, 75, 76,
    77, 79, 80, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 102, 104,
    107, 108, 110, 127, 128, 130, 131, 132, 157, 158, 162, 186, 200, 201, 202, 204, 213, 217, 218, 222, 223, 226, 228,
    230, 232, 233, 234, 235, 257, 258, 260, 262, 263, 264, 265, 266, 267, 268, 269, 270, 271, 273, 275,
    280, 281, 284, 285, 288, 290, 291, 292, 299, 302, 306, 307, 316, 318, 324, 326, 332, 334, 436,
    439, 441, 452,
];

const PATHS: [&[u8]; 12] = [
    b"/tmp/f0\0",
    b"/tmp/f1\0",
    b"/tmp/d0\0",
    b"/tmp/d0/f2\0",
    b"/tmp\0",
    b"/\0",
    b"/proc/self/maps\0",
    b"/dev/null\0",
    b"\0",
    b"../..\0",
    b"/tmp/l0\0",
    b"/proc/self/stat\0",
];

/// Своя область для вызовов памяти и краёв: здесь нет ни кода, ни стека
/// программы. Последняя страница [`EDGE`] отображена, следующая — нет.
const ARENA: usize = 0x2000_0000_0000;
const ARENA_LEN: usize = 16 << 20;
const EDGE: usize = ARENA + ARENA_LEN;
const PAGE: usize = 4096;
/// Структуры, которые строит [`structured`] (iovec, msghdr, sockaddr, пути).
const BUILD_LEN: usize = 32 * 1024;
static mut BUILD: [u8; BUILD_LEN] = [0; BUILD_LEN];

const SCRATCH_LEN: usize = 64 * 1024;
static mut SCRATCH: [u8; SCRATCH_LEN] = [0; SCRATCH_LEN];
static mut WATCH_CTID: u32 = 0;
/// Вызывающих потоков: главный и ещё `THREADS - 1`.
const THREADS: usize = match option_env!("SYSFUZZ_THREADS") {
    Some(n) => n.as_bytes()[0].wrapping_sub(b'0') as usize,
    None => 1,
};
const _: () = assert!(THREADS >= 1 && THREADS <= 8, "SYSFUZZ_THREADS is 1 to 8");
/// Стеки сторожа (первый) и потоков — вдали от буферов: вызовы пишут и за
/// край [`SCRATCH`].
const STACKS: usize = 0x2100_0000_0000;
const STACK: usize = 64 * 1024;
static mut WORKER_CTIDS: [u32; THREADS] = [0; THREADS];

/// Вызывающий поток глазами сторожа.
struct Caller {
    tid: AtomicU32,
    /// Счётчик вызовов: сторож видит, что поток не продвигается.
    done: AtomicU64,
    /// Последний вызов: номер и аргументы (сторож печатает их, если поток не
    /// продвигается).
    last: [AtomicU64; 7],
}

static CALLERS: [Caller; THREADS] = [const {
    Caller {
        tid: AtomicU32::new(0),
        done: AtomicU64::new(0),
        last: [const { AtomicU64::new(0) }; 7],
    }
}; THREADS];
static SEED: AtomicU64 = AtomicU64::new(0);
/// Сторож узнал все потоки: можно вызывать.
static READY: AtomicU32 = AtomicU32::new(0);

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {main}", main = sym main)
}

#[unsafe(naked)]
extern "C" fn restorer() {
    core::arch::naked_asm!("mov eax, 15", "syscall", "ud2")
}

extern "C" fn on_usr1(_: usize) {}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn scratch() -> usize {
    &raw mut SCRATCH as usize
}

fn build() -> usize {
    &raw mut BUILD as usize
}

/// Запись в [`BUILD`] (за его пределы — молча нет).
fn put(at: usize, bytes: &[u8]) {
    if at + bytes.len() <= BUILD_LEN {
        // SAFETY: внутри своего буфера.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), (build() + at) as *mut u8, bytes.len()) };
    }
}

const PROT_RW: usize = 3;
const MAP_PRIVATE_ANON_FIXED: usize = 0x02 | 0x20 | 0x10;

/// Область [`ARENA`]: отображена целиком, страница после [`EDGE`] — нет.
/// Структурированные вызовы памяти её портят; восстанавливается при
/// [`refill`].
fn reset_arena() {
    // SAFETY: своя область, не пересекается с кодом, данными и стеком.
    unsafe {
        syscall6(SYS_MMAP, ARENA, ARENA_LEN, PROT_RW, MAP_PRIVATE_ANON_FIXED, usize::MAX, 0);
    }
    reset_edge();
}

/// Последняя страница области — для записи, следующая — без отображения:
/// перед записью строки вплотную к краю (вызовы памяти могли их поменять).
fn reset_edge() {
    // SAFETY: своя область, как в `reset_arena`.
    unsafe {
        syscall6(SYS_MMAP, EDGE - PAGE, PAGE, PROT_RW, MAP_PRIVATE_ANON_FIXED, usize::MAX, 0);
        syscall3(SYS_MUNMAP, EDGE, PAGE, 0);
    }
}

/// Указатель для данных структуры: в рабочий буфер, в область, вплотную к
/// неотображённой странице, в никуда, в ядро.
fn data_ptr(rng: &mut Rng) -> usize {
    match rng.below(8) {
        0..=2 => scratch() + rng.below((SCRATCH_LEN - 1024) as u64) as usize,
        3 => ARENA + rng.below((ARENA_LEN - PAGE) as u64) as usize,
        4 => EDGE - 1 - rng.below(64) as usize,
        5 => EDGE + rng.below(PAGE as u64) as usize,
        6 => 0,
        _ => [0xffff_8000_0000_0000, 0x7fff_ffff_f000, usize::MAX - 7, 8][rng.below(4) as usize],
    }
}

/// Длина: края, степени двойки, огромные.
fn length(rng: &mut Rng) -> usize {
    match rng.below(6) {
        0 => 0,
        1 => rng.below(64) as usize,
        2 => rng.below(70_000) as usize,
        3 => 1 << rng.below(32),
        4 => [usize::MAX, isize::MAX as usize, u32::MAX as usize, 0x7fff_f000][rng.below(4) as usize],
        _ => PAGE * rng.below(4) as usize + rng.below(3) as usize,
    }
}

/// Массив iovec в [`BUILD`] с `at`: (адрес, число записей).
fn iovec(rng: &mut Rng, at: usize) -> (usize, usize) {
    let n = match rng.below(5) {
        0 => 0,
        1 => 1,
        2 => rng.below(16) as usize,
        3 => [1023, 1024, 1025, 1100][rng.below(4) as usize],
        _ => rng.below(64) as usize,
    };
    let fits = (BUILD_LEN - at) / 16;
    for i in 0..n.min(fits) {
        let mut e = [0u8; 16];
        e[..8].copy_from_slice(&(data_ptr(rng) as u64).to_le_bytes());
        e[8..].copy_from_slice(&(length(rng) as u64).to_le_bytes());
        put(at + i * 16, &e);
    }
    (build() + at, n)
}

/// sockaddr в [`BUILD`] с `at`: (адрес, длина для вызова).
fn sockaddr(rng: &mut Rng, at: usize) -> (usize, usize) {
    let mut a = [0u8; 128];
    let family: u16 = [1, 2, 10, 2, 10, 16, 0, rng.below(64) as u16][rng.below(8) as usize];
    a[..2].copy_from_slice(&family.to_le_bytes());
    let port: u16 = [0, 80, 8080, 3000, 22, 443, rng.below(65536) as u16][rng.below(7) as usize];
    a[2..4].copy_from_slice(&port.to_be_bytes());
    let natural = match family {
        1 => {
            // AF_UNIX: путь, абстрактное имя (первый байт 0) или пусто.
            let path: &[u8] = [&b"/tmp/s0"[..], b"\0abstract", b"", b"/tmp/d0/s1", b"/proc/self/fd/0"]
                [rng.below(5) as usize];
            a[2..2 + path.len()].copy_from_slice(path);
            if rng.below(2) == 0 {
                // Без завершающего нуля до конца структуры.
                for b in a[2 + path.len()..110].iter_mut() {
                    *b = b'x';
                }
            }
            2 + path.len() + 1
        }
        2 => {
            let ip: [u8; 4] = [[127, 0, 0, 1], [0, 0, 0, 0], [255, 255, 255, 255], [10, 0, 2, 2], [224, 0, 0, 1]]
                [rng.below(5) as usize];
            a[4..8].copy_from_slice(&ip);
            16
        }
        10 => {
            let mut ip = [0u8; 16];
            match rng.below(4) {
                0 => ip[15] = 1,                                            // ::1
                1 => ip[10..16].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]), // ::ffff:127.0.0.1
                2 => ip[..2].copy_from_slice(&[0xfe, 0x80]),                // fe80::
                _ => {}
            }
            a[8..24].copy_from_slice(&ip);
            a[24..28].copy_from_slice(&(rng.below(4) as u32).to_le_bytes()); // scope id
            28
        }
        _ => rng.below(128) as usize,
    };
    put(at, &a);
    let len = match rng.below(6) {
        0..=2 => natural,
        3 => natural.saturating_sub(1),
        4 => [0, 1, 2, 110, 128, 200][rng.below(6) as usize],
        _ => length(rng),
    };
    (build() + at, len)
}

/// Имя длиннее предела (255 байт).
static LONG_NAME: [u8; 300] = [b'a'; 300];

/// Путь из частей в [`BUILD`] с `at`; иногда без нуля, вплотную к
/// неотображённой странице [`EDGE`].
fn path(rng: &mut Rng, at: usize) -> usize {
    const PARTS: [&[u8]; 16] = [
        b"tmp", b"data", b"proc", b"self", b"fd", b"..", b".", b"f0", b"d0", b"l0", b"s0", b"dev", b"null",
        b"maps", b"", b"\xff\xfe",
    ];
    let mut p = [0u8; 4200];
    let mut n = 0;
    if rng.below(4) != 0 {
        p[0] = b'/';
        n = 1;
    }
    let parts = match rng.below(4) {
        0 => rng.below(3),
        1 => rng.below(8),
        2 => rng.below(40),
        _ => 0,
    };
    for i in 0..parts {
        let part: &[u8] = if rng.below(16) == 0 {
            // Имя на пределе (255) и за ним.
            &LONG_NAME[..[255, 256, 300][rng.below(3) as usize]]
        } else {
            PARTS[rng.below(PARTS.len() as u64) as usize]
        };
        if n + part.len() + 2 >= p.len() {
            break;
        }
        if i > 0 {
            p[n] = b'/';
            n += 1;
        }
        p[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    if rng.below(16) == 0 {
        // Длиннее PATH_MAX (4096).
        while n < 4150 {
            p[n] = if n % 2 == 0 { b'/' } else { b'.' };
            n += 1;
        }
    }
    if rng.below(12) == 0 {
        // Без нуля, вплотную к неотображённой странице: копирование строки
        // из памяти программы должно кончиться EFAULT, а не чтением дальше.
        let len = n.min(PAGE);
        let dst = EDGE - len;
        reset_edge();
        // SAFETY: последняя страница области только что отображена для записи.
        unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), dst as *mut u8, len) };
        return dst;
    }
    p[n] = 0;
    put(at, &p[..n + 1]);
    build() + at
}

/// Структурированный вызов: номер и аргументы, похожие на настоящие.
fn structured(rng: &mut Rng, fds: &[usize; 8]) -> (usize, [usize; 6]) {
    let fd = |rng: &mut Rng| fds[rng.below(8) as usize];
    let a: [usize; 6];
    // Разметка BUILD: 0 — iovec, 18К — msghdr, 18,5К — cmsg, 19К — sockaddr,
    // 20К — длина адреса, 21К — путь, 26К — второй путь.
    // 31К — sigevent и itimerspec.
    let nr = match rng.below(25) {
        // Таймеры: сигнал — только SIGUSR1 сторожа (обработчик есть).
        24 => {
            const AT: usize = 31 * 1024;
            let id = [rng.below(4), rng.below(300), u64::MAX][rng.below(3) as usize] as usize;
            match rng.below(5) {
                0 => {
                    let tid = CALLERS[rng.below(THREADS as u64) as usize].tid.load(Ordering::Relaxed);
                    let sig = [SIGUSR1 as u32, SIGUSR1 as u32, 0, 65][rng.below(4) as usize];
                    let notify = [4, 4, 4, rng.below(8) as u32][rng.below(4) as usize];
                    put(AT, &rng.next().to_le_bytes());
                    for (i, v) in [sig, notify, tid].into_iter().enumerate() {
                        put(AT + 8 + i * 4, &v.to_le_bytes());
                    }
                    a = [[1, 7, 0][rng.below(3) as usize], build() + AT, data_ptr(rng), 0, 0, 0];
                    222
                }
                1 => {
                    a = [id, 0, 0, 0, 0, 0];
                    226
                }
                _ => {
                    let sec = [0, 0, 0, 1, i64::MAX as u64, u64::MAX][rng.below(6) as usize];
                    let nsec = [0, 1, rng.below(2_000_000), 1_000_000_000][rng.below(4) as usize];
                    for (i, v) in [0, u64::from(rng.below(16) == 0), sec, nsec].into_iter().enumerate() {
                        put(AT + 64 + i * 8, &v.to_le_bytes());
                    }
                    a = [id, rng.below(2) as usize, build() + AT + 64, data_ptr(rng), 0, 0];
                    223
                }
            }
        }
        // Сокеты с верными тройками: будет на чём вызывать остальное.
        0 | 1 => {
            let (d, t) = [(2, 1), (10, 1), (2, 2), (10, 2), (1, 1), (1, 2), (2, 3), (16, 3)][rng.below(8) as usize];
            let flags = [0, 0x800, 0x80000, 0x80800][rng.below(4) as usize];
            a = [d, t | flags, [0, 0, 6, 17, 1][rng.below(5) as usize], 0, 0, 0];
            41
        }
        2 | 3 => {
            let (p, l) = sockaddr(rng, 19 * 1024);
            a = [fd(rng), p, l, 0, 0, 0];
            [49, 42][rng.below(2) as usize]
        }
        4 => {
            a = [fd(rng), [0, 1, 128, 4096, usize::MAX][rng.below(5) as usize], 0, 0, 0, 0];
            50
        }
        5 => {
            // accept, getsockname, getpeername: длина адреса — по указателю.
            let len: u32 = [0, 1, 16, 28, 128, u32::MAX, 0x8000_0000][rng.below(7) as usize];
            put(20 * 1024, &len.to_le_bytes());
            let lenp = if rng.below(8) == 0 { data_ptr(rng) } else { build() + 20 * 1024 };
            a = [fd(rng), data_ptr(rng), lenp, [0, 0x800, 0x80000][rng.below(3) as usize], 0, 0];
            [43, 51, 52, 288][rng.below(4) as usize]
        }
        6 | 7 => {
            let (iov, n) = iovec(rng, 0);
            a = [fd(rng), iov, n, 0, 0, 0];
            [19, 20][rng.below(2) as usize]
        }
        8 | 9 => {
            // sendmsg / recvmsg: msghdr с адресом, iovec и cmsg.
            let (name, namelen) = if rng.below(3) == 0 { (0, 0) } else { sockaddr(rng, 19 * 1024) };
            let (iov, n) = iovec(rng, 0);
            let cmsg = build() + 18 * 1024 + 512;
            let (control, controllen) = match rng.below(4) {
                0 => (0, 0),
                1 => {
                    // SCM_RIGHTS с дескрипторами (часть — чужие числа).
                    let count = rng.below(6) as usize;
                    let len = 16 + 4 * count;
                    let mut c = [0u8; 48];
                    c[..8].copy_from_slice(&(len as u64).to_le_bytes());
                    c[8..12].copy_from_slice(&1u32.to_le_bytes()); // SOL_SOCKET
                    c[12..16].copy_from_slice(&1u32.to_le_bytes()); // SCM_RIGHTS
                    for i in 0..count {
                        c[16 + 4 * i..20 + 4 * i].copy_from_slice(&(fd(rng) as u32).to_le_bytes());
                    }
                    put(18 * 1024 + 512, &c);
                    (cmsg, (len + 7) & !7)
                }
                2 => {
                    // cmsg_len больше буфера, меньше заголовка, огромный.
                    let mut c = [0u8; 16];
                    c[..8].copy_from_slice(&([0u64, 8, 15, 4096, u64::MAX][rng.below(5) as usize]).to_le_bytes());
                    c[8..16].copy_from_slice(&rng.next().to_le_bytes());
                    put(18 * 1024 + 512, &c);
                    (cmsg, [16, 8, 0, 4096][rng.below(4) as usize])
                }
                _ => (data_ptr(rng), length(rng)),
            };
            let mut h = [0u8; 56];
            for (i, v) in [name as u64, namelen as u64, iov as u64, n as u64, control as u64, controllen as u64, 0]
                .into_iter()
                .enumerate()
            {
                h[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            put(18 * 1024, &h);
            let hp = if rng.below(10) == 0 { data_ptr(rng) } else { build() + 18 * 1024 };
            a = [fd(rng), hp, [0, 0x40, 0x4000, 0x2, 0x100][rng.below(5) as usize], 0, 0, 0];
            [46, 47][rng.below(2) as usize]
        }
        10 => {
            let (p, l) = sockaddr(rng, 19 * 1024);
            a = [fd(rng), data_ptr(rng), length(rng), [0, 0x40, 0x4000][rng.below(3) as usize], p, l];
            [44, 45][rng.below(2) as usize]
        }
        11 => {
            // setsockopt / getsockopt: уровни и имена, длины значения.
            let level = [1, 6, 0, 41, 17, rng.below(300) as usize][rng.below(6) as usize];
            let name = rng.below(80) as usize;
            let len: u32 = [0, 1, 4, 8, 16, 256, u32::MAX][rng.below(7) as usize];
            put(20 * 1024, &len.to_le_bytes());
            let get = rng.below(2) == 0;
            a = [fd(rng), level, name, data_ptr(rng), if get { build() + 20 * 1024 } else { len as usize }, 0];
            if get { 55 } else { 54 }
        }
        12 => {
            let req = [0x541b, 0x5421, 0x5401, 0x5413, 0x5451, 0x5450, 0x8912, rng.next() as usize]
                [rng.below(8) as usize];
            a = [fd(rng), req, data_ptr(rng), 0, 0, 0];
            16
        }
        13 | 14 => {
            // mmap в своей области: флаги, файлы, смещения.
            let addr = [0, ARENA + PAGE * rng.below((ARENA_LEN / PAGE) as u64) as usize, EDGE, ARENA + 1]
                [rng.below(4) as usize];
            let flags = [0x22, 0x21, 0x02, 0x01, 0x32, 0x100022, 0x8022, 0x4022, 0x20022, 0x40022, 0x12]
                [rng.below(11) as usize];
            let prot = [0, 1, 3, 5, 7, 0x0100_0000][rng.below(6) as usize];
            let len = [PAGE, 1, 3 * PAGE + 1, 1 << 20, 0, usize::MAX - PAGE, ARENA_LEN][rng.below(7) as usize];
            let off = [0, PAGE, 1, usize::MAX & !(PAGE - 1)][rng.below(4) as usize];
            let file = if flags & 0x20 != 0 { usize::MAX } else { fd(rng) };
            a = [addr, len, prot, flags, file, off];
            9
        }
        15 => {
            let addr = ARENA + PAGE * rng.below((ARENA_LEN / PAGE) as u64) as usize;
            let len = [PAGE, 2 * PAGE, 1, 1 << 20, 0][rng.below(5) as usize];
            match rng.below(5) {
                0 => {
                    a = [addr, len, [0, 1, 3, 5, 7, 0x10][rng.below(6) as usize], 0, 0, 0];
                    10
                }
                1 => {
                    a = [addr, len, 0, 0, 0, 0];
                    11
                }
                2 => {
                    // mremap: рост, перенос (MAYMOVE), на место (FIXED).
                    let to = ARENA + PAGE * rng.below((ARENA_LEN / PAGE) as u64) as usize;
                    a = [addr, len, [PAGE, 4 * PAGE, 1 << 20, 0][rng.below(4) as usize], [0, 1, 3][rng.below(3) as usize], to, 0];
                    25
                }
                3 => {
                    a = [addr, len, [0, 3, 4, 8, 9, 14, 15, 100][rng.below(8) as usize], 0, 0, 0];
                    28
                }
                _ => {
                    a = [addr, len, [1, 2, 4, 6][rng.below(4) as usize], 0, 0, 0];
                    26
                }
            }
        }
        // Пути: один или два, по относительному каталогу или AT_FDCWD.
        _ => {
            let p1 = path(rng, 21 * 1024);
            let p2 = path(rng, 26 * 1024);
            let dirfd = [usize::MAX - 99, fd(rng)][rng.below(2) as usize]; // AT_FDCWD = -100
            let flags = [0, 0o100, 0o1102, 0o200000, 0o40000, 0o4010000, 0x100, 0x200, 0x400][rng.below(9) as usize];
            let (nr, args) = match rng.below(16) {
                0 => (2, [p1, flags, 0o644, 0, 0, 0]),
                1 => (257, [dirfd, p1, flags, 0o600, 0, 0]),
                2 => (4, [p1, data_ptr(rng), 0, 0, 0, 0]),
                3 => (262, [dirfd, p1, data_ptr(rng), [0, 0x100, 0x1000][rng.below(3) as usize], 0, 0]),
                4 => (332, [dirfd, p1, [0, 0x100, 0x800][rng.below(3) as usize], 0xfff, data_ptr(rng), 0]),
                5 => (83, [p1, 0o755, 0, 0, 0, 0]),
                6 => (84, [p1, 0, 0, 0, 0, 0]),
                7 => (87, [p1, 0, 0, 0, 0, 0]),
                8 => (82, [p1, p2, 0, 0, 0, 0]),
                9 => (316, [dirfd, p1, dirfd, p2, rng.below(8) as usize, 0]),
                10 => (88, [p1, p2, 0, 0, 0, 0]),
                11 => (89, [p1, data_ptr(rng), length(rng), 0, 0, 0]),
                12 => (86, [p1, p2, 0, 0, 0, 0]),
                13 => (80, [p1, 0, 0, 0, 0, 0]),
                14 => (76, [p1, length(rng), 0, 0, 0, 0]),
                _ => (269, [dirfd, p1, rng.below(8) as usize, 0, 0, 0]),
            };
            a = args;
            nr
        }
    };
    (nr, a)
}

/// Окна, которые вызовы памяти не трогают: код, данные и стек программы.
struct Guard {
    windows: [(usize, usize); 4],
}

impl Guard {
    fn overlaps(&self, addr: usize, len: usize) -> bool {
        let end = addr.saturating_add(len.max(1));
        self.windows.iter().any(|&(a, b)| addr < b && end > a)
    }
}

fn arg(rng: &mut Rng, fds: &[usize; 8], code: usize) -> usize {
    match rng.below(10) {
        0 => 0,
        1 => rng.below(64) as usize,
        2 => fds[rng.below(8) as usize],
        3 | 4 => scratch() + rng.below((SCRATCH_LEN - 1024) as u64) as usize,
        5 => PATHS[rng.below(PATHS.len() as u64) as usize].as_ptr() as usize,
        6 => rng.next() as usize,
        7 => [
            0x7fff_ffff_f000,
            0x8000_0000_0000,
            0xffff_8000_0000_0000,
            usize::MAX,
            u32::MAX as usize,
            0x8000_0000,
            4096,
            usize::MAX - 4095,
        ][rng.below(8) as usize],
        8 => code + rng.below(4096) as usize,
        _ => 1 << rng.below(48),
    }
}

/// Слова рабочего буфера: случайные, малые или указатели в него же.
fn refill(rng: &mut Rng) {
    let base = scratch();
    for i in 0..SCRATCH_LEN / 8 {
        let v = match rng.below(4) {
            0 => rng.next(),
            1 => rng.below(4096),
            2 => (base + rng.below((SCRATCH_LEN - 1024) as u64) as usize) as u64,
            _ => 0,
        };
        // SAFETY: запись внутрь своего буфера.
        unsafe { ((base + i * 8) as *mut u64).write(v) };
    }
    reset_arena();
}

extern "C" fn watchdog(pid: usize) -> ! {
    let ts = [0u64, 20_000_000]; // 20 мс
    let mut seen = [(u64::MAX, 0u32); THREADS];
    // Номера потоков — на своём стеке: статические переменные вызовы портят.
    let tids: [usize; THREADS] = core::array::from_fn(|i| {
        loop {
            match CALLERS[i].tid.load(Ordering::Acquire) {
                0 => core::hint::spin_loop(),
                tid => return tid as usize,
            }
        }
    });
    READY.store(1, Ordering::Release);
    loop {
        // SAFETY: timespec на стеке.
        unsafe { syscall3(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0) };
        for ((caller, &tid), (last, stuck)) in CALLERS.iter().zip(&tids).zip(&mut seen) {
            let now = caller.done.load(Ordering::Relaxed);
            if now != *last {
                (*last, *stuck) = (now, 0);
                continue;
            }
            *stuck += 1;
            // Ожидание в вызове прерывается сигналом (EINTR). Секунда без
            // движения при сигналах каждые 20 мс — подозрение на потерянное
            // пробуждение в ядре: печатается вызов.
            if *stuck == 50 {
                let mut buf = [0u8; 20];
                write(1, b"sysfuzz: stuck for 1 s despite SIGUSR1 in");
                for v in &caller.last {
                    write(1, b" ");
                    write(1, fmt_u64(v.load(Ordering::Relaxed), &mut buf));
                }
                write(1, b"\n");
            }
            // SAFETY: сигнал потоку своего процесса.
            unsafe { syscall3(SYS_TGKILL, pid, tid, SIGUSR1) };
        }
    }
}

/// Структурированных вызовов и сколько из них ядро выполнило (не ошибка):
/// видно, что аргументы проходят проверки, а не отбрасываются сразу.
static STRUCTURED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn print_progress(n: u64, seed: u64) {
    let mut a = [0u8; 20];
    let mut b = [0u8; 20];
    write(1, b"sysfuzz: ");
    write(1, fmt_u64(n, &mut a));
    write(1, b" calls, seed ");
    write(1, fmt_u64(seed, &mut b));
    write(1, b", structured ");
    write(1, fmt_u64(STRUCTURED[0].load(Ordering::Relaxed), &mut a));
    write(1, b" (succeeded ");
    write(1, fmt_u64(STRUCTURED[1].load(Ordering::Relaxed), &mut b));
    write(1, b")\n");
}

extern "C" fn main(_stack: *const usize) -> ! {
    // SAFETY: простые вызовы без указателей.
    let pid = unsafe { syscall3(SYS_GETPID, 0, 0, 0) } as usize;
    // SAFETY: rdtsc доступна в кольце 3.
    let seed = unsafe { core::arch::x86_64::_rdtsc() } ^ (pid as u64) << 32 | 1;
    SEED.store(seed, Ordering::Relaxed);
    let act = [
        on_usr1 as *const () as usize,
        SA_RESTORER,
        restorer as *const () as usize,
        0,
    ];
    // SAFETY: struct kernel_sigaction на стеке.
    unsafe { syscall6(SYS_RT_SIGACTION, SIGUSR1, act.as_ptr() as usize, 0, 8, 0, 0) };
    // SAFETY: своя область; стек и слово ctid сторожа больше никем не используются.
    unsafe {
        syscall6(SYS_MMAP, STACKS, (THREADS + 1) * STACK, PROT_RW, MAP_PRIVATE_ANON_FIXED, usize::MAX, 0);
        spawn_thread(
            STACKS + STACK,
            0,
            &raw mut WATCH_CTID,
            watchdog,
            pid,
        )
    };
    refill(&mut Rng(seed));
    for (i, _) in CALLERS.iter().enumerate().skip(1) {
        // SAFETY: стек и слово ctid потока `i` больше никем не используются.
        unsafe {
            spawn_thread(
                STACKS + (i + 1) * STACK,
                0,
                &raw mut WORKER_CTIDS[i],
                fuzz,
                i,
            )
        };
    }
    fuzz(0)
}

/// Вызывает без конца; `index` — номер в [`CALLERS`].
extern "C" fn fuzz(index: usize) -> ! {
    let caller = &CALLERS[index];
    // SAFETY: вызов без указателей.
    let tid = unsafe { syscall3(SYS_GETTID, 0, 0, 0) };
    let seed = SEED.load(Ordering::Relaxed);
    let mut rng = Rng(seed.wrapping_add(index as u64 * 0x9E37_79B9_7F4A_7C16) | 1);
    let code = main as *const () as usize;
    let local = 0u8;
    let stack = &local as *const u8 as usize;
    let mib = 4 << 20;
    let guard = Guard {
        windows: [
            (code.saturating_sub(mib), code + mib),
            (scratch().saturating_sub(mib), scratch() + mib),
            (stack.saturating_sub(mib), stack.saturating_add(mib)),
            (STACKS, STACKS + (THREADS + 1) * STACK),
        ],
    };
    let mut fds = [0usize, 1, 2, 3, 4, 5, 6, 7];
    let mut n = 0u64;
    if index == 0 {
        print_progress(0, seed);
    }
    caller.tid.store(tid as u32, Ordering::Release);
    while READY.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    loop {
        let shaped = rng.below(2) == 0;
        let (nr, mut a) = if shaped {
            structured(&mut rng, &fds)
        } else {
            let nr = usize::from(CALLS[rng.below(CALLS.len() as u64) as usize]);
            let mut a = [0usize; 6];
            for v in a.iter_mut() {
                *v = arg(&mut rng, &fds, code);
            }
            (nr, a)
        };
        if !sanitize(nr, &mut a, &guard) {
            continue;
        }
        // rt_sigsuspend: случайная маска, но SIGUSR1 сторожа открыт
        // (иначе ожидание вечное — и в Linux тоже).
        let suspend_mask = rng.next() & !(1u64 << (SIGUSR1 - 1));
        if nr == 130 {
            a[0] = &suspend_mask as *const u64 as usize;
            a[1] = 8;
        }
        caller.last[0].store(nr as u64, Ordering::Relaxed);
        for (slot, v) in caller.last[1..].iter().zip(a) {
            slot.store(v as u64, Ordering::Relaxed);
        }
        // SAFETY: намеренно случайные аргументы; опасное для самой программы
        // отсеяно в sanitize, остальное — то, что ядро обязано пережить.
        let r = unsafe { syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5]) };
        if (3..1024).contains(&r) {
            fds[rng.below(8) as usize] = r as usize;
        }
        if shaped {
            STRUCTURED[0].fetch_add(1, Ordering::Relaxed);
            if r >= 0 {
                STRUCTURED[1].fetch_add(1, Ordering::Relaxed);
            }
        }
        // Маску могли поменять: SIGUSR1 сторожа должен доходить.
        let unblock = 1u64 << (SIGUSR1 - 1);
        // SAFETY: маска на стеке.
        unsafe {
            syscall6(
                SYS_RT_SIGPROCMASK,
                1,
                &unblock as *const u64 as usize,
                0,
                8,
                0,
                0,
            )
        };
        n += 1;
        caller.done.store(n, Ordering::Relaxed);
        if index != 0 {
            continue;
        }
        if n % 1024 == 0 {
            print_progress(n, seed);
        }
        if n % 4096 == 0 {
            refill(&mut rng);
        }
    }
}

/// Правит аргументы, опасные для самой программы. `false` — пропустить вызов.
fn sanitize(nr: usize, a: &mut [usize; 6], guard: &Guard) -> bool {
    const NOWHERE: usize = 1000; // несуществующий дескриптор
    let not_stdout = |fd: &mut usize| {
        if *fd == 1 || *fd == 2 {
            *fd = NOWHERE;
        }
    };
    match nr {
        // Вывод не в stdout/stderr: ядро пишет его в лог.
        1 | 18 | 20 | 44 | 46 | 307 => not_stdout(&mut a[0]),
        40 => not_stdout(&mut a[0]),
        275 | 326 => not_stdout(&mut a[2]),
        // stdout не закрывается и не подменяется.
        3 => not_stdout(&mut a[0]),
        33 | 292 => not_stdout(&mut a[1]),
        436 => a[0] = a[0].max(3),
        // Память программы: код, данные, стек.
        9 | 10 | 11 | 26 | 28 => {
            if guard.overlaps(a[0], a[1]) {
                return false;
            }
        }
        25 => {
            if guard.overlaps(a[0], a[1]) || guard.overlaps(a[4], a[2]) {
                return false;
            }
        }
        // Сигналы: SIGUSR1 остаётся у сторожа; смертельные себе не шлются.
        13 => {
            if a[0] == SIGUSR1 {
                a[0] = 12;
            }
        }
        62 | 200 => a[1] = [0, SIGUSR1, 65, a[1] | 128][a[1] % 4],
        234 => a[2] = [0, SIGUSR1, 65, a[2] | 128][a[2] % 4],
        // pselect6 со случайной маской закрыл бы SIGUSR1 сторожа навсегда.
        270 => a[5] = 0,
        _ => {}
    }
    true
}
