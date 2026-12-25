//! Этап 11: программа на нескольких ядрах.
//!
//! - число ядер: `sched_getaffinity` и `/sys/devices/system/cpu/online` совпадают;
//! - сброс TLB: поток-читатель крутится в программе (значит, на другом ядре) и
//!   читает страницу, а главный поток подменяет её `mmap MAP_FIXED`. Ядро
//!   должно вывести читателя из программы до того, как освободит старый кадр:
//!   иначе читатель видит старую страницу по устаревшей записи TLB;
//! - параллельность: два потока считают одно и то же; время вдвоём и в
//!   одиночку — в вывод (проверяет скрипт), регистры XMM после всех переходов
//!   между ядрами — свои;
//! - futex между ядрами: два потока по очереди передают ход;
//! - срок ожидания, поставленный на другом ядре, будит вовремя, хотя CPU 0
//!   уже спит (опоздание — в вывод, проверяет скрипт);
//! - membarrier, пока другой поток крутится на другом ядре.
#![no_std]
#![no_main]

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wsos_userland::*;

const STACK: usize = 64 * 1024;
const WORKERS: usize = 2;
const SYS_READ: usize = 0;
const SYS_OPEN: usize = 2;
const SYS_SCHED_GETAFFINITY: usize = 204;
const SYS_MEMBARRIER: usize = 324;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED: usize = 8;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: usize = 16;
/// Сколько раз главный поток подменяет страницу.
const GENS: u64 = 300;
/// Работа одного потока (итераций).
const WORK: u64 = 40_000_000;
const PINGS: u32 = 2_000;
const WAITS: usize = 200;
/// Больше, чем вызовов у обмена futex выше: их сценарий сравнивает со всеми.
const NAPS: u64 = 20_000;
/// Обменов через eventfd, в каждом по шесть вызовов: запись, poll и чтение
/// у двух потоков.
const EVENTS: u64 = 5_000;
/// Кругов по восемь вызовов: случайные байты, адрес и вид сокета, запись в лог,
/// взгляд на байт без чтения, флаги файла — спросить и поставить, чтение
/// пустого соединения так, как читает Bun.
const QUERIES: u64 = 5_000;
const SYS_SOCKETPAIR: usize = 53;
const SYS_RECVFROM: usize = 45;
const SYS_FCNTL: usize = 72;
const SYS_GETSOCKNAME: usize = 51;
const SYS_GETSOCKOPT: usize = 55;
const SYS_GETRANDOM: usize = 318;
const SYS_WRITE: usize = 1;
const SYS_POLL: usize = 7;
const SYS_SCHED_YIELD: usize = 24;
const SYS_EVENTFD2: usize = 290;
const POLLIN: u64 = 1;
const POLLNVAL: u64 = 0x20;
static EVENT: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
/// Неверные ответы обмена: строка на каждый вызов заняла бы весь лог.
static EVENT_ERRORS: AtomicU32 = AtomicU32::new(0);

static mut STACKS: [[u8; STACK]; 4] = [[0; STACK]; 4];
static mut TLS: [[u64; 4]; 4] = [[0; 4]; 4];
static CTID: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
/// Счётчик `i`: начало и конец (такты TSC: без системного вызова, он сам —
/// переход на CPU 0) и время процессора потока, мкс.
static W_START: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static W_END: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static W_CPU: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Барьер старта счётчиков: сколько их в прогоне и сколько уже пришло.
static W_COUNT: AtomicU32 = AtomicU32::new(0);
static W_ARRIVED: AtomicU32 = AtomicU32::new(0);

static PAGE: AtomicU64 = AtomicU64::new(0);
static GEN: AtomicU64 = AtomicU64::new(0);
static ACK: AtomicU64 = AtomicU64::new(0);
static STALE: AtomicU64 = AtomicU64::new(0);
static XMM_ERRORS: AtomicU32 = AtomicU32::new(0);
static TURN: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicU32 = AtomicU32::new(0);
static SPINS: AtomicU64 = AtomicU64::new(0);

fn print_num(label: &[u8], v: u64) {
    let mut b = [0u8; 20];
    write(1, label);
    write(1, fmt_u64(v, &mut b));
    write(1, b"\n");
}

fn join(i: usize) {
    loop {
        let v = CTID[i].load(Ordering::Acquire);
        if v == 0 {
            break;
        }
        futex_wait(&CTID[i], v);
    }
}

fn spawn(i: usize, f: extern "C" fn(usize) -> !, arg: usize) {
    // SAFETY: стек и TLS потока `i` живут всё время программы; поток `i`
    // запускается не раньше, чем завершился прежний с тем же номером (join).
    let tid = unsafe {
        let stack_top = core::ptr::addr_of_mut!(STACKS[i]) as usize + STACK;
        let tls = core::ptr::addr_of_mut!(TLS[i]) as usize;
        spawn_thread(stack_top, tls, CTID[i].as_ptr(), f, arg)
    };
    check(tid > 0, b"clone a thread");
}

/// `poll` одного дескриптора на чтение: ответ вызова и revents.
fn poll_in(fd: u32, timeout_ms: i32) -> (isize, u64) {
    let mut p = u64::from(fd) | POLLIN << 32;
    // SAFETY: struct pollfd на стеке.
    let r = unsafe {
        syscall3(
            SYS_POLL,
            core::ptr::addr_of_mut!(p) as usize,
            1,
            timeout_ms as u32 as usize,
        )
    };
    (r as isize, p >> 48)
}

fn event_error(ok: bool) {
    if !ok {
        EVENT_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
}

fn queries() {
    let mut pair = [0u32; 2];
    // SAFETY: AF_UNIX, SOCK_STREAM, место под два номера.
    let made = unsafe { syscall6(SYS_SOCKETPAIR, 1, 1, 0, pair.as_mut_ptr() as usize, 0, 0) };
    check(made == 0, b"socketpair");
    let fd = pair[0] as usize;
    // Байт, на который ниже смотрят, не читая: так PHP проверяет соединение.
    // SAFETY: байт в статической памяти.
    let sent = unsafe { syscall3(SYS_WRITE, pair[1] as usize, b"p".as_ptr() as usize, 1) };
    check(sent == 1, b"socketpair write");
    let (mut errors, mut last) = (0u64, [0u64; 2]);
    for _ in 0..QUERIES {
        let mut random = [0u64; 2];
        let mut name = [0u16; 14];
        let (mut name_len, mut kind, mut kind_len) = (28u32, 0u32, 4u32);
        let (mut first, mut unread) = (0u8, 0u8);
        // SAFETY: буферы на стеке, их размеры переданы.
        let r = unsafe {
            [
                syscall3(SYS_GETRANDOM, random.as_mut_ptr() as usize, 16, 0),
                syscall3(
                    SYS_GETSOCKNAME,
                    fd,
                    name.as_mut_ptr() as usize,
                    core::ptr::addr_of_mut!(name_len) as usize,
                ),
                // SOL_SOCKET, SO_TYPE.
                syscall6(
                    SYS_GETSOCKOPT,
                    fd,
                    1,
                    3,
                    core::ptr::addr_of_mut!(kind) as usize,
                    core::ptr::addr_of_mut!(kind_len) as usize,
                    0,
                ),
                syscall3(SYS_WRITE, 1, b".".as_ptr() as usize, 1),
                // MSG_PEEK | MSG_DONTWAIT.
                syscall6(
                    SYS_RECVFROM,
                    fd,
                    core::ptr::addr_of_mut!(first) as usize,
                    1,
                    0x42,
                    0,
                    0,
                ),
                // F_GETFL: O_RDWR; F_SETFL.
                syscall3(SYS_FCNTL, fd, 3, 0),
                syscall3(SYS_FCNTL, fd, 4, 2),
                // MSG_DONTWAIT | MSG_NOSIGNAL: данных нет.
                syscall6(
                    SYS_RECVFROM,
                    pair[1] as usize,
                    core::ptr::addr_of_mut!(unread) as usize,
                    1,
                    0x4040,
                    0,
                    0,
                ),
            ]
        };
        let ok = r == [16, 0, 0, 1, 1, 2, 0, -11]
            && random != last
            && name[0] == 1
            && (kind, kind_len) == (1, 4)
            && first == b'p';
        errors += u64::from(!ok);
        last = random;
    }
    // SAFETY: байт на стеке.
    unsafe { syscall3(SYS_WRITE, 1, b"\n".as_ptr() as usize, 1) };
    check(errors == 0, b"random bytes, socket queries and log writes");
    print_num(b"queries ", QUERIES);
}

/// Ждёт eventfd `i` через `poll`, забирает его значение.
fn event_take(i: usize) {
    let fd = EVENT[i].load(Ordering::Relaxed);
    event_error(poll_in(fd, -1) == (1, POLLIN));
    let mut v = 0u64;
    // SAFETY: восемь байт на стеке.
    let n = unsafe {
        syscall3(
            SYS_READ,
            fd as usize,
            core::ptr::addr_of_mut!(v) as usize,
            8,
        )
    };
    event_error(n == 8 && v == 1);
}

fn event_put(i: usize) {
    let one = 1u64;
    let fd = EVENT[i].load(Ordering::Relaxed) as usize;
    // SAFETY: восемь байт на стеке.
    let n = unsafe { syscall3(SYS_WRITE, fd, core::ptr::addr_of!(one) as usize, 8) };
    event_error(n == 8);
}

extern "C" fn echo(_: usize) -> ! {
    for _ in 0..EVENTS {
        event_take(0);
        event_put(1);
    }
    thread_exit()
}

fn thread_exit() -> ! {
    // SAFETY: выход только этого потока.
    unsafe { syscall3(SYS_EXIT, 0, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

/// Число ядер из `/sys/devices/system/cpu/online` ("0" или "0-N").
fn online_cpus() -> u64 {
    let mut buf = [0u8; 32];
    // SAFETY: путь с нулём в конце, буфер на стеке.
    let n = unsafe {
        let fd = syscall3(
            SYS_OPEN,
            c"/sys/devices/system/cpu/online".as_ptr() as usize,
            0,
            0,
        );
        check(fd >= 0, b"open /sys/devices/system/cpu/online");
        syscall3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len())
    };
    check(n > 0, b"read /sys/devices/system/cpu/online");
    let text = &buf[..n as usize];
    let last = match text.iter().position(|&c| c == b'-') {
        Some(p) => &text[p + 1..],
        None => text,
    };
    let mut v = 0u64;
    for &c in last.iter().take_while(|c| c.is_ascii_digit()) {
        v = v * 10 + u64::from(c - b'0');
    }
    v + 1
}

extern "C" fn reader(_: usize) -> ! {
    let mut last = 0;
    loop {
        let g = GEN.load(Ordering::Acquire);
        if g == last {
            core::hint::spin_loop();
            continue;
        }
        // SAFETY: страница отображена главным потоком до публикации GEN.
        let v = unsafe { core::ptr::read_volatile(PAGE.load(Ordering::Relaxed) as *const u64) };
        if v != g {
            STALE.fetch_add(1, Ordering::Relaxed);
        }
        last = g;
        ACK.store(g, Ordering::Release);
        if g == GENS {
            thread_exit();
        }
    }
}

/// `n` шагов счёта, который компилятор не свернёт.
fn count(n: u64, pattern: u64) -> u64 {
    let mut x = 0u64;
    for i in 0..n {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(i ^ pattern);
    }
    x
}

extern "C" fn worker(index: usize) -> ! {
    // Старт — когда пришли все: запуск потока (`clone`, первый переход на
    // другое ядро) в замер не входит. Ожидание активное: пробуждение из futex
    // в эмуляции QEMU идёт миллисекунды и сдвигало бы старт. На одном ядре
    // ждущего вытесняет таймер.
    let n = W_COUNT.load(Ordering::Acquire);
    let gather = |all: u32| {
        W_ARRIVED.fetch_add(1, Ordering::AcqRel);
        while W_ARRIVED.load(Ordering::Acquire) < all {
            core::hint::spin_loop();
        }
    };
    gather(n);
    // Новый поток начинает на CPU 0, и другому ядру его отдают, только когда
    // он посчитал несколько миллисекунд, а CPU 0 закончил свои дела. Тот, кто
    // пришёл последним, ещё там: он переходит за время этого разогрева.
    let pattern = 0x0101_0101_0101_0101u64 * (index as u64 + 3);
    core::hint::black_box(count(WORK / 4, pattern));
    gather(2 * n);
    W_START[index].store(tsc(), Ordering::Relaxed);
    let before = clock_us(CLOCK_THREAD_CPUTIME_ID);
    // SAFETY: только xmm0.
    unsafe { asm!("movq xmm0, {}", in(reg) pattern, out("xmm0") _) };
    core::hint::black_box(count(WORK, pattern));
    W_END[index].store(tsc(), Ordering::Relaxed);
    W_CPU[index].store(
        clock_us(CLOCK_THREAD_CPUTIME_ID) - before,
        Ordering::Relaxed,
    );
    let back: u64;
    // SAFETY: читаем xmm0, записанный выше.
    unsafe { asm!("movq {}, xmm0", out(reg) back) };
    if back != pattern {
        XMM_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    thread_exit()
}

extern "C" fn ponger(_: usize) -> ! {
    for _ in 0..PINGS {
        while TURN.load(Ordering::Acquire) != 1 {
            futex_wait(&TURN, 0);
        }
        TURN.store(0, Ordering::Release);
        futex_wake(&TURN, 1);
    }
    thread_exit()
}

extern "C" fn spinner(_: usize) -> ! {
    while STOP.load(Ordering::Acquire) == 0 {
        SPINS.fetch_add(1, Ordering::Relaxed);
    }
    thread_exit()
}

/// Время `n` потоков-счётчиков, мкс.
fn timed(n: usize) -> u64 {
    W_COUNT.store(n as u32, Ordering::Release);
    W_ARRIVED.store(0, Ordering::Release);
    let (t0, c0) = (clock_us(CLOCK_MONOTONIC), tsc());
    for i in 0..n {
        spawn(i, worker, i);
    }
    for i in 0..n {
        join(i);
    }
    let (t1, c1) = (clock_us(CLOCK_MONOTONIC), tsc());
    TSC_PER_US.store((c1 - c0) / (t1 - t0).max(1), Ordering::Relaxed);
    t1 - t0
}

/// Такты TSC в микросекунде (по последнему [`timed`]).
static TSC_PER_US: AtomicU64 = AtomicU64::new(1);

fn tsc() -> u64 {
    // SAFETY: rdtsc в кольце 3 разрешён (CR4.TSD не стоит).
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    // Число ядер.
    let mut mask = 0u64;
    // SAFETY: маска на стеке, 8 байт.
    let r = unsafe { syscall3(SYS_SCHED_GETAFFINITY, 0, 8, &mut mask as *mut u64 as usize) };
    check(r == 8, b"sched_getaffinity");
    let cpus = u64::from(mask.count_ones());
    check(
        cpus == online_cpus(),
        b"sched_getaffinity matches /sys/devices/system/cpu/online",
    );
    print_num(b"cpus ", cpus);

    // Сброс TLB.
    let page = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    check(page > 0, b"mmap the shared page");
    // Прокладка: каждая подмена трогает свою страницу, чтобы освобождённый
    // кадр старой страницы ушёл сюда, а не обратно под тот же адрес.
    let spacer = mmap(
        0,
        (GENS as usize + 1) * 4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
    );
    check(spacer > 0, b"mmap the spacer");
    PAGE.store(page as u64, Ordering::Relaxed);
    spawn(0, reader, 0);
    for g in 1..=GENS {
        let r = mmap(
            page as usize,
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
        );
        // Без «ok» на каждый круг: у порта запас времени на строки программ, и
        // на медленной машине итоги в него уже не помещались.
        if r != page {
            check(false, b"mmap MAP_FIXED over the page");
        }
        // SAFETY: страница прокладки и общая страница отображены выше.
        unsafe {
            core::ptr::write_volatile(
                (spacer as usize + g as usize * 4096) as *mut u64,
                0xDEAD_0000 + g,
            );
            core::ptr::write_volatile(page as *mut u64, g);
        }
        GEN.store(g, Ordering::Release);
        while ACK.load(Ordering::Acquire) != g {
            core::hint::spin_loop();
        }
    }
    join(0);
    check(
        STALE.load(Ordering::Relaxed) == 0,
        b"no stale TLB entries after mmap MAP_FIXED",
    );
    print_num(b"remaps ", GENS);

    // Параллельность.
    let one = timed(1);
    let two = timed(WORKERS);
    // Степень параллельности (×100): время процессора счётчиков на отрезок
    // от первого начала до последнего конца. По очереди — ~100, вдвоём на
    // двух ядрах — ~200. Скорость эмуляции QEMU (TCG) плавает втрое между
    // запусками и внутри одного, а здесь она сокращается — в отличие от
    // сравнения времени «один» и «двое».
    let first = W_START[..WORKERS]
        .iter()
        .map(|v| v.load(Ordering::Relaxed))
        .min()
        .unwrap_or(0);
    let last = W_END[..WORKERS]
        .iter()
        .map(|v| v.load(Ordering::Relaxed))
        .max()
        .unwrap_or(0);
    let cpu: u64 = W_CPU[..WORKERS]
        .iter()
        .map(|v| v.load(Ordering::Relaxed))
        .sum();
    let span = (last - first) / TSC_PER_US.load(Ordering::Relaxed).max(1);
    print_num(b"parallel x100 ", cpu * 100 / span.max(1));
    let per_us = TSC_PER_US.load(Ordering::Relaxed).max(1);
    for i in 0..WORKERS {
        print_num(
            b"worker start us ",
            (W_START[i].load(Ordering::Relaxed) - first) / per_us,
        );
        print_num(
            b"worker end us ",
            (W_END[i].load(Ordering::Relaxed) - first) / per_us,
        );
        print_num(b"worker cpu us ", W_CPU[i].load(Ordering::Relaxed));
    }
    check(
        XMM_ERRORS.load(Ordering::Relaxed) == 0,
        b"XMM registers survive moves between CPUs",
    );
    print_num(b"one us ", one);
    print_num(b"two us ", two);

    // futex между ядрами.
    spawn(0, ponger, 0);
    for _ in 0..PINGS {
        TURN.store(1, Ordering::Release);
        futex_wake(&TURN, 1);
        while TURN.load(Ordering::Acquire) != 0 {
            futex_wait(&TURN, 1);
        }
    }
    join(0);
    print_num(b"pings ", u64::from(PINGS));

    // Ожидания по 1 мс, которые никто не будит: на сколько они дольше.
    let ts = [0i64, 1_000_000];
    let mut late = [0u64; WAITS];
    for slot in &mut late {
        let start = tsc();
        // SAFETY: атомарное слово и struct timespec на стеке.
        unsafe {
            syscall6(
                SYS_FUTEX,
                TURN.as_ptr() as usize,
                FUTEX_WAIT | FUTEX_PRIVATE,
                TURN.load(Ordering::Relaxed) as usize,
                ts.as_ptr() as usize,
                0,
                0,
            )
        };
        *slot = ((tsc() - start) / per_us).saturating_sub(1_000);
    }
    late.sort_unstable();
    print_num(b"late us ", late[WAITS / 2]);

    // Короткие сны: не раньше срока. Сколько их прошло мимо CPU 0, смотрит
    // сценарий по счётчику ядра.
    let mut early = 0u64;
    for i in 0..NAPS {
        let us = if i % 10 == 0 { 100 } else { 3 };
        let ts = [0i64, us * 1_000];
        let start = tsc();
        // SAFETY: struct timespec на стеке.
        let r = unsafe { syscall3(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0) };
        // Микросекунда — точность часов ядра.
        early += u64::from(r != 0 || (tsc() - start) / per_us + 1 < us as u64);
    }
    check(early == 0, b"short sleeps last as long as asked");
    print_num(b"naps ", NAPS);

    // eventfd и poll между потоками, срок poll, негодные дескрипторы.
    for e in &EVENT {
        // SAFETY: аргументы — числа.
        let fd = unsafe { syscall3(SYS_EVENTFD2, 0, 0, 0) };
        check(fd >= 0, b"eventfd2");
        e.store(fd as u32, Ordering::Relaxed);
    }
    spawn(0, echo, 0);
    for _ in 0..EVENTS {
        event_put(0);
        event_take(1);
    }
    join(0);
    check(
        EVENT_ERRORS.load(Ordering::Relaxed) == 0,
        b"every event passes through poll and eventfd",
    );
    print_num(b"events ", EVENTS);
    let empty = EVENT[0].load(Ordering::Relaxed);
    for _ in 0..3 {
        let start = tsc();
        check(poll_in(empty, 20) == (0, 0), b"poll of a silent eventfd times out");
        check((tsc() - start) / per_us >= 19_000, b"poll waits for its timeout");
        check(poll_in(empty, 0) == (0, 0), b"poll without waiting");
        check(poll_in(900, -1) == (1, POLLNVAL), b"poll reports a closed descriptor");
        check(poll_in(u32::MAX, 1) == (0, 0), b"poll skips a negative descriptor");
    }
    queries();
    // SAFETY: без аргументов.
    let yielded = (0..1_000).all(|_| unsafe { syscall3(SYS_SCHED_YIELD, 0, 0, 0) } == 0);
    check(yielded, b"sched_yield");

    // membarrier, пока другой поток в программе (на другом ядре, если есть).
    spawn(0, spinner, 0);
    let ts = [0i64, 20_000_000];
    // SAFETY: struct timespec на стеке; затем только номера команд.
    unsafe {
        syscall3(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0);
        check(
            syscall3(
                SYS_MEMBARRIER,
                MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
                0,
                0,
            ) == 0,
            b"membarrier REGISTER_PRIVATE_EXPEDITED",
        );
        let mut ok = true;
        for _ in 0..50 {
            ok &= syscall3(SYS_MEMBARRIER, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == 0;
        }
        check(ok, b"membarrier PRIVATE_EXPEDITED x50 while a thread spins");
    }
    STOP.store(1, Ordering::Release);
    join(0);
    check(
        SPINS.load(Ordering::Relaxed) > 0,
        b"the spinning thread ran",
    );
    write(1, b"smp done\n");
    exit(0)
}
