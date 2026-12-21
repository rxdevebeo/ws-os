//! Минимальная «libc» для тестовых программ: системные вызовы Linux x86-64.
#![no_std]

use core::arch::asm;

pub const SYS_WRITE: usize = 1;
pub const SYS_MMAP: usize = 9;
pub const SYS_MPROTECT: usize = 10;
pub const SYS_MUNMAP: usize = 11;
pub const SYS_BRK: usize = 12;
pub const SYS_MADVISE: usize = 28;
pub const SYS_MREMAP: usize = 25;
pub const PROT_NONE: usize = 0;
pub const PROT_READ: usize = 1;
pub const PROT_WRITE: usize = 2;
pub const PROT_EXEC: usize = 4;
pub const MAP_PRIVATE: usize = 0x02;
pub const MAP_FIXED: usize = 0x10;
pub const MAP_ANONYMOUS: usize = 0x20;
pub const MAP_NORESERVE: usize = 0x4000;
pub const MADV_DONTNEED: usize = 4;
pub const SYS_SCHED_YIELD: usize = 24;
pub const SYS_NANOSLEEP: usize = 35;
pub const SYS_CLONE: usize = 56;
pub const SYS_GETTID: usize = 186;
pub const SYS_FUTEX: usize = 202;
pub const SYS_CLOCK_GETTIME: usize = 228;
pub const FUTEX_WAIT: usize = 0;
pub const FUTEX_WAKE: usize = 1;
pub const FUTEX_PRIVATE: usize = 128;
pub const CLOCK_REALTIME: usize = 0;
pub const CLOCK_MONOTONIC: usize = 1;
pub const CLOCK_THREAD_CPUTIME_ID: usize = 3;

/// Флаги clone для потока, как у pthread_create (musl).
pub const CLONE_THREAD_FLAGS: usize =
    0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x10_0000 | 0x20_0000;

/// Создаёт поток: `f(arg)` на стеке `stack_top`, TLS `tls`; ядро обнулит
/// `*ctid` и разбудит futex, когда поток завершится (CLONE_CHILD_CLEARTID).
///
/// # Safety
/// Стек и TLS должны жить, пока жив поток; `f` не возвращается.
pub unsafe fn spawn_thread(
    stack_top: usize,
    tls: usize,
    ctid: *mut u32,
    f: extern "C" fn(usize) -> !,
    arg: usize,
) -> isize {
    let sp = (stack_top & !15) - 16;
    // SAFETY: на новом стеке — функция и аргумент для дочернего потока.
    unsafe {
        (sp as *mut usize).write(f as usize);
        ((sp + 8) as *mut usize).write(arg);
    }
    let ret: isize;
    // SAFETY: дочерний поток после syscall оказывается на новом стеке и дальше
    // выполняет только этот ассемблер: снимает f и arg и вызывает f.
    unsafe {
        asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "pop rax",
            "pop rdi",
            "and rsp, -16",
            "call rax",
            "ud2",
            "2:",
            inlateout("rax") SYS_CLONE as isize => ret,
            in("rdi") CLONE_THREAD_FLAGS,
            in("rsi") sp,
            in("rdx") ctid,
            in("r10") ctid,
            in("r8") tls,
            lateout("rcx") _, lateout("r11") _,
        );
    }
    ret
}

pub fn futex_wait(addr: &core::sync::atomic::AtomicU32, val: u32) {
    // SAFETY: адрес — живое атомарное слово.
    unsafe {
        syscall6(
            SYS_FUTEX,
            addr.as_ptr() as usize,
            FUTEX_WAIT | FUTEX_PRIVATE,
            val as usize,
            0,
            0,
            0,
        )
    };
}

pub fn futex_wake(addr: &core::sync::atomic::AtomicU32, n: usize) {
    // SAFETY: адрес — живое атомарное слово.
    unsafe {
        syscall6(
            SYS_FUTEX,
            addr.as_ptr() as usize,
            FUTEX_WAKE | FUTEX_PRIVATE,
            n,
            0,
            0,
            0,
        )
    };
}

/// Время часов в микросекундах.
pub fn clock_us(clock: usize) -> u64 {
    let mut ts = [0i64; 2];
    // SAFETY: буфер struct timespec на стеке.
    unsafe { syscall3(SYS_CLOCK_GETTIME, clock, ts.as_mut_ptr() as usize, 0) };
    ts[0] as u64 * 1_000_000 + ts[1] as u64 / 1000
}
pub const SYS_GETPID: usize = 39;
pub const SYS_EXIT: usize = 60;
pub const SYS_ARCH_PRCTL: usize = 158;
pub const SYS_EXIT_GROUP: usize = 231;
pub const ARCH_SET_FS: usize = 0x1002;
pub const ARCH_GET_FS: usize = 0x1003;

/// # Safety
/// Аргументы должны быть допустимы для вызова `n`.
pub unsafe fn syscall3(n: usize, a: usize, b: usize, c: usize) -> isize {
    let ret: isize;
    // SAFETY: соглашение Linux x86-64: rax — номер, rdi/rsi/rdx — аргументы,
    // rcx и r11 портит инструкция syscall.
    unsafe {
        asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b,
             in("rdx") c, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    ret
}

/// # Safety
/// Аргументы должны быть допустимы для вызова `n`.
pub unsafe fn syscall6(
    n: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    e: usize,
    f: usize,
) -> isize {
    let ret: isize;
    // SAFETY: соглашение Linux x86-64: четвёртый аргумент — r10, пятый — r8, шестой — r9.
    unsafe {
        asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b,
             in("rdx") c, in("r10") d, in("r8") e, in("r9") f,
             lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    ret
}

pub fn mmap(addr: usize, len: usize, prot: usize, flags: usize) -> isize {
    // SAFETY: анонимное отображение, указателей программы не передаётся.
    unsafe { syscall6(SYS_MMAP, addr, len, prot, flags, usize::MAX, 0) }
}

/// Печатает строку и завершает программу с кодом 1, если `ok` ложно.
pub fn check(ok: bool, what: &[u8]) {
    if ok {
        write(1, b"ok ");
        write(1, what);
        write(1, b"\n");
    } else {
        write(1, b"FAIL ");
        write(1, what);
        write(1, b"\n");
        exit(1);
    }
}

pub fn write(fd: usize, s: &[u8]) -> isize {
    // SAFETY: буфер и длина — из живого среза.
    unsafe { syscall3(SYS_WRITE, fd, s.as_ptr() as usize, s.len()) }
}

pub const SYS_READ: usize = 0;
pub const SYS_POLL: usize = 7;
pub const SYS_SHUTDOWN: usize = 48;
pub const SYS_GETRANDOM: usize = 318;
pub const POLLIN: u16 = 1;
pub const POLLOUT: u16 = 4;
pub const EAGAIN: isize = -11;

pub fn read(fd: usize, out: &mut [u8]) -> isize {
    // SAFETY: буфер и длина — из живого изменяемого среза.
    unsafe { syscall3(SYS_READ, fd, out.as_mut_ptr() as usize, out.len()) }
}

/// Заполняет `out` случайными байтами.
pub fn random(mut out: &mut [u8]) -> bool {
    while !out.is_empty() {
        // SAFETY: буфер и длина — из живого изменяемого среза.
        let n = unsafe { syscall3(SYS_GETRANDOM, out.as_mut_ptr() as usize, out.len(), 0) };
        if n <= 0 {
            return false;
        }
        out = &mut out[n as usize..];
    }
    true
}

/// `struct pollfd`.
#[repr(C)]
pub struct PollFd {
    fd: i32,
    events: u16,
    pub revents: u16,
}

impl PollFd {
    /// Без событий дескриптор не участвует (`fd` -1): иначе `POLLHUP`
    /// будил бы программу, которая его не ждёт.
    pub fn new(fd: usize, events: u16) -> Self {
        Self {
            fd: if events == 0 { -1 } else { fd as i32 },
            events,
            revents: 0,
        }
    }
}

/// Ждёт готовности без срока.
pub fn poll(fds: &mut [PollFd]) -> isize {
    // SAFETY: массив struct pollfd и его длина — из живого изменяемого среза.
    unsafe { syscall3(SYS_POLL, fds.as_mut_ptr() as usize, fds.len(), usize::MAX) }
}

/// Конец записи в сокет (`SHUT_WR`).
pub fn shutdown_write(fd: usize) -> isize {
    // SAFETY: вызов без указателей.
    unsafe { syscall3(SYS_SHUTDOWN, fd, 1, 0) }
}

pub fn exit(code: usize) -> ! {
    // SAFETY: exit_group не возвращается.
    unsafe { syscall3(SYS_EXIT_GROUP, code, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

/// Число в десятичном виде в буфер; возвращает занятую часть.
pub fn fmt_u64(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[i..]
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    write(2, b"panic\n");
    exit(101)
}
