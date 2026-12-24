//! Куча (`brk`) сжимается, пока другие потоки пишут в stdout. Ядро снимает
//! страницы, только когда потоки процесса ушли с других ядер, а поток в
//! `write` уходит, лишь дописав: ничего из нужного ему держать при этом
//! нельзя, иначе ядра ждут друг друга.
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};
use wsos_userland::*;

const SYS_BRK: usize = 12;
const STACK: usize = 16 * 1024;
const WRITERS: usize = 2;
const ROUNDS: usize = 3_000;
/// Страниц, на которые куча растёт и сжимается.
const GROW: usize = 4 * 4096;

static mut STACKS: [[u8; STACK]; WRITERS] = [[0; STACK]; WRITERS];
static mut TLS: [[u64; 4]; WRITERS] = [[0; 4]; WRITERS];
static CTID: [AtomicU32; WRITERS] = [const { AtomicU32::new(0) }; WRITERS];
static STOP: AtomicU32 = AtomicU32::new(0);
static WRITES: AtomicU32 = AtomicU32::new(0);

fn brk(to: usize) -> usize {
    // SAFETY: куча — только этого потока, указателей в неё нет.
    unsafe { syscall3(SYS_BRK, to, 0, 0) as usize }
}

/// Незаконченная строка: вызов тот же, а лог не растёт.
extern "C" fn writer(_: usize) -> ! {
    while STOP.load(Ordering::Acquire) == 0 {
        write(1, b".");
        WRITES.fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: конец потока; его стек живёт всё время программы.
    unsafe { syscall3(SYS_EXIT, 0, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    for i in 0..WRITERS {
        // SAFETY: стек и TLS потока живут всё время программы.
        let tid = unsafe {
            let stack_top = core::ptr::addr_of_mut!(STACKS[i]) as usize + STACK;
            let tls = core::ptr::addr_of_mut!(TLS[i]) as usize;
            spawn_thread(stack_top, tls, CTID[i].as_ptr(), writer, i)
        };
        check(tid > 0, b"clone a thread");
    }
    while WRITES.load(Ordering::Relaxed) < 100 {
        core::hint::spin_loop();
    }
    let start = brk(0).next_multiple_of(4096);
    let mut ok = true;
    for _ in 0..ROUNDS {
        ok &= brk(start + GROW) == start + GROW;
        for page in (start..start + GROW).step_by(4096) {
            // SAFETY: страница кучи, только что выданная ядром.
            ok &= unsafe { core::ptr::read_volatile(page as *const u8) } == 0;
            // SAFETY: она же.
            unsafe { core::ptr::write_volatile(page as *mut u8, 1) };
        }
        ok &= brk(start) == start;
    }
    STOP.store(1, Ordering::Release);
    for c in &CTID {
        loop {
            let v = c.load(Ordering::Acquire);
            if v == 0 {
                break;
            }
            futex_wait(c, v);
        }
    }
    write(1, b"\n");
    check(ok, b"the heap grows with zeroes and shrinks");
    write(1, b"heap done\n");
    exit(0)
}
