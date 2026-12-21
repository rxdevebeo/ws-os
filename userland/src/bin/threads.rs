//! Этап 3: потоки — clone, futex (мьютекс и join через CLONE_CHILD_CLEARTID),
//! отдельный TLS у каждого потока, регистры XMM у каждого потока свои после
//! вытеснения, sched_yield, nanosleep, clock_gettime.
#![no_std]
#![no_main]

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wsos_userland::*;

const THREADS: usize = 4;
const INCREMENTS: u64 = 20_000;
const STACK: usize = 64 * 1024;

static LOCK: AtomicU32 = AtomicU32::new(0);
static mut COUNTER: u64 = 0;
static XMM_ERRORS: AtomicU32 = AtomicU32::new(0);
static TLS_ERRORS: AtomicU32 = AtomicU32::new(0);
static FINISHED: AtomicU64 = AtomicU64::new(0);
/// Слова CLONE_CHILD_CLEARTID: ядро записывает в них tid, потом 0 при выходе.
static CTID: [AtomicU32; THREADS] = [const { AtomicU32::new(0) }; THREADS];
static mut STACKS: [[u8; STACK]; THREADS] = [[0; STACK]; THREADS];
/// TLS потока: первое слово — номер потока (читается через fs:[0]).
static mut TLS: [[u64; 4]; THREADS] = [[0; 4]; THREADS];

fn lock() {
    // Мьютекс на futex: 0 — свободен, 1 — занят.
    while LOCK.swap(1, Ordering::Acquire) != 0 {
        futex_wait(&LOCK, 1);
    }
}

fn unlock() {
    LOCK.store(0, Ordering::Release);
    futex_wake(&LOCK, 1);
}

extern "C" fn worker(index: usize) -> ! {
    // TLS: fs:[0] — свой номер.
    let mine: u64;
    // SAFETY: FS указывает на TLS этого потока (CLONE_SETTLS).
    unsafe { asm!("mov {}, fs:[0]", out(reg) mine) };
    if mine != index as u64 {
        TLS_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    // XMM: своё значение в xmm0, долгое вычисление (вытеснение другими
    // потоками), потом проверка, что значение не тронуто.
    let pattern = 0x1111_1111_1111_1111u64 * (index as u64 + 1);
    for _ in 0..3 {
        // SAFETY: только регистры xmm0 и rax.
        unsafe { asm!("movq xmm0, {}", in(reg) pattern, out("xmm0") _) };
        let mut x = 0u64;
        for i in 0..2_000_000u64 {
            x = x.wrapping_add(i ^ pattern);
        }
        core::hint::black_box(x);
        let back: u64;
        // SAFETY: читаем xmm0, записанный выше.
        unsafe { asm!("movq {}, xmm0", out(reg) back) };
        if back != pattern {
            XMM_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }
    for _ in 0..INCREMENTS {
        lock();
        // SAFETY: COUNTER под мьютексом.
        unsafe { COUNTER += 1 };
        unlock();
    }
    FINISHED.fetch_add(1, Ordering::Relaxed);
    // SAFETY: выход только этого потока.
    unsafe { syscall3(SYS_EXIT, 0, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    // SAFETY: потоки получают свои стеки и TLS; общие данные — атомарные или под мьютексом.
    unsafe {
        let main_tid = syscall3(SYS_GETTID, 0, 0, 0);
        check(main_tid > 0, b"gettid");
        for i in 0..THREADS {
            TLS[i][0] = i as u64;
            let stack_top = core::ptr::addr_of_mut!(STACKS[i]) as usize + STACK;
            let tls = core::ptr::addr_of_mut!(TLS[i]) as usize;
            let tid = spawn_thread(stack_top, tls, CTID[i].as_ptr(), worker, i);
            check(tid > 0 && tid != main_tid, b"clone a thread");
        }
        // join: ждать, пока ядро не обнулит слово потока.
        for c in &CTID {
            loop {
                let v = c.load(Ordering::Acquire);
                if v == 0 {
                    break;
                }
                futex_wait(c, v);
            }
        }
        check(
            FINISHED.load(Ordering::Relaxed) == THREADS as u64,
            b"all threads finished (join via CLONE_CHILD_CLEARTID)",
        );
        check(
            COUNTER == THREADS as u64 * INCREMENTS,
            b"futex mutex keeps the counter exact",
        );
        check(
            TLS_ERRORS.load(Ordering::Relaxed) == 0,
            b"each thread has its own TLS",
        );
        check(
            XMM_ERRORS.load(Ordering::Relaxed) == 0,
            b"XMM registers survive preemption",
        );

        check(syscall3(SYS_SCHED_YIELD, 0, 0, 0) == 0, b"sched_yield");
        let t0 = clock_us(CLOCK_MONOTONIC);
        let ts = [0i64, 50_000_000];
        check(
            syscall3(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0) == 0,
            b"nanosleep 50 ms",
        );
        let slept = clock_us(CLOCK_MONOTONIC) - t0;
        check(
            (50_000..2_000_000).contains(&slept),
            b"nanosleep lasts about 50 ms",
        );
        // 2024-01-01 < сейчас < 2100-01-01.
        let now = clock_us(CLOCK_REALTIME) / 1_000_000;
        check(
            now > 1_704_067_200 && now < 4_102_444_800,
            b"CLOCK_REALTIME is a plausible date",
        );
    }
    write(1, b"threads done\n");
    exit(0)
}
