//! Бесконечный цикл без системных вызовов: ядро должно вытеснять программу по
//! таймеру и продолжать обслуживать сеть. Раз в ~2^28 итераций пишет точку.
#![no_std]
#![no_main]

use wsos_userland::*;

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    write(1, b"spin start\n");
    let mut i: u64 = 0;
    loop {
        i = i.wrapping_add(1);
        if i & ((1 << 28) - 1) == 0 {
            write(1, b"spin tick\n");
        }
        core::hint::black_box(i);
    }
}
