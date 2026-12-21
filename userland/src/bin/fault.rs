//! Обращается по нулевому адресу: ядро должно завершить программу, а не упасть.
#![no_std]
#![no_main]

use wsos_userland::*;

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    write(1, b"fault: reading address 0\n");
    // SAFETY: намеренно недопустимое чтение — проверка обработки ядром.
    let v = unsafe { core::ptr::read_volatile(core::ptr::null::<u64>()) };
    write(1, b"fault: not reached\n");
    exit(v as usize)
}
