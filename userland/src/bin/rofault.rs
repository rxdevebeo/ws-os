//! Запись в страницу только для чтения: ядро должно завершить программу.
#![no_std]
#![no_main]

use wsos_userland::*;

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let p = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS);
    check(p > 0, b"mmap read-only");
    // SAFETY: чтение допустимо; запись — намеренная ошибка.
    unsafe {
        let v = (p as *const u8).read_volatile();
        write(1, b"rofault: writing to a read-only page\n");
        (p as *mut u8).write_volatile(v + 1);
    }
    write(1, b"rofault: not reached\n");
    exit(0)
}
