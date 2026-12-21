//! Печатает длину секрета из переменной TOKEN и ждёт: программа с
//! `secret_env` для tools/test-sealing.sh.
#![no_std]
#![no_main]

use core::sync::atomic::AtomicU32;
use wsos_userland::*;

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {main}", main = sym main)
}

/// Строка C.
unsafe fn text<'a>(at: *const u8) -> &'a [u8] {
    let mut len = 0;
    // SAFETY: строка кончается нулём.
    unsafe {
        while *at.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(at, len)
    }
}

extern "C" fn main(stack: *const usize) -> ! {
    // SAFETY: ядро кладёт argc, argv и envp по соглашению System V.
    let mut env = unsafe { stack.add(1 + *stack + 1) };
    let mut value = None;
    // SAFETY: envp кончается нулевым указателем.
    unsafe {
        while *env != 0 {
            if let Some(v) = text(*env as *const u8).strip_prefix(b"TOKEN=") {
                value = Some(v);
            }
            env = env.add(1);
        }
    }
    let mut buf = [0u8; 20];
    write(1, b"token: ");
    write(1, fmt_u64(value.map_or(0, <[u8]>::len) as u64, &mut buf));
    write(1, b" bytes\n");
    static NEVER: AtomicU32 = AtomicU32::new(0);
    loop {
        futex_wait(&NEVER, 0);
    }
}
