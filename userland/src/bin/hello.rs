//! Печатает строку, свои argc/argv[0], pid и проверяет TLS (arch_prctl).
#![no_std]
#![no_main]

use core::arch::asm;
use wsos_userland::*;

static mut TLS: [u64; 4] = [0; 4];

/// Точка входа: rsp указывает на argc, за ним argv[], NULL, envp[], NULL, auxv.
/// Naked: пролог обычной функции сдвинул бы rsp до того, как мы его сохраним.
#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {main}", main = sym main)
}

extern "C" fn main(stack: *const usize) -> ! {
    write(1, b"hello from user mode\n");
    // SAFETY: ядро кладёт argc и argv по соглашению System V.
    let argc = unsafe { *stack };
    let argv0 = unsafe { *(stack.add(1) as *const *const u8) };
    let mut buf = [0u8; 20];
    write(1, b"argc=");
    write(1, fmt_u64(argc as u64, &mut buf));
    write(1, b" argv0=");
    let mut len = 0;
    // SAFETY: argv[0] — строка с нулём в конце.
    while unsafe { *argv0.add(len) } != 0 {
        len += 1;
    }
    write(1, unsafe { core::slice::from_raw_parts(argv0, len) });
    // SAFETY: простой вызов без указателей.
    let pid = unsafe { syscall3(SYS_GETPID, 0, 0, 0) };
    write(1, b" pid=");
    write(1, fmt_u64(pid as u64, &mut buf));
    write(1, b"\n");

    // TLS: база FS — адрес массива; чтение fs:[8] должно дать записанное значение.
    // SAFETY: TLS — статический массив, программа однопоточная.
    unsafe {
        TLS[1] = 0x5eed;
        let base = core::ptr::addr_of!(TLS) as usize;
        syscall3(SYS_ARCH_PRCTL, ARCH_SET_FS, base, 0);
        let v: u64;
        asm!("mov {}, fs:[8]", out(reg) v);
        if v == 0x5eed {
            write(1, b"tls ok\n");
        } else {
            write(1, b"tls FAIL\n");
        }
    }
    exit(7)
}
