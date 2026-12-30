//! Файлы на дисках для tools/test-encrypt.sh: каждому каталогу из аргументов —
//! файл с узнаваемыми именем и строками. Нет его — пишет, есть — сверяет.
//! Заодно: регистры AVX целы после записи, которую ядро шифрует само.
#![no_std]
#![no_main]

use core::arch::asm;
use core::sync::atomic::AtomicU32;
use wsos_userland::*;

const SYS_OPEN: usize = 2;
const SYS_CLOSE: usize = 3;
const SYS_FSYNC: usize = 74;
const O_CREAT_WRONLY: usize = 0o101;
const NAME: &[u8] = b"/customers-of-the-shop\0";
const LINE: &[u8; 32] = b"card holder: a very secret line\n";
/// Больше порции `/files` (64 КиБ) и не кратно блоку.
const LINES: usize = 5001;

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {main}", main = sym main)
}

fn must(ok: bool, what: &[u8]) {
    if !ok {
        write(1, b": FAIL ");
        write(1, what);
        write(1, b"\n");
        exit(1);
    }
}

/// `fsync`, пока в ymm6 лежит образец: ядро вернёт его нетронутым.
fn fsync(fd: usize) -> isize {
    let pattern: [u64; 4] = [0x1111_2222_3333_4444, 5, 6, 0x7777_8888_9999_aaaa];
    let mut after = [0u64; 4];
    let mut r = SYS_FSYNC as isize;
    // SAFETY: AVX есть (`CPU=max`), память — свои массивы нужного размера;
    // ядро сохраняет все регистры, кроме rax, rcx и r11.
    unsafe {
        asm!(
            "vmovdqu ymm6, [{from}]",
            "syscall",
            "vmovdqu [{to}], ymm6",
            "vzeroupper",
            from = in(reg) pattern.as_ptr(),
            to = in(reg) after.as_mut_ptr(),
            inlateout("rax") r,
            in("rdi") fd,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    must(after == pattern, b"AVX registers after fsync");
    r
}

fn store(dir: &[u8]) {
    let mut path = [0u8; 64];
    path[..dir.len()].copy_from_slice(dir);
    path[dir.len()..dir.len() + NAME.len()].copy_from_slice(NAME);
    let at = path.as_ptr() as usize;
    let open = |flags: usize| {
        // SAFETY: путь кончается нулём.
        unsafe { syscall3(SYS_OPEN, at, flags, 0o600) }
    };
    let close = |fd: isize| {
        // SAFETY: дескриптор свой.
        unsafe { syscall3(SYS_CLOSE, fd as usize, 0, 0) }
    };
    write(1, b"disk ");
    write(1, dir);
    let fd = open(0);
    if fd >= 0 {
        let mut good = 0;
        let mut line = [0u8; 32];
        while read(fd as usize, &mut line) == 32 && line == *LINE {
            good += 1;
        }
        close(fd);
        write(1, if good == LINES { b": found\n" } else { b": WRONG\n" });
        return;
    }
    let fd = open(O_CREAT_WRONLY);
    must(fd >= 0, b"create");
    let mut part = [0u8; 32 * 128];
    part.as_chunks_mut::<32>().0.fill(*LINE);
    let mut left = LINES * 32;
    while left > 0 {
        let n = write(fd as usize, &part[..left.min(part.len())]);
        must(n > 0, b"write");
        left -= n as usize;
    }
    must(fsync(fd as usize) == 0, b"fsync");
    must(close(fd) == 0, b"close");
    write(1, b": written\n");
}

extern "C" fn main(stack: *const usize) -> ! {
    // SAFETY: ядро кладёт argc и argv по соглашению System V, строки кончаются
    // нулём.
    unsafe {
        for i in 2..=*stack {
            let arg = *stack.add(i) as *const u8;
            let len = (0..).take_while(|&n| *arg.add(n) != 0).count();
            store(core::slice::from_raw_parts(arg, len));
        }
    }
    write(1, b"disks: done\n");
    static NEVER: AtomicU32 = AtomicU32::new(0);
    loop {
        futex_wait(&NEVER, 0);
    }
}
