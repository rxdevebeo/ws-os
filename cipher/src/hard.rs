//! AES и умножение для GCM инструкциями процессора.
//!
//! Ассемблер, а не функции Rust: ядро собрано без SSE, и компилятор не даёт
//! включить его для отдельной функции (`x86_softfloat_sse`). Используются только
//! xmm0–xmm15; чьи в них были значения, решает [`crate::Cpu`].

use core::arch::global_asm;

/// Ключи раундов AES-256.
pub type Rounds = [u8; 240];

// Соглашение о вызове — SysV: rdi, rsi, rdx, rcx; все xmm портятся.
global_asm!(
    ".section .rodata.wsos_cipher,\"a\",@progbits",
    ".balign 16",
    ".Lwsos_swap: .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0",
    ".Lwsos_one: .quad 1, 0",
    ".Lwsos_poly: .quad 0xc200000000000000, 0xc200000000000000",
    ".text",

    // Ключи раундов: rdi — ключ (32 байта), rsi — куда (240).
    ".macro wsos_key_step a, b, rcon, imm, at",
    "aeskeygenassist xmm2, \\b, \\rcon",
    "pshufd xmm2, xmm2, \\imm",
    "movdqa xmm3, \\a",
    "pslldq xmm3, 4", "pxor \\a, xmm3",
    "pslldq xmm3, 4", "pxor \\a, xmm3",
    "pslldq xmm3, 4", "pxor \\a, xmm3",
    "pxor \\a, xmm2",
    "movdqu [rsi + \\at], \\a",
    ".endm",
    ".globl wsos_aes256_expand",
    "wsos_aes256_expand:",
    "movdqu xmm0, [rdi]", "movdqu xmm1, [rdi + 16]",
    "movdqu [rsi], xmm0", "movdqu [rsi + 16], xmm1",
    "wsos_key_step xmm0, xmm1, 1, 0xff, 32",
    "wsos_key_step xmm1, xmm0, 0, 0xaa, 48",
    "wsos_key_step xmm0, xmm1, 2, 0xff, 64",
    "wsos_key_step xmm1, xmm0, 0, 0xaa, 80",
    "wsos_key_step xmm0, xmm1, 4, 0xff, 96",
    "wsos_key_step xmm1, xmm0, 0, 0xaa, 112",
    "wsos_key_step xmm0, xmm1, 8, 0xff, 128",
    "wsos_key_step xmm1, xmm0, 0, 0xaa, 144",
    "wsos_key_step xmm0, xmm1, 16, 0xff, 160",
    "wsos_key_step xmm1, xmm0, 0, 0xaa, 176",
    "wsos_key_step xmm0, xmm1, 32, 0xff, 192",
    "wsos_key_step xmm1, xmm0, 0, 0xaa, 208",
    "wsos_key_step xmm0, xmm1, 64, 0xff, 224",
    "ret",

    // Один блок: rdi — ключи, rsi — блок на месте.
    ".globl wsos_aes256_block",
    "wsos_aes256_block:",
    "movdqu xmm0, [rsi]",
    "movdqu xmm1, [rdi]", "pxor xmm0, xmm1",
    "mov ecx, 13",
    "2:", "add rdi, 16",
    "movdqu xmm1, [rdi]", "aesenc xmm0, xmm1",
    "dec ecx", "jnz 2b",
    "movdqu xmm1, [rdi + 16]", "aesenclast xmm0, xmm1",
    "movdqu [rsi], xmm0",
    "ret",

    // Гамма поверх данных: rdi — ключи, rsi — данные, rdx — порций по 8 блоков
    // (не 0), rcx — первый счётчик (16 байт). Младшие 32 бита не
    // переполняются: данных не больше crate::MAX.
    ".macro wsos_eight op, src",
    "\\op xmm0, \\src", "\\op xmm1, \\src", "\\op xmm2, \\src", "\\op xmm3, \\src",
    "\\op xmm4, \\src", "\\op xmm5, \\src", "\\op xmm6, \\src", "\\op xmm7, \\src",
    ".endm",
    ".macro wsos_counter x",
    "movdqa \\x, xmm9", "pshufb \\x, xmm10", "paddd xmm9, xmm11",
    ".endm",
    ".macro wsos_mix x, at",
    "movdqu xmm8, [rsi + \\at]", "pxor \\x, xmm8", "movdqu [rsi + \\at], \\x",
    ".endm",
    ".globl wsos_aes256_ctr",
    "wsos_aes256_ctr:",
    "movdqa xmm10, [rip + .Lwsos_swap]",
    "movdqa xmm11, [rip + .Lwsos_one]",
    "movdqu xmm9, [rcx]", "pshufb xmm9, xmm10",
    "2:",
    "wsos_counter xmm0", "wsos_counter xmm1", "wsos_counter xmm2", "wsos_counter xmm3",
    "wsos_counter xmm4", "wsos_counter xmm5", "wsos_counter xmm6", "wsos_counter xmm7",
    "movdqu xmm8, [rdi]",
    "wsos_eight pxor, xmm8",
    "mov eax, 16",
    "3:",
    "movdqu xmm8, [rdi + rax]",
    "wsos_eight aesenc, xmm8",
    "add eax, 16", "cmp eax, 224", "jne 3b",
    "movdqu xmm8, [rdi + 224]",
    "wsos_eight aesenclast, xmm8",
    "wsos_mix xmm0, 0", "wsos_mix xmm1, 16", "wsos_mix xmm2, 32", "wsos_mix xmm3, 48",
    "wsos_mix xmm4, 64", "wsos_mix xmm5, 80", "wsos_mix xmm6, 96", "wsos_mix xmm7, 112",
    "add rsi, 128", "dec rdx", "jnz 2b",
    "ret",

    // GHASH в виде POLYVAL (RFC 8452, прил. A). Произведение копится в
    // xmm0 (младшая), xmm1 (старшая), xmm2 (средняя), затем одно приведение.
    ".macro wsos_mul x, h",
    "movdqa xmm4, \\x", "pclmulqdq xmm4, \\h, 0x00", "pxor xmm0, xmm4",
    "movdqa xmm4, \\x", "pclmulqdq xmm4, \\h, 0x11", "pxor xmm1, xmm4",
    "movdqa xmm4, \\x", "pclmulqdq xmm4, \\h, 0x01", "pxor xmm2, xmm4",
    "pclmulqdq \\x, \\h, 0x10", "pxor xmm2, \\x",
    ".endm",
    ".macro wsos_clear",
    "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2",
    ".endm",
    // Итог — в xmm3.
    ".macro wsos_reduce",
    "movdqa xmm4, xmm2", "pslldq xmm4, 8", "pxor xmm0, xmm4",
    "psrldq xmm2, 8", "pxor xmm1, xmm2",
    "movdqa xmm4, xmm0", "pclmulqdq xmm4, xmm11, 0x00",
    "pshufd xmm0, xmm0, 0x4e", "pxor xmm0, xmm4",
    "movdqa xmm4, xmm0", "pclmulqdq xmm4, xmm11, 0x00",
    "pshufd xmm3, xmm0, 0x4e", "pxor xmm3, xmm4", "pxor xmm3, xmm1",
    ".endm",

    // rdi — степени H (H⁸ первая, H последняя), rsi — накопленное, rdx —
    // данные, rcx — блоков по 16 байт.
    ".globl wsos_ghash",
    "wsos_ghash:",
    "movdqa xmm10, [rip + .Lwsos_swap]",
    "movdqa xmm11, [rip + .Lwsos_poly]",
    "movdqu xmm3, [rsi]",
    "2:", "cmp rcx, 8", "jb 4f",
    "wsos_clear",
    "xor eax, eax",
    "3:",
    "movdqu xmm5, [rdx + rax]", "pshufb xmm5, xmm10",
    "pxor xmm5, xmm3", "pxor xmm3, xmm3",
    "movdqu xmm6, [rdi + rax]",
    "wsos_mul xmm5, xmm6",
    "add eax, 16", "cmp eax, 128", "jne 3b",
    "wsos_reduce",
    "add rdx, 128", "sub rcx, 8", "jmp 2b",
    "4:", "test rcx, rcx", "jz 5f",
    "movdqu xmm6, [rdi + 112]",
    "6:",
    "wsos_clear",
    "movdqu xmm5, [rdx]", "pshufb xmm5, xmm10", "pxor xmm5, xmm3",
    "wsos_mul xmm5, xmm6",
    "wsos_reduce",
    "add rdx, 16", "dec rcx", "jnz 6b",
    "5:", "movdqu [rsi], xmm3",
    "ret",

    // В регистрах не остаётся ни ключей, ни данных.
    ".globl wsos_cipher_wipe",
    "wsos_cipher_wipe:",
    "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2", "pxor xmm3, xmm3",
    "pxor xmm4, xmm4", "pxor xmm5, xmm5", "pxor xmm6, xmm6", "pxor xmm7, xmm7",
    "pxor xmm8, xmm8", "pxor xmm9, xmm9", "pxor xmm10, xmm10", "pxor xmm11, xmm11",
    "ret",
);

unsafe extern "sysv64" {
    fn wsos_aes256_expand(key: *const u8, rounds: *mut u8);
    fn wsos_aes256_block(rounds: *const u8, block: *mut u8);
    fn wsos_aes256_ctr(rounds: *const u8, data: *mut u8, eights: usize, counter: *const u8);
    fn wsos_ghash(powers: *const u8, acc: *mut u8, data: *const u8, blocks: usize);
    fn wsos_cipher_wipe();
}

/// Есть ли AES, PCLMULQDQ и SSSE3.
pub fn available() -> bool {
    const WANT: u32 = 1 << 25 | 1 << 1 | 1 << 9;
    core::arch::x86_64::__cpuid(1).ecx & WANT == WANT
}

/// Доказательство, что инструкции есть и xmm сейчас свободны.
pub struct Regs(());

impl Regs {
    /// # Safety
    /// [`available`], и до конца жизни значения xmm этого процессора ничьи.
    pub unsafe fn claim() -> Self {
        Regs(())
    }

    pub fn expand(&self, key: &[u8; 32]) -> Rounds {
        let mut out = [0; 240];
        // SAFETY: инструкции есть (`claim`), размеры — по типам.
        unsafe { wsos_aes256_expand(key.as_ptr(), out.as_mut_ptr()) };
        out
    }

    pub fn block(&self, k: &Rounds, block: &mut [u8; 16]) {
        // SAFETY: как выше.
        unsafe { wsos_aes256_block(k.as_ptr(), block.as_mut_ptr()) }
    }

    /// `data` — кратно 128 байтам.
    pub fn ctr(&self, k: &Rounds, data: &mut [u8], counter: &[u8; 16]) {
        let eights = data.len() / 128;
        if eights != 0 {
            // SAFETY: как выше; пишется ровно `eights * 128` байт `data`.
            unsafe { wsos_aes256_ctr(k.as_ptr(), data.as_mut_ptr(), eights, counter.as_ptr()) }
        }
    }

    /// `powers` — [H⁸ … H], каждая 16 байт.
    pub fn ghash(&self, powers: &[[u8; 16]; 8], acc: &mut [u8; 16], data: &[u8]) {
        // SAFETY: как выше; читается `data.len() / 16` блоков.
        unsafe {
            wsos_ghash(powers.as_ptr().cast(), acc.as_mut_ptr(), data.as_ptr(), data.len() / 16);
        }
    }
}

impl Drop for Regs {
    fn drop(&mut self) {
        // SAFETY: SSE2 есть (`claim`).
        unsafe { wsos_cipher_wipe() }
    }
}
