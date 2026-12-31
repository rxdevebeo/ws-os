//! Кадр сигнала x86-64, как его строит Linux: адрес возврата (restorer),
//! `ucontext` (304 байта) и `siginfo` (128), выше — область FPU.
//!
//! Здесь только байты и арифметика адресов; память программы, FPU и маску
//! потока ядро (`kernel/src/user/signal.rs`) читает и пишет само. Главное —
//! [`decode`]: `rt_sigreturn` берёт регистры из памяти программы, и из любых
//! байт должны получиться только безопасные для `iretq` значения: `rip` в
//! нижней половине, RFLAGS без TF, IOPL, NT, VM и с IF. Это проверяет
//! фаззер (`check`).

#![no_std]

extern crate alloc;

pub mod backtrace;
#[cfg(any(test, feature = "check"))]
pub mod check;

#[cfg(kani)]
mod proofs;

use alloc::vec::Vec;

/// Конец нижней половины адресного пространства.
pub const USER_END: u64 = 0x0000_8000_0000_0000;

/// Размеры кадра: адрес возврата (8), ucontext (304), siginfo (128).
pub const UC_OFF: usize = 8;
pub const UC_SIZE: usize = 304;
pub const INFO_OFF: usize = UC_OFF + UC_SIZE;
pub const FRAME_SIZE: usize = INFO_OFF + 128;
/// Смещения в ucontext.
const MC_OFF: usize = 40;
const SIGMASK_OFF: usize = 296;
const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
pub const UC_FP_XSTATE: u64 = 1;
pub const UC_SIGCONTEXT_SS: u64 = 2;
pub const UC_STRICT_RESTORE_SS: u64 = 4;
pub const SS_ONSTACK: u32 = 1;
pub const SS_DISABLE: u32 = 2;
/// Красная зона под стеком программы (System V ABI).
const RED_ZONE: u64 = 128;

/// Флаги RFLAGS, которые программа может менять (как FIX_EFLAGS в Linux, без TF):
/// AC, OF, DF, SF, ZF, AF, PF, CF.
pub const RFLAGS_USER_MASK: u64 = 0x4_0000 | 0x800 | 0x400 | 0x80 | 0x40 | 0x10 | 0x4 | 0x1;
/// IF и обязательный бит 1.
pub const RFLAGS_FIXED: u64 = 0x202;

/// Регистры в порядке `struct sigcontext`: r8–r15, rdi, rsi, rbp, rbx, rdx,
/// rax, rcx, rsp, rip, rflags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Regs(pub [u64; 18]);

impl Regs {
    pub const RDI: usize = 8;
    pub const RSI: usize = 9;
    pub const RDX: usize = 12;
    pub const RAX: usize = 13;
    pub const RSP: usize = 15;
    pub const RIP: usize = 16;
    pub const RFLAGS: usize = 17;
}

/// Альтернативный стек сигналов (`sigaltstack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AltStack {
    sp: u64,
    size: u64,
    disabled: bool,
}

impl AltStack {
    pub const fn none() -> Self {
        Self {
            sp: 0,
            size: 0,
            disabled: true,
        }
    }

    /// Стек `[sp, sp + size)`; `None`, если верх переполняется или выходит
    /// за нижнюю половину (`sigaltstack` отвечает EINVAL).
    pub fn new(sp: u64, size: u64) -> Option<Self> {
        sp.checked_add(size)
            .filter(|&top| top <= USER_END)
            .map(|_| Self {
                sp,
                size,
                disabled: false,
            })
    }

    pub fn sp(&self) -> u64 {
        self.sp
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn disabled(&self) -> bool {
        self.disabled
    }

    /// Верх стека (без переполнения: проверено в `new`).
    pub fn top(&self) -> u64 {
        self.sp + self.size
    }

    /// Указатель стека внутри этого стека: поток уже на нём.
    pub fn contains(&self, sp: u64) -> bool {
        !self.disabled && sp > self.sp && sp <= self.top()
    }

    /// `ss_flags` для `uc_stack` и `sigaltstack(NULL, old)`.
    pub fn flags(&self, sp: u64) -> u32 {
        if self.disabled {
            SS_DISABLE
        } else if self.contains(sp) {
            SS_ONSTACK
        } else {
            0
        }
    }
}

/// Где на стеке программы лежат кадр и область FPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    /// Начало кадра: новый rsp (rsp + 8 кратно 16, как после call).
    pub frame: u64,
    /// Начало области FPU (выровнено на 64).
    pub fp_addr: u64,
}

/// Размещает кадр и область FPU (`fp_len` байт и 4 байта магии XSTATE) под
/// `rsp` с красной зоной или под верхом альтернативного стека `alt_top`.
/// `floor` — начало альтернативного стека, если кадр ляжет на него: ниже —
/// чужая память программы, и Linux туда не пишет.
/// `None` — не помещается (доставка завершает процесс).
pub fn place(rsp: u64, alt_top: Option<u64>, floor: u64, fp_len: usize) -> Option<Placement> {
    let base = match alt_top {
        Some(top) => top,
        None => rsp.checked_sub(RED_ZONE)?,
    };
    let fp_room = u64::try_from(fp_len).ok()?.checked_add(4)?;
    let fp_addr = base.checked_sub(fp_room)? & !63;
    let frame = (fp_addr.checked_sub(FRAME_SIZE as u64)? & !15).checked_sub(8)?;
    (frame >= 4096 && frame > floor && base <= USER_END).then_some(Placement { frame, fp_addr })
}

/// Помечает область FXSAVE/XSAVE как расширенную (`fpx_sw_bytes` в байтах
/// 464..512 и магия в конце), как Linux при включённом XSAVE.
pub fn mark_xstate(fp: &mut Vec<u8>, xsave_mask: u64) {
    let len = fp.len();
    if xsave_mask == 0 || len < 512 {
        return;
    }
    put(fp, 464, &FP_XSTATE_MAGIC1.to_le_bytes());
    put(fp, 468, &((len + 4) as u32).to_le_bytes());
    put(fp, 472, &xsave_mask.to_le_bytes());
    put(fp, 480, &(len as u32).to_le_bytes());
    fp.extend_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
}

#[cfg(test)]
#[test]
fn extended_state_metadata_and_length() {
    for (len, mask) in [(511, 7), (512, 0)] {
        let mut bytes = alloc::vec![0xa5; len];
        let original = bytes.clone();
        mark_xstate(&mut bytes, mask);
        assert_eq!(bytes, original);
    }
    let mut bytes = alloc::vec![0xa5; 832];
    mark_xstate(&mut bytes, 7);
    assert_eq!(bytes.len(), 836);
    assert_eq!(&bytes[..464], [0xa5; 464]);
    assert_eq!(&bytes[464..468], &0x4650_5853u32.to_le_bytes());
    assert_eq!(&bytes[468..472], &836u32.to_le_bytes());
    assert_eq!(&bytes[472..480], &7u64.to_le_bytes());
    assert_eq!(&bytes[480..484], &832u32.to_le_bytes());
    assert_eq!(&bytes[484..832], [0xa5; 348]);
    assert_eq!(&bytes[832..], &0x4650_5845u32.to_le_bytes());
}

/// Содержимое кадра.
pub struct Frame {
    /// Адрес возврата из обработчика (`sa_restorer`).
    pub restorer: u64,
    pub xstate: bool,
    pub altstack: AltStack,
    /// Регистры прерванного кода.
    pub regs: Regs,
    pub cs: u16,
    pub ss: u16,
    /// Исключение: (trapno, код ошибки, cr2); иначе нули.
    pub fault: (u64, u64, u64),
    /// Маска сигналов в момент доставки (`sigcontext.oldmask`).
    pub mask: u64,
    pub fp_addr: u64,
    /// Маска, которую восстановит `rt_sigreturn` (`uc_sigmask`).
    pub restore_mask: u64,
    pub sig: u32,
    pub code: i32,
    /// `si_addr` для исключения, иначе `si_pid`.
    pub addr_or_pid: u64,
    /// `si_value` (сигнал таймера), иначе 0.
    pub value: u64,
}

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// Байты кадра (`FRAME_SIZE`).
pub fn encode(f: &Frame) -> [u8; FRAME_SIZE] {
    let mut b = [0u8; FRAME_SIZE];
    put(&mut b, 0, &f.restorer.to_le_bytes());
    let uc_flags =
        UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS | if f.xstate { UC_FP_XSTATE } else { 0 };
    put(&mut b, UC_OFF, &uc_flags.to_le_bytes());
    // uc_stack: настройки альтернативного стека.
    put(&mut b, UC_OFF + 16, &f.altstack.sp.to_le_bytes());
    put(
        &mut b,
        UC_OFF + 24,
        &f.altstack.flags(f.regs.0[Regs::RSP]).to_le_bytes(),
    );
    put(&mut b, UC_OFF + 32, &f.altstack.size.to_le_bytes());
    let mc = UC_OFF + MC_OFF;
    for (i, r) in f.regs.0.iter().enumerate() {
        put(&mut b, mc + i * 8, &r.to_le_bytes());
    }
    put(&mut b, mc + 144, &f.cs.to_le_bytes());
    put(&mut b, mc + 150, &f.ss.to_le_bytes());
    let (trapno, err, cr2) = f.fault;
    put(&mut b, mc + 152, &err.to_le_bytes());
    put(&mut b, mc + 160, &trapno.to_le_bytes());
    put(&mut b, mc + 168, &f.mask.to_le_bytes());
    put(&mut b, mc + 176, &cr2.to_le_bytes());
    put(&mut b, mc + 184, &f.fp_addr.to_le_bytes());
    put(&mut b, UC_OFF + SIGMASK_OFF, &f.restore_mask.to_le_bytes());
    put(&mut b, INFO_OFF, &f.sig.to_le_bytes());
    put(&mut b, INFO_OFF + 8, &f.code.to_le_bytes());
    put(&mut b, INFO_OFF + 16, &f.addr_or_pid.to_le_bytes());
    put(&mut b, INFO_OFF + 24, &f.value.to_le_bytes());
    b
}

/// Что восстанавливает `rt_sigreturn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restored {
    /// Регистры; `rip` в нижней половине, RFLAGS — только флаги программы и IF.
    pub regs: Regs,
    pub mask: u64,
    /// Область FPU (0 — не восстанавливать).
    pub fp_addr: u64,
}

/// Разбирает `ucontext` из памяти программы. `None` — `rip` или `rsp` вне
/// нижней половины: процесс получает SIGSEGV. Неканонический `rip` дал бы
/// #GP на `iretq` в кольце 0; `rsp` проверяется так же (аудит 9 декабря
/// 2026, А2) — стек вне памяти программы ей всё равно не годится.
pub fn decode(uc: &[u8; UC_SIZE]) -> Option<Restored> {
    let mut regs = Regs::default();
    for (i, r) in regs.0.iter_mut().enumerate() {
        *r = u64_at(uc, MC_OFF + i * 8);
    }
    if regs.0[Regs::RIP] >= USER_END || regs.0[Regs::RSP] >= USER_END {
        return None;
    }
    regs.0[Regs::RFLAGS] = (regs.0[Regs::RFLAGS] & RFLAGS_USER_MASK) | RFLAGS_FIXED;
    Some(Restored {
        regs,
        mask: u64_at(uc, SIGMASK_OFF),
        fp_addr: u64_at(uc, MC_OFF + 184),
    })
}
