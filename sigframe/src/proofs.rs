//! Доказательства Kani (`cargo kani -p wsos-sigframe`): кадр сигнала ложится
//! в память программы при любых `rsp`, `sigaltstack` и размере области FPU, а
//! `rt_sigreturn` не пропускает в ядро адрес верхней половины.

use crate::{
    AltStack, FRAME_SIZE, RFLAGS_FIXED, RFLAGS_USER_MASK, Regs, UC_SIZE, USER_END, decode, place,
};

#[kani::proof]
fn alt_stack_top_never_overflows() {
    let (sp, size, at): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    if let Some(s) = AltStack::new(sp, size) {
        assert!(s.top() <= USER_END && s.top() >= s.sp());
        let _ = s.flags(at);
    }
}

/// Кадр и область FPU — целиком ниже `base` и выше первой страницы,
/// выровнены, не пересекаются.
#[kani::proof]
fn placement_fits_user_memory() {
    let rsp: u64 = kani::any();
    let alt_top: Option<u64> = kani::any();
    let fp_len: usize = kani::any();
    let floor: u64 = kani::any();
    let Some(p) = place(rsp, alt_top, floor, fp_len) else {
        return;
    };
    let base = alt_top.unwrap_or_else(|| rsp - 128);
    assert!(base <= USER_END);
    assert!(p.frame >= 4096 && p.frame > floor);
    assert!((p.frame + 8).is_multiple_of(16) && p.fp_addr.is_multiple_of(64));
    assert!(p.frame + FRAME_SIZE as u64 <= p.fp_addr);
    assert!(p.fp_addr + fp_len as u64 + 4 <= base);
}

/// Что бы программа ни положила в `ucontext`, восстановленные rip и rsp —
/// в нижней половине, а в rflags нет битов ядра (IOPL, VM, RF...).
#[kani::proof]
fn decode_rejects_kernel_addresses() {
    let uc: [u8; UC_SIZE] = kani::any();
    if let Some(r) = decode(&uc) {
        assert!(r.regs.0[Regs::RIP] < USER_END && r.regs.0[Regs::RSP] < USER_END);
        let flags = r.regs.0[Regs::RFLAGS];
        assert!(flags & !(RFLAGS_USER_MASK | RFLAGS_FIXED) == 0);
        assert!(flags & RFLAGS_FIXED == RFLAGS_FIXED);
    }
}
