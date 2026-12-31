//! Проверка кадра сигнала для фаззера и тестов.
//!
//! [`run`] берёт из байт: ucontext для [`decode`] (произвольный — как от
//! враждебной программы), параметры [`place`] и регистры для пары
//! [`encode`]/[`decode`]. Нарушение — паника.

use crate::{
    AltStack, FRAME_SIZE, Frame, RFLAGS_FIXED, RFLAGS_USER_MASK, Regs, UC_OFF, UC_SIZE, USER_END,
    decode, encode, place,
};

fn take<const N: usize>(data: &mut &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let n = data.len().min(N);
    out[..n].copy_from_slice(&data[..n]);
    *data = &data[n..];
    out
}

fn u64_from(data: &mut &[u8]) -> u64 {
    u64::from_le_bytes(take::<8>(data))
}

/// Края адресов чаще случайных: младший байт выбирает край.
fn addr(data: &mut &[u8]) -> u64 {
    let v = u64_from(data);
    match v & 7 {
        0 => USER_END - (v >> 56),
        1 => v >> 52,
        2 => USER_END.wrapping_add(v >> 60),
        3 => u64::MAX - (v >> 56),
        _ => v,
    }
}

pub fn run(data: &[u8]) {
    let mut data = data;

    // rt_sigreturn с произвольным ucontext.
    let mut uc = take::<UC_SIZE>(&mut data);
    // rip (смещение 40 + 16 * 8) — часто с края нижней половины.
    let rip = addr(&mut data);
    uc[168..176].copy_from_slice(&rip.to_le_bytes());
    // rsp (40 + 15 * 8) — так же.
    let sp = addr(&mut data);
    uc[160..168].copy_from_slice(&sp.to_le_bytes());
    match decode(&uc) {
        Some(r) => {
            assert!(
                r.regs.0[Regs::RIP] < USER_END,
                "rip {:#x}",
                r.regs.0[Regs::RIP]
            );
            assert!(
                r.regs.0[Regs::RSP] < USER_END,
                "rsp {:#x}",
                r.regs.0[Regs::RSP]
            );
            let fl = r.regs.0[Regs::RFLAGS];
            // Перечислены здесь, а не взяты из RFLAGS_USER_MASK: TF, IOPL, NT,
            // RF, VM, VIF, VIP, ID и всё выше 22-го бита программе недоступны.
            let system = 0x100
                | 0x3000
                | 0x4000
                | 0x1_0000
                | 0x2_0000
                | 0x8_0000
                | 0x10_0000
                | 0x20_0000
                | !0x3f_ffff;
            assert_eq!(fl & system, 0, "rflags {fl:#x}: system flags");
            assert_eq!(fl & 0x202, 0x202, "rflags {fl:#x}: IF");
        }
        None => assert!(
            rip >= USER_END || sp >= USER_END,
            "rip {rip:#x}, rsp {sp:#x} rejected"
        ),
    }

    // Размещение кадра.
    let rsp = addr(&mut data);
    let alt = AltStack::new(addr(&mut data), addr(&mut data) >> 20);
    let fp_len = (u64_from(&mut data) % 4096) as usize;
    let alt_top = alt.map(|a| a.top());
    if let Some(a) = alt {
        assert!(a.top() <= USER_END && a.top() >= a.sp());
    }
    let floor = alt.map_or(0, |a| a.sp());
    if let Some(p) = place(rsp, alt_top, floor, fp_len) {
        assert!(p.frame > floor, "{p:?}: frame below the stack");
        let base = alt_top.unwrap_or_else(|| rsp - 128);
        assert!(p.frame >= 4096, "{p:?}");
        assert_eq!(p.frame % 16, 8, "{p:?}");
        assert_eq!(p.fp_addr % 64, 0, "{p:?}");
        assert!(
            p.frame + FRAME_SIZE as u64 <= p.fp_addr,
            "{p:?}: frame overlaps FPU area"
        );
        assert!(
            p.fp_addr + fp_len as u64 + 4 <= base,
            "{p:?}: FPU area above base {base:#x}"
        );
        assert!(base <= USER_END, "{p:?}");
    }

    // Запись и разбор: регистры возвращаются (rflags — с маской).
    let mut regs = Regs::default();
    for r in regs.0.iter_mut() {
        *r = u64_from(&mut data);
    }
    regs.0[Regs::RIP] %= USER_END;
    regs.0[Regs::RSP] %= USER_END;
    let (mask, restore_mask, fp_addr) = (
        u64_from(&mut data),
        u64_from(&mut data),
        u64_from(&mut data),
    );
    let frame = Frame {
        restorer: u64_from(&mut data),
        xstate: mask & 1 != 0,
        altstack: alt.unwrap_or(AltStack::none()),
        regs,
        cs: 0x23,
        ss: 0x1b,
        fault: (14, 6, rsp),
        mask,
        fp_addr,
        restore_mask,
        sig: 11,
        code: 1,
        addr_or_pid: rsp,
        value: 0,
    };
    let b = encode(&frame);
    let uc: [u8; UC_SIZE] = b[UC_OFF..UC_OFF + UC_SIZE].try_into().unwrap();
    let r = decode(&uc).expect("rip and rsp below USER_END must decode");
    let mut want = regs;
    want.0[Regs::RFLAGS] = (want.0[Regs::RFLAGS] & RFLAGS_USER_MASK) | RFLAGS_FIXED;
    assert_eq!(r.regs, want);
    assert_eq!((r.mask, r.fp_addr), (restore_mask, fp_addr));
}
