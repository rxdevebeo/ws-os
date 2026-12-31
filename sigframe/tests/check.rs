//! Проверка кадра сигнала на случайных входах (то же, что цель фаззера
//! `fuzz/fuzz_targets/frame.rs`). `SIGFRAME_CASES=1000000` — долгий прогон.

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_frames() {
    let cases: u64 = std::env::var("SIGFRAME_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20000);
    for case in 0..cases {
        let mut s = case;
        let data: Vec<u8> = (0..600).map(|_| splitmix(&mut s) as u8).collect();
        if std::panic::catch_unwind(|| wsos_sigframe::check::run(&data)).is_err() {
            panic!("case {case} failed, input: {data:?}");
        }
    }
}

#[test]
fn placement_edges() {
    use wsos_sigframe::{AltStack, USER_END, place};
    // Стек у нуля, у конца нижней половины и за ней.
    assert_eq!(place(0, None, 0, 512), None);
    assert_eq!(place(4096 + 128, None, 0, 512), None);
    assert!(place(USER_END, None, 0, 512).is_some());
    assert_eq!(place(u64::MAX, None, 0, 512), None);
    assert_eq!(AltStack::new(USER_END - 4096, 8192), None);
    assert_eq!(AltStack::new(u64::MAX, 2), None);
    let alt = AltStack::new(0x10000, 0x8000).unwrap();
    let p = place(0x7fff_0000, Some(alt.top()), alt.sp(), 512).unwrap();
    assert!(p.fp_addr < alt.top() && p.frame > alt.sp());
    // Наименьший стек вмещает кадр с FXSAVE, но не с состоянием AVX-512.
    let alt = AltStack::new(0x10000, 2048).unwrap();
    assert!(place(0x7fff_0000, Some(alt.top()), alt.sp(), 512).is_some());
    assert_eq!(place(0x7fff_0000, Some(alt.top()), alt.sp(), 2696), None);
    // Второй сигнал на том же стеке — тоже не ниже начала.
    assert_eq!(place(alt.sp() + 600, None, alt.sp(), 512), None);
}

/// `rt_sigreturn` с неканоническим или верхним `rsp` — отказ (аудит 9 декабря
/// 2026, А2): `rip` при этом годный.
#[test]
fn bad_rsp_rejected() {
    use wsos_sigframe::{Regs, UC_SIZE, USER_END, decode};
    const MC_OFF: usize = 40; // mcontext в ucontext (sigframe::MC_OFF)
    let frame = |rsp: u64| {
        let mut uc = [0u8; UC_SIZE];
        uc[MC_OFF + Regs::RIP * 8..][..8].copy_from_slice(&0x40_0000u64.to_le_bytes());
        uc[MC_OFF + Regs::RSP * 8..][..8].copy_from_slice(&rsp.to_le_bytes());
        uc
    };
    for rsp in [
        USER_END,
        0xffff_7fff_ffff_ffff,
        0xffff_8000_0000_0000,
        u64::MAX,
    ] {
        assert!(decode(&frame(rsp)).is_none(), "rsp {rsp:#x}");
    }
    let ok = decode(&frame(USER_END - 8)).expect("rsp below USER_END");
    assert_eq!(ok.regs.0[Regs::RSP], USER_END - 8);
}
