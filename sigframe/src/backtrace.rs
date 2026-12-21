//! Стек вызовов упавшей программы: только адреса кода, без данных стека.
//!
//! Цепочка `rbp` есть не у всех: компиляторы по умолчанию её не строят.
//! Поэтому, как в отчётах ядра Linux, кроме неё просматривается вершина
//! стека: слово, которое указывает в код сразу после инструкции `call`, —
//! вероятный адрес возврата. Он может остаться и от прежнего вызова,
//! поэтому помечен отдельно ([`Frame::sure`]).
//!
//! Всё, что читается, задано программой: обход ограничен по байтам и
//! кадрам, адреса складываются без переполнения.

use alloc::vec::Vec;

/// Кадров в отчёте.
pub const MAX_FRAMES: usize = 16;
/// Байт стека от вершины, которые просматриваются.
pub const SCAN: u64 = 16 * 1024;
/// Наибольший размер одного кадра в цепочке `rbp`.
const MAX_STEP: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub addr: u64,
    /// Место падения или звено цепочки `rbp`; иначе найден просмотром.
    pub sure: bool,
}

/// Память программы: `None` — не прочесть.
pub trait Memory {
    fn word(&mut self, addr: u64) -> Option<u64>;
    /// Адрес в исполняемой области.
    fn is_code(&mut self, addr: u64) -> bool;
    /// 8 байт кода перед `addr`.
    fn before(&mut self, addr: u64) -> Option<[u8; 8]>;
}

/// Кончаются ли байты инструкцией `call`: `E8 rel32` или `FF /2` с любой
/// адресацией (2, 3, 4, 6 или 7 байт).
fn ends_with_call(b: [u8; 8]) -> bool {
    let indirect = |len: usize| b[8 - len] == 0xff && (b[9 - len] >> 3) & 7 == 2;
    b[3] == 0xe8 || [2, 3, 4, 6, 7].into_iter().any(indirect)
}

/// Кадры от места падения `rip` к вызывающим.
pub fn walk(rip: u64, rsp: u64, rbp: u64, mem: &mut impl Memory) -> Vec<Frame> {
    let mut out = Vec::with_capacity(MAX_FRAMES);
    out.push(Frame {
        addr: rip,
        sure: true,
    });
    // Цепочка: ячейки с адресами возврата.
    let mut chain: Vec<(u64, u64)> = Vec::new();
    let (mut at, mut low) = (rbp, rsp);
    while chain.len() < MAX_FRAMES && at.is_multiple_of(8) && at >= low && at - low <= MAX_STEP {
        let Some(slot) = at.checked_add(8) else { break };
        let (Some(next), Some(ret)) = (mem.word(at), mem.word(slot)) else {
            break;
        };
        if !mem.is_code(ret) {
            break;
        }
        chain.push((slot, ret));
        low = slot;
        at = next;
    }
    let mut chain = chain.into_iter().peekable();
    let start = rsp.checked_next_multiple_of(8).unwrap_or(u64::MAX);
    for i in 0..SCAN / 8 {
        if out.len() >= MAX_FRAMES {
            return out;
        }
        let Some(slot) = start.checked_add(i * 8) else {
            break;
        };
        if let Some(&(_, addr)) = chain.peek().filter(|c| c.0 == slot) {
            out.push(Frame { addr, sure: true });
            chain.next();
            continue;
        }
        if let Some(addr) = mem.word(slot)
            && mem.is_code(addr)
            && mem.before(addr).is_some_and(ends_with_call)
        {
            out.push(Frame { addr, sure: false });
        }
    }
    // Звенья выше просмотренного.
    for (_, addr) in chain {
        if out.len() >= MAX_FRAMES {
            break;
        }
        out.push(Frame { addr, sure: true });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const CODE: u64 = 0x40_0000;
    const STACK: u64 = 0x7000_0000;

    struct Fake(Vec<u64>);

    impl Memory for Fake {
        fn word(&mut self, addr: u64) -> Option<u64> {
            let i = addr.checked_sub(STACK)? / 8;
            self.0.get(i as usize).copied()
        }
        fn is_code(&mut self, addr: u64) -> bool {
            (CODE..CODE + 0x1000).contains(&addr)
        }
        /// Перед чётным адресом — `call`, перед нечётным — нет.
        fn before(&mut self, addr: u64) -> Option<[u8; 8]> {
            Some(if addr.is_multiple_of(2) {
                [0, 0, 0, 0xe8, 1, 2, 3, 4]
            } else {
                [0x90; 8]
            })
        }
    }

    fn walk_all(stack: Vec<u64>, rsp: u64, rbp: u64) -> Vec<(u64, bool)> {
        walk(CODE, rsp, rbp, &mut Fake(stack))
            .into_iter()
            .map(|f| (f.addr - CODE, f.sure))
            .collect()
    }

    #[test]
    fn calls() {
        let end = |tail: &[u8]| {
            let mut b = [0x90; 8];
            b[8 - tail.len()..].copy_from_slice(tail);
            ends_with_call(b)
        };
        assert!(end(&[0xe8, 1, 2, 3, 4])); // call rel32
        assert!(end(&[0xff, 0xd0])); // call rax
        assert!(end(&[0xff, 0x53, 0x10])); // call [rbx+16]
        assert!(end(&[0xff, 0x54, 0x24, 0x08])); // call [rsp+8]
        assert!(end(&[0xff, 0x15, 1, 2, 3, 4])); // call [rip+x]
        assert!(end(&[0xff, 0x94, 0x24, 1, 2, 3, 4]));
        assert!(!end(&[0xff, 0xe0])); // jmp rax
        assert!(!end(&[]));
    }

    #[test]
    fn chain_and_scan() {
        let s = vec![
            7,
            CODE + 0x10, // найден просмотром
            CODE + 0x11, // не после call
            STACK + 48,  // rbp
            CODE + 0x21, // звено: call не требуется
            CODE + 0x30,
            0,
            CODE + 0x40,
        ];
        assert_eq!(
            walk_all(s, STACK, STACK + 24),
            [
                (0, true),
                (0x10, false),
                (0x21, true),
                (0x30, false),
                (0x40, true)
            ]
        );
    }

    #[test]
    fn chain_above_the_scan() {
        let far = (SCAN / 8 + 10) as usize;
        let mut s = vec![0; far + 2];
        s[0] = STACK + far as u64 * 8;
        s[1] = CODE + 2;
        s[far + 1] = CODE + 4;
        assert_eq!(walk_all(s, STACK, STACK), [(0, true), (2, true), (4, true)]);
    }

    #[test]
    fn hostile() {
        // Кольцо, регистры на краю адресов, невыровненные, нечитаемый стек.
        let ring = vec![STACK, CODE + 2];
        assert_eq!(walk_all(ring, STACK, STACK), [(0, true), (2, true)]);
        for (rsp, rbp) in [
            (0, 0),
            (u64::MAX, u64::MAX),
            (u64::MAX - 7, u64::MAX - 7),
            (STACK + 3, STACK + 1),
            (STACK, STACK - 8),
        ] {
            assert_eq!(walk_all(vec![0; 4], rsp, rbp), [(0, true)]);
        }
        let many = vec![CODE + 2; 4096];
        assert_eq!(walk_all(many, STACK, 0).len(), MAX_FRAMES);
    }
}
