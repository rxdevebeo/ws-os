//! Места общего порта между программами (`kernel/src/gateway.rs`, `Seat`).
//!
//! С доменами порт один на все сайты. Доля адреса (`wsos_control`,
//! [`crate::tunnels`]) сдерживает жадного клиента, но не программу, ответа
//! которой ждёт много разных клиентов: без доли программы они занимали все
//! места, и соседний сайт не отвечал.

/// Дать ли программе ещё одно из `total` мест, которые делят `programs`
/// программ: занято всеми `busy`, ею самой — `own`.
///
/// Четверть мест отложена и поделена поровну: свою часть программа получает
/// всегда, а сверх неё — пока занято меньше трёх четвертей. Поэтому вместе
/// занято не больше `total`, и места хватает каждой, сколько бы ни взяли
/// остальные.
pub fn admits(total: usize, programs: usize, busy: usize, own: usize) -> bool {
    if programs <= 1 {
        return true;
    }
    let kept = total / 4;
    own < (kept / programs).max(1) || busy < total - kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_program_takes_every_seat() {
        assert!(admits(64, 1, 64, 64));
        assert!(admits(64, 0, 64, 64));
    }

    /// Программы занимают места в любом порядке, сколько дают: последней
    /// остаётся её часть, и все вместе не выходят за порт.
    #[test]
    fn every_program_gets_its_part_after_the_others() {
        for total in [64, 170, 682, 4096] {
            for programs in 2..=16 {
                let mut busy = 0;
                for turn in 0..programs {
                    let mut own = 0;
                    while admits(total, programs, busy, own) {
                        own += 1;
                        busy += 1;
                        assert!(busy <= total, "{total} {programs}");
                    }
                    let part = total / 4 / programs;
                    assert!(own >= part.max(1), "{total} {programs} {turn}: {own}");
                    if turn == 0 {
                        assert_eq!(own, total - total / 4);
                    }
                }
            }
        }
    }
}
