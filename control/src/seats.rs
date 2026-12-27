//! Общие места между программами: порт входной точки (`kernel/src/gateway.rs`,
//! `Seat`), соединения терминатора TLS (`userland/tls-rs`) и запас памяти кэша
//! ответов (`httpd/src/cache.rs`).
//!
//! С доменами порт один на все сайты. Доля адреса сдерживает жадного клиента, но не программу, ответа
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
    own < part(total, programs) || busy < total - total / 4
}

/// Сколько из `total` мест закреплено за каждой из `programs` программ.
pub fn part(total: usize, programs: usize) -> usize {
    (total / 4 / programs.max(1)).max(1)
}

/// Взять ли память под принимаемый ответ. Бюджет кэша поделён отдельно, а
/// здесь — запас `spare` сверх него: `over` из него будет занято вместе с этим
/// ответом, `own` уже держит сама программа вне кэша. Половина запаса — любому,
/// вторая — только тем, у кого меньше своей части: ответы, которые клиенты
/// одного сайта не дочитывают, не закрывают кэш остальным.
pub fn spares(spare: usize, programs: usize, over: usize, own: usize) -> bool {
    let kept = spare / 2;
    over <= spare && (programs <= 1 || over <= spare - kept || own < (kept / programs).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_of_one_program_leave_room_in_the_cache() {
        // Одна программа берёт весь запас, но не больше.
        assert!(spares(64, 1, 64, 300));
        assert!(!spares(64, 1, 65, 0));
        // Двум: половина — любой, дальше — только той, что почти ничего не держит.
        assert!(spares(64, 2, 32, 300));
        assert!(!spares(64, 2, 33, 300));
        assert!(spares(64, 2, 58, 0));
        assert!(!spares(64, 2, 58, 16));
        assert!(!spares(64, 2, 65, 0));
    }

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
