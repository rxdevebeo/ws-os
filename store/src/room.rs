//! Место, которое программы оставляют друг другу на общем хранилище.
//!
//! Предел программы задаёт её манифест, и он бывает больше всего хранилища: тогда
//! одна забирает всё, а соседка не создаёт и служебного файла базы. Поэтому
//! последняя часть хранилища обещана: каждой — поровну, пока она своё не заняла.

/// Обещана 1/`SHARE` хранилища.
const SHARE: u64 = 8;

/// Больше имён одно переименование каталога в `/files` и `/db` не переносит:
/// на настольном процессоре это единицы миллисекунд.
pub const MOVED: usize = 8192;

/// Сколько места обещано соседям и ещё не занято. `others` — занятое и предел
/// каждого; предел 0 — программы с такой областью сейчас нет.
pub fn owed(all: u64, others: impl Iterator<Item = (u64, u64)> + Clone) -> u64 {
    let others = others.filter(|&(_, limit)| limit > 0);
    let each = all / SHARE / (others.clone().count() as u64).max(1);
    others.map(|(used, limit)| each.min(limit).saturating_sub(used)).sum()
}

/// До скольких занятых всеми растёт программа, которой нужно ещё `more` при
/// занятых `used` из `all`. Соседей спрашивают, только когда места мало.
pub fn limit<I: Iterator<Item = (u64, u64)> + Clone>(
    all: u64,
    used: u64,
    more: u64,
    others: impl FnOnce() -> I,
) -> u64 {
    if used.saturating_add(more) <= all - all / SHARE {
        return all;
    }
    all - owed(all, others())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left(all: u64, used: u64, others: &[(u64, u64)]) -> u64 {
        limit(all, used, 1, || others.iter().copied()) - used
    }

    #[test]
    fn the_last_part_is_kept_for_the_neighbours() {
        // Соседка пуста: последняя восьмая — её.
        assert_eq!(left(800, 700, &[(0, 400)]), 0);
        // Она заняла своё или ей столько не положено — остальное общее.
        assert_eq!(left(800, 700, &[(60, 400)]), 60);
        assert_eq!(left(800, 700, &[(200, 400)]), 100);
        assert_eq!(left(800, 700, &[(0, 10)]), 90);
        // Сама соседка берёт обещанное.
        assert_eq!(left(800, 700, &[(700, 800)]), 100);
    }

    #[test]
    fn equal_shares_are_reached_in_full() {
        // Умолчание — поровну: первая заняла половину, вторая займёт свою.
        assert_eq!(left(800, 700, &[(400, 400)]), 100);
    }

    #[test]
    fn many_neighbours_share_one_part() {
        let others = [(0, 100), (0, 100), (30, 100), (0, 0)];
        assert_eq!(owed(960, others.into_iter()), 40 + 40 + 10);
        assert_eq!(left(960, 850, &others), 20);
        assert_eq!(left(960, 900, &[]), 60);
        // Места ещё много — соседей не спрашивают.
        let all = limit(960, 100, 1, || -> core::iter::Empty<(u64, u64)> { panic!() });
        assert_eq!(all, 960);
    }
}
