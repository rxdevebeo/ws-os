//! Порции страниц, которые фиксация `/db` переносит в хранилище.

/// Сколько первых страниц из `pages` взять за раз: `most`, но группа из
/// `group` страниц не делится. Между порциями возможна ошибка, а половину
/// группы — разорванную страницу базы — записала бы фиксация другого файла.
pub fn portion<T>(pages: &[(u32, T)], most: usize, group: u32) -> usize {
    let mut n = pages.len().min(most);
    while n > 0 && n < pages.len() && pages[n - 1].0 / group == pages[n].0 / group {
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Делит номера на порции и сверяет, что группа целиком в одной.
    fn split(numbers: &[u32]) -> Vec<usize> {
        let pages: Vec<(u32, ())> = numbers.iter().map(|&p| (p, ())).collect();
        let (mut at, mut sizes) = (0, Vec::new());
        while at < pages.len() {
            let n = portion(&pages[at..], 128, 16);
            assert!((1..128 + 16).contains(&n));
            if let Some(next) = pages.get(at + n) {
                assert_ne!(pages[at + n - 1].0 / 16, next.0 / 16);
            }
            at += n;
            sizes.push(n);
        }
        sizes
    }

    #[test]
    fn a_group_is_never_divided() {
        assert_eq!(split(&(0..256).collect::<Vec<_>>()), [128, 128]);
        // Пропуск в начале сдвигает границу порции внутрь группы.
        assert_eq!(split(&(3..259).collect::<Vec<_>>()), [141, 115]);
        let gaps: Vec<u32> = (0..2000).filter(|p| p % 7 != 0 && p % 5 != 1).collect();
        assert_eq!(split(&gaps).iter().sum::<usize>(), gaps.len());
        assert_eq!(split(&[]), [0usize; 0]);
    }
}
