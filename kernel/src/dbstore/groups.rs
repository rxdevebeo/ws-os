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

/// Сколько страниц и листьев ещё войдёт в одну фиксацию. Группа — целиком в
/// ней или в следующей: сбой между двумя оставил бы на диске половину.
pub struct Quota {
    pages: usize,
    leaves: usize,
    /// Страниц под листом. На группу не делится: у неё бывает два листа.
    leaf: u64,
    group: u32,
    last: Option<u32>,
    empty: bool,
}

impl Quota {
    pub fn new(pages: usize, leaves: usize, leaf: u64, group: u32) -> Self {
        Self { pages, leaves, leaf, group, last: None, empty: true }
    }

    pub fn is_spent(&self) -> bool {
        self.pages == 0 || self.leaves == 0
    }

    /// Дальше — страницы другого файла.
    pub fn next_file(&mut self) {
        self.last = None;
    }

    /// Файл, у которого меняется только длина, читает узлы тоже.
    pub fn resize(&mut self) {
        self.leaves = self.leaves.saturating_sub(1);
    }

    /// Берёт страницу `p`; номера — по возрастанию. `false` — не помещается:
    /// с неё начинается следующая фиксация.
    pub fn take(&mut self, p: u32) -> bool {
        let under = |p: u32| u64::from(p) / self.leaf;
        if self.last.is_none_or(|l| l / self.group != p / self.group) {
            let end = p - p % self.group + (self.group - 1);
            let first = self.last.is_none_or(|l| under(l) != under(p));
            let need = usize::from(first) + (under(end) - under(p)) as usize;
            // Первая группа входит всегда: иначе очередь не сдвинулась бы.
            if !self.empty && (self.pages == 0 || need > self.leaves) {
                return false;
            }
        }
        if self.last.is_none_or(|l| under(l) != under(p)) {
            self.leaves = self.leaves.saturating_sub(1);
        }
        self.pages = self.pages.saturating_sub(1);
        (self.last, self.empty) = (Some(p), false);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Лист в 170 страниц на группы по 16 не делится, и предел листьев приходит
    /// посреди группы.
    #[test]
    fn a_group_is_never_divided_between_commits() {
        for (pages, leaves) in [(1000, 1), (1000, 2), (1000, 3), (40, 64), (1, 1)] {
            for step in [1, 3, 16] {
                let mut queue: Vec<u32> = (0..3000).filter(|p| p % step == 0).collect();
                let all = queue.len();
                let (mut seen, mut commits) = (0, 0);
                while !queue.is_empty() {
                    let mut q = Quota::new(pages, leaves, 170, 16);
                    let n = queue.iter().take_while(|&&p| q.take(p)).count();
                    assert!(n > 0);
                    let used = queue[..n].iter().map(|p| p / 170).collect::<std::collections::BTreeSet<_>>();
                    // Одна группа бывает на двух листьях.
                    assert!(used.len() <= leaves.max(2) && n <= pages + 15);
                    if let Some(next) = queue.get(n) {
                        assert_ne!(queue[n - 1] / 16, next / 16, "{pages} {leaves} {step}");
                    }
                    queue.drain(..n);
                    (seen, commits) = (seen + n, commits + 1);
                }
                assert_eq!(seen, all);
                assert!(commits > 1);
            }
        }
    }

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
