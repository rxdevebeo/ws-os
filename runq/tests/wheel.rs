//! Колесо сроков против дерева: те же записи срабатывают в то же время.

use std::collections::BTreeMap;
use wsos_runq::wheel::{Id, Wheel};

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

#[test]
fn same_as_a_tree() {
    for seed in 1..=200 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut wheel = Wheel::new();
        let mut tree: BTreeMap<u64, (u64, Id)> = BTreeMap::new();
        let mut dead: Vec<Id> = Vec::new();
        // Время сервера к первому сроку уже не ноль.
        let mut now = rng.below(1 << 40);
        for n in 0..3000u64 {
            match rng.below(10) {
                0..=4 => {
                    let far = [2_000, 100_000, 5_000_000, 60_000_000][rng.below(4) as usize];
                    let deadline = (now + rng.below(far)).saturating_sub(rng.below(3000));
                    tree.insert(n, (deadline, wheel.insert(deadline, n)));
                }
                5..=7 => {
                    let Some((&key, &(_, id))) = tree.iter().nth(rng.below(tree.len().max(1) as u64) as usize)
                    else {
                        continue;
                    };
                    assert_eq!(wheel.get_mut(id).copied(), Some(key));
                    assert_eq!(wheel.remove(id), Some(key));
                    tree.remove(&key);
                    dead.push(id);
                }
                _ => {
                    // Обычно миллисекунда, изредка — простой дольше оборота.
                    let pause = [10, 1_500, 20_000, 9_000_000][rng.below(4) as usize];
                    now += rng.below(pause);
                    // Часы другого ядра отстают.
                    let at = now - rng.below(3).min(now);
                    let mut fired = Vec::new();
                    wheel.expire(at, |n| fired.push(n));
                    fired.sort_unstable();
                    let due: Vec<u64> =
                        tree.iter().filter(|(_, (d, _))| *d <= at).map(|(&n, _)| n).collect();
                    assert_eq!(fired, due, "seed {seed}, step {n}");
                    for n in due {
                        dead.push(tree.remove(&n).unwrap().1);
                    }
                }
            }
            assert_eq!(wheel.len(), tree.len());
            // Проснувшийся к `next` опоздает не больше чем на два деления.
            let first = tree.values().map(|(d, _)| *d).min();
            let next = wheel.next();
            for ahead in [0, 1_500, 10_000, 5_000_000] {
                assert_eq!(wheel.next_before(now + ahead), next.unwrap_or(u64::MAX).min(now + ahead));
            }
            assert_eq!(next.is_some(), first.is_some());
            if let (Some(next), Some(first)) = (next, first) {
                assert!(next <= first.max(now) + 2048, "seed {seed}, step {n}");
            }
            // Старый номер не указывает на нового хозяина места.
            if let Some(&id) = dead.get(rng.below(dead.len().max(1) as u64) as usize) {
                assert!(wheel.get_mut(id).is_none() && wheel.remove(id).is_none());
            }
        }
        wheel.expire(u64::MAX, |n| assert!(tree.remove(&n).is_some()));
        assert!(wheel.is_empty() && tree.is_empty());
    }
}
