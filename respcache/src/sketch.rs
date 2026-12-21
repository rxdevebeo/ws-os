//! TinyLFU (Einziger, Friedman, Manes, 2017): приблизительная частота
//! обращений к ключам, в том числе к тем, которых в кэше нет.
//!
//! Count-min sketch из 4 строк 4-битных счётчиков и «привратник» (фильтр
//! Блума): первое обращение к ключу только отмечается в привратнике, в
//! счётчики попадают повторные. Так поток адресов, к которым обращаются один
//! раз (сканирование, перебор), не забивает счётчики. После `sample`
//! обращений все счётчики делятся пополам, привратник очищается: частота —
//! недавняя, а не за всё время.
//!
//! Память фиксирована при создании: `width` счётчиков в строке (степень
//! двойки) — `width / 2` байт на строку.

use alloc::vec;
use alloc::vec::Vec;

const DEPTH: usize = 4;
/// Попарно разные нечётные множители строк.
const SEEDS: [u64; DEPTH] = [
    0x9E37_79B9_7F4A_7C15,
    0xC2B2_AE3D_27D4_EB4F,
    0x1656_67B1_9E37_79F9,
    0xD6E8_FEB8_6659_FD93,
];

pub struct Sketch {
    /// Строки: по 16 счётчиков в `u64`.
    rows: [Vec<u64>; DEPTH],
    /// Привратник: `width` бит.
    door: Vec<u64>,
    mask: u64,
    shift: u32,
    additions: u32,
    sample: u32,
}

impl Sketch {
    /// `width` — счётчиков в строке (округляется до степени двойки, не
    /// меньше 64). Порядок — число записей кэша.
    pub fn new(width: usize) -> Self {
        let width = width.max(64).next_power_of_two();
        let words = width / 16;
        Self {
            rows: [
                vec![0; words],
                vec![0; words],
                vec![0; words],
                vec![0; words],
            ],
            door: vec![0; width / 64],
            mask: width as u64 - 1,
            shift: 64 - width.trailing_zeros(),
            additions: 0,
            sample: u32::try_from(width * 10).unwrap_or(u32::MAX),
        }
    }

    fn index(&self, hash: u64, row: usize) -> usize {
        (hash.wrapping_mul(SEEDS[row]) >> self.shift) as usize & self.mask as usize
    }

    fn counter(&self, row: usize, i: usize) -> u8 {
        ((self.rows[row][i / 16] >> ((i % 16) * 4)) & 0xF) as u8
    }

    fn door_bits(&self, hash: u64) -> [usize; 2] {
        let h = hash.rotate_left(32) ^ 0x5851_F42D_4C95_7F2D;
        [self.index(h, 0), self.index(h, 1)]
    }

    fn door_contains(&self, hash: u64) -> bool {
        self.door_bits(hash)
            .iter()
            .all(|&b| self.door[b / 64] >> (b % 64) & 1 == 1)
    }

    /// Отмечает обращение к ключу.
    pub fn increment(&mut self, hash: u64) {
        if !self.door_contains(hash) {
            for b in self.door_bits(hash) {
                self.door[b / 64] |= 1 << (b % 64);
            }
        } else {
            // Консервативное увеличение: только счётчики, равные минимуму
            // (меньше переоценка у ключей, делящих счётчики).
            let idx: [usize; DEPTH] = core::array::from_fn(|r| self.index(hash, r));
            let min = (0..DEPTH)
                .map(|r| self.counter(r, idx[r]))
                .min()
                .unwrap_or(0);
            if min < 15 {
                for (r, &i) in idx.iter().enumerate() {
                    if self.counter(r, i) == min {
                        self.rows[r][i / 16] += 1 << ((i % 16) * 4);
                    }
                }
            }
        }
        self.additions += 1;
        if self.additions >= self.sample {
            self.reset();
        }
    }

    /// Оценка частоты ключа (0..=16).
    pub fn frequency(&self, hash: u64) -> u8 {
        let min = (0..DEPTH)
            .map(|r| self.counter(r, self.index(hash, r)))
            .min()
            .unwrap_or(0);
        min + u8::from(self.door_contains(hash))
    }

    /// Старение: счётчики пополам, привратник пуст.
    fn reset(&mut self) {
        for row in &mut self.rows {
            for w in row.iter_mut() {
                // Сдвиг каждой 4-битной ячейки вправо на 1.
                *w = (*w >> 1) & 0x7777_7777_7777_7777;
            }
        }
        self.door.iter_mut().for_each(|w| *w = 0);
        self.additions /= 2;
    }
}
