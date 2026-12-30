//! Новый диск, который отдаёт не нули.
//!
//! Новый том EBS читается так: первые 4 КиБ — нули, дальше — ровный шум
//! (проверено 30 декабря 2026 на gp3 из Linux). [`Store::blank`](crate::Store::blank)
//! такой диск не признаёт, и правильно: по одному блоку 0 его не отличить от
//! диска Btrfs, ZFS или mdraid, у которых начало тоже пустое. Отличие — в
//! содержимом: у служебных блоков любой разметки есть строение, у шума его нет.
//! Поэтому диск новый, если блок 0 — нули, а каждый блок в начале, на месте
//! второй пары суперблоков и в конце — нули или шум.
//!
//! Зашифрованный диск без открытого заголовка тоже выглядит шумом, но с блока
//! 0: он не новый. Своему шифрованию нужен открытый заголовок в блоке 0.

use crate::journal::SUPERS;
use crate::store::SPARE;
use crate::{BLOCK, Block, Disk, Error};
use alloc::{boxed::Box, vec::Vec};

/// Что сделала [`prepare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fresh {
    /// Проверенные места и так нули.
    Zero,
    /// На них был шум, теперь нули.
    Cleared,
    /// Диск не новый: ничего не записано. Блок, по которому это видно.
    Used(u64),
}

/// Блоков за одно чтение.
const BATCH: usize = 64;

/// Похож ли блок на случайные байты: встречаются почти все значения, и ни одно
/// не чаще вчетверо против среднего (16). Настоящий шум за эти пределы не
/// выходит: отклонение — 12 сигм.
fn noise(b: &Block) -> bool {
    let mut seen = [0u16; 256];
    for &x in b {
        seen[usize::from(x)] += 1;
    }
    let most = (BLOCK / 256 * 4) as u16;
    seen.iter().filter(|&&n| n != 0).count() >= 240 && seen.iter().all(|&n| n <= most)
}

fn zero(b: &Block) -> bool {
    b.iter().all(|&x| x == 0)
}

/// Места, по которым диск узнают: первый мегабайт, мегабайт со второй парой
/// суперблоков и последний (копия заголовка выпусков, запасная GPT).
fn places(blocks: u64) -> Vec<u64> {
    let span = SPARE.end;
    let mut all: Vec<u64> = [0, SUPERS[0][1], blocks.saturating_sub(span)]
        .into_iter()
        .flat_map(|at| at..at + span)
        .filter(|&at| at < blocks)
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// Делает новый диск пустым для [`Store::blank`](crate::Store::blank). Диск не
/// новый — не пишет ничего. Прерванная на середине — продолжится: нули вместо
/// части шума признаков нового диска не меняют.
pub fn prepare<D: Disk + ?Sized>(disk: &mut D) -> Result<Fresh, Error> {
    let mut first = Box::new([0u8; BLOCK]);
    disk.read(0, &mut first)?;
    // Открытая область без суперблока — начатая разметка шифрованного тома.
    if !zero(&first) || crate::open::marked(disk)? {
        return Ok(Fresh::Used(0));
    }
    let mut dirty = Vec::new();
    for part in places(disk.blocks()).chunks(BATCH) {
        let mut items: Vec<(u64, Box<Block>)> =
            part.iter().map(|&at| (at, Box::new([0u8; BLOCK]))).collect();
        disk.read_many(&mut items)?;
        for (at, b) in &items {
            if zero(b) {
                continue;
            }
            if !noise(b) {
                return Ok(Fresh::Used(*at));
            }
            dirty.push(*at);
        }
    }
    if dirty.is_empty() {
        return Ok(Fresh::Zero);
    }
    first.fill(0);
    for at in dirty {
        disk.write(at, &first)?;
    }
    disk.flush()?;
    Ok(Fresh::Cleared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use alloc::vec;

    struct Ram {
        data: Vec<Block>,
        writes: usize,
        /// Столько записей пройдёт, следующая — ошибка.
        limit: usize,
    }

    impl Disk for Ram {
        fn blocks(&self) -> u64 {
            self.data.len() as u64
        }
        fn read(&mut self, at: u64, b: &mut Block) -> Result<(), Error> {
            *b = self.data[at as usize];
            Ok(())
        }
        fn write(&mut self, at: u64, b: &Block) -> Result<(), Error> {
            if self.writes == self.limit {
                return Err(Error::Io);
            }
            self.writes += 1;
            self.data[at as usize] = *b;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Как новый том EBS: блок 0 — нули, дальше шум.
    fn ebs(blocks: usize) -> Ram {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut data = vec![[0u8; BLOCK]; blocks];
        for b in &mut data[1..] {
            for w in b.as_chunks_mut::<8>().0 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *w = x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            }
        }
        Ram { data, writes: 0, limit: usize::MAX }
    }

    const SIZE: usize = 20_000;

    #[test]
    fn new_volume_becomes_blank() {
        let mut d = ebs(SIZE);
        assert_eq!(Store::blank(&mut d), Ok(false));
        assert_eq!(prepare(&mut d), Ok(Fresh::Cleared));
        assert_eq!(Store::blank(&mut d), Ok(true));
        assert!(zero(&d.data[SIZE - 1]));
        assert_eq!(prepare(&mut d), Ok(Fresh::Zero));
    }

    #[test]
    fn interrupted_clearing_goes_on() {
        for limit in [0, 1, 100, 300, 700] {
            let mut d = ebs(SIZE);
            d.limit = limit;
            assert_eq!(prepare(&mut d), Err(Error::Io));
            d.limit = usize::MAX;
            assert_eq!(prepare(&mut d), Ok(Fresh::Cleared), "{limit}");
            assert_eq!(Store::blank(&mut d), Ok(true));
        }
    }

    #[test]
    fn any_structure_keeps_the_disk() {
        // Btrfs — метка на 64 КиБ, mdraid 1.2 — на 4 КиБ, ZFS — с 16 КиБ,
        // запасная GPT и mdraid 1.0 — в конце, свои суперблоки — все места.
        for at in [1, 4, 16, 255, 16384, 16385, SIZE - 2, SIZE - 1] {
            // Одна метка в почти пустом блоке, текст, повтор короткого узора.
            let mut mark = [0u8; BLOCK];
            mark[64..72].copy_from_slice(b"_BHRfS_M");
            let mut text = [0u8; BLOCK];
            text.iter_mut().zip(b"name: 'pool' version=5000 ".iter().cycle()).for_each(|(o, i)| *o = *i);
            let mut table = [0u8; BLOCK];
            table.iter_mut().enumerate().for_each(|(i, o)| *o = if i % 4 < 2 { (i / 4) as u8 } else { 0 });
            for block in [mark, text, table] {
                let mut d = ebs(SIZE);
                d.data[at] = block;
                assert_eq!(prepare(&mut d), Ok(Fresh::Used(at as u64)));
                assert_eq!(d.writes, 0);
            }
        }
    }

    /// Обрыв между ключом и разметкой шифрованного тома: диск уже свой.
    #[test]
    fn started_volume_is_kept() {
        let mut d = ebs(40_000);
        assert_eq!(prepare(&mut d), Ok(Fresh::Cleared));
        let files = [("vault-key", &b"copies"[..])];
        crate::open::Area::default().write(&mut d, files.into_iter()).unwrap();
        d.writes = 0;
        assert_eq!(prepare(&mut d), Ok(Fresh::Used(0)));
        assert_eq!(d.writes, 0);
        assert!(matches!(Store::probe(&mut d), Ok(crate::Probe::Started)));
    }

    #[test]
    fn noise_from_the_first_block_is_not_new() {
        let mut d = ebs(SIZE);
        d.data[0] = d.data[1];
        assert_eq!(prepare(&mut d), Ok(Fresh::Used(0)));
        assert_eq!(d.writes, 0);
    }
}
