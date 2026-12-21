//! Кольцевой файл лога на томе — из кусков по [`SIZE`]. Кусок
//! самодостаточен: загрузка, номер и целые записи. Порядок даёт номер, а не
//! место в файле; испорченный кусок теряет только себя.

use crate::{Record, record_len};

pub const SIZE: usize = 16 * 1024;
pub const HEADER: usize = 32;
const MAGIC: [u8; 8] = *b"WSOSLOG1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Сквозной номер куска.
    pub number: u64,
    /// Загрузка: время её начала, мкс Unix.
    pub boot: u64,
    /// Байт записей.
    pub len: usize,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER] {
        let mut out = [0; HEADER];
        out[..8].copy_from_slice(&MAGIC);
        out[8..16].copy_from_slice(&self.number.to_le_bytes());
        out[16..24].copy_from_slice(&self.boot.to_le_bytes());
        out[24..32].copy_from_slice(&(self.len as u64).to_le_bytes());
        out
    }

    pub fn parse(data: &[u8]) -> Option<Self> {
        let word = |i: usize| Some(u64::from_le_bytes(*data.get(i * 8..)?.first_chunk()?));
        let len = usize::try_from(word(3)?).ok()?;
        (data.starts_with(&MAGIC) && len <= SIZE - HEADER).then_some(Self {
            number: word(1)?,
            boot: word(2)?,
            len,
        })
    }
}

/// Записи куска (без заголовка) по порядку, до первой испорченной.
pub fn records(mut data: &[u8]) -> impl Iterator<Item = Record<'_>> {
    core::iter::from_fn(move || {
        let (record, len) = Record::parse(data)?;
        data = &data[len..];
        Some(record)
    })
}

/// Поместится ли запись после `len` байт записей.
pub fn fits(len: usize, record: &[u8]) -> bool {
    record_len(record).is_some_and(|n| HEADER + len + n <= SIZE)
}

/// Кому принадлежит кусок: ядру (0) или программе. В куске — записи одного
/// владельца, поэтому вытеснять можно за счёт того, кто занял больше доли.
pub type Owner = u8;

/// Какой кусок перезаписать под новый кусок владельца `owner`; `slots` —
/// владелец и номер каждого места (`None` — свободно). Свободное — сразу;
/// иначе самый старый кусок того, у кого их больше всех сверх равной доли:
/// болтливая программа вытесняет себя, а не строки ядра и соседей. Один
/// владелец занимает всё, что другим не нужно.
pub fn victim(slots: &[Option<(Owner, u64)>], owner: Owner) -> Option<usize> {
    if let Some(i) = slots.iter().position(Option::is_none) {
        return Some(i);
    }
    let mut held = [0usize; 256];
    for &(o, _) in slots.iter().flatten() {
        held[usize::from(o)] += 1;
    }
    held[usize::from(owner)] += 1;
    let owners = held.iter().filter(|&&n| n > 0).count();
    let share = slots.len() / owners;
    // Мест меньше, чем владельцев: просто самый старый кусок.
    let most = held.iter().copied().max().filter(|&n| n > share.max(1));
    slots
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.map(|(o, number)| (i, o, number)))
        .filter(|&(_, o, _)| most.is_none_or(|m| held[usize::from(o)] == m))
        .min_by_key(|&(_, _, number)| number)
        .map(|(i, _, _)| i)
}
