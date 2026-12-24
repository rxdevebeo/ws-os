//! Архив ZIP: запись без сжатия, чтение — и со сжатием deflate, которым
//! пользовался прежний наблюдатель. Архиву доверия нет: размеры сверяются до
//! чтения, и распаковка останавливается на заявленном размере.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

/// Без ZIP64: в записях по 32 бита.
const MAX: u64 = 1 << 31;

fn broken() -> String {
    "not a ZIP archive of the watchdog".into()
}

struct Crc([u32; 256], u32);

impl Crc {
    fn new() -> Crc {
        let mut t = [0u32; 256];
        for (i, x) in t.iter_mut().enumerate() {
            *x = (0..8).fold(i as u32, |c, _| if c & 1 != 0 { 0xedb8_8320 ^ c >> 1 } else { c >> 1 });
        }
        Crc(t, !0)
    }

    fn add(&mut self, data: &[u8]) {
        self.1 = data.iter().fold(self.1, |c, b| self.0[usize::from(c as u8 ^ b)] ^ c >> 8);
    }
}

/// Файлы `parts` (имя в архиве, файл) — в новый архив `to`.
pub fn write(to: &Path, parts: &[(&str, PathBuf)]) -> std::io::Result<()> {
    let mut out = File::options().write(true).create_new(true).open(to)?;
    let (mut at, mut directory) = (0u32, Vec::new());
    for (name, path) in parts {
        let mut data = Vec::new();
        File::open(path)?.read_to_end(&mut data)?;
        if data.len() as u64 + u64::from(at) >= MAX {
            return Err(std::io::Error::other("the segment is too large for an archive"));
        }
        let mut crc = Crc::new();
        crc.add(&data);
        let (len, sum) = ((data.len() as u32).to_le_bytes(), (!crc.1).to_le_bytes());
        // Версия 2.0, без флагов и сжатия, время — 1 января 1980 года.
        let common = [&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0][..], &sum, &len, &len, &(name.len() as u16).to_le_bytes(), &[0, 0]].concat();
        out.write_all(&[&b"PK\x03\x04"[..], &common[..], name.as_bytes()].concat())?;
        out.write_all(&data)?;
        directory.extend_from_slice(&[&b"PK\x01\x02"[..], &[20, 0][..], &common, &[0; 10], &at.to_le_bytes(), name.as_bytes()].concat());
        at += (30 + name.len() + data.len()) as u32;
    }
    let count = (parts.len() as u16).to_le_bytes();
    let size = (directory.len() as u32).to_le_bytes();
    out.write_all(&directory)?;
    out.write_all(&[&b"PK\x05\x06"[..], &[0; 4][..], &count, &count, &size, &at.to_le_bytes(), &[0, 0]].concat())?;
    out.sync_all()
}

pub struct Item {
    pub name: String,
    deflated: bool,
    packed: u64,
    at: u64,
}

pub struct Zip {
    file: File,
    pub items: Vec<Item>,
}

fn le(b: &[u8], at: usize, n: usize) -> Result<u64, String> {
    let b = b.get(at..at + n).ok_or_else(broken)?;
    Ok(b.iter().rev().fold(0, |v, x| v << 8 | u64::from(*x)))
}

impl Zip {
    pub fn open(path: &Path) -> Result<Zip, String> {
        let io = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut file = File::open(path).map_err(io)?;
        let size = file.metadata().map_err(io)?.len();
        let mut tail = Vec::new();
        file.seek(SeekFrom::Start(size.saturating_sub(65_557))).map_err(io)?;
        file.read_to_end(&mut tail).map_err(io)?;
        let end = tail.windows(4).rposition(|w| w == b"PK\x05\x06").ok_or_else(broken)?;
        let (count, len, at) = (le(&tail, end + 10, 2)?, le(&tail, end + 12, 4)?, le(&tail, end + 16, 4)?);
        if at + len > size {
            return Err(broken());
        }
        let mut d = vec![0; len as usize];
        file.seek(SeekFrom::Start(at)).map_err(io)?;
        file.read_exact(&mut d).map_err(io)?;
        let (mut items, mut p) = (Vec::new(), 0);
        for _ in 0..count {
            if d.get(p..p + 4) != Some(b"PK\x01\x02") {
                return Err(broken());
            }
            let deflated = match le(&d, p + 10, 2)? {
                0 => false,
                8 => true,
                _ => return Err("the archive has an unknown compression".into()),
            };
            let names = le(&d, p + 28, 2)? as usize;
            let name = d.get(p + 46..p + 46 + names).ok_or_else(broken)?;
            let name = String::from_utf8(name.to_vec()).map_err(|_| broken())?;
            let local = le(&d, p + 42, 4)?;
            let mut head = [0; 30];
            file.seek(SeekFrom::Start(local)).map_err(io)?;
            file.read_exact(&mut head).map_err(io)?;
            let at = local + 30 + le(&head, 26, 2)? + le(&head, 28, 2)?;
            let packed = le(&d, p + 20, 4)?;
            if !head.starts_with(b"PK\x03\x04") || at + packed > size {
                return Err(broken());
            }
            items.push(Item { name, deflated, packed, at });
            p += 46 + names + (le(&d, p + 30, 2)? + le(&d, p + 32, 2)?) as usize;
        }
        Ok(Zip { file, items })
    }

    /// Содержимое; больше `limit` — ошибка без распаковки остального.
    pub fn read(&mut self, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        let item = self.items.iter().find(|i| i.name == name).ok_or_else(broken)?;
        let long = || format!("{name} is longer than its description says");
        if !item.deflated && item.packed > limit {
            return Err(long());
        }
        let mut data = vec![0; item.packed as usize];
        let read = self.file.seek(SeekFrom::Start(item.at)).and_then(|_| self.file.read_exact(&mut data));
        read.map_err(|e| e.to_string())?;
        if !item.deflated {
            return Ok(data);
        }
        inflate(&data, limit as usize).ok_or_else(long)
    }
}

/// Биты потока deflate, младшие вперёд.
struct Bits<'a>(&'a [u8], usize);

impl Bits<'_> {
    fn take(&mut self, n: usize) -> Option<usize> {
        let mut v = 0;
        for i in 0..n {
            let byte = self.0.get(self.1 / 8)?;
            v |= usize::from(byte >> (self.1 % 8) & 1) << i;
            self.1 += 1;
        }
        Some(v)
    }
}

/// Канонический код Хаффмана: сколько кодов каждой длины и знаки по порядку.
struct Code([usize; 16], Vec<usize>);

impl Code {
    fn new(lengths: &[usize]) -> Code {
        let mut count = [0; 16];
        lengths.iter().for_each(|l| count[*l] += 1);
        count[0] = 0;
        let mut symbols: Vec<usize> = (0..lengths.len()).filter(|s| lengths[*s] != 0).collect();
        symbols.sort_by_key(|s| lengths[*s]);
        Code(count, symbols)
    }

    fn next(&self, bits: &mut Bits) -> Option<usize> {
        let (mut code, mut first, mut index) = (0, 0, 0);
        for count in &self.0[1..] {
            code |= bits.take(1)?;
            if code < first + count {
                return self.1.get(index + code.checked_sub(first)?).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

/// RFC 1951. `None` — поток испорчен или длиннее `limit`.
fn inflate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let (mut bits, mut out) = (Bits(data, 0), Vec::new());
    loop {
        let last = bits.take(1)? == 1;
        let (literals, distances) = match bits.take(2)? {
            0 => {
                bits.1 = bits.1.next_multiple_of(8);
                let len = bits.take(16)?;
                bits.take(16)?;
                let at = bits.1 / 8;
                out.extend_from_slice(data.get(at..at + len)?);
                bits.1 += len * 8;
                if out.len() > limit {
                    return None;
                }
                if last {
                    return Some(out);
                }
                continue;
            }
            1 => {
                let fixed: Vec<usize> = (0..288)
                    .map(|i| match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    })
                    .collect();
                (Code::new(&fixed), Code::new(&[5; 30]))
            }
            2 => {
                let (l, d, c) = (bits.take(5)? + 257, bits.take(5)? + 1, bits.take(4)? + 4);
                let mut lengths = [0; 19];
                for i in &ORDER[..c] {
                    lengths[*i] = bits.take(3)?;
                }
                let code = Code::new(&lengths);
                let mut all = Vec::new();
                while all.len() < l + d {
                    let (value, times) = match code.next(&mut bits)? {
                        16 => (*all.last()?, 3 + bits.take(2)?),
                        17 => (0, 3 + bits.take(3)?),
                        18 => (0, 11 + bits.take(7)?),
                        n => (n, 1),
                    };
                    all.extend(std::iter::repeat_n(value, times));
                }
                (all.len() == l + d).then_some(())?;
                (Code::new(&all[..l]), Code::new(&all[l..]))
            }
            _ => return None,
        };
        loop {
            match literals.next(&mut bits)? {
                256 => break,
                b if b < 256 => out.push(b as u8),
                s => {
                    let s = s - 257;
                    let len = match s {
                        0..=7 => s + 3,
                        8..=27 => {
                            let extra = s / 4 - 1;
                            ((4 + s % 4) << extra) + 3 + bits.take(extra)?
                        }
                        28 => 258,
                        _ => return None,
                    };
                    let s = distances.next(&mut bits)?;
                    let distance = match s {
                        0..=3 => s + 1,
                        _ => {
                            let extra = s / 2 - 1;
                            ((2 + s % 2) << extra) + 1 + bits.take(extra)?
                        }
                    };
                    let from = out.len().checked_sub(distance)?;
                    (0..len).for_each(|i| out.push(out[from + i]));
                }
            }
            if out.len() > limit {
                return None;
            }
        }
        if last {
            return Some(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"counter 1\ncounter 2\ncounter 3\n";
    /// `zlib`, `Z_FIXED`.
    const FIXED: &[u8] = &[
        0x4b, 0xce, 0x2f, 0xcd, 0x2b, 0x49, 0x2d, 0x52, 0x30, 0xe4, 0x4a, 0x86, 0xb2, 0x8c, 0xe0, 0x2c, 0x63, 0x2e, 0x00,
    ];

    /// Архив прежнего наблюдателя: каждый вид блока, предел и порча. Архив
    /// приходит извне, и порча — отказ, а не паника и не память без предела.
    #[test]
    fn blocks_are_read_up_to_the_declared_size() {
        let stored = |last: u8, data: &[u8]| {
            let len = data.len() as u16;
            [&[last][..], &len.to_le_bytes(), &(!len).to_le_bytes(), data].concat()
        };
        let two = [stored(0, b"counter 0\n"), stored(1, TEXT)].concat();
        let both = [&b"counter 0\n"[..], TEXT].concat();
        for (packed, data) in [(FIXED.to_vec(), TEXT), (stored(1, TEXT), TEXT), (two, &both)] {
            assert_eq!(inflate(&packed, data.len()).as_deref(), Some(data));
            assert_eq!(inflate(&packed, data.len() - 1), None);
            for cut in 0..packed.len() {
                assert_eq!(inflate(&packed[..cut], 1 << 20), None, "{cut}");
            }
            for bit in 0..packed.len() * 8 {
                let mut bad = packed.clone();
                bad[bit / 8] ^= 1 << (bit % 8);
                assert!(inflate(&bad, 1 << 16).is_none_or(|d| d.len() <= 1 << 16));
            }
        }
        // Неизвестный вид блока и повтор того, чего ещё не было.
        assert_eq!(inflate(&[7], 100), None);
        assert_eq!(inflate(&[0x03, 0x02, 0], 100), None);
    }
}
