//! HPACK (RFC 7541): разбор блока заголовков клиента и запись заголовков
//! ответа.
//!
//! Разбор строгий: индекс 0 или за таблицей, целое длиннее 2^24, строка
//! длиннее остатка блока, EOS внутри строки Хаффмана, дополнение длиннее
//! 7 бит или не из единиц, смена размера таблицы не в начале блока или
//! больше объявленного — ошибка сжатия (соединение закрывается: таблица
//! клиента и наша разошлись бы). Список заголовков сверх предела блок
//! дочитывает (таблица должна остаться согласованной), но полей больше не
//! копирует: сотня ссылок на запись в 4 КиБ стоит сотню байт блока, а не
//! 400 КиБ памяти.
//!
//! Ответы пишутся без динамической таблицы и без Хаффмана: состояния
//! сжатия у нас нет, сменить размер таблицы клиент нам не может навредить.

use crate::tables::{HUFFMAN, STATIC};
use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Ошибка сжатия: соединение — `COMPRESSION_ERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpackError;

/// Размер динамической таблицы по умолчанию и наш предел
/// (`SETTINGS_HEADER_TABLE_SIZE` не меняем).
pub const TABLE_SIZE: usize = 4096;
/// Целые HPACK больше этого — ошибка (длины, индексы, размер таблицы).
const MAX_INT: u64 = 1 << 24;

/// Канонический код Хаффмана: для каждой длины — первый код, число кодов
/// и где в `syms` начинаются их символы.
struct Canon {
    first: [u32; 31],
    count: [u32; 31],
    offset: [u32; 31],
    syms: [u16; 257],
}

const fn canon() -> Canon {
    let mut c = Canon {
        first: [u32::MAX; 31],
        count: [0; 31],
        offset: [0; 31],
        syms: [u16::MAX; 257],
    };
    let mut i = 0;
    while i < 257 {
        let (code, len) = HUFFMAN[i];
        let l = len as usize;
        c.count[l] += 1;
        if code < c.first[l] {
            c.first[l] = code;
        }
        i += 1;
    }
    let mut off = 0;
    let mut l = 0;
    while l < 31 {
        c.offset[l] = off;
        off += c.count[l];
        l += 1;
    }
    // Коды одной длины идут подряд: каждое место заполняется ровно раз,
    // иначе — ошибка сборки.
    i = 0;
    while i < 257 {
        let (code, len) = HUFFMAN[i];
        let l = len as usize;
        let k = code - c.first[l];
        assert!(k < c.count[l], "huffman code is not canonical");
        let at = (c.offset[l] + k) as usize;
        assert!(c.syms[at] == u16::MAX, "huffman code repeats");
        c.syms[at] = i as u16;
        i += 1;
    }
    c
}

const CANON: Canon = canon();

/// Строка Хаффмана в `out`, не длиннее `max` байт.
fn huffman(src: &[u8], out: &mut Vec<u8>, max: usize) -> Result<(), HpackError> {
    let c = &CANON;
    let (mut code, mut len) = (0u32, 0usize);
    for &b in src {
        for bit in (0..8).rev() {
            code = (code << 1) | u32::from((b >> bit) & 1);
            len += 1;
            if len > 30 {
                return Err(HpackError);
            }
            if c.count[len] > 0 && code >= c.first[len] && code - c.first[len] < c.count[len] {
                let sym = c.syms[(c.offset[len] + code - c.first[len]) as usize];
                if sym == 256 || out.len() >= max {
                    return Err(HpackError);
                }
                out.push(sym as u8);
                code = 0;
                len = 0;
            }
        }
    }
    // Дополнение: не длиннее 7 бит, только единицы (начало EOS).
    if len > 7 || code != (1u32 << len) - 1 {
        return Err(HpackError);
    }
    Ok(())
}

/// Целое с префиксом в `prefix` бит (5.1).
fn int(buf: &[u8], pos: &mut usize, prefix: u8) -> Result<usize, HpackError> {
    let mask = (1u16 << prefix) - 1;
    let first = u16::from(*buf.get(*pos).ok_or(HpackError)?) & mask;
    *pos += 1;
    if first < mask {
        return Ok(usize::from(first));
    }
    let mut v = u64::from(mask);
    let mut shift = 0;
    loop {
        let b = *buf.get(*pos).ok_or(HpackError)?;
        *pos += 1;
        v += u64::from(b & 0x7f) << shift;
        if v > MAX_INT {
            return Err(HpackError);
        }
        if b & 0x80 == 0 {
            return Ok(v as usize);
        }
        shift += 7;
        if shift > 21 {
            return Err(HpackError);
        }
    }
}

/// Строка (5.2) в `out` (очищается). `keep == false` — только пропустить.
fn string(buf: &[u8], pos: &mut usize, out: &mut Vec<u8>, keep: bool) -> Result<(), HpackError> {
    let h = *buf.get(*pos).ok_or(HpackError)? & 0x80 != 0;
    let len = int(buf, pos, 7)?;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or(HpackError)?;
    let raw = &buf[*pos..end];
    *pos = end;
    out.clear();
    if h {
        // Хаффман даёт не больше 8/5 байта на байт; проверяется всегда,
        // даже если поле не нужно: ошибка в нём — ошибка блока.
        huffman(raw, out, raw.len() * 8 / 5 + 1)?;
        if !keep {
            out.clear();
        }
    } else if keep {
        out.extend_from_slice(raw);
    }
    Ok(())
}

/// Состояние разбора блоков одного соединения.
#[derive(Debug)]
pub struct Decoder {
    /// Новые записи — в начале.
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    /// Текущий предел (меняет клиент, не больше [`TABLE_SIZE`]).
    max: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Поле запроса: имя и значение, как пришли.
pub type Field = (Vec<u8>, Vec<u8>);

impl Decoder {
    pub fn new() -> Self {
        Self {
            table: VecDeque::new(),
            size: 0,
            max: TABLE_SIZE,
        }
    }

    /// Байт в динамической таблице (по правилу HPACK: имя + значение + 32).
    pub fn table_size(&self) -> usize {
        self.size
    }

    fn evict(&mut self, max: usize) {
        while self.size > max {
            let (n, v) = self.table.pop_back().expect("table");
            self.size -= n.len() + v.len() + 32;
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let s = name.len() + value.len() + 32;
        if s > self.max {
            // Запись больше таблицы — таблица пустеет (4.4), не ошибка.
            self.table.clear();
            self.size = 0;
            return;
        }
        self.evict(self.max - s);
        self.size += s;
        self.table.push_front((name, value));
    }

    fn entry(&self, index: usize) -> Result<(&[u8], &[u8]), HpackError> {
        match index {
            0 => Err(HpackError),
            1..=61 => {
                let (n, v) = STATIC[index - 1];
                Ok((n.as_bytes(), v.as_bytes()))
            }
            _ => self
                .table
                .get(index - 62)
                .map(|(n, v)| (n.as_slice(), v.as_slice()))
                .ok_or(HpackError),
        }
    }

    /// Разбирает блок целиком. Поля — в `fields`, пока их размер по правилу
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (имя + значение + 32) не больше
    /// `max_list`; `Ok(false)` — список больше предела (поля собраны не все,
    /// таблица согласована).
    pub fn decode(
        &mut self,
        block: &[u8],
        max_list: usize,
        fields: &mut Vec<Field>,
    ) -> Result<bool, HpackError> {
        let mut pos = 0;
        let mut listed = 0usize;
        // Байт, скопированных из литералов в поля и таблицу. Ссылка на
        // длинное имя из таблицы стоит 2 байта блока и ~4 КиБ копий: без
        // предела один блок в 32 КиБ давал сотни мегабайт копирования
        // (аудит 16.12, H2). Сверх предела — ошибка сжатия соединения.
        let mut copied = 0usize;
        let budget = max_list.saturating_mul(2).saturating_add(4 * TABLE_SIZE);
        let mut fits = true;
        let mut first = true;
        let (mut name, mut value) = (Vec::new(), Vec::new());
        while pos < block.len() {
            let b = block[pos];
            let at_start = first;
            first = false;
            if b & 0x80 != 0 {
                // Индексированное поле (6.1).
                let i = int(block, &mut pos, 7)?;
                let (en, ev) = self.entry(i)?;
                listed = listed.saturating_add(en.len() + ev.len() + 32);
                if fits && listed <= max_list {
                    fields.push((en.to_vec(), ev.to_vec()));
                } else {
                    fits = false;
                }
                continue;
            } else if b & 0xe0 == 0x20 {
                // Смена размера таблицы (6.3): только в начале блока.
                if !at_start {
                    return Err(HpackError);
                }
                let s = int(block, &mut pos, 5)?;
                if s > TABLE_SIZE {
                    return Err(HpackError);
                }
                self.max = s;
                self.evict(s);
                // Две смены подряд допустимы (4.2).
                first = true;
                continue;
            } else {
                // Литерал: с индексацией (6.2.1, 01xxxxxx), без (0000xxxx),
                // никогда не индексировать (0001xxxx).
                let indexing = b & 0xc0 == 0x40;
                let prefix = if indexing { 6 } else { 4 };
                let i = int(block, &mut pos, prefix)?;
                // Поле нужно: для таблицы или для списка.
                let keep = indexing || fits;
                if i == 0 {
                    string(block, &mut pos, &mut name, keep)?;
                } else if keep {
                    let (en, _) = self.entry(i)?;
                    name.clear();
                    name.extend_from_slice(en);
                } else {
                    // Не нужно: только проверка индекса, без копии имени.
                    self.entry(i)?;
                }
                string(block, &mut pos, &mut value, keep)?;
                if !keep {
                    // Длину пропущенного поля всё равно считаем.
                    listed = usize::MAX;
                    continue;
                }
                let size = name.len() + value.len() + 32;
                copied = copied.saturating_add(size);
                if copied > budget {
                    return Err(HpackError);
                }
                listed = listed.saturating_add(size);
                let push = fits && listed <= max_list;
                fits = push;
                match (push, indexing) {
                    (true, true) => {
                        fields.push((name.clone(), value.clone()));
                        self.insert(core::mem::take(&mut name), core::mem::take(&mut value));
                    }
                    (true, false) => {
                        fields.push((core::mem::take(&mut name), core::mem::take(&mut value)));
                    }
                    (false, true) => {
                        self.insert(core::mem::take(&mut name), core::mem::take(&mut value));
                    }
                    (false, false) => {}
                }
            }
        }
        Ok(fits)
    }
}

fn put_int(out: &mut Vec<u8>, first: u8, prefix: u8, v: usize) {
    let mask = (1usize << prefix) - 1;
    if v < mask {
        out.push(first | v as u8);
        return;
    }
    out.push(first | mask as u8);
    let mut v = v - mask;
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    put_int(out, 0, 7, s.len());
    out.extend_from_slice(s);
}

/// `:status` ответа: индекс статической таблицы для частых, иначе литерал
/// с именем из таблицы (индекс 8).
pub fn encode_status(status: u16, out: &mut Vec<u8>) {
    let idx = match status {
        200 => 8,
        204 => 9,
        206 => 10,
        304 => 11,
        400 => 12,
        404 => 13,
        500 => 14,
        _ => 0,
    };
    if idx != 0 {
        out.push(0x80 | idx);
        return;
    }
    put_int(out, 0, 4, 8);
    let d = [
        b'0' + (status / 100 % 10) as u8,
        b'0' + (status / 10 % 10) as u8,
        b'0' + (status % 10) as u8,
    ];
    put_string(out, &d);
}

/// Поле ответа: литерал без индексации; имя из статической таблицы, если
/// там есть (`name` — уже в нижнем регистре).
pub fn encode_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    match STATIC.iter().position(|(n, _)| n.as_bytes() == name) {
        Some(i) => put_int(out, 0, 4, i + 1),
        None => {
            out.push(0);
            put_string(out, name);
        }
    }
    put_string(out, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_statuses_use_static_table() {
        for (i, status) in [200, 204, 206, 304, 400, 404, 500].into_iter().enumerate() {
            let mut out = Vec::new();
            encode_status(status, &mut out);
            assert_eq!(out, [0x88 + i as u8], "{status}");
        }
    }

    #[test]
    fn runtime_canon_matches_const_tables() {
        let c = canon();
        assert_eq!(c.count.iter().sum::<u32>(), 257);
        assert_eq!(c.count, CANON.count);
        assert_eq!(c.first, CANON.first);
        assert_eq!(c.offset, CANON.offset);
        assert_eq!(c.syms, CANON.syms);
    }

    #[test]
    fn decoder_default_oversized_insert_and_skipped_fields() {
        let mut d = Decoder::default();
        assert_eq!(d.table_size(), 0);

        // Список уже не помещается (max_list = 0), поэтому следующий литерал
        // без индексации читает только имя из статической таблицы и значение.
        let mut fields = Vec::new();
        let skipped = [0x82, 0x08, 0x01, b'a'];
        assert!(!d.decode(&skipped, 0, &mut fields).unwrap());
        assert!(fields.is_empty());

        // Литерал без индексации с именем из таблицы и Huffman-значением, когда
        // поле уже не нужно: Huffman проверяется, но результат отбрасывается.
        let mut out = alloc::vec![b'x'];
        let mut pos = 0;
        string(&[0x81, 0x07], &mut pos, &mut out, false).unwrap();
        assert_eq!(pos, 2);
        assert!(out.is_empty());
        assert_eq!(
            {
                let mut p = 0;
                let mut o = Vec::new();
                string(&[0x81, 0x07], &mut p, &mut o, true).unwrap();
                o
            },
            b"0"
        );

        // Запись больше таблицы очищает её целиком, но не считается ошибкой.
        let mut block = Vec::new();
        block.push(0x40);
        put_string(&mut block, b"x");
        put_string(&mut block, b"y");
        block.push(0x40);
        put_string(&mut block, b"big");
        put_string(&mut block, &alloc::vec![b'b'; TABLE_SIZE]);
        let mut fields = Vec::new();
        assert!(d.decode(&block, 1 << 20, &mut fields).unwrap());
        assert_eq!(fields.len(), 2);
        assert_eq!(d.table_size(), 0);
    }

    #[test]
    fn integers_reject_overlong_continuation() {
        let mut p = 0;
        assert!(int(&[0x1f, 0x80, 0x80, 0x80, 0x80], &mut p, 5).is_err());
        assert_eq!(p, 5);
    }

    #[test]
    fn integers() {
        // C.1: 10 в 5 битах, 1337 в 5 битах, 42 в 8 битах.
        for (bytes, prefix, v) in [
            (&[0x0a][..], 5, 10),
            (&[0x1f, 0x9a, 0x0a][..], 5, 1337),
            (&[0x2a][..], 8, 42),
        ] {
            let mut p = 0;
            assert_eq!(int(bytes, &mut p, prefix), Ok(v));
            assert_eq!(p, bytes.len());
            let mut out = Vec::new();
            put_int(&mut out, 0, prefix, v);
            assert_eq!(out, bytes);
        }
        let mut p = 0;
        assert!(int(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0x0f], &mut p, 5).is_err());
    }
}
