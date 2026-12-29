//! Чтение базы SQLite: таблицы и строки, без записи и без SQL.
//!
//! База — байты файла и его журнала (`-wal` или `-journal`) из одного снимка
//! тома: снимок берёт их в один миг, как после сбоя питания, поэтому читается
//! то же, что прочла бы сама SQLite. Формат — <https://www.sqlite.org/fileformat2.html>.
//!
//! Файл написала программа, и верить ему нельзя: любые байты дают ошибку, а не
//! панику и не вечный обход.

use std::cell::Cell as Slot;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::time::Instant;

pub const MAGIC: &[u8] = b"SQLite format 3\0";
/// Глубже дерево не бывает и при страницах по 512 байт.
const DEPTH: usize = 40;

#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
    /// Столбец добавлен после строки: действует его DEFAULT.
    Absent,
}

/// Где лежат байты файла: в памяти или куском файла на диске — база в архиве
/// копии бывает больше памяти.
#[derive(Clone, Copy)]
pub enum Bytes<'a> {
    Memory(&'a [u8]),
    Part { file: &'a File, at: u64, len: u64 },
}

impl Bytes<'_> {
    pub const NONE: Bytes<'static> = Bytes::Memory(&[]);

    fn len(&self) -> u64 {
        match self {
            Bytes::Memory(b) => b.len() as u64,
            Bytes::Part { len, .. } => *len,
        }
    }

    /// `n` байтов с места `from`; `None` — столько там нет.
    pub fn read(&self, from: u64, n: usize) -> Res<Option<Vec<u8>>> {
        if from.checked_add(n as u64).is_none_or(|end| end > self.len()) {
            return Ok(None);
        }
        match self {
            Bytes::Memory(b) => Ok(Some(b[from as usize..from as usize + n].to_vec())),
            Bytes::Part { file, at, .. } => {
                let mut out = vec![0; n];
                read_at(file, &mut out, at + from).map_err(|e| e.to_string())?;
                Ok(Some(out))
            }
        }
    }
}

#[cfg(unix)]
fn read_at(file: &File, out: &mut [u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, out, at)
}

#[cfg(windows)]
fn read_at(file: &File, mut out: &mut [u8], mut at: u64) -> std::io::Result<()> {
    while !out.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_read(file, out, at)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        out = &mut out[n..];
        at += n as u64;
    }
    Ok(())
}

pub struct Table {
    pub name: String,
    root: u32,
    sql: String,
}

/// Место в файле базы ([`Db::space`]), байт.
pub struct Space {
    pub size: u64,
    pub free: u64,
    /// `auto_vacuum`, как его называет SQLite.
    pub vacuum: &'static str,
}

pub struct Db<'a> {
    file: Bytes<'a>,
    /// `-wal` или `-journal`: откуда страницы `fresh`.
    log: Bytes<'a>,
    /// Страницы из журнала: где лежит последняя.
    fresh: HashMap<u32, u64>,
    page: usize,
    /// Байты страницы без хвоста, отданного расширениям.
    usable: usize,
    pages: u32,
    /// Страниц, которые обход ещё может взять: каждая нужна ему один раз, и
    /// испорченные ссылки не водят его по кругу.
    left: Slot<u32>,
    /// Дольше не читать ([`Db::check`]).
    until: Slot<Option<Instant>>,
    /// 1 — UTF-8, 2 — UTF-16LE, 3 — UTF-16BE.
    encoding: u32,
}

type Res<T> = Result<T, String>;

fn broken() -> String {
    "the database file is damaged".into()
}

fn be16(b: &[u8], at: usize) -> Res<usize> {
    let b = b.get(at..at + 2).ok_or_else(broken)?;
    Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

fn be32(b: &[u8], at: usize) -> Res<u32> {
    let b = b.get(at..at + 4).ok_or_else(broken)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Число переменной длины и сколько байтов оно заняло.
fn varint(b: &[u8]) -> Res<(u64, usize)> {
    let mut v = 0u64;
    for (i, &x) in b.iter().take(9).enumerate() {
        if i == 8 {
            return Ok((v << 8 | u64::from(x), 9));
        }
        v = v << 7 | u64::from(x & 0x7f);
        if x < 0x80 {
            return Ok((v, i + 1));
        }
    }
    Err(broken())
}

impl<'a> Db<'a> {
    pub fn open(file: Bytes<'a>, wal: Bytes<'a>, journal: Bytes<'a>) -> Res<Db<'a>> {
        Self::open_until(file, wal, journal, None)
    }

    /// [`Db::open`] со сроком: журнал читается весь, а он бывает больше базы.
    pub fn open_until(
        file: Bytes<'a>,
        wal: Bytes<'a>,
        journal: Bytes<'a>,
        until: Option<Instant>,
    ) -> Res<Db<'a>> {
        let head = file.read(0, 100)?.filter(|h| h.starts_with(MAGIC));
        let head = head.ok_or("not an SQLite database")?;
        let mut db = Db {
            file,
            log: Bytes::NONE,
            fresh: HashMap::new(),
            page: 0,
            usable: 0,
            pages: 0,
            left: 0.into(),
            until: until.into(),
            encoding: 1,
        };
        if !db.read_journal(journal)? {
            db.page = match be16(&head, 16)? {
                1 => 65536,
                n if n.is_power_of_two() && n >= 512 => n,
                _ => return Err(broken()),
            };
            db.pages = u32::try_from(file.len() / db.page as u64).map_err(|_| broken())?;
            db.read_wal(wal)?;
        }
        // Число страниц назвал журнал: память под их список — не по его слову.
        // Свободных страниц за концом файла бывает много, но не в разы больше.
        let bytes = u64::from(db.pages) * db.page as u64;
        if bytes > 16 * (file.len() + journal.len() + wal.len()) + (1 << 30) {
            return Err(broken());
        }
        let first = db.get(1)?;
        db.usable = db.page - usize::from(first[20]);
        if db.usable < 480 {
            return Err(broken());
        }
        // Число страниц в заголовке верно, если его писала та же версия, что и
        // саму базу; хвост файла за ним — не база.
        let pages = be32(&first, 28)?;
        if pages != 0 && first[24..28] == first[92..96] {
            if pages > db.pages {
                return Err(format!(
                    "the database file is cut short: {} pages of {pages}",
                    db.pages
                ));
            }
            db.pages = pages;
        }
        db.encoding = match be32(&first, 56)? {
            n @ 0..=3 => n.max(1),
            _ => return Err(broken()),
        };
        db.until.set(None);
        Ok(db)
    }

    /// Журнал отката незаконченной записи: прежние страницы возвращаются, как
    /// при первом открытии после сбоя. `false` — откатывать нечего. Запись с
    /// неверной суммой — конец журнала.
    fn read_journal(&mut self, log: Bytes<'a>) -> Res<bool> {
        const HOT: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
        let Some(head) = log.read(0, 28)?.filter(|h| h.starts_with(&HOT)) else {
            return Ok(false);
        };
        // В конце — имя общего журнала нескольких баз. Здесь его нет, а без
        // него запись закончена.
        if log.len() > 28 && log.read(log.len() - 8, 8)?.is_some_and(|t| t == HOT) {
            return Ok(false);
        }
        let (sector, page) = (be32(&head, 20)?, be32(&head, 24)? as usize);
        let sizes = |n: usize| n.is_power_of_two() && (512..=65536).contains(&n);
        if !sizes(page) || !(sector.is_power_of_two() && (32..=65536).contains(&sector)) {
            return Err(broken());
        }
        self.page = page;
        self.pages = be32(&head, 16)?;
        self.log = log;
        let (sector, record) = (u64::from(sector), page as u64 + 8);
        let mut at = 0;
        while let Some(head) = log.read(at, 28)?.filter(|h| h.starts_with(&HOT)) {
            let nonce = be32(&head, 12)?;
            at += sector;
            let all = log.len().saturating_sub(at) / record;
            let count = match be32(&head, 8)? {
                u32::MAX => all,
                n => all.min(n.into()),
            };
            for _ in 0..count {
                self.in_time()?;
                let Some(r) = log.read(at, page + 8)? else {
                    return Ok(true);
                };
                let data = &r[4..4 + page];
                let sum = (1..).map_while(|k| page.checked_sub(200 * k).filter(|i| *i > 0));
                let sum = sum.fold(nonce, |s, i| s.wrapping_add(data[i].into()));
                let n = be32(&r, 0)?;
                if n == 0 || sum != be32(&r, 4 + page)? {
                    return Ok(true);
                }
                if n <= self.pages {
                    self.fresh.entry(n).or_insert(at + 4);
                }
                at += record;
            }
            at = at.next_multiple_of(sector);
        }
        Ok(true)
    }

    /// Страницы из `-wal` до последней законченной транзакции. Кадр с чужой
    /// солью или неверной суммой — конец журнала, как и у самой SQLite.
    fn read_wal(&mut self, wal: Bytes<'a>) -> Res<()> {
        let Some(head) = wal.read(0, 32)? else {
            return Ok(());
        };
        let word: fn([u8; 4]) -> u32 = match be32(&head, 0)? {
            0x377f_0682 => u32::from_le_bytes,
            0x377f_0683 => u32::from_be_bytes,
            _ => return Ok(()),
        };
        let sum = |mut s: (u32, u32), data: &[u8]| {
            for x in data.as_chunks::<8>().0 {
                let a = word([x[0], x[1], x[2], x[3]]);
                let b = word([x[4], x[5], x[6], x[7]]);
                s.0 = s.0.wrapping_add(a).wrapping_add(s.1);
                s.1 = s.1.wrapping_add(b).wrapping_add(s.0);
            }
            s
        };
        let mut s = sum((0, 0), &head[..24]);
        if s != (be32(&head, 24)?, be32(&head, 28)?) || be32(&head, 8)? as usize != self.page {
            return Ok(());
        }
        let mut open = Vec::new();
        let mut at = 32;
        while let Some(frame) = wal.read(at, 24 + self.page)? {
            self.in_time()?;
            s = sum(sum(s, &frame[..8]), &frame[24..]);
            if frame[8..16] != head[16..24] || s != (be32(&frame, 16)?, be32(&frame, 20)?) {
                break;
            }
            open.push((be32(&frame, 0)?, at + 24));
            let commit = be32(&frame, 4)?;
            if commit != 0 {
                self.fresh.extend(open.drain(..));
                self.pages = commit;
            }
            at += 24 + self.page as u64;
        }
        self.log = wal;
        Ok(())
    }

    /// База одним файлом: журнал уже применён, и настоящей SQLite он не нужен.
    /// Больше `most` байтов не собирать: число страниц назвал сам файл.
    pub fn flat(&self, most: u64) -> Res<Vec<u8>> {
        let size = u64::from(self.pages) * self.page as u64;
        if size > most {
            return Err(format!("the database is {} MiB, more than {}", size >> 20, most >> 20));
        }
        let mut out = Vec::with_capacity(size as usize);
        for n in 1..=self.pages {
            // Свободную страницу за концом файла SQLite в журнал не пишет.
            let past = u64::from(n) * self.page as u64 > self.file.len();
            if past && !self.fresh.contains_key(&n) {
                out.resize(out.len() + self.page, 0);
            } else {
                out.extend(self.get(n)?);
            }
        }
        // Версии записи и чтения: 2 требует `-wal`, а его больше нет.
        out.get_mut(18..20).ok_or_else(broken)?.fill(1);
        Ok(out)
    }

    /// Сколько байтов в базе и сколько из них — свободные страницы: файл не
    /// укорачивается после удаления строк сам.
    pub fn space(&self) -> Res<Space> {
        let head = self.get(1)?;
        let bytes = |pages: u32| u64::from(pages) * self.page as u64;
        // Число страниц в списке назвал сам файл.
        let free = bytes(be32(&head, 36)?.min(self.pages));
        let vacuum = match (be32(&head, 52)?, be32(&head, 64)?) {
            (0, _) => "none",
            (_, 0) => "full",
            _ => "incremental",
        };
        Ok(Space { size: bytes(self.pages), free, vacuum })
    }

    fn get(&self, n: u32) -> Res<Vec<u8>> {
        if n == 0 || n > self.pages {
            return Err(broken());
        }
        let (from, at) = match self.fresh.get(&n) {
            Some(&at) => (self.log, at),
            None => (self.file, u64::from(n - 1) * self.page as u64),
        };
        from.read(at, self.page)?.ok_or_else(broken)
    }

    fn step(&self, n: u32) -> Res<Vec<u8>> {
        let left = self.left.get().checked_sub(1).ok_or_else(broken)?;
        self.left.set(left);
        self.in_time()?;
        self.get(n)
    }

    fn in_time(&self) -> Res<()> {
        if self.until.get().is_some_and(|t| Instant::now() > t) {
            return Err("the check of the database takes too long".into());
        }
        Ok(())
    }

    /// Запись ячейки: `size` байтов, начало — в странице, остальное — в цепочке.
    fn payload(&self, page: &[u8], at: usize, size: u64) -> Res<Vec<u8>> {
        self.long(page, at, size, self.usable - 35, &mut |_| Ok(())).map(|(r, _)| r)
    }

    /// То же, но в странице не больше `most`; `page_of` узнаёт страницы
    /// цепочки. Возвращает и число байтов ячейки в самой странице.
    fn long(
        &self,
        page: &[u8],
        at: usize,
        size: u64,
        most: usize,
        page_of: &mut dyn FnMut(u32) -> Res<()>,
    ) -> Res<(Vec<u8>, usize)> {
        let limit = u64::from(self.pages) * self.page as u64;
        let size = usize::try_from(size.min(limit + 1)).map_err(|_| broken())?;
        if size as u64 > limit {
            return Err(broken());
        }
        let u = self.usable;
        let here = if size <= most {
            size
        } else {
            let least = (u - 12) * 32 / 255 - 23;
            let k = least + (size - least) % (u - 4);
            if k <= most { k } else { least }
        };
        let mut out = page.get(at..at + here).ok_or_else(broken)?.to_vec();
        let taken = here + if here < size { 4 } else { 0 };
        if here < size {
            let mut next = be32(page, at + here)?;
            while out.len() < size {
                page_of(next)?;
                let p = self.step(next)?;
                let n = (size - out.len()).min(u - 4);
                out.extend_from_slice(&p[4..4 + n]);
                next = be32(&p, 0)?;
            }
            if next != 0 {
                return Err(broken());
            }
        }
        Ok((out, taken))
    }

    /// Строки дерева с ключа `from` по порядку; `f` вернула `false` — хватит.
    fn walk(
        &self,
        n: u32,
        from: i64,
        depth: usize,
        f: &mut dyn FnMut(i64, Vec<u8>) -> Res<bool>,
    ) -> Res<bool> {
        if depth == DEPTH {
            return Err(broken());
        }
        let p = &self.step(n)?[..];
        let h = if n == 1 { 100 } else { 0 };
        let cells = be16(p, h + 3)?;
        match p[h] {
            0x0d => {
                for i in 0..cells {
                    let at = be16(p, h + 8 + 2 * i)?;
                    let (size, a) = varint(p.get(at..).ok_or_else(broken)?)?;
                    let (key, b) = varint(p.get(at + a..).ok_or_else(broken)?)?;
                    let key = key as i64;
                    if key >= from && !f(key, self.payload(p, at + a + b, size)?)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            0x05 => {
                for i in 0..cells {
                    let at = be16(p, h + 12 + 2 * i)?;
                    let (key, _) = varint(p.get(at + 4..).ok_or_else(broken)?)?;
                    if key as i64 >= from && !self.walk(be32(p, at)?, from, depth + 1, f)? {
                        return Ok(false);
                    }
                }
                self.walk(be32(p, h + 8)?, from, depth + 1, f)
            }
            _ => Err(broken()),
        }
    }

    fn text(&self, b: &[u8]) -> String {
        let wide = |word: fn([u8; 2]) -> u16| {
            let units: Vec<u16> = b.as_chunks().0.iter().map(|x| word(*x)).collect();
            String::from_utf16_lossy(&units)
        };
        match self.encoding {
            2 => wide(u16::from_le_bytes),
            3 => wide(u16::from_be_bytes),
            _ => String::from_utf8_lossy(b).into_owned(),
        }
    }

    fn record(&self, r: &[u8]) -> Res<Vec<Cell>> {
        let (head, mut at) = varint(r)?;
        let mut head = r.get(at..usize::try_from(head).map_err(|_| broken())?);
        at = varint(r)?.0 as usize;
        let mut cells = Vec::new();
        while let Some(h) = head.filter(|h| !h.is_empty()) {
            let (kind, n) = varint(h)?;
            head = h.get(n..);
            let size = match kind {
                0 | 8 | 9 => 0,
                1..=4 => kind,
                5 => 6,
                6 | 7 => 8,
                10 | 11 => return Err(broken()),
                n => (n - 12) / 2,
            };
            let end = usize::try_from(size).ok().and_then(|s| at.checked_add(s));
            let end = end.ok_or_else(broken)?;
            let b = r.get(at..end).ok_or_else(broken)?;
            at = end;
            let int = || {
                let first = if b.first().is_some_and(|x| x & 0x80 != 0) { -1 } else { 0 };
                b.iter().fold(first, |v: i64, x| v << 8 | i64::from(*x))
            };
            cells.push(match kind {
                0 => Cell::Null,
                1..=6 => Cell::Int(int()),
                7 => Cell::Real(f64::from_bits(int() as u64)),
                8 => Cell::Int(0),
                9 => Cell::Int(1),
                n if n % 2 == 0 => Cell::Blob(b.to_vec()),
                _ => Cell::Text(self.text(b)),
            });
        }
        Ok(cells)
    }

    /// Таблицы программы, без служебных `sqlite_*` и виртуальных.
    pub fn tables(&self) -> Res<Vec<Table>> {
        let mut out = Vec::new();
        self.left.set(self.pages);
        self.walk(1, i64::MIN, 0, &mut |_, r| {
            if let [Cell::Text(kind), Cell::Text(name), _, Cell::Int(root), Cell::Text(sql)] =
                &self.record(&r)?[..]
                && kind == "table"
                && *root > 0
                && !name.starts_with("sqlite_")
            {
                out.push(Table {
                    name: name.clone(),
                    root: u32::try_from(*root).map_err(|_| broken())?,
                    sql: sql.clone(),
                });
            }
            Ok(true)
        })?;
        Ok(out)
    }

    pub fn count(&self, t: &Table) -> Res<u64> {
        let mut n = 0;
        self.rows(t, i64::MIN, &mut |_, _| {
            n += 1;
            Ok(true)
        })?;
        Ok(n)
    }

    /// Строки с `rowid` не меньше `from`: номер и ячейки по [`Table::columns`].
    pub fn rows(
        &self,
        t: &Table,
        from: i64,
        f: &mut dyn FnMut(i64, Vec<Cell>) -> Res<bool>,
    ) -> Res<()> {
        let shape = t.shape()?;
        self.left.set(self.pages);
        self.walk(t.root, from, 0, &mut |key, r| {
            let mut cells = self.record(&r)?;
            cells.resize(shape.names.len().max(cells.len()), Cell::Absent);
            // INTEGER PRIMARY KEY хранится только ключом строки.
            if let Some(c) = shape.key.and_then(|k| cells.get_mut(k)) {
                *c = Cell::Int(key);
            }
            f(key, cells)
        })?;
        Ok(())
    }
}

/// Дерево таблицы или индекса при проверке.
struct Tree<'s> {
    /// Уже занятые страницы.
    seen: &'s mut [bool],
    /// Глубина листьев: у всех одна.
    leaves: Option<usize>,
    last: Option<i64>,
    count: u64,
    rowids: bool,
}

/// Строки таблицы или записи индекса, свёрнутые в суммы: у таблицы и её
/// индекса они равны, в каком бы порядке ни шли записи.
#[derive(Default)]
struct Sums {
    rowids: u64,
    /// По столбцам — сумма по парам «номер строки, значение»; `None` — не у
    /// всех строк значение известно.
    columns: Vec<Option<u64>>,
}

/// Перемешивание splitmix64: пара чужих строк не даст ту же сумму.
fn mix(x: u64) -> u64 {
    let x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl Sums {
    fn add(&mut self, rowid: i64, cells: &[Cell], key: Option<usize>) {
        let row = mix(rowid as u64);
        self.rowids = self.rowids.wrapping_add(row);
        let bytes = |tag: u64, b: &[u8]| {
            let step = |h: u64, x: &u8| (h ^ u64::from(*x)).wrapping_mul(0x100_0000_01b3);
            b.iter().fold(0xcbf2_9ce4_8422_2325 ^ tag, step)
        };
        for (i, sum) in self.columns.iter_mut().enumerate() {
            let value = match cells.get(i) {
                _ if key == Some(i) => Some(mix(rowid as u64)),
                None | Some(Cell::Absent) => None,
                Some(Cell::Null) => Some(1),
                Some(Cell::Int(n)) => Some(mix(*n as u64)),
                // Целое в столбце REAL хранится и так, и так.
                Some(Cell::Real(x)) if x.fract() == 0.0 && x.abs() < 1e15 => Some(mix(*x as i64 as u64)),
                Some(Cell::Real(x)) => Some(bytes(2, &x.to_be_bytes())),
                Some(Cell::Text(t)) => Some(bytes(3, t.as_bytes())),
                Some(Cell::Blob(b)) => Some(bytes(4, b)),
            };
            let value = value.map(|v| mix(v ^ row.rotate_left(17)));
            *sum = sum.zip(value).map(|(s, v)| s.wrapping_add(v));
        }
    }
}

/// Проверенная таблица.
struct Checked<'s> {
    name: &'s str,
    count: u64,
    /// Обычная: строки с `rowid`.
    rowids: bool,
    shape: Option<Shape>,
    sums: Sums,
}

impl Checked<'_> {
    /// Сходятся ли столбцы индекса с таблицей. `sql` пуст у индексов, которые
    /// SQLite делает сама для UNIQUE и PRIMARY KEY.
    fn matches(&self, index: &Sums, sql: &str) -> bool {
        let Some(shape) = &self.shape else {
            return true;
        };
        let words = tokens(sql);
        let open = words.iter().position(|w| w == "(").map_or(words.len(), |i| i + 1);
        let mut items = vec![Vec::new()];
        let mut depth = 0;
        for w in &words[open..] {
            match w.as_str() {
                ")" if depth == 0 => break,
                "," if depth == 0 => {
                    items.push(Vec::new());
                    continue;
                }
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
            items.last_mut().expect("not empty").push(w.as_str());
        }
        let all = &self.sums.columns;
        index.columns.iter().enumerate().all(|(i, sum)| {
            if sql.is_empty() {
                // Какой столбец — сказано только в правилах таблицы: хватит любого.
                return shape.hidden || all.contains(&None) || all.contains(sum);
            }
            let Some([name, rest @ ..]) = items.get(i).map(Vec::as_slice) else {
                return true;
            };
            // Остальное — выражение: его значения таблица не хранит.
            let plain = rest.first().is_none_or(|w| {
                ["COLLATE", "ASC", "DESC"].iter().any(|x| w.eq_ignore_ascii_case(x))
            });
            let column = shape.names.iter().position(|n| n.eq_ignore_ascii_case(&unquoted(name)));
            column.filter(|_| plain).is_none_or(|c| all[c].is_none() || all[c] == *sum)
        })
    }
}

fn number(p: &[u8], at: &mut usize) -> Res<u64> {
    let (v, len) = varint(p.get(*at..).ok_or_else(broken)?)?;
    *at += len;
    Ok(v)
}

/// Занять страницу: у каждой одно место.
fn take(seen: &mut [bool], n: u32) -> Res<()> {
    let slot = seen.get_mut(n as usize).filter(|_| n != 0);
    let slot = slot.ok_or_else(|| format!("there is no page {n}"))?;
    if std::mem::replace(slot, true) {
        return Err(format!("page {n} is used twice"));
    }
    Ok(())
}

/// Проверка целости — как `PRAGMA integrity_check`, кроме двух её частей:
/// порядка строк в индексах (он зависит от правил сравнения) и значений
/// индексов по выражениям и по части строк.
impl Db<'_> {
    /// Таблицы и сколько в них строк; ошибка — первое, что не сошлось.
    pub fn check(&self, until: Instant) -> Res<BTreeMap<String, u64>> {
        self.until.set(Some(until));
        let out = self.check_all();
        self.until.set(None);
        out
    }

    fn check_all(&self) -> Res<BTreeMap<String, u64>> {
        self.left.set(self.pages);
        let mut seen = vec![false; self.pages as usize + 1];
        let mut schema = Vec::new();
        let mut each = |_: Option<i64>, row: Vec<Cell>| schema.push(row);
        self.verify(1, "the schema", &mut seen, &mut each)?;
        self.free_pages(&mut seen)?;
        let mut tables = BTreeMap::new();
        let mut indexes = Vec::new();
        for row in &schema {
            let [Cell::Text(kind), Cell::Text(name), Cell::Text(of), Cell::Int(root), sql] = &row[..] else {
                return Err("the schema is damaged".into());
            };
            // Виртуальные таблицы, представления и триггеры своих страниц не имеют.
            if *root == 0 {
                continue;
            }
            let root = u32::try_from(*root).map_err(|_| broken())?;
            let what = format!("{kind} {name}");
            let sql = if let Cell::Text(sql) = sql { sql.as_str() } else { "" };
            let mut sums = Sums::default();
            if kind == "table" {
                let shape = Table { name: name.clone(), root, sql: sql.into() }.shape().ok();
                sums.columns = vec![Some(0); shape.as_ref().map_or(0, |s| s.names.len())];
                let key = shape.as_ref().and_then(|s| s.key);
                let (count, rowids) = self.verify(root, &what, &mut seen, &mut |rowid, cells| {
                    if let Some(rowid) = rowid {
                        sums.add(rowid, &cells, key);
                    }
                })?;
                let shape = shape.filter(|_| rowids);
                tables.insert(name.to_lowercase(), Checked { name, count, rowids, shape, sums });
            } else {
                let mut first = true;
                let (count, _) = self.verify(root, &what, &mut seen, &mut |_, cells| {
                    // Последним в записи — номер строки таблицы.
                    let Some((Cell::Int(rowid), cells)) = cells.split_last() else {
                        return;
                    };
                    if std::mem::take(&mut first) {
                        sums.columns = vec![Some(0); cells.len()];
                    }
                    sums.add(*rowid, cells, None);
                })?;
                indexes.push((name, of, sql, count, sums));
            }
        }
        for (name, of, sql, count, sums) in indexes {
            let Some(table) = tables.get(&of.to_lowercase()) else {
                return Err(format!("index {name}: there is no table {of}"));
            };
            let partial = tokens(sql).iter().any(|w| w.eq_ignore_ascii_case("WHERE"));
            if if partial { count > table.count } else { count != table.count } {
                return Err(format!(
                    "index {name} does not match table {of}: {count} entries for {} rows",
                    table.count
                ));
            }
            if !partial
                && table.rowids
                && (sums.rowids != table.sums.rowids || !table.matches(&sums, sql))
            {
                return Err(format!("index {name} does not match the rows of table {of}"));
            }
        }
        if let Some(n) = (1..seen.len()).find(|&n| !seen[n] && !self.service(n as u32)) {
            return Err(format!("page {n} belongs to nothing"));
        }
        Ok(tables.into_values().map(|t| (t.name.to_string(), t.count)).collect())
    }

    /// Страница, на которую ничто не ссылается: место блокировки файла и карты
    /// указателей базы с `auto_vacuum`.
    fn service(&self, n: u32) -> bool {
        let lock = (0x4000_0000 / self.page) as u32 + 1;
        if n == lock {
            return true;
        }
        let vacuum = self.get(1).and_then(|p| be32(&p, 52)).is_ok_and(|x| x != 0);
        let group = (self.usable / 5 + 1) as u32;
        let map = (n.max(2) - 2) / group * group + 2;
        vacuum && n == if map == lock { map + 1 } else { map }
    }

    fn free_pages(&self, seen: &mut [bool]) -> Res<()> {
        let first = self.get(1)?;
        let (mut trunk, count) = (be32(&first, 32)?, be32(&first, 36)?);
        let mut found = 0u32;
        while trunk != 0 {
            take(seen, trunk).map_err(|e| format!("the list of free pages: {e}"))?;
            let p = self.step(trunk)?;
            let leaves = be32(&p, 4)? as usize;
            if leaves > self.usable / 4 - 2 {
                return Err("the list of free pages is damaged".into());
            }
            for i in 0..leaves {
                take(seen, be32(&p, 8 + 4 * i)?).map_err(|e| format!("the list of free pages: {e}"))?;
            }
            found += 1 + leaves as u32;
            trunk = be32(&p, 0)?;
        }
        if found != count {
            return Err(format!("the list of free pages has {found} pages, not {count}"));
        }
        Ok(())
    }

    /// Обойти дерево целиком. `true` — ключи в нём `rowid`.
    fn verify(
        &self,
        root: u32,
        what: &str,
        seen: &mut [bool],
        each: &mut dyn FnMut(Option<i64>, Vec<Cell>),
    ) -> Res<(u64, bool)> {
        let mut tree = Tree { seen, leaves: None, last: None, count: 0, rowids: false };
        let kind = self.get(root)?[if root == 1 { 100 } else { 0 }];
        tree.rowids = matches!(kind, 0x05 | 0x0d);
        self.verify_page(root, 0, &mut tree, each).map_err(|e| format!("{what}: {e}"))?;
        Ok((tree.count, tree.rowids))
    }

    fn verify_page(
        &self,
        n: u32,
        depth: usize,
        tree: &mut Tree<'_>,
        each: &mut dyn FnMut(Option<i64>, Vec<Cell>),
    ) -> Res<()> {
        let bad = |why: &str| format!("page {n}: {why}");
        if depth == DEPTH {
            return Err(bad("the tree is too deep"));
        }
        take(tree.seen, n)?;
        let p = &self.step(n)?[..];
        let h = if n == 1 { 100 } else { 0 };
        let (inner, leaf_kind) = match (p[h], tree.rowids) {
            (0x05, true) | (0x02, false) => (true, false),
            (0x0d, true) | (0x0a, false) => (false, true),
            _ => return Err(bad("not a page of this tree")),
        };
        if leaf_kind && *tree.leaves.get_or_insert(depth) != depth {
            return Err(bad("the leaves are at different depths"));
        }
        let cells = be16(p, h + 3)?;
        let pointers = h + if inner { 12 } else { 8 };
        let begin = pointers + 2 * cells;
        // Занятые куски страницы: ячейки и свободные места не пересекаются.
        let mut used = Vec::with_capacity(cells);
        let u = self.usable;
        let most = if tree.rowids { u - 35 } else { (u - 12) * 64 / 255 - 23 };
        for i in 0..cells {
            let at = be16(p, pointers + 2 * i)?;
            let mut here = at;
            if inner {
                let child = be32(p, at)?;
                self.verify_page(child, depth + 1, tree, each)?;
                here = at + 4;
                if tree.rowids {
                    let key = number(p, &mut here)? as i64;
                    // Ключ внутренней страницы может быть равен последнему в ней.
                    if tree.last.is_some_and(|last| last > key) {
                        return Err(bad("the rows are out of order"));
                    }
                    tree.last = Some(key);
                    used.push((at, here));
                    continue;
                }
            }
            let size = number(p, &mut here)?;
            let key = if tree.rowids { Some(number(p, &mut here)? as i64) } else { None };
            let seen = &mut *tree.seen;
            let (record, taken) = self.long(p, here, size, most, &mut |n| take(seen, n))?;
            // Ячейка короче четырёх байтов занимает четыре.
            used.push((at, (here + taken).max(at + 4)));
            let fields = self.record(&record).map_err(|_| bad("a row is damaged"))?;
            if let Some(key) = key {
                if tree.last.is_some_and(|last| last >= key) {
                    return Err(bad("the rows are out of order"));
                }
                tree.last = Some(key);
            }
            tree.count += 1;
            each(key, fields);
        }
        if inner {
            self.verify_page(be32(p, h + 8)?, depth + 1, tree, each)?;
        }
        let mut free = be16(p, h + 1)?;
        while free != 0 {
            let (next, size) = (be16(p, free)?, be16(p, free + 2)?);
            used.push((free, free + size));
            if next != 0 && next <= free {
                return Err(bad("its free space is damaged"));
            }
            free = next;
        }
        used.sort_unstable();
        // Щели между кусками — меньше четырёх байтов каждая; сумма — в заголовке.
        let content = match be16(p, h + 5)? {
            0 => 65536,
            n => n,
        };
        let (mut end, mut gaps) = (content, 0);
        for (from, to) in used {
            if from < end || to > u {
                return Err(bad("its rows overlap"));
            }
            gaps += from - end;
            end = to;
        }
        if content < begin || content > u || gaps + (u - end) != usize::from(p[h + 7]) {
            return Err(bad("its free space is damaged"));
        }
        Ok(())
    }
}

struct Shape {
    names: Vec<String>,
    /// Столбец, который и есть `rowid`.
    key: Option<usize>,
    /// Есть вычисляемые столбцы, которых нет в строке.
    hidden: bool,
}

impl Table {
    pub fn columns(&self) -> Res<Vec<String>> {
        Ok(self.shape()?.names)
    }

    /// Столбцы — из текста `CREATE TABLE`: больше их имён в файле нет.
    fn shape(&self) -> Res<Shape> {
        let odd = || format!("table {}: its columns are not clear: {}", self.name, self.sql);
        let words = tokens(&self.sql);
        let open = words.iter().position(|w| w == "(").ok_or_else(odd)?;
        let (mut depth, mut items, mut end) = (0, vec![Vec::new()], words.len());
        for (i, w) in words.iter().enumerate().skip(open + 1) {
            match w.as_str() {
                ")" if depth == 0 => {
                    end = i;
                    break;
                }
                "," if depth == 0 => {
                    items.push(Vec::new());
                    continue;
                }
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
            items.last_mut().expect("not empty").push(w.as_str());
        }
        let is = |w: &&str, name: &str| w.eq_ignore_ascii_case(name);
        let tail: Vec<&str> = words.iter().skip(end).map(String::as_str).collect();
        if tail.windows(2).any(|w| is(&w[0], "WITHOUT") && is(&w[1], "ROWID")) {
            return Err(format!(
                "table {} is WITHOUT ROWID: read it with sqlite3 from a copy (ssh HOST volume get)",
                self.name
            ));
        }
        let pair = |item: &[&str], a, b| item.windows(2).any(|w| is(&w[0], a) && is(&w[1], b));
        let (mut names, mut integers, mut key) = (Vec::new(), Vec::new(), None);
        let mut hidden = false;
        for item in &items {
            let first = item.first().ok_or_else(odd)?;
            let rule = ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"];
            if rule.iter().any(|r| is(first, r)) {
                // PRIMARY KEY (один столбец INTEGER) — тоже rowid.
                if let Some(at) = item.iter().position(|w| is(w, "PRIMARY"))
                    && let ["(", name, ..] = &item[(at + 2).min(item.len())..]
                    && item[at..].iter().filter(|w| **w == ",").count() == 0
                {
                    let same = |n: &String| n.eq_ignore_ascii_case(&unquoted(name));
                    key = names.iter().position(same).filter(|&i| integers[i]);
                }
                continue;
            }
            // Вычисляемый столбец без STORED в строке не хранится.
            if pair(item, "AS", "(") && !item.iter().any(|w| is(w, "STORED")) {
                hidden = true;
                continue;
            }
            let integer = item.get(1).is_some_and(|w| is(w, "INTEGER"))
                && item.get(2).is_none_or(|w| w.chars().all(|c| c.is_ascii_alphabetic()));
            if integer && pair(item, "PRIMARY", "KEY") && !pair(item, "KEY", "DESC") {
                key = Some(names.len());
            }
            integers.push(integer);
            names.push(unquoted(first));
        }
        Ok(Shape { names, key, hidden })
    }
}

/// Имя без кавычек SQL.
fn unquoted(w: &str) -> String {
    let mut c = w.chars();
    match (c.next(), c.next_back()) {
        (Some('['), Some(']')) => c.as_str().into(),
        (Some(q @ ('"' | '`' | '\'')), Some(e)) if q == e => {
            c.as_str().replace(&format!("{q}{q}"), &q.to_string())
        }
        _ => w.into(),
    }
}

/// Слова SQL: имена, строки в кавычках целиком, скобки и запятые; без
/// комментариев.
fn tokens(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = sql;
    while let Some(c) = rest.chars().next() {
        let len = match c {
            _ if c.is_whitespace() => {
                rest = &rest[c.len_utf8()..];
                continue;
            }
            '-' if rest.starts_with("--") => {
                rest = rest.split_once('\n').map_or("", |x| x.1);
                continue;
            }
            '/' if rest.starts_with("/*") => {
                rest = rest[2..].split_once("*/").map_or("", |x| x.1);
                continue;
            }
            '"' | '`' | '\'' => {
                let mut at = 1;
                loop {
                    match rest[at..].find(c) {
                        None => break rest.len(),
                        Some(i) if rest[at + i + 1..].starts_with(c) => at += i + 2,
                        Some(i) => break at + i + 1,
                    }
                }
            }
            '[' => rest.find(']').map_or(rest.len(), |i| i + 1),
            _ => {
                let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
                let n = rest.find(|c| !word(c)).unwrap_or(rest.len());
                n.max(c.len_utf8())
            }
        };
        out.push(rest[..len].into());
        rest = &rest[len..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(sql: &str) -> Shape {
        let t = Table {
            name: "t".into(),
            root: 2,
            sql: sql.into(),
        };
        t.shape().unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn columns_of_a_table() {
        let s = shape(
            "CREATE TABLE \"a b\" (id INTEGER PRIMARY KEY, -- key, not (this)\n [x y] TEXT DEFAULT 'a,b)', \
             \"q\"\"q\" DECIMAL(10, 2) /* , */, v INT AS (id + 1), s INT GENERATED ALWAYS AS (id) STORED, \
             UNIQUE (id, [x y]), CHECK (id > 0))",
        );
        assert_eq!(s.names, ["id", "x y", "q\"q", "s"]);
        assert_eq!(s.key, Some(0));
        // INT — не INTEGER, и DESC — не rowid; составной ключ — тоже.
        assert_eq!(shape("CREATE TABLE t(a INT PRIMARY KEY)").key, None);
        assert_eq!(shape("CREATE TABLE t(a INTEGER PRIMARY KEY DESC)").key, None);
        assert_eq!(shape("CREATE TABLE t(b, a INTEGER, PRIMARY KEY(a))").key, Some(1));
        assert_eq!(shape("CREATE TABLE t(b, a INTEGER, PRIMARY KEY(a, b))").key, None);
        assert_eq!(shape("CREATE TABLE t(a INTEGER, CONSTRAINT p PRIMARY KEY (\"a\"))").key, Some(0));
    }

    #[test]
    fn numbers() {
        assert_eq!(varint(&[0x7f]).unwrap(), (127, 1));
        assert_eq!(varint(&[0x81, 0]).unwrap(), (128, 2));
        assert_eq!(varint(&[0xff; 9]).unwrap(), (u64::MAX, 9));
        assert!(varint(&[0x80]).is_err());
    }
}
