//! Чтение базы SQLite: таблицы и строки, без записи и без SQL.
//!
//! База — байты файла и его `-wal` из одного снимка тома: снимок берёт их в
//! один миг, как после сбоя питания, поэтому читается то же, что прочла бы
//! сама SQLite. Формат — <https://www.sqlite.org/fileformat2.html>.
//!
//! Файл написала программа, и верить ему нельзя: любые байты дают ошибку, а не
//! панику и не вечный обход.

use std::collections::HashMap;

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

pub struct Table {
    pub name: String,
    root: u32,
    sql: String,
}

pub struct Db<'a> {
    file: &'a [u8],
    wal: &'a [u8],
    /// Страницы из журнала: где лежит последняя.
    fresh: HashMap<u32, usize>,
    page: usize,
    /// Байты страницы без хвоста, отданного расширениям.
    usable: usize,
    pages: u32,
    /// Страниц, которые обход ещё может взять: каждая нужна ему один раз, и
    /// испорченные ссылки не водят его по кругу.
    left: std::cell::Cell<u32>,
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

/// Ждёт ли журнал отката своей базы: программа была посреди записи.
pub fn hot_journal(journal: &[u8]) -> bool {
    journal.starts_with(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7])
}

impl<'a> Db<'a> {
    pub fn open(file: &'a [u8], wal: &'a [u8]) -> Res<Db<'a>> {
        if !file.starts_with(MAGIC) || file.len() < 100 {
            return Err("not an SQLite database".into());
        }
        let page = match be16(file, 16)? {
            1 => 65536,
            n if n.is_power_of_two() && n >= 512 => n,
            _ => return Err(broken()),
        };
        let mut db = Db {
            file,
            wal: &[],
            fresh: HashMap::new(),
            page,
            usable: page - usize::from(file[20]),
            pages: u32::try_from(file.len() / page).map_err(|_| broken())?,
            left: 0.into(),
            encoding: 1,
        };
        if db.usable < 480 {
            return Err(broken());
        }
        db.read_wal(wal)?;
        db.encoding = match be32(db.get(1)?, 56)? {
            n @ 0..=3 => n.max(1),
            _ => return Err(broken()),
        };
        Ok(db)
    }

    /// Страницы из `-wal` до последней законченной транзакции. Кадр с чужой
    /// солью или неверной суммой — конец журнала, как и у самой SQLite.
    fn read_wal(&mut self, wal: &'a [u8]) -> Res<()> {
        let Some(head) = wal.get(..32) else {
            return Ok(());
        };
        let word: fn([u8; 4]) -> u32 = match be32(head, 0)? {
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
        if s != (be32(head, 24)?, be32(head, 28)?) || be32(head, 8)? as usize != self.page {
            return Ok(());
        }
        let mut open = Vec::new();
        let mut at = 32;
        while let Some(frame) = wal.get(at..at + 24 + self.page) {
            s = sum(sum(s, &frame[..8]), &frame[24..]);
            if frame[8..16] != head[16..24] || s != (be32(frame, 16)?, be32(frame, 20)?) {
                break;
            }
            open.push((be32(frame, 0)?, at + 24));
            let commit = be32(frame, 4)?;
            if commit != 0 {
                self.fresh.extend(open.drain(..));
                self.pages = commit;
            }
            at += 24 + self.page;
        }
        self.wal = wal;
        Ok(())
    }

    fn get(&self, n: u32) -> Res<&'a [u8]> {
        if n == 0 || n > self.pages {
            return Err(broken());
        }
        let (from, at) = match self.fresh.get(&n) {
            Some(&at) => (self.wal, at),
            None => (self.file, (n as usize - 1) * self.page),
        };
        from.get(at..at + self.page).ok_or_else(broken)
    }

    fn step(&self, n: u32) -> Res<&'a [u8]> {
        let left = self.left.get().checked_sub(1).ok_or_else(broken)?;
        self.left.set(left);
        self.get(n)
    }

    /// Запись ячейки: `size` байтов, начало — в странице, остальное — в цепочке.
    fn payload(&self, page: &[u8], at: usize, size: u64) -> Res<Vec<u8>> {
        let limit = u64::from(self.pages) * self.page as u64;
        let size = usize::try_from(size.min(limit + 1)).map_err(|_| broken())?;
        if size as u64 > limit {
            return Err(broken());
        }
        let u = self.usable;
        let here = if size <= u - 35 {
            size
        } else {
            let least = (u - 12) * 32 / 255 - 23;
            let k = least + (size - least) % (u - 4);
            if k <= u - 35 { k } else { least }
        };
        let mut out = page.get(at..at + here).ok_or_else(broken)?.to_vec();
        if here < size {
            let mut next = be32(page, at + here)?;
            while out.len() < size {
                let p = self.step(next)?;
                let n = (size - out.len()).min(u - 4);
                out.extend_from_slice(&p[4..4 + n]);
                next = be32(p, 0)?;
            }
        }
        Ok(out)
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
        let p = self.step(n)?;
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

struct Shape {
    names: Vec<String>,
    /// Столбец, который и есть `rowid`.
    key: Option<usize>,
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
        Ok(Shape { names, key })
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
