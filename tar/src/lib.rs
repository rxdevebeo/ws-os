//! Streaming tar for exporting and importing the data volume.
//!
//! [`header`] writes ustar with pax records where a name or a size does not
//! fit; [`Reader`] also accepts GNU long names and base-256 sizes, so an
//! archive made by `tar` imports as well. The reader trusts nothing: a bad
//! archive is an error, and names are bounded before they are collected.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const BLOCK: usize = 512;
/// Two zero blocks end an archive; one without them is truncated.
pub const END: [u8; 2 * BLOCK] = [0; 2 * BLOCK];
/// Longest pax or GNU header data the reader collects.
const MAX_META: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub &'static str);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File(u64),
    Symlink(String),
    /// Another name of a file earlier in the archive.
    Link(String),
}

/// `path` has no leading `./` and no trailing `/`; empty for the root itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub mode: u32,
    pub mtime: u64,
    pub kind: Kind,
}

/// Zero bytes after the data of a file.
pub fn padding(len: u64) -> usize {
    (len.next_multiple_of(BLOCK as u64) - len) as usize
}

fn octal(field: &mut [u8], value: u64) -> bool {
    let digits = field.len() - 1;
    if digits < 22 && value >> (3 * digits) != 0 {
        return false;
    }
    for (i, out) in field[..digits].iter_mut().rev().enumerate() {
        *out = b'0' + (value.checked_shr(3 * i as u32).unwrap_or(0) & 7) as u8;
    }
    true
}

fn block(out: &mut Vec<u8>, name: &[u8], entry: &Entry, kind: u8, link: &[u8], size: u64) {
    let mut b = [0u8; BLOCK];
    let put = |b: &mut [u8], data: &[u8]| {
        let n = data.len().min(b.len());
        b[..n].copy_from_slice(&data[..n]);
    };
    put(&mut b[..100], name);
    octal(&mut b[100..108], u64::from(entry.mode & 0o7777));
    octal(&mut b[108..116], 0);
    octal(&mut b[116..124], 0);
    octal(&mut b[124..136], size);
    // A time that does not fit is in a pax record; the field stays a number.
    if !octal(&mut b[136..148], entry.mtime) {
        octal(&mut b[136..148], 0);
    }
    b[148..156].fill(b' ');
    b[156] = kind;
    put(&mut b[157..257], link);
    b[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u64 = b.iter().map(|&x| u64::from(x)).sum();
    octal(&mut b[148..155], sum);
    out.extend_from_slice(&b);
}

fn pax(out: &mut Vec<u8>, key: &str, value: &str) {
    // "LEN key=value\n", where LEN counts itself.
    let rest = key.len() + value.len() + 3;
    let mut len = rest + 1;
    while alloc::format!("{len}").len() + rest != len {
        len = alloc::format!("{len}").len() + rest;
    }
    out.extend_from_slice(alloc::format!("{len} {key}={value}\n").as_bytes());
}

/// Appends the header of `entry`. The data of a file and [`padding`] follow.
pub fn header(out: &mut Vec<u8>, entry: &Entry) {
    let mut name = entry.path.clone();
    let (kind, link, size) = match &entry.kind {
        Kind::Dir => {
            name.push('/');
            (b'5', "", 0)
        }
        Kind::File(len) => (b'0', "", *len),
        Kind::Symlink(target) => (b'2', target.as_str(), 0),
        Kind::Link(target) => (b'1', target.as_str(), 0),
    };
    let mut records = Vec::new();
    if name.len() > 100 || !name.is_ascii() {
        pax(&mut records, "path", &name);
    }
    if link.len() > 100 || !link.is_ascii() {
        pax(&mut records, "linkpath", link);
    }
    let mut fits = [0u8; 12];
    let size_field = if octal(&mut fits, size) {
        size
    } else {
        pax(&mut records, "size", &alloc::format!("{size}"));
        0
    };
    // 11 octal digits end in the year 2242, later times only fit here.
    if !octal(&mut fits, entry.mtime) {
        pax(&mut records, "mtime", &alloc::format!("{}", entry.mtime));
    }
    if !records.is_empty() {
        block(out, b"pax", entry, b'x', b"", records.len() as u64);
        out.extend_from_slice(&records);
        out.resize(out.len() + padding(records.len() as u64), 0);
    }
    block(
        out,
        name.as_bytes(),
        entry,
        kind,
        link.as_bytes(),
        size_field,
    );
}

/// What [`Reader::next`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Entry(Entry),
    /// The next part of the data of the last file entry.
    Data(&'a [u8]),
    /// All input is consumed.
    More,
    /// The archive is complete; the rest of the input is ignored.
    End,
}

#[derive(Clone, Copy)]
enum State {
    Header,
    /// Collecting the data of a header of this type.
    Meta(u8),
    Data,
    Padding,
    /// One of the two zero blocks of [`END`] has been read.
    Ending,
    End,
}

pub struct Reader {
    state: State,
    buf: Vec<u8>,
    /// Bytes left of the data or of the metadata, then of the padding.
    left: u64,
    padding: u64,
    path: Option<String>,
    link: Option<String>,
    size: Option<u64>,
    mtime: Option<u64>,
}

impl Default for Reader {
    fn default() -> Self {
        Self::new()
    }
}

fn number(field: &[u8]) -> Result<u64, Error> {
    const BAD: Error = Error("number");
    if field[0] & 0x80 != 0 {
        return field[1..]
            .iter()
            .try_fold(u64::from(field[0] & 0x7f), |n, &b| {
                (n >> 56 == 0).then_some(n << 8 | u64::from(b))
            })
            .ok_or(BAD);
    }
    let text = core::str::from_utf8(field).map_err(|_| BAD)?;
    let text = text.trim_matches(['\0', ' ']);
    if text.is_empty() {
        return Ok(0);
    }
    if !text.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(BAD);
    }
    u64::from_str_radix(text, 8).map_err(|_| BAD)
}

/// Whole seconds of a pax time: `1700000000.25`; before 1970 — 0.
fn seconds(value: &str) -> Option<u64> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match whole.strip_prefix('-') {
        Some(before) => before.parse::<u64>().ok().map(|_| 0),
        None => whole.parse().ok(),
    }
}

fn text(field: &[u8]) -> Result<String, Error> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let text = core::str::from_utf8(&field[..end]).map_err(|_| Error("name is not UTF-8"))?;
    Ok(String::from(text))
}

fn clean(mut path: &str) -> String {
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.trim_start_matches('/');
    }
    let path = path.trim_end_matches('/');
    String::from(if path == "." { "" } else { path })
}

impl Reader {
    pub fn new() -> Self {
        Self {
            state: State::Header,
            buf: Vec::new(),
            left: 0,
            padding: 0,
            path: None,
            link: None,
            size: None,
            mtime: None,
        }
    }

    /// The end of the archive has been read.
    pub fn finished(&self) -> bool {
        matches!(self.state, State::End)
    }

    /// Takes the next event from `input`, which is advanced past it. After the
    /// end only zeros may follow: entries behind an early end, as in a damaged
    /// archive, are an error and not silently left out. So read to the end of
    /// the input.
    pub fn next<'a>(&mut self, input: &mut &'a [u8]) -> Result<Event<'a>, Error> {
        loop {
            if matches!(self.state, State::End) {
                if input.iter().any(|&x| x != 0) {
                    return Err(Error("data after the end of the archive"));
                }
                *input = &[];
                return Ok(Event::End);
            }
            match self.state {
                State::Data if self.left == 0 => {
                    self.left = self.padding;
                    self.state = State::Padding;
                    continue;
                }
                State::Padding if self.left == 0 => {
                    self.state = State::Header;
                    continue;
                }
                State::Meta(kind) if self.left == 0 => {
                    let data = core::mem::take(&mut self.buf);
                    self.meta(kind, &data)?;
                    self.left = self.padding;
                    self.state = State::Padding;
                    continue;
                }
                _ => {}
            }
            if input.is_empty() {
                return Ok(Event::More);
            }
            match self.state {
                State::Data | State::Padding | State::Meta(_) => {
                    let n = self.left.min(input.len() as u64) as usize;
                    let (data, rest) = input.split_at(n);
                    *input = rest;
                    self.left -= n as u64;
                    match self.state {
                        State::Data => return Ok(Event::Data(data)),
                        State::Meta(_) => self.buf.extend_from_slice(data),
                        _ => {}
                    }
                }
                _ => {
                    let n = (BLOCK - self.buf.len()).min(input.len());
                    let (data, rest) = input.split_at(n);
                    *input = rest;
                    self.buf.extend_from_slice(data);
                    if self.buf.len() == BLOCK {
                        let data = core::mem::take(&mut self.buf);
                        if let Some(event) = self.header(&data)? {
                            return Ok(event);
                        }
                    }
                }
            }
        }
    }

    fn header(&mut self, b: &[u8]) -> Result<Option<Event<'static>>, Error> {
        let zero = b.iter().all(|&x| x == 0);
        if matches!(self.state, State::Ending) {
            if !zero {
                return Err(Error("one zero block instead of two"));
            }
            self.state = State::End;
            return Ok(None);
        }
        if zero {
            if self.path.is_some() || self.link.is_some() || self.size.is_some() || self.mtime.is_some() {
                return Err(Error("extended header without an entry"));
            }
            self.state = State::Ending;
            return Ok(None);
        }
        let sum: u64 = b
            .iter()
            .enumerate()
            .map(|(i, &x)| u64::from(if (148..156).contains(&i) { b' ' } else { x }))
            .sum();
        if number(&b[148..156])? != sum {
            return Err(Error("header checksum"));
        }
        let kind = b[156];
        let size = number(&b[124..136])?;
        if matches!(kind, b'x' | b'g' | b'L' | b'K') {
            if size > MAX_META {
                return Err(Error("extended header too long"));
            }
            self.left = size;
            self.padding = padding(size) as u64;
            self.state = State::Meta(kind);
            return Ok(None);
        }
        let path = match self.path.take() {
            Some(path) => path,
            None => {
                let name = text(&b[..100])?;
                let prefix = if &b[257..263] == b"ustar\0" {
                    text(&b[345..500])?
                } else {
                    String::new()
                };
                if prefix.is_empty() {
                    name
                } else {
                    alloc::format!("{prefix}/{name}")
                }
            }
        };
        let link = match self.link.take() {
            Some(link) => link,
            None => text(&b[157..257])?,
        };
        let size = self.size.take().unwrap_or(size);
        // GNU tar writes a time before 1970 as a negative base-256 number.
        let mtime = match &b[136..148] {
            [0xff, ..] => 0,
            field => number(field)?,
        };
        let mtime = self.mtime.take().unwrap_or(mtime);
        let kind = match kind {
            b'5' => Kind::Dir,
            // An old archive marks a directory only by the slash.
            0 if path.ends_with('/') => Kind::Dir,
            b'0' | b'7' | 0 => Kind::File(size),
            b'2' => Kind::Symlink(link),
            b'1' => Kind::Link(clean(&link)),
            b'S' => return Err(Error("sparse files are not supported")),
            _ => return Err(Error("not a file, directory or link")),
        };
        let size = if matches!(kind, Kind::File(_)) {
            size
        } else {
            0
        };
        if size > u64::MAX - BLOCK as u64 {
            return Err(Error("file size"));
        }
        self.left = size;
        self.padding = padding(size) as u64;
        self.state = State::Data;
        Ok(Some(Event::Entry(Entry {
            path: clean(&path),
            mode: (number(&b[100..108])? & 0o7777) as u32,
            mtime,
            kind,
        })))
    }

    fn meta(&mut self, kind: u8, data: &[u8]) -> Result<(), Error> {
        match kind {
            b'L' => self.path = Some(text(data)?),
            b'K' => self.link = Some(text(data)?),
            b'x' => return self.records(data),
            _ => {}
        }
        Ok(())
    }

    fn records(&mut self, mut data: &[u8]) -> Result<(), Error> {
        const BAD: Error = Error("pax record");
        while !data.is_empty() {
            let space = data.iter().position(|&b| b == b' ').ok_or(BAD)?;
            let len: usize = core::str::from_utf8(&data[..space])
                .ok()
                .and_then(|n| n.parse().ok())
                .filter(|&n| n > space + 1 && n <= data.len())
                .ok_or(BAD)?;
            let record = data[space + 1..len].strip_suffix(b"\n").ok_or(BAD)?;
            let eq = record.iter().position(|&b| b == b'=').ok_or(BAD)?;
            let (key, value) = (&record[..eq], &record[eq + 1..]);
            match key {
                b"path" | b"linkpath" | b"size" | b"mtime" => {
                    let value = core::str::from_utf8(value).map_err(|_| BAD)?;
                    if value.contains('\0') {
                        return Err(BAD);
                    }
                    match key {
                        b"path" => self.path = Some(String::from(value)),
                        b"linkpath" => self.link = Some(String::from(value)),
                        b"mtime" => self.mtime = Some(seconds(value).ok_or(BAD)?),
                        _ => self.size = Some(value.parse().map_err(|_| BAD)?),
                    }
                }
                _ if key.starts_with(b"GNU.sparse") => {
                    return Err(Error("sparse files are not supported"));
                }
                _ => {}
            }
            data = &data[len..];
        }
        Ok(())
    }
}
