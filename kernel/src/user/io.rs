//! `/proc/self/io`: сколько процесс прочитал и записал. По нему считают ввод и
//! вывод cardano-node, psutil и экспортёры Prometheus.
//!
//! Правила — как в Linux: `rchar` и `wchar` — байты `read`, `write` и их
//! вариантов над любым дескриптором, `recv` и `send` в них не входят.
//! `read_bytes` — что ради процесса читали с диска: `/files` и `/db` мимо кэша,
//! вместе с чтением наперёд. `write_bytes` — записанное в `/data`, `/files` и
//! `/db`: на диск оно уходит фиксацией. Запись через `mmap` не видна.

use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

const READ: u64 = 0;
const WRITE: u64 = 1;
const PREAD64: u64 = 17;
const PWRITE64: u64 = 18;
const READV: u64 = 19;
const WRITEV: u64 = 20;
const SENDFILE: u64 = 40;
const PREADV: u64 = 295;
const PWRITEV: u64 = 296;
const COPY_FILE_RANGE: u64 = 326;
const PREADV2: u64 = 327;
const PWRITEV2: u64 = 328;

const READS: [u64; 7] = [READ, PREAD64, READV, SENDFILE, PREADV, COPY_FILE_RANGE, PREADV2];
const WRITES: [u64; 7] = [WRITE, PWRITE64, WRITEV, SENDFILE, PWRITEV, COPY_FILE_RANGE, PWRITEV2];

/// Какой аргумент вызова — дескриптор, в который он пишет.
pub fn target(nr: u64) -> Option<usize> {
    match nr {
        COPY_FILE_RANGE => Some(2),
        _ => WRITES.contains(&nr).then_some(0),
    }
}

#[derive(Default)]
pub struct Io {
    read: AtomicU64,
    written: AtomicU64,
    /// С диска и на диск.
    fetched: AtomicU64,
    stored: AtomicU64,
}

impl Io {
    pub const fn new() -> Self {
        Self {
            read: AtomicU64::new(0),
            written: AtomicU64::new(0),
            fetched: AtomicU64::new(0),
            stored: AtomicU64::new(0),
        }
    }

    /// Вызов `nr` ответил `ret`.
    pub fn done(&self, nr: u64, ret: i64) {
        if ret <= 0 || nr > PWRITEV2 {
            return;
        }
        if READS.contains(&nr) {
            self.read.fetch_add(ret as u64, Ordering::Relaxed);
        }
        if WRITES.contains(&nr) {
            self.written.fetch_add(ret as u64, Ordering::Relaxed);
        }
    }

    pub fn fetched(&self, bytes: u64) {
        if bytes != 0 {
            self.fetched.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn stored(&self, bytes: u64) {
        self.stored.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Текст файла; `calls` — сколько раз процесс сделал вызов с этим номером.
    pub fn text(&self, calls: impl Fn(u64) -> u64) -> String {
        let sum = |all: &[u64]| all.iter().map(|&nr| calls(nr)).sum::<u64>();
        let get = |v: &AtomicU64| v.load(Ordering::Relaxed);
        alloc::format!(
            "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: {}\nwrite_bytes: {}\ncancelled_write_bytes: 0\n",
            get(&self.read),
            get(&self.written),
            sum(&READS),
            sum(&WRITES),
            get(&self.fetched),
            get(&self.stored),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_and_calls_are_counted_by_direction() {
        let io = Io::new();
        io.done(READ, 100);
        io.done(PREADV2, 5);
        io.done(WRITEV, 30);
        // sendfile и читает, и пишет; отказы, recvfrom (45) и чужие вызовы — нет.
        io.done(SENDFILE, 7);
        io.done(READ, -11);
        io.done(45, 1000);
        io.done(9, 1 << 40);
        io.fetched(4096);
        io.stored(30);
        let calls = |nr| match nr {
            READ => 2,
            PREADV2 | WRITEV | SENDFILE => 1,
            45 | 9 => 50,
            _ => 0,
        };
        assert_eq!(
            io.text(calls),
            "rchar: 112\nwchar: 37\nsyscr: 4\nsyscw: 2\nread_bytes: 4096\nwrite_bytes: 30\ncancelled_write_bytes: 0\n"
        );
    }

    #[test]
    fn the_target_of_a_write_is_found() {
        assert_eq!([WRITE, PWRITEV2, SENDFILE].map(target), [Some(0); 3]);
        assert_eq!((target(COPY_FILE_RANGE), target(READ), target(45)), (Some(2), None, None));
    }
}
