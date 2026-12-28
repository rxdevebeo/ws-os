//! Кэш ответов: произвольные последовательности поиска, записи, инвалидации и
//! уборки не теряют и не дублируют значения, не выходят за бюджет кадров, а
//! `Cache::check` подтверждает согласованность индекса и учёта по программам.
//! Заодно проверяется разбор `Cache-Control`/`Age` и канонизация пути.
#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use wsos_respcache::directives::freshness;
use wsos_respcache::{Cache, Config, Fill, Freshness, Insert, Key, Lookup, Purge, canonical};

const HOSTS: &[&[u8]] = &[b"a", b"B", b"example", b"long-host.example"];
const PATHS: &[&[u8]] = &[
    b"/",
    b"/a",
    b"/a/b",
    b"/items/1",
    b"/items/2",
    b"/items/10",
    b"/x?q=1",
    b"//a/./b",
    b"/%61",
    b"/a/b/",
];
const STATUSES: [u16; 7] = [200, 203, 301, 308, 404, 410, 500];

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn u8(&mut self) -> u8 {
        let b = self.bytes.get(self.at).copied().unwrap_or(0);
        self.at = self.at.saturating_add(1).min(self.bytes.len());
        b
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.at.saturating_add(n).min(self.bytes.len());
        let s = &self.bytes[self.at..end];
        self.at = end;
        s
    }

    fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }
}

fn key(r: &mut Reader<'_>, owners: u16) -> Key {
    let owner = u16::from(r.u8()) % owners;
    let host = HOSTS[usize::from(r.u8()) % HOSTS.len()];
    let target = PATHS[usize::from(r.u8()) % PATHS.len()];
    Key::new(7, owner, host, target)
}

fuzz_target!(|data: &[u8]| {
    let out = canonical(data);
    assert_eq!(out.first(), Some(&b'/'));
    // `#…` отброшен; `#` в пути бывает только из раскрытого `%23`.
    let escaped_hash = data
        .windows(3)
        .any(|w| w[0] == b'%' && w[1] == b'2' && w[2] | 0x20 == b'3');
    assert!(escaped_hash || !out.contains(&b'#'));
    assert_eq!(canonical(b""), b"/");

    // `Cache-Control` и `Age` из произвольных полей.
    let mut r = Reader::new(data);
    let status = if r.u8() & 1 == 0 {
        STATUSES[usize::from(r.u8()) % STATUSES.len()]
    } else {
        r.u16()
    };
    let mut fields = Vec::new();
    for _ in 0..(r.u8() % 5) {
        let name: &[u8] = match r.u8() % 4 {
            0 => b"cache-control",
            1 => b"age",
            2 => b"set-cookie",
            _ => b"vary",
        };
        let len = usize::from(r.u8()) % 24;
        fields.push((name, r.take(len)));
    }
    let max_swr = u32::from(r.u16());
    if let Some(f) = freshness(status, fields.into_iter(), max_swr) {
        assert!(f.ttl_s >= 1);
        assert!(f.swr_s <= max_swr);
    }

    let frames = 1 + usize::from(r.u8() % 48);
    let cfg = Config {
        frames,
        max_object_frames: 1 + usize::from(r.u8() % 8),
        pass_us: u64::from(r.u16() % 5_000) * 1_000,
        owners: 1 + usize::from(r.u8() % 3),
    };
    let owners = cfg.owners as u16;
    let mut cache: Cache<u64> = Cache::new(cfg);
    let mut live = BTreeSet::new();
    let mut fills: Vec<(Fill, Key)> = Vec::new();
    let mut id = 0u64;
    let mut now = 0u64;

    for _ in 0..256 {
        if r.done() {
            break;
        }
        match r.u8() % 8 {
            0..=3 => {
                let k = key(&mut r, owners);
                match cache.lookup(&k, now) {
                    Lookup::Hit { value, .. } => assert!(live.contains(&value)),
                    Lookup::Stale { value, refresh, .. } => {
                        assert!(live.contains(&value));
                        if let Some(fill) = refresh {
                            fills.push((fill, k));
                        }
                    }
                    Lookup::Miss(fill) => fills.push((fill, k)),
                    Lookup::Wait | Lookup::Pass => {}
                }
            }
            4 | 5 => {
                if let Some((fill, k)) = fills.pop() {
                    id += 1;
                    let frames = 1 + usize::from(r.u8()) % (cfg.max_object_frames + 2);
                    let fresh = Freshness {
                        age_s: u32::from(r.u8() % 4),
                        ttl_s: 1 + u32::from(r.u8() % 8),
                        swr_s: u32::from(r.u8() % 4),
                        sie_s: u32::from(r.u8() % 8),
                        strict: r.u8() & 1 != 0,
                        varies: r.u8() & 1 != 0,
                    };
                    match cache.insert(&fill, &k, id, frames, fresh, now) {
                        Insert::Stored { evicted } => {
                            for value in evicted {
                                assert!(live.remove(&value));
                            }
                            live.insert(id);
                        }
                        Insert::Rejected { value, evicted } => {
                            assert_eq!(value, id);
                            for value in evicted {
                                assert!(live.remove(&value));
                            }
                        }
                        Insert::TooLarge(value) | Insert::Outdated(value) => {
                            assert_eq!(value, id);
                        }
                    }
                    if r.u8() & 1 == 0 {
                        cache.pass(&fill, now);
                    }
                    cache.finish(fill);
                }
            }
            6 => {
                let what = match r.u8() % 3 {
                    0 => Purge::Path(PATHS[usize::from(r.u8()) % PATHS.len()]),
                    1 => Purge::Prefix(b"/items/"),
                    _ => Purge::All,
                };
                let owner = (r.u8() & 1 == 1).then(|| u16::from(r.u8()) % owners);
                for value in cache.purge(what, owner, now) {
                    assert!(live.remove(&value));
                }
            }
            _ => {
                for value in cache.sweep(now) {
                    assert!(live.remove(&value));
                }
            }
        }
        now = now.saturating_add(u64::from(r.u16()) % 2_000_000);
        cache.check().unwrap();
        assert_eq!(live.len(), cache.entries());
        assert!(cache.frames() <= cfg.frames);
        assert!(cache.entries() <= cfg.frames);
    }
    cache.check().unwrap();
    assert_eq!(live.len(), cache.entries());
});
