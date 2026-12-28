//! Веб-сервис: путь URL и имя 8.3, дата IMF-fixdate, `ETag`, ведро запросов,
//! таблица адресов, очередь петли и гистограмма задержек на произвольных
//! входах. Разбор не паникует, а собранные значения остаются в своих пределах.
#![no_main]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use wsos_web::admission::{RateTable, TokenBucket, client_key, client_net};
use wsos_web::conditional::{ETag, HttpDate, not_modified};
use wsos_web::latency::RequestStats;
use wsos_web::loopq::{LoopQueue, Pushed, UDP_MAX};
use wsos_web::site::{MAX_DEPTH, MAX_PATH_LEN, content_type, parse_path, short_name};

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

    fn u64(&mut self) -> u64 {
        let mut b = [0; 8];
        for x in &mut b {
            *x = self.u8();
        }
        u64::from_le_bytes(b)
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for b in &mut out {
            *b = self.u8();
        }
        out
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.at.saturating_add(n).min(self.bytes.len());
        let s = &self.bytes[self.at..end];
        self.at = end;
        s
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    if let Ok(path) = parse_path(text) {
        assert!(text.len() <= MAX_PATH_LEN);
        assert!(text.starts_with('/'));
        assert!(!text.contains('%'));
        assert!(!text.split('/').any(|s| s == ".."));
        assert!(path.names().len() <= MAX_DEPTH);
        if text.ends_with('/') {
            assert_eq!(path.names().last(), Some(b"INDEX   HTM"));
        }
        for name in path.names() {
            let _ = content_type(name);
        }
    }
    if let Some(name) = short_name(text) {
        let _ = content_type(&name);
    }

    if let Some(date) = HttpDate::parse(text) {
        assert!((1..=12).contains(&date.month));
        assert!((1..=31).contains(&date.day));
        assert!(date.hour < 24);
        assert!(date.minute < 60);
        assert!(date.second < 61);
        let _ = date.unix_seconds();
        assert_eq!(HttpDate::parse(&format!("{date}")), Some(date));
    }

    let mut r = Reader::new(data);
    let etag = ETag {
        id: r.u64(),
        size: r.u64(),
        modified: r.u64() as i64,
    };
    let own = etag.to_string();
    assert!(etag.matches_if_none_match(&own));
    assert!(etag.matches_if_none_match(&format!("W/{own}")));
    assert!(etag.matches_if_none_match(&format!("{own}, \"other\"")));
    assert!(etag.matches_if_none_match("*"));
    assert!(!etag.matches_if_none_match("\"other\""));
    let _ = not_modified(&etag, HttpDate::parse(text), Some(text), Some(text));

    let burst = 1 + u64::from(r.u16() % 1_000);
    let mut bucket = TokenBucket::full(burst, 0);
    for _ in 0..16 {
        let now = r.u64();
        let per_sec = u64::from(r.u16() % 10_000);
        let _ = bucket.take(now, per_sec, burst);
        assert_eq!(bucket.last_us(), now);
    }

    let capacity = 1 + usize::from(r.u8() % 32);
    let mut table = RateTable::new(capacity, r.u64());
    let burst = 1 + u64::from(r.u16() % 100);
    for _ in 0..16 {
        let addr = r.u64();
        let now = r.u64() % 10_000_000;
        let rate = u64::from(r.u16() % 1_000);
        let _ = table.take(addr, now, rate, burst);
        assert!(table.len() <= table.capacity());
        table.visit(addr, addr as u16, now);
        let _ = table.visited(addr, addr as u16, now, 600_000_000);
    }

    let mut queue = LoopQueue::default();
    for _ in 0..32 {
        let len = usize::from(r.u8()) % 64;
        let frame = r.take(len);
        let _ = queue.push(frame);
        if r.u8() & 1 == 0 {
            let _ = queue.pop();
        }
    }
    while queue.pop().is_some() {}
    assert!(queue.is_empty());

    let mut udp = [0u8; 64];
    udp[12..14].copy_from_slice(&[0x08, 0x00]);
    udp[23] = 17;
    let mut queue = LoopQueue::default();
    for _ in 0..UDP_MAX {
        assert_eq!(queue.push(&udp), Pushed::Queued);
    }
    assert_eq!(queue.push(&udp), Pushed::UdpFull);
    while queue.pop().is_some() {}
    assert!(queue.is_empty());

    let stats = RequestStats::new();
    for i in 0..16u16 {
        let us = r.u64() % 20_000_000;
        let status = Some(i * 100);
        stats.record(us, status, i % 2 == 0);
    }
    let summary = stats.rotate(r.u64());
    assert!(summary.p50_us <= summary.p95_us);
    assert!(summary.p95_us <= summary.p99_us);
    assert!(summary.p99_us <= summary.max_us);
    let mut out = String::new();
    stats.render(&mut out);
    assert!(out.contains("req_window_requests"));

    let ip = IpAddr::V6(Ipv6Addr::from(r.array::<16>()));
    let net = client_net(ip);
    assert_eq!(client_net(net), net);
    assert_eq!(client_key(net), client_key(ip));
    let v4 = IpAddr::V4(Ipv4Addr::from(u32::from_be_bytes(r.array::<4>())));
    assert_eq!(client_net(v4), v4);
    assert_eq!(client_key(client_net(v4)), client_key(v4));
    let _ = wsos_web::stream::byte_at(r.u64());
});
