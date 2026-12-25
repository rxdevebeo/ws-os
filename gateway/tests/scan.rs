//! Пути-ловушки сканеров и счёт по суткам (`scan.rs`).

use std::net::{IpAddr, Ipv4Addr};
use wsos_gateway::scan::{ADDRESSES, Kind, TRAPS, Tally, Totals, trap};

fn name(path: &str) -> Option<&'static str> {
    trap(path.as_bytes()).map(|i| TRAPS[i])
}

#[test]
fn known_places_of_other_systems_are_traps() {
    assert_eq!(name("/.env"), Some("/.env"));
    assert_eq!(name("/.env.production"), Some("/.env"));
    assert_eq!(name("//WP-Login.php"), Some("/wp-login.php"));
    assert_eq!(name("/.git/config"), Some("/.git/"));
}

#[test]
fn ordinary_paths_are_not() {
    for path in [
        "",
        "/",
        "//",
        "/environment",
        "/blog/.env-explained",
        "/git/",
        "/.well-known/acme-challenge/x",
        "/robots.txt",
        "/favicon.ico",
    ] {
        assert_eq!(name(path), None, "{path}");
    }
}

#[test]
fn traps_are_lowercase_and_fit_the_mask() {
    assert!(TRAPS.len() <= 64);
    for t in TRAPS {
        assert_eq!(t, t.to_ascii_lowercase());
        assert_eq!(name(t), Some(t), "закрыта более ранней");
    }
}

fn ip(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0xC633_6400 + n))
}

fn hit(t: &mut Tally, kind: Kind, n: u32) {
    t.event(kind, ip(n), || true);
}

fn stored(t: &Tally) -> Vec<u8> {
    let mut out = Vec::new();
    t.encode(&mut out);
    assert!(out.len() <= t.encoded_len());
    out
}

/// Перезагрузка: счёт на том, новый счёт с нуля, `day` — сутки после неё.
fn reboot(t: &Tally, day: u64) -> (Tally, Option<(u64, Totals)>) {
    let mut next = Tally::new();
    next.roll(day);
    let ended = next.restore(Tally::parse(&stored(t)).unwrap());
    (next, ended)
}

fn busy_day(day: u64) -> Tally {
    let mut t = Tally::new();
    assert_eq!(t.roll(day), None);
    for (kind, n) in [(Kind::Path, 1), (Kind::Path, 1), (Kind::Host, 1), (Kind::Host, 2)] {
        hit(&mut t, kind, n);
    }
    t.today.traps[3] = 2;
    t.today.totals.reached = 2;
    let v6 = "2001:db8::".parse().unwrap();
    let seen = t.event(Kind::Port, v6, || true).unwrap();
    seen.port(22);
    seen.traps = 1 << 31 | 1;
    t
}

#[test]
fn a_reboot_continues_the_day() {
    let before = busy_day(20_000);
    let (mut after, ended) = reboot(&before, 20_000);
    assert_eq!(ended, None);
    assert_eq!(after, before);
    // Прежний адрес второй раз не считается, новый — считается.
    hit(&mut after, Kind::Host, 1);
    hit(&mut after, Kind::Host, 3);
    assert_eq!(after.today.totals.events, [1, 0, 2, 4]);
    assert_eq!(after.today.totals.addresses, [1, 0, 1, 3]);
}

#[test]
fn events_before_the_file_is_read_are_kept() {
    let saved = busy_day(20_000);
    let mut t = Tally::new();
    t.roll(20_000);
    hit(&mut t, Kind::Host, 2);
    hit(&mut t, Kind::Host, 9);
    assert_eq!(t.restore(saved), None);
    assert_eq!(t.today.totals.events[Kind::Host as usize], 4);
    assert_eq!(t.today.totals.addresses[Kind::Host as usize], 3);
    assert_eq!(t.today.seen[&ip(2)].events[Kind::Host as usize], 2);
}

#[test]
fn a_day_that_ended_while_the_machine_was_off_is_reported_once() {
    let before = busy_day(20_000);
    let (next, ended) = reboot(&before, 20_001);
    assert_eq!(ended, Some((20_000, before.today.totals)));
    assert_eq!(next.past, [(20_000, before.today.totals)]);
    assert_eq!((next.today.day, next.today.totals), (20_001, Totals::default()));
    let (again, ended) = reboot(&next, 20_001);
    assert_eq!(ended, None);
    assert_eq!(again, next);
}

#[test]
fn a_day_split_by_the_clock_is_one_day() {
    let mut t = busy_day(20_000);
    assert!(t.roll(20_001).is_some());
    hit(&mut t, Kind::Udp, 1);
    assert!(t.roll(20_000).is_some());
    hit(&mut t, Kind::Udp, 1);
    let (_, whole) = t.roll(20_002).unwrap();
    assert_eq!(whole.events, [1, 1, 2, 2]);
    assert_eq!(t.past.iter().map(|(d, _)| *d).collect::<Vec<_>>(), [20_000, 20_001]);
}

#[test]
fn past_days_and_addresses_are_bounded() {
    let mut t = Tally::new();
    for day in 1..=20 {
        t.roll(day);
        hit(&mut t, Kind::Udp, 1);
    }
    assert_eq!(t.past.front().unwrap().0, 13);
    assert_eq!(t.past.len(), 7);
    for n in 0..ADDRESSES as u32 + 10 {
        hit(&mut t, Kind::Host, n);
    }
    assert!(t.event(Kind::Host, "2001:db8:1::".parse().unwrap(), || false).is_none());
    assert_eq!(t.today.seen.len(), ADDRESSES);
    assert_eq!(t.today.totals.untracked, 11);
    let (next, _) = reboot(&t, 20);
    assert_eq!(next, t);
}

#[test]
fn a_broken_file_is_refused_without_a_panic() {
    let good = stored(&busy_day(20_000));
    for n in 0..good.len() {
        assert_eq!(Tally::parse(&good[..n]), None, "{n}");
    }
    assert_eq!(Tally::parse(&[&good[..], b"x"].concat()), None);
    for i in 0..good.len() {
        for flip in [1, 0x80, 0xFF] {
            let mut bad = good.clone();
            bad[i] ^= flip;
            // Числа могут прочесться другими; главное — без паники и с пределами.
            if let Some(t) = Tally::parse(&bad) {
                let mut next = Tally::new();
                next.roll(20_000);
                next.restore(t);
                next.encoded_len();
                assert!(next.today.seen.len() <= ADDRESSES);
            }
        }
    }
}

#[test]
fn traps_of_another_release_keep_their_names() {
    let mut good = stored(&busy_day(20_000));
    // Ловушку с номером 3 в новом списке заменили: её счёт не достаётся другой.
    let at = good.windows(6).position(|w| w == b"/.ssh/").unwrap();
    good[at..at + 6].copy_from_slice(b"/.old/");
    let t = Tally::parse(&good).unwrap();
    assert_eq!(t.today.traps, [0; TRAPS.len()]);
    assert_eq!(t.today.totals.events[Kind::Path as usize], 2);
}
