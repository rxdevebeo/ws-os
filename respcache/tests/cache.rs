use wsos_respcache::directives::{freshness, spare};
use wsos_respcache::{Cache, Config, Fill, Freshness, Insert, Key, Lookup, Purge};

const S: u64 = 1_000_000;
const PLAIN: Freshness = Freshness {
    age_s: 0,
    ttl_s: 0,
    swr_s: 0,
    sie_s: 0,
    strict: false,
    varies: false,
};

fn cc(status: u16, fields: &[(&str, &str)]) -> Option<Freshness> {
    freshness(
        status,
        fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
        600,
    )
}

#[test]
fn directives() {
    let f = |ttl, swr| {
        Some(Freshness {
            age_s: 0,
            ttl_s: ttl,
            swr_s: swr,
            ..PLAIN
        })
    };
    assert_eq!(
        cc(200, &[("Cache-Control", "public, max-age=60")]),
        f(60, 0)
    );
    assert_eq!(
        cc(200, &[("cache-control", "s-maxage=30, max-age=5")]),
        f(30, 0)
    );
    assert_eq!(
        cc(
            200,
            &[
                ("Cache-Control", "s-maxage=30"),
                ("Cache-Control", "stale-while-revalidate=10")
            ]
        ),
        f(30, 10)
    );
    assert_eq!(
        cc(
            200,
            &[(
                "Cache-Control",
                "public, max-age=\"60\", stale-while-revalidate=9999"
            )]
        ),
        f(60, 600)
    );
    assert_eq!(cc(404, &[("Cache-Control", "s-maxage=5")]), f(5, 0));
    assert_eq!(
        cc(
            200,
            &[(
                "Cache-Control",
                "s-maxage=5, stale-while-revalidate=5, stale-if-error=5, must-revalidate"
            )]
        ),
        Some(Freshness {
            ttl_s: 5,
            strict: true,
            ..PLAIN
        })
    );
    assert_eq!(
        cc(200, &[("Cache-Control", "s-maxage=99999999999")]),
        f(365 * 24 * 3600, 0)
    );
    // Ответ, который уже лежал в чужом кэше: срок — за вычетом `Age`.
    let aged = |age| cc(200, &[("Cache-Control", "s-maxage=60"), ("Age", age)]);
    assert_eq!(
        aged("45"),
        Some(Freshness {
            age_s: 45,
            ttl_s: 15,
            swr_s: 0,
            ..PLAIN
        })
    );
    assert_eq!(aged("0"), f(60, 0));
    for bad in ["60", "99999999999", "-1", "", "1, 2", "abc"] {
        assert_eq!(aged(bad), None, "{bad:?}");
    }
    assert_eq!(
        cc(
            200,
            &[("Cache-Control", "s-maxage=60"), ("Age", "1"), ("age", "1")]
        ),
        None
    );
    // Не хранить.
    assert_eq!(cc(200, &[]), None);
    assert_eq!(
        cc(200, &[("Cache-Control", "max-age=60")]),
        None,
        "max-age without public is for browsers"
    );
    assert_eq!(cc(200, &[("Cache-Control", "public")]), None);
    assert_eq!(cc(200, &[("Cache-Control", "public, max-age=0")]), None);
    assert_eq!(cc(200, &[("Cache-Control", "s-maxage=60, private")]), None);
    assert_eq!(cc(200, &[("Cache-Control", "s-maxage=60, no-cache")]), None);
    assert_eq!(cc(200, &[("Cache-Control", "s-maxage=60, no-store")]), None);
    assert_eq!(
        cc(
            200,
            &[("Cache-Control", "s-maxage=60"), ("Set-Cookie", "a=b")]
        ),
        None
    );
    assert_eq!(
        cc(
            200,
            &[
                ("Cache-Control", "s-maxage=60"),
                ("Vary", "Accept-Encoding, Origin")
            ]
        ),
        None
    );
    assert_eq!(
        cc(200, &[("Cache-Control", "s-maxage=60, s-maxage=10")]),
        None,
        "duplicate"
    );
    assert_eq!(cc(200, &[("Cache-Control", "s-maxage=1m")]), None);
    assert_eq!(cc(200, &[("Cache-Control", "s-maxage=")]), None);
    assert_eq!(cc(500, &[("Cache-Control", "s-maxage=60")]), None);
    assert_eq!(cc(206, &[("Cache-Control", "s-maxage=60")]), None);
}

fn key(path: &str) -> Key {
    Key::new(7, 1, b"Example.com", path.as_bytes())
}

fn cache(frames: usize) -> Cache<u32> {
    shared_cache(frames, 1)
}

fn shared_cache(frames: usize, owners: usize) -> Cache<u32> {
    Cache::new(Config {
        frames,
        max_object_frames: 4,
        pass_us: 10 * S,
        owners,
    })
}

const FRESH: Freshness = Freshness {
    age_s: 0,
    ttl_s: 10,
    swr_s: 5,
    ..PLAIN
};

const VARIED: Freshness = Freshness { varies: true, ..FRESH };

/// Промах, запись, попадание.
fn fill(c: &mut Cache<u32>, k: &Key, v: u32, frames: usize, now: u64) -> Insert<u32> {
    let Lookup::Miss(f) = c.lookup(k, now) else {
        panic!("expected a miss for {:?}", k.path())
    };
    let r = c.insert(&f, k, v, frames, FRESH, now);
    c.finish(f);
    r
}

#[test]
fn hit_stale_expire() {
    let mut c = cache(16);
    let k = key("/a");
    assert!(matches!(fill(&mut c, &k, 1, 1, 0), Insert::Stored { .. }));
    assert_eq!(
        Key::new(7, 1, b"EXAMPLE.COM", b"/a"),
        k,
        "host is case-insensitive"
    );
    assert_eq!(c.lookup(&k, 3 * S), Lookup::Hit { value: 1, age_s: 3 });
    // Устарел: отдаётся, обновляет один.
    let Lookup::Stale {
        value: 1,
        age_s: 11,
        refresh: Some(r),
    } = c.lookup(&k, 11 * S)
    else {
        panic!()
    };
    assert!(matches!(
        c.lookup(&k, 11 * S),
        Lookup::Stale { refresh: None, .. }
    ));
    assert!(
        matches!(c.insert(&r, &k, 2, 1, FRESH, 12 * S), Insert::Stored { ref evicted } if evicted == &[1])
    );
    c.finish(r);
    assert_eq!(c.lookup(&k, 13 * S), Lookup::Hit { value: 2, age_s: 1 });
    // Окно устаревшего ответа прошло: промах.
    assert!(matches!(c.lookup(&k, 30 * S), Lookup::Miss(_)));
    assert_eq!(c.sweep(30 * S), vec![2]);
    c.check().unwrap();
}

/// Отказ в допуске обновлению не удаляет прежний ответ: он ещё отдаётся в
/// окне устаревшего.
#[test]
fn rejected_refresh_keeps_the_old_answer() {
    let mut c = cache(2);
    let k = key("/a");
    assert!(matches!(fill(&mut c, &k, 1, 1, 0), Insert::Stored { .. }));
    let long = Freshness {
        age_s: 5,
        ttl_s: 1000,
        ..PLAIN
    };
    let other = key("/hot");
    let Lookup::Miss(f) = c.lookup(&other, 0) else {
        panic!()
    };
    assert!(matches!(
        c.insert(&f, &other, 2, 1, long, 0),
        Insert::Stored { .. }
    ));
    c.finish(f);
    for _ in 0..8 {
        assert!(matches!(c.lookup(&other, S), Lookup::Hit { age_s: 6, .. }));
    }
    let Lookup::Stale {
        refresh: Some(r), ..
    } = c.lookup(&k, 11 * S)
    else {
        panic!()
    };
    // Обновление вдвое больше: нужно место частого ответа — отказ.
    assert!(
        matches!(c.insert(&r, &k, 3, 2, FRESH, 11 * S), Insert::Rejected { value: 3, ref evicted } if evicted.is_empty())
    );
    c.finish(r);
    assert!(matches!(
        c.lookup(&k, 12 * S),
        Lookup::Stale { value: 1, .. }
    ));
    assert_eq!(c.frames(), 2);
    c.check().unwrap();
}

#[test]
fn coalescing_and_pass() {
    let mut c = cache(16);
    let k = key("/slow");
    let Lookup::Miss(leader) = c.lookup(&k, 0) else {
        panic!()
    };
    assert_eq!(c.lookup(&k, 0), Lookup::Wait);
    assert_eq!(c.lookup(&k, 0), Lookup::Wait);
    assert!(c.filling(&k));
    // Ответ некэшируемый: ждущие идут мимо кэша, без очереди.
    c.pass(&leader, 0);
    c.finish(leader);
    assert!(!c.filling(&k));
    assert_eq!(c.lookup(&k, S), Lookup::Pass);
    assert_eq!(c.lookup(&k, 2 * S), Lookup::Pass);
    // Через pass_us адрес проверяется одним запросом, одновременные не ждут.
    let Lookup::Miss(probe) = c.lookup(&k, 11 * S) else {
        panic!()
    };
    assert_eq!(c.lookup(&k, 11 * S), Lookup::Pass);
    // Ответ стал кэшируемым: пометка снята.
    assert!(matches!(
        c.insert(&probe, &k, 5, 1, FRESH, 11 * S),
        Insert::Stored { .. }
    ));
    c.finish(probe);
    assert_eq!(c.lookup(&k, 12 * S), Lookup::Hit { value: 5, age_s: 1 });
}

#[test]
fn purge_and_epoch() {
    let mut c = cache(16);
    for p in ["/items/1", "/items/2", "/other"] {
        fill(&mut c, &key(p), 0, 1, 0);
    }
    let Lookup::Miss(late) = c.lookup(&key("/items/3"), 0) else {
        panic!()
    };
    assert_eq!(c.purge(Purge::Path(b"/items/1"), None, 0).len(), 1);
    assert_eq!(c.purge(Purge::Prefix(b"/items/"), None, 0).len(), 1);
    assert_eq!(c.entries(), 1);
    // Ответ, запрошенный до инвалидации, не сохраняется.
    assert!(matches!(
        c.insert(&late, &key("/items/3"), 9, 1, FRESH, S),
        Insert::Outdated(9)
    ));
    c.finish(late);
    assert_eq!(c.purge(Purge::All, None, 0).len(), 1);
    assert_eq!(c.frames(), 0);
    c.check().unwrap();
}

/// Неканонические копии пути уходят с инвалидацией (аудит 2026-12-16, M8).
#[test]
fn purge_matches_noncanonical_paths() {
    let mut c = cache(16);
    for p in [
        "//item/1",
        "/./item/1",
        "/%69tem/1",
        "/a/../item/1",
        "/../%2e%2e/item/1",
        "/item/1",
        "/item/1?x=1",
        "/item/10",
    ] {
        fill(&mut c, &key(p), 0, 1, 0);
    }
    assert_eq!(c.purge(Purge::Path(b"/item/1"), None, 0).len(), 6);
    assert_eq!(c.purge(Purge::Prefix(b"/%69tem/"), None, 0).len(), 2);
    assert_eq!(c.entries(), 0);
    assert_eq!(wsos_respcache::canonical(b"/a//b/./c/?q=1"), b"/a/b/c/?q=1");
    assert_eq!(wsos_respcache::canonical(b"/a%zz"), b"/a%zz");
    assert_eq!(wsos_respcache::canonical(b"/a/b/../c/..?q"), b"/a/?q");
    assert_eq!(wsos_respcache::canonical(b"/.."), b"/");
    assert_eq!(wsos_respcache::canonical(b"/a..b/..c"), b"/a..b/..c");
    c.check().unwrap();
}

#[test]
fn too_large() {
    let mut c = cache(16);
    assert!(matches!(
        fill(&mut c, &key("/big"), 1, 5, 0),
        Insert::TooLarge(1)
    ));
    assert_eq!(c.frames(), 0);
}

/// Горячие адреса переживают поток одноразовых: TinyLFU не пускает
/// редкие на место частых, CLOCK вытесняет только при допуске.
#[test]
fn scan_resistance() {
    let mut c = cache(8);
    let hot: Vec<Key> = (0..8).map(|i| key(&format!("/hot/{i}"))).collect();
    let mut now = 0;
    for (i, k) in hot.iter().enumerate() {
        assert!(matches!(
            fill(&mut c, k, i as u32, 1, now),
            Insert::Stored { .. }
        ));
    }
    let long = Freshness {
        age_s: 0,
        ttl_s: 3600,
        ..PLAIN
    };
    let mut hits = 0;
    let mut stored_scan = 0;
    for round in 0..200u32 {
        now += S / 100;
        for (i, k) in hot.iter().enumerate() {
            match c.lookup(k, now) {
                Lookup::Hit { .. } | Lookup::Stale { .. } => hits += 1,
                Lookup::Miss(f) => {
                    c.insert(&f, k, i as u32, 1, long, now);
                    c.finish(f);
                }
                other => panic!("{other:?}"),
            }
        }
        let k = key(&format!("/scan/{round}"));
        if let Lookup::Miss(f) = c.lookup(&k, now) {
            if matches!(
                c.insert(&f, &k, 1000 + round, 1, long, now),
                Insert::Stored { .. }
            ) {
                stored_scan += 1;
            }
            c.finish(f);
        }
        c.check().unwrap();
    }
    assert!(hits >= 8 * 195, "hot hits {hits} of 1600");
    assert!(stored_scan <= 5, "one-hit keys admitted: {stored_scan}");
}

/// Новый частый адрес вытесняет старый редкий.
#[test]
fn frequent_newcomer_admitted() {
    let mut c = cache(2);
    fill(&mut c, &key("/a"), 1, 1, 0);
    fill(&mut c, &key("/b"), 2, 1, 0);
    let k = key("/c");
    for _ in 0..5 {
        if let Lookup::Miss(f) = c.lookup(&k, S) {
            c.pass(&f, 0); // некэшируемо до 10 с — только чтобы набрать частоту
            c.finish(f);
        }
    }
    // pass истёк, ответ стал кэшируемым.
    let Lookup::Miss(f) = c.lookup(&k, 11 * S) else {
        panic!()
    };
    let r = c.insert(
        &f,
        &k,
        3,
        1,
        Freshness {
            age_s: 0,
            ttl_s: 100,
            ..PLAIN
        },
        11 * S,
    );
    assert!(
        matches!(r, Insert::Stored { ref evicted } if evicted.len() == 1),
        "{r:?}"
    );
    c.check().unwrap();
}

/// Копия на случай ошибки: никогда не свежая, никого не заставляет ждать, а
/// ответ, который называет себя личным, не хранится.
#[test]
fn a_spare_copy_is_only_for_errors() {
    let spare = |status, fields: &[(&str, &str)]| {
        spare(status, fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())), 60)
    };
    let kept = Freshness { sie_s: 60, ..PLAIN };
    let copy = Some(kept);
    assert_eq!(spare(200, &[]), copy);
    assert_eq!(spare(200, &[("Cache-Control", "no-cache, max-age=0")]), copy);
    assert_eq!(spare(200, &[("Vary", "accept-encoding")]), Some(Freshness { sie_s: 60, varies: true, ..PLAIN }));
    for (age, age_s) in [("120", 120), ("0", 0), ("x", 0), ("99999999999", 365 * 24 * 3600)] {
        assert_eq!(spare(200, &[("Age", age)]), Some(Freshness { age_s, ..kept }), "{age}");
    }
    for (status, name, value) in [
        (404, "X", ""),
        (500, "X", ""),
        (200, "Set-Cookie", "a=1"),
        (200, "Cache-Control", "private"),
        (200, "Cache-Control", "no-store"),
        (200, "Cache-Control", "max-age=0, must-revalidate"),
        (200, "Cache-Control", "proxy-revalidate"),
        (200, "Cache-Control", "max-age=x"),
        (200, "Vary", "Cookie"),
        (200, "Vary", "Accept-Encoding, Accept-Language"),
        (200, "Content-Type", "text/event-stream; charset=utf-8"),
    ] {
        assert_eq!(spare(status, &[(name, value)]), None, "{status} {name}: {value}");
    }

    let mut c: Cache<u32> = Cache::new(Config {
        frames: 8,
        max_object_frames: 4,
        pass_us: 10 * S,
        owners: 1,
    });
    let k = Key::new(1, 80, b"a", b"/");
    let Lookup::Miss(f) = c.lookup(&k, 0) else { panic!() };
    c.pass(&f, 0);
    assert!(matches!(c.lookup(&k, 0), Lookup::Pass), "nobody waits for the leader");
    assert!(matches!(c.insert(&f, &k, 7, 1, kept, 0), Insert::Stored { .. }));
    c.finish(f);
    assert!(matches!(c.lookup(&k, S), Lookup::Pass));
    assert_eq!(c.peek(&k, S), None);
    assert_eq!(c.fallback(&k, 59 * S), Some((7, 59)));
    assert_eq!(c.fallback(&k, 60 * S), None);
    // Копию обновляет один запрос раз в `pass_us`, остальные его не ждут.
    let Lookup::Miss(f) = c.lookup(&k, 11 * S) else { panic!() };
    assert!(matches!(c.lookup(&k, 11 * S), Lookup::Pass));
    c.finish(f);
    c.check().unwrap();
}

/// Случайные операции: учёт кадров и индекс согласованы, бюджет не
/// превышен, значение не теряется и не дублируется.
#[test]
fn random_ops() {
    let mut rng = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut c: Cache<u32> = Cache::new(Config {
        frames: 32,
        max_object_frames: 6,
        pass_us: S,
        owners: 3,
    });
    let mut live = std::collections::BTreeSet::new();
    let mut fills = Vec::new();
    let mut id = 0u32;
    let mut now = 0u64;
    for _ in 0..50_000 {
        now += next() % (S / 4);
        let owner = (next() % 3) as u16;
        let k = Key::new(7, owner, &[b'0' + owner as u8], format!("/{}", next() % 64).as_bytes());
        match next() % 10 {
            0..=6 => match c.lookup(&k, now) {
                Lookup::Miss(f) => fills.push((f, k)),
                Lookup::Stale {
                    refresh: Some(f), ..
                } => fills.push((f, k)),
                _ => {}
            },
            7 | 8 if !fills.is_empty() => {
                let (f, k) = fills.swap_remove((next() as usize) % fills.len());
                id += 1;
                let fr = Freshness {
                    age_s: 0,
                    ttl_s: (next() % 5) as u32 + 1,
                    swr_s: (next() % 3) as u32,
                    sie_s: (next() % 6) as u32,
                    ..PLAIN
                };
                match c.insert(&f, &k, id, (next() % 8) as usize, fr, now) {
                    Insert::Stored { evicted } => {
                        for v in evicted {
                            assert!(live.remove(&v));
                        }
                        live.insert(id);
                    }
                    Insert::Rejected { evicted, .. } => {
                        for v in evicted {
                            assert!(live.remove(&v));
                        }
                    }
                    Insert::TooLarge(_) | Insert::Outdated(_) => {}
                }
                if next() % 2 == 0 {
                    c.pass(&f, now);
                }
                c.finish(f);
            }
            _ => {
                let gone = match next() % 3 {
                    0 => c.purge(Purge::Prefix(b"/1"), (owner != 0).then_some(owner), 0),
                    1 => c.sweep(now),
                    _ => Vec::new(),
                };
                for v in gone {
                    assert!(live.remove(&v));
                }
            }
        }
        c.check().unwrap();
        assert_eq!(live.len(), c.entries());
    }
}

fn owned(owner: u16, path: &str) -> Key {
    Key::new(7, owner, format!("{owner}").as_bytes(), path.as_bytes())
}

/// Инвалидация от программы: соседи сохраняют ответы, право записать уже
/// запрошенный ответ и пометки «мимо кэша»; общая — задевает всех.
#[test]
fn purge_of_one_program() {
    let mut c = shared_cache(16, 2);
    for o in [1, 2] {
        fill(&mut c, &owned(o, "/x"), u32::from(o), 1, 0);
    }
    let (Lookup::Miss(f1), Lookup::Miss(f2)) = (c.lookup(&owned(1, "/late"), 0), c.lookup(&owned(2, "/late"), 0)) else {
        panic!()
    };
    let Lookup::Miss(p) = c.lookup(&owned(2, "/pass"), 0) else {
        panic!()
    };
    c.pass(&p, 0);
    c.finish(p);
    assert_eq!(c.purge(Purge::All, Some(1), 0), [1]);
    assert_eq!(c.owned(1), (0, 0));
    assert_eq!(c.owned(2), (1, 1));
    assert!(matches!(c.lookup(&owned(2, "/x"), S), Lookup::Hit { value: 2, .. }));
    assert!(matches!(c.lookup(&owned(2, "/pass"), S), Lookup::Pass));
    assert!(matches!(c.insert(&f1, &owned(1, "/late"), 8, 1, FRESH, S), Insert::Outdated(8)));
    assert!(matches!(c.insert(&f2, &owned(2, "/late"), 9, 1, FRESH, S), Insert::Stored { .. }));
    c.finish(f1);
    c.finish(f2);
    // Общая инвалидация: и программе, у которой записей ещё не было.
    let Lookup::Miss(first) = c.lookup(&owned(3, "/first"), S) else {
        panic!()
    };
    assert_eq!(c.purge(Purge::All, None, 0).len(), 2);
    assert!(matches!(c.insert(&first, &owned(3, "/first"), 7, 1, FRESH, S), Insert::Outdated(7)));
    c.check().unwrap();
}

/// Доля бюджета: программа с частыми адресами занимает свободное, но долю
/// соседа не отнимает и отдаёт её, когда тот приходит.
#[test]
fn neighbours_keep_their_share() {
    let mut c = shared_cache(16, 2);
    let long = Freshness { age_s: 0, ttl_s: 3600, ..PLAIN };
    let ask = |c: &mut Cache<u32>, k: &Key, now: u64| match c.lookup(k, now) {
        Lookup::Miss(f) => {
            let stored = matches!(c.insert(&f, k, 0, 1, long, now), Insert::Stored { .. });
            c.finish(f);
            stored
        }
        Lookup::Hit { .. } => true,
        other => panic!("{other:?}"),
    };
    // Сосед 1 занимает весь бюджет частыми адресами.
    for round in 0..20 {
        for i in 0..16 {
            ask(&mut c, &owned(1, &format!("/hot/{i}")), round);
        }
    }
    assert_eq!(c.owned(1), (16, 16));
    // Программа 2 с редкими адресами получает свою долю.
    for i in 0..8 {
        assert!(ask(&mut c, &owned(2, &format!("/rare/{i}")), 100), "доля программы 2: адрес {i}");
    }
    assert_eq!((c.owned(1), c.owned(2)), ((8, 8), (8, 8)));
    // Дальше сосед 1 крутит новые адреса сколько угодно: доля 2 цела.
    for i in 0..2000 {
        let k = owned(1, &format!("/new/{}", i % 40));
        ask(&mut c, &k, 200 + i);
        c.check().unwrap();
    }
    assert_eq!(c.owned(2), (8, 8));
    for i in 0..8 {
        assert!(matches!(c.lookup(&owned(2, &format!("/rare/{i}")), 3000), Lookup::Hit { .. }));
    }
}

/// Подмена выпуска меняет число программ, а с ним и долю каждой.
#[test]
fn shares_follow_the_number_of_owners() {
    let mut c = shared_cache(16, 1);
    assert_eq!(c.share(), 16);
    c.set_owners(4);
    assert_eq!(c.share(), 4);
    c.set_owners(0);
    assert_eq!(c.share(), 16);
}

/// Память записи не меньше её адреса: длинные адреса не бесплатны.
#[test]
fn an_address_counts_in_the_budget() {
    let long = key(&format!("/{}", "x".repeat(9000)));
    assert!(long.memory() > 9000 && long.memory() < 20_000, "{}", long.memory());
    assert!(key("/").memory() < 1024);
}

#[test]
fn vary_accept_encoding() {
    use wsos_respcache::directives::{accepted, understood};
    let shared = ("Cache-Control", "s-maxage=60");
    let varies = cc(200, &[shared, ("Vary", "accept-encoding"), ("vary", "Accept-Encoding")]);
    assert!(varies.is_some_and(|f| f.varies));
    for other in ["*", "", "Cookie", "Accept-Encoding, Cookie"] {
        assert_eq!(cc(200, &[shared, ("Vary", other)]), None, "{other}");
    }

    let of = |v: &str| accepted([(&b"Accept-Encoding"[..], v.as_bytes())].into_iter());
    assert_eq!(accepted([(&b"Accept"[..], &b"*/*"[..])].into_iter()), Some(0));
    assert_eq!(of("gzip, deflate, br, zstd"), of("zstd;q=0.1 , BR, deflate;q=1.0, gzip"));
    assert_eq!(of("gzip, br;q=0, deflate; Q = 0.000"), of("gzip"));
    assert_ne!(of("gzip"), of("br"));
    assert_eq!(of("identity, *, dcb"), Some(0));
    assert_eq!(of("gzip, identity;q=0"), None);
    assert_eq!(of("gzip, *;q=0.0"), None);

    let fits = |coding: &str, v: &str| {
        understood([(&b"content-encoding"[..], coding.as_bytes())].into_iter(), of(v).unwrap())
    };
    assert!(fits("br", "gzip, br") && fits("identity", "") && fits("gzip, br", "br, gzip"));
    assert!(!fits("br", "gzip") && !fits("dcb", "br, dcb") && !fits("gzip, br", "gzip"));
}

#[test]
fn variants_of_an_address() {
    let mut c = cache(8);
    let k = key("/page");
    // Пока адрес не разный, ключ у всех один.
    assert_eq!(c.variant(&k, 1, 0), k);
    let Lookup::Miss(mut f) = c.lookup(&k, 0) else {
        panic!("miss expected")
    };
    let gzip = c.split(&mut f, &k, 1);
    assert!(!c.filling(&k) && c.filling(&gzip));
    assert!(matches!(c.insert(&f, &gzip, 1, 1, VARIED, 0), Insert::Stored { .. }));
    c.finish(f);
    assert_eq!(c.variant(&k, 1, 0), gzip);
    assert!(matches!(c.lookup(&gzip, 1), Lookup::Hit { value: 1, .. }));
    let brotli = c.variant(&k, 4, 1);
    let Lookup::Miss(f) = c.lookup(&brotli, 1) else {
        panic!("another set of codings is another answer")
    };
    c.insert(&f, &brotli, 2, 1, VARIED, 1);
    c.finish(f);
    // Сброс пути — все варианты.
    let mut gone = c.purge(Purge::Path(b"/page"), None, 0);
    gone.sort_unstable();
    assert_eq!(gone, [1, 2]);
    c.check().unwrap();
}

#[test]
fn stale_if_error() {
    let mut c = cache(8);
    let k = key("/price");
    let Lookup::Miss(f) = c.lookup(&k, 0) else {
        panic!("miss expected")
    };
    let fresh = Freshness {
        ttl_s: 10,
        sie_s: 60,
        ..PLAIN
    };
    c.insert(&f, &k, 7, 1, fresh, 0);
    c.finish(f);
    // После срока — к приложению, а прежний ответ — на случай ошибки.
    let Lookup::Miss(f) = c.lookup(&k, 11 * S) else {
        panic!("miss expected")
    };
    assert_eq!(c.fallback(&k, 11 * S), Some((7, 11)));
    assert_eq!(c.peek(&k, 11 * S), None);
    c.finish(f);
    assert!(c.sweep(69 * S).is_empty());
    assert_eq!(c.fallback(&k, 70 * S), None);
    assert_eq!(c.sweep(70 * S), [7]);
    c.check().unwrap();
}

#[test]
fn soft_purge() {
    let mut c = cache(8);
    let put = |c: &mut Cache<u32>, path: &str, v: u32, strict: bool| {
        let k = key(path);
        let Lookup::Miss(f) = c.lookup(&k, 0) else {
            panic!("miss expected")
        };
        let fresh = Freshness {
            ttl_s: 100,
            strict,
            ..PLAIN
        };
        c.insert(&f, &k, v, 1, fresh, 0);
        c.finish(f);
        k
    };
    let hot = put(&mut c, "/hot", 1, false);
    let strict = put(&mut c, "/strict", 2, true);
    assert_eq!(c.peek(&hot, S), Some((1, 1, false)));
    assert_eq!(c.purge_soft(Purge::All, None, S, 30 * S), (2, vec![2]));
    assert!(matches!(c.lookup(&strict, S), Lookup::Miss(_)));
    // Один запрос обновляет, остальные получают прежний ответ.
    let Lookup::Stale { value: 1, refresh: Some(f), .. } = c.lookup(&hot, 2 * S) else {
        panic!("stale with refresh expected")
    };
    assert!(matches!(c.lookup(&hot, 2 * S), Lookup::Stale { refresh: None, .. }));
    // Повторный сброс окна не продлевает, а ответ в пути устарел.
    assert_eq!(c.purge_soft(Purge::All, None, 20 * S, 30 * S), (1, vec![]));
    assert_eq!(c.insert(&f, &hot, 3, 1, FRESH, 20 * S), Insert::Outdated(3));
    c.finish(f);
    assert!(matches!(c.lookup(&hot, 31 * S), Lookup::Miss(_)));
    c.check().unwrap();
}

/// После мягкого сброса прежний ответ служит не дольше его окна: ни вместо
/// ошибки программы, ни в окне, которое задала сама программа.
#[test]
fn soft_purge_limits_the_answer_for_an_error() {
    let mut c = cache(8);
    let put = |c: &mut Cache<u32>, path: &str, v: u32, ttl_s: u32| {
        let k = key(path);
        let Lookup::Miss(f) = c.lookup(&k, 0) else {
            panic!("miss expected")
        };
        let fresh = Freshness {
            ttl_s,
            swr_s: 3600,
            sie_s: 3600,
            ..PLAIN
        };
        c.insert(&f, &k, v, 1, fresh, 0);
        c.finish(f);
        k
    };
    let fresh = put(&mut c, "/fresh", 1, 1000);
    let stale = put(&mut c, "/stale", 2, 5);
    assert_eq!(c.purge_soft(Purge::All, None, 10 * S, 30 * S), (2, vec![]));
    // Повторный сброс срока не отодвигает.
    assert_eq!(c.purge_soft(Purge::All, None, 20 * S, 30 * S), (2, vec![]));
    for (k, v) in [(&fresh, 1), (&stale, 2)] {
        assert_eq!(c.fallback(k, 39 * S), Some((v, 39)));
        assert_eq!(c.peek(k, 39 * S), Some((v, 39, true)));
        assert_eq!(c.fallback(k, 40 * S), None);
        assert_eq!(c.peek(k, 40 * S), None);
    }
    c.check().unwrap();
}

/// Адреса с некэшируемым ответом придумывает клиент: пометки не растут без
/// предела, и сначала уходят истёкшие.
#[test]
fn pass_marks_are_bounded() {
    let mut c = cache(16);
    let mark = |c: &mut Cache<u32>, path: String, now| {
        let Lookup::Miss(f) = c.lookup(&key(&path), now) else {
            panic!("{path} is marked already")
        };
        c.pass(&f, now);
        c.finish(f);
    };
    let marked = |c: &mut Cache<u32>, tag: &str, now| {
        let mut n = 0;
        for i in 0..64 {
            match c.lookup(&key(&format!("/{tag}{i}")), now) {
                Lookup::Pass => n += 1,
                Lookup::Miss(f) => c.finish(f),
                other => panic!("{other:?}"),
            }
        }
        n
    };
    for i in 0..64 {
        mark(&mut c, format!("/a{i}"), 0);
    }
    assert_eq!(marked(&mut c, "a", S), 64);
    // Все в силе: новая вытесняет одну.
    mark(&mut c, "/b0".into(), S);
    assert_eq!((marked(&mut c, "a", S), marked(&mut c, "b", S)), (63, 1));
    // Истёкшие уходят, действующая остаётся.
    for i in 1..64 {
        mark(&mut c, format!("/b{i}"), 10 * S + S / 2);
    }
    assert_eq!(marked(&mut c, "b", 10 * S + S / 2), 64);
}

/// Пометки одной программы не вытесняют чужих: ни «мимо кэша», ни `Vary`.
#[test]
fn marks_of_one_owner_do_not_push_out_another() {
    let mut c = shared_cache(128, 2);
    let mine = owned(1, "/page");
    let Lookup::Miss(mut f) = c.lookup(&mine, 0) else { panic!() };
    let variant = c.split(&mut f, &mine, 1);
    c.finish(f);
    let api = owned(1, "/api");
    let Lookup::Miss(f) = c.lookup(&api, 0) else { panic!() };
    c.pass(&f, 0);
    c.finish(f);
    for i in 0..1000 {
        let k = owned(2, &format!("/{i}"));
        let Lookup::Miss(mut f) = c.lookup(&k, 0) else { panic!() };
        c.pass(&f, 0);
        c.split(&mut f, &k, 1);
        c.finish(f);
    }
    assert_eq!(c.variant(&mine, 1, 0), variant);
    assert!(matches!(c.lookup(&api, 0), Lookup::Pass));
}

/// Пометки соседа — не работа программы: её сбросы от них не дорожают.
#[test]
fn marks_of_another_owner_do_not_make_a_purge_dearer() {
    let mut c = shared_cache(16384, 2);
    for i in 0..8000 {
        let Lookup::Miss(f) = c.lookup(&owned(2, &format!("/{i}")), 0) else { panic!() };
        c.pass(&f, 0);
        c.finish(f);
    }
    fill(&mut c, &owned(1, "/x"), 7, 1, 0);
    for _ in 0..1000 {
        assert!(c.purge(Purge::Path(b"/none"), Some(1), 0).is_empty());
    }
    assert_eq!(c.owned(1).1, 1);
    assert!(matches!(c.lookup(&owned(2, "/0"), 0), Lookup::Pass));
}

/// Сброс стоит времени потоку, который обслуживает всех: программа, которая
/// шлёт дорогие команды подряд, теряет свои ответы, а не чужое время.
#[test]
fn purge_work_is_bounded() {
    let mut c = Cache::new(Config {
        frames: 8192,
        max_object_frames: 1,
        pass_us: S,
        owners: 2,
    });
    let long = "%61".repeat(600);
    for i in 0..2000 {
        fill(&mut c, &owned(1, &format!("/{long}/{i}")), i, 1, 0);
    }
    fill(&mut c, &owned(2, "/x"), 7, 1, 0);
    let before = c.owned(1).1;
    assert!(before > 1000);
    // Дешёвые команды ответов не стоят: столько их за секунду и бывает.
    for _ in 0..512 {
        assert!(c.purge(Purge::Path(b"/none"), Some(1), S).is_empty());
    }
    assert_eq!(c.owned(1).1, before);
    // Дорогие — до предела, затем все свои записи; и мягкий сброс их удаляет.
    let mut calls = 0;
    while c.owned(1).1 > 0 {
        let (n, gone) = c.purge_soft(Purge::Prefix(b"/none"), Some(1), 2 * S, 30 * S);
        assert_eq!(n, gone.len());
        calls += 1;
        assert!(calls < 16, "expensive purges are not bounded");
    }
    assert!(calls > 1);
    assert_eq!(c.owned(2).1, 1);
    // Предела консоли нет, а у программы через секунду он новый.
    fill(&mut c, &owned(1, "/a"), 1, 1, 2 * S);
    assert!(c.purge(Purge::Prefix(b"/none"), None, 2 * S).is_empty());
    assert!(c.purge(Purge::Prefix(b"/none"), Some(1), 3 * S).is_empty());
    assert_eq!(c.owned(1).1, 1);
    c.check().unwrap();
}

/// Обновление принесло ответ, который хранить нельзя: до срока пометки старый
/// отдаётся без новых запросов к приложению.
#[test]
fn a_pass_mark_holds_back_refreshes() {
    let mut c = cache(8);
    let k = key("/a");
    fill(&mut c, &k, 1, 1, 0);
    let Lookup::Stale { refresh: Some(f), .. } = c.lookup(&k, 11 * S) else {
        panic!("refresh expected")
    };
    c.pass(&f, 11 * S);
    c.finish(f);
    assert!(matches!(c.lookup(&k, 12 * S), Lookup::Stale { value: 1, refresh: None, .. }));
}

/// Ответ на запрос до инвалидации не помечает адрес после неё.
#[test]
fn an_old_request_does_not_mark_a_purged_address() {
    let mut c = cache(8);
    let k = key("/a");
    let Lookup::Miss(old) = c.lookup(&k, 0) else { panic!() };
    c.purge(Purge::All, None, 0);
    assert!(c.outdated(&old));
    c.pass(&old, S);
    c.finish(old);
    assert!(matches!(c.lookup(&k, S), Lookup::Miss(_)));
}

/// Сроки идут от заголовка ответа, а не от конца его тела.
#[test]
fn a_slow_body_counts_in_the_age() {
    let mut c = cache(8);
    let k = key("/a");
    let Lookup::Miss(f) = c.lookup(&k, 0) else { panic!() };
    let stored = c.insert_received(&f, &k, 1, 1, FRESH, S, 8 * S);
    assert!(matches!(stored, Insert::Stored { .. }));
    c.finish(f);
    assert_eq!(c.lookup(&k, 8 * S), Lookup::Hit { value: 1, age_s: 7 });
    assert!(matches!(c.lookup(&k, 11 * S), Lookup::Stale { age_s: 10, .. }));
    // Пока тело шло, вышли и срок, и окно устаревшего: хранить нечего.
    let k = key("/b");
    let Lookup::Miss(f) = c.lookup(&k, 0) else { panic!() };
    let late = c.insert_received(&f, &k, 2, 1, FRESH, 0, 15 * S);
    assert_eq!(late, Insert::Outdated(2));
    c.finish(f);
    c.check().unwrap();
}

/// Ждут одного запроса: и другой по тому же адресу, и пометка «мимо кэша»
/// ожидание кончают.
#[test]
fn a_wait_is_for_one_request() {
    let mut c = cache(8);
    let k = key("/a");
    let Lookup::Miss(first) = c.lookup(&k, 0) else { panic!() };
    let awaited = c.awaited(&k);
    assert!(awaited.is_some());
    c.finish(first);
    assert_eq!(c.awaited(&k), None);
    let Lookup::Miss(second) = c.lookup(&k, 0) else { panic!() };
    assert!(c.awaited(&k).is_some() && c.awaited(&k) != awaited);
    // Ведущий ещё держит право (копия на случай ошибки), а ждать уже нечего.
    c.pass(&second, 0);
    assert_eq!(c.awaited(&k), None);
    assert_eq!(c.lookup(&k, 0), Lookup::Pass);
    c.finish(second);
}

/// Срок копии на случай ошибки и эпоха, при которой она нашлась.
#[test]
fn the_term_of_a_spare_copy() {
    let mut c = cache(8);
    let k = key("/a");
    let Lookup::Miss(f) = c.lookup(&k, 0) else { panic!() };
    let fresh = Freshness { ttl_s: 10, sie_s: 60, ..PLAIN };
    c.insert(&f, &k, 7, 1, fresh, 0);
    c.finish(f);
    let term = c.fallback_term(&k, 0).unwrap();
    assert_eq!((term.until_us, term.epoch), (70 * S, c.epoch_of(&k)));
    // Возраст — от получения, без суммы округлённых частей.
    assert_eq!((term.aged.at(1_900_000), term.aged.at(2_100_000)), (1, 2));
    c.purge(Purge::Path(b"/a"), None, S);
    assert_eq!(c.fallback_term(&k, S), None);
    assert_ne!(c.epoch_of(&k), term.epoch);
}

fn stored(c: &mut Cache<u32>, k: &Key, v: u32, frames: usize, fresh: Freshness, now: u64) -> bool {
    let f = match c.lookup(k, now) {
        Lookup::Miss(f) | Lookup::Stale { refresh: Some(f), .. } => f,
        other => panic!("no right to store: {other:?}"),
    };
    let r = c.insert(&f, k, v, frames, fresh, now);
    c.finish(f);
    c.check().unwrap();
    matches!(r, Insert::Stored { .. })
}

/// Сброс отменяет начатый запрос: ждать его незачем, и следующий становится
/// ведущим. Конец прежнего его права не отнимает.
#[test]
fn a_purge_frees_the_place_of_the_leader() {
    let mut c = cache(8);
    let k = key("/a");
    for owner in [Some(1), None] {
        let Lookup::Miss(old) = c.lookup(&k, 0) else { panic!("miss expected") };
        let waited = c.awaited(&k);
        assert!(waited.is_some());
        c.purge(Purge::All, owner, 0);
        assert_eq!(c.awaited(&k), None);
        let Lookup::Miss(new) = c.lookup(&k, 0) else { panic!("a new leader expected") };
        assert!(c.awaited(&k).is_some_and(|id| Some(id) != waited));
        assert!(matches!(c.insert(&old, &k, 1, 1, FRESH, 0), Insert::Outdated(1)));
        c.finish(old);
        assert!(matches!(c.lookup(&k, 0), Lookup::Wait));
        assert!(matches!(c.insert(&new, &k, 2, 1, FRESH, 0), Insert::Stored { .. }));
        c.finish(new);
        c.purge(Purge::All, None, 0);
    }
}

/// Обновление оказалось вариантом, но оборвалось: прежний полный ответ
/// остаётся в силе — и устаревшим, и вместо ошибки.
#[test]
fn a_broken_refresh_does_not_hide_the_old_answer() {
    let mut c = cache(8);
    let k = key("/a");
    let fresh = Freshness { ttl_s: 1, swr_s: 5, sie_s: 30, ..PLAIN };
    assert!(stored(&mut c, &k, 1, 1, fresh, 0));
    let Lookup::Stale { refresh: Some(mut f), .. } = c.lookup(&k, 2 * S) else {
        panic!("a refresh expected")
    };
    c.split(&mut f, &k, 1);
    // Обновление ещё идёт: второго не начинать.
    let now = c.variant(&k, 1, 2 * S);
    assert!(matches!(c.lookup(&now, 2 * S), Lookup::Stale { value: 1, refresh: None, .. }));
    c.finish(f);
    for set in [0, 1, 4] {
        let now = c.variant(&k, set, 3 * S);
        assert_eq!(c.peek(&now, 3 * S), Some((1, 3, true)), "{set}");
        let late = c.variant(&k, set, 10 * S);
        assert_eq!(c.fallback(&late, 10 * S), Some((1, 10)), "{set}");
        assert!(c.fallback_term(&late, 10 * S).is_some());
        assert_eq!(c.fallback(&late, 31 * S), None);
    }
}

/// Сохранённый вариант отменяет прежний общий ответ, а общий — варианты: с
/// потерей пометки о сжатиях старая версия не вернётся.
#[test]
fn a_new_version_removes_the_old_one() {
    let mut c = cache(200);
    let k = key("/a");
    let fresh = Freshness { ttl_s: 1, swr_s: 30, ..PLAIN };
    assert!(stored(&mut c, &k, 1, 1, fresh, 0));
    let Lookup::Stale { refresh: Some(mut f), .. } = c.lookup(&k, 2 * S) else {
        panic!("a refresh expected")
    };
    let gzip = c.split(&mut f, &k, 1);
    let Insert::Stored { evicted } = c.insert(&f, &gzip, 2, 1, VARIED, 2 * S) else {
        panic!("stored expected")
    };
    assert_eq!(evicted, [1]);
    c.finish(f);
    // Пометок больше предела: у этого адреса её уже нет.
    for i in 0..1000 {
        let other = key(&format!("/{i}"));
        let Lookup::Miss(mut f) = c.lookup(&other, 2 * S) else { panic!("miss expected") };
        c.split(&mut f, &other, 1);
        c.finish(f);
        if c.variant(&k, 4, 2 * S) == k {
            break;
        }
    }
    assert_eq!(c.variant(&k, 4, 2 * S), k, "the mark is gone");
    assert_eq!(c.peek(&k, 3 * S), None, "the first version is back");
    assert!(stored(&mut c, &k, 3, 1, FRESH, 3 * S));
    assert_eq!(c.peek(&gzip, 3 * S), None);
    assert_eq!(c.entries(), 1);
}

/// Копия на случай ошибки в пределах доли программы соседу не уступает, а
/// своей программе — уступает.
#[test]
fn a_spare_copy_is_kept_from_neighbours() {
    let spare = Freshness { ttl_s: 1, sie_s: 60, ..PLAIN };
    for (writer, kept) in [(2, true), (1, false)] {
        let mut c = shared_cache(4, 2);
        for i in 0..2 {
            assert!(stored(&mut c, &owned(1, &format!("/{i}")), i, 1, spare, 0));
            assert!(stored(&mut c, &owned(2, &format!("/{i}")), 10 + i, 1, FRESH, 0));
        }
        let new = owned(writer, "/new");
        for _ in 0..4 {
            if let Lookup::Miss(f) = c.lookup(&new, 2 * S) {
                c.finish(f);
            }
        }
        assert!(stored(&mut c, &new, 99, 1, FRESH, 2 * S));
        let left = (0..2).filter(|i| c.fallback(&owned(1, &format!("/{i}")), 2 * S).is_some());
        assert_eq!(left.count() == 2, kept, "{writer}");
    }
}

/// Программа получает свободную часть своей доли, где бы ни стояла стрелка.
#[test]
fn a_program_reaches_its_share_from_any_place() {
    for first in [1, 2] {
        let mut c = shared_cache(8, 2);
        let mut ids = 0..;
        let mut add = |c: &mut Cache<u32>, owner| {
            let id = ids.next().unwrap();
            stored(c, &owned(owner, &format!("/{id}")), id, 1, FRESH, 0)
        };
        assert!(add(&mut c, first));
        for _ in 0..6 {
            assert!(add(&mut c, 2));
        }
        assert!(add(&mut c, 3 - first));
        assert_eq!(c.owned(1).1, 1);
        assert!(add(&mut c, 1), "{first}");
        assert_eq!(c.owned(1).1, 2);
    }
}

/// Не допущенный ответ не снимает пометку: одновременные запросы по-прежнему
/// идут мимо кэша.
#[test]
fn a_rejected_answer_keeps_the_pass_mark() {
    let mut c = cache(2);
    let k = key("/a");
    let Lookup::Miss(f) = c.lookup(&k, 0) else { panic!("miss expected") };
    c.pass(&f, 0);
    c.finish(f);
    let busy = key("/busy");
    assert!(stored(&mut c, &busy, 1, 2, Freshness { ttl_s: 100, ..PLAIN }, 0));
    for _ in 0..8 {
        c.lookup(&busy, S);
    }
    let Lookup::Miss(f) = c.lookup(&k, 11 * S) else { panic!("miss expected") };
    assert!(matches!(c.insert(&f, &k, 2, 1, FRESH, 11 * S), Insert::Rejected { .. }));
    assert!(matches!(c.lookup(&k, 11 * S), Lookup::Pass));
    c.finish(f);
}

/// Программы больше нет: её свежие ответы не держат место, а начатые запросы
/// ничего не сохранят.
#[test]
fn a_removed_program_leaves_nothing() {
    let mut c = shared_cache(4, 2);
    for i in 0..4 {
        assert!(stored(&mut c, &owned(2, &format!("/{i}")), i, 1, FRESH, 0));
    }
    let late = owned(2, "/late");
    let Lookup::Miss(f) = c.lookup(&late, 0) else { panic!("miss expected") };
    c.set_owners(1);
    assert_eq!(c.retire(2, 0).len(), 4);
    assert!(matches!(c.insert(&f, &late, 9, 1, FRESH, 0), Insert::Outdated(9)));
    c.finish(f);
    assert!(stored(&mut c, &owned(1, "/"), 5, 1, FRESH, 0));
    assert_eq!((c.owned(1), c.owned(2)), ((1, 1), (0, 0)));
}

/// Адрес `/page`, у которого идёт заполнение варианта для сжатий `set`, а
/// пометку о сжатиях вытеснили другие адреса.
fn unmarked(c: &mut Cache<u32>, set: u8) -> (Key, Key, Fill) {
    let k = key("/page");
    let Lookup::Miss(mut f) = c.lookup(&k, 0) else { panic!("miss expected") };
    let variant = c.split(&mut f, &k, set);
    for i in 0..1000 {
        let other = key(&format!("/{i}"));
        let Lookup::Miss(mut f) = c.lookup(&other, 0) else { panic!("miss expected") };
        c.split(&mut f, &other, set);
        c.finish(f);
    }
    // Клиент с другими сжатиями о вариантах уже не знает.
    assert_eq!(c.variant(&k, 8, 0), k, "the mark is still there");
    (k, variant, f)
}

/// Сохранённый вариант находится и без пометки: иначе он только занимал бы место.
#[test]
fn a_stored_variant_is_found_without_the_mark() {
    let mut c = cache(8);
    let (k, gzip, f) = unmarked(&mut c, 1);
    let fresh = Freshness { sie_s: 60, ..VARIED };
    assert!(matches!(c.insert(&f, &gzip, 1, 1, fresh, 0), Insert::Stored { .. }));
    c.finish(f);
    let found = c.variant(&k, 1, S);
    assert_eq!(c.peek(&found, S), Some((1, 1, false)));
    assert_eq!(c.lookup(&found, S), Lookup::Hit { value: 1, age_s: 1 });
    let found = c.variant(&k, 1, 20 * S);
    assert_eq!(c.fallback(&found, 20 * S), Some((1, 20)));
}

/// Второй запрос того же варианта ждёт первого, даже если пометки нет.
#[test]
fn a_variant_on_its_way_is_awaited_without_the_mark() {
    let mut c = cache(8);
    let (k, _, f) = unmarked(&mut c, 1);
    let same = c.variant(&k, 1, 0);
    assert_eq!(c.lookup(&same, 0), Lookup::Wait);
    let other = c.variant(&k, 4, 0);
    assert!(matches!(c.lookup(&other, 0), Lookup::Miss(_)));
    // Сброс отменил запрос: ждать его незачем.
    c.purge(Purge::All, None, 0);
    let same = c.variant(&k, 1, 0);
    assert!(matches!(c.lookup(&same, 0), Lookup::Miss(_)));
    c.finish(f);
}

/// Прежняя версия, тело которой шло дольше, новую не заменяет — ни общая
/// вариант, ни вариант общую. Порядок — по заголовкам ответов.
#[test]
fn a_late_body_does_not_replace_a_newer_answer() {
    for (first, second) in [(VARIED, VARIED), (VARIED, FRESH), (FRESH, VARIED), (FRESH, FRESH)] {
        for late in [false, true] {
            let mut c = cache(8);
            let (k, gzip, a) = unmarked(&mut c, 1);
            // Второй запрос того же адреса: первого он не ждёт (срок ожидания).
            let Lookup::Miss(mut b) = c.lookup(&k, S) else { panic!("miss expected") };
            c.split(&mut b, &k, 1);
            let mut put = |f: &Fill, v, fresh, received| {
                c.insert_received(f, &gzip, v, 1, fresh, received, 3 * S)
            };
            if late {
                assert!(matches!(put(&b, 2, second, S), Insert::Stored { .. }));
                assert_eq!(put(&a, 1, first, 0), Insert::Outdated(1));
            } else {
                assert!(matches!(put(&a, 1, first, 0), Insert::Stored { .. }));
                assert_eq!(put(&b, 2, second, S), Insert::Stored { evicted: vec![1] });
            }
            c.finish(a);
            c.finish(b);
            c.check().unwrap();
            let found = c.variant(&k, 1, 3 * S);
            assert_eq!(c.peek(&found, 3 * S), Some((2, 2, false)), "{first:?} {second:?} {late}");
            assert_eq!(c.entries(), 1);
        }
    }
}

/// Варианты друг друга не отменяют: у каждого свой порядок.
#[test]
fn variants_keep_their_own_order() {
    let mut c = cache(8);
    let (k, gzip, a) = unmarked(&mut c, 1);
    let Lookup::Miss(mut b) = c.lookup(&k, S) else { panic!("miss expected") };
    let brotli = c.split(&mut b, &k, 4);
    assert!(matches!(c.insert_received(&b, &brotli, 2, 1, VARIED, S, 2 * S), Insert::Stored { .. }));
    assert!(matches!(c.insert_received(&a, &gzip, 1, 1, VARIED, 0, 2 * S), Insert::Stored { .. }));
    assert_eq!(c.entries(), 2);
}

/// Ответ больше не зависит от сжатий: он один на всех, а варианты уходят. Не
/// допущенный ничего не меняет, а ответ клиенту без сжатий о других не говорит.
#[test]
fn an_answer_without_vary_is_shared_again() {
    let mut c = cache(4);
    let k = key("/page");
    let Lookup::Miss(mut f) = c.lookup(&k, 0) else { panic!("miss expected") };
    let gzip = c.split(&mut f, &k, 1);
    let lasting = Freshness { sie_s: 60, ..VARIED };
    c.insert(&f, &gzip, 1, 1, lasting, 0);
    c.finish(f);
    let plain = c.variant(&k, 0, 0);
    assert!(stored(&mut c, &plain, 2, 1, FRESH, 0));
    assert_eq!(c.variant(&k, 4, 0), k.with_encodings(4));
    assert_eq!(c.entries(), 2);

    let busy = key("/busy");
    assert!(stored(&mut c, &busy, 3, 2, Freshness { ttl_s: 100, ..PLAIN }, 0));
    for _ in 0..8 {
        c.lookup(&busy, S);
    }
    let Lookup::Miss(f) = c.lookup(&gzip, 20 * S) else { panic!("miss expected") };
    assert!(matches!(c.insert(&f, &gzip, 4, 4, FRESH, 20 * S), Insert::Rejected { value: 4, .. }));
    assert_eq!(c.variant(&k, 4, 20 * S), k.with_encodings(4));
    assert_eq!(c.fallback(&gzip, 20 * S), Some((1, 20)));

    assert!(matches!(c.insert(&f, &gzip, 5, 1, FRESH, 20 * S), Insert::Stored { .. }));
    c.finish(f);
    c.check().unwrap();
    for set in [0, 1, 4, 15] {
        let found = c.variant(&k, set, 21 * S);
        assert_eq!(c.peek(&found, 21 * S), Some((5, 1, false)), "{set}");
    }
    assert_eq!(c.entries(), 2);
}
