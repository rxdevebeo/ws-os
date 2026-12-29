use wsos_manifest::commands::{COMMANDS, Code, Group, Level};
use wsos_manifest::keys::{
    AGENT_TTL_S, Change, Deny, Key, Keys, Rights, Role, base64_decode, base64_encode,
    changes as changes_of, imported, moment, pinned, render, written_at,
};

const A: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBwfqd+Uy+LNRz1Q0S7EwdKXs8jvSZlC6G3r/CXihWhv a@x";
const B: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ4dftxNF6EwxUhXipYJQTLPU7eF2EFUHfulhdCD2Bco b";
const A_HEX: &str = "1c1fa9df94cbe2cd473d50d12ec4c1d297b3c8ef499942e86debfc25e285686f";

fn hex(s: &str) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    k
}

fn role(keys: &Keys, key: &[u8; 32]) -> Option<Role> {
    keys.get(key).map(|k| k.rights.role)
}

#[test]
fn key_parse_and_display() {
    let a = Key::parse(A).unwrap();
    assert_eq!(a.key, hex(A_HEX));
    assert_eq!(a.comment, "a@x");
    assert_eq!(a.to_string(), A);
    assert!(Key::parse("ssh-rsa AAAAB3NzaC1yc2E x").is_err());
    assert!(Key::parse("ssh-ed25519 AAAA!!").is_err());
    // Ключ другого типа в обёртке ed25519.
    assert!(Key::parse("ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAAAgQ==").is_err());
    assert!(Key::parse(&format!("{A} {}", "x".repeat(70))).is_err());
}

/// Архив тома: без `take` — только запреты, с ним — и ключи, но отозванный
/// здесь ключ не оживает никогда.
#[test]
fn keys_of_an_archive() {
    let key = |n: u8| Key::admin([n; 32], format!("k{n}"));
    let add = |k: Key| Change { add: true, key: k };
    let del = |n: u8| Change { add: false, key: key(n) };
    let ids = |k: &Keys| k.keys.iter().map(|k| k.key[0]).collect::<Vec<_>>();
    let base = Keys { keys: vec![key(1), key(2), key(3)] };
    let mut narrow = key(3);
    narrow.rights = Role::Deploy.into();

    // Чужой ключ не добавлен, отзыв и урезанные права ключей образа приняты.
    let theirs = [add(key(9)), del(2), del(3), add(narrow.clone())];
    let (keys, changes) = imported(&base, &[], &theirs, false).unwrap();
    assert_eq!(ids(&keys), [1, 3]);
    assert_eq!(role(&keys, &[3; 32]), Some(Role::Deploy));
    // Из файла получается тот же список.
    let mut again = base.clone();
    again.replay(&render(None, 0, &changes), None);
    assert_eq!(ids(&again), [1, 3]);
    assert_eq!(role(&again, &[3; 32]), Some(Role::Deploy));

    // Расширить ключ образа архив без `take` не может ничем, а усилить — да.
    let mut weak = key(4);
    weak.rights = Role::Deploy.into();
    weak.expires = Some(100);
    weak.kind = wsos_manifest::hardware::Kind::Touch;
    let own = Keys { keys: vec![key(1), weak.clone()] };
    let wider: [fn(&mut Key); 4] = [
        |k| k.rights = Role::Admin.into(),
        |k| k.expires = Some(200),
        |k| k.expires = None,
        |k| k.kind = wsos_manifest::hardware::Kind::File,
    ];
    for (i, widen) in wider.iter().enumerate() {
        let mut k = weak.clone();
        widen(&mut k);
        let (keys, changes) = imported(&own, &[], &[add(k)], false).unwrap();
        assert_eq!((keys.get(&[4; 32]), changes.len()), (Some(&weak), 0), "{i}");
    }
    let mut pin = weak.clone();
    pin.kind = wsos_manifest::hardware::Kind::Pin;
    let (keys, _) = imported(&own, &[], &[add(pin.clone())], false).unwrap();
    assert_eq!(keys.get(&[4; 32]), Some(&pin));

    // Решённое здесь важнее архива.
    let now = [add(key(5)), del(2), add(key(2))];
    let (keys, _) = imported(&base, &now, &[del(2), del(5)], false).unwrap();
    assert_eq!(ids(&keys), [1, 3, 5, 2]);

    // Старый архив не возвращает отозванный ключ, свой он приносит.
    let old = [add(key(9)), add(key(8))];
    let (keys, _) = imported(&base, &[add(key(8)), del(8), del(2)], &old, true).unwrap();
    assert_eq!(ids(&keys), [1, 3, 9]);

    // Последнего администратора архив не убирает, а список из одних
    // отозванных не принимается.
    let one = Keys { keys: vec![key(1)] };
    let (keys, changes) = imported(&one, &[], &[add(key(9)), del(1)], false).unwrap();
    assert_eq!((ids(&keys), changes.len()), (vec![1], 0));
    assert!(imported(&one, &[add(key(2)), del(1)], &[], true).is_err());

    // Изменения с другой меткой сброса уже отброшены.
    let text = render(Some("a"), 0, &[del(2)]);
    assert_eq!(changes_of(&text, Some("b")).len(), 0);
    assert_eq!(changes_of(&text, Some("a")).len(), 1);
}

/// Запертая машина помнит требование PIN, но ничего другого из непроверенных
/// строк `add` не берёт.
#[test]
fn pin_of_an_unverified_file() {
    use wsos_manifest::hardware::Kind;
    let sk = Key::parse(SK).unwrap();
    let pin = Key { kind: Kind::Pin, ..sk.clone() };
    let add = |key: &Key| Change { add: true, key: key.clone() };
    let del = |key: &Key| Change { add: false, key: key.clone() };
    let base = Keys { keys: vec![sk.clone(), Key::admin([2; 32], "b")] };
    let of = |keys: &Keys, changes: &[Change]| pinned(keys, &render(Some("r"), 0, changes), Some("r"));

    assert_eq!(of(&base, &[add(&pin)]), [add(&pin)]);
    // И у единственного администратора.
    let one = Keys { keys: vec![sk.clone()] };
    assert_eq!(of(&one, &[add(&pin)]), [add(&pin)]);
    // Права — прежние, что бы ни стояло в строке.
    let mut other = pin.clone();
    other.rights = Role::Deploy.into();
    assert_eq!(of(&base, &[add(&other)]), [add(&pin)]);
    // Требование снято позже; ключ удалён; ключа нет среди своих; он обычный.
    assert_eq!(of(&base, &[add(&pin), add(&sk)]), []);
    assert_eq!(of(&base, &[add(&pin), del(&pin)]), []);
    let without = Keys { keys: vec![Key::admin([2; 32], "b")] };
    assert_eq!(of(&without, &[add(&pin)]), []);
    let plain = Keys { keys: vec![Key { kind: Kind::File, ..sk.clone() }] };
    assert_eq!(of(&plain, &[add(&pin)]), []);
    // Изменения с прежней меткой сброса отброшены.
    assert_eq!(pinned(&base, &render(Some("old"), 0, &[add(&pin)]), Some("r")), []);
}

#[test]
fn base64_roundtrip() {
    for n in 0..40u8 {
        let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
        assert_eq!(base64_decode(&base64_encode(&data, true)).unwrap(), data);
        assert_eq!(base64_decode(&base64_encode(&data, false)).unwrap(), data);
    }
    assert!(base64_decode("QQ").is_some());
    assert!(base64_decode("QR").is_none(), "non-canonical trailing bits");
}

#[test]
fn keys_changes() {
    let image = Keys::from_image(&[hex(A_HEX)]);
    let mut k = image.clone();
    let del_a = Change::parse(&format!("del {A}")).unwrap();
    assert_eq!(
        k.apply(&del_a).unwrap_err().split(':').next(),
        Some("the last admin key without a term")
    );
    let add_b = Change::parse(&format!("add {B}")).unwrap();
    k.apply(&add_b).unwrap();
    assert!(k.apply(&add_b).is_err());
    k.apply(&del_a).unwrap();
    assert!(!k.contains(&hex(A_HEX)));
    // Файл: отзыв ключа образа переживает перезагрузку.
    let text = render(None, 0, &[add_b.clone(), del_a.clone()]);
    let mut again = image.clone();
    let (applied, skipped) = again.replay(&text, None);
    assert_eq!(applied.len(), 2);
    assert!(skipped.is_empty());
    assert_eq!(again, k);
    // Новый образ без ключа A: строка отзыва пропускается, B остаётся.
    let mut other = Keys::from_image(&[hex(A_HEX).map(|b| b ^ 1)]);
    let (applied, skipped) = other.replay(&text, None);
    assert_eq!((applied.len(), skipped.len()), (1, 1));
    // Новая метка rules_reset — все изменения отброшены.
    let text = render(Some("one"), 0, &[add_b, del_a]);
    let mut same = image.clone();
    assert_eq!(same.replay(&text, Some("one")).0.len(), 2);
    let mut fresh = image.clone();
    let (applied, skipped) = fresh.replay(&text, Some("two"));
    assert!(applied.is_empty());
    assert_eq!(skipped.len(), 2);
    assert_eq!(fresh, image);
}

#[test]
fn backup_role_only_reads_the_export() {
    let k = Key::parse(&format!("role=backup {B}")).unwrap();
    assert_eq!((k.rights.role, k.to_string()), (Role::Backup, format!("role=backup {B}")));
    assert!(Key::parse("role=backup").is_err());
    for yes in ["volume export", "volume export daily", "volume snapshots", "version", "", "files list", "files export", "files export --since 5 --by-key", "db export", "db export shop"] {
        assert!(k.rights.allows(yes), "{yes}");
    }
    for no in [
        "volume export --system",
        "volume export daily --system",
        "volume export --system daily",
        "volume drop daily",
        "volume snapshot x",
        "volume restore x",
        "volume import --replace",
        "volume get app.db",
        "volume ls",
        "files",
        "files import",
        "files grow",
        "files export x",
        "db",
        "db import --replace",
        "db export --x",
        "volume",
        "log",
        "reboot",
        "release",
        "key add x",
        "quarantine app",
    ] {
        assert!(!k.rights.allows(no), "{no}");
    }
    // Ключ копий не считается администратором.
    let mut keys = Keys::from_image(&[hex(A_HEX)]);
    keys.apply(&Change::parse(&format!("add role=backup {B}")).unwrap()).unwrap();
    assert!(keys.apply(&Change::parse(&format!("del {A}")).unwrap()).is_err());
}

#[test]
fn deploy_role() {
    let deploy_allows = |line: &str| Rights::from(Role::Deploy).allows(line);
    let d = Key::parse(&format!("role=deploy {B}")).unwrap();
    assert_eq!(d.rights.role, Role::Deploy);
    assert_eq!(d.to_string(), format!("role=deploy {B}"));
    assert_eq!(Key::parse(A).unwrap().rights.role, Role::Admin);
    assert!(Key::parse(&format!("role=admin {A}")).is_err());
    assert!(Key::parse(&format!("role=deployx {A}")).is_err());
    // Роль переживает файл изменений.
    let add = Change::parse(&format!("add role=deploy {B}")).unwrap();
    let mut k = Keys::from_image(&[hex(A_HEX)]);
    k.apply(&add).unwrap();
    let mut again = Keys::from_image(&[hex(A_HEX)]);
    again.replay(&render(None, 0, std::slice::from_ref(&add)), None);
    assert_eq!(role(&again, &d.key), Some(Role::Deploy));
    assert_eq!(role(&again, &hex(A_HEX)), Some(Role::Admin));
    // Последнего администратора не удалить, даже если остаётся ключ выкатки.
    let del_a = Change::parse(&format!("del {A}")).unwrap();
    assert!(
        k.apply(&del_a)
            .unwrap_err()
            .starts_with("the last admin key")
    );
    // Ключ выкатки удаляется.
    k.apply(&Change::parse(&format!("del {B}")).unwrap())
        .unwrap();
    assert_eq!(role(&k, &d.key), None);

    for ok in [
        "release",
        "release set",
        "release set --live",
        "release set --live --exclusive",
        "release live --exclusive",
        "release live",
        "release confirm",
        "release cancel",
        "release rollback",
        "reboot",
        "reboot now",
        "log",
        "log 200",
        "log -f",
        "log -f --json",
        "log 50 --program web --since 10m --logfmt",
        "log --grep key add x",
        "ps",
        "metrics",
        "boot",
        "version",
        "time",
        "uptime",
        "help",
        "",
    ] {
        assert!(deploy_allows(ok), "{ok}");
    }
    for no in [
        "boot clear",
        "key add x",
        "keys",
        "secret set a b",
        "secrets",
        "tls set",
        "allow ssh add 1.2.3.4",
        "rules reset",
        "restart app",
        "run job",
        "audit rekey",
        "ban 1.2.3.4 60 hard",
        "release set extra",
        "release set --live x",
        "release set --live --exclusive x",
        // Откат с данными теряет записи: только администратору.
        "release rollback --data",
        "release rollback --data migrate-0123456789ab",
        "release live now",
        "release key",
        "release key revoke",
        "release key revoke SHA256:x",
        "capture",
        "capture 10 tcp",
        "log foo",
        "log warnings",
        "log --program",
        "log --grep",
        "logs --grep x",
        "purge all",
        "signal x y z",
        "outbound a add b",
        "env",
        "env set app A=1",
        "env del app A",
        "volume",
        "volume export",
        "volume export --system",
        "volume get app.db",
        "volume ls",
        "volume snapshot x",
        "volume drop x",
        "volume import --replace",
    ] {
        assert!(!deploy_allows(no), "{no}");
    }
}

/// Одинаковые наборы ключей (порядок после уплотнения может отличаться).
fn same_keys(a: &Keys, b: &Keys) -> bool {
    a.keys.len() == b.keys.len() && a.keys.iter().all(|k| b.keys.contains(k))
}

#[test]
fn compact_keeps_the_keys() {
    use wsos_manifest::keys::{MAX_CHANGES, compact};
    let image = [[1u8; 32], [2u8; 32]];
    let base = Keys::from_image(&image);
    let key = |i: u8, role| Key {
        rights: Rights::from(role),
        ..Key::admin([i; 32], format!("k{i}"))
    };
    let mut cur = base.clone();
    let mut changes = Vec::new();
    let mut step = |cur: &mut Keys, c: Change| {
        cur.apply(&c).unwrap();
        changes.push(c);
    };
    // Ротации туда и обратно — журнал полон, а итог близок к образу.
    for round in 0..MAX_CHANGES / 2 {
        let k = key(10 + (round % 5) as u8, Role::Admin);
        step(
            &mut cur,
            Change {
                add: true,
                key: k.clone(),
            },
        );
        step(&mut cur, Change { add: false, key: k });
    }
    step(
        &mut cur,
        Change {
            add: true,
            key: key(20, Role::Deploy),
        },
    );
    step(
        &mut cur,
        Change {
            add: true,
            key: key(21, Role::Admin),
        },
    );
    step(
        &mut cur,
        Change {
            add: false,
            key: key(1, Role::Admin),
        },
    );
    step(
        &mut cur,
        Change {
            add: false,
            key: key(2, Role::Admin),
        },
    );
    // Ключ образа вернулся с другой ролью: удаление и добавление.
    step(
        &mut cur,
        Change {
            add: true,
            key: key(2, Role::Deploy),
        },
    );
    assert!(changes.len() > MAX_CHANGES);

    let short = compact(&base, &cur).unwrap();
    assert_eq!(short.len(), 5, "{short:?}");
    // Добавления раньше удалений: последний ключ администратора не удаляется.
    let mut again = Keys::from_image(&image);
    let (applied, skipped) = again.replay(&render(None, 0, &short), None);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(applied, short);
    assert!(same_keys(&again, &cur));
    // Ничего не менялось — пустой список.
    assert_eq!(compact(&base, &base).unwrap(), vec![]);
}

#[test]
fn durations() {
    use wsos_manifest::keys::duration_s;
    for (text, s) in [
        ("30s", 30),
        ("10m", 600),
        ("2h", 7200),
        ("7d", 604_800),
        ("0s", 0),
    ] {
        assert_eq!(duration_s(text), Some(s), "{text}");
    }
    for text in [
        "", "m", "10", "-1m", "1.5h", "10 m", "1w", "1234567s", "10м",
    ] {
        assert_eq!(duration_s(text), None, "{text}");
    }
}

/// 2026-12-19 00:00:00 UTC.
const NOW: u64 = 1_797_638_400;

fn new(options: &str) -> Result<Key, &'static str> {
    Key::parse_new(&format!("{options} {B}"), Some(NOW))
}

#[test]
fn rights_term_and_addresses_in_any_order() {
    let k = new("from=203.0.113.7,2001:db8::/32 expires=30d can=status,release").unwrap();
    assert_eq!(
        k.to_string(),
        format!(
            "can=status,release expires=2027-01-18T00:00:00Z from=203.0.113.7/32,2001:db8::/32 {B}"
        )
    );
    // Записанное на том читается тем же ключом.
    assert_eq!(Key::parse(&k.to_string()).unwrap(), k);
    let k = new("role=agent can=log expires=never").unwrap();
    assert_eq!(k.to_string(), format!("role=agent can=log {B}"));
    assert_eq!(new("role=deploy expires=2027-01-31").unwrap().expires, Some(NOW + 43 * 86_400));
    assert_eq!(
        new("role=deploy expires=2027-01-31T12:30:00Z").unwrap().expires,
        Some(NOW + 43 * 86_400 + 45_000)
    );
    for no in [
        "can=keys", "can=base", "can=", "can=release,", "can=Release", "can=all",
        "role=admin", "role=custom", "role=deploy role=backup expires=1d",
        "can=log can=status expires=1d", "expires=0d", "expires=3651d", "expires=1w",
        "expires=2027-02-31", "expires=2027-13-01", "expires=27-01-01", "expires=2027-01-01T24:00:00Z",
        "expires=2026-12-18", "expires=2027-01-01T10:00", "from=", "from=x", "from=10.0.0.1/8",
        "from=1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,1.1.1.9",
        "to=1.2.3.4", "role=deploy", "can=log",
    ] {
        assert!(new(no).is_err(), "{no}");
    }
    // Срок от текущего времени в файле не бывает: его пишет только команда.
    assert!(Key::parse(&format!("role=deploy expires=30d {B}")).is_err());
    // Прежние строки — без срока.
    assert_eq!(Key::parse(&format!("role=deploy {B}")).unwrap().expires, None);
    // Агенту срок — сутки.
    assert_eq!(new("role=agent").unwrap().expires, Some(NOW + AGENT_TTL_S));
    // Без верных часов срока от них не отсчитать.
    for (options, ok) in [
        ("role=agent", false),
        ("role=deploy expires=30d", false),
        ("role=deploy expires=2027-01-31", true),
        ("role=deploy expires=never", true),
        ("", true),
    ] {
        let k = Key::parse_new(&format!("{options} {B}"), None);
        assert_eq!(k.is_ok(), ok, "{options}");
    }
    assert_eq!(moment(NOW + 3661), "2026-12-19T01:01:01Z");
}

#[test]
fn decision_by_key_address_and_time() {
    let mut keys = Keys::from_image(&[hex(A_HEX)]);
    let k = new("can=status expires=1h from=203.0.113.0/24").unwrap();
    let add = Change { add: true, key: k.clone() };
    keys.apply(&add).unwrap();
    let home = Some("203.0.113.7".parse().unwrap());
    let away = Some("198.51.100.1".parse().unwrap());
    let at = |peer, now| keys.decide(&k.key, peer, now, "status");
    assert_eq!(at(home, Some(NOW)), Ok(k.rights));
    assert_eq!(at(Some("::ffff:203.0.113.7".parse().unwrap()), Some(NOW)), Ok(k.rights));
    assert_eq!(at(home, Some(NOW + 3599)), Ok(k.rights));
    assert_eq!(at(home, Some(NOW + 3600)), Err(Deny::Expired));
    assert_eq!(at(home, None), Err(Deny::Clock));
    assert_eq!(at(away, Some(NOW)), Err(Deny::Address));
    assert_eq!(at(None, Some(NOW)), Err(Deny::Address));
    let denied = keys.decide(&k.key, home, Some(NOW), "log").unwrap_err();
    assert_eq!((denied, denied.code()), (Deny::Rights(k.rights), Code::Denied));
    assert_eq!(Deny::Expired.code(), Code::KeyRevoked);
    assert_eq!(keys.decide(&[7; 32], home, Some(NOW), ""), Err(Deny::Unknown));
    // Ключу без срока часы не нужны.
    assert_eq!(keys.decide(&hex(A_HEX), None, None, "keys"), Ok(Rights::default()));
}

#[test]
fn one_permanent_admin_stays() {
    let mut keys = Keys::from_image(&[hex(A_HEX)]);
    let change = |text: &str| Change { add: true, key: Key::parse_new(text, Some(NOW)).unwrap() };
    for limited in ["expires=1d", "from=10.0.0.1", "role=deploy expires=never"] {
        let e = keys.apply(&change(&format!("{limited} {A}"))).unwrap_err();
        assert!(e.starts_with("the last admin key"), "{limited}: {e}");
    }
    // Администратор со сроком постоянного не заменяет.
    keys.apply(&change(&format!("expires=1d {B}"))).unwrap();
    let del_a = Change::parse(&format!("del {A}")).unwrap();
    assert!(keys.apply(&del_a).is_err());
    // Тот же ключ с другими правами заменяет прежние, с теми же — ошибка.
    keys.apply(&change(B)).unwrap();
    assert!(keys.apply(&change(B)).is_err());
    assert_eq!(keys.keys.len(), 2);
    keys.apply(&change(&format!("role=deploy expires=never {A}"))).unwrap();
    assert_eq!(role(&keys, &hex(A_HEX)), Some(Role::Deploy));
    // Замена прав ключа образа переживает уплотнение и файл.
    let base = Keys::from_image(&[hex(A_HEX)]);
    let short = wsos_manifest::keys::compact(&base, &keys).unwrap();
    let text = render(None, NOW, &short);
    assert_eq!(written_at(&text), NOW);
    let mut again = base.clone();
    assert!(again.replay(&text, None).1.is_empty());
    assert!(same_keys(&again, &keys));
    // Прежнее ядро замены прав не знает: ему ограничение — удаление.
    assert!(text.contains(&format!("del {}", base.keys[0])), "{text}");
    assert_eq!(written_at("# wsos keys 1\n"), 0);
}

/// Каждая команда против каждой группы `can=`: открыты свои и `base`,
/// управление ключами — никому.
#[test]
fn groups_over_the_whole_table() {
    for g in Group::ALL {
        let Ok(k) = new(&format!("can={} expires=never", g.name())) else {
            assert!(matches!(g, Group::Base | Group::Keys), "{}", g.name());
            continue;
        };
        for c in COMMANDS {
            let open = c.group == g || c.group == Group::Base;
            assert_eq!(k.rights.allows(c.words), open, "can={}: {}", g.name(), c.words);
            for flag in ["--system", "--image-kernel", "--nonsense", "-x"] {
                let free = matches!(c.words, "env set" | "ban" | "propose");
                let line = format!("{} {flag}", c.words);
                assert!(!k.rights.allows(&line) || free, "can={}: {line}", g.name());
            }
        }
    }
}

#[test]
fn group_arguments() {
    let can = |g: &str| new(&format!("can={g} expires=never")).unwrap().rights;
    for (g, line) in [
        ("data", "volume restore daily"),
        ("data", "volume import --replace"),
        ("data", "db import --replace shop"),
        ("env", "env set app A=--system x"),
        ("restart", "restart app"),
        ("reboot", "reboot now"),
        ("diag", "trace errors"),
        ("rules", "allow ssh add 1.2.3.4"),
        ("secrets", "secret set app token"),
        ("capture", "capture 10 tcp"),
    ] {
        assert!(can(g).allows(line), "can={g}: {line}");
    }
    for (g, line) in [
        ("data", "volume import --system"),
        ("data", "volume import --replace --system"),
        ("backup", "volume export --system"),
        ("release", "release set --image-kernel"),
        ("release", "release key revoke"),
        ("secrets", "key add x"),
        ("log", "keys"),
    ] {
        assert!(!can(g).allows(line), "can={g}: {line}");
    }
}

/// Ключ агента: только то, что таблица помечает для агента.
#[test]
fn agent_role() {
    let agent = Rights::from(Role::Agent);
    for c in COMMANDS {
        // `approve` выполняет только то, что ключ мог бы и сам.
        if agent.allows(c.words) && c.words != "approve" {
            assert!(c.level == Level::Agent, "{}", c.words);
        }
    }
    for yes in ["status --json", "release --json", "release cancel", "release rollback", "ps"] {
        assert!(agent.allows(yes), "{yes}");
    }
    for no in [
        "log", "release confirm", "release set", "release live", "release rollback --data",
        "reboot", "keys", "volume ls", "trace", "env",
    ] {
        assert!(!agent.allows(no), "{no}");
    }
    assert!(new("role=agent can=log").unwrap().rights.allows("log 50"));
}

/// Ключ устройства FIDO2 с теми же 32 байтами, что у `A`.
const SK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBwfqd+Uy+LNRz1Q0S7EwdKXs8jvSZlC6G3r/CXihWhvAAAABHNzaDo= yubikey";

#[test]
fn hardware_keys() {
    use wsos_manifest::hardware::Kind;
    let sk = Key::parse(SK).unwrap();
    assert_eq!((sk.key, sk.kind), (hex(A_HEX), Kind::Touch));
    assert_eq!(sk.to_string(), SK);
    let pin = Key::parse(&format!("pin=required {SK}")).unwrap();
    assert_eq!(pin.kind, Kind::Pin);
    assert_eq!(pin.to_string(), format!("pin=required {SK}"));
    assert_eq!(pin.blob(), sk.blob());
    let agent = Key::parse(&format!("role=deploy pin=required from=192.0.2.0/24 {SK}")).unwrap();
    assert_eq!(Key::parse(&agent.to_string()), Ok(agent));
    for (line, why) in [
        (format!("pin=required {A}"), "is for sk-ssh"),
        (format!("pin=off {SK}"), "key: "),
        (format!("pin=required pin=required {SK}"), "once"),
        (
            "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBwfqd+Uy+LNRz1Q0S7EwdKXs8jvSZlC6G3r/CXihWhvAAAACHNzaDp3b3Jr".into(),
            "must be ssh:",
        ),
        (
            "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBwfqd+Uy+LNRz1Q0S7EwdKXs8jvSZlC6G3r/CXihWhv".into(),
            "not an ed25519",
        ),
        (SK.replace("sk-ssh-ed25519@openssh.com", "ssh-ed25519"), "not an ed25519"),
        (A.replace("ssh-ed25519", "sk-ssh-ed25519@openssh.com"), "not an ed25519"),
    ] {
        let e = Key::parse(&line).unwrap_err();
        assert!(e.contains(why), "{line}: {e}");
    }
}

/// Вид ключа меняется заменой: обычный ключ и устройство с теми же байтами
/// вместе не живут.
#[test]
fn hardware_key_replaces_the_plain_one() {
    use wsos_manifest::hardware::Kind;
    let mut keys = Keys::from_image(&[hex(A_HEX)]);
    let mut add = |line: &str| {
        let key = Key::parse(line).unwrap();
        keys.apply(&Change { add: true, key }).map(|()| keys.keys.len())
    };
    assert_eq!(add(SK), Ok(1));
    assert!(add(SK).is_err());
    assert_eq!(add(&format!("pin=required {SK}")), Ok(1));
    assert_eq!(keys.get(&hex(A_HEX)).unwrap().kind, Kind::Pin);
}
