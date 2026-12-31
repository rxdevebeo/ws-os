//! Проверка дерева на случайных входах (то же, что цель фаззера
//! `fuzz/fuzz_targets/tree.rs`, но без libFuzzer).
//! `TMPFS_CASES=200000 cargo test -p wsos-tmpfs --release` — долгий прогон.

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_operations_keep_invariants() {
    let cases: u64 = std::env::var("TMPFS_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    for case in 0..cases {
        let mut s = case;
        let len = (splitmix(&mut s) % 512) as usize;
        let mut data: Vec<u8> = (0..len).map(|_| splitmix(&mut s) as u8).collect();
        if let Some(b) = data.first_mut() {
            *b |= 1; // операции, а не архив
        }
        if std::panic::catch_unwind(|| wsos_tmpfs::check::run(&data)).is_err() {
            panic!("case {case} failed, input: {data:?}");
        }
    }
}

#[test]
fn cpio_archive() {
    // Корректный архив: каталог, файл, ссылка, затем мусор.
    fn entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
        let h = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0,
            mode,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            0
        );
        out.extend_from_slice(h.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    let mut a = Vec::new();
    entry(&mut a, "bin", 0o040755, b"");
    entry(&mut a, "bin/sh", 0o100755, b"#!");
    entry(&mut a, "lib/x/y", 0o100644, b"yy");
    entry(&mut a, "bin/sh/z", 0o100644, b"z"); // родитель — файл: пропускается
    entry(&mut a, "lnk", 0o120777, b"bin/sh");
    entry(&mut a, "bin", 0o100644, b""); // файл вместо каталога: пропускается
    let (tree, stats) = wsos_tmpfs::Tree::<wsos_tmpfs::check::TestFile>::from_cpio(&a, 0, |_| true);
    assert_eq!(stats.files, 2); // bin/sh и lib/x/y; испорченные записи пропущены
    assert!(
        tree.lookup("/", "/lnk", true)
            .is_ok_and(|(p, _)| p == "/bin/sh")
    );
    assert!(tree.lookup("/", "/lib/x", true).is_ok());
    assert!(tree.lookup("/", "/bin/sh/z", true).is_err());
    // Через check::run (первый байт 0 — разбор архива), с обрезкой на каждом байте.
    let mut input = vec![0u8];
    input.extend_from_slice(&a);
    for cut in 0..input.len() {
        wsos_tmpfs::check::run(&input[..cut]);
    }
}

fn cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (name, mode, data)) in entries
        .iter()
        .chain([("TRAILER!!!", 0, &b""[..])].iter())
        .enumerate()
    {
        let n = format!("{name}\0");
        let f = [
            i as u32 + 1,
            *mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            n.len() as u32,
            0,
        ];
        out.extend_from_slice(b"070701");
        for v in f {
            out.extend_from_slice(format!("{v:08x}").as_bytes());
        }
        out.extend_from_slice(n.as_bytes());
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out
}

#[test]
fn layers_app_over_base() {
    use wsos_tmpfs::{Kind, Tree};
    let base = cpio(&[
        ("bin/bun", 0o100755, b"runtime"),
        ("app/old.js", 0o100644, b"old"),
        ("lib", 0o40755, b""),
    ]);
    let app = cpio(&[
        ("app/old.js", 0o100644, b"new"),
        ("app/main.js", 0o100644, b"main"),
        ("lib", 0o100644, b"file over dir"),
    ]);
    let (t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[&base, &app], 16, |_| true);
    let data = |p: &str| match t.lookup("/", p, true).unwrap().1.kind {
        Kind::File(d) => d.to_vec(),
        _ => panic!("{p}: not a file"),
    };
    assert_eq!(data("/bin/bun"), b"runtime");
    assert_eq!(
        data("/app/old.js"),
        b"new",
        "слой приложения заменяет файл базы"
    );
    assert_eq!(data("/app/main.js"), b"main");
    assert!(
        matches!(t.lookup("/", "/lib", true).unwrap().1.kind, Kind::Dir),
        "файл не заменяет каталог"
    );
}

/// Время файлов базы лежит отдельно от её архива и слоя приложения не касается.
#[test]
fn times_of_the_base_come_apart() {
    use wsos_tmpfs::{Growth, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[
        ("bin", 0o40755, b""),
        (".", 0o40755, b"pad"),
        ("bin/ruby", 0o100755, b"runtime"),
        ("lib/a.rb", 0o100644, b"a"),
    ]);
    let app = cpio(&[("app/main.rb", 0o100644, b"main")]);
    let times: Vec<u8> = [10u32, 0, 30].iter().flat_map(|t| t.to_le_bytes()).collect();
    // Лишний хвост короче записи — не время.
    let times = [&times[..], &[1, 2]].concat();
    for portion in [1, 2, usize::MAX] {
        let mut g = Growth::dated(&[&base, &app], &times);
        while g.read(portion) {}
        let (mut t, _) = T::from_growth(g, 16, |_| true);
        let mut g = Growth::dated(&[&base, &app], &times);
        while g.read(portion) {}
        while t.graft(1, &mut g, portion).unwrap() {}
        for generation in [0, 1] {
            t.view(generation);
            let of = |p: &str| t.lookup("/", p, true).unwrap().1.times.mtime / 1_000_000_000;
            // У последнего файла времени в разделе нет.
            let all = ["/bin", "/bin/ruby", "/lib/a.rb", "/app/main.rb"].map(of);
            assert_eq!(all, [10, 30, 0, 0], "{portion}, {generation}");
        }
    }
}

/// Поколения (этап 15): свои файлы программ, общий `/data`.
#[test]
fn generations_share_data_only() {
    use wsos_tmpfs::{Kind, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let data = |t: &T, p: &str| match t.lookup("/", p, true).map(|n| n.1.kind) {
        Ok(Kind::File(d)) => Some(d.to_vec()),
        _ => None,
    };
    let base = cpio(&[("bin/bun", 0o100755, b"runtime"), ("data", 0o40755, b"")]);
    let v1 = cpio(&[
        ("app/main.js", 0o100644, b"v1"),
        ("app/old.js", 0o100644, b"old"),
    ]);
    let v2 = cpio(&[
        ("app/main.js", 0o100644, b"v2"),
        ("data/x", 0o100644, b"from archive"),
    ]);
    let (mut t, _) = T::from_layers(&[&base, &v1], 64, |_| true);
    t.set_shared("/data");
    t.insert(String::from("/data/db"), Kind::File(b"rows"), 0o100644)
        .unwrap();
    t.insert(String::from("/tmp/old-tmp"), Kind::Dir, 0o40755)
        .unwrap();
    t.add_generation(1, &[&base, &v2]).unwrap();
    assert!(
        t.add_generation(1, &[&base]).is_err(),
        "поколение 1 уже есть"
    );
    assert_eq!(t.generations(), vec![0, 1]);

    t.view(1);
    assert_eq!(data(&t, "/app/main.js").as_deref(), Some(&b"v2"[..]));
    assert_eq!(data(&t, "/app/old.js"), None, "файлов прежнего выпуска нет");
    assert_eq!(data(&t, "/bin/bun").as_deref(), Some(&b"runtime"[..]));
    assert_eq!(
        data(&t, "/data/db").as_deref(),
        Some(&b"rows"[..]),
        "том общий"
    );
    assert_eq!(data(&t, "/data/x"), None, "архив поколения не пишет в том");
    assert!(t.lookup("/", "/tmp/old-tmp", true).is_err(), "свой /tmp");
    let mut root: Vec<String> = t.list("/").into_iter().map(|(n, _)| n).collect();
    root.sort();
    assert_eq!(root, ["app", "bin", "data", "tmp"]);
    // Корень тома не переносится, не заменяется и не удаляется: иначе
    // следующая фиксация записала бы том без данных.
    for view in [0, 1] {
        t.view(view);
        let dir = if view == 0 { "/tmp/d0" } else { "/tmp/d1" };
        t.insert(String::from(dir), Kind::Dir, 0o40755).unwrap();
        assert_eq!(t.rename("/data", "/tmp/x", false), Err(-16));
        assert_eq!(t.rename(dir, "/data", false), Err(-16));
        assert_eq!(t.remove("/data", true), Err(-16));
        assert_eq!(data(&t, "/data/db").as_deref(), Some(&b"rows"[..]));
        t.remove(dir, true).unwrap();
    }
    // Запись поколения 1 в том видна поколению 0, файл программы — нет.
    t.insert(String::from("/data/new"), Kind::Dir, 0o40755)
        .unwrap();
    t.insert(String::from("/app/cache"), Kind::Dir, 0o40755)
        .unwrap();
    // Перенос из файлов поколения в том и обратно меняет ключи.
    t.insert(String::from("/tmp/up"), Kind::Dir, 0o40755)
        .unwrap();
    t.insert(String::from("/tmp/up/part"), Kind::File(b"p"), 0o100644)
        .unwrap();
    t.rename("/tmp/up", "/data/up", false).unwrap();
    assert_eq!(data(&t, "/data/up/part").as_deref(), Some(&b"p"[..]));

    t.view(0);
    assert!(t.lookup("/", "/data/new", true).is_ok());
    assert_eq!(data(&t, "/data/up/part").as_deref(), Some(&b"p"[..]));
    assert!(t.lookup("/", "/app/cache", true).is_err());
    assert_eq!(data(&t, "/app/main.js").as_deref(), Some(&b"v1"[..]));
    assert!(t.lookup("/", "/tmp/old-tmp", true).is_ok());
    assert!(t.remove("/data", true).is_err(), "в томе есть файлы");

    // Прежнее поколение удаляется целиком, том остаётся.
    let before = t.len();
    let removed = t.remove_generation(0);
    assert!(removed > 0 && t.len() == before - removed);
    assert_eq!(t.generations(), vec![1]);
    assert!(
        t.lookup("/", "/app/main.js", true).is_err(),
        "поколения 0 нет"
    );
    t.view(1);
    assert_eq!(data(&t, "/app/main.js").as_deref(), Some(&b"v2"[..]));
    assert_eq!(data(&t, "/data/db").as_deref(), Some(&b"rows"[..]));
    assert!(t.lookup("/", "/app/cache", true).is_ok());

    // Следующее поколение и удаление поколения g > 0.
    t.add_generation(2, &[&base, &v1]).unwrap();
    assert!(t.remove_generation(1) > 0);
    t.view(2);
    assert_eq!(data(&t, "/app/old.js").as_deref(), Some(&b"old"[..]));
    assert!(t.lookup("/", "/data/up/part", true).is_ok());
    assert!(
        t.iter().all(|(k, _)| !k.starts_with("\u{1}00000001")),
        "узлов поколения 1 нет"
    );
}

/// Аудит 2026-12-16, H8: перенос каталога не даёт путей длиннее PATH_MAX —
/// иначе фиксация тома отказывала на них до перезагрузки.
#[test]
fn rename_keeps_paths_within_path_max() {
    use wsos_tmpfs::{ENAMETOOLONG, Kind, PATH_MAX, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 64, |_| true);
    let seg = "x".repeat(200);
    let mut a = String::from("/a");
    let mut b = String::from("/b");
    t.insert(a.clone(), Kind::Dir, 0o40755).unwrap();
    t.insert(b.clone(), Kind::Dir, 0o40755).unwrap();
    while a.len() + seg.len() + 1 < PATH_MAX - 300 {
        a = format!("{a}/{seg}");
        t.insert(a.clone(), Kind::Dir, 0o40755).unwrap();
    }
    for _ in 0..3 {
        b = format!("{b}/{seg}");
        t.insert(b.clone(), Kind::Dir, 0o40755).unwrap();
    }
    t.insert(format!("{b}/f"), Kind::File(b"x"), 0o100644)
        .unwrap();
    // `/b` в глубину `a`: потомки вышли бы за PATH_MAX.
    assert_eq!(t.rename("/b", &format!("{a}/b"), false), Err(-ENAMETOOLONG));
    assert!(
        t.lookup("/", &format!("{b}/f"), true).is_ok(),
        "дерево не тронуто"
    );
    // Короткий перенос проходит.
    t.rename("/b", "/c", false).unwrap();
    assert!(
        t.lookup("/", &format!("/c/{seg}/{seg}/{seg}/f"), true)
            .is_ok()
    );
}

/// Том хранит путь области, а он длиннее видимого программе: предел — у обоих.
#[test]
fn paths_in_an_area_fit_the_volume() {
    use wsos_tmpfs::{ENAMETOOLONG, Kind, PATH_MAX, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 256, |_| true);
    let real = "/data/.apps/some-program";
    for d in ["/data", "/data/.apps", real] {
        let _ = t.insert(d.into(), Kind::Dir, 0o40755);
    }
    t.view_bound(0, Some(std::sync::Arc::new(wsos_tmpfs::View {
        mounts: vec![("/data".into(), real.into())],
        ..Default::default()
    })));
    let mut dir = String::from("/data");
    while dir.len() + 201 < PATH_MAX - 100 {
        dir = format!("{dir}/{}", "x".repeat(200));
        t.insert(dir.clone(), Kind::Dir, 0o40755).unwrap();
    }
    let shift = real.len() - "/data".len();
    let name = |len: usize| format!("{dir}/{}", "y".repeat(len - dir.len() - 1));
    let (longest, over) = (name(PATH_MAX - shift), name(PATH_MAX - shift + 1));
    assert_eq!(t.insert(over.clone(), Kind::Dir, 0o40755).err(), Some(-ENAMETOOLONG));
    t.insert("/data/short".into(), Kind::Dir, 0o40755).unwrap();
    assert_eq!(t.rename("/data/short", &over, false), Err(-ENAMETOOLONG));
    t.rename("/data/short", &longest, false).unwrap();
    // Каталог с содержимым: длинными стали бы имена внутри.
    t.insert("/data/box".into(), Kind::Dir, 0o40755).unwrap();
    t.insert("/data/box/in".into(), Kind::Dir, 0o40755).unwrap();
    let to = name(PATH_MAX - shift - 2);
    assert_eq!(t.rename("/data/box", &to, false), Err(-ENAMETOOLONG));
}

/// Аудит 2026-12-16, H10: `/tmp` не забирает все узлы — `/data` остаётся место.
#[test]
fn tmp_takes_at_most_half_the_nodes() {
    use wsos_tmpfs::{ENOSPC, Kind, TMP_NODES_MAX, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 8192, |_| true);
    // `/tmp` и `/data` дерево может создать само.
    let _ = t.insert(String::from("/tmp"), Kind::Dir, 0o41777);
    let _ = t.insert(String::from("/data"), Kind::Dir, 0o40755);
    let mut made = 0;
    while t
        .insert(format!("/tmp/d{made}"), Kind::Dir, 0o40755)
        .is_ok()
    {
        made += 1;
    }
    assert_eq!(made, TMP_NODES_MAX);
    assert_eq!(
        t.insert(String::from("/tmp/one-more"), Kind::Dir, 0o40755)
            .err(),
        Some(-ENOSPC)
    );
    t.insert(String::from("/data/db"), Kind::File(b"rows"), 0o100644)
        .unwrap();
}

/// Подмены путей: программа видит `/data` и `/tmp` как свои подкаталоги,
/// корни подмен не удалить и не перенести, ссылки и `..` не выводят наружу.
#[test]
fn binds_confine_paths() {
    use std::sync::Arc;
    use wsos_tmpfs::{Binds, Kind, Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b"")]);
    let (mut t, _) = T::from_layers(&[&base], 64, |_| true);
    t.set_shared("/data");
    for d in [
        "/data/.apps",
        "/data/.apps/a",
        "/data/.apps/b",
        "/tmp/.apps",
        "/tmp/.apps/b",
    ] {
        t.insert(String::from(d), Kind::Dir, 0o40755).unwrap();
    }
    t.insert(
        String::from("/data/.apps/a/secret"),
        Kind::File(b"a"),
        0o100600,
    )
    .unwrap();
    t.insert(String::from("/data/legacy"), Kind::File(b"old"), 0o100600)
        .unwrap();
    let b: Binds = Arc::new(View {
        mounts: vec![
            (String::from("/data"), String::from("/data/.apps/b")),
            (String::from("/tmp"), String::from("/tmp/.apps/b")),
        ],
        ..View::default()
    });
    t.view_bound(0, Some(b.clone()));
    assert!(t.list("/data").is_empty(), "своя область пуста");
    for p in [
        "/data/secret",
        "/data/../data/.apps/a/secret",
        "/data/.apps/a/secret",
        "/data/legacy",
        "/tmp/.apps/b",
    ] {
        assert!(t.lookup("/", p, true).is_err(), "{p} виден программе b");
    }
    // Ссылки: абсолютная и относительная цель — пути программы.
    for (name, target) in [
        ("abs", "/data/.apps/a/secret"),
        ("rel", "../a/secret"),
        ("up", "../../../data/.apps/a/secret"),
    ] {
        let p = t.new_path("/", &format!("/data/{name}")).unwrap();
        t.insert(p, Kind::Symlink(String::from(target)), 0o120777)
            .unwrap();
        assert!(
            t.lookup("/", &format!("/data/{name}"), true).is_err(),
            "ссылка {target} вывела из области"
        );
    }
    let p = t.new_path("/data", "own").unwrap();
    assert_eq!(p, "/data/own");
    t.insert(p, Kind::File(b"b"), 0o100600).unwrap();
    assert_eq!(t.lookup("/data", "own", true).unwrap().0, "/data/own");
    assert_eq!(t.remove("/data", true), Err(-16), "корень подмены — EBUSY");
    assert_eq!(t.remove("/tmp", true), Err(-16));
    assert_eq!(t.rename("/data", "/x", false), Err(-16));
    assert_eq!(t.rename("/data/own", "/data", false), Err(-16));
    // Глазами ядра (без подмен) — пути в дереве.
    t.view(0);
    assert!(t.lookup("/", "/data/.apps/b/own", true).is_ok());
    assert!(t.lookup("/", "/data/.apps/a/secret", true).is_ok());
    // Поколение 1 видит ту же область `/data` и свой `/tmp`.
    t.add_generation(1, &[&base]).unwrap();
    t.view(1);
    t.insert(String::from("/tmp/.apps"), Kind::Dir, 0o40755)
        .unwrap();
    t.insert(String::from("/tmp/.apps/b"), Kind::Dir, 0o40755)
        .unwrap();
    t.view_bound(1, Some(b));
    assert!(t.lookup("/", "/data/own", true).is_ok());
    let root: Vec<String> = t.list("/").into_iter().map(|(n, _)| n).collect();
    assert!(root.contains(&String::from("data")));
    assert_eq!(t.lookup("/", "/data", true).unwrap().1.ino, {
        t.view(1);
        t.lookup("/", "/data/.apps/b", true).unwrap().1.ino
    });
}

/// Счёт имён области: предел действует на программу, а не на ядро; удаление
/// возвращает место; длинные пути стоят дороже, и переносом каталога под
/// длинное имя предел не обойти; сосед продолжает создавать файлы.
#[test]
fn area_names_are_limited() {
    use std::sync::Arc;
    use wsos_tmpfs::{Binds, ENOSPC, Kind, NAME_UNIT, Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b"")]);
    let (mut t, _) = T::from_layers(&[&base], 64, |_| true);
    t.set_shared("/data");
    for d in [
        "/data/.apps",
        "/data/.apps/a",
        "/data/.apps/b",
        "/data/.apps/a/old",
    ] {
        t.insert(String::from(d), Kind::Dir, 0o40755).unwrap();
    }
    t.set_area("/data/.apps/a", 64, |base| base + 8);
    t.set_area("/data/.apps/b", 64, |base| base + 8);
    assert_eq!(t.area_names("/data/.apps/a"), Some((1, 9)));
    let binds = |a: &str| -> Option<Binds> {
        Some(Arc::new(View {
            mounts: vec![(String::from("/data"), format!("/data/.apps/{a}"))],
            ..View::default()
        }))
    };
    let file = |t: &mut T, p: &str| {
        t.insert(String::from(p), Kind::File(b"x"), 0o100600)
            .map(|_| ())
    };
    t.view_bound(0, binds("a"));
    for i in 0..8 {
        file(&mut t, &format!("/data/f{i}")).unwrap();
    }
    assert_eq!(file(&mut t, "/data/f8"), Err(-ENOSPC));
    // Сосед не задет.
    t.view_bound(0, binds("b"));
    file(&mut t, "/data/f0").unwrap();
    // Перенос счёта не меняет, удаление возвращает место.
    t.view_bound(0, binds("a"));
    t.rename("/data/f0", "/data/old/f0", false).unwrap();
    t.rename("/data/f1", "/data/f2", false).unwrap();
    assert_eq!(t.area_names("/data/.apps/a"), Some((8, 9)));
    file(&mut t, "/data/f8").unwrap();
    // Перенос каталога под длинное имя удлиняет все пути в нём: байт путей
    // тоже не больше предела.
    for i in 4..9 {
        t.rename(&format!("/data/f{i}"), &format!("/data/old/f{i}"), false)
            .unwrap();
    }
    let long = format!("/data/{}", "n".repeat(250));
    assert!(7 * ("/data/.apps/a/".len() + 250) < 9 * NAME_UNIT);
    let longer = format!("{long}/{}", "m".repeat(120));
    t.remove("/data/f2", false).unwrap();
    t.remove("/data/f3", false).unwrap();
    t.rename("/data/old", &long, false).unwrap();
    assert_eq!(t.area_names("/data/.apps/a"), Some((8, 9)));
    let deeper = format!("{long}2");
    t.insert(deeper.clone(), Kind::Dir, 0o40755).unwrap();
    assert_eq!(
        t.rename(&long, &format!("{deeper}/{}", &longer[long.len() + 1..]), false),
        Err(-ENOSPC)
    );
    t.remove(&deeper, true).unwrap();
    // Отказ счёта не тронул.
    assert_eq!(t.area_names("/data/.apps/a"), Some((8, 9)));
    // Повторный предел считается от имён при заведении, а не от нынешних.
    t.set_area("/data/.apps/a", 64, |base| base + 8);
    assert_eq!(t.area_names("/data/.apps/a"), Some((8, 9)));
    t.rename(&long, "/data/old", false).unwrap();
    assert_eq!(t.area_names("/data/.apps/a"), Some((7, 9)));
    // Длинная цель ссылки — тоже место.
    let link = |t: &mut T, n: usize| {
        t.insert(
            String::from("/data/l"),
            Kind::Symlink("t".repeat(n)),
            0o120777,
        )
        .map(|_| ())
    };
    assert_eq!(link(&mut t, 4000), Err(-ENOSPC));
    link(&mut t, 2150).unwrap();
    assert_eq!(t.area_names("/data/.apps/a"), Some((9, 9)));
    // Ядро (архив тома) кладёт и сверх предела.
    t.view(0);
    file(&mut t, "/data/.apps/a/by-kernel").unwrap();
    assert_eq!(t.area_names("/data/.apps/a"), Some((10, 9)));
    // Обещанное сверх общего запаса поднимает общий предел, и обратно.
    let before = t.max_nodes();
    t.set_area("/data/.apps/b", 64, |_| 1064);
    assert_eq!(t.max_nodes(), before + 1000);
    t.set_area("/data/.apps/b", 64, |base| base + 8);
    assert_eq!(t.max_nodes(), before);
}

/// Случайные операции программы b не трогают узлов вне её областей и не
/// находят чужих узлов.
#[test]
fn binds_random_operations_stay_inside() {
    use std::sync::Arc;
    use wsos_tmpfs::{Binds, Kind, Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let cases: u64 = std::env::var("TMPFS_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    let names = [
        "data", "tmp", "..", ".", ".apps", "a", "b", "secret", "x", "y",
    ];
    let base = cpio(&[("data", 0o40755, b"")]);
    for case in 0..cases {
        let mut s = case;
        let (mut t, _) = T::from_layers(&[&base], 48, |_| true);
        t.set_shared("/data");
        for d in [
            "/data/.apps",
            "/data/.apps/a",
            "/data/.apps/b",
            "/tmp/.apps",
            "/tmp/.apps/a",
            "/tmp/.apps/b",
        ] {
            t.insert(String::from(d), Kind::Dir, 0o40755).unwrap();
        }
        t.insert(
            String::from("/data/.apps/a/secret"),
            Kind::File(b"a"),
            0o100600,
        )
        .unwrap();
        t.insert(
            String::from("/tmp/.apps/a/secret"),
            Kind::File(b"a"),
            0o100600,
        )
        .unwrap();
        t.view(0);
        let outside: Vec<(String, u64)> = t
            .iter()
            .filter(|(k, _)| !k.starts_with("/data/.apps/b") && !k.starts_with("/tmp/.apps/b"))
            .map(|(k, n)| (k.to_string(), n.ino))
            .collect();
        let b: Binds = Arc::new(View {
            mounts: vec![
                (String::from("/data"), String::from("/data/.apps/b")),
                (String::from("/tmp"), String::from("/tmp/.apps/b")),
            ],
            ..View::default()
        });
        t.view_bound(0, Some(b));
        let path = |s: &mut u64| {
            let n = 1 + splitmix(s) % 5;
            let mut p = String::from(if splitmix(s) % 2 == 0 {
                "/data"
            } else {
                "/tmp"
            });
            for _ in 0..n {
                p.push('/');
                p.push_str(names[(splitmix(s) % names.len() as u64) as usize]);
            }
            p
        };
        for _ in 0..40 {
            let p = path(&mut s);
            match splitmix(&mut s) % 6 {
                0 | 1 => {
                    if let Ok(c) = t.new_path("/", &p) {
                        let kind = match splitmix(&mut s) % 3 {
                            0 => Kind::Dir,
                            1 => Kind::File(b"b"),
                            _ => Kind::Symlink(path(&mut s)),
                        };
                        let _ = t.insert(c, kind, 0o644);
                    }
                }
                2 => {
                    let _ = t.remove(&p, splitmix(&mut s) % 2 == 0);
                }
                3 => {
                    let q = path(&mut s);
                    if let (Ok((from, _)), Ok(to)) = (t.lookup("/", &p, false), t.new_path("/", &q))
                    {
                        let _ = t.rename(&from, &to, false);
                    }
                }
                _ => {
                    if let Ok((_, n)) = t.lookup("/", &p, true) {
                        assert!(
                            !outside.iter().any(|(k, ino)| *ino == n.ino
                                && k != "/"
                                && k != "/data"
                                && k != "/tmp"),
                            "case {case}: {p} found a node outside the areas"
                        );
                    }
                }
            }
        }
        t.view(0);
        for (k, ino) in &outside {
            let n = t
                .iter()
                .find(|(key, _)| key == k)
                .unwrap_or_else(|| panic!("case {case}: {k} removed"));
            assert_eq!(n.1.ino, *ino, "case {case}: {k} replaced");
        }
    }
}

/// Чужой код (`code` манифеста) программе не виден: ни путём, ни ссылкой, ни
/// в списке; свой внутри чужого каталога — виден, общий — тоже.
#[test]
fn foreign_code_is_hidden() {
    use std::sync::Arc;
    use wsos_tmpfs::{Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[
        ("app/a/server.js", 0o100644, b"a"),
        ("app/a/plugins/b/main.js", 0o100644, b"b"),
        ("app/a/plugins/c/main.js", 0o100644, b"c"),
        ("app/ab/server.js", 0o100644, b"shared"),
        ("app/a.js", 0o100644, b"a"),
        ("lib/to-a", 0o120777, b"/app/a/server.js"),
        ("lib/to-dir", 0o120777, b"../app/a"),
    ]);
    let (mut t, _) = T::from_layers(&[&base], 64, |_| true);
    let s = |l: &[&str]| l.iter().map(|x| String::from(*x)).collect::<Vec<_>>();
    let view = |own: &[&str], foreign: &[&str]| {
        Some(Arc::new(View {
            mounts: Vec::new(),
            fixed: Vec::new(),
            own: s(own),
            foreign: s(foreign),
        }))
    };
    let names = |t: &T, d: &str| t.list(d).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    // Программа b: её код — внутри каталога a.
    t.view_bound(0, view(&["/app/a/plugins/b"], &["/app/a", "/app/a.js"]));
    for p in [
        "/app/a/server.js",
        "/app/a.js",
        "/app/ab/../a/server.js",
        "/lib/to-a",
        "/lib/to-dir/server.js",
        "/app/a/plugins/c",
        "/app/a/plugins/c/main.js",
    ] {
        assert_eq!(t.lookup("/", p, true).err(), Some(-2), "{p} виден b");
    }
    for p in [
        "/app/a/plugins/b/main.js",
        "/app/ab/server.js",
        "/app/a/plugins",
    ] {
        assert!(t.lookup("/", p, true).is_ok(), "{p} не виден b");
    }
    assert_eq!(names(&t, "/app"), ["a", "ab"]);
    assert_eq!(names(&t, "/app/a"), ["plugins"]);
    assert_eq!(names(&t, "/app/a/plugins"), ["b"]);
    // Программа a: свой каталог, но не код b внутри него.
    t.view_bound(0, view(&["/app/a", "/app/a.js"], &["/app/a/plugins/b"]));
    assert!(t.lookup("/", "/lib/to-a", true).is_ok());
    assert!(t.lookup("/", "/app/a/plugins/c/main.js", true).is_ok());
    assert!(t.lookup("/", "/app/a/plugins/b/main.js", true).is_err());
    // Программа без кода в списке: чужого нет и в корне, каталог верхнего
    // уровня скрывается целиком.
    t.view_bound(0, view(&[], &["/app"]));
    assert!(!names(&t, "/").contains(&String::from("app")));
    assert!(t.lookup("/", "/app/ab/server.js", true).is_err());
    t.view(0);
    assert!(
        t.lookup("/", "/app/a/server.js", true).is_ok(),
        "ядро видит всё"
    );
}

/// Своя копия каталога выпуска (`writable`): исходный не меняется, при
/// нехватке места копии нет вовсе, удаление возвращает узлы.
#[test]
fn private_copy_of_a_directory() {
    use std::sync::Arc;
    use wsos_tmpfs::{Kind, Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[
        ("app/cache/x", 0o100644, b"x"),
        ("app/cache/sub/y", 0o100644, b"y"),
        ("app/cache-2/z", 0o100644, b"z"),
    ]);
    let (mut t, _) = T::from_layers(&[&base], 6, |_| true);
    t.insert(String::from("/tmp/.rw"), Kind::Dir, 0o40700)
        .unwrap();
    let before = t.len();
    t.copy_dir("/app/cache", "/tmp/.rw/a").unwrap();
    assert_eq!(t.len(), before + 4, "каталог, x, sub, sub/y — без cache-2");
    assert!(
        t.copy_dir("/app/cache", "/tmp/.rw/b").is_err(),
        "места на вторую копию нет"
    );
    assert_eq!(t.len(), before + 4, "неполная копия убрана");
    let v = Arc::new(View {
        mounts: vec![(String::from("/app/cache"), String::from("/tmp/.rw/a"))],
        ..View::default()
    });
    t.view_bound(0, Some(v.clone()));
    t.remove("/app/cache/x", false).unwrap();
    t.insert(String::from("/app/cache/new"), Kind::File(b"n"), 0o100644)
        .unwrap();
    assert_eq!(t.rename("/app/cache", "/app/other", false), Err(-16));
    t.view(0);
    assert!(
        t.lookup("/", "/app/cache/x", true).is_ok(),
        "файл выпуска цел"
    );
    assert!(t.lookup("/", "/app/cache/new", true).is_err());
    t.remove_dir("/tmp/.rw/a");
    assert_eq!(t.len(), before);
    // По одному узлу за раз — то же, что целиком.
    let (mut at, mut parts) = (None, 1);
    while t
        .copy_part("/app/cache", "/tmp/.rw/a", &mut at, 1)
        .unwrap()
    {
        parts += 1;
        assert!(parts < 10, "копия не кончается");
    }
    assert_eq!(parts, 4, "x, sub, sub/y и пустая порция");
    assert_eq!(t.len(), before + 4);
    assert!(t.lookup("/", "/tmp/.rw/a/sub/y", true).is_ok());
}

/// Копия большого каталога не отнимает имён у остальных: ни пока копируется,
/// ни после; удаление возвращает предел.
#[test]
fn copy_is_over_the_name_limits() {
    use wsos_tmpfs::{ENOSPC, Kind, TMP_NODES_MAX, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let names: Vec<String> = (0..3 * TMP_NODES_MAX)
        .map(|i| format!("app/{}/f{i}", i % 50))
        .collect();
    let files: Vec<_> = names.iter().map(|n| (n.as_str(), 0o100644, &b"v"[..])).collect();
    let base = cpio(&files);
    let (mut t, _) = T::from_layers(&[&base], 8, |_| true);
    let (max, before) = (t.max_nodes(), t.len());
    for d in ["/tmp/.rw", "/tmp/.rw/a"] {
        t.insert(String::from(d), Kind::Dir, 0o40700).unwrap();
    }
    let free = |t: &T| t.max_nodes() - t.len();
    t.set_area("/tmp/.rw/a", 0, |_| TMP_NODES_MAX);
    let (least, mut at) = (free(&t), None);
    while t.copy_part("/app", "/tmp/.rw/a/0", &mut at, 128).unwrap() {
        assert!(free(&t) + 1 >= least, "копия заняла чужой запас");
    }
    assert!(free(&t) + 1 >= least);
    let (used, limit) = t.area_names("/tmp/.rw/a").unwrap();
    assert_eq!(limit - used, TMP_NODES_MAX - 1, "кроме самого каталога");
    t.remove_dir("/tmp/.rw");
    t.set_area("/tmp/.rw/a", 0, |_| 0);
    assert_eq!((t.max_nodes(), t.len()), (max, before));
    // Без области предел прежний.
    assert_eq!(t.copy_dir("/app", "/copy"), Err(-ENOSPC));
}

/// Аудит 21 декабря 2026, Ф-1 и Ф-2: `/tmp` у каждой программы — свой счёт
/// имён с длиной путей и целей; удаление поколения возвращает запас узлов.
#[test]
fn tmp_names_are_counted_per_program() {
    use std::sync::Arc;
    use wsos_tmpfs::{Binds, ENOSPC, Kind, TMP_NODES_MAX, Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b"")]);
    let (mut t, _) = T::from_layers(&[&base], 64, |n| n < 5_000);
    t.set_shared("/data");
    let max = t.max_nodes();
    t.add_generation(1, &[&base]).unwrap();
    t.view(1);
    for d in ["/tmp/.apps", "/tmp/.apps/a", "/tmp/.apps/b"] {
        t.insert(String::from(d), Kind::Dir, 0o40755).unwrap();
    }
    for p in ["a", "b"] {
        t.set_area(&format!("/tmp/.apps/{p}"), 0, |_| TMP_NODES_MAX);
    }
    let binds = |a: &str| -> Option<Binds> {
        Some(Arc::new(View {
            mounts: vec![(String::from("/tmp"), format!("/tmp/.apps/{a}"))],
            ..View::default()
        }))
    };
    t.view_bound(1, binds("a"));
    let long = "t".repeat(4000);
    // Куче — путь вместе с целью.
    let name = format!("/tmp/{}/x", "n".repeat(250));
    t.insert(String::from(&name[..name.len() - 2]), Kind::Dir, 0o40755)
        .unwrap();
    let deep = format!("{}/{}", &name[..name.len() - 2], "m".repeat(250));
    let link = |t: &mut T, p: &str, target: &str| {
        t.insert(
            String::from(p),
            Kind::Symlink(String::from(target)),
            0o120777,
        )
        .map(|_| ())
    };
    assert_eq!(link(&mut t, &deep, &"t".repeat(4300)), Err(-ENOSPC));
    let mut made = 0;
    while link(&mut t, &format!("/tmp/l{made}"), &long).is_ok() {
        made += 1;
    }
    assert!((200..TMP_NODES_MAX / 15).contains(&made), "{made}");
    // Сосед и ядро не задеты.
    t.view_bound(1, binds("b"));
    for i in 0..TMP_NODES_MAX {
        t.insert(format!("/tmp/d{i}"), Kind::Dir, 0o40755).unwrap();
    }
    let more = t.insert(String::from("/tmp/more"), Kind::Dir, 0o40755);
    assert_eq!(more.err(), Some(-ENOSPC));
    t.view(1);
    t.insert(String::from("/tmp/.apps/c"), Kind::Dir, 0o40755)
        .unwrap();
    t.remove_generation(1);
    assert_eq!(t.max_nodes(), max);
    assert_eq!(t.area_names("/tmp/.apps/a"), None);
}

#[test]
fn trailing_slash_means_directory() {
    use wsos_tmpfs::{ENOTDIR, Kind, wants_dir};
    let (mut t, _) = wsos_tmpfs::Tree::<wsos_tmpfs::check::TestFile>::from_cpio(&[], 16, |_| true);
    let link = |to: &str| Kind::Symlink(to.into());
    for (path, kind) in [
        ("/d", Kind::Dir),
        ("/f", Kind::File(b"x")),
        ("/to-d", link("d")),
        ("/to-f", link("/f")),
        ("/slash", link("f/")),
    ] {
        t.insert(path.into(), kind, 0o644).unwrap();
    }
    let at = |path: &str, follow| t.lookup("/", path, follow).map(|(canon, _)| canon);
    for path in [
        "/f/", "/f//", "/f/.", "f/./", "/to-f/", "/slash", "/d/../f/",
    ] {
        assert_eq!(at(path, true), Err(-ENOTDIR), "{path}");
    }
    // Без раскрытия ссылки её цель не подставляется: удалять нечего.
    assert_eq!(at("/to-d/", false), Err(-ENOTDIR));
    assert_eq!(at("/slash", false).as_deref(), Ok("/slash"));
    for (path, canon) in [
        ("/d/", "/d"),
        ("/d/.", "/d"),
        ("/to-d/", "/d"),
        ("/", "/"),
        (".", "/"),
        ("/f", "/f"),
    ] {
        assert_eq!(at(path, true).as_deref(), Ok(canon), "{path}");
    }
    assert!(!wants_dir("/a.") && !wants_dir("/a/..b") && !wants_dir(""));
}

/// `open` с `O_CREAT` по ссылке на имя, которого нет, создаёт цель ссылки.
#[test]
fn new_file_follows_a_dangling_link() {
    use wsos_tmpfs::{EISDIR, ELOOP, ENOENT, Kind};
    let (mut t, _) = wsos_tmpfs::Tree::<wsos_tmpfs::check::TestFile>::from_cpio(&[], 32, |_| true);
    let link = |to: &str| Kind::Symlink(to.into());
    for (path, kind) in [
        ("/app", Kind::Dir),
        ("/data", Kind::Dir),
        ("/data/real", Kind::Dir),
        ("/data/to-real", link("real")),
        ("/app/config", link("/data/config")),
        ("/app/near", link("new")),
        ("/app/twice", link("config")),
        ("/app/through", link("/data/to-real/x")),
        ("/app/nowhere", link("/data/none/x")),
        ("/app/slash", link("/data/x/")),
        ("/app/a", link("b")),
        ("/app/b", link("a")),
    ] {
        t.insert(path.into(), kind, 0o644).unwrap();
    }
    for (path, canon) in [
        ("/app/plain", Ok("/app/plain")),
        ("config", Ok("/data/config")),
        ("near", Ok("/app/new")),
        ("twice", Ok("/data/config")),
        ("through", Ok("/data/real/x")),
        ("nowhere", Err(-ENOENT)),
        ("slash", Err(-EISDIR)),
        ("a", Err(-ELOOP)),
    ] {
        assert_eq!(t.create_path("/app", path).as_deref().map_err(|e| *e), canon, "{path}");
    }
    // Каталог и ссылка на месте ссылки не создаются: путь — сама ссылка.
    assert_eq!(t.new_path("/app", "config").as_deref(), Ok("/app/config"));
}

/// Время файла — из архива: по нему программы узнают новое содержимое.
#[test]
fn archive_times_reach_nodes() {
    let mut a = cpio(&[("app/x", 0o100644, b"1")]);
    // Шестое поле заголовка — время, с.
    a[46..54].copy_from_slice(b"65432100");
    let (t, _) = wsos_tmpfs::Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[&a], 4, |_| true);
    let time = |p: &str| t.lookup("/", p, true).unwrap().1.times.mtime;
    assert_eq!(time("/app/x"), 0x6543_2100 * 1_000_000_000);
    assert_eq!(time("/app"), 0, "каталога в архиве нет");
}

/// Поколение переносится в дерево порциями, а программы прежнего между ними
/// создают файлы: номера узлов не повторяются, предел узлов — их, а не
/// выпуска.
#[test]
fn generation_grows_in_bounded_steps() {
    use wsos_tmpfs::{Growth, Kind, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("bin/x", 0o100755, b"b"), ("data/f", 0o100644, b"no")]);
    let names: Vec<String> = (0..100).map(|i| format!("app/d{}/f{i}", i % 7)).collect();
    let files: Vec<_> = names.iter().map(|n| (n.as_str(), 0o100644, &b"v"[..])).collect();
    let app = cpio(&files);
    let (mut t, _) = T::from_layers(&[&base], 40, |_| true);
    t.set_shared("/data");

    let mut g = Growth::new(&[&base, &app]);
    let mut reads = 0;
    while g.read(8) {
        reads += 1;
    }
    assert!(reads >= 13, "{reads}");
    assert_eq!(g.stats.files, 102);
    let mut steps = 0;
    loop {
        let before = t.len();
        let more = t.graft(1, &mut g, 8).unwrap();
        assert!(t.len() <= before + 8);
        t.view(0);
        if steps < 5 {
            t.insert(format!("/tmp/n{steps}"), Kind::Dir, 0o40755).unwrap();
        }
        steps += 1;
        if !more {
            break;
        }
    }
    assert!(steps >= 13, "{steps}");
    let mut inos: Vec<u64> = t.iter().map(|(_, n)| n.ino).collect();
    let all = inos.len();
    inos.sort();
    inos.dedup();
    assert_eq!(inos.len(), all, "номер узла повторился");
    // Свои 40 узлов программам остались, лишних нет.
    let mut own = 5;
    while t.insert(format!("/tmp/n{own}"), Kind::Dir, 0o40755).is_ok() {
        own += 1;
    }
    assert_eq!(own, 40);

    // То же дерево, что и за один раз.
    t.add_generation(2, &[&base, &app]).unwrap();
    let list = |g: &str| -> Vec<String> {
        t.iter()
            .filter_map(|(k, _)| k.strip_prefix(g).map(String::from))
            .collect()
    };
    let one = list("\u{1}00000001");
    assert_eq!(one, list("\u{1}00000002"));
    assert!(one.iter().any(|k| k == "/app/d3/f3") && one.iter().all(|k| k != "/data/f"));
    // Недоношенное поколение удаляется, как готовое.
    let mut g = Growth::new(&[&base, &app]);
    while g.read(50) {}
    let before = t.len();
    assert!(t.graft(3, &mut g, 20).unwrap());
    assert!(t.graft(1, &mut Growth::new(&[&base]), 20).is_err());
    t.remove_generation(3);
    assert_eq!(t.len(), before);
}

/// Уборка порциями: за вызов — не больше заданного, дети раньше родителя,
/// чужое и общее на месте, счёт области сходится.
#[test]
fn prune_works_in_bounded_steps() {
    use wsos_tmpfs::{Kind, TMP_NODES_MAX, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b""), ("data-x", 0o100644, b"x")]);
    for generation in [0, 1] {
        let (mut t, _) = T::from_layers(&[&base], 9000, |_| true);
        t.set_shared("/data");
        t.insert(String::from("/data/keep"), Kind::Dir, 0o40755)
            .unwrap();
        if generation == 1 {
            t.add_generation(1, &[&base]).unwrap();
        }
        t.view(generation);
        for d in ["/tmp/.apps", "/tmp/.apps/a", "/tmp/.apps/ab"] {
            t.insert(String::from(d), Kind::Dir, 0o40755).unwrap();
        }
        t.insert(String::from("/tmp/.apps/ab/f"), Kind::File(b"n"), 0o100644)
            .unwrap();
        t.set_area("/tmp/.apps/a", 0, |_| TMP_NODES_MAX);
        let kept = t.len();
        for d in 0..10 {
            let dir = format!("/tmp/.apps/a/d{d}");
            t.insert(dir.clone(), Kind::Dir, 0o40755).unwrap();
            // Имя между каталогом и его содержимым по порядку ключей.
            t.insert(
                format!("{dir}-x"),
                Kind::Symlink(String::from("y")),
                0o120777,
            )
            .unwrap();
            for f in 0..20 {
                t.insert(format!("{dir}/f{f}"), Kind::File(b"n"), 0o100644)
                    .unwrap();
            }
        }
        // Только файлы: каталоги и ссылки остаются.
        let (mut at, mut files, mut steps) = (None, 0, 0);
        loop {
            let before = t.len();
            let (gone, more) = t.prune("/tmp/.apps/a", &mut at, 16, 7, |n| {
                matches!(n.kind, Kind::File(_))
            });
            assert!(gone.len() <= 7);
            assert_eq!(t.len(), before - gone.len());
            files += gone.len();
            steps += 1;
            if !more {
                break;
            }
        }
        assert_eq!(files, 200);
        assert!(steps >= 200 / 7);
        assert_eq!(t.len(), kept + 20);
        // Всё остальное.
        at = None;
        while t.prune("/tmp/.apps/a", &mut at, 16, 7, |_| true).1 {
            for (k, _) in t.iter() {
                if let Some((up, _)) = k.rsplit_once('/').filter(|(up, _)| up.contains('/')) {
                    assert!(t.iter().any(|(p, _)| p == up), "нет родителя у {k}");
                }
            }
        }
        assert_eq!(t.len(), kept);
        assert!(t.lookup("/", "/tmp/.apps/a", false).is_ok());
        assert!(t.lookup("/", "/tmp/.apps/ab/f", false).is_ok());
        // Поколение целиком: общее поддерево не тронуто.
        at = None;
        while t.prune("/", &mut at, 3, 2, |_| true).1 {}
        assert!(t.lookup("/", "/data-x", false).is_err());
        t.remove_generation(generation);
        t.view(1 - generation);
        assert!(t.iter().any(|(k, _)| k == "/data/keep"), "{generation}");
        assert!(t.iter().any(|(k, _)| k == "/data"));
    }
}

/// Область, где имён больше обычного, оставляет долю кучи соседям; сами они и
/// ядро берут общий остаток.
#[test]
fn a_crowded_area_leaves_heap_to_others() {
    use std::sync::Arc;
    use wsos_tmpfs::{Kind, Tree, View};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b"")]);
    // Кучи — на любое обычное имя, но не на имя и долю соседей.
    let (mut t, _) = T::from_layers(&[&base], 64, |bytes| bytes < 100_000);
    t.set_spare(4, || 100_000);
    t.set_shared("/data");
    for d in ["/data/.apps", "/data/.apps/a", "/data/.apps/b"] {
        t.insert(String::from(d), Kind::Dir, 0o40755).unwrap();
    }
    for a in ["a", "b"] {
        t.set_area(&format!("/data/.apps/{a}"), 64, |_| 1000);
    }
    let view = |t: &mut T, a: &str| {
        let mounts = vec![(String::from("/data"), format!("/data/.apps/{a}"))];
        let v = View { mounts, ..View::default() };
        t.view_bound(0, Some(Arc::new(v)));
    };
    let file = |t: &mut T, p: String| t.insert(p, Kind::File(b"x"), 0o100600).map(|_| ());
    view(&mut t, "a");
    let made = (0..20).take_while(|i| file(&mut t, format!("/data/f{i}")).is_ok());
    assert_eq!(made.count(), 5);
    view(&mut t, "b");
    file(&mut t, String::from("/data/f0")).unwrap();
    t.view(0);
    // Ядро, объясняя отказ, видит запас и без подмен.
    assert_eq!(t.area_spare("/data/.apps/a"), 100_000);
    assert_eq!(t.area_spare("/data/.apps/b"), 0);
    file(&mut t, String::from("/data/.apps/a/kernel")).unwrap();
    // Стало меньше — снова можно.
    view(&mut t, "a");
    for i in 0..2 {
        t.remove(&format!("/data/f{i}"), false).unwrap();
    }
    file(&mut t, String::from("/data/again")).unwrap();
}

/// Перенос каталога — одна запись дерева и одна запись в списке изменений,
/// сколько бы имён в нём ни было: под замком дерева запрещены прерывания.
#[test]
fn a_directory_moves_as_one_record() {
    use wsos_tmpfs::{Kind, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b"")]);
    let (mut t, _) = T::from_layers(&[&base], 6000, |_| true);
    t.set_shared("/data");
    t.watch("/data");
    t.insert(String::from("/data/old"), Kind::Dir, 0o40755)
        .unwrap();
    for d in 0..50 {
        t.insert(format!("/data/old/{d}"), Kind::Dir, 0o40755)
            .unwrap();
        for f in 0..100 {
            t.insert(format!("/data/old/{d}/{f}"), Kind::File(b"x"), 0o100600)
                .unwrap();
        }
    }
    let ino = t.get("/data/old/7/42").unwrap().ino;
    let before = t.len();
    t.take_changes();
    t.rename("/data/old", "/data/new", false).unwrap();
    let c = t.take_changes();
    let paths: Vec<&str> = c.paths.iter().map(String::as_str).collect();
    assert_eq!(paths, ["/data", "/data/new", "/data/old"]);
    let trees: Vec<&str> = c.trees.iter().map(String::as_str).collect();
    assert_eq!(trees, ["/data/new", "/data/old"]);
    assert_eq!((c.moved, c.all), (2 * 5050, false));
    assert_eq!((t.len(), t.inside("/data/new").count()), (before, 5050));
    assert_eq!(t.get("/data/new/7/42").unwrap().ino, ino);
    assert!(t.get("/data/old").is_none() && t.get("/data/old/7/42").is_none());
    t.assert_sums();
}

/// Каталог по частям отдаёт каждое имя один раз, даже если между частями имя,
/// на котором остановились, исчезло; взятые в два приёма изменения складываются.
#[test]
fn a_directory_is_listed_in_parts() {
    use wsos_tmpfs::{Kind, Tree};
    type T<'d> = Tree<'d, wsos_tmpfs::check::TestFile>;
    let base = cpio(&[("data", 0o40755, b"")]);
    let (mut t, _) = T::from_layers(&[&base], 6000, |_| true);
    t.set_shared("/data");
    t.watch("/data");
    for i in 0..10 {
        t.insert(format!("/data/{i}"), Kind::File(b"x"), 0o100600)
            .unwrap();
    }
    let part = |t: &T, after: Option<&str>| -> Vec<String> {
        let list = t.entries("/data", after).unwrap().take(4);
        list.map(|(name, _)| String::from(name)).collect()
    };
    assert_eq!(part(&t, None), ["0", "1", "2", "3"]);
    let mut taken = t.take_changes();
    assert_eq!((taken.count(), t.changes()), (11, 0));
    t.remove("/data/3", false).unwrap();
    assert_eq!(part(&t, Some("3")), ["4", "5", "6", "7"]);
    assert_eq!(part(&t, Some("7")), ["8", "9"]);
    assert_eq!(t.entries("/data/нет", None).unwrap().count(), 0);
    // Каталог и имя, которого больше нет.
    assert_eq!(t.changes(), 2);
    t.rename("/data/4", "/data/new", false).unwrap();
    taken.merge(t.take_changes());
    assert_eq!(taken.count(), 12);
    assert!(taken.paths.contains("/data/new"));
    t.restore_changes(taken);
    assert_eq!(t.changes(), 12);
}

/// Ссылки выпуска в хранилище, которого в дереве нет (`/files`): по ним ядро
/// решает, чьи это файлы.
#[test]
fn links_lead_into_a_mount_outside_the_tree() {
    use wsos_tmpfs::{Kind, PATH_MAX, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 64, |_| true);
    let long = format!("/files/{}", "x".repeat(PATH_MAX - 20));
    for dir in ["/app", "/app/public", "/filesystem"] {
        t.insert(dir.into(), Kind::Dir, 0o40755).unwrap();
    }
    t.insert("/app/file".into(), Kind::File(b"x"), 0o100644).unwrap();
    for (path, to) in [
        ("/app/public/uploads", "/files/uploads"),
        ("/app/near", "public/uploads"),
        ("/app/climb", "../../../files/a/../b"),
        ("/app/root", "/"),
        ("/app/out", "/filesystem"),
        ("/app/a", "b"),
        ("/app/b", "a"),
        ("/app/long", long.as_str()),
    ] {
        t.insert(path.into(), Kind::Symlink(to.into()), 0o120777).unwrap();
    }
    for (path, to) in [
        ("/files", Some("/files")),
        ("/app/../files/x", Some("/files/x")),
        ("/app/public/uploads", Some("/files/uploads")),
        ("/app/public/uploads/1.png", Some("/files/uploads/1.png")),
        ("/app/near/1.png", Some("/files/uploads/1.png")),
        ("/app/climb/c", Some("/files/b/c")),
        ("/app/root/files/x", Some("/files/x")),
        // Имя лишь начинается так же, нет такого, не каталог, круг ссылок.
        ("/app/out", None),
        ("/filesystem", None),
        ("/app/none/x", None),
        ("/app/file/x", None),
        ("/app/a", None),
        ("/", None),
        // Выйти из хранилища через `..` нельзя: это уже путь дерева.
        ("/files/../app/file", None),
    ] {
        assert_eq!(t.enters(path, "/files", true).as_deref(), to, "{path}");
    }
    let deep = format!("/app/long/{}", "y".repeat(30));
    assert_eq!(t.enters(&deep, "/files", true), None);
    // Сама ссылка (`unlink`, `lstat`) — узел дерева, путь сквозь неё — нет.
    assert_eq!(t.enters("/app/public/uploads", "/files", false), None);
    let inside = t.enters("/app/public/uploads/1.png", "/files", false);
    assert_eq!(inside.as_deref(), Some("/files/uploads/1.png"));
}

/// Куда программа пишет: только в свои подмены, кроме самих конфигов с консоли.
#[test]
fn only_mounts_are_writable() {
    let pair = |user: &str| (String::from(user), format!("/data/.apps/a{user}"));
    let v = wsos_tmpfs::View {
        mounts: vec![pair("/data"), pair("/etc/app.toml")],
        fixed: vec!["/etc/app.toml".into()],
        ..Default::default()
    };
    assert!(v.mounted("/data") && v.mounted("/data/x/y"));
    for path in ["/", "/database", "/etc", "/etc/app.toml", "/app"] {
        assert!(!v.mounted(path), "{path}");
    }
}

/// Перенос каталога, внутри которого лежат области программ (ядро): счёт
/// каждой следует за её файлами и возвращается вместе с ними.
#[test]
fn moving_areas_moves_their_count() {
    use wsos_tmpfs::{Kind, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 64, |_| true);
    for d in ["/data", "/data/.apps", "/data/.apps/a", "/data/.apps/b", "/data/.apps/a/d"] {
        t.insert(d.into(), Kind::Dir, 0o40755).unwrap();
    }
    t.set_area("/data/.apps/a", 64, |n| n + 8);
    t.set_area("/data/.apps/b", 64, |n| n + 8);
    for f in ["/data/.apps/a/1", "/data/.apps/a/d/2", "/data/.apps/b/1"] {
        t.insert(f.into(), Kind::File(b"x"), 0o100600).unwrap();
    }
    let used = |t: &Tree<'_, _>| ["a", "b"].map(|a| t.area_names(&format!("/data/.apps/{a}")).unwrap().0);
    let before = used(&t);
    assert_eq!(before, [3, 1]);
    t.rename("/data/.apps", "/data/old", false).unwrap();
    assert_eq!(used(&t), [0, 0]);
    assert!(t.lookup("/", "/data/old/a/d/2", true).is_ok());
    t.rename("/data/old", "/data/.apps", false).unwrap();
    assert_eq!(used(&t), before);
}

/// chmod каталога не теряет его содержимое, а файл не становится каталогом.
#[test]
fn replacing_a_directory_keeps_what_is_inside() {
    use wsos_tmpfs::{Kind, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 64, |_| true);
    t.insert("/d".into(), Kind::Dir, 0o40755).unwrap();
    t.insert("/d/f".into(), Kind::File(b"x"), 0o100644).unwrap();
    let mut dir = t.lookup("/", "/d", true).unwrap().1;
    let file = t.lookup("/", "/d/f", true).unwrap().1;
    dir.set_mode(0o40700);
    t.replace("/d", dir.clone());
    assert_eq!(t.lookup("/", "/d", true).unwrap().1.mode(), 0o40700);
    t.replace("/d", file);
    assert!(matches!(t.lookup("/", "/d", true).unwrap().1.kind, Kind::Dir));
    t.replace("/d/f", dir);
    assert!(matches!(t.lookup("/", "/d/f", true).unwrap().1.kind, Kind::File(b"x")));
}

/// Сорок коротких ссылок подряд проходят, как в Linux, а несколько ссылок с
/// путями почти в `PATH_MAX` — нет: поиск идёт под замком дерева.
#[test]
fn long_links_run_out_of_steps() {
    use wsos_tmpfs::{ELOOP, Kind, MAX_LINKS, Tree};
    let (mut t, _) = Tree::<wsos_tmpfs::check::TestFile>::from_layers(&[], 256, |_| true);
    t.insert("/end".into(), Kind::Dir, 0o40755).unwrap();
    let chain = |t: &mut Tree<wsos_tmpfs::check::TestFile>, dir: &str, links: u32| {
        for i in 0..links {
            let to = match i + 1 == links {
                true => "/end".into(),
                false => format!("{dir}/{}", i + 1),
            };
            t.insert(format!("{dir}/{i}"), Kind::Symlink(to), 0o120777).unwrap();
        }
    };
    t.insert("/s".into(), Kind::Dir, 0o40755).unwrap();
    chain(&mut t, "/s", MAX_LINKS);
    assert_eq!(t.lookup("/", "/s/0", true).unwrap().0, "/end");

    let mut deep = String::new();
    for _ in 0..15 {
        deep += "/";
        deep += &"d".repeat(250);
        t.insert(deep.clone(), Kind::Dir, 0o40755).unwrap();
    }
    chain(&mut t, &deep, 10);
    let find = |i: u32| t.lookup("/", &format!("{deep}/{i}"), true).map(|(p, _)| p);
    assert_eq!(find(7).unwrap(), "/end");
    assert_eq!(find(0), Err(-ELOOP));
}

/// Имена одного файла: один номер, одни права и общее число имён, где бы файл
/// ни назвали. Открытый файл видит и последнее удаление.
#[test]
fn names_of_one_file_share_its_number_and_mode() {
    use std::sync::Arc;
    use wsos_tmpfs::check::TestFile;
    use wsos_tmpfs::{FileData, Kind, Tree};
    let (mut t, _) = Tree::<TestFile>::from_layers(&[], 64, |_| true);
    let file = Arc::new(TestFile::new());
    let open = || file.names().unwrap();
    assert_eq!((open().mode(), open().links()), (None, 0));
    let a = t.insert("/a".into(), Kind::Mem(file.clone()), 0o100644).unwrap();
    // Права нового имени — у файла уже есть свои.
    let z = t.insert("/z".into(), Kind::Mem(file.clone()), 0o100600).unwrap();
    assert_eq!((a.ino, a.mode(), a.links()), (z.ino, 0o100644, 2));
    let mut node = t.lookup("/", "/a", true).unwrap().1;
    node.set_mode(0o100755);
    t.replace("/a", node);
    for name in ["/a", "/z"] {
        let n = t.lookup("/", name, true).unwrap().1;
        assert_eq!((n.ino, n.mode(), n.links()), (a.ino, 0o100755, 2), "{name}");
    }
    // Перенос числа имён не меняет, замена и удаление — меняют.
    t.rename("/a", "/b", false).unwrap();
    assert_eq!(open().links(), 2);
    let other = Arc::new(TestFile::new());
    t.insert("/c".into(), Kind::Mem(other.clone()), 0o100600).unwrap();
    t.rename("/c", "/b", false).unwrap();
    assert_eq!((open().links(), other.names().unwrap().links()), (1, 1));
    t.remove("/z", false).unwrap();
    assert_eq!((open().links(), open().mode()), (0, Some(0o100755)));
    // Файл выпуска, который начали писать, и каталог целиком.
    t.insert("/d".into(), Kind::Dir, 0o40755).unwrap();
    let mut copy = t.insert("/d/f".into(), Kind::File(b"x"), 0o100640).unwrap();
    copy.kind = Kind::Mem(file.clone());
    t.replace("/d/f", copy);
    assert_eq!((open().links(), open().mode()), (1, Some(0o100640)));
    t.remove_dir("/d");
    assert_eq!(open().links(), 0);
    t.assert_sums();
}

/// Каталог находится по номеру, куда бы его ни перенесли; под прежним путём
/// может быть уже другой.
#[test]
fn a_directory_is_found_by_its_number() {
    use std::sync::Arc;
    use wsos_tmpfs::check::TestFile;
    use wsos_tmpfs::{Kind, Tree, View};
    let (mut t, _) = Tree::<TestFile>::from_layers(&[], 256, |_| true);
    let dir = |t: &mut Tree<TestFile>, path: &str| t.insert(path.into(), Kind::Dir, 0o40755).unwrap().ino;
    dir(&mut t, "/data");
    t.set_shared("/data");
    for path in ["/data/.apps", "/data/.apps/b", "/data/.apps/c"] {
        dir(&mut t, path);
    }
    let binds = Arc::new(View {
        mounts: vec![("/data".into(), "/data/.apps/b".into())],
        ..View::default()
    });
    for view in [None, Some(binds)] {
        t.view_bound(0, view.clone());
        let look = |t: &Tree<TestFile>, ino, was: &str| t.seen_by(0, view.as_deref()).dir_path(ino, was);
        let (up, work) = (dir(&mut t, "/data/up"), dir(&mut t, "/data/up/work"));
        assert_eq!(look(&t, work, "/data/up/work").as_deref(), Some("/data/up/work"));
        t.rename("/data/up/work", "/data/up/done", false).unwrap();
        let new = dir(&mut t, "/data/up/work");
        // Перенос и удаление каталога видны и тому, кто пути не ищет.
        let mut moves = wsos_tmpfs::dir_moves();
        let mut moved = || wsos_tmpfs::dir_moves() > std::mem::replace(&mut moves, wsos_tmpfs::dir_moves());
        t.rename("/data/up", "/data/top", false).unwrap();
        assert!(moved());
        for (ino, was, now) in [
            (work, "/data/up/work", "/data/top/done"),
            (new, "/data/up/work", "/data/top/work"),
            (up, "/data/up", "/data/top"),
        ] {
            assert_eq!(look(&t, ino, was).as_deref(), Some(now));
        }
        t.remove("/data/top/done", true).unwrap();
        assert!(moved());
        assert_eq!(look(&t, work, "/data/up/work"), None);
        t.remove_dir("/data/top");
        assert!(moved());
        t.assert_sums();
    }
    // Чужая область не находится и по номеру.
    t.view(0);
    let theirs = dir(&mut t, "/data/.apps/c/secret");
    let mine = View { mounts: vec![("/data".into(), "/data/.apps/b".into())], foreign: vec!["/data/.apps".into()], ..View::default() };
    assert_eq!(t.seen_by(0, Some(&mine)).dir_path(theirs, "/data/secret"), None);
}

/// `..` — каталог над тем, куда привела часть пути перед ним, а не путь без
/// двух последних имён: иначе `unlink` удалял бы другой файл.
#[test]
fn two_dots_step_back_from_where_a_link_leads() {
    use wsos_tmpfs::{EEXIST, ENOENT, ENOTDIR, Kind, join};
    let (mut t, _) = wsos_tmpfs::Tree::<wsos_tmpfs::check::TestFile>::from_cpio(&[], 32, |_| true);
    let link = |to: &str| Kind::Symlink(to.into());
    for (path, kind) in [
        ("/a", Kind::Dir),
        ("/a/item", Kind::File(b"A")),
        ("/b", Kind::Dir),
        ("/b/sub", Kind::Dir),
        ("/b/item", Kind::File(b"B")),
        ("/a/go", link("../b/sub")),
        ("/a/far", link("/b/sub")),
        ("/a/chain", link("go/../item")),
        ("/a/up", link("go/..")),
        ("/a/lost", link("none/../item")),
        ("/a/new", link("go/../made")),
    ] {
        t.insert(path.into(), kind, 0o644).unwrap();
    }
    for (path, canon) in [
        ("/a/go/../item", Ok("/b/item")),
        ("/a/far/../item", Ok("/b/item")),
        ("/a/go/../../a/item", Ok("/a/item")),
        ("/a/go/../../../../a/./item", Ok("/a/item")),
        ("/a/chain", Ok("/b/item")),
        ("/a/up/item", Ok("/b/item")),
        ("/a/go/..", Ok("/b")),
        ("/b/..", Ok("/")),
        ("../item", Ok("/a/item")),
        ("../go/../item", Ok("/b/item")),
        ("/a/none/../item", Err(-ENOENT)),
        ("/a/item/../item", Err(-ENOTDIR)),
        ("/a/item/..", Err(-ENOTDIR)),
        ("/a/lost", Err(-ENOENT)),
    ] {
        let found = t.lookup("/a/sub", path, true).map(|(canon, _)| canon);
        assert_eq!(found.as_deref().map_err(|e| *e), canon, "{path}");
    }
    let parent = |path: &str| t.look().find_in(join("/", path), false, true).unwrap().2;
    let ino = |path: &str| t.lookup("/", path, true).unwrap().1.ino;
    for (path, dir) in [("/a/go/../item", "/b"), ("/a/chain", "/b"), ("/a/go/..", "/"), ("/b/sub/..", "/")] {
        assert_eq!(parent(path), ino(dir), "{path}");
    }
    assert_eq!((parent("/"), parent("/b/..")), (0, 0));
    for (path, canon) in [
        ("/a/go/../made", Ok("/b/made")),
        ("/a/new", Ok("/b/made")),
        ("/a/none/../made", Err(-ENOENT)),
        ("/a/go/..", Err(-EEXIST)),
        ("/a/none/..", Err(-ENOENT)),
    ] {
        assert_eq!(t.create_path("/", path).as_deref().map_err(|e| *e), canon, "{path}");
    }
}

/// Перенос на то же имя ничего не меняет, но занятым оно остаётся.
#[test]
fn a_name_is_taken_by_itself() {
    use wsos_tmpfs::{EEXIST, ENOENT, Kind};
    let (mut t, _) = wsos_tmpfs::Tree::<wsos_tmpfs::check::TestFile>::from_cpio(&[], 8, |_| true);
    t.insert("/a".into(), Kind::Dir, 0o755).unwrap();
    assert_eq!(t.rename("/a", "/a", false), Ok(()));
    assert_eq!(t.rename("/a", "/a", true), Err(-EEXIST));
    assert_eq!(t.rename("/b", "/b", false), Err(-ENOENT));
}
