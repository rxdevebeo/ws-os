//! `wsos bundle` пишет побайтно то же, что `tools/bundle.py`: база, собранная
//! скриптом образа и командой, должна иметь один SHA-256, иначе выкатка
//! заливала бы её каждый раз. Без python3 тест пропускается.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn tree(root: &Path) {
    for d in ["a/b", "z", "Ä", "deep/x/y/z"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(root.join("f"), "hi\n").unwrap();
    fs::write(root.join("a/run"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(root.join("a/run"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(root.join("a/b/empty"), "").unwrap();
    fs::write(root.join("a/b/prog"), "\x7fELF".repeat(3000)).unwrap();
    fs::write(root.join("a/b/so"), "\x7fELF").unwrap();
    fs::write(
        root.join("z/blob"),
        (0..9999u32).map(|i| (i * 7) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    fs::write(root.join("Ä/ü"), "u").unwrap();
    fs::write(root.join("deep/x/y/z/last"), "1").unwrap();
    symlink("a", root.join("dlink")).unwrap();
    symlink("nowhere", root.join("broken")).unwrap();
    symlink("f", root.join("B-link")).unwrap();
}

#[test]
fn same_bytes_as_bundle_py() {
    if Command::new("python3").arg("-V").output().is_err() {
        eprintln!("no python3: comparison with bundle.py skipped");
        return;
    }
    let d = std::env::temp_dir().join(format!("wsos-cli-bundle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    tree(&d.join("root"));
    fs::create_dir_all(d.join("sec/ssh")).unwrap();
    fs::write(d.join("sec/ssh/host_ed25519"), "00").unwrap();
    for (dir, file) in [
        ("vault", "key"),
        ("program/app", "token"),
        ("release", "kernel"),
    ] {
        fs::create_dir_all(d.join("sec").join(dir)).unwrap();
        fs::write(d.join("sec").join(dir).join(file), "private-value").unwrap();
    }
    // Ссылка среди секретов (как live/ у certbot) — содержимым файла.
    fs::write(d.join("key.pem"), "secret key").unwrap();
    symlink("../key.pem", d.join("sec/key.pem")).unwrap();
    fs::write(d.join("m.toml"), "volume = true\n").unwrap();
    fs::write(d.join("site.img"), vec![0xeb; 5000]).unwrap();
    let s = |p: &str| d.join(p).to_str().unwrap().to_string();
    let cases: [Vec<String>; 4] = [
        vec![
            "--site".into(),
            s("site.img"),
            "--rootfs".into(),
            s("root"),
            "--manifest".into(),
            s("m.toml"),
            "--secrets".into(),
            s("sec"),
            "--base".into(),
            s("root"),
        ],
        vec![
            "--rootfs".into(),
            s("sec"),
            "--base".into(),
            s("root"),
            "--append-base".into(),
        ],
        vec!["--manifest".into(), s("m.toml")],
        vec!["--sealed".into(), "--secrets".into(), s("sec")],
    ];
    for (i, args) in cases.iter().enumerate() {
        let (py, rs) = (s(&format!("py{i}.img")), s(&format!("rs{i}.img")));
        // Один раз — воспроизводимая сборка.
        let epoch = if i == 1 { "1000000000" } else { "" };
        let ok = Command::new("python3")
            .env("SOURCE_DATE_EPOCH", epoch)
            .args(["-I", repo().join("tools/bundle.py").to_str().unwrap(), &py])
            .args(args)
            .status()
            .unwrap();
        assert!(ok.success());
        let ok = Command::new(env!("CARGO_BIN_EXE_wsos"))
            .env("SOURCE_DATE_EPOCH", epoch)
            .arg("bundle")
            .arg(&rs)
            .args(args)
            .status()
            .unwrap();
        assert!(ok.success());
        let image = fs::read(&rs).unwrap();
        let has = |time: &[u8]| image.windows(time.len()).any(|w| w == time);
        assert_eq!(has(b"3b9aca00"), i == 1, "case {i}: SOURCE_DATE_EPOCH");
        // Время файлов базы — отдельным разделом.
        assert_eq!(has(b"base-times"), i < 2, "case {i}");
        assert!(i != 1 || has(&1_000_000_000u32.to_le_bytes().repeat(5)), "base times");
        assert!(
            fs::read(&py).unwrap() == fs::read(&rs).unwrap(),
            "case {i}: container differs"
        );
        let (pb, rb) = (format!("{py}.base"), format!("{rs}.base"));
        assert_eq!(Path::new(&pb).exists(), Path::new(&rb).exists());
        if Path::new(&pb).exists() {
            assert!(
                fs::read(&pb).unwrap() == fs::read(&rb).unwrap(),
                "case {i}: base differs"
            );
        }
    }
    // --sealed: закрытых секретов в контейнере нет ни именем, ни значением.
    let sealed = String::from_utf8_lossy(&fs::read(d.join("rs3.img")).unwrap()).into_owned();
    assert!(sealed.contains("release/kernel") && sealed.contains("key.pem"));
    for absent in ["vault", "program", "host_ed25519"] {
        assert!(
            !sealed.contains(absent),
            "{absent} is in a sealed container"
        );
    }
    let _ = fs::remove_dir_all(&d);
}

/// `--base ФАЙЛ.base` — тот же выпуск, что из каталога, но без времени файлов
/// базы; оборванный или чужой файл — отказ.
#[test]
fn ready_base_archive_gives_the_same_release() {
    let d = std::env::temp_dir().join(format!("wsos-cli-base-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    tree(&d.join("root"));
    let bundle = |out: &str, base: &str| {
        Command::new(env!("CARGO_BIN_EXE_wsos"))
            .env("SOURCE_DATE_EPOCH", "0")
            .arg("bundle")
            .arg(d.join(out))
            .arg("--base")
            .arg(d.join(base))
            .output()
            .unwrap()
    };
    assert!(bundle("one", "root").status.success());
    let r = bundle("two", "one.base");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(fs::read(d.join("one")).unwrap(), fs::read(d.join("two")).unwrap());
    let base = fs::read(d.join("one.base")).unwrap();
    assert_eq!(base, fs::read(d.join("two.base")).unwrap());
    for cut in [0, 5, 109, 4096, base.len() / 2, base.len() - 1] {
        fs::write(d.join("bad"), &base[..cut]).unwrap();
        assert!(!bundle("three", "bad").status.success(), "{cut}");
    }
    let mut long = base;
    long.extend_from_slice(b"more");
    fs::write(d.join("bad"), long).unwrap();
    assert!(!bundle("three", "bad").status.success());
    assert!(!bundle("three", "missing").status.success());
    let _ = fs::remove_dir_all(&d);
}
