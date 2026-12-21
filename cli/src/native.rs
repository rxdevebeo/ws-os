//! Нативные модули npm (файлы `.node`) в каталоге приложения: подходят ли
//! они базе выпуска. Модуль собран под систему, процессор и libc; если
//! `node_modules` поставлен на Windows, macOS или Linux с glibc, в базе с
//! musl он не загрузится, и узнать об этом лучше до выкатки.
//!
//! Один пакет несёт сборки под все системы сразу (`bcrypt/prebuilds/…`) или
//! отдельным пакетом на систему (`@img/sharp-linuxmusl-x64`). Поэтому
//! сборки сводятся по имени пакета без системы, и отказ — когда среди них
//! нет ни одной подходящей.

use crate::bundle::app_skipped;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Libc {
    Musl,
    Glibc,
}

impl Libc {
    fn name(self) -> &'static str {
        match self {
            Libc::Musl => "musl",
            Libc::Glibc => "glibc",
        }
    }
}

/// Под что собран файл `.node`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Build {
    /// Linux x86-64 без явной libc.
    Any,
    Musl,
    Glibc,
    LinuxOther,
    Windows,
    MacOs,
    Unknown,
}

impl Build {
    fn name(self) -> &'static str {
        match self {
            Build::Any => "linux-x64",
            Build::Musl => "linux-x64 musl",
            Build::Glibc => "linux-x64 glibc",
            Build::LinuxOther => "linux on another CPU",
            Build::Windows => "windows",
            Build::MacOs => "macos",
            Build::Unknown => "unknown",
        }
    }

    fn fits(self, libc: Libc) -> bool {
        self == Build::Any
            || self
                == match libc {
                    Libc::Musl => Build::Musl,
                    Libc::Glibc => Build::Glibc,
                }
    }
}

/// Модули, которые нужны только на одной системе: без них работают везде.
const OPTIONAL: &[&str] = &["fsevents"];

/// Системы в именах пакетов: `sharp-linux-x64`, `rollup-win32-x64-msvc`.
const SYSTEMS: &[&str] = &[
    "linux",
    "linuxmusl",
    "darwin",
    "win32",
    "windows",
    "freebsd",
    "android",
];

/// libc базы выпуска по её загрузчику; `None` — в базе нет ни одной.
pub fn base_libc(base: &Path) -> Option<Libc> {
    let archive = if base.is_file() {
        fs::read(base).unwrap_or_default()
    } else {
        Vec::new()
    };
    let names = crate::bundle::names(&archive).unwrap_or_default();
    let has = |p: &str| {
        names.contains(&p.as_bytes()) || fs::symlink_metadata(base.join(p)).is_ok()
    };
    if has("lib/ld-musl-x86_64.so.1") {
        Some(Libc::Musl)
    } else if has("lib64/ld-linux-x86-64.so.2") || has("lib/x86_64-linux-gnu/libc.so.6") {
        Some(Libc::Glibc)
    } else {
        None
    }
}

fn contains(data: &[u8], what: &[u8]) -> bool {
    data.windows(what.len()).any(|w| w == what)
}

fn build_of(data: &[u8]) -> Build {
    if data.starts_with(b"\x7fELF") {
        if data.get(4) != Some(&2) || data.get(18..20) != Some(&[62, 0]) {
            Build::LinuxOther
        } else if contains(data, b"libc.musl-x86_64.so.1\0") {
            Build::Musl
        } else if [&b"libc.so.6\0"[..], b"libm.so.6\0", b"ld-linux-x86-64.so.2\0"]
            .iter()
            .any(|n| contains(data, n))
        {
            Build::Glibc
        } else {
            Build::Any
        }
    } else if data.starts_with(b"MZ") {
        Build::Windows
    } else if [
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xca, 0xfe, 0xba, 0xbf],
    ]
    .iter()
    .any(|m| data.starts_with(m))
    {
        Build::MacOs
    } else {
        Build::Unknown
    }
}

/// Имя пакета без системы: `@img/sharp-linux-x64` — `@img/sharp`,
/// `@libsql/linux-x64-musl` — `@libsql`. Файл вне `node_modules` — сам по
/// себе, по своему каталогу.
fn package(path: &[String]) -> String {
    let Some(at) = path.iter().rposition(|p| p == "node_modules") else {
        return format!("./{}", path.join("/"));
    };
    let mut parts = path[at + 1..].iter();
    let first = parts.next().map_or("", String::as_str);
    let (scope, name) = match first.starts_with('@') {
        true => (Some(first), parts.next().map_or("", String::as_str)),
        false => (None, first),
    };
    let words: Vec<&str> = name.split('-').collect();
    let keep = words
        .iter()
        .position(|w| SYSTEMS.contains(w))
        .unwrap_or(words.len());
    let name = words[..keep].join("-");
    match scope {
        Some(scope) if name.is_empty() => scope.into(),
        Some(scope) => format!("{scope}/{name}"),
        None => name,
    }
}

fn walk(
    dir: &Path,
    path: &mut Vec<String>,
    found: &mut BTreeMap<String, Vec<Build>>,
) -> Result<(), String> {
    let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    for item in fs::read_dir(dir).map_err(|e| err(dir, e))? {
        let item = item.map_err(|e| err(dir, e))?;
        let name = item.file_name().to_string_lossy().into_owned();
        if app_skipped(name.as_bytes()) {
            continue;
        }
        // Ссылки не обходятся: у pnpm сами файлы лежат в node_modules/.pnpm.
        let kind = item.file_type().map_err(|e| err(&item.path(), e))?;
        if kind.is_dir() {
            path.push(name);
            walk(&item.path(), path, found)?;
            path.pop();
        } else if kind.is_file() && name.ends_with(".node") {
            let data = fs::read(item.path()).map_err(|e| err(&item.path(), e))?;
            found.entry(package(path)).or_default().push(build_of(&data));
        }
    }
    Ok(())
}

/// Ошибка со списком модулей `app`, у которых нет сборки под базу `base`.
pub fn check(app: &Path, base: &Path) -> Result<(), String> {
    let Some(libc) = base_libc(base) else {
        return Ok(());
    };
    let mut found = BTreeMap::new();
    walk(app, &mut Vec::new(), &mut found)?;
    let bad: Vec<String> = found
        .into_iter()
        .filter(|(name, builds)| {
            !OPTIONAL.contains(&name.as_str()) && !builds.iter().any(|b| b.fits(libc))
        })
        .map(|(name, mut builds)| {
            builds.sort();
            builds.dedup();
            let have: Vec<&str> = builds.into_iter().map(Build::name).collect();
            format!("  {name} (only {})", have.join(", "))
        })
        .collect();
    if bad.is_empty() {
        return Ok(());
    }
    let libc = libc.name();
    Err(format!(
        "native npm modules without a build for this base (linux-x64, {libc}):\n{}\n\
         remove node_modules and install for the server:\n  \
         bun install --production --os=linux --cpu=x64 --libc={libc}\n  \
         npm ci --omit=dev --os=linux --cpu=x64 --libc={libc}",
        bad.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(machine: u8, needed: &str) -> Vec<u8> {
        let mut d = b"\x7fELF\x02\x01".to_vec();
        d.resize(64, 0);
        d[18] = machine;
        d.extend_from_slice(needed.as_bytes());
        d.push(0);
        d
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("wsos-native-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("musl/lib")).unwrap();
        fs::write(d.join("musl/lib/ld-musl-x86_64.so.1"), "").unwrap();
        fs::create_dir_all(d.join("glibc/lib64")).unwrap();
        fs::write(d.join("glibc/lib64/ld-linux-x86-64.so.2"), "").unwrap();
        fs::create_dir_all(d.join("empty")).unwrap();
        d
    }

    fn put(app: &Path, path: &str, data: &[u8]) {
        let p = app.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    #[test]
    fn packages_without_system() {
        let name = |p: &str| package(&p.split('/').map(String::from).collect::<Vec<_>>());
        assert_eq!(name("node_modules/@img/sharp-linuxmusl-x64/lib"), "@img/sharp");
        assert_eq!(name("node_modules/lightningcss-win32-x64-msvc"), "lightningcss");
        assert_eq!(name("node_modules/@libsql/linux-x64-gnu"), "@libsql");
        assert_eq!(name("node_modules/better-sqlite3/prebuilds"), "better-sqlite3");
        assert_eq!(
            name("node_modules/.pnpm/a@1/node_modules/@node-rs/argon2-darwin-arm64"),
            "@node-rs/argon2"
        );
        assert_eq!(name("addon/build"), "./addon/build");
    }

    #[test]
    fn modules_must_fit_the_base() {
        let d = scratch("fit");
        let app = d.join("app");
        let (musl, glibc) = (elf(62, "libc.musl-x86_64.so.1"), elf(62, "libc.so.6"));
        // Все сборки в одном пакете; сборка без libc; модуль только для macOS.
        put(&app, "node_modules/bcrypt/prebuilds/linux-x64/a.glibc.node", &glibc);
        put(&app, "node_modules/bcrypt/prebuilds/linux-x64/a.musl.node", &musl);
        put(&app, "node_modules/static/a.node", &elf(62, "x"));
        put(&app, "node_modules/fsevents/fsevents.node", &[0xca, 0xfe, 0xba, 0xbe]);
        assert_eq!(check(&app, &d.join("musl")), Ok(()));
        assert_eq!(check(&app, &d.join("glibc")), Ok(()));

        put(&app, "node_modules/@img/sharp-linux-x64/lib/s.node", &glibc);
        put(&app, "node_modules/@img/sharp-win32-x64/lib/s.node", b"MZ");
        put(&app, "node_modules/canvas/build/Release/canvas.node", &elf(183, "libc.so.6"));
        assert!(check(&app, &d.join("glibc")).unwrap_err().contains("canvas"));
        let e = check(&app, &d.join("musl")).unwrap_err();
        assert!(e.contains("  @img/sharp (only linux-x64 glibc, windows)\n"), "{e}");
        assert!(e.contains("  canvas (only linux on another CPU)\n"), "{e}");
        assert!(e.contains("--libc=musl") && !e.contains("bcrypt"), "{e}");
        assert_eq!(check(&app, &d.join("empty")), Ok(()));

        // Рядом появилась подходящая сборка.
        put(&app, "node_modules/@img/sharp-linuxmusl-x64/lib/s.node", &musl);
        fs::remove_dir_all(app.join("node_modules/canvas")).unwrap();
        assert_eq!(check(&app, &d.join("musl")), Ok(()));
        let _ = fs::remove_dir_all(&d);
    }
}
