//! Состав приложения для раздела `components` выпуска
//! (`manifest/src/components.rs`): что на самом деле лежит в слое приложения.
//! Установленные пакеты важнее lock-файла: он бывает новее каталога рядом и
//! называет пакеты разработчика, которых в выпуске нет.

use crate::bundle::{self, Entry};
use crate::json::Value;
use std::collections::BTreeSet;

/// Экосистема OSV, имя, версия.
pub type Found = (String, String, String);

fn item(eco: &str, name: &str, version: &str) -> Found {
    (eco.into(), name.into(), version.into())
}

/// Строки раздела о слое приложения `layer` (архив cpio).
pub fn app(layer: &[u8]) -> Result<Vec<String>, String> {
    let entries = bundle::entries(layer)?;
    let mut found = BTreeSet::new();
    let mut unknown = BTreeSet::new();
    let mut lines = Vec::new();
    scan(&entries, &mut found, &mut unknown);
    for (eco, name, version) in &found {
        lines.push(line(eco, name, version));
    }
    for name in &unknown {
        lines.push(line("?", name, "-"));
    }
    Ok(lines)
}

/// Имена и версии пишет чужой пакет: пробел или управляющий знак сломал бы
/// строку, а строка — терминал.
fn line(eco: &str, name: &str, version: &str) -> String {
    let clean = |s: &str| -> String {
        let s: String = s
            .chars()
            .take(200)
            .map(|c| if c.is_whitespace() || c.is_control() { '_' } else { c })
            .collect();
        if s.is_empty() { "-".into() } else { s }
    };
    format!("app {} {} {}", clean(eco), clean(name), clean(version))
}

fn scan(entries: &[Entry<'_>], found: &mut BTreeSet<Found>, unknown: &mut BTreeSet<String>) {
    let mut wants_npm = Vec::new();
    // Каталоги с пакетами Python: библиотеки рядом — их часть.
    let mut python = BTreeSet::new();
    let mut programs = Vec::new();
    let names: BTreeSet<&[u8]> = entries.iter().map(|(n, _)| *n).collect();
    let installed = |dir: &str, inside: &str| {
        let prefix = format!("{dir}{inside}/");
        names
            .range(prefix.as_bytes()..)
            .next()
            .is_some_and(|n| n.starts_with(prefix.as_bytes()))
    };
    for (name, data) in entries {
        let Ok(path) = std::str::from_utf8(name) else { continue };
        let (dir, file) = path.rfind('/').map_or(("", path), |i| path.split_at(i + 1));
        let text = || String::from_utf8_lossy(data);
        let own = !path.contains("/node_modules/") && !path.contains("/vendor/");
        match file {
            "package.json" if npm_package(dir).is_some() => match Value::parse(&text()) {
                Ok(v) if v.get("version").str().is_some() => {
                    // Имя — из файла: каталог бывает псевдонимом.
                    let name = v.get("name").str().or(npm_package(dir)).unwrap_or_default();
                    found.insert(item("npm", name, v.get("version").str().unwrap_or_default()));
                }
                _ => {
                    unknown.insert(path.into());
                }
            },
            "package.json" if own => {
                let v = Value::parse(&text()).unwrap_or(Value::Null);
                if matches!(v.get("dependencies"), Value::Obj(m) if !m.is_empty())
                    && !installed(dir, "node_modules")
                {
                    wants_npm.push(dir);
                }
            }
            "installed.json" if dir.ends_with("vendor/composer/") => {
                if !composer(&text(), found) {
                    unknown.insert(path.into());
                }
            }
            "composer.lock" if own && !installed(dir, "vendor/composer") => {
                if !composer(&text(), found) {
                    unknown.insert(path.into());
                }
            }
            "METADATA" if dir.ends_with(".dist-info/") => {
                let text = text();
                let head = text.split("\n\n").next().unwrap_or_default();
                let field = |k: &str| head.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
                if let (Some(n), Some(v)) = (field("Name:"), field("Version:")) {
                    found.insert(item("PyPI", n, v));
                } else {
                    unknown.insert(path.into());
                }
                let dir = dir.trim_end_matches('/');
                python.insert(dir.rfind('/').map_or("", |i| &dir[..=i]));
            }
            "Gemfile.lock" if own => gems(&text(), found),
            "version.php" if dir.ends_with("wp-includes/") => {
                php_version(path, &text(), "$wp_version = '", ("Bitnami", "wordpress"), found, unknown);
            }
            "Drupal.php" if dir.ends_with("core/lib/") => {
                php_version(path, &text(), "const VERSION = '", ("Packagist", "drupal/core"), found, unknown);
            }
            "version" if names.contains(format!("{dir}app/Entities/Models/Bookshelf.php").as_bytes()) => {
                found.insert(item("Packagist", "ssddanbrown/bookstack", text().trim().trim_start_matches('v')));
            }
            _ => {}
        }
        if let Some(plugin) = wordpress_addon(path) {
            // OSV расширений WordPress не знает: слепое пятно — вслух.
            unknown.insert(plugin);
        }
        if data.starts_with(b"\x7fELF") {
            programs.push((path, *data));
        }
    }
    for dir in wants_npm {
        // Пакеты собраны в один файл: их называет только lock-файл.
        let lock = |file: &str| {
            let path = format!("{dir}{file}");
            let data = entries.iter().find(|(n, _)| *n == path.as_bytes())?.1;
            Some(String::from_utf8_lossy(data).into_owned())
        };
        let known = match (lock("package-lock.json"), lock("bun.lock")) {
            (Some(text), _) => package_lock(&text, found),
            (_, Some(text)) => bun_lock(&text, found),
            _ => false,
        };
        if !known {
            unknown.insert(format!("{dir}package.json:dependencies"));
        }
    }
    for (path, data) in programs {
        let modules = go_modules(data);
        if !modules.is_empty() {
            found.extend(modules);
        } else if !path.contains("/node_modules/")
            && !path.contains("/vendor/bundle/")
            && !python.iter().any(|d| path.starts_with(d))
        {
            unknown.insert(path.into());
        }
    }
}

/// Имя пакета, если `dir` — его каталог в node_modules.
fn npm_package(dir: &str) -> Option<&str> {
    let (before, name) = dir.trim_end_matches('/').rsplit_once("node_modules/")?;
    let depth = if name.starts_with('@') { 1 } else { 0 };
    ((before.is_empty() || before.ends_with('/')) && !name.is_empty() && name.matches('/').count() == depth)
        .then_some(name)
}

/// `composer.lock` или `installed.json`.
fn composer(text: &str, found: &mut BTreeSet<Found>) -> bool {
    let Ok(v) = Value::parse(text) else { return false };
    let list = if v.items().is_empty() { v.get("packages") } else { &v };
    if !matches!(list, Value::Arr(_)) {
        return false;
    }
    for p in list.items() {
        let (Some(name), Some(version)) = (p.get("name").str(), p.get("version").str()) else {
            return false;
        };
        found.insert(item("Packagist", name, version.trim_start_matches('v')));
    }
    true
}

/// `package-lock.json` версий 2 и 3; пакеты разработчика в сборку не идут.
fn package_lock(text: &str, found: &mut BTreeSet<Found>) -> bool {
    let Ok(v) = Value::parse(text) else { return false };
    let Value::Obj(packages) = v.get("packages") else { return false };
    for (path, p) in packages {
        let dir = format!("{path}/");
        let Some(name) = npm_package(&dir) else { continue };
        if p.get("dev").is_true() || p.get("link").is_true() {
            continue;
        }
        let Some(version) = p.get("version").str() else { return false };
        found.insert(item("npm", p.get("name").str().unwrap_or(name), version));
    }
    true
}

/// `bun.lock` — JSON с лишними запятыми: `"имя": ["имя@версия", …],`.
fn bun_lock(text: &str, found: &mut BTreeSet<Found>) -> bool {
    let Some((_, packages)) = text.split_once("\"packages\": {") else { return false };
    let before = found.len();
    for l in packages.lines() {
        let Some((_, rest)) = l.split_once("\": [\"") else { continue };
        let Some((name, version)) = rest.split('"').next().and_then(|s| s.rsplit_once('@')) else {
            return false;
        };
        // Пакет из каталога проекта: `имя@workspace:…`.
        if !name.is_empty() && !version.contains(':') {
            found.insert(item("npm", name, version));
        }
    }
    found.len() > before
}

fn gems(text: &str, found: &mut BTreeSet<Found>) {
    for l in text.lines() {
        // Ровно четыре пробела — сам пакет, шесть — его зависимость.
        let Some(l) = l.strip_prefix("    ").filter(|l| !l.starts_with(' ')) else { continue };
        if let Some((name, version)) = l.strip_suffix(')').and_then(|l| l.split_once(" (")) {
            // После дефиса — платформа.
            let version = version.split('-').next().unwrap_or(version);
            if version.starts_with(|c: char| c.is_ascii_digit()) {
                found.insert(item("RubyGems", name, version));
            }
        }
    }
}

fn php_version(
    path: &str,
    text: &str,
    mark: &str,
    (eco, name): (&str, &str),
    found: &mut BTreeSet<Found>,
    unknown: &mut BTreeSet<String>,
) {
    match text.split_once(mark).and_then(|(_, r)| r.split_once('\'')) {
        Some((version, _)) => {
            found.insert(item(eco, name, version));
        }
        None => {
            unknown.insert(path.into());
        }
    }
}

/// Плагин или тема WordPress, которой принадлежит файл.
fn wordpress_addon(path: &str) -> Option<String> {
    ["plugins", "themes"].iter().find_map(|kind| {
        let mark = format!("wp-content/{kind}/");
        let (before, rest) = path.split_once(&mark)?;
        let (name, _) = rest.split_once('/')?;
        Some(format!("{before}{mark}{name}"))
    })
}

/// Go и модули программы: раздел buildinfo (Go 1.18 и новее). То же —
/// `go_modules` в `tools/components.py`.
fn go_modules(data: &[u8]) -> Vec<Found> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    fn text(data: &[u8], at: &mut usize) -> Option<Vec<u8>> {
        let (mut size, mut shift) = (0usize, 0);
        loop {
            let b = *data.get(*at)?;
            *at += 1;
            size |= usize::from(b & 127).checked_shl(shift)?;
            shift += 7;
            if b < 128 {
                break;
            }
        }
        let out = data.get(*at..at.checked_add(size)?)?;
        *at += size;
        Some(out.to_vec())
    }
    let read = || {
        let start = data.windows(MAGIC.len()).position(|w| w == MAGIC)?;
        (data.get(start + 15)? & 2 != 0).then_some(())?;
        let mut at = start + 32;
        Some((text(data, &mut at)?, text(data, &mut at)?))
    };
    let Some((go, modules)) = read() else { return Vec::new() };
    let mut out: Vec<Found> = Vec::new();
    let go = String::from_utf8_lossy(&go).into_owned();
    if let Some(version) = go.strip_prefix("go") {
        // Дальше — свойства сборки: `go1.24.1 X:nocoverageredesign`.
        out.push(item("Go", "stdlib", version.split(' ').next().unwrap_or(version)));
    }
    // Вокруг списка — по 16 байт меток.
    let modules = modules.get(16..modules.len().saturating_sub(16)).unwrap_or_default();
    let mut last = false;
    for l in String::from_utf8_lossy(modules).lines() {
        let f: Vec<&str> = l.split('\t').collect();
        match f[..] {
            ["mod" | "dep", name, version, ..] => {
                last = version != "(devel)";
                if last {
                    out.push(item("Go", name, version.trim_start_matches('v')));
                }
            }
            ["=>", name, version, ..] if last && version != "(devel)" => {
                out.pop();
                out.push(item("Go", name, version.trim_start_matches('v')));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(files: &[(&str, &str)]) -> Vec<String> {
        let entries: Vec<Entry<'_>> = files.iter().map(|(n, d)| (n.as_bytes(), d.as_bytes())).collect();
        let (mut found, mut unknown) = (BTreeSet::new(), BTreeSet::new());
        scan(&entries, &mut found, &mut unknown);
        found
            .iter()
            .map(|(e, n, v)| line(e, n, v))
            .chain(unknown.iter().map(|u| line("?", u, "-")))
            .collect()
    }

    #[test]
    fn installed_npm_packages_win_over_the_lock_file() {
        let got = lines(&[
            ("app/package.json", r#"{"dependencies":{"hono":"^4"}}"#),
            ("app/package-lock.json", r#"{"packages":{"node_modules/hono":{"version":"9.9.9"}}}"#),
            ("app/node_modules/hono/package.json", r#"{"name":"hono","version":"4.6.1"}"#),
            ("app/node_modules/hono/dist/cjs/package.json", r#"{"type":"commonjs"}"#),
            ("app/node_modules/@a/b/package.json", r#"{"name":"@a/b","version":"1.0.0"}"#),
            ("app/node_modules/@a/b/node_modules/c/package.json", r#"{"version":"2.0.0"}"#),
            ("app/node_modules/broken/package.json", "{"),
            ("app/node_modules/@a/b/x.node", "\x7fELF"),
        ]);
        assert_eq!(
            got,
            [
                "app npm @a/b 1.0.0",
                "app npm c 2.0.0",
                "app npm hono 4.6.1",
                "app ? app/node_modules/broken/package.json -",
            ]
        );
    }

    #[test]
    fn a_bundled_app_is_read_from_its_lock_file() {
        let package = ("app/package.json", r#"{"dependencies":{"hono":"^4"}}"#);
        let npm = r#"{"packages":{"":{"name":"x"},"node_modules/hono":{"version":"4.6.1"},
            "node_modules/tsc":{"version":"5.0.0","dev":true},"packages/own":{"version":"1.0.0"}}}"#;
        assert_eq!(lines(&[package, ("app/package-lock.json", npm)]), ["app npm hono 4.6.1"]);
        let bun = "{\n \"packages\": {\n  \"hono\": [\"hono@4.6.1\", \"\", {}, \"sha\"],\n\n  \
            \"@a/b\": [\"@a/b@1.0.0\", \"\", {}, \"sha\"],\n  \"own\": [\"own@workspace:packages/own\"],\n }\n}\n";
        assert_eq!(lines(&[package, ("app/bun.lock", bun)]), ["app npm @a/b 1.0.0", "app npm hono 4.6.1"]);
        assert_eq!(lines(&[package]), ["app ? app/package.json:dependencies -"]);
        assert!(lines(&[("app/package.json", r#"{"name":"x"}"#)]).is_empty());
    }

    #[test]
    fn php_python_ruby_and_unknown_programs() {
        let got = lines(&[
            ("app/vendor/composer/installed.json", r#"{"packages":[{"name":"a/b","version":"v1.2.0"}]}"#),
            ("app/composer.lock", r#"{"packages":[{"name":"a/b","version":"v9.0.0"}]}"#),
            ("app/wp/wp-includes/version.php", "<?php\n$wp_version = '6.4.0';"),
            ("app/wp/wp-content/plugins/shop/shop.php", "<?php"),
            ("app/lib/django-4.2.0.dist-info/METADATA", "Name: Django\nVersion: 4.2.0\n\nVersion: no"),
            ("app/lib/x/y.so", "\x7fELF"),
            ("app/Gemfile.lock", "GEM\n  specs:\n    nokogiri (1.18.0-x86_64-linux-musl)\n      racc (~> 1.4)\n\nDEPENDENCIES\n  rails (= 7)\n"),
            ("app/tool", "\x7fELF"),
        ]);
        assert_eq!(
            got,
            [
                "app Bitnami wordpress 6.4.0",
                "app Packagist a/b 1.2.0",
                "app PyPI Django 4.2.0",
                "app RubyGems nokogiri 1.18.0",
                "app ? app/tool -",
                "app ? app/wp/wp-content/plugins/shop -",
            ]
        );
    }

    #[test]
    fn go_programs_name_their_modules() {
        let list = "path\tx\nmod\tx\t(devel)\ndep\tb.org/y\tv1.2.3\th1:=\ndep\tc.org/z\tv1.0.0\n=>\td.org/z\tv1.1.0\th1:=\n";
        let list = format!("{0}{list}{0}", "0".repeat(16));
        let mut data = b"\x7fELF\xff Go buildinf:\x08\x02".to_vec();
        data.resize(4 + 32, 0);
        data.push(8);
        data.extend(b"go1.24.1");
        data.extend([(list.len() & 127) as u8 | 128, (list.len() >> 7) as u8]);
        data.extend(list.as_bytes());
        let want = [("stdlib", "1.24.1"), ("b.org/y", "1.2.3"), ("d.org/z", "1.1.0")];
        assert_eq!(go_modules(&data), want.map(|(n, v)| item("Go", n, v)));
        // Оборванный список — не паника.
        for cut in 0..data.len() {
            go_modules(&data[..cut]);
        }
    }

    #[test]
    fn foreign_names_do_not_break_the_line() {
        assert_eq!(line("npm", "a b\n\u{1b}[2J", ""), "app npm a_b__[2J -");
    }
}
