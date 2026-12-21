//! OPcache в образе: включён, но ничего не кэширует.
//!
//! Время файлов образа — 0 (сборка воспроизводима), а файл без времени
//! OPcache молча пропускает, если время ему нужно: при включённых
//! `validate_timestamps`, `file_update_protection` (оба включены по
//! умолчанию) или `max_file_size`. `opcache_get_status()` при этом отвечает
//! «включён», а каждая страница разбирает весь код заново. Настройки лежат
//! в файлах образа, поэтому проверка — там, где сходятся манифест и файлы:
//! `wsos bundle`, `deploy`, `dev` и `tools/build.sh`.

use crate::Manifest;
use alloc::string::String;
use alloc::vec::Vec;

/// Настройки, при которых OPcache нужно время файла: имя, по умолчанию.
const NEEDS_TIME: [(&str, &str); 3] = [
    ("opcache.validate_timestamps", "1"),
    ("opcache.file_update_protection", "2"),
    ("opcache.max_file_size", "0"),
];

/// Нужен ли проверке файл образа `path` (без `/` в начале).
pub fn is_config(path: &str) -> bool {
    kind(path).is_some()
}

/// Чьи это настройки: `php` (с номером версии из имени каталога) или
/// `frankenphp`.
fn kind(path: &str) -> Option<Kind> {
    let rest = path.strip_prefix("etc/")?;
    let (dir, file) = rest.split_once('/')?;
    if dir == "frankenphp" {
        let scan = file.strip_prefix("php.d/").is_some_and(is_ini);
        return (file == "php.ini" || file == "Caddyfile" || scan).then_some(Kind::Franken);
    }
    let version = dir.strip_prefix("php")?;
    let scan = file.strip_prefix("conf.d/").is_some_and(is_ini);
    (file == "php.ini" || scan).then(|| Kind::Php(version.parse().unwrap_or(0)))
}

fn is_ini(name: &str) -> bool {
    !name.contains('/') && name.ends_with(".ini")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Php(u32),
    Franken,
}

/// Программы с портом, у которых OPcache включён, но файлы образа не
/// кэширует: имя и настройки, которые надо выключить. `files` — файлы
/// [`is_config`] образа (путь без `/`, текст); одинаковый путь — действует
/// последний (слой приложения поверх базы). Каталоги настроек, заданные
/// окружением (`PHPRC`, `PHP_INI_SCAN_DIR`) и ключом `-c`, не разбираются.
pub fn idle_opcache<'m>(
    m: &'m Manifest,
    files: &[(String, String)],
) -> Vec<(&'m str, Vec<&'static str>)> {
    let mut out = Vec::new();
    for p in m.programs.iter().filter(|p| p.port.is_some()) {
        let franken = match p.process.profile.name {
            "php" => false,
            "frankenphp" => true,
            _ => continue,
        };
        let mut own: Vec<(Kind, usize)> = Vec::new();
        for (i, (path, _)) in files.iter().enumerate() {
            let Some(kind) = kind(path) else { continue };
            let last = !files[i + 1..].iter().any(|(later, _)| later == path);
            if last && (kind == Kind::Franken) == franken {
                own.push((kind, i));
            }
        }
        // Порядок PHP: php.ini, каталог настроек по именам, Caddyfile.
        own.sort_by_key(|&(_, i)| {
            let path = files[i].0.as_str();
            let rank = if path.ends_with("/php.ini") {
                0
            } else if path.ends_with("/Caddyfile") {
                2
            } else {
                1
            };
            (rank, path)
        });
        // Встроен во FrankenPHP и в PHP с 8.5, иначе — расширение.
        let mut loaded = franken
            || own
                .iter()
                .any(|(k, _)| matches!(k, Kind::Php(v) if *v >= 85));
        let mut set: Vec<(&str, &str)> = Vec::new();
        for &(_, i) in &own {
            let (path, text) = &files[i];
            for line in text.lines() {
                let pair = if path.ends_with("/Caddyfile") {
                    caddy_setting(line)
                } else {
                    ini_setting(line)
                };
                set.extend(pair);
            }
        }
        // Ключи -d в команде — поверх файлов.
        let mut args = p.process.command.iter().skip(1).map(String::as_str);
        while let Some(a) = args.next() {
            let pair = match a.strip_prefix("-d") {
                Some("") => args.next(),
                other => other,
            };
            set.extend(pair.and_then(ini_setting));
        }
        loaded |= set
            .iter()
            .any(|(k, v)| *k == "zend_extension" && v.contains("opcache"));
        let on = |key: &str, default: &str| {
            let v = set
                .iter()
                .rev()
                .find(|(k, _)| *k == key)
                .map_or(default, |(_, v)| *v);
            is_on(v)
        };
        if !loaded || !on("opcache.enable", "1") {
            continue;
        }
        let bad: Vec<&'static str> = NEEDS_TIME
            .iter()
            .filter(|(key, default)| on(key, default))
            .map(|(key, _)| *key)
            .collect();
        if !bad.is_empty() {
            out.push((p.process.name.as_str(), bad));
        }
    }
    out
}

/// Строка предупреждения для [`idle_opcache`].
pub fn warning(name: &str, settings: &[&str]) -> String {
    alloc::format!(
        "WARNING: {name}: OPcache is on but caches nothing: files of the image have time 0; set {} = 0 in php.ini",
        settings.join(" = 0 and ")
    )
}

/// Включено ли значение, как его читает PHP.
fn is_on(v: &str) -> bool {
    !["", "0", "off", "no", "false", "none"]
        .iter()
        .any(|off| v.eq_ignore_ascii_case(off))
}

/// `ключ = значение` из `php.ini`; комментарии и разделы — `None`.
fn ini_setting(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with([';', '[', '#']) {
        return None;
    }
    let (key, value) = line.split_once('=')?;
    let value = value.split(';').next().unwrap_or("");
    Some((key.trim(), value.trim().trim_matches(['"', '\''])))
}

/// `php_ini ключ значение` из `Caddyfile`, одной строкой или в блоке.
fn caddy_setting(line: &str) -> Option<(&str, &str)> {
    let mut words = line.split_whitespace();
    let mut key = words.next()?;
    if key == "php_ini" {
        key = words.next()?;
    }
    let value = words.next()?;
    key.starts_with("opcache.")
        .then(|| (key, value.trim_matches(['"', '\''])))
}
