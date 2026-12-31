//! Файлы программ WS-OS, которым доверено больше, чем приложению. От `wsos-out`
//! зависит, что программам можно снаружи: сам файл, его правила (`out.toml`) и
//! корни доверия. `wsos-tls` держит ключи сертификатов, `wsos-acme` — ключ
//! учётной записи у удостоверяющего центра.
//! Выпуск называет их суммы в разделе [`SECTION`]: `release set` сверяет их с
//! работающими и не даёт ключу только для кода (`release/code.pub`) менять
//! правила, а ядро перед запуском сверяет раздел с самими файлами. Формат — как
//! у [`crate::configs::section`].

use crate::configs::{GONE, Sha};
use crate::{Manifest, Process};
use alloc::string::String;
use alloc::vec::Vec;

/// Имя раздела контейнера.
pub const SECTION: &str = "gateway";
/// Наибольшая длина раздела, байт.
pub const MAX_SECTION: u64 = 64 * 1024;

/// Имя программы шлюза.
pub const BINARY: &str = "wsos-out";

/// Программы WS-OS и начало имён их переменных с путями.
const TRUSTED: [(&str, &str); 3] = [(BINARY, "OUT_"), ("wsos-tls", "TLS_"), ("wsos-acme", "ACME_")];

fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Путь ведёт к самой программе WS-OS, а не к её правилам.
pub fn is_program(path: &str) -> bool {
    TRUSTED.iter().any(|(n, _)| *n == name(path))
}

fn is_gateway(p: &Process) -> bool {
    p.command.first().is_some_and(|c| name(c) == BINARY)
}

/// Пути файлов программ WS-OS без повторов: программа, её доводы и пути из её
/// переменных ([`TRUSTED`]). Файла может не быть в выпуске (секрет, каталог тома): тогда его
/// сумма — [`GONE`].
pub fn paths(m: &Manifest) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for p in m.processes() {
        let Some(first) = p.command.first() else { continue };
        let Some((_, prefix)) = TRUSTED.iter().find(|(n, _)| *n == name(first)) else { continue };
        let vars = p.env.iter().filter_map(|e| e.strip_prefix(prefix)?.split_once('=').map(|(_, v)| v));
        // Путь правил бывает и относительным: рабочий каталог — корень.
        let args = p.command.iter().enumerate();
        let args = args.filter(|(i, a)| *i < 2 || a.starts_with('/')).map(|(_, a)| a.as_str());
        for path in args.chain(vars.filter(|v| v.starts_with('/'))) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// Пути правил шлюза (первый довод `wsos-out`).
pub fn rules(m: &Manifest) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for path in m.processes().filter(|p| is_gateway(p)).filter_map(|p| p.command.get(1)) {
        if !out.contains(&path.as_str()) {
            out.push(path);
        }
    }
    out
}

/// Пути, чьё содержимое в `new` не то, что в `old`: другое, появилось или
/// пропало.
pub fn changed<'a>(old: &'a [(String, Sha)], new: &'a [(String, Sha)]) -> Vec<&'a str> {
    fn sum(all: &[(String, Sha)], path: &str) -> Sha {
        all.iter().find(|(p, _)| p == path).map_or(GONE, |(_, s)| *s)
    }
    let mut out: Vec<&str> = Vec::new();
    for (path, _) in old.iter().chain(new) {
        if sum(old, path) != sum(new, path) && !out.contains(&path.as_str()) {
            out.push(path);
        }
    }
    out
}
