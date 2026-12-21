//! Заголовки ответа программы, которые действуют и на чужие сайты того же
//! домена: захваченная `blog.example.com` не меняет, как браузер ходит к
//! `shop.example.com`. Заголовки манифеста
//! (`add_header`, `security_headers`) — решение владельца, их не трогают.

use alloc::vec::Vec;

/// Есть ли рядом серверы других программ.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Neighbours {
    /// На поддоменах имени сервера: их задевает HSTS с `includeSubDomains`.
    pub below: bool,
    /// На том же регистрируемом домене: их cookie стирает `Clear-Site-Data`.
    pub beside: bool,
}

impl Neighbours {
    /// Убирает из заголовка ответа `head` то, что действует на соседей.
    pub fn strip(self, head: &mut Vec<u8>) {
        if self == Self::default() {
            return;
        }
        let mut at = 0;
        while let Some(len) = head[at..].windows(2).position(|w| w == b"\r\n") {
            if len == 0 {
                return;
            }
            let end = at + len + 2;
            let line = &head[at..end];
            if self.beside && named(line, b"clear-site-data") {
                head.drain(at..end);
                continue;
            }
            if self.below
                && named(line, b"strict-transport-security")
                && let Some(new) = narrow_hsts(line)
            {
                let len = new.len();
                head.splice(at..end, new);
                at += len;
                continue;
            }
            at = end;
        }
    }
}

fn named(line: &[u8], name: &[u8]) -> bool {
    line.len() > name.len()
        && line[name.len()] == b':'
        && line[..name.len()].eq_ignore_ascii_case(name)
}

/// Строка HSTS без `includeSubDomains` и `preload` (без поддоменов он
/// недействителен); `None` — их там нет.
fn narrow_hsts(line: &[u8]) -> Option<Vec<u8>> {
    let colon = line.iter().position(|&b| b == b':')?;
    let wide = |d: &&[u8]| {
        let name = d.split(|&b| b == b'=').next().unwrap_or(d).trim_ascii();
        name.eq_ignore_ascii_case(b"includesubdomains") || name.eq_ignore_ascii_case(b"preload")
    };
    let value = line[colon + 1..].trim_ascii();
    if !value.split(|&b| b == b';').any(|d| wide(&d)) {
        return None;
    }
    let mut out = line[..=colon].to_vec();
    let kept = value.split(|&b| b == b';').filter(|d| !wide(d));
    for (i, d) in kept.enumerate() {
        out.extend_from_slice(if i == 0 { b" " } else { b"; " });
        out.extend_from_slice(d.trim_ascii());
    }
    out.extend_from_slice(b"\r\n");
    Some(out)
}
