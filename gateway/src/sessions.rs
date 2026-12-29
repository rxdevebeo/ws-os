//! Cookie сеанса под именем `__Host-` (`session_cookies` манифеста).
//!
//! Программа ставит `sid`, браузер получает `__Host-sid` с `Secure`,
//! `HttpOnly` и `Path=/`, а в запросе программа видит прежнее имя. Такую cookie
//! браузер принимает только от самого сайта по HTTPS: захваченная соседняя
//! `blog.example.com` может поставить `sid` на весь домен, но не `__Host-sid`.
//! Поэтому `sid` без приставки от клиента не доходит до программы — иначе
//! сосед подсунул бы посетителю свой сеанс.
//!
//! По HTTP названные cookie не ходят ни туда, ни обратно: подсунутый там сеанс
//! стал бы настоящим после входа.

use alloc::string::String;
use alloc::vec::Vec;

const PREFIX: &[u8] = b"__Host-";

/// Cookie сеанса сайта.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sessions {
    /// Имена, под которыми их знает программа.
    pub names: Vec<String>,
    pub https: bool,
}

/// Имя, каким его увидит программа: PHP меняет точку и пробел на `_`, а с `[`
/// начинает массив. Без этого `session.id` соседа стал бы `session_id`.
fn seen(name: &[u8]) -> impl Iterator<Item = u8> {
    let end = name.iter().position(|&b| b == b'[').unwrap_or(name.len());
    name[..end].trim_ascii().iter().map(|&b| if matches!(b, b'.' | b' ' | b'\t') { b'_' } else { b })
}

fn name_of(pair: &[u8]) -> &[u8] {
    pair.split(|&b| b == b'=').next().unwrap_or(pair).trim_ascii()
}

/// Значение поля `line`, если его имя — `name`: где начинается.
fn value_at(line: &[u8], name: &[u8]) -> Option<usize> {
    (line.len() > name.len() && line[name.len()] == b':' && line[..name.len()].eq_ignore_ascii_case(name))
        .then_some(name.len() + 1)
}

impl Sessions {
    fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Имя из списка, под которым программа увидела бы cookie `name`.
    fn plain(&self, name: &[u8]) -> bool {
        self.names.iter().any(|n| seen(n.as_bytes()).eq(seen(name)))
    }

    fn sealed(&self, name: &[u8]) -> bool {
        name.strip_prefix(PREFIX)
            .is_some_and(|name| self.names.iter().any(|n| n.as_bytes() == name))
    }

    /// Возвращает cookie их имена в заголовке запроса `head`. Длина строк не
    /// меняется — разбор запроса остаётся верным: освободившееся место
    /// занимают пробелы перед значением.
    pub fn restore(&self, head: &mut [u8]) {
        if self.is_empty() {
            return;
        }
        // Две `__Host-` с одним именем браузер прислать не может: чья из них
        // настоящая, не узнать.
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(len) = head[at..].windows(2).position(|w| w == b"\r\n").filter(|&n| n != 0) {
            if let Some(v) = value_at(&head[at..at + len], b"cookie") {
                let pairs = head[at + v..at + len].split(|&b| b == b';');
                found.extend(pairs.map(name_of).filter(|n| self.sealed(n)).map(<[u8]>::to_vec));
            }
            at += len + 2;
        }
        let twice = |name: &[u8]| found.iter().filter(|n| n[..] == *name).count() > 1;
        let mut at = 0;
        while let Some(len) = head[at..].windows(2).position(|w| w == b"\r\n").filter(|&n| n != 0) {
            let line = &mut head[at..at + len];
            at += len + 2;
            let Some(v) = value_at(line, b"cookie") else {
                continue;
            };
            let mut out: Vec<u8> = Vec::with_capacity(line.len() - v);
            for pair in line[v..].split(|&b| b == b';') {
                let name = name_of(pair);
                let pair = match self.sealed(name) {
                    true if self.https && !twice(name) => &pair.trim_ascii()[PREFIX.len()..],
                    true => continue,
                    false if self.plain(name) => continue,
                    false => pair.trim_ascii(),
                };
                if !out.is_empty() {
                    out.extend_from_slice(b"; ");
                }
                out.extend_from_slice(pair);
            }
            // `;` без пробела после неё у клиента: пробелы заняли бы больше, чем
            // было места. Тогда — как у него.
            if out.len() > line.len() - v {
                out = out.split(|&b| b == b';').map(<[u8]>::trim_ascii).collect::<Vec<_>>().join(&b';');
            }
            let start = line.len() - out.len();
            line[v..start].fill(b' ');
            line[start..].copy_from_slice(&out);
        }
    }

    /// Прячет cookie программы в заголовке ответа `head` под именем `__Host-`.
    pub fn seal(&self, head: &mut Vec<u8>) {
        if self.is_empty() {
            return;
        }
        let mut at = 0;
        while let Some(len) = head[at..].windows(2).position(|w| w == b"\r\n").filter(|&n| n != 0) {
            let end = at + len + 2;
            let line = &head[at..at + len];
            let Some(v) = value_at(line, b"set-cookie") else {
                at = end;
                continue;
            };
            let value = line[v..].trim_ascii();
            let name = name_of(value);
            let known = self.names.iter().any(|n| n.as_bytes() == name);
            if !known && !self.sealed(name) {
                at = end;
                continue;
            }
            if !self.https {
                head.drain(at..end);
                continue;
            }
            let mut out = b"Set-Cookie: ".to_vec();
            if known {
                out.extend_from_slice(PREFIX);
            }
            let mut parts = value.split(|&b| b == b';').map(<[u8]>::trim_ascii);
            out.extend_from_slice(parts.next().unwrap_or(b""));
            for part in parts {
                let ours = [&b"domain"[..], b"path", b"secure", b"httponly"];
                if !part.is_empty() && !ours.iter().any(|a| name_of(part).eq_ignore_ascii_case(a)) {
                    out.extend_from_slice(b"; ");
                    out.extend_from_slice(part);
                }
            }
            out.extend_from_slice(b"; Path=/; Secure; HttpOnly\r\n");
            let len = out.len();
            head.splice(at..end, out);
            at += len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn site(https: bool) -> Sessions {
        Sessions { names: ["sid", "session_id"].map(String::from).to_vec(), https }
    }

    fn asked(https: bool, cookie: &str) -> String {
        let head = format!("GET / HTTP/1.1\r\nCookie: {cookie}\r\nX: 1\r\n\r\nCookie: sid=body");
        let mut out = head.clone().into_bytes();
        site(https).restore(&mut out);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(out.len(), head.len());
        assert!(out.starts_with("GET / HTTP/1.1\r\nCookie:") && out.ends_with("\r\nX: 1\r\n\r\nCookie: sid=body"), "{out}");
        String::from(out[23..out.find("\r\nX").unwrap()].trim_start())
    }

    #[test]
    fn the_program_sees_only_the_cookie_of_the_site() {
        assert_eq!(asked(true, "a=1; __Host-sid=x=y; b=2"), "a=1; sid=x=y; b=2");
        assert_eq!(asked(true, "sid=evil; __Host-sid=good"), "sid=good");
        assert_eq!(asked(true, "sid=evil"), "");
        // PHP увидел бы здесь session_id.
        assert_eq!(asked(true, "session.id=evil;session id=evil; session_id[a]=evil; a=1"), "a=1");
        assert_eq!(asked(true, "sid2=1; SID=1; xsid=1"), "sid2=1; SID=1; xsid=1");
        assert_eq!(asked(true, "__Host-sid=a; __Host-sid=b; c=1"), "c=1");
        assert_eq!(asked(true, "a=1;b=2;c=3"), "a=1;b=2;c=3");
        assert_eq!(asked(false, "sid=1; __Host-sid=2; a=1"), "a=1");
        assert_eq!(asked(true, ""), "");
    }

    #[test]
    fn the_browser_keeps_the_cookie_for_the_site_alone() {
        let set = |https, lines: &str| {
            let mut head = format!("HTTP/1.1 200 OK\r\n{lines}\r\nset-cookie: sid=body").into_bytes();
            site(https).seal(&mut head);
            let head = String::from_utf8(head).unwrap();
            let head = head.strip_prefix("HTTP/1.1 200 OK\r\n").unwrap();
            String::from(head.strip_suffix("\r\nset-cookie: sid=body").unwrap())
        };
        assert_eq!(
            set(true, "set-cookie: sid=a=b; Domain=.example.com; path=/app; SameSite=Lax; secure; Max-Age=9\r\nX: 1\r\nSet-Cookie: b=1; Path=/x\r\n"),
            "Set-Cookie: __Host-sid=a=b; SameSite=Lax; Max-Age=9; Path=/; Secure; HttpOnly\r\nX: 1\r\nSet-Cookie: b=1; Path=/x\r\n"
        );
        assert_eq!(set(true, "Set-Cookie: sid=\r\n"), "Set-Cookie: __Host-sid=; Path=/; Secure; HttpOnly\r\n");
        assert_eq!(set(true, "Set-Cookie: __Host-sid=1\r\n"), "Set-Cookie: __Host-sid=1; Path=/; Secure; HttpOnly\r\n");
        assert_eq!(set(false, "Set-Cookie: sid=1\r\nX: 1\r\n"), "X: 1\r\n");
    }
}
