//! HTTP/1.1 для одной страницы на этом компьютере: разбор запроса с пределами
//! и проверка, что его прислала сама страница. Соединение — один запрос.
//!
//! Слушать 127.0.0.1 мало: запрос туда пошлёт и чужой сайт, открытый в том же
//! браузере. Поэтому `Host` — только имя этого компьютера (чужое имя,
//! которое DNS перевёл на 127.0.0.1, не проходит), а `Origin`, когда он есть,
//! и у каждого `POST` — тот же адрес.

use std::io::{BufRead, BufReader, Read, Write};

/// Заголовки целиком и тело: текст манифеста до 64 КиБ, в JSON — до шести раз
/// длиннее.
const MAX_HEAD: u64 = 16 * 1024;
const MAX_BODY: usize = 512 * 1024;

#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: String,
    headers: Vec<(String, String)>,
}

/// Код ответа и причина отказа.
pub type Refusal = (u16, &'static str);

impl Request {
    pub fn read(from: impl Read) -> Result<Request, Refusal> {
        const BAD: Refusal = (400, "bad request");
        let mut input = BufReader::new(from).take(MAX_HEAD);
        let mut line = || {
            let mut s = String::new();
            input.read_line(&mut s).map_err(|_| BAD)?;
            // Без перевода строки — предел заголовков или обрыв.
            let s = s.strip_suffix('\n').ok_or(BAD)?;
            Ok(s.strip_suffix('\r').unwrap_or(s).to_string())
        };
        let first = line()?;
        let mut words = first.split(' ');
        let (Some(method), Some(target), Some("HTTP/1.1"), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(BAD);
        };
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut r = Request { method: method.into(), path: path.into(), query: query.into(), ..Default::default() };
        loop {
            let row = line()?;
            if row.is_empty() {
                break;
            }
            let (name, value) = row.split_once(':').ok_or(BAD)?;
            r.headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
        }
        if r.headers.iter().any(|(n, _)| n == "transfer-encoding") {
            return Err((411, "a body needs Content-Length"));
        }
        let len = match r.header("content-length") {
            Some(n) => n.parse::<usize>().map_err(|_| BAD)?,
            None => 0,
        };
        if len > MAX_BODY {
            return Err((413, "the request is too large"));
        }
        let mut body = vec![0; len];
        input.set_limit(len as u64);
        input.read_exact(&mut body).map_err(|_| BAD)?;
        r.body = String::from_utf8(body).map_err(|_| BAD)?;
        Ok(r)
    }

    /// Заголовок, если он один.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut of = self.headers.iter().filter(|(n, _)| n == name);
        let (_, value) = of.next()?;
        of.next().is_none().then_some(value)
    }

    /// Число из строки запроса.
    pub fn number(&self, name: &str) -> Option<u64> {
        self.query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == name)?.1.parse().ok()
    }

    /// Запрос со своей страницы.
    pub fn guard(&self) -> Result<(), Refusal> {
        let host = self.header("host").unwrap_or_default();
        let (name, port) = host.rsplit_once(':').unwrap_or((host, "80"));
        if !matches!(name, "127.0.0.1" | "localhost") || port.parse::<u16>().is_err() {
            return Err((403, "open the page at 127.0.0.1 or localhost"));
        }
        let given = self.headers.iter().any(|(n, _)| n == "origin");
        let own = self.header("origin").and_then(|o| o.strip_prefix("http://")) == Some(host);
        match self.method.as_str() {
            "GET" if !given || own => Ok(()),
            "POST" if own => Ok(()),
            "GET" | "POST" => Err((403, "the request comes from another page")),
            _ => Err((405, "GET or POST")),
        }
    }
}

/// Ответ. Страница берёт код и стили только отсюда, встроить её нельзя.
pub fn answer(to: &mut impl Write, code: u16, kind: &str, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {}\r\n\
         Content-Type: {kind}; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
         img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\r\n",
        if code < 400 { "OK" } else { "Refused" },
        body.len()
    );
    to.write_all(head.as_bytes())?;
    to.write_all(body.as_bytes())?;
    to.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Request, Refusal> {
        Request::read(text.as_bytes())
    }

    #[test]
    fn reads_a_request() {
        let r = read("POST /api/x?a=1&b=22 HTTP/1.1\r\nHost: localhost:1\r\nContent-Length: 4\r\n\r\nя1!tail").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str(), r.body.as_str()), ("POST", "/api/x", "я1!"));
        assert_eq!((r.number("b"), r.number("c")), (Some(22), None));
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "x".repeat(20_000));
        for bad in [
            "",
            "GET /\r\n\r\n",
            "GET / HTTP/1.1\r\n",
            "GET / HTTP/1.1\r\nbad\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nshort",
            "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            &big,
        ] {
            assert_eq!(read(bad).unwrap_err().0, 400, "{bad:.40}");
        }
        assert_eq!(read("POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n").unwrap_err().0, 413);
        assert_eq!(read("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err().0, 411);
    }

    #[test]
    fn only_the_page_itself_gets_through() {
        let ask = |method: &str, host: &str, origin: &str| {
            let origin = if origin.is_empty() { String::new() } else { format!("Origin: {origin}\r\n") };
            read(&format!("{method} / HTTP/1.1\r\n{host}{origin}\r\n")).unwrap().guard().map_err(|e| e.0)
        };
        let own = "Host: 127.0.0.1:7700\r\n";
        assert_eq!(ask("GET", own, ""), Ok(()));
        assert_eq!(ask("GET", "Host: localhost:7700\r\n", "http://localhost:7700"), Ok(()));
        assert_eq!(ask("POST", own, "http://127.0.0.1:7700"), Ok(()));
        assert_eq!(ask("POST", own, ""), Err(403));
        assert_eq!(ask("OPTIONS", own, ""), Err(405));
        for origin in ["http://127.0.0.1:3000", "http://localhost:7700", "https://127.0.0.1:7700", "null", "http://evil.example"] {
            assert_eq!(ask("GET", own, origin), Err(403), "{origin}");
            assert_eq!(ask("POST", own, origin), Err(403), "{origin}");
        }
        for host in [
            "",
            "Host: evil.example:7700\r\n",
            "Host: 127.0.0.1.evil.example\r\n",
            "Host: 192.168.0.5:7700\r\n",
            "Host: localhost:x\r\n",
            "Host: localhost:7700\r\nHost: localhost:7700\r\n",
        ] {
            assert_eq!(ask("GET", host, ""), Err(403), "{host}");
        }
    }
}
