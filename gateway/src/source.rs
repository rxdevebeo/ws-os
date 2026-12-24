//! Исходник вместо страницы: интерпретатор сбоил, и веб-сервер программы отдал
//! файл `.php` как есть. Такой ответ клиенту не уходит.
//!
//! Смотрим только ответы, которые браузер показал бы страницей: `text/plain`
//! с `<?php` законно отдаёт просмотр кода. Сжатый ответ не разбираем.

use wsos_http1::{Body, Chunked, Response};

/// Столько байт после заголовка читается ради начала тела (у chunked перед ним
/// ещё размер блока).
pub(crate) const LOOK: usize = 256;

/// Стоит ли смотреть на начало тела.
pub fn suspect(response: &Response, head: &[u8]) -> bool {
    if matches!(response.body, Body::None | Body::Length(0)) {
        return false;
    }
    let mut page = true;
    for (name, value) in response.fields(head) {
        if name.eq_ignore_ascii_case(b"content-encoding") {
            return false;
        }
        if name.eq_ignore_ascii_case(b"content-type") {
            let kind = value.split(|&b| b == b';').next().unwrap_or(&[]);
            let kind = kind.trim_ascii();
            page = [
                &b"text/html"[..],
                b"application/x-httpd-php",
                b"application/x-php",
                b"text/x-php",
            ]
            .iter()
            .any(|k| kind.eq_ignore_ascii_case(k));
        }
    }
    page
}

/// Начинается ли тело `body` (с разметкой chunked, если она есть) с кода PHP;
/// `None` — байт пока мало.
pub fn shown(response: &Response, body: &[u8]) -> Option<bool> {
    let part = &body[..body.len().min(LOOK)];
    let mut start = [0u8; 5];
    let mut n = 0;
    let mut ended = false;
    let mut take = |data: &[u8]| {
        for (to, from) in start[n..].iter_mut().zip(data) {
            *to = from.to_ascii_lowercase();
            n += 1;
        }
    };
    match response.body {
        Body::Chunked => match Chunked::new().feed_with(part, take) {
            Ok(end) => ended = end.is_some(),
            // Разметку разберёт и отвергнет пересылка.
            Err(_) => return Some(false),
        },
        Body::Length(len) => {
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            ended = part.len() >= len;
            take(&part[..part.len().min(len)]);
        }
        Body::UntilClose => take(part),
        Body::None => return Some(false),
    }
    let start = &start[..n];
    for code in [&b"<?php"[..], b"<?="] {
        if start.starts_with(code) {
            return Some(true);
        }
        if code.starts_with(start) && !ended && body.len() < LOOK {
            return None;
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn parsed(fields: &str) -> (Response, alloc::string::String) {
        let head = format!("HTTP/1.1 200 OK\r\n{fields}\r\n");
        let r = wsos_http1::parse_response(head.as_bytes(), wsos_http1::Method::Get).unwrap();
        (r, head)
    }

    #[test]
    fn only_pages_are_looked_at() {
        for (fields, want) in [
            ("Content-Length: 9\r\n", true),
            ("Content-Type: Text/HTML; charset=utf-8\r\nContent-Length: 9\r\n", true),
            ("Content-Type: application/x-httpd-php\r\n", true),
            ("Content-Type: text/plain\r\nContent-Length: 9\r\n", false),
            ("Content-Type: application/json\r\n", false),
            ("Content-Type: text/html\r\nContent-Encoding: gzip\r\n", false),
            ("Content-Type: text/html\r\nContent-Length: 0\r\n", false),
        ] {
            let (r, head) = parsed(fields);
            assert_eq!(suspect(&r, head.as_bytes()), want, "{fields}");
        }
    }

    #[test]
    fn the_start_of_a_body_decides() {
        let (long, _) = parsed("Content-Length: 100\r\n");
        for (body, want) in [
            (&b"<?php echo"[..], Some(true)),
            (b"<?PHP", Some(true)),
            (b"<?= $x", Some(true)),
            (b"", None),
            (b"<?", None),
            (b"<?ph", None),
            (b"<?xml version", Some(false)),
            (b"<!doctype", Some(false)),
        ] {
            assert_eq!(shown(&long, body), want, "{body:?}");
        }
        // Тело кончилось раньше, чем сошлось: байты следом — не его.
        let (short, _) = parsed("Content-Length: 2\r\n");
        assert_eq!(shown(&short, b"<?php"), Some(false));

        let (chunked, _) = parsed("Transfer-Encoding: chunked\r\n");
        assert_eq!(shown(&chunked, b"1\r\n<\r\n4\r\n?php\r\n"), Some(true));
        assert_eq!(shown(&chunked, b"1\r\n<\r\n"), None);
        assert_eq!(shown(&chunked, b"0\r\n\r\n"), Some(false));
        assert_eq!(shown(&chunked, b"zz\r\n"), Some(false));
        // Размер блока с расширением длиннее просмотра: ждать нечего.
        let far = core::iter::once(b'1').chain([b';'; 300]).collect::<alloc::vec::Vec<_>>();
        assert_eq!(shown(&chunked, &far), Some(false));
    }
}
