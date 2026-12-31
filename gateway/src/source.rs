//! Исходник вместо страницы: интерпретатор сбоил, и веб-сервер программы отдал
//! файл `.php` как есть. Такой ответ клиенту не уходит.
//!
//! Смотрим только ответы, которые браузер показал бы страницей: `text/plain`
//! с `<?php` законно отдаёт просмотр кода. Сжатый ответ не разбираем, а начала
//! файла в ответе на `Range` нет: исходником они считаются, только если так их
//! назвала сама программа (`application/x-httpd-php`).

use wsos_http1::{Body, Chunked, Response};

/// Столько байт после заголовка читается ради начала тела (у chunked перед ним
/// ещё размер блока).
pub const LOOK: usize = 256;

/// Типы, которыми веб-сервер программы называет исходник.
const PHP: [&[u8]; 3] = [b"application/x-httpd-php", b"application/x-php", b"text/x-php"];

/// Начала тела не увидеть (сжато или кусок файла), а тип говорит, что это
/// исходник.
pub fn named(response: &Response, head: &[u8]) -> bool {
    let (mut php, mut hidden) = (false, response.status == 206);
    for (name, value) in response.fields(head) {
        if name.eq_ignore_ascii_case(b"content-encoding") {
            hidden |= !value.trim_ascii().eq_ignore_ascii_case(b"identity");
        }
        if name.eq_ignore_ascii_case(b"content-type") {
            let kind = value.split(|&b| b == b';').next().unwrap_or(&[]).trim_ascii();
            php = PHP.iter().any(|p| kind.eq_ignore_ascii_case(p));
        }
    }
    php && hidden
}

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
/// `None` — байт пока мало. Перед кодом бывают метка порядка байт, строка `#!`
/// и пустые строки.
pub fn shown(response: &Response, body: &[u8]) -> Option<bool> {
    let part = &body[..body.len().min(LOOK)];
    let mut start = [0u8; LOOK];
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
    let short = if ended || body.len() >= LOOK { Some(false) } else { None };
    const MARK: &[u8] = b"\xef\xbb\xbf";
    let mut code = &start[..n];
    if code.len() < MARK.len() && MARK.starts_with(code) {
        return short;
    }
    code = code.strip_prefix(MARK).unwrap_or(code);
    if code.starts_with(b"#!") {
        let Some(end) = code.iter().position(|&b| b == b'\n') else {
            return short;
        };
        code = &code[end + 1..];
    }
    let bare = code.trim_ascii_start();
    // Одни пробелы не ждут продолжения: ими страница держит соединение, пока
    // считает ответ.
    if bare.is_empty() && !code.is_empty() {
        return Some(false);
    }
    for open in [&b"<?php"[..], b"<?="] {
        if bare.starts_with(open) {
            return Some(true);
        }
        if open.starts_with(bare) {
            return short;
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
    fn a_hidden_start_is_judged_by_the_type() {
        for (status, fields, want) in [
            (206, "Content-Type: application/x-httpd-php\r\nContent-Length: 9\r\n", true),
            (200, "Content-Type: text/x-php; charset=utf-8\r\nContent-Encoding: gzip\r\n", true),
            (200, "Content-Type: application/x-php\r\nContent-Length: 9\r\n", false),
            (200, "Content-Type: application/x-php\r\nContent-Encoding: identity\r\n", false),
            // Скрипт сам отдаёт куски видео, забыв назвать тип.
            (206, "Content-Type: text/html\r\nContent-Length: 9\r\n", false),
        ] {
            let head = format!("HTTP/1.1 {status} OK\r\n{fields}\r\n");
            let r = wsos_http1::parse_response(head.as_bytes(), wsos_http1::Method::Get).unwrap();
            assert_eq!(named(&r, head.as_bytes()), want, "{status} {fields}");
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
            (b"\xef\xbb\xbf<?php", Some(true)),
            (b"\xef\xbb", None),
            (b"\r\n\n <?php", Some(true)),
            (b"\n\n", Some(false)),
            (b"#!/usr/bin/php\n<?php", Some(true)),
            (b"#!/usr/bin/php", None),
            (b"#!/usr/bin/env node\n", None),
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
