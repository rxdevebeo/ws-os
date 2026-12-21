//! Условные запросы к ответу из кэша (RFC 9110, раздел 13):
//! `If-None-Match`, а без него `If-Modified-Since` совпал с сохранённым
//! ответом — клиенту уходит `304` без тела.

use alloc::vec::Vec;
use wsos_http1::Request;

/// Поля заголовка ответа: (строка с CRLF, имя, значение без пробелов по
/// краям). Строка статуса и пустая строка пропускаются.
fn fields(head: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], &[u8])> {
    head.split_inclusive(|&b| b == b'\n')
        .skip(1)
        .filter_map(|line| {
            let colon = line.iter().position(|&b| b == b':')?;
            Some((line, &line[..colon], line[colon + 1..].trim_ascii()))
        })
}

/// Есть ли в заголовке ответа поле `name`.
pub(crate) fn has_field(head: &[u8], name: &[u8]) -> bool {
    fields(head).any(|(_, n, _)| n.eq_ignore_ascii_case(name))
}

fn value<'a>(head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    fields(head)
        .find(|(_, n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, _, v)| v)
}

/// Тег без признака слабого: `If-None-Match` сравнивается слабо.
fn opaque(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

/// Есть ли тег `etag` в списке `If-None-Match`. Запятая внутри кавычек —
/// часть тега. Неразборчивый остаток списка не совпадает ни с чем.
fn listed(mut list: &[u8], etag: &[u8]) -> bool {
    loop {
        while let [b' ' | b'\t' | b',', rest @ ..] = list {
            list = rest;
        }
        let tag = opaque(list);
        let Some(inner) = tag.strip_prefix(b"\"") else {
            return false;
        };
        let Some(end) = inner.iter().position(|&b| b == b'"') else {
            return false;
        };
        if &tag[..end + 2] == opaque(etag) {
            return true;
        }
        list = &tag[end + 2..];
    }
}

/// Итог `If-None-Match` для тега ответа; `None` — условия нет.
fn none_match(request: &Request, head: &[u8], etag: Option<&[u8]>) -> Option<bool> {
    let mut tags = request
        .fields(head)
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"if-none-match"))
        .map(|(_, v)| v.trim_ascii())
        .peekable();
    tags.peek()?;
    Some(tags.any(|list| list == b"*" || etag.is_some_and(|e| listed(list, e))))
}

/// `If-None-Match` совпал с тегом `etag`.
pub(crate) fn matches(request: &Request, head: &[u8], etag: &[u8]) -> bool {
    none_match(request, head, Some(etag)) == Some(true)
}

/// Можно ли на `request` ответить `304` вместо сохранённого ответа `stored`
/// (заголовок со строкой статуса). Условия действуют только для `200`.
/// Дата сравнивается байт в байт, как `if_modified_since exact` у nginx:
/// браузер возвращает присланную строку.
pub fn not_modified(request: &Request, head: &[u8], stored: &[u8]) -> bool {
    if crate::response_status(stored) != Some(200) {
        return false;
    }
    if let Some(matches) = none_match(request, head, value(stored, b"etag")) {
        return matches;
    }
    match (
        request.header(head, b"if-modified-since"),
        value(stored, b"last-modified"),
    ) {
        (Some(since), Some(modified)) => since.trim_ascii() == modified,
        _ => false,
    }
}

/// Заголовок `304` из заголовка `200`: без полей, описывающих тело.
pub fn not_modified_head(stored: &[u8]) -> Vec<u8> {
    const BODY: [&[u8]; 5] = [
        b"content-length",
        b"content-type",
        b"content-encoding",
        b"content-range",
        b"transfer-encoding",
    ];
    let mut out = Vec::with_capacity(stored.len());
    out.extend_from_slice(b"HTTP/1.1 304 Not Modified\r\n");
    for (line, name, _) in fields(stored) {
        if !BODY.iter().any(|b| name.eq_ignore_ascii_case(b)) {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Убирает условия клиента из заголовка запроса `head` (с пустой строкой в
/// конце). Фоновому обновлению кэша нужен полный ответ: на условие программа
/// ответила бы `304`, и запись осталась бы устаревшей.
pub fn drop_conditions(head: &mut Vec<u8>) {
    const NAMES: [&[u8]; 2] = [b"if-none-match", b"if-modified-since"];
    let gone: Vec<(usize, usize)> = {
        let start = head.as_ptr() as usize;
        fields(head)
            .filter(|(_, n, _)| NAMES.iter().any(|b| n.eq_ignore_ascii_case(b)))
            .map(|(line, _, _)| (line.as_ptr() as usize - start, line.len()))
            .collect()
    };
    for (at, len) in gone.into_iter().rev() {
        head.drain(at..at + len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    const STORED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: W/\"a,b\"\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 4\r\nCache-Control: s-maxage=60\r\nAge: 1\r\nConnection: keep-alive\r\n\r\n";

    fn matches(fields: &str, stored: &[u8]) -> bool {
        let head = format!("GET / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let request = wsos_http1::parse_request(head.as_bytes()).unwrap();
        not_modified(&request, head.as_bytes(), stored)
    }

    #[test]
    fn if_none_match() {
        assert!(matches("If-None-Match: \"a,b\"\r\n", STORED));
        assert!(matches("if-none-match: \"x\" , W/\"a,b\"\r\n", STORED));
        assert!(matches(
            "If-None-Match: \"x\"\r\nIf-None-Match: \"a,b\"\r\n",
            STORED
        ));
        assert!(matches("If-None-Match: *\r\n", STORED));
        for other in ["\"a\"", "a,b", "\"a,b", "b\"", "", "\"x\" junk \"a,b\""] {
            assert!(
                !matches(&format!("If-None-Match: {other}\r\n"), STORED),
                "{other}"
            );
        }
    }

    #[test]
    fn if_modified_since() {
        let same = "If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n";
        assert!(matches(same, STORED));
        assert!(!matches(
            "If-Modified-Since: Sun, 06 Nov 1994 08:49:38 GMT\r\n",
            STORED
        ));
        // Тег важнее даты.
        assert!(!matches(&format!("If-None-Match: \"x\"\r\n{same}"), STORED));
        assert!(!matches(same, b"HTTP/1.1 200 OK\r\nETag: \"a\"\r\n\r\n"));
        assert!(!matches("", STORED));
    }

    #[test]
    fn only_ok_responses() {
        assert!(!matches(
            "If-None-Match: \"a\"\r\n",
            b"HTTP/1.1 404 Not Found\r\nETag: \"a\"\r\n\r\n"
        ));
    }

    #[test]
    fn head_of_304() {
        assert_eq!(
            not_modified_head(STORED),
            b"HTTP/1.1 304 Not Modified\r\nETag: W/\"a,b\"\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\nCache-Control: s-maxage=60\r\nAge: 1\r\nConnection: keep-alive\r\n\r\n"
        );
    }

    #[test]
    fn default_headers() {
        let mut head = b"HTTP/1.1 200 OK\r\nreferrer-policy: no-referrer\r\n\r\n".to_vec();
        crate::inject_missing(
            &mut head,
            b"X-Content-Type-Options: nosniff\r\nReferrer-Policy: origin\r\n",
        );
        assert_eq!(
            head,
            b"HTTP/1.1 200 OK\r\nreferrer-policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\r\n"
        );
    }

    #[test]
    fn refresh_is_unconditional() {
        let mut head = b"GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match: \"a\"\r\nAccept: */*\r\nif-modified-since: x\r\nConnection: close\r\n\r\n".to_vec();
        drop_conditions(&mut head);
        assert_eq!(
            head,
            b"GET / HTTP/1.1\r\nHost: a\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }
}
