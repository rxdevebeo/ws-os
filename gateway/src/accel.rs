//! Ответ файлом хранилища `/files` (этап 17): программа решает,
//! можно ли отдать файл, и называет его заголовком `X-Accel-Redirect:
//! /files/ПУТЬ`, как у nginx. Тело шлёт входная точка: программа и место к ней
//! свободны, пока клиент качает. `Range`, `ETag` и `If-None-Match` — как у
//! файлов выпуска ([`crate::files`]).

use crate::{Env, Stop, Write, files, write_all};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use wsos_http1::{Request, Response};

const HEADER: &[u8] = b"x-accel-redirect";

/// Найденный файл.
pub struct Found<F> {
    pub file: F,
    pub len: u64,
    /// Сильный тег с кавычками.
    pub etag: String,
}

/// Готовый ответ.
pub struct Send<F> {
    /// Заголовок с пустой строкой в конце.
    pub(crate) head: Vec<u8>,
    body: Option<(F, Range<u64>)>,
}

/// Путь из заголовка ответа: `None` — заголовка нет, `Some(None)` — не путь.
/// Как у nginx, `%XX` раскрываются, а `?` и дальше отбрасывается.
pub(crate) fn path(response: &Response, head: &[u8]) -> Option<Option<String>> {
    let (_, value) = response
        .fields(head)
        .find(|(n, _)| n.eq_ignore_ascii_case(HEADER))?;
    Some(decode(value.trim_ascii()))
}

fn decode(value: &[u8]) -> Option<String> {
    let value = value.split(|&b| b == b'?').next()?;
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value.iter();
    while let Some(&b) = rest.next() {
        out.push(match b {
            b'%' => {
                let mut digit = || char::from(*rest.next()?).to_digit(16);
                (digit()? * 16 + digit()?) as u8
            }
            b => b,
        });
    }
    let path = String::from_utf8(out).ok()?;
    (path.starts_with('/') && !path.contains('\0')).then_some(path)
}

/// Поле ответа программы, которое к файлу не относится: длину, теги и
/// диапазоны ставит входная точка.
fn replaced(name: &[u8]) -> bool {
    const NAMES: [&[u8]; 7] = [
        b"content-length",
        b"transfer-encoding",
        b"content-encoding",
        b"content-range",
        b"accept-ranges",
        b"etag",
        b"last-modified",
    ];
    NAMES.iter().any(|n| n.eq_ignore_ascii_case(name))
        || name
            .get(..8)
            .is_some_and(|n| n.eq_ignore_ascii_case(b"x-accel-"))
}

/// Ответ клиенту без `Connection`: поля программы (`Content-Disposition`,
/// `Set-Cookie`, `Cache-Control`, свой `Content-Type`) и файл; файла нет — 404.
/// `asked` — заголовок запроса клиента.
pub(crate) fn answer<F>(
    request: &Request,
    asked: &[u8],
    response: &Response,
    head: &[u8],
    found: Option<Found<F>>,
) -> Send<F> {
    let Some(found) = found else {
        let mut head =
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\n"
                .to_vec();
        if request.method != wsos_http1::Method::Head {
            head.extend_from_slice(b"Not Found\n");
        }
        return Send { head, body: None };
    };
    let mut extra = Vec::new();
    let mut name = None;
    for (n, v) in response.fields(head) {
        if n.eq_ignore_ascii_case(HEADER) {
            name = decode(v.trim_ascii());
        }
        if !replaced(n) {
            extra.extend_from_slice(n);
            extra.extend_from_slice(b": ");
            extra.extend_from_slice(v.trim_ascii());
            extra.extend_from_slice(b"\r\n");
        }
    }
    let asset = files::Asset {
        name: name.as_deref().unwrap_or(""),
        len: found.len,
        etag: &found.etag,
        encoding: None,
        vary: false,
        // Программа проверила доступ этого клиента: общий кэш хранить не
        // должен, если она не сказала иного.
        cache_control: "private, no-cache",
    };
    let reply = files::reply(request, asked, &asset, &extra);
    Send {
        head: reply.head,
        body: (!reply.body.is_empty()).then_some((found.file, reply.body)),
    }
}

/// Шлёт ответ.
pub(crate) async fn send<E: Env, W: Write>(
    env: &E,
    wr: &mut W,
    send: Send<E::File>,
) -> Result<(), Stop> {
    match send.body {
        Some((file, range)) => env.send_file(wr, &send.head, &file, range).await?,
        None => write_all(wr, &send.head).await?,
    }
    wr.flush().await.map_err(|_| Stop::Close)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_is_decoded_like_nginx() {
        assert_eq!(decode(b"/files/a%20b?x=1").as_deref(), Some("/files/a b"));
        assert_eq!(decode("/files/ж".as_bytes()).as_deref(), Some("/files/ж"));
        assert_eq!(decode(b"/files/%D0%B6").as_deref(), Some("/files/ж"));
        for bad in [&b"files/a"[..], b"/a%2", b"/a%zz", b"/a%00", b"/%ff", b""] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    fn ask(fields: &str, answered: &str) -> (String, Option<Range<u64>>) {
        let asked = alloc::format!("GET /d HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let request = wsos_http1::parse_request(asked.as_bytes()).unwrap();
        let head = alloc::format!(
            "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /files/%61.pdf\r\n{answered}Content-Length: 0\r\n\r\n"
        );
        let response = wsos_http1::parse_response(head.as_bytes(), request.method).unwrap();
        let path = path(&response, head.as_bytes()).flatten();
        assert_eq!(path.as_deref(), Some("/files/a.pdf"));
        let found = Found {
            file: (),
            len: 100,
            etag: "\"t\"".into(),
        };
        let sent = answer(
            &request,
            asked.as_bytes(),
            &response,
            head.as_bytes(),
            Some(found),
        );
        (
            String::from_utf8(sent.head).unwrap(),
            sent.body.map(|b| b.1),
        )
    }

    #[test]
    fn program_fields_stay_and_lengths_are_of_the_file() {
        let (head, body) = ask(
            "",
            "Content-Disposition: attachment\r\nETag: \"x\"\r\nX-Accel-Buffering: no\r\nSet-Cookie: a=1\r\n",
        );
        assert_eq!(body, Some(0..100));
        for line in [
            "HTTP/1.1 200 OK",
            "Content-Length: 100",
            "Content-Type: application/pdf",
            "Cache-Control: private, no-cache",
            "ETag: \"t\"",
            "Content-Disposition: attachment",
            "Set-Cookie: a=1",
        ] {
            assert!(head.contains(&alloc::format!("{line}\r\n")), "{line}: {head}");
        }
        assert!(!head.to_ascii_lowercase().contains("x-accel"), "{head}");
        assert_eq!(head.matches("Content-Length").count(), 1);
        assert_eq!(head.matches("ETag").count(), 1);
    }

    #[test]
    fn own_type_and_cache_control_win() {
        let (head, _) = ask("", "Content-Type: text/x\r\nCache-Control: public\r\n");
        assert_eq!(head.matches("Content-Type").count(), 1);
        assert!(head.contains("Content-Type: text/x\r\n"));
        assert!(head.contains("Cache-Control: public\r\n") && !head.contains("private"));
    }

    #[test]
    fn ranges_and_conditions_of_the_client() {
        let (head, body) = ask("Range: bytes=10-19\r\n", "");
        assert!(head.starts_with("HTTP/1.1 206"), "{head}");
        assert_eq!(body, Some(10..20));
        let (head, body) = ask("If-None-Match: \"t\"\r\n", "");
        assert!(head.starts_with("HTTP/1.1 304"), "{head}");
        assert_eq!(body, None);
        let (head, body) = ask("Range: bytes=200-\r\n", "");
        assert!(head.starts_with("HTTP/1.1 416"), "{head}");
        assert_eq!(body, None);
    }
}
