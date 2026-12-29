//! Ответ файлом хранилища `/files` (этап 17): программа решает,
//! можно ли отдать файл, и называет его заголовком `X-Accel-Redirect:
//! /files/ПУТЬ`, как у nginx. Тело шлёт входная точка: программа и место к ней
//! свободны, пока клиент качает. `Range`, `ETag` и `If-None-Match` — как у
//! файлов выпуска ([`crate::files`]).

use crate::{Env, Stop, Write, files, write_all};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use wsos_http1::{Request, Response, redirect_path};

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
/// Разбор значения — [`redirect_path`].
pub(crate) fn path(response: &Response, head: &[u8]) -> Option<Option<String>> {
    let (_, value) = response
        .fields(head)
        .find(|(n, _)| n.eq_ignore_ascii_case(HEADER))?;
    Some(redirect_path(value.trim_ascii()))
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

/// Что браузер сделает с файлом типа `kind`, открытым как страница.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// Исполнит его скрипты от имени сайта.
    Runs,
    /// Просмотрщик PDF не открывается в `sandbox`, а скрипты документа до
    /// страниц сайта не достают.
    Pdf,
    Shows,
}

/// Тип неизвестен или неоднозначен (`a/b, text/html`) — как страница.
fn opened(kind: &[u8]) -> Opened {
    let name = kind.split(|&b| b == b';').next().unwrap_or(kind).trim_ascii();
    let is = |t: &[u8]| name.eq_ignore_ascii_case(t);
    let starts = |t: &[u8]| name.get(..t.len()).is_some_and(|n| n.eq_ignore_ascii_case(t));
    let xml = name.len() >= 3 && name[name.len() - 3..].eq_ignore_ascii_case(b"xml");
    if is(b"application/pdf") && !kind.contains(&b',') {
        return Opened::Pdf;
    }
    let runs = kind.contains(&b',')
        || !name.contains(&b'/')
        || xml
        || is(b"text/html")
        || is(b"text/xsl")
        || starts(b"multipart/");
    if runs { Opened::Runs } else { Opened::Shows }
}

/// Файл прислал посетитель, а откроется он на домене сайта: страница или SVG
/// со скриптом прочли бы cookie и действовали от имени того, кто открыл. Такие
/// — только скачать, всё остальное — в `sandbox`, а тип браузер не угадывает.
/// Политика программы остаётся: браузер соблюдает обе.
fn guard(extra: &mut Vec<u8>, kind: &[u8], disposition: Option<&[u8]>) {
    extra.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
    let opened = opened(kind);
    if opened != Opened::Pdf {
        extra.extend_from_slice(b"Content-Security-Policy: sandbox\r\n");
    }
    let given = disposition.unwrap_or(b"");
    let end = given.iter().position(|&b| b == b';').unwrap_or(given.len());
    if opened == Opened::Runs {
        extra.extend_from_slice(b"Content-Disposition: attachment");
        extra.extend_from_slice(&given[end..]);
        extra.extend_from_slice(b"\r\n");
    } else if disposition.is_some() {
        extra.extend_from_slice(b"Content-Disposition: ");
        extra.extend_from_slice(given);
        extra.extend_from_slice(b"\r\n");
    }
}

/// Ответ клиенту без `Connection`: поля программы (`Content-Disposition`,
/// `Set-Cookie`, `Cache-Control`, свой `Content-Type`) и файл; файла нет — 404.
/// `asked` — заголовок запроса клиента; `sandbox` — браузер файл не исполняет
/// ([`guard`]).
pub(crate) fn answer<F>(
    request: &Request,
    asked: &[u8],
    response: &Response,
    head: &[u8],
    found: Option<Found<F>>,
    sandbox: bool,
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
    let (mut kinds, mut kind, mut disposition) = (0, None, None);
    for (n, v) in response.fields(head) {
        if n.eq_ignore_ascii_case(b"content-type") {
            kinds += 1;
            kind = Some(v.trim_ascii());
        }
        if sandbox && n.eq_ignore_ascii_case(b"content-disposition") {
            disposition = Some(v.trim_ascii());
            continue;
        }
        if sandbox && n.eq_ignore_ascii_case(b"x-content-type-options") {
            continue;
        }
        if n.eq_ignore_ascii_case(HEADER) {
            name = redirect_path(v.trim_ascii());
        }
        if !replaced(n) {
            extra.extend_from_slice(n);
            extra.extend_from_slice(b": ");
            extra.extend_from_slice(v.trim_ascii());
            extra.extend_from_slice(b"\r\n");
        }
    }
    let name = name.as_deref().unwrap_or("");
    if sandbox {
        let kind = match kinds {
            0 => files::content_type(name).as_bytes(),
            1 => kind.unwrap_or(b""),
            _ => b"",
        };
        guard(&mut extra, kind, disposition);
    }
    let asset = files::Asset {
        name,
        len: found.len,
        etag: &found.etag,
        encoding: None,
        vary: 0,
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
        assert_eq!(redirect_path(b"/files/a%20b?x=1").as_deref(), Some("/files/a b"));
        assert_eq!(redirect_path("/files/ж".as_bytes()).as_deref(), Some("/files/ж"));
        assert_eq!(redirect_path(b"/files/%D0%B6").as_deref(), Some("/files/ж"));
        for bad in [&b"files/a"[..], b"/a%2", b"/a%zz", b"/a%00", b"/%ff", b""] {
            assert_eq!(redirect_path(bad), None, "{bad:?}");
        }
    }

    fn ask(fields: &str, answered: &str) -> (String, Option<Range<u64>>) {
        open("a.pdf", fields, answered, true)
    }

    fn open(file: &str, fields: &str, answered: &str, sandbox: bool) -> (String, Option<Range<u64>>) {
        let asked = alloc::format!("GET /d HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let request = wsos_http1::parse_request(asked.as_bytes()).unwrap();
        let head = alloc::format!(
            "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /files/{file}\r\n{answered}Content-Length: 0\r\n\r\n"
        );
        let response = wsos_http1::parse_response(head.as_bytes(), request.method).unwrap();
        let path = path(&response, head.as_bytes()).flatten();
        assert_eq!(path, Some(alloc::format!("/files/{file}")));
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
            sandbox,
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
    fn a_file_of_a_visitor_does_not_run() {
        const SANDBOX: &str = "Content-Security-Policy: sandbox\r\n";
        const SAVE: &str = "Content-Disposition: attachment";
        for (file, answered, sandbox, save) in [
            ("a.html", "", true, true),
            ("a.svg", "", true, true),
            ("a.xhtml", "", true, true),
            ("a.xml", "", true, true),
            ("a.jpg", "", true, false),
            ("a.mp4", "", true, false),
            ("a.bin", "", true, false),
            ("a.pdf", "", false, false),
            // Тип называет программа, а ей — посетитель.
            ("a.jpg", "Content-Type: TEXT/HTML; charset=utf-8\r\n", true, true),
            ("a.jpg", "Content-Type: application/atom+xml\r\n", true, true),
            ("a.pdf", "Content-Type: application/pdf, text/html\r\n", true, true),
            ("a.pdf", "Content-Type: application/pdf\r\nContent-Type: text/html\r\n", true, true),
            ("a.jpg", "Content-Type: \r\n", true, true),
            ("a.html", "Content-Type: text/plain\r\n", true, false),
        ] {
            let (head, _) = open(file, "", answered, true);
            assert_eq!(head.contains(SANDBOX), sandbox, "{file} {answered}: {head}");
            assert_eq!(head.contains(SAVE), save, "{file} {answered}: {head}");
            assert!(head.contains("X-Content-Type-Options: nosniff\r\n"), "{head}");
            let (head, _) = open(file, "", answered, false);
            assert!(!head.contains(SANDBOX) && !head.contains(SAVE) && !head.contains("nosniff"), "{head}");
        }
    }

    #[test]
    fn the_name_for_saving_stays() {
        let inline = "Content-Disposition: inline; filename=\"b.html\"\r\n";
        let (head, _) = open("a.html", "", inline, true);
        assert!(head.contains("Content-Disposition: attachment; filename=\"b.html\"\r\n"), "{head}");
        assert_eq!(head.matches("Content-Disposition").count(), 1);
        let (head, _) = open("a.jpg", "", inline, true);
        assert!(head.contains(inline), "{head}");
        let (head, _) = open("a.html", "", inline, false);
        assert!(head.contains(inline), "{head}");
        let own = "Content-Security-Policy: default-src 'none'\r\nX-Content-Type-Options: x\r\n";
        let (head, _) = open("a.jpg", "", own, true);
        assert_eq!(head.matches("Content-Security-Policy").count(), 2, "{head}");
        assert_eq!(head.matches("X-Content-Type-Options").count(), 1, "{head}");
    }

    #[test]
    fn own_type_and_cache_control_win() {
        let (head, _) = ask("", "Content-Type: text/x\r\nCache-Control: public\r\n");
        assert_eq!(head.matches("\r\nContent-Type:").count(), 1);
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
