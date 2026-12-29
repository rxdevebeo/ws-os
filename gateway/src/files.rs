//! Ответ файлом выпуска (п. 2): тип по имени, готовый сжатый
//! вариант по `Accept-Encoding`, условные запросы и один
//! диапазон `Range`. Здесь только заголовки: сам файл находит и
//! держит ядро.

use crate::conditional;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::ops::Range;
use wsos_http1::{Method, Request};

/// Типы по расширению — нужное из `mime.types` nginx и то, чего в нём нет
/// (`mjs`, `avif`, `wasm`, `map`).
const TYPES: &[(&str, &str)] = &[
    ("html", "text/html; charset=utf-8"),
    ("htm", "text/html; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("js", "text/javascript; charset=utf-8"),
    ("mjs", "text/javascript; charset=utf-8"),
    ("json", "application/json"),
    ("map", "application/json"),
    ("webmanifest", "application/manifest+json"),
    ("jsonld", "application/ld+json"),
    ("txt", "text/plain; charset=utf-8"),
    ("md", "text/markdown; charset=utf-8"),
    ("csv", "text/csv; charset=utf-8"),
    ("ics", "text/calendar; charset=utf-8"),
    ("vtt", "text/vtt; charset=utf-8"),
    ("xml", "text/xml; charset=utf-8"),
    ("xhtml", "application/xhtml+xml"),
    ("rss", "application/rss+xml"),
    ("atom", "application/atom+xml"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("apng", "image/apng"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("avif", "image/avif"),
    ("ico", "image/x-icon"),
    ("bmp", "image/bmp"),
    ("tif", "image/tiff"),
    ("tiff", "image/tiff"),
    ("woff", "font/woff"),
    ("woff2", "font/woff2"),
    ("ttf", "font/ttf"),
    ("otf", "font/otf"),
    ("eot", "application/vnd.ms-fontobject"),
    ("wasm", "application/wasm"),
    ("pdf", "application/pdf"),
    ("rtf", "application/rtf"),
    ("zip", "application/zip"),
    ("gz", "application/gzip"),
    ("7z", "application/x-7z-compressed"),
    ("mp3", "audio/mpeg"),
    ("m4a", "audio/mp4"),
    ("ogg", "audio/ogg"),
    ("oga", "audio/ogg"),
    ("opus", "audio/ogg"),
    ("wav", "audio/wav"),
    ("flac", "audio/flac"),
    ("mp4", "video/mp4"),
    ("m4v", "video/mp4"),
    ("webm", "video/webm"),
    ("ogv", "video/ogg"),
    ("mov", "video/quicktime"),
    ("m3u8", "application/vnd.apple.mpegurl"),
    ("ts", "video/mp2t"),
];

/// `Content-Type` по имени файла; незнакомое — `application/octet-stream`.
pub fn content_type(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext,
        _ => "",
    };
    TYPES
        .iter()
        .find(|(e, _)| e.eq_ignore_ascii_case(ext))
        .map_or("application/octet-stream", |(_, t)| t)
}

/// Готовые сжатые варианты: окончание имени и `Content-Encoding`. Порядок —
/// предпочтение: `br` меньше.
pub const ENCODINGS: [(&str, &str); 2] = [(".br", "br"), (".gz", "gzip")];

/// Варианты картинки рядом с ней (`photo.jpg.avif`): окончание имени и тип,
/// который браузер называет в `Accept`. Берётся самый короткий файл.
pub const IMAGES: [(&str, &str); 2] = [(".avif", "image/avif"), (".webp", "image/webp")];

/// У картинки `name` могут быть варианты [`IMAGES`].
pub fn has_images(name: &str) -> bool {
    let end = name.rsplit_once('.').map_or("", |(_, end)| end);
    ["jpg", "jpeg", "png"].iter().any(|e| end.eq_ignore_ascii_case(e))
}

/// Что берёт клиент: [`ENCODINGS`], за ними [`IMAGES`].
pub type Accepted = [bool; 4];

/// От чего зависит ответ, биты [`Asset::vary`]: `Accept-Encoding` и `Accept`.
pub const BY_ENCODING: u8 = 1;
pub const BY_IMAGE: u8 = 2;

/// Вес `q` не ноль; неразборчивый — как ноль: лучше отдать без сжатия.
fn wanted(params: &[u8]) -> bool {
    params.split(|&b| b == b';').skip(1).all(|p| {
        let p = p.trim_ascii();
        match p.strip_prefix(b"q=").or_else(|| p.strip_prefix(b"Q=")) {
            Some(q) => {
                q.iter().all(|b| b.is_ascii_digit() || *b == b'.')
                    && q.iter().any(|b| (b'1'..=b'9').contains(b))
            }
            None => true,
        }
    })
}

/// Какие варианты файла клиент принимает.
pub fn accepted(request: &Request, head: &[u8]) -> Accepted {
    let [br, gzip] = compressions(request, head);
    // Только названные прямо: `image/*` и `*/*` шлют и те, кто AVIF не знает.
    let image = |kind: &str| {
        request
            .fields(head)
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"accept"))
            .flat_map(|(_, v)| v.split(|&b| b == b','))
            .any(|item| {
                let name = item.split(|&b| b == b';').next().unwrap_or(item).trim_ascii();
                name.eq_ignore_ascii_case(kind.as_bytes()) && wanted(item)
            })
    };
    [br, gzip, image(IMAGES[0].1), image(IMAGES[1].1)]
}

/// Какие из [`ENCODINGS`] клиент принимает.
fn compressions(request: &Request, head: &[u8]) -> [bool; 2] {
    let mut named = [None; 2];
    let mut any = false;
    let items = request
        .fields(head)
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"accept-encoding"))
        .flat_map(|(_, v)| v.split(|&b| b == b','));
    for item in items {
        let name = item
            .split(|&b| b == b';')
            .next()
            .unwrap_or(item)
            .trim_ascii();
        let on = wanted(item);
        if name == b"*" {
            any = on;
        }
        let name = if name.eq_ignore_ascii_case(b"x-gzip") {
            b"gzip"
        } else {
            name
        };
        for (slot, (_, encoding)) in named.iter_mut().zip(ENCODINGS) {
            if name.eq_ignore_ascii_case(encoding.as_bytes()) {
                *slot = Some(on);
            }
        }
    }
    named.map(|n| n.unwrap_or(any))
}

/// Файл, которым отвечают.
pub struct Asset<'a> {
    /// Имя без окончания сжатого варианта: по нему — тип.
    pub name: &'a str,
    pub len: u64,
    /// Сильный тег с кавычками.
    pub etag: &'a str,
    /// Выбран сжатый вариант.
    pub encoding: Option<&'static str>,
    /// Рядом есть варианты: [`BY_ENCODING`], [`BY_IMAGE`].
    pub vary: u8,
    pub cache_control: &'a str,
}

/// Заголовок ответа и какие байты файла слать.
pub struct Reply {
    pub head: Vec<u8>,
    pub body: Range<u64>,
}

/// Диапазон запроса.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    /// Нет, не разобран или несколько: файл целиком (RFC 9110, 14.2).
    Whole,
    Bytes(Range<u64>),
    /// За концом файла: 416.
    Outside,
}

/// Число из `Range`; больше `u64` — за концом любого файла.
fn number(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(s.iter().fold(0u64, |n, b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    }))
}

fn parse_range(value: &[u8], len: u64) -> Part {
    let spec = match value.iter().position(|&b| b == b'=') {
        Some(i) if value[..i].trim_ascii().eq_ignore_ascii_case(b"bytes") => {
            value[i + 1..].trim_ascii()
        }
        _ => return Part::Whole,
    };
    // Несколько диапазонов (`,`) — не число: файл целиком.
    let Some(dash) = spec.iter().position(|&b| b == b'-') else {
        return Part::Whole;
    };
    let (first, last) = (&spec[..dash], &spec[dash + 1..]);
    let range = match (first.is_empty(), last.is_empty()) {
        (true, true) => return Part::Whole,
        (true, false) => match number(last) {
            Some(n) => len.saturating_sub(n)..len,
            None => return Part::Whole,
        },
        (false, true) => match number(first) {
            Some(a) => a..len,
            None => return Part::Whole,
        },
        (false, false) => match (number(first), number(last)) {
            (Some(a), Some(b)) if a <= b => a..b.saturating_add(1).min(len),
            _ => return Part::Whole,
        },
    };
    if range.start < range.end {
        Part::Bytes(range)
    } else {
        Part::Outside
    }
}

/// Диапазон с учётом `If-Range`: другой тег (или дата — у файлов выпуска её
/// нет) — файл изменился, отдаётся целиком. Сравнение сильное.
fn range(request: &Request, head: &[u8], asset: &Asset) -> Part {
    let mut values = request
        .fields(head)
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"range"))
        .map(|(_, v)| v);
    let (Some(value), None) = (values.next(), values.next()) else {
        return Part::Whole;
    };
    // `Range` определён только для GET.
    if request.method != Method::Get
        || request
            .header(head, b"if-range")
            .is_some_and(|tag| tag.trim_ascii() != asset.etag.as_bytes())
    {
        return Part::Whole;
    }
    parse_range(value, asset.len)
}

/// Пишет в заголовок текстом: `Vec<u8>` не умеет `write!` без `std`.
struct Text<'a>(&'a mut Vec<u8>);

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Ответ на `GET` или `HEAD`. `extra` — строки `add_header`: своё
/// `Cache-Control` и `Content-Type` блока заменяют здешние.
pub fn reply(request: &Request, head: &[u8], asset: &Asset, extra: &[u8]) -> Reply {
    let own = |name: &str| {
        !extra
            .split(|&b| b == b'\n')
            .filter_map(|line| line.split(|&b| b == b':').next())
            .any(|n| n.eq_ignore_ascii_case(name.as_bytes()))
    };
    // Условие проверяется раньше диапазона (RFC 9110, 13.2.2): 304 — с
    // заголовками целого ответа (`ETag`, `Cache-Control`, `add_header`), а
    // не 416 без них (аудит 2026-12-16, L7).
    let unchanged = conditional::matches(request, head, asset.etag.as_bytes());
    let part = if unchanged {
        Part::Whole
    } else {
        range(request, head, asset)
    };
    let mut out = Vec::with_capacity(512);
    let mut w = Text(&mut out);
    let (status, body) = match &part {
        Part::Whole => ("200 OK", 0..asset.len),
        Part::Bytes(r) => ("206 Partial Content", r.clone()),
        Part::Outside => ("416 Range Not Satisfiable", 0..0),
    };
    let _ = write!(w, "HTTP/1.1 {status}\r\n");
    match &part {
        Part::Whole => {}
        Part::Bytes(r) => {
            let _ = write!(
                w,
                "Content-Range: bytes {}-{}/{}\r\n",
                r.start,
                r.end - 1,
                asset.len
            );
        }
        Part::Outside => {
            let _ = write!(w, "Content-Range: bytes */{}\r\n", asset.len);
        }
    }
    let _ = write!(w, "Content-Length: {}\r\n", body.end - body.start);
    if part != Part::Outside {
        if own("content-type") {
            let _ = write!(w, "Content-Type: {}\r\n", content_type(asset.name));
        }
        if let Some(e) = asset.encoding {
            let _ = write!(w, "Content-Encoding: {e}\r\n");
        }
        if own("cache-control") {
            let _ = write!(w, "Cache-Control: {}\r\n", asset.cache_control);
        }
        let _ = write!(w, "ETag: {}\r\n", asset.etag);
    }
    let vary = match (asset.vary & BY_ENCODING != 0, asset.vary & BY_IMAGE != 0) {
        (false, false) => "",
        (true, false) => "Vary: Accept-Encoding\r\n",
        (false, true) => "Vary: Accept\r\n",
        (true, true) => "Vary: Accept-Encoding, Accept\r\n",
    };
    let _ = w.write_str(vary);
    let _ = w.write_str("Accept-Ranges: bytes\r\n");
    if part != Part::Outside {
        out.extend_from_slice(extra);
    }
    out.extend_from_slice(b"\r\n");
    if unchanged {
        return Reply {
            head: conditional::not_modified_head(&out),
            body: 0..0,
        };
    }
    Reply {
        head: out,
        body: if request.method == Method::Head {
            0..0
        } else {
            body
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    fn ask(method: &str, fields: &str, extra: &str) -> (String, Range<u64>) {
        let head = format!("{method} /a.js HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let request = wsos_http1::parse_request(head.as_bytes()).unwrap();
        let asset = Asset {
            name: "/app/public/a.js",
            len: 100,
            etag: "\"abc\"",
            encoding: None,
            vary: BY_ENCODING,
            cache_control: "no-cache",
        };
        let r = reply(&request, head.as_bytes(), &asset, extra.as_bytes());
        (String::from_utf8(r.head).unwrap(), r.body)
    }

    #[test]
    fn types() {
        assert_eq!(content_type("/x/index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("/x/A.PNG"), "image/png");
        assert_eq!(content_type("/x/a.tar.gz"), "application/gzip");
        for p in ["/x.js/noext", "/x/.js", "/x/a.", "/x/a.unknown"] {
            assert_eq!(content_type(p), "application/octet-stream", "{p}");
        }
        for (i, (e, _)) in TYPES.iter().enumerate() {
            assert!(!TYPES[..i].iter().any(|(x, _)| x == e), "{e}");
        }
    }

    #[test]
    fn encodings() {
        let on = |v: &str| {
            let head = format!("GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: {v}\r\n\r\n");
            let request = wsos_http1::parse_request(head.as_bytes()).unwrap();
            compressions(&request, head.as_bytes())
        };
        assert_eq!(on("gzip, deflate, br, zstd"), [true, true]);
        assert_eq!(on("GZIP;q=0.5"), [false, true]);
        assert_eq!(on("x-gzip"), [false, true]);
        assert_eq!(on("br;q=0, *"), [false, true]);
        assert_eq!(on("br; q=0.000, gzip ; q=1"), [false, true]);
        assert_eq!(on("gzip;q=x"), [false, false]);
        assert_eq!(on("identity"), [false, false]);
        assert_eq!(on("*;q=0"), [false, false]);
        assert_eq!(on(""), [false, false]);
    }

    #[test]
    fn images() {
        let on = |v: &str| {
            let head = format!("GET / HTTP/1.1\r\nHost: a\r\nAccept: {v}\r\n\r\n");
            let request = wsos_http1::parse_request(head.as_bytes()).unwrap();
            let [_, _, avif, webp] = accepted(&request, head.as_bytes());
            [avif, webp]
        };
        assert_eq!(on("image/avif,image/webp,image/apng,*/*;q=0.8"), [true, true]);
        assert_eq!(on("text/html, Image/WebP;q=0.9"), [false, true]);
        assert_eq!(on("image/avif;q=0, image/webp"), [false, true]);
        assert_eq!(on("image/*, */*"), [false, false]);
        assert!(has_images("/a/b.JPG") && has_images("x.png"));
        assert!(!has_images("a.svg") && !has_images("jpg") && !has_images("a.jpg.avif"));
        assert_eq!(content_type("/a/b.jpg.avif"), "image/avif");
        assert_eq!(content_type("/a/b.jpg.webp"), "image/webp");
    }

    #[test]
    fn whole() {
        let (head, body) = ask("GET", "", "X-A: 1\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n"));
        assert!(head.ends_with("Accept-Ranges: bytes\r\nX-A: 1\r\n\r\n"));
        assert!(head.contains("Vary: Accept-Encoding\r\n") && head.contains("ETag: \"abc\"\r\n"));
        assert_eq!(body, 0..100);
        let (head, body) = ask("HEAD", "Range: bytes=0-1\r\n", "");
        assert!(head.starts_with("HTTP/1.1 200 ") && head.contains("Content-Length: 100\r\n"));
        assert_eq!(body, 0..0);
    }

    #[test]
    fn add_header_replaces_own() {
        let (head, _) = ask("GET", "", "cache-control: public\r\nContent-Type: a/b\r\n");
        assert_eq!(
            head.to_ascii_lowercase().matches("cache-control").count(),
            1
        );
        assert_eq!(head.matches("Content-Type").count(), 1);
    }

    #[test]
    fn conditions() {
        let (head, body) = ask(
            "GET",
            "If-None-Match: W/\"abc\"\r\nRange: bytes=0-1\r\n",
            "X-A: 1\r\n",
        );
        assert!(head.starts_with("HTTP/1.1 304 "));
        assert!(
            !head.contains("Content-") && head.contains("ETag: \"abc\"") && head.contains("X-A: 1")
        );
        assert_eq!(body, 0..0);
        // Диапазон за концом файла: всё равно 304 с заголовками целого (L7).
        let (head, _) = ask(
            "GET",
            "If-None-Match: \"abc\"\r\nRange: bytes=500-\r\n",
            "X-A: 1\r\n",
        );
        assert!(head.starts_with("HTTP/1.1 304 "), "{head}");
        assert!(
            head.contains("ETag: \"abc\"")
                && head.contains("Cache-Control: no-cache")
                && head.contains("X-A: 1"),
            "{head}"
        );
        assert!(ask("HEAD", "If-None-Match: *\r\n", "").0.contains(" 304 "));
        assert!(
            ask("GET", "If-None-Match: \"x\"\r\n", "")
                .0
                .contains(" 200 ")
        );
        // Даты у файлов нет: условие по дате не действует.
        let since = "If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n";
        assert!(ask("GET", since, "").0.contains(" 200 "));
    }

    #[test]
    fn ranges() {
        for (v, want) in [
            ("bytes=0-0", 0..1),
            ("bytes=10-19", 10..20),
            ("bytes=90-", 90..100),
            ("bytes=90-999", 90..100),
            ("BYTES= -5", 95..100),
            ("bytes=-999", 0..100),
            ("bytes=0-99999999999999999999999", 0..100),
        ] {
            let (head, body) = ask("GET", &format!("Range: {v}\r\n"), "");
            assert!(head.starts_with("HTTP/1.1 206 "), "{v}");
            assert!(head.contains(&format!(
                "Content-Range: bytes {}-{}/100\r\nContent-Length: {}\r\n",
                want.start,
                want.end - 1,
                want.end - want.start
            )));
            assert_eq!(body, want, "{v}");
        }
        for v in ["bytes=100-", "bytes=-0", "bytes=99999999999999999999999-"] {
            let (head, body) = ask("GET", &format!("Range: {v}\r\n"), "X-A: 1\r\n");
            assert!(head.starts_with("HTTP/1.1 416 "), "{v}");
            assert!(head.contains("Content-Range: bytes */100\r\nContent-Length: 0\r\n"));
            assert!(!head.contains("Cache-Control") && !head.contains("X-A"));
            assert_eq!(body, 0..0);
        }
        for v in [
            "bytes=0-1,5-6",
            "bytes=5-4",
            "bytes=-",
            "bytes=a-b",
            "items=0-1",
            "bytes",
            "",
        ] {
            let (head, body) = ask("GET", &format!("Range: {v}\r\n"), "");
            assert!(head.starts_with("HTTP/1.1 200 "), "{v}");
            assert_eq!(body, 0..100);
        }
        let two = "Range: bytes=0-1\r\nRange: bytes=2-3\r\n";
        assert_eq!(ask("GET", two, "").1, 0..100);
    }

    #[test]
    fn if_range() {
        let r = |tag: &str| {
            ask(
                "GET",
                &format!("Range: bytes=0-1\r\nIf-Range: {tag}\r\n"),
                "",
            )
            .1
        };
        assert_eq!(r("\"abc\""), 0..2);
        for tag in ["W/\"abc\"", "\"old\"", "Sun, 06 Nov 1994 08:49:37 GMT"] {
            assert_eq!(r(tag), 0..100, "{tag}");
        }
    }
}
