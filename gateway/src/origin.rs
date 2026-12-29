//! Запрос с чужого сайта (`csrf_protection`): браузер сам говорит, чья
//! страница его послала, — `Sec-Fetch-Site`, а у старых браузеров и по HTTP
//! без TLS — `Origin`. Изменяющий запрос и открытие WebSocket с чужой страницы
//! до программы не доходят: cookie посетителя уехала бы вместе с ними.
//!
//! Без обоих заголовков запрос проходит: так ходят вебхуки и программы, а не
//! браузеры, и чужих cookie у них нет.

use wsos_http1::{Method, Request};

/// Имя и порт без порта по умолчанию.
fn authority(value: &str, https: Option<bool>) -> (&str, &str) {
    let (host, port) = match value.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => (h, p),
        _ => (value, ""),
    };
    let usual = match https {
        Some(true) => port == "443",
        Some(false) => port == "80",
        None => port == "443" || port == "80",
    };
    (host, if usual { "" } else { port })
}

/// `Origin` — этот же сайт: то же имя, что в `Host`, или другое имя того же
/// сервера (`own`), и тот же порт. Страница по HTTP для запроса по HTTPS —
/// чужая: её мог подменить любой по дороге.
fn same(origin: &str, host: &str, https: bool, own: impl Fn(&str) -> bool) -> bool {
    let (secure, rest) = match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return false,
    };
    if https && !secure {
        return false;
    }
    let (name, port) = authority(rest, Some(secure));
    let (asked, asked_port) = authority(host, None);
    !name.is_empty() && port == asked_port && (name.eq_ignore_ascii_case(asked) || own(name))
}

/// Отклонить ли запрос. `https` — клиент пришёл по TLS; `beside` — на том же
/// домене есть сайты других программ, и страница соседа — тоже чужая;
/// `own` — имя принадлежит этому же серверу манифеста.
pub fn foreign(
    request: &Request,
    head: &[u8],
    https: bool,
    beside: bool,
    own: impl Fn(&str) -> bool,
) -> bool {
    let reads = matches!(request.method, Method::Get | Method::Head | Method::Options);
    if reads && !request.websocket {
        return false;
    }
    let text = |name: &[u8]| {
        request
            .header(head, name)
            .map(|v| core::str::from_utf8(v).unwrap_or("?").trim())
    };
    let origin = text(b"origin");
    if origin.is_some_and(|o| same(o, text(b"host").unwrap_or(""), https, own)) {
        return false;
    }
    match text(b"sec-fetch-site") {
        // `none` — сам посетитель: закладка, повтор страницы.
        Some("same-origin" | "none") => false,
        Some("same-site") => beside,
        Some(_) => true,
        None => origin.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn ask(line: &str, fields: &str, https: bool, beside: bool) -> bool {
        let head = format!("{line} HTTP/1.1\r\nHost: shop.test\r\n{fields}\r\n");
        let request = wsos_http1::parse_request(head.as_bytes()).unwrap();
        foreign(&request, head.as_bytes(), https, beside, |n| n == "www.shop.test")
    }

    #[test]
    fn the_browser_names_the_site() {
        for (site, beside, refused) in [
            ("same-origin", true, false),
            ("none", true, false),
            ("same-site", false, false),
            ("same-site", true, true),
            ("cross-site", false, true),
            ("something-new", false, true),
        ] {
            let field = format!("Sec-Fetch-Site: {site}\r\n");
            for method in ["POST", "PUT", "PATCH", "DELETE", "MKCOL"] {
                assert_eq!(ask(&format!("{method} /"), &field, true, beside), refused, "{method} {site}");
            }
            for method in ["GET", "HEAD", "OPTIONS"] {
                assert!(!ask(&format!("{method} /"), &field, true, beside), "{method} {site}");
            }
        }
    }

    #[test]
    fn without_it_the_origin_decides() {
        for (origin, https, refused) in [
            ("https://shop.test", true, false),
            ("https://SHOP.test:443", true, false),
            ("https://www.shop.test", true, false),
            ("http://shop.test", false, false),
            // TLS снял балансировщик перед машиной.
            ("https://shop.test", false, false),
            ("http://shop.test", true, true),
            ("https://shop.test:8443", true, true),
            ("https://shop.test.evil.test", true, true),
            ("https://evil.test", true, true),
            ("https://", true, true),
            ("null", true, true),
        ] {
            let field = format!("Origin: {origin}\r\n");
            assert_eq!(ask("POST /", &field, https, true), refused, "{origin} {https}");
        }
    }

    /// Другое имя того же сервера — свой сайт, даже если домены разные.
    #[test]
    fn another_name_of_the_server_is_own() {
        let fields = "Origin: https://www.shop.test\r\nSec-Fetch-Site: cross-site\r\n";
        assert!(!ask("POST /", fields, true, true));
    }

    #[test]
    fn programs_without_a_browser_pass() {
        assert!(!ask("POST /hook", "", true, true));
        assert!(!ask("POST /hook", "Cookie: a=1\r\n", true, true));
    }

    #[test]
    fn a_websocket_is_checked_too() {
        let ws = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
        assert!(ask("GET /ws", &format!("{ws}Origin: https://evil.test\r\n"), true, false));
        assert!(!ask("GET /ws", &format!("{ws}Origin: https://shop.test\r\n"), true, false));
        assert!(!ask("GET /ws", ws, true, false));
    }
}
