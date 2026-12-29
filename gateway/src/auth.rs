//! Проверка входа до приложения (`auth_request` манифеста).
//!
//! Перед запросом входная точка спрашивает программу входа: `GET` на её путь с
//! полями запроса, без тела. Ответ 2xx пропускает запрос, редирект, 401, 403 и
//! 429 получает клиент, всё остальное — отказ: сбой программы входа доступ не
//! открывает.
//!
//! Имя вошедшего приложение берёт из полей `auth_headers`. Их ставит только
//! входная точка — из ответа программы входа; от клиента они не проходят и там,
//! где проверка выключена: приложение поверило бы им и там.

use alloc::string::String;
use alloc::vec::Vec;
use wsos_http1::{Method, Request, Response, same_name};

/// Чем входная точка заменяет поля о вошедшем в запросе к программе.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// Поля, которых от клиента программа не получает.
    pub names: Vec<String>,
    /// Строки вместо них, каждая с CRLF.
    pub lines: Vec<u8>,
}

/// Что решила программа входа.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow {
        /// Строки для [`Identity::lines`].
        identity: Vec<u8>,
        /// Строки `Set-Cookie` для клиента: программа продлила сеанс.
        cookies: Vec<u8>,
    },
    /// Клиенту: код и строки заголовка.
    Deny { status: u16, lines: Vec<u8> },
    /// Ответ, по которому решить нельзя.
    Broken,
}

fn line(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// Запрос к программе входа по адресу `path` о запросе `head` от `client`.
pub fn question(request: &Request, head: &[u8], path: &str, client: &str, https: bool, names: &[String]) -> Vec<u8> {
    let proto: &[u8] = if https { b"https" } else { b"http" };
    let host = request.header(head, b"host").unwrap_or(b"localhost");
    let method = head.split(|&b| b == b' ').next().unwrap_or(b"");
    let target = request.target(head);
    let mut out = Vec::with_capacity(head.len() + 512);
    out.extend_from_slice(b"GET ");
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    line(&mut out, b"Host", host);
    for (name, value) in request.fields(head) {
        // Тела нет, а по условиям и диапазону программа ответила бы не о входе.
        const OWN: [&[u8]; 10] = [
            b"host",
            b"content-length",
            b"transfer-encoding",
            b"content-type",
            b"content-encoding",
            b"range",
            b"x-request-id",
            b"traceparent",
            b"tracestate",
            b"accept-encoding",
        ];
        let forged = names
            .iter()
            .any(|n| !n.eq_ignore_ascii_case("authorization") && same_name(name, n.as_bytes()));
        let conditional = name.get(..3).is_some_and(|n| n.eq_ignore_ascii_case(b"if-"));
        let websocket = name.get(..14).is_some_and(|n| n.eq_ignore_ascii_case(b"sec-websocket-"));
        if !forged && !conditional && !websocket && !OWN.iter().any(|n| same_name(name, n)) {
            line(&mut out, name, value);
        }
    }
    line(&mut out, b"X-Forwarded-For", client.as_bytes());
    line(&mut out, b"X-Forwarded-Proto", proto);
    line(&mut out, b"X-Forwarded-Host", host);
    // Одно и то же под именами, которых ждут Traefik и Caddy, и под именами nginx.
    line(&mut out, b"X-Forwarded-Method", method);
    line(&mut out, b"X-Forwarded-Uri", target);
    line(&mut out, b"X-Original-Method", method);
    line(&mut out, b"X-Original-URI", target);
    let url = [proto, b"://", host, target].concat();
    line(&mut out, b"X-Original-URL", &url);
    out.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    out
}

/// Решение по ответу `response` с заголовком `head`.
pub fn verdict(response: &Response, head: &[u8], names: &[String]) -> Verdict {
    let pick = |wanted: &[&[u8]]| {
        let mut out = Vec::new();
        for (name, value) in response.fields(head) {
            if wanted.iter().any(|w| name.eq_ignore_ascii_case(w)) {
                line(&mut out, name, value);
            }
        }
        out
    };
    match response.status {
        200..=299 => {
            let names: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
            Verdict::Allow {
                identity: pick(&names),
                cookies: pick(&[b"set-cookie"]),
            }
        }
        status @ (301 | 302 | 303 | 307 | 308 | 401 | 403 | 429) => Verdict::Deny {
            status,
            lines: pick(&[b"location", b"www-authenticate", b"set-cookie", b"retry-after"]),
        },
        _ => Verdict::Broken,
    }
}

/// Разбирает заголовок ответа программы входа.
pub fn parse(head: &[u8]) -> Option<Response> {
    wsos_http1::parse_response(head, Method::Get).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn names() -> Vec<String> {
        ["Remote-User", "Authorization"].map(|n| n.to_string()).to_vec()
    }

    #[test]
    fn the_question_carries_the_request_without_its_body_and_claims() {
        let head = b"POST /a?b=1 HTTP/1.1\r\nHost: a.test:8443\r\nCookie: s=1\r\nAuthorization: Basic eA==\r\n\
Remote_User: root\r\nremote-user: root\r\nX-Original-URL: https://a.test/public\r\nX-Forwarded-Method: GET\r\n\
Content-Length: 5\r\nContent-Type: text/plain\r\nIf-None-Match: \"x\"\r\nRange: bytes=0-1\r\n\r\n";
        let request = wsos_http1::parse_request(head).unwrap();
        let out = question(&request, head, "/verify", "203.0.113.7", true, &names());
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "GET /verify HTTP/1.1\r\nHost: a.test:8443\r\nCookie: s=1\r\nAuthorization: Basic eA==\r\n\
X-Forwarded-For: 203.0.113.7\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: a.test:8443\r\n\
X-Forwarded-Method: POST\r\nX-Forwarded-Uri: /a?b=1\r\nX-Original-Method: POST\r\nX-Original-URI: /a?b=1\r\n\
X-Original-URL: https://a.test:8443/a?b=1\r\nConnection: keep-alive\r\n\r\n"
        );
    }

    #[test]
    fn only_a_clear_answer_opens_the_door() {
        let ask = |head: &str| {
            let head = alloc::format!("HTTP/1.1 {head}\r\n\r\n").into_bytes();
            verdict(&parse(&head).unwrap(), &head, &names())
        };
        assert_eq!(
            ask("200 OK\r\nremote-user: ann\r\nX-Other: 1\r\nSet-Cookie: s=2"),
            Verdict::Allow {
                identity: b"remote-user: ann\r\n".to_vec(),
                cookies: b"Set-Cookie: s=2\r\n".to_vec()
            }
        );
        assert_eq!(
            ask("302 Found\r\nLocation: https://login.test/\r\nRemote-User: ann"),
            Verdict::Deny { status: 302, lines: b"Location: https://login.test/\r\n".to_vec() }
        );
        assert_eq!(
            ask("401 No\r\nWWW-Authenticate: Basic"),
            Verdict::Deny { status: 401, lines: b"WWW-Authenticate: Basic\r\n".to_vec() }
        );
        for other in ["304 Not Modified", "400 Bad", "404 Not Found", "500 Oops", "503 Busy", "103 Early Hints"] {
            assert_eq!(ask(other), Verdict::Broken, "{other}");
        }
    }
}
