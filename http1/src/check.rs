//! Проверки разбора на случайных входах для фаззера и тестов. Расхождение —
//! паника с описанием. Первый байт входа выбирает проверку:
//!
//! - 0: тело chunked, собранное из входа, с мусором после него: [`Chunked`]
//!   находит ровно его конец при любом разбиении на порции;
//! - 1: произвольные байты как тело chunked: результат не зависит от
//!   разбиения (целиком и по байту — одно и то же);
//! - 2: произвольные байты как заголовок запроса; 3 — запрос из словаря
//!   опасных строк заголовка, с независимой моделью правил длины тела;
//! - 4: произвольные байты как заголовок ответа; 5 — ответ из словаря.
//!
//! Для принятого заголовка перезаписанный (к апстриму или клиенту)
//! разбирается снова, и границы тела у него те же.

use crate::{
    Body, Chunked, Method, REWRITE_SLACK, Reject, Request, head_len, parse_request, parse_response,
};

/// Перезаписанный заголовок — ровно один заголовок (пустая строка только в
/// конце) и не длиннее исходного больше чем на [`REWRITE_SLACK`].
fn one_head(out: &[u8], from: &[u8]) {
    assert_eq!(
        out.windows(4).position(|w| w == b"\r\n\r\n"),
        Some(out.len() - 4),
        "not one head: {out:?}"
    );
    assert!(
        out.len() <= from.len() + REWRITE_SLACK,
        "rewritten head grew by {}",
        out.len() - from.len()
    );
}
use alloc::vec::Vec;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 6 {
        0 => chunked_built(rest),
        1 => chunked_split(rest),
        2 => request(rest),
        3 => request_built(rest),
        4 => response(rest, Method::Get),
        _ => response_built(rest),
    }
}

/// Подаёт `buf` порциями, длины которых берутся из `cuts`; возвращает
/// результат и смещение конца тела во всём `buf`.
fn feed_split(buf: &[u8], cuts: &mut Input) -> Result<Option<usize>, crate::ChunkedError> {
    let mut c = Chunked::new();
    let mut at = 0;
    while at < buf.len() {
        let n = (usize::from(cuts.byte() % 17) + 1).min(buf.len() - at);
        match c.feed(&buf[at..at + n])? {
            Some(k) => return Ok(Some(at + k)),
            None => at += n,
        }
    }
    Ok(None)
}

fn chunked_built(data: &[u8]) {
    let mut inp = Input(data);
    let mut body = Vec::new();
    let chunks = inp.byte() % 6;
    for _ in 0..chunks {
        let size = usize::from(inp.byte() % 40) + 1;
        // Заглавные и строчные цифры, ведущие нули.
        let hex = if inp.byte() % 2 == 0 {
            alloc::format!("{size:x}")
        } else {
            alloc::format!("0{size:X}")
        };
        body.extend_from_slice(hex.as_bytes());
        if inp.byte() % 3 == 0 {
            body.extend_from_slice(b";name=\"v a\"");
        }
        body.extend_from_slice(b"\r\n");
        for _ in 0..size {
            body.push(inp.byte());
        }
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"0\r\n");
    for _ in 0..inp.byte() % 3 {
        body.extend_from_slice(b"X-Trailer: 1\r\n");
    }
    body.extend_from_slice(b"\r\n");
    let end = body.len();
    // Мусор после тела — уже не тело (следующий запрос).
    body.extend_from_slice(b"GET / HTTP/1.1\r\n0\r\n\r\n");
    let got = feed_split(&body, &mut inp);
    assert_eq!(
        got,
        Ok(Some(end)),
        "chunked body of {end} bytes: {:?}",
        body
    );
}

fn chunked_split(data: &[u8]) {
    let (cuts, body) = data.split_at(data.len().min(8));
    let whole = Chunked::new().feed(body);
    let mut c = Chunked::new();
    let mut by_byte = Ok(None);
    for (i, b) in body.iter().enumerate() {
        match c.feed(core::slice::from_ref(b)) {
            Ok(Some(k)) => {
                by_byte = Ok(Some(i + k));
                break;
            }
            Ok(None) => {}
            Err(e) => {
                by_byte = Err(e);
                break;
            }
        }
    }
    assert_eq!(whole, by_byte, "chunked whole vs by byte: {body:?}");
    let split = feed_split(body, &mut Input(cuts));
    assert_eq!(whole, split, "chunked whole vs split: {body:?}");
    if let Ok(Some(end)) = whole {
        assert!(end <= body.len());
    }
}

/// Полей, которые программа за CGI или WSGI примет за `name`: знаки между
/// словами для неё одинаковы.
fn count_alike(head: &[u8], name: &str) -> usize {
    let alike = |l: &[u8]| {
        let field = l.split(|&b| b == b':').next().unwrap_or(b"");
        field.len() == name.len()
            && field.iter().zip(name.bytes()).all(|(&a, b)| match b {
                b'-' => !a.is_ascii_alphanumeric(),
                _ => a.eq_ignore_ascii_case(&b),
            })
    };
    head.split(|&b| b == b'\n').skip(1).filter(|l| alike(l)).count()
}

fn count_lines(head: &[u8], prefix: &[u8]) -> usize {
    head.split(|&b| b == b'\n')
        .filter(|l| l.len() >= prefix.len() && l[..prefix.len()].eq_ignore_ascii_case(prefix))
        .count()
}

/// Свойства принятого запроса: перезаписанный заголовок разбирается так же.
fn check_request(head: &[u8], req: &Request) {
    let mut out = Vec::new();
    let up = crate::Upstream {
        client: b"203.0.113.7",
        proto: b"https",
        deadline_unix_ms: Some(u64::MAX),
        keep_alive: head.len() % 2 == 0,
        http11: head.len() % 3 == 0,
            cut: &[],
            extra: b"",
    };
    req.write_upstream(head, &up, &mut out);
    one_head(&out, head);
    let again = parse_request(&out)
        .unwrap_or_else(|e| panic!("upstream head rejected ({e:?}): {out:?} from {head:?}"));
    assert_eq!(
        again.body, req.body,
        "body framing changed: {out:?} from {head:?}"
    );
    assert_eq!(again.method, req.method);
    // HTTP/1.0 уходит программе как 1.1 (`upstream_11`).
    assert_eq!(
        again.minor,
        if req.upstream_11(&up) { 1 } else { req.minor }
    );
    // Программа всегда получает ровно один годный Host.
    assert!(again.host, "upstream without Host: {out:?}");
    assert_eq!(count_lines(&out, b"host:"), 1, "one Host: {out:?}");
    assert_eq!(again.websocket, req.websocket, "websocket changed: {out:?}");
    assert!(
        again.websocket || again.keep_alive == (head.len() % 2 == 0),
        "upstream keep-alive: {out:?}"
    );
    assert!(
        !again.expect_continue,
        "Expect must not reach upstream: {out:?}"
    );
    assert_eq!(
        count_lines(&out, b"x-forwarded-for:"),
        1,
        "one X-Forwarded-For: {out:?}"
    );
    assert_eq!(
        count_lines(&out, b"x-forwarded-proto:"),
        1,
        "one X-Forwarded-Proto: {out:?}"
    );
    assert_eq!(
        count_lines(&out, b"x-wsos-deadline:"),
        1,
        "one X-WSOS-Deadline: {out:?}"
    );
    assert_eq!(
        count_lines(&out, b"connection:"),
        1,
        "one Connection: {out:?}"
    );
    assert_eq!(
        count_lines(&out, b"upgrade:"),
        usize::from(req.websocket),
        "Upgrade only for WebSocket: {out:?}"
    );
    for name in [
        &b"forwarded:"[..],
        b"x-real-ip:",
        b"x-original-url:",
        b"x-accel-redirect:",
        b"x-sendfile:",
        b"te:",
        b"keep-alive:",
        b"proxy-connection:",
        b"proxy:",
    ] {
        assert_eq!(
            count_lines(&out, name),
            0,
            "hop-by-hop {name:?} forwarded: {out:?}"
        );
    }
    for (name, n) in [
        ("x-forwarded-for", 1),
        ("x-forwarded-proto", 1),
        ("x-forwarded-host", 0),
        ("x-wsos-deadline", 1),
        ("x-real-ip", 0),
        ("x-original-url", 0),
        ("x-request-id", 0),
        ("proxy", 0),
        ("client-ip", 0),
        ("true-client-ip", 0),
        ("cf-connecting-ip", 0),
        ("x-client-ip", 0),
        ("x-host", 0),
    ] {
        assert_eq!(count_alike(&out, name), n, "forged {name}: {out:?}");
    }
}

fn request(data: &[u8]) {
    let mut head = data.to_vec();
    if !head.ends_with(b"\r\n\r\n") {
        head.extend_from_slice(b"\r\n\r\n");
    }
    let Ok(Some(len)) = head_len(&head) else {
        return;
    };
    head.truncate(len);
    if let Ok(req) = parse_request(&head) {
        check_request(&head, &req);
    }
}

/// Строки заголовка для словарных проверок: (строка, вклад в модель).
#[derive(Clone, Copy)]
enum Effect {
    None,
    Length(u64),
    LengthBad,
    Chunked,
    TeOther,
    Host,
    Bad,
    Close,
    KeepAlive,
    Expect,
    ExpectBad,
    Upgrade,
    UpgradeOther,
    ConnUpgrade,
}

const FIELDS: &[(&[u8], Effect)] = &[
    (b"Host: example.com", Effect::Host),
    (b"host:example.com", Effect::Host),
    (b"Host: [2001:db8::1]:8443", Effect::Host),
    (b"Host: 203.0.113.7:65535", Effect::Host),
    (b"Host:", Effect::Bad),
    (b"Host: x y", Effect::Bad),
    (b"Host: %", Effect::Bad),
    (b"Host: x/y", Effect::Bad),
    (b"Host: user@host", Effect::Bad),
    (b"Host: a:65536", Effect::Bad),
    (b"Content-Length: 5", Effect::Length(5)),
    (b"content-length:  12 ", Effect::Length(12)),
    (b"Content-Length: 0", Effect::Length(0)),
    (b"Content-Length: +5", Effect::LengthBad),
    (b"Content-Length: 5, 5", Effect::LengthBad),
    (b"Content-Length: 0x5", Effect::LengthBad),
    (b"Content-Length: 99999999999999999", Effect::LengthBad),
    (b"Content-Length:", Effect::LengthBad),
    (b"Transfer-Encoding: chunked", Effect::Chunked),
    (b"transfer-encoding: CHUNKED", Effect::Chunked),
    (b"Transfer-Encoding: gzip, chunked", Effect::TeOther),
    (b"Transfer-Encoding: identity", Effect::TeOther),
    (b"Transfer-Encoding: chunked, chunked", Effect::TeOther),
    (b"Transfer-Encoding: xchunked", Effect::TeOther),
    (b"Transfer-Encoding: chunked,", Effect::Bad),
    (b"Transfer-Encoding: ,chunked", Effect::Bad),
    (b"Transfer-Encoding :chunked", Effect::Bad),
    (b" Transfer-Encoding: chunked", Effect::Bad),
    (b"Transfer-Encoding\x0b: chunked", Effect::Bad),
    (b"X-Note: a\x00b", Effect::Bad),
    (b"Connection: close", Effect::Close),
    (b"Connection: keep-alive", Effect::KeepAlive),
    (b"Connection: x-secret", Effect::None),
    (b"Connection: content-length", Effect::Bad),
    (b"Connection: close, Transfer-Encoding", Effect::Bad),
    (b"X-Secret: dropped", Effect::None),
    (b"X-Forwarded-For: 10.0.0.1", Effect::None),
    (b"X_Forwarded_For: 10.0.0.1", Effect::None),
    (b"x.real_ip: 10.0.0.1", Effect::None),
    (b"X_WSOS-Deadline: 1", Effect::None),
    (b"Proxy: http://10.0.0.1", Effect::None),
    (b"Forwarded: for=10.0.0.1", Effect::None),
    (b"Keep-Alive: timeout=5", Effect::None),
    (b"TE: trailers", Effect::None),
    (b"Age: 10", Effect::None),
    (b"Cache-Control: s-maxage=5", Effect::None),
    (b"Expect: 100-continue", Effect::Expect),
    (b"Expect: something", Effect::ExpectBad),
    (b"Upgrade: websocket", Effect::Upgrade),
    (b"upgrade: WebSocket", Effect::Upgrade),
    (b"Upgrade: h2c", Effect::UpgradeOther),
    (b"Connection: Upgrade", Effect::ConnUpgrade),
    (b"Connection: keep-alive, upgrade", Effect::ConnUpgrade),
    (b"Accept: */*", Effect::None),
    (b"X-Unicode: \xd0\xbf\xd1\x80", Effect::None),
];

fn request_built(data: &[u8]) {
    let mut inp = Input(data);
    let methods: [(&[u8], Option<Method>); 4] = [
        (b"GET", Some(Method::Get)),
        (b"POST", Some(Method::Post)),
        (b"HEAD", Some(Method::Head)),
        (b"BREW", None),
    ];
    let (mname, method) = methods[usize::from(inp.byte() % 4)];
    let minor = inp.byte() % 2;
    let mut head = Vec::new();
    head.extend_from_slice(mname);
    head.extend_from_slice(b" /p?q=1 HTTP/1.");
    head.push(b'0' + minor);
    head.extend_from_slice(b"\r\n");
    let (mut lengths, mut length, mut length_bad, mut chunked, mut te_other, mut hosts) =
        (0, 0u64, false, 0, false, 0);
    let (mut bad, mut close, mut keep, mut expects, mut expect_bad) =
        (false, false, false, 0, false);
    let (mut upgrades, mut upgrade_other, mut conn_upgrade) = (0, false, false);
    for _ in 0..inp.byte() % 8 {
        if inp.is_empty() {
            break;
        }
        let (line, effect) = FIELDS[usize::from(inp.byte()) % FIELDS.len()];
        head.extend_from_slice(line);
        head.extend_from_slice(b"\r\n");
        match effect {
            Effect::None => {}
            Effect::Length(n) => {
                lengths += 1;
                length = n;
            }
            Effect::LengthBad => {
                lengths += 1;
                length_bad = true;
            }
            Effect::Chunked => chunked += 1,
            Effect::TeOther => te_other = true,
            Effect::Host => hosts += 1,
            Effect::Bad => bad = true,
            Effect::Close => close = true,
            Effect::KeepAlive => keep = true,
            Effect::Expect => expects += 1,
            Effect::ExpectBad => expect_bad = true,
            Effect::Upgrade => upgrades += 1,
            Effect::UpgradeOther => {
                upgrades += 1;
                upgrade_other = true;
            }
            Effect::ConnUpgrade => {
                conn_upgrade = true;
                if line
                    .windows(10)
                    .any(|w| w.eq_ignore_ascii_case(b"keep-alive"))
                {
                    keep = true;
                }
            }
        }
    }
    head.extend_from_slice(b"\r\n");
    let got = parse_request(&head);
    // Модель: отвергнут ли запрос и какая у него длина тела. Код отказа при
    // нескольких нарушениях зависит от порядка строк — сверяется только факт.
    // WebSocket: GET 1.1 без тела, один `Upgrade: websocket`, `upgrade` в
    // `Connection`, без `close` и без `Expect`.
    let websocket_ok = upgrades == 1
        && !upgrade_other
        && conn_upgrade
        && !close
        && method == Some(Method::Get)
        && minor == 1
        && chunked == 0
        && length == 0
        && expects == 0;
    let rejected = method.is_none()
        || bad
        || lengths > 1
        || length_bad
        || chunked > 1
        || te_other
        || (upgrades > 0 && !websocket_ok)
        || expect_bad
        || expects > 1
        || (lengths > 0 && chunked > 0)
        || (chunked > 0 && minor == 0)
        || hosts > 1
        || (minor == 1 && hosts == 0);
    match (&got, rejected) {
        (Err(_), true) => {}
        (Ok(req), false) => {
            let body = if chunked > 0 {
                Body::Chunked
            } else if length > 0 {
                Body::Length(length)
            } else {
                Body::None
            };
            assert_eq!(req.body, body, "body framing: {head:?}");
            let keep_alive = if minor == 1 { !close } else { keep && !close };
            assert_eq!(req.keep_alive, keep_alive, "keep-alive: {head:?}");
            assert_eq!(req.websocket, upgrades > 0, "websocket: {head:?}");
            check_request(&head, req);
        }
        _ => panic!("model says rejected={rejected}, parser {got:?}: {head:?}"),
    }
    if let Err(e) = got {
        assert_ne!(e, Reject::TooLarge, "small head too large: {head:?}");
    }
}

fn check_response(head: &[u8], method: Method) {
    let Ok(resp) = parse_response(head, method) else {
        return;
    };
    for keep in [false, true] {
        let mut out = Vec::new();
        resp.write_client(head, keep, &mut out);
        one_head(&out, head);
        let again = parse_response(&out, method)
            .unwrap_or_else(|e| panic!("client head rejected ({e:?}): {out:?}"));
        assert_eq!(
            again.body, resp.body,
            "response framing changed: {out:?} from {head:?}"
        );
        assert_eq!(again.status, resp.status);
        let connections = count_lines(&out, b"connection:");
        assert_eq!(
            connections,
            usize::from(!resp.informational()),
            "Connection lines: {out:?}"
        );
    }
    // Ответ из кэша: сохранённый заголовок, `Age` и `Connection` от
    // входной точки — разбирается с той же длиной тела, `Age` один.
    if !resp.informational() {
        let mut out = Vec::new();
        resp.write_stored(head, &mut out);
        out.extend_from_slice(b"Age: 5\r\nConnection: keep-alive\r\n\r\n");
        let again = parse_response(&out, method)
            .unwrap_or_else(|e| panic!("cached head rejected ({e:?}): {out:?}"));
        // Тело без длины хранится без разметки, `Content-Length` дописывает кэш.
        let body = match resp.body {
            Body::Chunked => Body::UntilClose,
            body => body,
        };
        assert_eq!(
            again.body, body,
            "cached response framing changed: {out:?} from {head:?}"
        );
        assert_eq!(again.status, resp.status);
        assert_eq!(count_lines(&out, b"age:"), 1, "Age lines: {out:?}");
        assert_eq!(
            count_lines(&out, b"connection:"),
            1,
            "Connection lines: {out:?}"
        );
    }
}

fn response(data: &[u8], method: Method) {
    let mut head = data.to_vec();
    if !head.ends_with(b"\r\n\r\n") {
        head.extend_from_slice(b"\r\n\r\n");
    }
    let Ok(Some(len)) = head_len(&head) else {
        return;
    };
    head.truncate(len);
    check_response(&head, method);
}

fn response_built(data: &[u8]) {
    let mut inp = Input(data);
    let statuses: [&[u8]; 6] = [
        b"200 OK",
        b"204 No Content",
        b"304 Not Modified",
        b"100 Continue",
        b"404 ",
        b"500 Oops x",
    ];
    let mut head = Vec::new();
    head.extend_from_slice(if inp.byte() % 2 == 0 {
        b"HTTP/1.1 "
    } else {
        b"HTTP/1.0 "
    });
    head.extend_from_slice(statuses[usize::from(inp.byte()) % statuses.len()]);
    head.extend_from_slice(b"\r\n");
    for _ in 0..inp.byte() % 6 {
        if inp.is_empty() {
            break;
        }
        head.extend_from_slice(FIELDS[usize::from(inp.byte()) % FIELDS.len()].0);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    let method = if inp.byte() % 4 == 0 {
        Method::Head
    } else {
        Method::Get
    };
    check_response(&head, method);
}

/// Разбор PROXY v1 и v2 (`http1/fuzz`, цель `proxy`): строку PROXY шлёт
/// терминатор TLS или доверенный балансировщик, и от неё зависит адрес
/// клиента для лимитов, решений и журнала (NGINX-CVES-2026-12-14, P0.2).
/// Первый байт выбирает вход:
///
/// - 0: байты как есть; 1: после подписи v2; 2: после `PROXY `;
/// - 3: заголовок v2, собранный [`crate::proxy_v2_tls`] из входа, и строка
///   v1 с теми же адресами: разбор возвращает собранное.
///
/// Для любого входа оба разборщика:
///
/// - не выходят за границы и пределы ([`crate::MAX_PROXY_V2`], 107 байт v1):
///   длина заголовка не больше входа, имя и TLV — внутри заголовка;
/// - не зависят от того, как пришли байты: на любом начале входа ответ —
///   «нужно больше» или тот же, что на всём входе, а байты после заголовка
///   ответа не меняют;
/// - отдают адрес IPv4 как IPv4, а не как `::ffff:a.b.c.d` (иначе клиент
///   обошёл бы списки и лимиты своего адреса).
pub fn proxy(data: &[u8]) {
    use alloc::vec::Vec;
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => proxy_raw(rest),
        1 => {
            let mut buf = Vec::from(&crate::PROXY_V2_SIGNATURE[..]);
            buf.extend_from_slice(rest);
            proxy_raw(&buf);
        }
        2 => {
            let mut buf = Vec::from(&b"PROXY "[..]);
            buf.extend_from_slice(rest);
            proxy_raw(&buf);
        }
        _ => proxy_built(rest),
    }
}

/// Результат разбора без различия версий: длина, заголовок, имя (v2).
type Parsed = Result<Option<(usize, crate::ProxyHeader, Option<core::ops::Range<usize>>)>, ()>;

fn parse_v1(buf: &[u8]) -> Parsed {
    crate::parse_proxy_v1(buf).map(|r| r.map(|(n, h)| (n, h, None)))
}

fn proxy_raw(buf: &[u8]) {
    let v1 = parse_v1(buf);
    let v2 = crate::parse_proxy_v2(buf);
    assert!(
        !(matches!(v1, Ok(Some(_))) && matches!(v2, Ok(Some(_)))),
        "both PROXY versions accepted one input"
    );
    proxy_parser(buf, parse_v1, 107);
    proxy_parser(buf, crate::parse_proxy_v2, crate::MAX_PROXY_V2);
    if let Ok(Some((n, _, _))) = v2 {
        for kind in 0..=u8::MAX {
            proxy_tlv(buf, n, kind);
        }
    }
    // Длина заголовка от вызывающего — любая: без выхода за `buf`.
    for total in [0, 15, 16, 28, 52, buf.len() / 2, buf.len(), usize::MAX] {
        for kind in [
            crate::PP2_TYPE_ALPN,
            crate::PP2_TYPE_AUTHORITY,
            crate::PP2_TYPE_UNIQUE_ID,
            crate::PP2_TYPE_SSL,
            crate::PP2_SUBTYPE_SSL_VERSION,
        ] {
            proxy_tlv(buf, total, kind);
        }
    }
}

fn proxy_tlv(buf: &[u8], total: usize, kind: u8) {
    if let Some(r) = crate::proxy_v2_tlv(buf, total, kind) {
        assert!(
            r.start >= 16 && r.start <= r.end && r.end <= total.min(buf.len()),
            "TLV {kind:#x} at {r:?} outside header of {total} (input {})",
            buf.len()
        );
    }
}

/// Инварианты одного разборщика на `buf`; `max` — предел заголовка.
fn proxy_parser(buf: &[u8], parse: fn(&[u8]) -> Parsed, max: usize) {
    let whole = parse(buf);
    if let Ok(Some((n, header, ref name))) = whole {
        assert!(
            n <= buf.len() && n <= max,
            "header of {n} bytes (input {}, limit {max})",
            buf.len()
        );
        if let Some(r) = name {
            assert!(
                r.start >= 16 && r.end <= n && (1..=255).contains(&r.len()),
                "authority {r:?} in header of {n}"
            );
        }
        if let crate::ProxyHeader::Tcp { addr, .. } = header {
            assert_eq!(addr, addr.to_canonical(), "IPv4 client as IPv6");
        }
        // Байты после заголовка ничего не меняют.
        assert_eq!(
            parse(&buf[..n]),
            whole,
            "bytes after the header changed the result"
        );
    }
    // Начало входа: «нужно больше» или тот же ответ, что на всём входе.
    for k in 0..buf.len().min(max + 2) {
        match parse(&buf[..k]) {
            Ok(None) => {}
            part => assert_eq!(part, whole, "prefix of {k} bytes and whole input differ"),
        }
    }
}

/// Значение TLV, которое кладёт [`crate::proxy_v2_tls`]: не пустое и не
/// длиннее 16 байт.
fn short_tlv(s: &[u8]) -> Option<&[u8]> {
    (!s.is_empty() && s.len() <= 16).then_some(s)
}

fn proxy_built(data: &[u8]) {
    use alloc::string::String;
    use core::net::IpAddr;
    let mut inp = Input(data);
    let addr = |inp: &mut Input| -> IpAddr {
        let kind = inp.byte();
        let mut b = [0u8; 16];
        for x in &mut b {
            *x = inp.byte();
        }
        match kind % 3 {
            0 => IpAddr::from([b[0], b[1], b[2], b[3]]),
            // IPv4 в записи IPv6: разбор должен вернуть IPv4.
            1 => IpAddr::from(core::net::Ipv4Addr::from([b[0], b[1], b[2], b[3]]).to_ipv6_mapped()),
            _ => IpAddr::from(b),
        }
    };
    let src = addr(&mut inp);
    let dst = addr(&mut inp);
    let sport = u16::from_be_bytes([inp.byte(), inp.byte()]);
    let dport = u16::from_be_bytes([inp.byte(), inp.byte()]);
    let text = |inp: &mut Input, max: u8| -> String {
        let n = usize::from(inp.byte() % max);
        (0..n).map(|_| char::from(b'!' + inp.byte() % 94)).collect()
    };
    let authority = text(&mut inp, 255);
    let alpn = text(&mut inp, 20);
    let version = text(&mut inp, 20);
    let mut conn = [0u8; 8];
    for x in &mut conn {
        *x = inp.byte();
    }
    let conn = u64::from_be_bytes(conn);
    let tls = crate::ProxyTls {
        alpn: Some(alpn.as_bytes()),
        version: Some(&version),
        conn,
        client_key: (conn & 1 != 0).then_some([conn as u8; 32]),
    };
    let auth = Some(authority.as_str());
    let v = crate::proxy_v2_tls((src, sport), (dst, dport), auth, &tls);
    assert!(
        v.len() <= crate::MAX_PROXY_V2,
        "built header of {} bytes",
        v.len()
    );
    let want = crate::ProxyHeader::Tcp {
        addr: src.to_canonical(),
        port: sport,
    };
    let Ok(Some((n, header, name))) = crate::parse_proxy_v2(&v) else {
        panic!("built header not accepted: {v:?}");
    };
    assert_eq!(
        (n, header),
        (v.len(), want),
        "built header parsed differently"
    );
    let name = name.map(|r| &v[r]);
    assert_eq!(
        name,
        (!authority.is_empty()).then_some(authority.as_bytes()),
        "authority"
    );
    let tlv = |kind| crate::proxy_v2_tlv(&v, n, kind).map(|r| &v[r]);
    assert_eq!(
        tlv(crate::PP2_TYPE_ALPN),
        short_tlv(alpn.as_bytes()),
        "ALPN"
    );
    assert_eq!(
        tlv(crate::PP2_SUBTYPE_SSL_VERSION),
        short_tlv(version.as_bytes()),
        "TLS version"
    );
    let unique = conn.to_be_bytes();
    assert_eq!(
        tlv(crate::PP2_TYPE_UNIQUE_ID),
        (conn != 0).then_some(&unique[..]),
        "connection id"
    );
    proxy_raw(&v);

    // Та же пара адресов строкой v1.
    let family = if src.is_ipv4() && dst.is_ipv4() {
        "TCP4"
    } else if src.is_ipv6() && dst.is_ipv6() {
        "TCP6"
    } else {
        return;
    };
    let line = alloc::format!("PROXY {family} {src} {dst} {sport} {dport}\r\n");
    assert_eq!(
        crate::parse_proxy_v1(line.as_bytes()),
        Ok(Some((line.len(), want))),
        "v1 line {line:?}"
    );
    proxy_raw(line.as_bytes());
}
