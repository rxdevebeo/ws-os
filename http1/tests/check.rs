//! Проверки разбора на случайных входах (то же, что цель фаззера
//! `fuzz/fuzz_targets/http.rs`, но без libFuzzer) и примеры.
//! `HTTP1_CASES=1000000 cargo test -p wsos-http1 --release` — долгий прогон.

use std::panic;
use wsos_http1::{
    Body, Chunked, HeadScan, MAX_PROXY_V2, Method, PP2_SUBTYPE_SSL_VERSION, PP2_TYPE_ALPN,
    PP2_TYPE_UNIQUE_ID, ProxyHeader, ProxyTls, Reject, Upstream, head_len, parse_proxy_v1,
    parse_proxy_v2, parse_request, parse_response, proxy_v2, proxy_v2_tls, proxy_v2_tlv,
};

#[test]
fn trusted_request_trace_and_response_tag() {
    use wsos_http1::TraceContext;
    let trace = TraceContext::new([0x3c; 16], [0x52; 8], true);
    let forged = b"GET / HTTP/1.1\r\nHost: localhost\r\nx-request-id: a\r\nX-REQUEST-ID: b\r\nTraceparent: c\r\nTracestate: d\r\n\r\n";
    let req = parse_request(forged).unwrap();
    let up = Upstream {
        client: b"1.2.3.4",
        proto: b"http",
        deadline_unix_ms: None,
        keep_alive: false,
        http11: false,
        cut: &[],
        extra: b"",
    };
    let mut head = Vec::new();
    req.write_upstream_traced(forged, &up, Some(&trace), &mut head);
    let upstream = String::from_utf8(head).unwrap();
    assert_eq!(
        upstream
            .to_ascii_lowercase()
            .matches("\r\nx-request-id:")
            .count(),
        1
    );
    assert!(upstream.contains(&format!("X-Request-ID: {}\r\n", trace.id())));
    assert!(upstream.contains(&format!(
        "traceparent: 00-{}-5252525252525252-01\r\n",
        trace.id()
    )));
    assert!(!upstream.to_ascii_lowercase().contains("tracestate:"));

    let mut response = b"HTTP/1.1 200 OK\r\nX-REQUEST-ID: old\r\nFoo: bar\r\nx-request-id: fake\r\n\r\nX-Request-ID: body\r\n".to_vec();
    trace.tag_response(&mut response);
    assert_eq!(
        String::from_utf8(response).unwrap(),
        format!(
            "HTTP/1.1 200 OK\r\nFoo: bar\r\nX-Request-ID: {}\r\n\r\nX-Request-ID: body\r\n",
            trace.id()
        )
    );

    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Request-ID: upstream\r\n\r\n";
    let mut cached = Vec::new();
    parse_response(head, Method::Get)
        .unwrap()
        .write_stored_traced(head, true, &mut cached);
    assert!(!String::from_utf8(cached).unwrap().contains("X-Request-ID:"));

    // Без трассировки поля клиента тоже не доходят до программы, а ответ
    // программы с `X-Request-ID` не попадает в кэш как есть (аудит
    // 2026-12-14, п. 1.7).
    let mut head = Vec::new();
    req.write_upstream_traced(forged, &up, None, &mut head);
    let upstream = String::from_utf8(head).unwrap().to_ascii_lowercase();
    assert!(!upstream.contains("x-request-id:") && !upstream.contains("traceparent:"));
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Request-ID: upstream\r\n\r\n";
    let mut cached = Vec::new();
    parse_response(resp, Method::Get)
        .unwrap()
        .write_stored_traced(resp, false, &mut cached);
    assert!(!String::from_utf8(cached).unwrap().contains("X-Request-ID:"));
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_inputs() {
    let cases: u64 = std::env::var("HTTP1_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20000);
    let seed0: u64 = std::env::var("HTTP1_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    for case in 0..cases {
        let mut s = seed0.wrapping_mul(1_000_003).wrapping_add(case);
        let len = (splitmix(&mut s) % 300) as usize;
        let mut data: Vec<u8> = (0..len).map(|_| splitmix(&mut s) as u8).collect();
        if let Some(first) = data.first_mut() {
            *first = (case % 6) as u8;
        }
        if panic::catch_unwind(|| wsos_http1::check::run(&data)).is_err() {
            panic!("case {case} (HTTP1_SEED={seed0}) failed, input: {data:?}");
        }
    }
}

/// Разбор PROXY v1/v2 на случайных входах (`check::proxy`, цель фаззера
/// `proxy`): `PROXY_CASES`, `HTTP1_SEED`.
#[test]
fn random_proxy_inputs() {
    let cases: u64 = std::env::var("PROXY_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000);
    let seed0: u64 = std::env::var("HTTP1_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    for case in 0..cases {
        let mut s = seed0.wrapping_mul(1_000_003).wrapping_add(case);
        let len = (splitmix(&mut s) % 400) as usize;
        let mut data: Vec<u8> = (0..len).map(|_| splitmix(&mut s) as u8).collect();
        if let Some(first) = data.first_mut() {
            *first = (case % 4) as u8;
        }
        // Правдоподобные заголовки v2: команда PROXY, TCP4/TCP6, длина в
        // пределе — иначе случайные байты почти всегда отвергаются сразу.
        if case % 4 == 1 && data.len() >= 5 {
            data[1] = if case % 8 == 1 { 0x21 } else { 0x20 };
            data[2] = if case % 3 == 0 { 0x11 } else { 0x21 };
            let body = (data.len() - 5) as u16 % 340;
            data[3..5].copy_from_slice(&body.to_be_bytes());
        }
        if panic::catch_unwind(|| wsos_http1::check::proxy(&data)).is_err() {
            panic!("case {case} (HTTP1_SEED={seed0}) failed, input: {data:?}");
        }
    }
}

/// Пограничные заголовки v2: имя 255 и 256 байт, TLV длиннее остатка, два
/// имени, длина у предела.
#[test]
fn proxy_v2_edges() {
    let mut base = wsos_http1::PROXY_V2_SIGNATURE.to_vec();
    base.extend_from_slice(&[0x21, 0x11]);
    let header = |tlvs: &[u8]| {
        let mut v = base.clone();
        v.extend_from_slice(&((12 + tlvs.len()) as u16).to_be_bytes());
        v.extend_from_slice(&[1, 2, 3, 4, 127, 0, 0, 1, 0x1f, 0x90, 0x01, 0xbb]);
        v.extend_from_slice(tlvs);
        v
    };
    let tlv = |kind: u8, n: usize| {
        let mut t = vec![kind];
        t.extend_from_slice(&(n as u16).to_be_bytes());
        t.extend(std::iter::repeat_n(b'a', n));
        t
    };
    let a255 = header(&tlv(2, 255));
    let Ok(Some((n, _, Some(name)))) = wsos_http1::parse_proxy_v2(&a255) else {
        panic!("authority of 255 bytes refused");
    };
    assert_eq!((n, name.len()), (a255.len(), 255));
    assert!(wsos_http1::parse_proxy_v2(&header(&tlv(2, 256))).is_err());
    assert!(wsos_http1::parse_proxy_v2(&header(&tlv(2, 0))).is_err());
    assert!(wsos_http1::parse_proxy_v2(&header(&[tlv(2, 3), tlv(2, 3)].concat())).is_err());
    // TLV длиннее остатка заголовка.
    let mut short = header(&tlv(1, 4));
    let at = short.len() - 6;
    short[at..at + 2].copy_from_slice(&9u16.to_be_bytes());
    assert!(wsos_http1::parse_proxy_v2(&short).is_err());
    assert_eq!(wsos_http1::proxy_v2_tlv(&short, short.len(), 1), None);
    // Длина у предела и сверх него.
    let fill = wsos_http1::MAX_PROXY_V2 - 16 - 12 - 3;
    assert!(matches!(
        wsos_http1::parse_proxy_v2(&header(&tlv(0xee, fill))),
        Ok(Some(_))
    ));
    assert!(wsos_http1::parse_proxy_v2(&header(&tlv(0xee, fill + 1))).is_err());
    for v in [a255, short, header(&tlv(0xee, fill))] {
        for mode in [0u8, 3] {
            let mut data = vec![mode];
            data.extend_from_slice(&v);
            wsos_http1::check::proxy(&data);
        }
    }
}

fn req(s: &str) -> Result<wsos_http1::Request, Reject> {
    parse_request(s.as_bytes())
}

#[test]
fn requests() {
    let r = req("GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert_eq!((r.body, r.keep_alive), (Body::None, true));
    let r = req("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n").unwrap();
    assert_eq!(r.body, Body::Length(3));
    let r = req(
        "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!((r.body, r.keep_alive), (Body::Chunked, false));
    let r = req("GET / HTTP/1.0\r\n\r\n").unwrap();
    assert!(!r.keep_alive);
    // Контрабанда и неоднозначность.
    for bad in [
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n",
        "GET / HTTP/1.1\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET http://evil/ HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        // Фрагмент (аудит 2026-12-16, H4).
        "GET /admin#x HTTP/1.1\r\nHost: a\r\n\r\n",
    ] {
        assert!(req(bad).is_err(), "accepted: {bad:?}");
    }
    assert_eq!(
        req("GET / HTTP/2.0\r\nHost: a\r\n\r\n").unwrap_err(),
        Reject::Version
    );
    assert_eq!(
        req("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n").unwrap_err(),
        Reject::NotImplemented
    );
    assert_eq!(
        req("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\nConnection: upgrade\r\n\r\n")
            .unwrap_err(),
        Reject::NotImplemented
    );
    assert_eq!(
        req("POST / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n")
            .unwrap_err(),
        Reject::NotImplemented
    );
    assert!(
        req("GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .unwrap()
            .websocket
    );
    assert_eq!(
        req("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n").unwrap_err(),
        Reject::NotImplemented
    );
}

/// Пустой элемент списка в `Transfer-Encoding` — отказ, а не `chunked`: строка
/// ушла бы программе как есть (сравнение с другими серверами 2026-12-28).
#[test]
fn transfer_encoding_is_exactly_chunked() {
    let ask = |te: &str| req(&format!("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:{te}\r\n\r\n"));
    let answer = |te: &str| {
        let head = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding:{te}\r\n\r\n");
        parse_response(head.as_bytes(), Method::Get)
    };
    for ok in ["chunked", " chunked", " CHUNKED", "\tchunked \t"] {
        assert_eq!(ask(ok).unwrap().body, Body::Chunked, "{ok:?}");
        assert_eq!(answer(ok).unwrap().body, Body::Chunked, "{ok:?}");
    }
    for bad in ["", " ", " chunked,", " ,chunked", " chunked, ", " , chunked", " chunked,,", " ,", " gzip,,chunked"] {
        assert_eq!(ask(bad).unwrap_err(), Reject::BadRequest, "{bad:?}");
        assert!(answer(bad).is_err(), "{bad:?}");
    }
    for other in [" gzip", " identity", " gzip, chunked", " chunked, chunked", " chunked;a=b"] {
        assert_eq!(ask(other).unwrap_err(), Reject::NotImplemented, "{other:?}");
        assert!(answer(other).is_err(), "{other:?}");
    }
}

#[test]
fn methods() {
    let ask = |m: &str| req(&format!("{m} /f HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n"));
    for m in Method::ALL {
        assert_eq!(ask(m.name()).unwrap().method, m);
        // В списке запросов имя метода — из Debug.
        assert_eq!(format!("{m:?}").to_ascii_uppercase(), m.name());
    }
    for m in ["CONNECT", "TRACE", "TRACK", "propfind", "PROPFIN", "PROPFINDS", "FOO"] {
        assert_eq!(ask(m).unwrap_err(), Reject::NotImplemented, "{m}");
    }
    let safe: Vec<_> = Method::ALL.into_iter().filter(|m| m.is_safe()).map(Method::name).collect();
    assert_eq!(safe, ["GET", "HEAD", "OPTIONS", "PROPFIND", "REPORT", "SEARCH"]);
}

#[test]
fn upstream_head() {
    let head = b"GET /a HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, X-Drop\r\nX-Drop: 1\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: https\r\nX-WSOS-Deadline: 9\r\nAccept: */*\r\n\r\n";
    let r = parse_request(head).unwrap();
    let mut out = Vec::new();
    r.write_upstream(
        head,
        &Upstream {
            client: b"1.2.3.4",
            proto: b"http",
            deadline_unix_ms: None,
            keep_alive: false,
            http11: false,
            cut: &[],
            extra: b"",
        },
        &mut out,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "GET /a HTTP/1.1\r\nHost: a\r\nAccept: */*\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n"
    );
    let mut out = Vec::new();
    r.write_upstream(
        head,
        &Upstream {
            client: b"1.2.3.4",
            proto: b"https",
            deadline_unix_ms: Some(1733350000123),
            keep_alive: false,
            http11: false,
            cut: &[],
            extra: b"",
        },
        &mut out,
    );
    assert!(String::from_utf8(out).unwrap().contains(
        "X-Forwarded-Proto: https\r\nX-WSOS-Deadline: 1733350000123\r\nConnection: close\r\n"
    ));
}

#[test]
fn provenance_families_dropped() {
    // Не только названные поля: любые `Proxy-*`, `X-Forwarded-*`, `X-WSOS-*`
    // от клиента не доходят до программы, в любом регистре.
    let head = b"GET /a HTTP/1.1\r\nHost: a\r\nProxy-Foo: 1\r\nX-Forwarded-Port: 1\r\nx-forwarded-scheme: https\r\nX-Forwarded-Prefix: /x\r\nX-WSOS-Anything: 1\r\nX-Real-IP: 6.6.6.6\r\nX-Forwardedx: keep\r\nProxys: keep\r\nAuthorization: keep\r\nCookie: keep\r\n\r\n";
    let r = parse_request(head).unwrap();
    let mut out = Vec::new();
    r.write_upstream(
        head,
        &Upstream {
            client: b"1.2.3.4",
            proto: b"http",
            deadline_unix_ms: None,
            keep_alive: false,
            http11: false,
            cut: &[],
            extra: b"",
        },
        &mut out,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "GET /a HTTP/1.1\r\nHost: a\r\nX-Forwardedx: keep\r\nProxys: keep\r\nAuthorization: keep\r\nCookie: keep\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n"
    );
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Foo: 1\r\nX-Forwarded-Port: 1\r\nX-Keep: 1\r\n\r\n";
    let r = parse_response(resp, Method::Get).unwrap();
    let names: Vec<_> = r
        .fields(resp)
        .map(|(n, _)| String::from_utf8_lossy(n).into_owned())
        .collect();
    assert!(
        names
            .iter()
            .all(|f| !f.starts_with("Proxy-") && !f.starts_with("X-Forwarded-")),
        "{names:?}"
    );
    assert!(names.iter().any(|f| f.starts_with("X-Keep")), "{names:?}");
}

#[test]
fn proxy_claims_dropped_from_requests_only() {
    let head = b"GET /a HTTP/1.1\r\nHost: a\r\nX-Original-URL: /admin\r\nx-rewrite-url: /admin\r\nX-Accel-Redirect: /x\r\nX-Sendfile: /x\r\nX-Sendfile-Type: x\r\nX-Reproxy-URL: /x\r\nX-Real-Host: b\r\nX-Originality: keep\r\nX-Sendfiles: keep\r\n\r\n";
    let r = parse_request(head).unwrap();
    let mut out = Vec::new();
    r.write_upstream(
        head,
        &Upstream {
            client: b"1.2.3.4",
            proto: b"http",
            deadline_unix_ms: None,
            keep_alive: false,
            http11: false,
            cut: &[],
            extra: b"",
        },
        &mut out,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "GET /a HTTP/1.1\r\nHost: a\r\nX-Originality: keep\r\nX-Sendfiles: keep\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n"
    );
    // Ответ: поля для прокси перед машиной остаются.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Accel-Buffering: no\r\n\r\n";
    let r = parse_response(resp, Method::Get).unwrap();
    assert!(r.fields(resp).any(|(n, _)| n == b"X-Accel-Buffering"));
}

/// После 204 с `chunked` соединение с программой не переиспользуется: её «0»
/// стал бы началом следующего ответа.
#[test]
fn a_chunked_204_ends_the_connection() {
    let close = |status: &str, method| {
        let head = format!("HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n\r\n");
        parse_response(head.as_bytes(), method).unwrap().upstream_close
    };
    assert!(close("204 No Content", Method::Get));
    assert!(!close("200 OK", Method::Get) && !close("200 OK", Method::Head));
}

#[test]
fn responses() {
    let ok = |s: &str, m| parse_response(s.as_bytes(), m).unwrap().body;
    assert_eq!(
        ok("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", Method::Get),
        Body::Length(2)
    );
    assert_eq!(
        ok(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Method::Get
        ),
        Body::Chunked
    );
    assert_eq!(ok("HTTP/1.1 200 OK\r\n\r\n", Method::Get), Body::UntilClose);
    assert_eq!(
        ok("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", Method::Head),
        Body::None
    );
    assert_eq!(
        ok("HTTP/1.1 304 Not Modified\r\n\r\n", Method::Get),
        Body::None
    );
    assert_eq!(
        ok("HTTP/1.1 100 Continue\r\n\r\n", Method::Post),
        Body::None
    );
    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n";
    let r = parse_response(head, Method::Get).unwrap();
    let mut out = Vec::new();
    r.write_client(head, true, &mut out);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n"
    );
    assert!(
        parse_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
            Method::Get
        )
        .is_err()
    );
    assert!(parse_response(b"HTTP/1.1 101 Switching\r\n\r\n", Method::Get).is_err());
}

#[test]
fn chunked() {
    let body = b"4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\nT: 1\r\n\r\nNEXT";
    assert_eq!(Chunked::new().feed(body), Ok(Some(body.len() - 4)));
    for bad in [
        &b"x\r\n"[..],
        b"4\nWiki",
        b"4\r\nWikiX",
        b"1000000000000000\r\n",
        b"0\r\n\n",
        // Трейлеры: не токен, без `:`, управляющий байт, запретные имена
        // (аудит 2026-12-14, п. 1.7).
        b"0\r\nBad Name: 1\r\n\r\n",
        b"0\r\nNoColon\r\n\r\n",
        b"0\r\nX: a\x01b\r\n\r\n",
        b"0\r\nContent-Length: 5\r\n\r\n",
        b"0\r\ntransfer-encoding: chunked\r\n\r\n",
        b"0\r\nHost: evil\r\n\r\n",
        // Перевод строки без CR и CR без LF: сервер за входной точкой, который
        // их терпит, увидел бы конец тела в другом месте.
        b"4;x\nWiki\r\n",
        b"4\rXWiki\r\n",
        b"4 \r\nWiki\r\n",
        b"4\r\nWiki\rX",
        b"0\r\nX: a\nHost: evil\r\n\r\n",
        b"0\r\nX: a\rHost: evil\r\n\r\n",
        b"0\r\n\rX",
        b"4;x=\x00\r\nWiki\r\n",
        b"4;x=\x7f\r\nWiki\r\n",
        b"\r\n",
    ] {
        assert!(Chunked::new().feed(bad).is_err(), "accepted: {bad:?}");
    }
    // Разметка без конца не читается вечно.
    let long = |start: &str, n: usize| format!("{start}{}", "a".repeat(n)).into_bytes();
    for (start, fits) in [("1;", 4096), ("0\r\nX:", 4094)] {
        assert_eq!(Chunked::new().feed(&long(start, fits)), Ok(None), "{start:?}");
        assert!(Chunked::new().feed(&long(start, fits + 1)).is_err(), "{start:?}");
    }
    let lines = |n: usize| format!("0\r\n{}\r\n", "X: 12345\r\n".repeat(n)).into_bytes();
    assert!(Chunked::new().feed(&lines(1024)).unwrap().is_some());
    assert!(Chunked::new().feed(&lines(1025)).is_err());
    // После конца — уже не тело.
    let mut c = Chunked::new();
    assert_eq!(c.feed(b"0\r\n\r\n"), Ok(Some(5)));
    assert!(c.done());
    assert_eq!(c.feed(b"GET / HTTP/1.1\r\n"), Ok(Some(0)));
    let ok = b"0\r\nX-Checksum: abc\tdef\r\nContent-Length-Extra: 1\r\n\r\n";
    assert_eq!(Chunked::new().feed(ok), Ok(Some(ok.len())));
    assert_eq!(Chunked::request().feed(ok), Ok(Some(ok.len())));
    // Трейлеры запроса: поля, которые входная точка вырезает из заголовка
    // (аудит 2026-12-16, M7). В ответе программы они остаются.
    for claim in [
        &b"0\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n"[..],
        b"0\r\nx-real-ip: 10.0.0.1\r\n\r\n",
        b"0\r\nForwarded: for=10.0.0.1\r\n\r\n",
        b"0\r\nX-WSOS-Client: 10.0.0.1\r\n\r\n",
        b"0\r\nX-Original-URL: /admin\r\n\r\n",
        b"0\r\nX-Request-ID: 1\r\n\r\n",
        b"0\r\ntraceparent: 00\r\n\r\n",
        b"0\r\nX_Forwarded_For: 10.0.0.1\r\n\r\n",
        b"0\r\nX.Real.IP: 10.0.0.1\r\n\r\n",
        b"0\r\nProxy: http://10.0.0.1\r\n\r\n",
        b"0\r\nSet-Cookie: a=1\r\n\r\n",
        b"0\r\nCookie: a=1\r\n\r\n",
        b"0\r\nAuthorization: x\r\n\r\n",
        b"0\r\nCache-Control: no-store\r\n\r\n",
        b"0\r\nX-Forwarded-For-Something-Very-Long-Name: 1\r\n\r\n",
        b"0\r\nContent_Length: 5\r\n\r\n",
        b"0\r\nTransfer.Encoding: chunked\r\n\r\n",
        b"0\r\nContent_Type: text/html\r\n\r\n",
        b"0\r\nSet_Cookie: a=1\r\n\r\n",
        b"0\r\nCache_Control: no-store\r\n\r\n",
    ] {
        assert!(
            Chunked::request().feed(claim).is_err(),
            "accepted: {claim:?}"
        );
        assert_eq!(Chunked::new().feed(claim), Ok(Some(claim.len())));
    }
}

/// CGI, FastCGI и WSGI отдают `X_Real_IP` программе той же переменной, что и
/// `X-Real-IP`: поле, которое ставит или вырезает входная точка, клиент не
/// подделает и так.
#[test]
fn client_cannot_forge_fields_with_other_separators() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nX_Forwarded_For: 10.0.0.1\r\nx.forwarded.proto: https\r\nX_Forwarded-Host: b\r\nX_Real_IP: 10.0.0.1\r\nX~WSOS~Client: c\r\nX_Original_URL: /admin\r\nX_Request_ID: d\r\nX_Sendfile: /etc/passwd\r\nProxy: http://10.0.0.1\r\nMy_Field: kept\r\nX-Forwarded: kept\r\n\r\n";
    let req = parse_request(head).unwrap();
    let up = Upstream {
        client: b"1.2.3.4",
        proto: b"http",
        deadline_unix_ms: None,
        keep_alive: false,
        http11: false,
        cut: &[],
        extra: b"",
    };
    let mut out = Vec::new();
    req.write_upstream(head, &up, &mut out);
    let out = String::from_utf8(out).unwrap();
    let names: Vec<&str> = out
        .lines()
        .skip(1)
        .filter_map(|l| Some(l.split_once(':')?.0))
        .collect();
    assert_eq!(
        names,
        [
            "Host",
            "My_Field",
            "X-Forwarded",
            "X-Forwarded-For",
            "X-Forwarded-Proto",
            "Connection"
        ],
        "{out}"
    );
    assert!(out.contains("X-Forwarded-For: 1.2.3.4\r\n"));
}

#[test]
fn head_limits() {
    assert_eq!(
        head_len(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nrest"),
        Ok(Some(27))
    );
    assert_eq!(head_len(b"GET / HTTP/1.1\r\n"), Ok(None));
    assert_eq!(
        head_len(b"GET / HTTP/1.1\nHost: a"),
        Err(Reject::BadRequest)
    );
    assert_eq!(head_len(b"\n"), Err(Reject::BadRequest));
    assert_eq!(
        head_len(&vec![b'a'; wsos_http1::MAX_HEAD]),
        Err(Reject::TooLarge)
    );
}

#[test]
fn proxy_v1() {
    assert_eq!(
        parse_proxy_v1(b"PROXY TCP4 1.2.3.4 10.0.0.1 5555 443\r\nGET"),
        Ok(Some((
            38,
            ProxyHeader::Tcp {
                addr: [1, 2, 3, 4].into(),
                port: 5555
            }
        )))
    );
    assert_eq!(parse_proxy_v1(b"PROXY TCP4 1.2.3"), Ok(None));
    assert_eq!(
        parse_proxy_v1(b"PROXY UNKNOWN\r\n"),
        Ok(Some((15, ProxyHeader::Unknown)))
    );
    assert!(parse_proxy_v1(b"GET / HTTP/1.1\r\n").is_err());
    assert!(parse_proxy_v1(b"PROXY TCP4 01.2.3.4 10.0.0.1 5555 443\r\n").is_err());
    assert!(parse_proxy_v1(b"PROXY TCP4 1.2.3.4 10.0.0.1 99999 443\r\n").is_err());
}

#[test]
fn proxy_ipv6() {
    let client: std::net::IpAddr = "2001:db8::7".parse().unwrap();
    let server: std::net::IpAddr = "2001:db8::1".parse().unwrap();
    let line = b"PROXY TCP6 2001:db8::7 2001:db8::1 5555 443\r\n";
    assert_eq!(
        parse_proxy_v1(line),
        Ok(Some((
            line.len(),
            ProxyHeader::Tcp {
                addr: client,
                port: 5555
            }
        )))
    );
    // Адрес IPv4 в записи IPv6 — тот же клиент IPv4; семейства не смешиваются.
    let mapped = parse_proxy_v1(b"PROXY TCP6 ::ffff:1.2.3.4 ::1 1 2\r\n")
        .unwrap()
        .unwrap()
        .1;
    assert_eq!(
        mapped,
        ProxyHeader::Tcp {
            addr: [1, 2, 3, 4].into(),
            port: 1
        }
    );
    assert!(parse_proxy_v1(b"PROXY TCP6 1.2.3.4 ::1 1 2\r\n").is_err());
    assert!(parse_proxy_v1(b"PROXY TCP4 ::1 ::1 1 2\r\n").is_err());

    let name = "a".repeat(255);
    let tls = ProxyTls {
        alpn: Some(b"h2"),
        version: Some("TLSv1.3"),
        conn: 7,
        client_key: None,
    };
    let h = proxy_v2_tls((client, 5555), (server, 443), Some(&name), &tls);
    assert!(h.len() <= MAX_PROXY_V2);
    let (n, header, authority) = parse_proxy_v2(&h).unwrap().unwrap();
    assert_eq!(
        (n, header),
        (
            h.len(),
            ProxyHeader::Tcp {
                addr: client,
                port: 5555
            }
        )
    );
    assert_eq!(&h[authority.unwrap()], name.as_bytes());
    assert_eq!(&h[proxy_v2_tlv(&h, n, PP2_TYPE_ALPN).unwrap()], b"h2");
    for cut in 0..h.len() {
        assert_eq!(parse_proxy_v2(&h[..cut]), Ok(None), "{cut}");
    }
    let mixed = proxy_v2(([1, 2, 3, 4].into(), 1), (server, 443), None);
    assert_eq!(
        parse_proxy_v2(&mixed).unwrap().unwrap().1,
        ProxyHeader::Tcp {
            addr: [1, 2, 3, 4].into(),
            port: 1
        }
    );
    // Адреса короче, чем положено семейству.
    let mut short = proxy_v2(([1, 2, 3, 4].into(), 1), ([5, 6, 7, 8].into(), 2), None);
    short[13] = 0x21;
    assert!(parse_proxy_v2(&short).is_err());
}

#[test]
fn proxy_v2_tls_tlvs() {
    // Самый длинный заголовок: имя 255 байт, ALPN, номер, версия.
    let name = "a".repeat(255);
    let tls = ProxyTls {
        alpn: Some(b"h2"),
        version: Some("TLSv1.3"),
        conn: 0x0102_0304_0506_0708,
        client_key: None,
    };
    let h = proxy_v2_tls(
        ([1, 2, 3, 4].into(), 5555),
        ([10, 0, 0, 1].into(), 443),
        Some(&name),
        &tls,
    );
    assert!(h.len() <= MAX_PROXY_V2);
    let (n, _, authority) = parse_proxy_v2(&h).unwrap().unwrap();
    assert_eq!(n, h.len());
    assert_eq!(h[authority.unwrap()].len(), 255);
    assert_eq!(&h[proxy_v2_tlv(&h, n, PP2_TYPE_ALPN).unwrap()], b"h2");
    assert_eq!(
        &h[proxy_v2_tlv(&h, n, PP2_TYPE_UNIQUE_ID).unwrap()],
        &tls.conn.to_be_bytes()
    );
    assert_eq!(
        &h[proxy_v2_tlv(&h, n, PP2_SUBTYPE_SSL_VERSION).unwrap()],
        b"TLSv1.3"
    );
    // Без сведений — заголовок как у proxy_v2.
    let plain = proxy_v2_tls(
        ([1, 2, 3, 4].into(), 1),
        ([10, 0, 0, 1].into(), 443),
        None,
        &ProxyTls::default(),
    );
    assert_eq!(
        plain,
        proxy_v2(([1, 2, 3, 4].into(), 1), ([10, 0, 0, 1].into(), 443), None)
    );
    assert_eq!(proxy_v2_tlv(&plain, plain.len(), PP2_TYPE_ALPN), None);
}

#[test]
fn proxy_v2_with_authority() {
    let mut h = proxy_v2(
        ([1, 2, 3, 4].into(), 5555),
        ([10, 0, 0, 1].into(), 443),
        Some("shop.example"),
    );
    let len = h.len();
    h.extend_from_slice(b"GET");
    let (n, header, name) = parse_proxy_v2(&h).unwrap().unwrap();
    assert_eq!(
        (n, header),
        (
            len,
            ProxyHeader::Tcp {
                addr: [1, 2, 3, 4].into(),
                port: 5555
            }
        )
    );
    assert_eq!(&h[name.unwrap()], b"shop.example");
    // Без имени, по частям, чужой TLV пропускается.
    let plain = proxy_v2(([1, 2, 3, 4].into(), 1), ([10, 0, 0, 1].into(), 443), None);
    assert_eq!(parse_proxy_v2(&plain).unwrap().unwrap().2, None);
    for cut in 0..len {
        assert_eq!(parse_proxy_v2(&h[..cut]), Ok(None), "{cut}");
    }
    let mut other = plain.clone();
    other[15] += 4;
    other.extend_from_slice(&[0x04, 0x00, 0x01, 0xaa]);
    assert_eq!(parse_proxy_v2(&other).unwrap().unwrap().0, other.len());
    // Не v2, UDP, TLV за концом, LOCAL.
    assert!(parse_proxy_v2(b"PROXY TCP4").is_err());
    let mut udp = plain.clone();
    udp[13] = 0x12;
    assert!(parse_proxy_v2(&udp).is_err());
    let mut broken = plain.clone();
    broken[15] += 3;
    broken.extend_from_slice(&[0x02, 0x00, 0x09]);
    assert!(parse_proxy_v2(&broken).is_err());
    let mut local = plain[..16].to_vec();
    local[12] = 0x20;
    local[14..16].copy_from_slice(&[0, 0]);
    assert_eq!(
        parse_proxy_v2(&local),
        Ok(Some((16, ProxyHeader::Unknown, None)))
    );
}

#[test]
fn many_fields_rewritten() {
    use wsos_http1::MAX_HEADERS;
    // Заголовок на пределе числа строк: перезаписанный (плюс X-Forwarded-For,
    // X-Forwarded-Proto, X-WSOS-Deadline, Connection) разбирается тем же кодом.
    for n in MAX_HEADERS - 4..MAX_HEADERS + 16 {
        let mut head = String::from("GET / HTTP/1.1\r\nHost: a\r\n");
        for i in 0..n {
            head.push_str(&format!("X-{i}: v\r\n"));
        }
        head.push_str("\r\n");
        let accepted = matches!(head_len(head.as_bytes()), Ok(Some(_)));
        assert_eq!(accepted, n < MAX_HEADERS, "{n} fields + Host");
        if !accepted {
            continue;
        }
        if let Ok(r) = parse_request(head.as_bytes()) {
            wsos_http1::check::run(head.as_bytes());
            let mut out = Vec::new();
            r.write_upstream(
                head.as_bytes(),
                &Upstream {
                    client: b"1.2.3.4",
                    proto: b"https",
                    deadline_unix_ms: Some(u64::MAX),
                    keep_alive: false,
                    http11: false,
                    cut: &[],
                    extra: b"",
                },
                &mut out,
            );
            parse_request(&out).unwrap_or_else(|e| panic!("{n} fields: rewritten rejected: {e:?}"));
        }
    }
}

#[test]
fn websocket() {
    let head = b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let r = parse_request(head).unwrap();
    assert!(r.websocket);
    let mut out = Vec::new();
    r.write_upstream(
        head,
        &Upstream {
            client: b"1.2.3.4",
            proto: b"http",
            deadline_unix_ms: None,
            keep_alive: false,
            http11: false,
            cut: &[],
            extra: b"",
        },
        &mut out,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "GET /ws HTTP/1.1\r\nHost: a\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         X-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: http\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    );
    let ok = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    assert!(
        parse_response(ok, Method::Get).is_err(),
        "101 only for WebSocket requests"
    );
    let resp = wsos_http1::parse_response_websocket(ok).unwrap();
    assert!(resp.switching && resp.body == Body::None);
    let mut out = Vec::new();
    resp.write_client(ok, true, &mut out);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    );
    assert!(
        wsos_http1::parse_response_websocket(
            b"HTTP/1.1 101 OK\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n"
        )
        .is_err()
    );
    assert!(
        wsos_http1::parse_response_websocket(b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\n\r\n")
            .is_err()
    );
    let refused =
        wsos_http1::parse_response_websocket(b"HTTP/1.1 400 Bad\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    assert!(!refused.switching);
}

#[test]
fn upstream_keep_alive() {
    let head = b"GET /a HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let r = parse_request(head).unwrap();
    let mut out = Vec::new();
    r.write_upstream(
        head,
        &Upstream {
            client: b"1.2.3.4",
            proto: b"http",
            deadline_unix_ms: None,
            keep_alive: true,
            http11: false,
            cut: &[],
            extra: b"",
        },
        &mut out,
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .ends_with("Connection: keep-alive\r\n\r\n")
    );
    let close = |h: &str| {
        parse_response(h.as_bytes(), Method::Get)
            .unwrap()
            .upstream_close
    };
    assert!(!close("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    assert!(close(
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ));
    assert!(close("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"));
    assert!(!close(
        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
    ));
}

#[test]
fn connection_cannot_hide_framing() {
    // Шлюз считал бы тело по Content-Length, а приложение — без него:
    // тело стало бы вторым запросом.
    for c in ["content-length", "Transfer-Encoding", "close, host"] {
        let r = req(&format!(
            "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: {c}\r\n\r\n"
        ));
        assert_eq!(r.err(), Some(Reject::BadRequest), "Connection: {c}");
    }
    let r = parse_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: content-length\r\n\r\n",
        Method::Get,
    );
    assert!(r.is_err());
    assert!(req("GET / HTTP/1.1\r\nHost: x\r\nConnection: x-secret\r\n\r\n").is_ok());
}

/// `head_len` до `HeadScan`: три прохода по всему буферу.
fn head_len_reference(buf: &[u8]) -> Result<Option<usize>, Reject> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let scanned = &buf[..end.map_or(buf.len(), |i| i + 4)];
    if (0..scanned.len()).any(|i| scanned[i] == b'\n' && (i == 0 || scanned[i - 1] != b'\r')) {
        return Err(Reject::BadRequest);
    }
    let lines = scanned.iter().filter(|&&b| b == b'\n').count() - usize::from(end.is_some());
    if lines > wsos_http1::MAX_HEADERS + 1 {
        return Err(Reject::TooLarge);
    }
    match end {
        Some(i) if i + 4 <= wsos_http1::MAX_HEAD => Ok(Some(i + 4)),
        Some(_) => Err(Reject::TooLarge),
        None if buf.len() >= wsos_http1::MAX_HEAD => Err(Reject::TooLarge),
        None => Ok(None),
    }
}

/// Подаёт `stream` порциями с границами `cuts` и после каждой сверяет
/// продолжаемый разбор с эталоном на всём накопленном.
fn scan_in_parts(stream: &[u8], cuts: impl Iterator<Item = usize>) {
    let mut scan = HeadScan::default();
    for cut in cuts.chain([stream.len()]) {
        let want = head_len_reference(&stream[..cut]);
        assert_eq!(
            scan.scan(&stream[..cut]),
            want,
            "at {cut} of {}",
            stream.len()
        );
        if want != Ok(None) {
            return;
        }
    }
}

#[test]
fn head_scan_matches_reference_on_short_strings() {
    // Все строки до 8 байт из значимых символов, все первые разрезы.
    for len in 0..=8u32 {
        for code in 0..3usize.pow(len) {
            let s: Vec<u8> = (0..len)
                .map(|k| b"\r\na"[code / 3usize.pow(k) % 3])
                .collect();
            assert_eq!(head_len(&s), head_len_reference(&s), "{s:?}");
            for cut in 0..s.len() {
                scan_in_parts(&s, [cut].into_iter());
            }
            scan_in_parts(&s, 0..s.len());
        }
    }
}

#[test]
fn head_scan_matches_reference_on_heads() {
    let head = |lines: usize, pad: usize| {
        let mut h = b"GET / HTTP/1.1\r\n".to_vec();
        for _ in 1..lines {
            h.extend_from_slice(b"a: b\r\n");
        }
        h.extend_from_slice(b"x: ");
        h.resize(h.len() + pad, b'a');
        h.extend_from_slice(b"\r\n\r\n");
        h
    };
    let max = wsos_http1::MAX_HEAD;
    let base = head(1, 0).len();
    let mut streams = vec![
        // Число строк у предела и размер у предела.
        head(wsos_http1::MAX_HEADERS, 0),
        head(wsos_http1::MAX_HEADERS + 1, 0),
        head(wsos_http1::MAX_HEADERS + 2, 0),
        head(1, max - base - 1),
        head(1, max - base),
        head(1, max - base + 1),
        // Два запроса подряд; тело с любыми байтами.
        [head(3, 40), head(3, 1)].concat(),
        [head(3, 40), (0..=255).collect()].concat(),
        // Байты, на которых ошибается поиск по словам без маски.
        [&b"GET /\x0b\x8a\x0b\x09\xff\x00\x0b\x0b"[..], &head(2, 9)].concat(),
    ];
    // Голый LF на каждом месте короткого заголовка.
    let short = head(2, 20);
    for i in 0..short.len() {
        let mut s = short.clone();
        s.insert(i, b'\n');
        streams.push(s);
    }
    for s in &streams {
        assert_eq!(head_len(s), head_len_reference(s));
        for step in [1, 2, 3, 7, 8, 9, 64, 1460] {
            scan_in_parts(s, (0..s.len()).step_by(step));
        }
        for cut in 0..s.len().min(200) {
            scan_in_parts(s, [cut].into_iter());
        }
    }
}

/// Стоимость: `cargo test --release -p wsos-http1 -- --ignored --nocapture head_cost`.
#[test]
#[ignore]
fn head_cost() {
    for size in [128usize, 512, 2048, 4096] {
        let mut h = b"GET / HTTP/1.1\r\nHost: a.b\r\nX: ".to_vec();
        h.resize(size - 4, b'a');
        h.extend_from_slice(b"\r\n\r\n");
        for step in [size, 64, 1] {
            let time = |f: &mut dyn FnMut()| {
                let rounds = 2_000_000 / size / (size / step).max(1) + 10;
                let start = std::time::Instant::now();
                for _ in 0..rounds {
                    f();
                }
                start.elapsed().as_nanos() as f64 / rounds as f64 / 1000.0
            };
            let cuts = || (step..=size).step_by(step);
            let old = time(&mut || {
                for c in cuts() {
                    let _ = std::hint::black_box(head_len_reference(std::hint::black_box(&h[..c])));
                }
            });
            let new = time(&mut || {
                let mut scan = HeadScan::default();
                for c in cuts() {
                    let _ = std::hint::black_box(scan.scan(std::hint::black_box(&h[..c])));
                }
            });
            println!("{size} B by {step}: {old:.3} -> {new:.3} us");
        }
    }
}

/// `Host`, который программа не разберёт, — 400 на входе (внешний прогон
/// 18 декабря 2026: `new URL(req.url)` отвечал 500).
#[test]
fn host_values() {
    use wsos_http1::valid_host;
    let long = format!("{}.com", "a".repeat(63));
    let full = format!("{}com", "abcdefg.".repeat(31));
    for ok in [
        "a", "example.com", "Example.COM:8080", "example.com.", "a_b-c.example:0", "xn--e1afmkfd.xn--p1ai",
        "-a", "1a.2b", "203.0.113.7", "203.0.113.7:65535", "[::1]", "[2001:db8::1]:443", "[::ffff:1.2.3.4]",
        "0xyz", "example.0a", &long, &full,
    ] {
        assert!(valid_host(ok.as_bytes()), "{ok}");
        let head = format!("GET / HTTP/1.1\r\nHost: {ok}\r\n\r\n");
        assert!(req(&head).is_ok(), "{ok}");
    }
    let long = format!("{}.com", "a".repeat(64));
    let full = format!("{}.com", "abcdefg.".repeat(32));
    for bad in [
        "", "x y", "%", "x/y", "user@host", "a,b", "a%41", "a?b", "a#b", "\u{442}", "a:", "a:65536", "a:x",
        "a:000080", "a:-1", ":80", "a:1:2", ".", "a..b", ".a", "a..", "256", "1.2", "1.2.3.999", "a.b.9", "0x7f.1",
        "a.0x", "01.2.3.4", "[::1", "::1", "[]", "[1:2]", "[::1]x", "[::1]:", "[fe80::1%eth0]", "[1.2.3.4]", &long,
        &full,
    ] {
        assert!(!valid_host(bad.as_bytes()), "{bad}");
        for minor in ["1.1", "1.0"] {
            let head = format!("GET / HTTP/{minor}\r\nHost: {bad}\r\n\r\n");
            assert_eq!(req(&head).unwrap_err(), Reject::BadRequest, "{bad}");
        }
    }
    // HTTP/1.0 без имени: программе — `localhost`.
    let head = "GET /a HTTP/1.0\r\nAccept: */*\r\n\r\n";
    let up = wsos_http1::Upstream {
        client: b"203.0.113.7",
        proto: b"http",
        deadline_unix_ms: None,
        keep_alive: true,
        http11: true,
        cut: &[],
        extra: b"",
    };
    let mut out = Vec::new();
    req(head).unwrap().write_upstream(head.as_bytes(), &up, &mut out);
    assert!(out.starts_with(b"GET /a HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n"));
}

/// Имя вошедшего ставит только входная точка (`auth_headers`).
#[test]
fn a_visitor_cannot_name_himself() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nRemote-User: root\r\nremote_user: root\r\nRemote-Users: 1\r\n\r\n";
    let request = parse_request(head).unwrap();
    let mut out = Vec::new();
    let up = Upstream {
        client: b"192.0.2.1",
        proto: b"https",
        deadline_unix_ms: None,
        keep_alive: false,
        http11: false,
        cut: &["Remote-User".to_string()],
        extra: b"Remote-User: ann\r\n",
    };
    request.write_upstream(head, &up, &mut out);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("\r\nRemote-User: ann\r\n") && out.contains("\r\nRemote-Users: 1\r\n"), "{out}");
    assert!(!out.contains("root"), "{out}");
    let body = b"0\r\nRemote-User: root\r\n\r\n";
    assert!(Chunked::request().bare(true).feed(body).is_err());
    assert_eq!(Chunked::request().bare(true).feed(b"0\r\n\r\n"), Ok(Some(5)));
}
