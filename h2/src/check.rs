//! Проверки для фаззера (`fuzz/`) и тестов: [`run`] кормит соединение
//! произвольными кадрами клиента и сверяет каждый запрос, который уходит
//! во входную точку, со строгим разбором `wsos_http1`.

use crate::{Conn, Limits, PREFACE, ReqBody};
use alloc::vec::Vec;

/// Кадр клиента (для фаззера и тестов).
pub fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(9 + payload.len());
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    v.push(kind);
    v.push(flags);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Начало соединения клиента: предисловие и пустые SETTINGS.
pub fn client_start() -> Vec<u8> {
    let mut v = PREFACE.to_vec();
    v.extend_from_slice(&frame(4, 0, 0, &[]));
    v
}

/// Сверка запроса для входной точки: `wsos_http1` его отвергает (входная
/// точка ответит 4xx/5xx) или понимает длину тела так же, а байты тела
/// кончаются там же, где их конец видит `wsos_http1`.
fn check_request(bytes: &[u8], body: Option<ReqBody>, complete: bool, keep_alive: bool) {
    // Поток закрылся раньше, чем его увидели: во входную точку ничего не
    // ушло.
    let Some(body) = body else { return };
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        panic!("request head without an end");
    };
    let head = &bytes[..end + 4];
    let rest = &bytes[end + 4..];
    let Ok(req) = wsos_http1::parse_request(head) else {
        return;
    };
    // Без keep-alive — `connection: close`; с ним следующий запрос пойдёт
    // тем же соединением, и граница тела ниже должна быть точной.
    assert_eq!(
        req.keep_alive, keep_alive,
        "keep-alive of the upstream request"
    );
    match (body, req.body) {
        // Ноль байт тела: длина 0 и «тела нет» — одно и то же.
        (
            ReqBody::None | ReqBody::Length(0),
            wsos_http1::Body::None | wsos_http1::Body::Length(0),
        ) => {
            assert!(rest.is_empty())
        }
        (ReqBody::Length(n), wsos_http1::Body::Length(m)) => {
            assert_eq!(n, m);
            assert!(rest.len() as u64 <= n);
            if complete {
                assert_eq!(rest.len() as u64, n);
            }
        }
        (ReqBody::Chunked, wsos_http1::Body::Chunked) => {
            let mut c = wsos_http1::Chunked::new();
            match c.feed(rest).expect("chunked body the gateway accepts") {
                Some(n) => assert_eq!(n, rest.len(), "bytes after the chunked end"),
                None => assert!(!complete, "chunked body without an end"),
            }
        }
        (b, h) => panic!("body {b:?} vs gateway {h:?}"),
    }
}

/// Произвольные байты после начала соединения: в любом порядке потоки
/// открываются, сбрасываются, получают ответы; запросы сверяются.
pub fn run(data: &[u8]) {
    struct Sent {
        bytes: Vec<u8>,
        body: Option<ReqBody>,
        complete: bool,
        responded: bool,
    }
    // Первый байт выбирает режим: соединение на поток или keep-alive.
    let keep_alive = data.first().is_some_and(|b| b & 1 == 1);
    let mut c = Conn::new(Limits {
        keep_alive,
        ..Limits::default()
    });
    let _ = c.recv(&client_start());
    let mut sent: alloc::collections::BTreeMap<u32, Sent> = alloc::collections::BTreeMap::new();
    let mut now = 0;
    for part in data.chunks(97) {
        now += 7;
        c.set_now(now);
        let r = c.recv(part);
        for id in c.opened() {
            sent.insert(
                id,
                Sent {
                    bytes: Vec::new(),
                    body: c.request_body(id),
                    complete: false,
                    responded: false,
                },
            );
        }
        let ids: Vec<u32> = sent.keys().copied().collect();
        for id in ids {
            let up = c.up_pending(id).to_vec();
            c.up_written(id, up.len());
            let s = sent.get_mut(&id).expect("stream");
            s.bytes.extend_from_slice(&up);
            s.complete = c.request_complete(id);
            // Ответы входной точки: обычный, 1xx и chunked, обрыв, мусор.
            let resp: &[u8] = match id % 11 {
                3 => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                5 => b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                7 => b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
                9 => b"not http\r\n\r\n",
                _ => b"",
            };
            if !resp.is_empty() && !s.responded {
                s.responded = true;
                c.response(id, resp);
                if id % 11 == 7 {
                    c.response_eof(id);
                }
            }
        }
        for (id, _) in c.closed() {
            let reuse = c.reusable(id);
            if let Some(s) = sent.remove(&id) {
                // Соединение отдаётся следующему потоку только с запросом,
                // ушедшим целиком.
                assert!(
                    !reuse || (keep_alive && s.complete),
                    "reusable with a partial request"
                );
                check_request(&s.bytes, s.body, s.complete, keep_alive);
            }
        }
        c.out().clear();
        c.flush();
        c.tick(now);
        if r.is_err() {
            break;
        }
    }
    for s in sent.values() {
        check_request(&s.bytes, s.body, s.complete, keep_alive);
    }
}
