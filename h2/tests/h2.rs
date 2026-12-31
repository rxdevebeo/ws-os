//! HTTP/2 на краю: HPACK по примерам RFC 7541, перевод запросов в HTTP/1.1
//! и отказы, ответы, окна, защита от злоупотреблений протоколом.

use wsos_h2::check::{client_start, frame};
use wsos_h2::hpack::{Decoder, encode_field};
use wsos_h2::{Conn, Limits, ReqBody, code};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fields(d: &mut Decoder, block: &[u8]) -> Vec<(String, String)> {
    let mut f = Vec::new();
    assert!(d.decode(block, 1 << 20, &mut f).unwrap());
    f.into_iter()
        .map(|(n, v)| (String::from_utf8(n).unwrap(), String::from_utf8(v).unwrap()))
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

#[test]
fn hpack_rfc7541_requests() {
    // C.3 (без Хаффмана) и C.4 (Хаффман): одна последовательность из трёх
    // запросов, таблица общая.
    for blocks in [
        [
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ],
        [
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ],
    ] {
        let mut d = Decoder::new();
        let base = [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ];
        assert_eq!(fields(&mut d, &hex(blocks[0])), pairs(&base));
        assert_eq!(d.table_size(), 57);
        let mut second = base.to_vec();
        second.push(("cache-control", "no-cache"));
        assert_eq!(fields(&mut d, &hex(blocks[1])), pairs(&second));
        assert_eq!(d.table_size(), 110);
        assert_eq!(
            fields(&mut d, &hex(blocks[2])),
            pairs(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value")
            ])
        );
        assert_eq!(d.table_size(), 164);
    }
}

#[test]
fn hpack_rfc7541_responses_with_eviction() {
    // C.6: ответы с Хаффманом при таблице 256 байт — вытеснение.
    let mut d = Decoder::new();
    let mut f = Vec::new();
    // Смена размера таблицы на 256 в начале блока (3f e1 01).
    let first = hex(
        "3fe1 01 4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
    );
    assert!(d.decode(&first, 1 << 20, &mut f).unwrap());
    assert_eq!(f.len(), 4);
    assert_eq!(f[0], (b":status".to_vec(), b"302".to_vec()));
    assert_eq!(f[2].1, b"Mon, 21 Oct 2013 20:13:21 GMT".to_vec());
    assert_eq!(d.table_size(), 222);
    let second = hex("4883 640e ffc1 c0bf");
    assert_eq!(fields(&mut d, &second)[0], (":status".into(), "307".into()));
    assert_eq!(d.table_size(), 222);
    let third = hex(
        "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
    );
    let f = fields(&mut d, &third);
    assert_eq!(f[0], (":status".into(), "200".into()));
    assert_eq!(
        f[5],
        (
            "set-cookie".into(),
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1".into()
        )
    );
    assert_eq!(d.table_size(), 215);
}

#[test]
fn hpack_rejects() {
    let bad: &[&[u8]] = &[
        &[0x80],                                     // индекс 0
        &[0xbe],                                     // индекс 62 при пустой таблице
        &[0x82, 0x3f, 0xe1, 0x1f],                   // смена размера не в начале блока
        &[0x3f, 0xe2, 0x1f],                         // размер больше 4096
        &[0x00, 0x85, 0xff, 0xff, 0xff, 0xff, 0xff], // EOS в строке Хаффмана
        &[0x00, 0x81, 0x00],                         // дополнение не из единиц
        &[0x00, 0x82, 0x1f, 0xff],                   // дополнение длиннее 7 бит
        &[0x00, 0x05, b'a'],                         // строка длиннее блока
        &[0x1f, 0xff, 0xff, 0xff, 0xff, 0x0f],       // целое длиннее 2^24
    ];
    // Целое с лишними байтами продолжения (значение мало, байт много).
    let padded: &[u8] = &[0xbf, 0x80, 0x80, 0x80, 0x80, 0x01];
    for b in bad.iter().copied().chain([padded]) {
        let mut f = Vec::new();
        assert!(
            Decoder::new().decode(b, 1 << 20, &mut f).is_err(),
            "{b:02x?}"
        );
    }
    // Список больше предела: блок разобран, таблица обновлена, полей нет.
    let mut d = Decoder::new();
    let mut f = Vec::new();
    let block = hex("4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf be be be");
    assert!(!d.decode(&block, 100, &mut f).unwrap());
    assert_eq!(d.table_size(), 54);
}

fn block(list: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (n, v) in list {
        encode_field(n.as_bytes(), v.as_bytes(), &mut b);
    }
    b
}

fn get(path: &str) -> Vec<(&'static str, &'static str)> {
    let path: &'static str = Box::leak(path.to_string().into_boxed_str());
    vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
    ]
}

fn headers(id: u32, list: &[(&str, &str)], end: bool) -> Vec<u8> {
    frame(1, 0x4 | if end { 1 } else { 0 }, id, &block(list))
}

/// Кадры, которые соединение отдало клиенту: (тип, флаги, поток, данные).
fn frames(c: &mut Conn) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let out = std::mem::take(c.out());
    let mut v = Vec::new();
    let mut i = 0;
    while i + 9 <= out.len() {
        let len =
            (usize::from(out[i]) << 16) | (usize::from(out[i + 1]) << 8) | usize::from(out[i + 2]);
        let id = u32::from_be_bytes([out[i + 5], out[i + 6], out[i + 7], out[i + 8]]);
        v.push((out[i + 3], out[i + 4], id, out[i + 9..i + 9 + len].to_vec()));
        i += 9 + len;
    }
    assert_eq!(i, out.len());
    v
}

fn rst(f: &[(u8, u8, u32, Vec<u8>)], id: u32) -> Option<u32> {
    f.iter()
        .find(|x| x.0 == 3 && x.2 == id)
        .map(|x| u32::from_be_bytes(x.3[..4].try_into().unwrap()))
}

fn goaway(f: &[(u8, u8, u32, Vec<u8>)]) -> Option<u32> {
    f.iter()
        .find(|x| x.0 == 7)
        .map(|x| u32::from_be_bytes(x.3[4..8].try_into().unwrap()))
}

fn started() -> Conn {
    let mut c = Conn::new(Limits::default());
    c.recv(&client_start()).unwrap();
    let f = frames(&mut c);
    // Наши SETTINGS (push выключен, 48 потоков, окно потока 512 КиБ), окно соединения, ACK.
    assert_eq!(f[0].0, 4);
    assert_eq!(f[0].3, hex("0002 0000 0000 0003 0000 0030 0004 0008 0000 0006 0000 4000"));
    assert_eq!(f[1].0, 8);
    assert!(f.iter().any(|x| x.0 == 4 && x.1 == 1));
    c
}

fn as_ref(v: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    v.to_vec()
}

#[test]
fn get_becomes_http1() {
    let mut c = started();
    let mut list = get("/a?b=1");
    list.push(("cookie", "a=1"));
    list.push(("accept", "*/*"));
    list.push(("cookie", "b=2"));
    list.push(("te", "trailers"));
    c.recv(&headers(1, &as_ref(&list), true)).unwrap();
    assert_eq!(c.opened(), vec![1]);
    let up = String::from_utf8(c.up_pending(1).to_vec()).unwrap();
    assert_eq!(
        up,
        "GET /a?b=1 HTTP/1.1\r\nhost: example.com\r\naccept: */*\r\ncookie: a=1; b=2\r\nconnection: close\r\n\r\n"
    );
    let req = wsos_http1::parse_request(up.as_bytes()).unwrap();
    assert_eq!(req.body, wsos_http1::Body::None);
    assert_eq!(c.request_body(1), Some(ReqBody::None));
    c.up_written(1, up.len());

    // Ответ chunked: в HTTP/2 — данные без кадрирования, поля соединения
    // отброшены, имена — в нижнем регистре.
    let resp = b"HTTP/1.1 201 Created\r\nX-Thing: Yes\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(c.response(1, resp), resp.len());
    let f = frames(&mut c);
    let h = f.iter().find(|x| x.0 == 1).unwrap();
    assert_eq!(h.1, 0x4);
    let got = fields(&mut Decoder::new(), &h.3);
    assert_eq!(got, pairs(&[(":status", "201"), ("x-thing", "Yes")]));
    let d = f.iter().find(|x| x.0 == 0).unwrap();
    assert_eq!((d.1, d.3.as_slice()), (1, &b"hello"[..]));
    assert_eq!(c.closed(), vec![(1, false)]);
    assert_eq!(c.active(), 0);
}

#[test]
fn post_bodies() {
    let mut c = started();
    // Без content-length — chunked для входной точки.
    let mut list = get("/up");
    list[0].1 = "POST";
    c.recv(&headers(1, &as_ref(&list), false)).unwrap();
    c.recv(&frame(0, 0, 1, b"abc")).unwrap();
    c.recv(&frame(0, 1, 1, b"de")).unwrap();
    let up = String::from_utf8(c.up_pending(1).to_vec()).unwrap();
    assert!(up.ends_with("transfer-encoding: chunked\r\nconnection: close\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), "{up}");
    assert!(!c.request_complete(1));
    c.up_written(1, up.len());
    assert!(c.request_complete(1));
    // С content-length — как есть; расхождение с DATA — сброс потока.
    list.push(("content-length", "4"));
    c.recv(&headers(3, &as_ref(&list), false)).unwrap();
    c.recv(&frame(0, 1, 3, b"abcd")).unwrap();
    assert!(
        c.up_pending(3)
            .ends_with(b"content-length: 4\r\nconnection: close\r\n\r\nabcd")
    );
    c.recv(&headers(5, &as_ref(&list), false)).unwrap();
    frames(&mut c);
    c.recv(&frame(0, 1, 5, b"abc")).unwrap();
    assert_eq!(rst(&frames(&mut c), 5), Some(code::PROTOCOL_ERROR));
    c.recv(&headers(7, &as_ref(&list), false)).unwrap();
    c.recv(&frame(0, 0, 7, b"abcde")).unwrap();
    assert_eq!(rst(&frames(&mut c), 7), Some(code::PROTOCOL_ERROR));
    // content-length без DATA.
    c.recv(&headers(9, &as_ref(&list), true)).unwrap();
    assert_eq!(rst(&frames(&mut c), 9), Some(code::PROTOCOL_ERROR));
}

#[test]
fn malformed_requests_reset() {
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![("X-Upper", "1")],
        vec![("connection", "keep-alive")],
        vec![("transfer-encoding", "chunked")],
        vec![("keep-alive", "5")],
        vec![("upgrade", "websocket")],
        vec![("proxy-connection", "x")],
        vec![("te", "gzip")],
        vec![("x", "a\r\nb")],
        vec![("x", "a\nb")],
        vec![("x", "a\0b")],
        vec![("x", " lead")],
        vec![("x", "trail\t")],
        vec![("bad name", "1")],
        vec![("host", "other.com")],
        vec![("content-length", "1x")],
        vec![("content-length", "1"), ("content-length", "1")],
        vec![(":path", "/again")],
    ];
    let mut c = started();
    let mut id = 1;
    for extra in cases {
        let mut list = as_ref(&get("/"));
        list.extend(extra.iter().copied());
        c.recv(&headers(id, &list, true)).unwrap();
        assert!(c.opened().is_empty(), "{extra:?}");
        assert_eq!(
            rst(&frames(&mut c), id),
            Some(code::PROTOCOL_ERROR),
            "{extra:?}"
        );
        id += 2;
    }
    // Псевдозаголовки: неизвестный, после обычного, схема, путь, userinfo,
    // CONNECT, без :authority и host.
    let pseudo: Vec<Vec<(&str, &str)>> = vec![
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/"),
            (":protocol", "websocket"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            ("accept", "*/*"),
            (":authority", "a"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "a"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", ""),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "noslash"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/a b"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/admin#x"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "u@a"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "%"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "x:abc"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "x y"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "x/y"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", ""),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a:65536"),
            (":path", "/"),
        ],
        vec![
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "a:443"),
            (":path", "/"),
        ],
        vec![(":method", "GET"), (":scheme", "https"), (":path", "/")],
        vec![
            (":status", "200"),
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/"),
        ],
    ];
    for list in pseudo {
        c.recv(&headers(id, &list, true)).unwrap();
        assert!(c.opened().is_empty(), "{list:?}");
        assert_eq!(
            rst(&frames(&mut c), id),
            Some(code::PROTOCOL_ERROR),
            "{list:?}"
        );
        id += 2;
    }
    // host без :authority — можно; одинаковые — можно.
    let ok = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "a.example"),
    ];
    c.recv(&headers(id, &ok, true)).unwrap();
    assert_eq!(c.opened(), vec![id]);
    assert!(
        c.up_pending(id)
            .starts_with(b"GET / HTTP/1.1\r\nhost: a.example\r\n")
    );
    assert!(c.error().is_none());
    assert_eq!(c.counters.malformed, 34);
}

#[test]
fn flow_control_respects_windows() {
    let mut c = started();
    c.recv(&headers(1, &as_ref(&get("/big")), true)).unwrap();
    c.opened();
    let body = vec![b'x'; 60_000];
    let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", 200_000).into_bytes();
    resp.extend_from_slice(&body);
    let n = c.response(1, &resp);
    assert_eq!(n, resp.len());
    let n2 = c.response(1, &body);
    assert!(n2 > 0);
    let sent: usize = frames(&mut c)
        .iter()
        .filter(|x| x.0 == 0)
        .map(|x| x.3.len())
        .sum();
    // Окно потока по умолчанию — 65535: дальше ждём WINDOW_UPDATE.
    assert_eq!(sent, 65535);
    c.recv(&frame(8, 0, 1, &100_000u32.to_be_bytes())).unwrap();
    c.recv(&frame(8, 0, 0, &300_000u32.to_be_bytes())).unwrap();
    let sent: usize = frames(&mut c)
        .iter()
        .filter(|x| x.0 == 0)
        .map(|x| x.3.len())
        .sum();
    assert_eq!(sent, 60_000 + n2 - 65535);
    // Окно, закрытое дольше срока, — сброс потока.
    while c.response_room(1) > 0 {
        c.response(1, &body);
        frames(&mut c);
    }
    c.tick(1_000);
    c.tick(40_000);
    assert_eq!(rst(&frames(&mut c), 1), Some(code::CANCEL));
    assert_eq!(c.closed(), vec![(1, true)]);
}

#[test]
fn bad_gateway_and_eof() {
    let mut c = started();
    for id in [1, 3, 5] {
        c.recv(&headers(id, &as_ref(&get("/")), true)).unwrap();
    }
    c.opened();
    frames(&mut c);
    // Мусор вместо ответа — 502.
    c.response(1, b"garbage\r\n\r\n");
    let f = frames(&mut c);
    let h = f.iter().find(|x| x.0 == 1 && x.2 == 1).unwrap();
    assert_eq!(
        fields(&mut Decoder::new(), &h.3)[0],
        (":status".into(), "502".into())
    );
    // Обрыв посреди тела с длиной — сброс потока.
    c.response(3, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
    c.response_eof(3);
    assert_eq!(rst(&frames(&mut c), 3), Some(code::INTERNAL_ERROR));
    // Тело до закрытия — конец по закрытию.
    c.response(5, b"HTTP/1.1 200 OK\r\n\r\nabc");
    c.response_eof(5);
    let f = frames(&mut c);
    assert!(f.iter().any(|x| x.0 == 0 && x.2 == 5 && x.1 & 1 == 1));
    let closed = c.closed();
    assert!(
        closed.contains(&(1, false)) && closed.contains(&(3, true)) && closed.contains(&(5, false))
    );
}

#[test]
fn too_many_streams_refused() {
    let mut c = started();
    for i in 0..49 {
        c.recv(&headers(1 + 2 * i, &as_ref(&get("/")), true))
            .unwrap();
    }
    assert_eq!(c.opened().len(), 48);
    assert_eq!(rst(&frames(&mut c), 97), Some(code::REFUSED_STREAM));
}

#[test]
fn rapid_reset_goaway() {
    let mut c = started();
    let mut err = None;
    for i in 0..1000u32 {
        let id = 1 + 2 * i;
        let mut b = headers(id, &as_ref(&get("/")), true);
        b.extend_from_slice(&frame(3, 0, id, &code::CANCEL.to_be_bytes()));
        if let Err(e) = c.recv(&b) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err.unwrap().0, code::ENHANCE_YOUR_CALM);
    assert_eq!(goaway(&frames(&mut c)), Some(code::ENHANCE_YOUR_CALM));
    assert!(c.finished());
    assert!(c.closed().iter().all(|&(_, reset)| reset));
}

#[test]
fn control_floods_goaway() {
    // PING, SETTINGS, пустые DATA, неизвестные кадры.
    let floods: Vec<Vec<u8>> = vec![
        frame(6, 0, 0, &[0; 8]),
        frame(4, 0, 0, &[]),
        frame(0x20, 0, 0, b"x"),
        frame(2, 0, 1, &[0, 0, 0, 3, 16]),
    ];
    for f in floods {
        let mut c = started();
        let mut done = false;
        for _ in 0..2000 {
            if c.recv(&f).is_err() {
                done = true;
                break;
            }
            c.out().clear();
        }
        assert!(done, "{:?}", &f[..9]);
        assert_eq!(goaway(&frames(&mut c)), Some(code::ENHANCE_YOUR_CALM));
    }
    // WINDOW_UPDATE: закрытому потоку и крохами — из бюджета, обычные
    // прибавки при большой передаче — нет.
    for (id, inc) in [(1, 65_535u32), (0, 1), (3, 1)] {
        let mut c = started();
        for id in [1, 3] {
            c.recv(&headers(id, &as_ref(&get("/")), true)).unwrap();
        }
        c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        c.out().clear();
        let f = frame(8, 0, id, &inc.to_be_bytes());
        assert!((0..2000).any(|_| c.recv(&f).is_err()), "{id} {inc}");
        assert_eq!(goaway(&frames(&mut c)), Some(code::ENHANCE_YOUR_CALM));
    }
    // GOAWAY при открытом потоке соединения не кончает: повторы — из бюджета.
    let mut c = started();
    c.recv(&headers(1, &as_ref(&get("/")), true)).unwrap();
    let f = frame(7, 0, 0, &[0; 8]);
    assert!((0..2000).any(|_| c.recv(&f).is_err()));
    let mut c = started();
    for _ in 0..2000 {
        c.recv(&frame(8, 0, 0, &32_768u32.to_be_bytes())).unwrap();
    }
    // Ответы на PING не копятся, если клиент их не забирает.
    let mut c = Conn::new(Limits {
        control: (1 << 20, 0),
        ..Limits::default()
    });
    c.recv(&client_start()).unwrap();
    for _ in 0..2000 {
        c.recv(&frame(6, 0, 0, &[1; 8]).repeat(10)).unwrap();
        if !c.wants_read() {
            break;
        }
    }
    assert!(!c.wants_read());
    assert!(c.out().len() < wsos_h2::MAX_OUT + 64);
}

#[test]
fn continuation_flood_goaway() {
    let mut c = started();
    let b = block(&as_ref(&get("/")));
    c.recv(&frame(1, 0, 1, &b[..3])).unwrap();
    let mut err = None;
    for _ in 0..100 {
        if let Err(e) = c.recv(&frame(9, 0, 1, b"\x00\x00")) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err.unwrap().0, code::ENHANCE_YOUR_CALM);
    // CONTINUATION честного размера — запрос.
    let mut c = started();
    c.recv(&frame(1, 0, 1, &b[..3])).unwrap();
    c.recv(&frame(9, 0x4, 1, &b[3..])).unwrap();
    assert_eq!(c.opened(), vec![1]);
    // Чужой кадр между HEADERS и CONTINUATION — ошибка соединения.
    let mut c = started();
    c.recv(&frame(1, 0, 1, &b[..3])).unwrap();
    assert_eq!(
        c.recv(&frame(6, 0, 0, &[0; 8])).unwrap_err().0,
        code::PROTOCOL_ERROR
    );
}

#[test]
fn protocol_errors() {
    let bad: Vec<(Vec<u8>, u32)> = vec![
        (frame(1, 0x4, 2, &[0x82]), code::PROTOCOL_ERROR), // чётный поток
        (frame(0, 1, 1, b"x"), code::PROTOCOL_ERROR),      // DATA на неоткрытом потоке
        (frame(5, 0x4, 1, &[0, 0, 0, 2]), code::PROTOCOL_ERROR), // PUSH_PROMISE
        (frame(6, 0, 0, &[0; 7]), code::FRAME_SIZE_ERROR), // PING не 8 байт
        (frame(4, 0, 0, &[0, 2, 0, 0, 0, 2]), code::PROTOCOL_ERROR), // ENABLE_PUSH = 2
        (
            frame(4, 0, 0, &[0, 4, 0x80, 0, 0, 0]),
            code::FLOW_CONTROL_ERROR,
        ),
        (frame(4, 0, 0, &[0, 5, 0, 0, 0x10, 0]), code::PROTOCOL_ERROR), // кадр < 16384
        (frame(8, 0, 0, &[0, 0, 0, 0]), code::PROTOCOL_ERROR),          // WINDOW_UPDATE 0
        (
            frame(8, 0, 0, &[0x7f, 0xff, 0xff, 0xff]),
            code::FLOW_CONTROL_ERROR,
        ),
        (frame(3, 0, 1, &[0, 0, 0, 8]), code::PROTOCOL_ERROR), // RST на неоткрытом
        (frame(9, 0x4, 1, &[0x82]), code::PROTOCOL_ERROR),     // CONTINUATION без HEADERS
        (frame(1, 0x4, 1, &[0x80]), code::COMPRESSION_ERROR),  // HPACK индекс 0
        // Кадры соединения на потоке, кадры потока — на соединении.
        (frame(0, 1, 0, b"x"), code::PROTOCOL_ERROR),
        (frame(1, 0x4, 0, &[0x82]), code::PROTOCOL_ERROR),
        (frame(2, 0, 0, &[0; 5]), code::PROTOCOL_ERROR),
        (frame(3, 0, 0, &[0; 4]), code::PROTOCOL_ERROR),
        (frame(4, 0, 1, &[]), code::PROTOCOL_ERROR),
        (frame(6, 0, 1, &[0; 8]), code::PROTOCOL_ERROR),
        (frame(7, 0, 1, &[0; 8]), code::PROTOCOL_ERROR),
        // Длина не та, что у кадра этого вида.
        (frame(1, 0x24, 1, &[0; 4]), code::FRAME_SIZE_ERROR), // HEADERS с приоритетом
        (frame(3, 0, 1, &[0; 3]), code::FRAME_SIZE_ERROR),
        (frame(4, 0, 0, &[0; 5]), code::FRAME_SIZE_ERROR),
        (frame(4, 1, 0, &[0; 6]), code::FRAME_SIZE_ERROR), // ACK с настройками
        (frame(7, 0, 0, &[0; 7]), code::FRAME_SIZE_ERROR),
        (frame(8, 0, 0, &[0; 3]), code::FRAME_SIZE_ERROR),
        (frame(4, 0, 0, &[0, 8, 0, 0, 0, 2]), code::PROTOCOL_ERROR), // ENABLE_CONNECT_PROTOCOL = 2
        (frame(4, 0, 0, &[0, 5, 1, 0, 0, 0]), code::PROTOCOL_ERROR), // кадр > 2^24-1
        (frame(8, 0, 1, &[0, 0, 0x40, 0]), code::PROTOCOL_ERROR),    // окно неоткрытого потока
        (
            [&[0, 0x40, 1][..], &[0, 0, 0, 0, 1], &[0; 16385]].concat(),
            code::FRAME_SIZE_ERROR,
        ),
    ];
    for (f, want) in bad {
        let mut c = started();
        assert_eq!(c.recv(&f).unwrap_err().0, want, "{:02x?}", &f[..9]);
        assert_eq!(goaway(&frames(&mut c)), Some(want));
    }
    // Без предисловия и без SETTINGS первым кадром.
    let mut c = Conn::new(Limits::default());
    assert!(c.recv(b"GET / HTTP/1.1\r\n\r\n").is_err());
    let mut c = Conn::new(Limits::default());
    let mut b = wsos_h2::PREFACE.to_vec();
    b.extend_from_slice(&frame(6, 0, 0, &[0; 8]));
    assert!(c.recv(&b).is_err());
}

#[test]
fn list_too_large_gets_431() {
    let mut c = started();
    let big = "x".repeat(1000);
    let mut list = as_ref(&get("/"));
    for _ in 0..17 {
        list.push(("a", big.as_str()));
    }
    let b = block(&list);
    c.recv(&frame(1, 1, 1, &b[..10_000])).unwrap();
    c.recv(&frame(9, 4, 1, &b[10_000..])).unwrap();
    assert!(c.opened().is_empty());
    let f = frames(&mut c);
    let h = f.iter().find(|x| x.0 == 1).unwrap();
    assert_eq!(
        fields(&mut Decoder::new(), &h.3)[0],
        (":status".into(), "431".into())
    );
    assert!(c.error().is_none());
}

/// Аудит 16.12, H2: ответ 431 расходует бюджет сбросов — поток слишком
/// больших блоков упирается в ENHANCE_YOUR_CALM, а не занимает разбор.
#[test]
fn repeated_431_spends_resets() {
    let mut c = started();
    let big = "x".repeat(1000);
    let mut list = as_ref(&get("/"));
    for _ in 0..17 {
        list.push(("a", big.as_str()));
    }
    let b = block(&list);
    let mut id = 1;
    let err = loop {
        assert!(id < 2 * 1000, "431 without limit");
        if let Err(e) = c
            .recv(&frame(1, 1, id, &b[..10_000]))
            .and_then(|_| c.recv(&frame(9, 4, id, &b[10_000..])))
        {
            break e;
        }
        let _ = frames(&mut c);
        id += 2;
    };
    assert_eq!(err.0, code::ENHANCE_YOUR_CALM);
}

/// Аудит 16.12, H2: ссылка на длинное имя из таблицы — 2 байта блока и
/// ~4 КиБ копий; без предела блок в 32 КиБ давал сотни мегабайт.
#[test]
fn hpack_indexed_name_amplification_is_bounded() {
    let mut d = Decoder::new();
    let name = vec![b'n'; 4000];
    // Литерал с индексацией и новым именем: запись 62.
    let mut first = vec![0x40];
    first.push(0x7f);
    let mut rest = 4000 - 127;
    while rest >= 0x80 {
        first.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    first.push(rest as u8);
    first.extend_from_slice(&name);
    first.push(0);
    let mut f = Vec::new();
    assert!(d.decode(&first, 16 * 1024, &mut f).unwrap());
    // Литерал с индексацией по имени 62 и пустым значением, 16 тысяч раз.
    let flood: Vec<u8> = [0x7e, 0x00].repeat(16 * 1024);
    let mut f = Vec::new();
    assert!(d.decode(&flood, 16 * 1024, &mut f).is_err());
    assert!(f.len() <= 4, "{} fields", f.len());
}

/// Ошибки терминатора на `HEAD` — без DATA: тела у такого ответа нет.
#[test]
fn errors_to_head_have_no_body() {
    let mut head = get("/");
    head[0].1 = "HEAD";
    let mut big = head.clone();
    let filler: &'static str = Box::leak("x".repeat(1000).into_boxed_str());
    big.extend([("a", filler); 17]);
    let b = block(&big);
    let mut c = started();
    c.recv(&headers(1, &as_ref(&head), true)).unwrap();
    c.upstream_failed(1);
    c.recv(&frame(1, 1, 3, &b[..10_000])).unwrap();
    c.recv(&frame(9, 4, 3, &b[10_000..])).unwrap();
    let f = frames(&mut c);
    for id in [1, 3] {
        assert!(!f.iter().any(|x| x.0 == 0 && x.2 == id), "DATA on {id}");
        let h = f.iter().find(|x| x.0 == 1 && x.2 == id).unwrap();
        assert_eq!(h.1 & 1, 1, "END_STREAM on {id}");
    }
}

#[test]
fn fuzz_check_seeds() {
    // Запросы фаззера: GET, POST chunked, POST с длиной, сбросы, мусор.
    let mut seq = Vec::new();
    let mut post = as_ref(&get("/p"));
    post[0] = (":method", "POST");
    seq.extend(headers(1, &as_ref(&get("/")), true));
    seq.extend(headers(3, &post, false));
    seq.extend(frame(0, 0, 3, b"hello"));
    seq.extend(frame(0, 1, 3, b""));
    post.push(("content-length", "3"));
    seq.extend(headers(5, &post, false));
    seq.extend(frame(0, 1, 5, b"abc"));
    seq.extend(headers(7, &post, false));
    seq.extend(frame(3, 0, 7, &[0, 0, 0, 8]));
    seq.extend(b"\x00\x00\x01\x00\x01\x00\x00\x00\x09z");
    wsos_h2::check::run(&seq);
    for i in 0..seq.len() {
        let mut s = seq.clone();
        s[i] ^= 0x5a;
        wsos_h2::check::run(&s);
        wsos_h2::check::run(&seq[..i]);
    }
}

/// Литерал с индексацией: поле попадает в динамическую таблицу HPACK.
fn indexed(name: &str, value: &str) -> Vec<u8> {
    let mut b = vec![0x40, name.len() as u8];
    b.extend_from_slice(name.as_bytes());
    b.push(value.len() as u8);
    b.extend_from_slice(value.as_bytes());
    b
}

#[test]
fn hpack_in_sync_after_stream_errors() {
    // Каждый отказ ниже — после разбора блока: запись, которую блок
    // добавил в таблицу, видна следующему запросу по индексу 62.
    let mut c = started();
    let ok = block(&get("/"));
    c.recv(&frame(
        1,
        5,
        1,
        &[ok.clone(), indexed("x-v", "old")].concat(),
    ))
    .unwrap();
    assert_eq!(c.opened(), vec![1]);
    // Приоритет потока — он сам (ошибка потока).
    let prio = [&[0, 0, 0, 3, 16][..], &ok, &indexed("x-v", "self-dep")].concat();
    c.recv(&frame(1, 0x20 | 5, 3, &prio)).unwrap();
    assert_eq!(rst(&frames(&mut c), 3), Some(code::PROTOCOL_ERROR));
    let check = |c: &mut Conn, id: u32, want: &str| {
        c.recv(&frame(1, 5, id, &[ok.clone(), vec![0xbe]].concat()))
            .unwrap();
        assert_eq!(c.opened(), vec![id]);
        let up = String::from_utf8(c.up_pending(id).to_vec()).unwrap();
        assert!(up.contains(&format!("x-v: {want}\r\n")), "{up}");
    };
    check(&mut c, 5, "self-dep");
    // Запрещённое поле (отказ после разбора).
    c.recv(&frame(
        1,
        5,
        7,
        &[
            ok.clone(),
            indexed("x-v", "malformed"),
            block(&[("X-Upper", "1")]),
        ]
        .concat(),
    ))
    .unwrap();
    assert_eq!(rst(&frames(&mut c), 7), Some(code::PROTOCOL_ERROR));
    check(&mut c, 9, "malformed");
    // Блок закрытого потока (клиент ещё не узнал о сбросе).
    c.recv(&frame(1, 5, 7, &indexed("x-v", "closed"))).unwrap();
    check(&mut c, 11, "closed");
    // Лишний поток (REFUSED_STREAM).
    let mut c2 = Conn::new(Limits {
        max_streams: 1,
        ..Limits::default()
    });
    c2.recv(&client_start()).unwrap();
    c2.recv(&frame(1, 5, 1, &ok)).unwrap();
    c2.recv(&frame(
        1,
        5,
        3,
        &[ok.clone(), indexed("x-v", "refused")].concat(),
    ))
    .unwrap();
    assert_eq!(rst(&frames(&mut c2), 3), Some(code::REFUSED_STREAM));
    c2.recv(&frame(3, 0, 1, &code::CANCEL.to_be_bytes()))
        .unwrap();
    c2.opened();
    check(&mut c2, 5, "refused");
    // Трейлеры с отказом.
    let mut post = get("/p");
    post[0].1 = "POST";
    c.recv(&headers(13, &post, false)).unwrap();
    c.recv(&frame(
        1,
        5,
        13,
        &[indexed("x-v", "trailer"), block(&[("connection", "close")])].concat(),
    ))
    .unwrap();
    assert_eq!(rst(&frames(&mut c), 13), Some(code::PROTOCOL_ERROR));
    c.opened();
    check(&mut c, 15, "trailer");
    assert!(c.error().is_none());
}

#[test]
fn closed_stream_headers_flood_goaway() {
    // Поток сбросили мы: блоки для него пропускаются, но не бесконечно.
    let mut c = started();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.refuse(1);
    let mut err = None;
    for _ in 0..2000 {
        if let Err(e) = c.recv(&headers(1, &get("/"), true)) {
            err = Some(e);
            break;
        }
        c.out().clear();
    }
    assert_eq!(err.unwrap().0, code::ENHANCE_YOUR_CALM);
}

const DONE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// Поток закончил клиент: DATA в него — ошибка потока, HEADERS — соединения
/// (RFC 9113, 5.1; h2spec 5.1/8, 9, 11, 12 и 5.1.1/2).
#[test]
fn frames_on_streams_the_client_closed_are_errors() {
    let ended = || {
        let mut c = started();
        c.recv(&headers(5, &get("/"), true)).unwrap();
        c.response(5, DONE);
        assert_eq!(c.active(), 0);
        c
    };
    let cancelled = || {
        let mut c = started();
        c.recv(&headers(5, &get("/"), false)).unwrap();
        c.recv(&frame(3, 0, 5, &code::CANCEL.to_be_bytes())).unwrap();
        c
    };
    // Поток 3 не открывался: его номер меньше прежнего.
    for (mut c, id) in [(ended(), 5), (cancelled(), 5), (ended(), 3)] {
        c.out().clear();
        c.opened();
        c.recv(&frame(0, 0, id, b"late")).unwrap();
        let out = frames(&mut c);
        assert_eq!((rst(&out, id), goaway(&out)), (Some(code::STREAM_CLOSED), None), "{id}");
        // Ответ один: остальное клиент мог послать до него.
        c.recv(&frame(0, 1, id, b"late")).unwrap();
        c.recv(&headers(id, &get("/late"), true)).unwrap();
        assert!(frames(&mut c).is_empty() && c.opened().is_empty());
        c.recv(&headers(7, &get("/next"), true)).unwrap();
        assert_eq!(c.opened(), [7]);
    }
    for (mut c, id) in [(ended(), 5), (cancelled(), 5), (ended(), 3)] {
        c.opened();
        assert_eq!(c.recv(&headers(id, &get("/late"), true)).unwrap_err().0, code::STREAM_CLOSED);
        assert_eq!(goaway(&frames(&mut c)), Some(code::STREAM_CLOSED));
        assert!(c.opened().is_empty());
    }
    // WINDOW_UPDATE, RST_STREAM и PRIORITY в конце потока разрешены.
    let mut c = ended();
    c.out().clear();
    for f in [frame(8, 0, 5, &9000u32.to_be_bytes()), frame(3, 0, 5, &[0; 4]), frame(2, 0, 5, &[0, 0, 0, 0, 1])] {
        c.recv(&f).unwrap();
    }
    assert!(frames(&mut c).is_empty());
}

/// Поток закрыли мы, а клиент об этом ещё не знал: тело и трейлеры, которые
/// были в пути, не ошибка, и соседние потоки живут.
#[test]
fn frames_in_flight_when_we_close_are_forgiven() {
    let mut post = get("/up");
    post[0].1 = "POST";
    let big = "v".repeat(20_000);
    let mut large = post.clone();
    large.push(("x-big", &big));
    let early: fn(&mut Conn) = |c| {
        c.response(1, b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
    };
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, fn(&mut Conn));
    let cases: [Case; 4] = [
        ("early answer", post.clone(), early),
        ("refused", post.clone(), |c| c.refuse(1)),
        ("malformed", [post.clone(), vec![("X-Upper", "1")]].concat(), |_| ()),
        ("431", large, |_| ()),
    ];
    for (name, head, close) in cases {
        let mut c = started();
        // Блок длиннее кадра — с CONTINUATION.
        let block = block(&head);
        let parts: Vec<&[u8]> = block.chunks(16_000).collect();
        for (i, part) in parts.iter().enumerate() {
            let last = if i + 1 == parts.len() { 4 } else { 0 };
            c.recv(&frame(if i == 0 { 1 } else { 9 }, last, 1, part)).unwrap();
        }
        close(&mut c);
        assert_eq!(c.active(), 0, "{name}");
        c.out().clear();
        c.opened();
        for _ in 0..3 {
            c.recv(&frame(0, 0, 1, b"body")).unwrap();
        }
        c.recv(&headers(1, &[("x-sum", "1")], true)).unwrap();
        assert!(frames(&mut c).is_empty(), "{name}");
        c.recv(&headers(3, &get("/"), true)).unwrap();
        assert_eq!(c.opened(), [3], "{name}");
    }
}

/// Память о закрытых нами потоках ограничена. Вытесненный поток клиенту в вину
/// не ставится, а новый, который он закончил сам, — ставится.
#[test]
fn forgotten_streams_are_not_blamed_on_the_client() {
    let mut c = Conn::new(Limits { resets: (1000, 1000), ..Limits::default() });
    c.recv(&client_start()).unwrap();
    for id in (1..).step_by(2).take(300) {
        c.recv(&headers(id, &get("/"), false)).unwrap();
        c.refuse(id);
    }
    c.recv(&headers(601, &get("/"), true)).unwrap();
    c.response(601, DONE);
    c.out().clear();
    for id in [1, 299, 599] {
        c.recv(&frame(0, 0, id, b"late")).unwrap();
        c.recv(&headers(id, &[("x-sum", "1")], true)).unwrap();
    }
    assert!(frames(&mut c).is_empty());
    assert_eq!(c.recv(&headers(601, &get("/"), true)).unwrap_err().0, code::STREAM_CLOSED);
}

/// Ответ на каждый такой поток стоит сброса: бесконечно их не наберёшь.
#[test]
fn data_on_closed_streams_spends_resets() {
    let mut c = started();
    let mut late = (1u32..).step_by(2).take(5000);
    assert!(late.any(|id| {
        c.recv(&headers(id, &get("/"), true)).unwrap();
        c.response(id, DONE);
        c.recv(&frame(0, 0, id, b"late")).is_err()
    }));
    assert_eq!(goaway(&frames(&mut c)), Some(code::ENHANCE_YOUR_CALM));
}

#[test]
fn trailers_checked_like_headers() {
    let mut post = get("/p");
    post[0].1 = "POST";
    let bad: Vec<Vec<(&str, &str)>> = vec![
        vec![("X-Upper", "1")],
        vec![("connection", "close")],
        vec![("transfer-encoding", "chunked")],
        vec![("content-length", "1")],
        vec![("host", "evil.example")],
        vec![("te", "trailers")],
        vec![(":path", "/x")],
        vec![("x", "a\nb")],
        vec![("x", " lead")],
    ];
    let mut c = started();
    let mut id = 1;
    for t in bad {
        c.recv(&headers(id, &post, false)).unwrap();
        c.recv(&frame(0, 0, id, b"abc")).unwrap();
        c.recv(&headers(id, &t, true)).unwrap();
        assert_eq!(
            rst(&frames(&mut c), id),
            Some(code::PROTOCOL_ERROR),
            "{t:?}"
        );
        id += 2;
    }
    // Трейлеры без END_STREAM.
    c.recv(&headers(id, &post, false)).unwrap();
    c.recv(&headers(id, &[("x-sum", "1")], false)).unwrap();
    assert_eq!(rst(&frames(&mut c), id), Some(code::PROTOCOL_ERROR));
    id += 2;
    // Честные трейлеры: тело chunked кончается, полей во входной точке нет.
    c.recv(&headers(id, &post, false)).unwrap();
    c.recv(&frame(0, 0, id, b"abc")).unwrap();
    c.recv(&headers(
        id,
        &[("grpc-status", "0"), ("x-checksum", "abc")],
        true,
    ))
    .unwrap();
    let up = String::from_utf8(c.up_pending(id).to_vec()).unwrap();
    assert!(
        up.ends_with("\r\n\r\n3\r\nabc\r\n0\r\n\r\n") && !up.contains("grpc-status"),
        "{up}"
    );
    assert!(c.error().is_none());
}

#[test]
fn informational_responses_forwarded() {
    let mut c = started();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.recv(&headers(3, &get("/"), true)).unwrap();
    c.opened();
    frames(&mut c);
    let resp = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    // По байту: заголовки складываются из кусков.
    for b in resp.chunks(1) {
        c.response(1, b);
    }
    let f = frames(&mut c);
    let h: Vec<_> = f.iter().filter(|x| x.0 == 1 && x.2 == 1).collect();
    assert_eq!(h.len(), 3);
    let mut d = Decoder::new();
    assert_eq!(fields(&mut d, &h[0].3), pairs(&[(":status", "100")]));
    assert_eq!(
        fields(&mut d, &h[1].3),
        pairs(&[(":status", "103"), ("link", "</s.css>; rel=preload")])
    );
    assert_eq!(
        fields(&mut d, &h[2].3),
        pairs(&[(":status", "200"), ("content-length", "2")])
    );
    assert!(
        h.iter().all(|x| x.1 & 1 == 0),
        "1xx и заголовки ответа с телом — без END_STREAM"
    );
    let body: Vec<u8> = f
        .iter()
        .filter(|x| x.0 == 0 && x.2 == 1)
        .flat_map(|x| x.3.clone())
        .collect();
    assert_eq!(body, b"ok");
    assert!(f.iter().any(|x| x.0 == 0 && x.2 == 1 && x.1 & 1 == 1));
    // 100, затем мусор — 502 после информационного ответа.
    c.response(3, b"HTTP/1.1 100 Continue\r\n\r\nnot http\r\n\r\n");
    let f = frames(&mut c);
    let h: Vec<_> = f.iter().filter(|x| x.0 == 1 && x.2 == 3).collect();
    let mut d = Decoder::new();
    assert_eq!(fields(&mut d, &h[0].3)[0].1, "100");
    assert_eq!(fields(&mut d, &h[1].3)[0].1, "502");
}

#[test]
fn corrupted_chunked_responses_reset() {
    let bodies: [&[u8]; 6] = [
        b"zz\r\n",
        b"5\r\nhelloX",
        b"5\nhello",
        b"3;ext\x01\r\nabc",
        b"3\r\nabc\r\n0\r\nbad\ntrailer\r\n\r\n",
        b"1234567890abcdef0\r\n",
    ];
    let mut c = started();
    for (i, body) in bodies.iter().enumerate() {
        let id = 1 + 2 * i as u32;
        c.recv(&headers(id, &get("/"), true)).unwrap();
        c.opened();
        c.response(id, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        c.response(id, body);
        assert_eq!(
            rst(&frames(&mut c), id),
            Some(code::INTERNAL_ERROR),
            "{:?}",
            String::from_utf8_lossy(body)
        );
    }
    // Обрыв посреди chunked — сброс, а не конец ответа.
    c.recv(&headers(99, &get("/"), true)).unwrap();
    c.response(
        99,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
    );
    c.response_eof(99);
    let f = frames(&mut c);
    assert_eq!(rst(&f, 99), Some(code::INTERNAL_ERROR));
    assert!(!f.iter().any(|x| x.0 == 0 && x.2 == 99 && x.1 & 1 == 1));
    // Честный chunked с трейлерами — тело без кадрирования.
    c.recv(&headers(101, &get("/"), true)).unwrap();
    c.response(
        101,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
    );
    let body: Vec<u8> = frames(&mut c)
        .iter()
        .filter(|x| x.0 == 0 && x.2 == 101)
        .flat_map(|x| x.3.clone())
        .collect();
    assert_eq!(body, b"abc");
    assert!(c.error().is_none());
}

fn settings(k: u16, v: u32) -> Vec<u8> {
    frame(4, 0, 0, &[&k.to_be_bytes()[..], &v.to_be_bytes()].concat())
}

fn data_sent(f: &[(u8, u8, u32, Vec<u8>)], id: u32) -> usize {
    f.iter()
        .filter(|x| x.0 == 0 && x.2 == id)
        .map(|x| x.3.len())
        .sum()
}

#[test]
fn window_changes_during_transfer() {
    let mut c = started();
    c.recv(&frame(8, 0, 0, &1_000_000u32.to_be_bytes()))
        .unwrap();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.opened();
    c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
    c.response(1, &[b'x'; 60_000]);
    c.response(1, &[b'x'; 40_000]);
    assert_eq!(data_sent(&frames(&mut c), 1), 65535);
    // Окно потока по SETTINGS — 0: окно уходит в минус, WINDOW_UPDATE его
    // только возвращает к нулю — данных нет.
    c.recv(&settings(4, 0)).unwrap();
    c.recv(&frame(8, 0, 1, &65535u32.to_be_bytes())).unwrap();
    assert_eq!(data_sent(&frames(&mut c), 1), 0);
    // Окно больше — остаток уходит.
    c.recv(&settings(4, 131_070)).unwrap();
    let f = frames(&mut c);
    assert_eq!(data_sent(&f, 1), 100_000 - 65535);
    assert!(f.iter().any(|x| x.0 == 0 && x.2 == 1 && x.1 & 1 == 1));
    assert!(c.error().is_none());
}

#[test]
fn window_overflows() {
    // WINDOW_UPDATE потока сверх 2^31-1 — сброс потока, соединение живо.
    let mut c = started();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.recv(&frame(8, 0, 1, &0x7fff_ffffu32.to_be_bytes()))
        .unwrap();
    assert_eq!(rst(&frames(&mut c), 1), Some(code::FLOW_CONTROL_ERROR));
    assert!(c.error().is_none());
    // SETTINGS, после которых окно потока больше 2^31-1, — GOAWAY.
    c.recv(&headers(3, &get("/"), true)).unwrap();
    c.recv(&frame(8, 0, 3, &(0x7fff_ffffu32 - 65535).to_be_bytes()))
        .unwrap();
    assert_eq!(
        c.recv(&settings(4, 65536)).unwrap_err().0,
        code::FLOW_CONTROL_ERROR
    );
    // Клиент шлёт сверх окна потока (512 КиБ), мы его не открывали.
    let mut post = get("/p");
    post[0].1 = "POST";
    let mut c = started();
    c.recv(&headers(1, &post, false)).unwrap();
    for _ in 0..32 {
        c.recv(&frame(0, 0, 1, &[0; 16384])).unwrap();
    }
    assert_eq!(rst(&frames(&mut c), 1), None);
    c.recv(&frame(0, 0, 1, b"x")).unwrap();
    assert_eq!(rst(&frames(&mut c), 1), Some(code::FLOW_CONTROL_ERROR));
    // Сверх окна соединения (1 МиБ) — GOAWAY.
    let mut c = started();
    let mut err = None;
    'outer: for i in 0..20 {
        let id = 1 + 2 * i;
        c.recv(&headers(id, &post, false)).unwrap();
        for n in [16384, 16384, 16384, 16383] {
            if let Err(e) = c.recv(&frame(0, 0, id, &vec![0; n])) {
                err = Some(e);
                break 'outer;
            }
        }
    }
    assert_eq!(err.unwrap().0, code::FLOW_CONTROL_ERROR);
}

#[test]
fn timeouts_without_network_activity() {
    // Окно соединения закрыто, клиент молчит: только tick — GOAWAY.
    let mut c = started();
    c.recv(&settings(4, 1 << 20)).unwrap();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.opened();
    c.set_now(1000);
    c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
    c.response(1, &[b'x'; 60_000]);
    c.response(1, &[b'x'; 40_000]);
    frames(&mut c);
    c.tick(20_000);
    assert!(c.error().is_none());
    c.tick(32_000);
    assert_eq!(c.error().unwrap().0, code::ENHANCE_YOUR_CALM);
    assert_eq!(goaway(&frames(&mut c)), Some(code::ENHANCE_YOUR_CALM));
    // Без ждущих данных молчание само по себе — не ошибка (простой
    // соединения — забота терминатора).
    let mut c = started();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.tick(10_000_000);
    assert!(c.error().is_none());
}

#[test]
fn client_that_stops_reading_is_dropped() {
    // Окна открыты, но TCP клиент не читает: `out` полон и не убывает.
    let start = || {
        let mut c = started();
        c.recv(&settings(4, 1 << 30)).unwrap();
        c.recv(&frame(8, 0, 0, &(1u32 << 30).to_be_bytes())).unwrap();
        c.recv(&headers(1, &get("/"), true)).unwrap();
        c.opened();
        c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n");
        while !c.out().is_empty() {
            c.out().clear();
        }
        while c.out().len() < wsos_h2::MAX_OUT {
            assert!(c.response(1, &[b'x'; 60_000]) > 0);
            c.flush();
        }
        c.response(1, &[b'x'; 60_000]);
        c.flush();
        c
    };
    let mut c = start();
    c.tick(29_000);
    c.flush();
    assert!(c.error().is_none());
    c.tick(31_000);
    assert_eq!(c.error().unwrap().0, code::ENHANCE_YOUR_CALM);
    // Клиент медленный, но читает: соединение живёт.
    let mut c = start();
    for i in 1..=20 {
        c.out().drain(..1000);
        c.set_now(i * 20_000);
        c.flush();
        c.response(1, &[b'x'; 10_000]);
        c.flush();
        c.tick(i * 20_000);
        assert!(c.error().is_none(), "{i}");
    }
}

#[test]
fn upstream_is_free_before_the_client_took_the_answer() {
    let mut c = Conn::new(Limits {
        keep_alive: true,
        ..Limits::default()
    });
    c.recv(&client_start()).unwrap();
    // Окна нет: ответ остаётся в очереди потока.
    c.recv(&settings(4, 0)).unwrap();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.opened();
    assert_eq!(c.upstream_done(1), None);
    let n = c.up_pending(1).len();
    c.up_written(1, n);
    c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab");
    assert_eq!(c.upstream_done(1), None);
    c.response(1, b"cd");
    assert_eq!(c.upstream_done(1), Some(true));
    assert_eq!(c.active(), 1);
    c.recv(&frame(8, 0, 1, &4u32.to_be_bytes())).unwrap();
    c.flush();
    assert_eq!((c.active(), c.upstream_done(1)), (0, None));
}

/// Терминатор ограничивает память всех соединений по [`Conn::queued`]:
/// отданное не должно в ней оставаться.
#[test]
fn queued_memory_is_counted_and_returned() {
    let mut c = started();
    c.recv(&settings(4, 0)).unwrap();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    c.opened();
    assert!(c.queued().to_up > 0);
    let n = c.up_pending(1).len();
    c.up_written(1, n);
    assert_eq!(c.queued().to_up, 0);
    c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n");
    c.response(1, &[7; 40000]);
    assert!(c.queued().to_client >= 40000);
    c.recv(&frame(8, 0, 1, &40000u32.to_be_bytes())).unwrap();
    c.flush();
    let sent = frames(&mut c);
    assert_eq!(data_sent(&sent, 1), 40000);
    *c.out() = Vec::new();
    assert_eq!(c.queued(), wsos_h2::Queued::default());
}

#[test]
fn streams_share_connection_window() {
    // Поток 5 выбрал окно соединения (65535); у потоков 1 и 3 данные ждут.
    // Окно открылось на 40000 — их делят оба потока, а не первый по номеру.
    let mut c = started();
    for id in [1, 3, 5] {
        c.recv(&headers(id, &get("/"), true)).unwrap();
    }
    c.opened();
    c.response(5, b"HTTP/1.1 200 OK\r\nContent-Length: 65535\r\n\r\n");
    c.response(5, &[b'x'; 65535]);
    for id in [1, 3] {
        c.response(id, b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n");
        c.response(id, &[b'x'; 60_000]);
    }
    let f = frames(&mut c);
    assert_eq!(
        (data_sent(&f, 1), data_sent(&f, 3), data_sent(&f, 5)),
        (0, 0, 65535)
    );
    c.recv(&frame(8, 0, 0, &40_000u32.to_be_bytes())).unwrap();
    let f = frames(&mut c);
    let (a, b) = (data_sent(&f, 1), data_sent(&f, 3));
    assert_eq!(a + b, 40_000);
    assert!(a >= 16384 && b >= 16384, "{a} {b}");
}

#[test]
fn upstream_reuse_only_after_clean_exchange() {
    let keep = Limits {
        keep_alive: true,
        ..Limits::default()
    };
    let mut c = Conn::new(keep);
    c.recv(&client_start()).unwrap();
    let mut post = get("/p");
    post[0].1 = "POST";
    // id → (ответ входной точки, тело запроса досылается после ответа)
    let cases: [(u32, &[u8], bool, bool); 6] = [
        (
            1,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            false,
            true,
        ),
        (
            3,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
            false,
        ),
        (
            5,
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
            false,
            false,
        ),
        (7, b"HTTP/1.1 200 OK\r\n\r\nuntil close", false, false),
        (
            9,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA",
            false,
            false,
        ),
        // Ответ раньше конца тела запроса (413): в соединении — остаток тела.
        (
            11,
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n",
            true,
            false,
        ),
    ];
    for &(id, resp, early, want) in &cases {
        if early {
            c.recv(&headers(id, &post, false)).unwrap();
        } else {
            c.recv(&headers(id, &get("/"), true)).unwrap();
        }
        c.opened();
        let up = c.up_pending(id).len();
        let text = String::from_utf8(c.up_pending(id).to_vec()).unwrap();
        assert!(!text.contains("connection: close"), "{text}");
        c.up_written(id, up);
        c.response(id, resp);
        if id == 7 {
            c.response_eof(id);
        }
        frames(&mut c);
        let closed = c.closed();
        assert!(closed.contains(&(id, false)), "{id}: {closed:?}");
        assert_eq!(c.reusable(id), want, "поток {id}");
        assert!(!c.reusable(id), "ответ — один раз");
    }
    // Сброшенный клиентом поток — нет.
    c.recv(&headers(13, &get("/"), true)).unwrap();
    c.recv(&frame(3, 0, 13, &code::CANCEL.to_be_bytes()))
        .unwrap();
    assert_eq!(c.closed(), vec![(13, true)]);
    assert!(!c.reusable(13));
    // Без keep_alive — `connection: close` и никогда не свободно.
    let mut c = started();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    assert!(
        String::from_utf8(c.up_pending(1).to_vec())
            .unwrap()
            .ends_with("connection: close\r\n\r\n")
    );
    let n = c.up_pending(1).len();
    c.up_written(1, n);
    c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    frames(&mut c);
    assert_eq!(c.closed(), vec![(1, false)]);
    assert!(!c.reusable(1));
}

/// Ответ у предела заголовка программы плюс то, что добавила входная точка
/// (16 `add_header` по 1 КиБ), — не 502 (аудит 2026-12-16, L6).
#[test]
fn response_with_gateway_headers_is_accepted() {
    let mut head = String::from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n");
    while head.len() < wsos_http1::MAX_HEAD - 100 {
        head.push_str(&format!("X-App-{}: {}\r\n", head.len(), "a".repeat(200)));
    }
    for i in 0..16 {
        head.push_str(&format!("X-Added-{i}: {}\r\n", "b".repeat(1000)));
    }
    head.push_str("X-Content-Type-Options: nosniff\r\n\r\nok");
    let mut r = wsos_h2::Response::new(false);
    let mut out = wsos_h2::Parsed::default();
    r.feed(head.as_bytes(), &mut out).expect("parsed");
    assert!(out.headers.is_some() && out.end, "{out:?}");
    assert_eq!(out.data, b"ok");
}

/// Окно соединения, занятое телами сброшенных потоков, возвращается: иначе
/// загрузки на этом соединении вставали бы навсегда (аудит 2026-12-20).
#[test]
fn closed_streams_return_the_connection_window() {
    for by_client in [true, false] {
        let mut c = started();
        let mut window: i64 = 1 << 20;
        let mut post = get("/up");
        post[0].1 = "POST";
        // Тела не забирает никто: каждый поток занимает всё своё окно.
        for id in (1..).step_by(2).take(16) {
            c.recv(&headers(id, &post, false)).unwrap();
            for _ in 0..3 {
                c.recv(&frame(0, 0, id, &[b'x'; 16_384])).unwrap();
                window -= 16_384;
            }
            if by_client {
                c.recv(&frame(3, 0, id, &code::CANCEL.to_be_bytes())).unwrap();
            } else {
                c.response(id, b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
            }
            c.closed();
            for x in frames(&mut c) {
                if x.0 == 8 && x.2 == 0 {
                    window += i64::from(u32::from_be_bytes(x.3[..4].try_into().unwrap()));
                }
            }
        }
        assert!(window > (1 << 20) - 65_536, "{by_client}: {window}");
    }
}

/// Ошибка потока его и закрывает: соседние и соединение работают дальше.
#[test]
fn stream_errors_leave_the_connection() {
    let mut post = get("/p");
    post[0].1 = "POST";
    post.push(("content-length", "5"));
    let open = || {
        let mut c = started();
        c.recv(&headers(1, &post, false)).unwrap();
        c.recv(&headers(3, &get("/"), true)).unwrap();
        c.recv(&frame(0, 0, 1, b"abc")).unwrap();
        c.out().clear();
        c
    };
    for (bad, want) in [
        (frame(2, 0, 1, &[0; 4]), code::FRAME_SIZE_ERROR),
        (frame(8, 0, 1, &[0; 4]), code::PROTOCOL_ERROR),
        // Тело короче и длиннее обещанного, с трейлерами и без: программа не
        // должна принять остаток за следующий запрос.
        (headers(1, &[("x-sum", "1")], true), code::PROTOCOL_ERROR),
        (frame(0, 1, 1, b"d"), code::PROTOCOL_ERROR),
        (frame(0, 0, 1, b"defg"), code::PROTOCOL_ERROR),
    ] {
        let mut c = open();
        c.recv(&bad).unwrap();
        let out = frames(&mut c);
        assert_eq!((rst(&out, 1), rst(&out, 3), goaway(&out)), (Some(want), None, None), "{bad:02x?}");
        assert_eq!(c.closed(), [(1, true)]);
        assert!(!c.up_pending(3).is_empty() && c.error().is_none() && c.active() == 1);
    }
    let mut c = open();
    c.recv(&frame(0, 0, 1, b"de")).unwrap();
    c.recv(&headers(1, &[("x-sum", "1")], true)).unwrap();
    c.up_written(1, c.up_pending(1).len());
    assert!(c.request_complete(1));
}

/// Клиент попрощался: начатое доводится, новое не открывается, и блоки
/// заголовков после прощания разбираются не бесконечно.
#[test]
fn nothing_new_after_the_client_says_goodbye() {
    let mut c = started();
    c.recv(&headers(1, &get("/"), true)).unwrap();
    assert_eq!(c.opened(), [1]);
    c.recv(&frame(7, 0, 0, &[0; 8])).unwrap();
    c.recv(&headers(3, &get("/late"), true)).unwrap();
    assert!(c.opened().is_empty() && c.active() == 1);
    c.response(1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    c.flush();
    assert!(frames(&mut c).iter().any(|f| f.0 == 1 && f.2 == 1));
    let mut late = (5u32..).step_by(2).take(5000);
    assert!(late.any(|id| c.recv(&headers(id, &get("/late"), true)).is_err()));
    assert_eq!(goaway(&frames(&mut c)), Some(code::ENHANCE_YOUR_CALM));
}
