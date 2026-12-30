//! Границы ответов в канале к программе глазами ядра.
//!
//! Файлы `/files` программы ядро открывает процессу HTTP только по её
//! собственному ответу с `X-Accel-Redirect`. Процесс может быть взломан: он
//! сам составляет запросы и сам говорит, что ответила программа, поэтому ядро
//! находит заголовок ответа в канале без его слов. Тело ответа — чужие данные
//! (программа отдаёт и то, что загрузили клиенты), и принять его за заголовок
//! нельзя: как только граница перестала быть очевидной, [`Exchanges`] больше
//! ничему в этом канале не верит.

use crate::{
    Body, Chunked, HeadScan, Method, REWRITE_SLACK, MAX_HEAD, parse_request, parse_response,
};
use alloc::string::String;
use alloc::vec::Vec;

const HEADER: &[u8] = b"x-accel-redirect";

/// Путь из значения `X-Accel-Redirect`: как у nginx, `%XX` раскрываются, а `?`
/// и дальше отбрасывается. `None` — не путь.
pub fn redirect_path(value: &[u8]) -> Option<String> {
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

/// Заголовок, который приходит частями.
#[derive(Default)]
struct Head {
    buf: Vec<u8>,
    scan: Option<HeadScan>,
}

impl Head {
    /// Добавляет `data`. `Ok(Some((заголовок, взято из data)))` — он весь.
    fn feed(&mut self, data: &[u8]) -> Result<Option<(Vec<u8>, usize)>, ()> {
        let had = self.buf.len();
        // Больше заголовка с запасом не копируется: в `data` за ним — тело.
        let room = (MAX_HEAD + REWRITE_SLACK).saturating_sub(had).min(data.len());
        self.buf.try_reserve(room).map_err(|_| ())?;
        self.buf.extend_from_slice(&data[..room]);
        let scan = self.scan.get_or_insert_with(HeadScan::after_gateway);
        match scan.scan(&self.buf) {
            Ok(Some(end)) => {
                let mut head = core::mem::take(&mut self.buf);
                self.scan = None;
                head.truncate(end);
                Ok(Some((head, end - had)))
            }
            Ok(None) if room == data.len() => Ok(None),
            _ => Err(()),
        }
    }
}

enum Answer {
    Head(Head),
    /// Тела осталось столько.
    Length(u64),
    Chunked(Chunked),
}

/// Обмены по одному каналу: запросы, записанные в него, и ответы, прочитанные
/// из него, по порядку.
pub struct Exchanges {
    request: Head,
    /// Запрос, на который ещё нет всего ответа.
    asked: Option<Method>,
    /// У последнего запроса было тело. Прочла ли его программа, ядро не знает:
    /// остаток она приняла бы за следующий запрос, и верить можно только
    /// ответу на этот.
    had_body: bool,
    answer: Answer,
    /// Граница потеряна.
    lost: bool,
    /// Путь, который назвал последний ответ.
    path: Option<String>,
}

impl Default for Exchanges {
    fn default() -> Self {
        Self {
            request: Head::default(),
            asked: None,
            had_body: false,
            answer: Answer::Head(Head::default()),
            lost: false,
            path: None,
        }
    }
}

impl Exchanges {
    /// Путь файла, который программа велела отдать последним ответом.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Поверит ли ядро ответу на следующий запрос.
    pub fn is_open(&self) -> bool {
        !self.lost && !self.had_body
    }

    /// Граница потеряна: чей это путь и был ли он, неизвестно.
    pub fn is_lost(&self) -> bool {
        self.lost
    }

    /// Больше ничему в этом канале не верить.
    pub fn lose(&mut self) {
        *self = Self {
            lost: true,
            ..Self::default()
        };
    }

    /// В канал записано `data`.
    pub fn wrote(&mut self, data: &[u8]) {
        if !self.lost && self.request_part(data).is_err() {
            self.lose();
        }
    }

    /// Из канала прочитано `data`.
    pub fn read(&mut self, data: &[u8]) {
        if !self.lost && self.answer_part(data).is_err() {
            self.lose();
        }
    }

    fn request_part(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.asked.is_some() {
            // Тело уходит, пока ответа нет; без тела это второй запрос подряд.
            return if self.had_body { Ok(()) } else { Err(()) };
        }
        if self.had_body {
            return Err(());
        }
        self.path = None;
        let Some((head, used)) = self.request.feed(data)? else {
            return Ok(());
        };
        let request = parse_request(&head).map_err(|_| ())?;
        self.had_body = request.body != Body::None;
        self.asked = Some(request.method);
        if used < data.len() && !self.had_body {
            return Err(());
        }
        Ok(())
    }

    fn answer_part(&mut self, mut data: &[u8]) -> Result<(), ()> {
        while !data.is_empty() {
            let method = self.asked.ok_or(())?;
            let (used, done) = match &mut self.answer {
                Answer::Length(left) => {
                    let n = usize::try_from(*left).unwrap_or(usize::MAX).min(data.len());
                    *left -= n as u64;
                    (n, *left == 0)
                }
                Answer::Chunked(body) => match body.feed(data).map_err(|_| ())? {
                    Some(n) => (n, true),
                    None => (data.len(), false),
                },
                Answer::Head(head) => {
                    let Some((head, used)) = head.feed(data)? else {
                        return Ok(());
                    };
                    (used, self.answer_head(&head, method)?)
                }
            };
            data = &data[used..];
            if done {
                self.asked = None;
                self.answer = Answer::Head(Head::default());
            }
        }
        Ok(())
    }

    /// Разбирает заголовок ответа; `true` — тела за ним нет.
    fn answer_head(&mut self, head: &[u8], method: Method) -> Result<bool, ()> {
        let response = parse_response(head, method).map_err(|_| ())?;
        if response.informational() {
            return Ok(false);
        }
        if (200..300).contains(&response.status) {
            let named = response.fields(head).find(|(n, _)| n.eq_ignore_ascii_case(HEADER));
            self.path = named.and_then(|(_, v)| redirect_path(v.trim_ascii()));
        }
        self.answer = match response.body {
            Body::None | Body::Length(0) => return Ok(true),
            Body::Length(n) => Answer::Length(n),
            Body::Chunked => Answer::Chunked(Chunked::new()),
            // До закрытия: следующего ответа здесь не будет.
            Body::UntilClose => Answer::Length(u64::MAX),
        };
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    const GET: &[u8] = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
    const GRANT: &[u8] =
        b"HTTP/1.1 200 OK\r\nX-Accel-Redirect: /files/a%20b?x\r\nContent-Length: 2\r\n\r\nno";
    /// Тело с чужим текстом, похожим на ответ программы.
    const FORGED: &[u8] =
        b"HTTP/1.1 200 OK\r\nX-Accel-Redirect: /files/secret\r\nContent-Length: 0\r\n\r\n";

    fn talk(parts: &[(&str, &[u8])]) -> Exchanges {
        let mut x = Exchanges::default();
        for (who, data) in parts {
            match *who {
                ">" => x.wrote(data),
                _ => x.read(data),
            }
        }
        x
    }

    fn with_length(body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_redirect_is_seen_however_it_is_cut() {
        for step in 1..GRANT.len() {
            let mut x = Exchanges::default();
            for part in GET.chunks(step) {
                x.wrote(part);
            }
            for part in GRANT.chunks(step) {
                x.read(part);
            }
            assert_eq!(x.path(), Some("/files/a b"), "{step}");
        }
    }

    #[test]
    fn the_channel_is_reused() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let head = b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n";
        let to_head = b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n";
        let early = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
        let mut x = talk(&[
            (">", GET),
            ("<", chunked),
            (">", head),
            ("<", to_head),
            (">", GET),
            ("<", &with_length(FORGED)),
        ]);
        assert_eq!(x.path(), None);
        x.wrote(GET);
        x.read(early);
        assert_eq!(x.path(), None);
        x.read(GRANT);
        assert_eq!(x.path(), Some("/files/a b"));
        // Прежнее разрешение кончается со следующим запросом.
        x.wrote(GET);
        assert_eq!(x.path(), None);
    }

    /// Взломанный процесс HTTP сбивает счёт запросов, чтобы тело ответа
    /// сошло за заголовок.
    #[test]
    fn a_body_never_passes_for_an_answer() {
        let head = b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n";
        let two = [GET, head].concat();
        let hidden = [
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 27\r\n\r\n".as_slice(),
            head,
        ]
        .concat();
        let empty = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        // Длина из ответа на спрятанный HEAD: столько байт следующего ответа
        // ядро пропустило бы.
        let skip = b"HTTP/1.1 200 OK\r\nContent-Length: 41\r\n\r\n";
        let body = with_length(FORGED);
        for talk_of in [
            // Два запроса разом и следом третий.
            [(">", two.as_slice()), ("<", empty), (">", GET), ("<", skip), ("<", &body)],
            // Второй — до конца первого ответа.
            [(">", GET), (">", head), ("<", empty), ("<", skip), ("<", &body)],
            // Второй — в теле первого.
            [(">", &hidden), ("<", empty), (">", GET), ("<", skip), ("<", &body)],
            // Ответ без запроса.
            [("<", FORGED), (">", GET), ("<", FORGED), (">", GET), ("<", GRANT)],
        ] {
            assert_eq!(talk(&talk_of).path(), None, "{talk_of:?}");
        }
        // Не запрос: программа поймёт его по-своему.
        for bad in [b"GET / HTTP/1.1\nHost: x\n\n".as_slice(), b"\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"] {
            assert_eq!(talk(&[(">", bad), ("<", GRANT)]).path(), None);
        }
    }

    #[test]
    fn an_upload_gets_its_own_answer_only() {
        let post = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
        let x = talk(&[(">", post), (">", b"3\r\nabc\r\n"), (">", b"0\r\n\r\n"), ("<", GRANT)]);
        assert_eq!(x.path(), Some("/files/a b"));
        assert!(!x.is_open() && !x.is_lost());
        let x = talk(&[(">", post), ("<", GRANT), (">", GET), ("<", GRANT)]);
        assert_eq!(x.path(), None);
    }

    /// После `101` в канале не HTTP: байты туннеля, похожие на ответ, никому
    /// ничего не разрешают.
    #[test]
    fn a_tunnel_is_not_read_as_answers() {
        let ask = b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let switch =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let together = [switch.as_slice(), FORGED].concat();
        for request in [ask.as_slice(), GET] {
            for step in [1, 7, switch.len(), together.len()] {
                let mut x = talk(&[(">", request)]);
                for part in together.chunks(step) {
                    x.read(part);
                    assert_eq!(x.path(), None, "{step}");
                }
                assert!(x.is_lost() && !x.is_open(), "{step}");
                x.wrote(GET);
                x.read(GRANT);
                assert_eq!(x.path(), None, "{step}");
            }
        }
    }

    /// Наибольший заголовок, который пропускает входная точка, с наибольшей
    /// перезаписью канал не портит: иначе один клиент закрыл бы файлы соседям.
    #[test]
    fn the_largest_rewritten_request_is_understood() {
        let line = "GET / HTTP/1.0\r\n";
        let many = format!("{line}{}\r\n", "a: b\r\n".repeat(crate::MAX_HEADERS));
        let room = MAX_HEAD - line.len() - "a: \r\n\r\n".len();
        let long = format!("{line}a: {}\r\n\r\n", "b".repeat(room));
        let up = crate::Upstream {
            client: b"2001:db8:1111:2222:3333:4444:5555:6666",
            proto: b"https",
            deadline_unix_ms: Some(u64::MAX),
            keep_alive: true,
            http11: true,
            cut: &[],
            extra: b"",
        };
        let trace = crate::TraceContext {
            parent: [b'a'; 55],
        };
        for head in [many, long] {
            let head = head.as_bytes();
            assert_eq!(crate::head_len(head), Ok(Some(head.len())));
            let request = parse_request(head).unwrap();
            let mut out = Vec::new();
            request.write_upstream_traced(head, &up, Some(&trace), &mut out);
            assert!(out.len() <= head.len() + REWRITE_SLACK, "{}", out.len() - head.len());
            let x = talk(&[(">", &out), ("<", GRANT)]);
            assert!(x.is_open());
            assert_eq!(x.path(), Some("/files/a b"));
        }
    }

    #[test]
    fn errors_and_heads_without_a_path_grant_nothing() {
        for head in [
            "HTTP/1.1 404 Not Found\r\nX-Accel-Redirect: /files/a\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-Accel-Redirect: files/a\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /files/%0\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-Other: /files/a\r\n\r\n",
        ] {
            assert_eq!(talk(&[(">", GET), ("<", head.as_bytes())]).path(), None, "{head}");
        }
    }

    #[test]
    fn endless_heads_are_dropped() {
        let mut x = Exchanges::default();
        x.wrote(GET);
        x.read(b"HTTP/1.1 200 OK\r\n");
        for _ in 0..40 {
            x.read(&[b'a'; 1024]);
        }
        assert!(x.lost);
    }
}
