//! Имена в правилах исходящих соединений (этап 5): `outbound = ["api.example.com:443"]`.
//! Ядро не резолвит само: оно читает ответы DNS, которые получают программы
//! (UDP с порта 53 DNS-сервера машины), и запоминает адреса имени на TTL
//! ответа. Соединение по правилу с именем разрешено на адрес, который это имя
//! недавно давало, — тот самый, который программа только что узнала.
//!
//! Ответ принимается только на запрос, который программа действительно
//! отправила ([`asked`]): с того же сервера, на тот же локальный порт, с тем же
//! номером, именем и типом записи, не позже [`QUERY_TTL_US`] и один раз.
//! Иначе датаграмма с подделанным адресом сервера на любой открытый порт UDP
//! программы добавляла бы адрес к правилу, и сама программа проверить это не
//! могла бы: для неё такой ответ чужой.
//!
//! Самой программе тоже верить нельзя: захваченная сообщила бы сообщнику порт
//! и номер своего запроса, а тот прислал бы ответ от имени сервера. Поэтому
//! номер датаграммы на проводе — случайный и программе не известен
//! ([`sending`], [`received`]), а угадывать его дают [`MAX_GUESSES`] раз.

use crate::sync::IrqMutex;
use crate::time;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use wsos_manifest::dns::Question;

/// Записей не больше: при переполнении уходит та, что кончается раньше.
const MAX_ENTRIES: usize = 1024;
/// Адресов у одного имени: сверх — уходит названный раньше всех. Иначе имя,
/// чей DNS отвечает каждый раз новыми адресами, заняло бы таблицу, и остальные
/// имена правил перестали бы открываться.
const MAX_PER_NAME: usize = 128;
/// Сколько ждать ответа на запрос, мкс.
const QUERY_TTL_US: u64 = 30_000_000;
/// Запросов без ответа на процесс и всего: сверх — уходит самый старый
/// (процесса, затем любой).
const MAX_QUERIES_PER_PROCESS: usize = 128;
const MAX_QUERIES: usize = 2048;
/// TTL записи: не меньше (соединение идёт сразу после ответа, а TTL бывает
/// 0) и не больше, с.
const MIN_TTL_S: u64 = 60;
const MAX_TTL_S: u64 = 24 * 3600;

/// Столько догадок о номере (ответ с чужим номером, помноженный на запросы,
/// к которым он мог подойти) за [`GUESS_US`] — и адреса из датаграмм этой
/// программе не открываются до конца срока. Из 65536 номеров это 0,1%.
const MAX_GUESSES: usize = 64;
const GUESS_US: u64 = 3_600_000_000;
/// Программ со счётом догадок: сверх — уходит начатый раньше всех.
const MAX_GUESSED: usize = 256;

struct Entry {
    name: String,
    addr: IpAddr,
    until_us: u64,
    /// Последний ответ DNS с этой парой: продление — не дальше
    /// [`MAX_TTL_S`] от него.
    seen_us: u64,
}

/// Запрос DNS, отправленный программой.
struct Query {
    pid: u32,
    server: IpAddr,
    local_port: u16,
    question: Question,
    sent_us: u64,
    /// Датаграмма: какой номер задала программа (в `question` — тот, что на
    /// проводе) и чей это процесс. `None` — запрос по TCP: номер там угадывать
    /// незачем, а ответ на него датаграммой не принимается.
    datagram: Option<(u16, String)>,
}

struct Guesses {
    program: String,
    count: usize,
    since_us: u64,
}

static GUESSES: IrqMutex<Vec<Guesses>> = IrqMutex::new("dns guesses", Vec::new());

static QUERIES: IrqMutex<Vec<Query>> = IrqMutex::new("dns queries", Vec::new());

/// Запрос DNS-серверу машины об имени из правил.
fn question(to: IpAddr, port: u16, data: &[u8]) -> Option<Question> {
    if port != 53 || !crate::net::dns_servers().contains(&to) {
        return None;
    }
    wsos_manifest::dns::question(data, false).filter(|q| crate::apps::outbound_name(&q.name))
}

/// Программа `pid` отправила по TCP сообщение `data` с порта `local_port` на
/// `to:port`: запрос DNS-серверу машины об имени из правил — запомнить.
pub fn asked(pid: u32, local_port: u16, to: IpAddr, port: u16, data: &[u8]) {
    if let Some(question) = question(to, port, data) {
        remember(pid, local_port, to, question, None);
    }
}

/// То же о датаграмме, которую процесс `pid` программы `program` сейчас
/// отправит. Ответ — номер, с которым она должна уйти; `None` — со своим.
/// Не ушла — [`forget`].
pub fn sending(
    (pid, program): (u32, &str),
    local_port: u16,
    to: IpAddr,
    port: u16,
    data: &[u8],
) -> Option<u16> {
    let mut question = question(to, port, data)?;
    let mut id = [0; 2];
    // Без случайного номера ответ не отличить от подделки: пусть ходит как
    // есть, адресов он не откроет.
    crate::rng::fill(&mut id).ok()?;
    let id = u16::from_le_bytes(id);
    let own = core::mem::replace(&mut question.id, id);
    let datagram = Some((own, String::from(program)));
    remember(pid, local_port, to, question, datagram).then_some(id)
}

/// Датаграмма с номером `id` ([`sending`]) не ушла.
pub fn forget(local_port: u16, id: u16) {
    let mut list = QUERIES.lock();
    let ours = |q: &Query| q.local_port == local_port && q.question.id == id && q.datagram.is_some();
    if let Some(i) = list.iter().rposition(ours) {
        list.remove(i);
    }
}

/// `false` — на запись нет памяти.
fn remember(
    pid: u32,
    local_port: u16,
    server: IpAddr,
    question: Question,
    datagram: Option<(u16, String)>,
) -> bool {
    let now = time::uptime_us();
    let mut list = QUERIES.lock();
    // Порядок — по времени отправки: первая запись — самая старая.
    list.retain(|q| now.saturating_sub(q.sent_us) < QUERY_TTL_US);
    if list.iter().filter(|q| q.pid == pid).count() >= MAX_QUERIES_PER_PROCESS
        && let Some(i) = list.iter().position(|q| q.pid == pid)
    {
        list.remove(i);
    } else if list.len() >= MAX_QUERIES {
        list.remove(0);
    }
    if !crate::memory::try_grow(&mut list, 1) {
        return false;
    }
    list.push(Query {
        pid,
        server,
        local_port,
        question,
        sent_us: now,
        datagram,
    });
    true
}

/// Есть ли запрос по TCP, на который отвечает `data`; запрос снимается.
fn answered(local_port: u16, from: IpAddr, data: &[u8]) -> bool {
    let Some(question) = wsos_manifest::dns::question(data, true) else {
        return false;
    };
    let now = time::uptime_us();
    let mut list = QUERIES.lock();
    let found = list.iter().position(|q| {
        q.datagram.is_none()
            && q.local_port == local_port
            && q.server == from
            && q.question == question
            && now.saturating_sub(q.sent_us) < QUERY_TTL_US
    });
    found.map(|i| list.remove(i)).is_some()
}

/// Датаграмма с `from:port`, пришедшая программе на `local_port`. Ответ —
/// номер, который надо вернуть в неё для программы; `None` — отдать как есть.
/// `peek` — программа её только подсмотрела: запрос остаётся.
pub fn received(local_port: u16, from: IpAddr, port: u16, data: &[u8], peek: bool) -> Option<u16> {
    if port != 53 || !crate::net::dns_servers().contains(&from) {
        return None;
    }
    let question = wsos_manifest::dns::question(data, true)?;
    let now = time::uptime_us();
    let mut list = QUERIES.lock();
    let same = |q: &Query| {
        q.datagram.is_some()
            && q.local_port == local_port
            && q.server == from
            && q.question.qtype == question.qtype
            && q.question.name == question.name
            && now.saturating_sub(q.sent_us) < QUERY_TTL_US
    };
    let Some(i) = list.iter().position(|q| same(q) && q.question.id == question.id) else {
        // Чужой номер у ответа на наш вопрос: догадка или повтор старого.
        // Подсмотренная — тоже: иначе программа, закрывая сокет вместо чтения,
        // перебирала бы номера без счёта.
        let tried = list.iter().filter(|q| same(q)).count();
        let program = list.iter().find(|q| same(q)).and_then(|q| q.datagram.as_ref());
        let program = program.map(|(_, program)| program.clone());
        drop(list);
        if let Some(program) = program {
            guessed(program, tried, now);
        }
        return None;
    };
    if peek {
        return list[i].datagram.as_ref().map(|(own, _)| *own);
    }
    let (own, program) = list.remove(i).datagram?;
    drop(list);
    if !distrusted(&program, now) {
        learn(data);
    }
    Some(own)
}

fn guessed(program: String, tried: usize, now: u64) {
    let mut all = GUESSES.lock();
    all.retain(|g| now.saturating_sub(g.since_us) < GUESS_US);
    let i = match all.iter().position(|g| g.program == program) {
        Some(i) => i,
        None => {
            if all.len() >= MAX_GUESSED {
                all.remove(0);
            }
            all.push(Guesses {
                program,
                count: 0,
                since_us: now,
            });
            all.len() - 1
        }
    };
    let g = &mut all[i];
    let before = g.count;
    g.count += tried;
    if before < MAX_GUESSES && g.count >= MAX_GUESSES {
        log!(
            "net",
            "WARNING: {}: forged DNS answers: addresses from UDP answers are not accepted for it for up to an hour",
            g.program
        );
    }
}

/// Номера ответов этой программе угадывают.
fn distrusted(program: &str, now: u64) -> bool {
    GUESSES.lock().iter().any(|g| {
        g.program == program
            && g.count >= MAX_GUESSES
            && now.saturating_sub(g.since_us) < GUESS_US
    })
}

static TABLE: IrqMutex<Vec<Entry>> = IrqMutex::new("dns names", Vec::new());

/// Давало ли имя `name` (без точки в конце, регистр не важен) адрес `addr`.
/// Запись, по которой пустили, продлевается на [`MIN_TTL_S`] (FAILURES В6):
/// программа держит адрес в своём кэше или пуле дольше TTL и снова к нему
/// подключается — это не отказ сети. Не дальше [`MAX_TTL_S`] от последнего
/// ответа DNS.
pub fn resolves(name: &str, addr: IpAddr) -> bool {
    let now = time::uptime_us();
    let mut table = TABLE.lock();
    let Some(e) = table
        .iter_mut()
        .find(|e| e.addr == addr && e.until_us > now && e.name.eq_ignore_ascii_case(name))
    else {
        return false;
    };
    let extended = (now + MIN_TTL_S * 1_000_000).min(e.seen_us + MAX_TTL_S * 1_000_000);
    e.until_us = e.until_us.max(extended);
    true
}

/// Сообщение, полученное программой по TCP с `from:port` на `local_port`:
/// ответ DNS-сервера машины на её запрос — запомнить адреса.
pub fn observe(local_port: u16, from: IpAddr, port: u16, data: &[u8]) {
    if port != 53 || !crate::net::dns_servers().contains(&from) || !answered(local_port, from, data)
    {
        return;
    }
    learn(data);
}

/// Адреса из ответа `data` — в таблицу.
fn learn(data: &[u8]) {
    let Some(mut found) = wsos_manifest::dns::answers(data) else {
        return;
    };
    // Только имена из правил `outbound` (П11) — до захвата таблицы:
    // `rules::outbound_allows` держит свой лок и берёт таблицу.
    found.retain(|(name, _, _)| crate::apps::outbound_name(name));
    // Петля, link-local, групповые — не по имени (разбор атак 2026-12-15,
    // п. 1): кто управляет DNS разрешённого имени, отдал бы 127.0.0.1 или
    // 169.254.169.254 и провёл программу к соседям и метаданным облака.
    // Такой адрес — только явным правилом по адресу.
    let before = found.len();
    // И свой адрес машины (аудит 2026-12-16, H9): имя, перенаправленное на
    // сервер, вело бы программу к соседям мимо правил.
    found.retain(|&(_, addr, _)| {
        wsos_manifest::scope(addr).is_none() && !crate::net::own::is_own(addr)
    });
    if found.len() < before {
        crate::metrics::DNS_NAMES_SCOPED.add((before - found.len()) as u64);
    }
    if found.is_empty() {
        return;
    }
    let now = time::uptime_us();
    let mut table = TABLE.lock();
    table.retain(|e| e.until_us > now);
    for (name, addr, ttl) in found {
        let until_us = now + u64::from(ttl).clamp(MIN_TTL_S, MAX_TTL_S) * 1_000_000;
        if let Some(e) = table
            .iter_mut()
            .find(|e| e.addr == addr && e.name.eq_ignore_ascii_case(&name))
        {
            e.until_us = e.until_us.max(until_us);
            e.seen_us = now;
            continue;
        }
        let own = || {
            let all = table.iter().enumerate();
            all.filter(|(_, e)| e.name.eq_ignore_ascii_case(&name))
        };
        let out = if own().count() >= MAX_PER_NAME {
            own().min_by_key(|(_, e)| (e.seen_us, e.until_us))
        } else if table.len() >= MAX_ENTRIES {
            table.iter().enumerate().min_by_key(|(_, e)| e.until_us)
        } else {
            None
        };
        if let Some(i) = out.map(|(i, _)| i) {
            table.swap_remove(i);
        }
        table.push(Entry {
            name,
            addr,
            until_us,
            seen_us: now,
        });
    }
    crate::metrics::DNS_NAMES.set(table.len() as u64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr};
    use std::sync::MutexGuard;
    use wsos_manifest::dns;

    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53));
    const SERVER2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 54));
    const START_US: u64 = 10_000_000_000;

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        crate::time::set(START_US);
        crate::memory::reset();
        crate::metrics::reset();
        crate::net::reset();
        crate::net::set_dns_servers(&[SERVER]);
        crate::net::own::set_own(&[]);
        crate::apps::reset();
        QUERIES.lock().clear();
        TABLE.lock().clear();
        GUESSES.lock().clear();
        guard
    }

    fn query_bytes(name: &str, qtype: u16) -> Vec<u8> {
        dns::query(0x1234, name, qtype).unwrap()
    }

    fn answer(name: &str, qtype: u16, records: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let q = query_bytes(name, qtype);
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1]);
        msg.extend_from_slice(&(records.len() as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        msg.extend_from_slice(&q[12..]);
        for (ttl, rdata) in records {
            msg.extend_from_slice(&[0xC0, 0x0C]);
            let rtype: u16 = if rdata.len() == 4 { 1 } else { 28 };
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&[0, 1]);
            msg.extend_from_slice(&ttl.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    fn a(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, last))
    }

    #[test]
    fn asked_records_only_dns_queries_for_outbound_names() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let good = query_bytes("api.example.com", 1);
        asked(7, 53000, SERVER, 53, &good);
        {
            let list = QUERIES.lock();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].pid, 7);
            assert_eq!(list[0].local_port, 53000);
            assert_eq!(list[0].server, SERVER);
            assert_eq!(list[0].question.name, "api.example.com");
            assert_eq!(list[0].sent_us, START_US);
        }
        asked(7, 53001, SERVER, 54, &good);
        asked(7, 53002, SERVER2, 53, &good);
        asked(7, 53003, SERVER, 53, &query_bytes("evil.example.com", 1));
        asked(7, 53004, SERVER, 53, &answer("api.example.com", 1, &[]));
        asked(7, 53005, SERVER, 53, &[0u8; 5]);
        asked(7, 53006, SERVER, 53, &[]);
        assert_eq!(QUERIES.lock().len(), 1);
    }

    #[test]
    fn observe_accepts_only_answer_to_asked_query_once() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let q = query_bytes("api.example.com", 1);
        asked(1, 53000, SERVER, 53, &q);

        let addr = a(34);
        let reply = answer(
            "api.example.com",
            1,
            &[(300, Ipv4Addr::new(93, 184, 216, 34).octets().to_vec())],
        );
        observe(53001, SERVER, 53, &reply);
        observe(53000, SERVER2, 53, &reply);
        observe(53000, SERVER, 54, &reply);
        let other = answer("other.example.com", 1, &[(300, vec![8, 8, 8, 8])]);
        observe(53000, SERVER, 53, &other);
        assert!(!resolves("api.example.com", addr));
        assert_eq!(TABLE.lock().len(), 0);

        observe(53000, SERVER, 53, &reply);
        assert!(resolves("api.example.com", addr));
        assert_eq!(crate::metrics::DNS_NAMES.get(), 1);
        // Запрос снят первым ответом: повтор с другим адресом не принимается.
        let later = answer(
            "api.example.com",
            1,
            &[(300, Ipv4Addr::new(93, 184, 216, 99).octets().to_vec())],
        );
        observe(53000, SERVER, 53, &later);
        assert!(!resolves("api.example.com", a(99)));
        assert_eq!(TABLE.lock().len(), 1);
    }

    /// Ответ `answer` с номером `id`.
    fn numbered(id: u16, mut msg: Vec<u8>) -> Vec<u8> {
        msg[..2].copy_from_slice(&id.to_be_bytes());
        msg
    }

    /// Номер, который знает программа, адреса не открывает: на проводе другой.
    #[test]
    fn a_datagram_leaves_with_a_number_the_program_does_not_know() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let q = query_bytes("api.example.com", 1);
        let id = sending((1, "app"), 53000, SERVER, 53, &q).unwrap();
        assert_ne!(id, 0x1234);
        let reply = |last| answer("api.example.com", 1, &[(300, vec![93, 184, 216, last])]);
        assert_eq!(received(53000, SERVER, 53, &reply(66), false), None);
        // И по TCP с того же порта — тоже: это другой запрос.
        observe(53000, SERVER, 53, &numbered(id, reply(66)));
        assert!(!resolves("api.example.com", a(66)));
        let good = numbered(id, reply(34));
        assert_eq!(received(53000, SERVER, 53, &good, true), Some(0x1234));
        assert!(!resolves("api.example.com", a(34)));
        assert_eq!(received(53000, SERVER, 53, &good, false), Some(0x1234));
        assert!(resolves("api.example.com", a(34)));
        assert_eq!(received(53000, SERVER, 53, &good, false), None);
        // Запрос по TCP подделанной датаграммой не закрыть.
        asked(1, 53001, SERVER, 53, &q);
        assert_eq!(received(53001, SERVER, 53, &reply(66), false), None);
        assert!(!resolves("api.example.com", a(66)));
        // Не ушла — запроса нет.
        let id = sending((1, "app"), 53002, SERVER, 53, &q).unwrap();
        forget(53002, id);
        assert_eq!(received(53002, SERVER, 53, &numbered(id, reply(66)), false), None);
        assert!(!resolves("api.example.com", a(66)));
    }

    /// Перебор номеров закрывает программе адреса из датаграмм на час;
    /// соседа он не трогает.
    #[test]
    fn guessing_the_number_stops_learning_for_that_program() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let q = query_bytes("api.example.com", 1);
        let reply = |last| answer("api.example.com", 1, &[(300, vec![93, 184, 216, last])]);
        let id = sending((1, "bad"), 53000, SERVER, 53, &q).unwrap();
        for guess in 0..MAX_GUESSES as u16 {
            received(53000, SERVER, 53, &numbered(guess, reply(66)), false);
        }
        assert_eq!(received(53000, SERVER, 53, &numbered(id, reply(66)), false), Some(0x1234));
        assert!(!resolves("api.example.com", a(66)));
        let id = sending((2, "good"), 53001, SERVER, 53, &q).unwrap();
        received(53001, SERVER, 53, &numbered(id, reply(34)), false);
        assert!(resolves("api.example.com", a(34)));
        crate::time::advance(GUESS_US);
        let id = sending((1, "bad"), 53000, SERVER, 53, &q).unwrap();
        received(53000, SERVER, 53, &numbered(id, reply(35)), false);
        assert!(resolves("api.example.com", a(35)));
        // Подсматривать вместо чтения не помогает.
        let id = sending((3, "peeks"), 53003, SERVER, 53, &q).unwrap();
        for guess in 0..MAX_GUESSES as u16 {
            received(53003, SERVER, 53, &numbered(guess, reply(66)), true);
        }
        received(53003, SERVER, 53, &numbered(id, reply(66)), false);
        assert!(!resolves("api.example.com", a(66)));
    }

    #[test]
    fn stale_query_is_not_answered_and_is_dropped() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let q = query_bytes("api.example.com", 1);
        asked(1, 53000, SERVER, 53, &q);
        crate::time::advance(QUERY_TTL_US);
        let reply = answer(
            "api.example.com",
            1,
            &[(300, Ipv4Addr::new(93, 184, 216, 34).octets().to_vec())],
        );
        observe(53000, SERVER, 53, &reply);
        assert!(!resolves("api.example.com", a(34)));
        // Просроченный запрос не снят ответом, но уходит при следующем asked.
        assert_eq!(QUERIES.lock().len(), 1);
        asked(1, 53001, SERVER, 53, &q);
        assert_eq!(QUERIES.lock().len(), 1);
        assert_eq!(QUERIES.lock()[0].local_port, 53001);
    }

    #[test]
    fn observe_drops_scoped_and_own_addresses() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        crate::net::own::set_own(&[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        asked(2, 53000, SERVER, 53, &query_bytes("api.example.com", 1));
        let records = [
            (300, Ipv4Addr::new(93, 184, 216, 34).octets().to_vec()),
            (300, Ipv4Addr::new(127, 0, 0, 1).octets().to_vec()),
            (300, Ipv4Addr::new(169, 254, 169, 254).octets().to_vec()),
            (300, Ipv4Addr::new(10, 0, 0, 1).octets().to_vec()),
        ];
        let reply = answer("api.example.com", 1, &records);
        observe(53000, SERVER, 53, &reply);
        assert!(resolves("api.example.com", a(34)));
        for bad in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 1),
        ] {
            assert!(!resolves("api.example.com", IpAddr::V4(bad)));
        }
        assert_eq!(crate::metrics::DNS_NAMES_SCOPED.get(), 3);
        assert_eq!(crate::metrics::DNS_NAMES.get(), 1);
    }

    #[test]
    fn ttl_is_clamped_and_hit_extends_until_last_answer() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com", "cdn.example.com"]);
        let addr = a(34);
        asked(1, 53000, SERVER, 53, &query_bytes("api.example.com", 1));
        let reply = answer(
            "api.example.com",
            1,
            &[(0, Ipv4Addr::new(93, 184, 216, 34).octets().to_vec())],
        );
        observe(53000, SERVER, 53, &reply);
        // TTL 0 поднят до 60 с; обращение продлевает ещё на 60 с от него.
        crate::time::set(START_US + 59_000_000);
        assert!(resolves("API.EXAMPLE.COM", addr));
        crate::time::set(START_US + 118_000_000);
        assert!(resolves("api.example.com", addr));
        crate::time::set(START_US + 177_000_000);
        assert!(resolves("api.example.com", addr));
        crate::time::set(START_US + 237_000_000);
        assert!(!resolves("api.example.com", addr));

        // Верхний предел TTL и продления — сутки от последнего ответа DNS.
        crate::time::set(START_US);
        asked(2, 53001, SERVER, 53, &query_bytes("cdn.example.com", 1));
        let reply = answer(
            "cdn.example.com",
            1,
            &[(u32::MAX, Ipv4Addr::new(93, 184, 216, 35).octets().to_vec())],
        );
        observe(53001, SERVER, 53, &reply);
        let cdn = a(35);
        crate::time::set(START_US + MAX_TTL_S * 1_000_000 - 1);
        assert!(resolves("cdn.example.com", cdn));
        crate::time::set(START_US + MAX_TTL_S * 1_000_000);
        assert!(!resolves("cdn.example.com", cdn));
    }

    #[test]
    fn repeated_answer_extends_but_seen_time_limits_extension() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let addr = a(34);
        let rdata = Ipv4Addr::new(93, 184, 216, 34).octets().to_vec();
        asked(1, 53000, SERVER, 53, &query_bytes("api.example.com", 1));
        let first = answer("api.example.com", 1, &[(60, rdata.clone())]);
        observe(53000, SERVER, 53, &first);
        // Второй ответ через 50 с продлевает TTL до 110 с.
        crate::time::set(START_US + 50_000_000);
        asked(1, 53001, SERVER, 53, &query_bytes("api.example.com", 1));
        let second = answer("api.example.com", 1, &[(60, rdata)]);
        observe(53001, SERVER, 53, &second);
        // Обращение на 100 с видит продление ответа и продлевает ещё на 60 с.
        crate::time::set(START_US + 100_000_000);
        assert!(resolves("api.example.com", addr));
        crate::time::set(START_US + 160_000_000);
        assert!(!resolves("api.example.com", addr));
        // Запись с истёкшим TTL убирается при разборе следующего ответа.
        assert_eq!(TABLE.lock().len(), 1);
        asked(1, 53002, SERVER, 53, &query_bytes("api.example.com", 1));
        let third = answer(
            "api.example.com",
            1,
            &[(60, Ipv4Addr::new(93, 184, 216, 40).octets().to_vec())],
        );
        observe(53002, SERVER, 53, &third);
        assert_eq!(TABLE.lock().len(), 1);
        assert!(resolves("api.example.com", a(40)));
        assert!(!resolves("api.example.com", addr));
    }

    /// Имя, которое на каждый запрос даёт новые адреса на сутки, не вытесняет
    /// соседа с коротким TTL, а само открыто по последним.
    #[test]
    fn a_name_with_many_addresses_does_not_push_out_others() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com", "cdn.example.com"]);
        asked(1, 53000, SERVER, 53, &query_bytes("api.example.com", 1));
        observe(53000, SERVER, 53, &answer("api.example.com", 1, &[(60, vec![93, 184, 216, 34])]));
        let rounds = MAX_ENTRIES as u32 / 8 + 8;
        for i in 0..rounds {
            crate::time::advance(1000);
            let records: Vec<_> = (0..8)
                .map(|n| (86_400, Ipv4Addr::from(0x5DB9_0000 + i * 8 + n).octets().to_vec()))
                .collect();
            asked(2, 53001, SERVER, 53, &query_bytes("cdn.example.com", 1));
            observe(53001, SERVER, 53, &answer("cdn.example.com", 1, &records));
        }
        assert!(resolves("api.example.com", a(34)));
        assert_eq!(TABLE.lock().len(), MAX_PER_NAME + 1);
        let given = |i: u32| IpAddr::V4(Ipv4Addr::from(0x5DB9_0000 + i));
        assert!(resolves("cdn.example.com", given(rounds * 8 - 1)));
        assert!(resolves("cdn.example.com", given(rounds * 8 - MAX_PER_NAME as u32)));
        assert!(!resolves("cdn.example.com", given(0)));
    }

    #[test]
    fn query_table_caps_per_process_and_drops_expired() {
        let _guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        let q = query_bytes("api.example.com", 1);
        for port in 0..MAX_QUERIES_PER_PROCESS {
            asked(1, 50000 + port as u16, SERVER, 53, &q);
        }
        assert_eq!(QUERIES.lock().len(), MAX_QUERIES_PER_PROCESS);
        asked(1, 51000, SERVER, 53, &q);
        assert_eq!(QUERIES.lock().len(), MAX_QUERIES_PER_PROCESS);
        assert_eq!(QUERIES.lock()[0].local_port, 50001);
        assert_eq!(QUERIES.lock().last().unwrap().local_port, 51000);
        asked(2, 52000, SERVER, 53, &q);
        assert_eq!(QUERIES.lock().len(), MAX_QUERIES_PER_PROCESS + 1);
        crate::time::advance(QUERY_TTL_US);
        asked(3, 53000, SERVER, 53, &q);
        assert_eq!(QUERIES.lock().len(), 1);
        assert_eq!(QUERIES.lock()[0].pid, 3);
    }
}
