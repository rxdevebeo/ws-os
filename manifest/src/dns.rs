//! Разбор ответов DNS для правил `outbound` с именами (этап 5): ядро
//! запоминает адреса, которые имя давало программам (kernel/src/net/names.rs).
//! Здесь — чтобы проверять разбор на хосте (тесты, фаззер).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Имя по смещению `at` (со сжатием): имя и смещение за ним.
fn name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    // Меток в имени до 127 (253 байта по одной букве), переходов по сжатию —
    // отдельный счёт: имя, которое `query` строит, разбирается (аудит
    // 2026-12-16, M5).
    let mut jumps = 0;
    for _ in 0..128 + 64 {
        let len = *msg.get(at)? as usize;
        if len == 0 {
            return Some((out, end.unwrap_or(at + 1)));
        }
        if len & 0xC0 == 0xC0 {
            jumps += 1;
            if jumps > 64 {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | *msg.get(at + 1)? as usize;
            end.get_or_insert(at + 2);
            at = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = msg.get(at + 1..at + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        for &b in label {
            out.push(char::from(b.to_ascii_lowercase()));
        }
        if out.len() > 253 {
            return None;
        }
        at += 1 + len;
    }
    None
}

/// Запрос об имени (с рекурсией). `None` — имя не годится.
pub fn query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut msg = Vec::with_capacity(name.len() + 18);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if !(1..=63).contains(&label.len()) {
            return None;
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(msg)
}

/// Что спросили: по этим полям ответ связывается со своим запросом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    /// Имя строчными.
    pub name: String,
    pub qtype: u16,
}

/// Вопрос сообщения DNS — запроса (`reply` ложно) или ответа. `None` —
/// сообщение не того вида, вопрос не один или не класса IN.
pub fn question(msg: &[u8], reply: bool) -> Option<Question> {
    let word = |at: usize| Some(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]));
    if (word(2)? & 0x8000 != 0) != reply || word(4)? != 1 {
        return None;
    }
    let (name, at) = name(msg, 12)?;
    (word(at + 2)? == CLASS_IN).then_some(Question {
        id: word(0)?,
        name,
        qtype: word(at)?,
    })
}

const CLASS_IN: u16 = 1;

/// Имя, о котором спрашивает программа (строчными). `None` — не обычный
/// вопрос резолвера: через остальные поля сообщения можно вынести данные.
/// Обычный — запрос (opcode 0) с одним вопросом класса IN об A, AAAA,
/// CNAME или HTTPS, имя без сжатия и точек внутри меток, после вопроса —
/// ничего или запись OPT (EDNS) без содержимого, кроме cookie до 40 байт.
pub fn plain_question(msg: &[u8]) -> Option<String> {
    let word = |at: usize| Some(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]));
    // Из флагов можно RD, AD и CD.
    if word(2)? & !0x0130 != 0 || word(4)? != 1 || word(6)? != 0 || word(8)? != 0 {
        return None;
    }
    let mut at = 12;
    loop {
        let len = *msg.get(at)? as usize;
        at += 1;
        match len {
            0 => break,
            1..=63 if !msg.get(at..at + len)?.contains(&b'.') => at += len,
            _ => return None,
        }
    }
    let question = question(msg, false)?;
    if !matches!(question.qtype, A | AAAA | CNAME | HTTPS) {
        return None;
    }
    at += 4;
    match word(10)? {
        0 => {}
        1 => {
            // Корневое имя, тип OPT; класс (размер датаграммы) — любой,
            // расширенный код, версия и флаги, кроме DO, — нули.
            if *msg.get(at)? != 0
                || word(at + 1)? != OPT
                || word(at + 5)? != 0
                || word(at + 7)? & !0x8000 != 0
            {
                return None;
            }
            let len = word(at + 9)? as usize;
            at += 11;
            if len != 0 {
                let cookie = word(at)? == COOKIE && word(at + 2)? as usize + 4 == len;
                if !cookie || len > 44 {
                    return None;
                }
            }
            at += len;
        }
        _ => return None,
    }
    (at == msg.len()).then_some(question.name)
}

/// Ответ, который даёт само ядро, когда спрашивать нельзя: на обычный вопрос
/// ([`plain_question`]) — «такого имени нет» (NXDOMAIN), на вопрос о записях
/// другого вида (MX, TXT) — «таких записей нет». Отказ в отправке резолвер musl
/// не замечает и ждёт ответа, пока не выйдет срок; REFUSED он пропускает тоже.
pub fn no_such_name(msg: &[u8]) -> Option<Vec<u8>> {
    question(msg, false)?;
    let code = if plain_question(msg).is_some() { 3 } else { 0 };
    let (_, end) = name(msg, 12)?;
    let mut reply = msg.get(..end + 4)?.to_vec();
    // Ответ с рекурсией (QR, RA); от вопроса остаются RD и CD.
    reply[2] = 0x80 | reply[2] & 0x01;
    reply[3] = 0x80 | reply[3] & 0x10 | code;
    // Один вопрос, записей нет — и OPT вопроса тоже.
    reply[6..12].fill(0);
    Some(reply)
}

/// Записей ответа, которые разбираются, не больше. Длинные ответы приходят по
/// TCP.
const MAX_RECORDS: u16 = 128;
const A: u16 = 1;
const CNAME: u16 = 5;
const AAAA: u16 = 28;
const OPT: u16 = 41;
const HTTPS: u16 = 65;
/// Опция EDNS с cookie (RFC 7873): её шлёт c-ares.
const COOKIE: u16 = 10;

/// Сообщения DNS в потоке TCP (RFC 1035, 4.2.2: длина и тело): `data` —
/// целиком из них. `None` — пусто, хвост или пустое сообщение.
pub fn frames(mut data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (len, rest) = data.split_first_chunk::<2>()?;
        let len = u16::from_be_bytes(*len) as usize;
        if len == 0 || len > rest.len() {
            return None;
        }
        out.push(&rest[..len]);
        data = &rest[len..];
    }
    (!out.is_empty()).then_some(out)
}

/// Собирает сообщения DNS из прочитанного по TCP любыми кусками.
#[derive(Default)]
pub struct Stream {
    buf: Vec<u8>,
    /// Сколько байт сообщения длиннее [`Stream::MAX`] ещё пропустить.
    skip: usize,
}

impl Stream {
    /// Сообщение длиннее не собирается: память — ядра.
    pub const MAX: usize = 16 * 1024;

    /// Сообщения, законченные байтами `data`.
    pub fn feed(&mut self, mut data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while !data.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(data.len());
                self.skip -= n;
                data = &data[n..];
                continue;
            }
            let want = match self.buf.first_chunk::<2>() {
                None => 2,
                Some(len) => 2 + u16::from_be_bytes(*len) as usize,
            };
            let n = (want - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
            let Some(len) = self.buf.first_chunk::<2>() else {
                continue;
            };
            let len = u16::from_be_bytes(*len) as usize;
            if len > Self::MAX {
                self.skip = len;
                self.buf.clear();
            } else if self.buf.len() == 2 + len {
                let mut message = core::mem::take(&mut self.buf);
                message.drain(..2);
                if len > 0 {
                    out.push(message);
                }
            }
        }
        out
    }
}

/// Ответ DNS: (имя вопроса строчными, адрес A или AAAA, TTL) по цепочке CNAME от
/// вопроса. `None` — не ответ, ошибка или испорченное сообщение.
pub fn answers(msg: &[u8]) -> Option<Vec<(String, IpAddr, u32)>> {
    let flags = u16::from_be_bytes([*msg.get(2)?, *msg.get(3)?]);
    let qd = u16::from_be_bytes([*msg.get(4)?, *msg.get(5)?]);
    let an = u16::from_be_bytes([*msg.get(6)?, *msg.get(7)?]);
    // Ответ (QR), без ошибки, один вопрос.
    if flags & 0x8000 == 0 || flags & 0x000F != 0 || qd != 1 {
        return None;
    }
    let (qname, mut at) = name(msg, 12)?;
    at += 4; // QTYPE, QCLASS
    let mut chain: Vec<String> = alloc::vec![qname.clone()];
    let mut out = Vec::new();
    for _ in 0..an.min(MAX_RECORDS) {
        let (owner, next) = name(msg, at)?;
        let rtype = u16::from_be_bytes([*msg.get(next)?, *msg.get(next + 1)?]);
        let class = u16::from_be_bytes([*msg.get(next + 2)?, *msg.get(next + 3)?]);
        let ttl = u32::from_be_bytes(msg.get(next + 4..next + 8)?.try_into().ok()?);
        let rdlen = u16::from_be_bytes([*msg.get(next + 8)?, *msg.get(next + 9)?]) as usize;
        let rdata = next + 10;
        msg.get(rdata..rdata + rdlen)?;
        let ours = class == CLASS_IN && chain.contains(&owner);
        match rtype {
            1 if ours && rdlen == 4 => {
                let a: [u8; 4] = msg[rdata..rdata + 4].try_into().ok()?;
                out.push((qname.clone(), a.into(), ttl));
            }
            28 if ours && rdlen == 16 => {
                let a: [u8; 16] = msg[rdata..rdata + 16].try_into().ok()?;
                out.push((qname.clone(), IpAddr::from(a).to_canonical(), ttl));
            }
            5 if ours => {
                if let Some((target, _)) = name(msg, rdata) {
                    chain.push(target);
                }
            }
            _ => {}
        }
        at = rdata + rdlen;
    }
    Some(out)
}
