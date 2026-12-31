//! Можно ли хранить ответ и сколько: `Cache-Control` ответа (RFC 9111).
//!
//! Кэш входной точки — общий (shared cache): один ответ получают разные
//! клиенты. Поэтому правила строже, чем у браузера:
//!
//! - нужен явный `Cache-Control` с `s-maxage=N` или `public` вместе с
//!   `max-age=N` (`max-age` без `public` часто пишут для браузера);
//! - `no-store`, `no-cache`, `private` — не хранить (`no-cache` значит
//!   «проверять каждый раз», а условных запросов к приложению кэш не делает);
//! - ответ с `Set-Cookie` — не хранить;
//! - `Vary: Accept-Encoding` — у каждого набора сжатий клиента свой ответ
//!   ([`accepted`]); любой другой `Vary` — не хранить: ключ кэша — только
//!   адрес;
//! - повтор директивы или нечисловое значение срока — не хранить
//!   (неоднозначно, RFC 9111, 4.2.1);
//! - `stale-while-revalidate=N` — сколько секунд после срока можно отдавать
//!   устаревший ответ, пока идёт фоновое обновление; `must-revalidate` и
//!   `proxy-revalidate` его отменяют;
//! - `stale-if-error=N` (RFC 5861) — сколько секунд после срока устаревший
//!   ответ отдаётся вместо ошибки программы; отменяют его они же.
//!
//! - `Age` ответа (он уже лежал в кэше перед нами) вычитается из срока;
//!   повтор или нечисловое значение — не хранить.
//!
//! Статусы — те, что кэшируемы по умолчанию и встречаются у приложений:
//! 200, 203, 301, 308, 404, 410.

/// Сроки хранения ответа, секунды.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    /// Возраст ответа при получении (`Age`).
    pub age_s: u32,
    /// Сколько ответ ещё свежий (срок без возраста).
    pub ttl_s: u32,
    /// Сколько после этого его можно отдавать устаревшим с фоновым
    /// обновлением (не больше предела кэша).
    pub swr_s: u32,
    /// Сколько после срока его можно отдать вместо ошибки (не больше предела
    /// кэша).
    pub sie_s: u32,
    /// Отдавать устаревшим нельзя (`must-revalidate`), и мягкий сброс такой
    /// ответ удаляет.
    pub strict: bool,
    /// Ответ зависит от `Accept-Encoding` запроса.
    pub varies: bool,
}

/// Предел любого срока: год.
pub const MAX_AGE_S: u32 = 365 * 24 * 3600;

const STATUSES: &[u16] = &[200, 203, 301, 308, 404, 410];

/// Сжатия, которые различает кэш: бит — номер в списке.
const CODINGS: [&[u8]; 4] = [b"gzip", b"deflate", b"br", b"zstd"];

fn coding(name: &[u8]) -> Option<u8> {
    let i = CODINGS.iter().position(|c| name.eq_ignore_ascii_case(c))?;
    Some(1 << i)
}

/// Наборы сжатий, которые понимает клиент, по `Accept-Encoding` запроса
/// (поля — имя и значение). Предпочтения (`q`) не различаются: клиенту годится
/// любое названное. `None` — клиент отказался от ответа без сжатия: такой
/// запрос идёт мимо кэша.
pub fn accepted<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Option<u8> {
    let mut bits = 0;
    let values = fields.filter(|(n, _)| n.eq_ignore_ascii_case(b"accept-encoding"));
    for item in values.flat_map(|(_, v)| v.split(|&b| b == b',')) {
        let mut parts = item.split(|&b| b == b';').map(trim);
        let name = parts.next().unwrap_or(b"");
        let refused = parts.any(|p| match p {
            [b'q' | b'Q', rest @ ..] => match trim(rest) {
                [b'=', q @ ..] => {
                    let q = trim(q);
                    q.contains(&b'0') && q.iter().all(|b| matches!(b, b'0' | b'.'))
                }
                _ => false,
            },
            _ => false,
        });
        if refused && (name == b"*" || name.eq_ignore_ascii_case(b"identity")) {
            return None;
        }
        if !refused {
            bits |= coding(name).unwrap_or(0);
        }
    }
    Some(bits)
}

/// Понимает ли клиент с набором `accepted` ответ с полями `fields`: его
/// `Content-Encoding` — только из этого набора.
pub fn understood<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>, accepted: u8) -> bool {
    fields
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-encoding"))
        .flat_map(|(_, v)| v.split(|&b| b == b','))
        .map(trim)
        .all(|c| c.eq_ignore_ascii_case(b"identity") || coding(c).is_some_and(|b| accepted & b != 0))
}

/// Сроки копии на случай ошибки (`stale_on_error` манифеста): программа хранить
/// ответ не разрешала, но владелец сам назвал путь публичным. Копия никогда не
/// свежая — её отдают только вместо ошибки. Запрос был без cookie и
/// `Authorization` (проверяет входная точка), а ответ, который сам называет себя
/// личным или запрещает отдавать себя устаревшим (`must-revalidate`), не
/// хранится. Непонятный `Age` копию не отменяет: без неё клиент получил бы ошибку.
pub fn spare<'a>(
    status: u16,
    fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    stale_s: u32,
) -> Option<Freshness> {
    if status != 200 {
        return None;
    }
    let mut d = Parsed::default();
    let mut varies = false;
    let mut age_s = 0;
    for (name, value) in fields {
        let is = |n: &[u8]| name.eq_ignore_ascii_case(n);
        // Поток событий не кончается.
        let events = is(b"content-type")
            && value.get(..17).is_some_and(|v| v.eq_ignore_ascii_case(b"text/event-stream"));
        if is(b"set-cookie") || events {
            return None;
        }
        if is(b"vary") {
            let encoding = |v: &[u8]| trim(v).eq_ignore_ascii_case(b"accept-encoding");
            if !value.split(|&b| b == b',').all(encoding) {
                return None;
            }
            varies = true;
        }
        varies |= is(b"content-encoding") && !trim(value).eq_ignore_ascii_case(b"identity");
        if is(b"cache-control") {
            d.feed(value)?;
        }
        if is(b"age") {
            age_s = age_s.max(seconds(value).unwrap_or(0));
        }
    }
    (!d.no_store && !d.private && !d.must_revalidate).then_some(Freshness {
        age_s,
        ttl_s: 0,
        swr_s: 0,
        sie_s: stale_s,
        strict: false,
        varies,
    })
}

/// Сроки ответа со статусом `status` и полями `fields` (имя, значение без
/// OWS), если его можно хранить в общем кэше. `max_swr_s` — предел
/// `stale-while-revalidate` и `stale-if-error`, заданный ядром.
pub fn freshness<'a>(
    status: u16,
    fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    max_stale_s: u32,
) -> Option<Freshness> {
    if !STATUSES.contains(&status) {
        return None;
    }
    let mut d = Parsed::default();
    let mut seen = false;
    let mut age = None;
    let mut varies = false;
    for (name, value) in fields {
        if name.eq_ignore_ascii_case(b"set-cookie") {
            return None;
        }
        if name.eq_ignore_ascii_case(b"vary") {
            let encoding = |v: &[u8]| trim(v).eq_ignore_ascii_case(b"accept-encoding");
            if !value.split(|&b| b == b',').all(encoding) {
                return None;
            }
            varies = true;
        }
        // Сжатый ответ без `Vary` — ошибка программы, но клиенту без этого
        // сжатия он не годится всё равно.
        if name.eq_ignore_ascii_case(b"content-encoding") && !trim(value).eq_ignore_ascii_case(b"identity") {
            varies = true;
        }
        if name.eq_ignore_ascii_case(b"cache-control") {
            seen = true;
            d.feed(value)?;
        }
        if name.eq_ignore_ascii_case(b"age") && age.replace(seconds(value)?).is_some() {
            return None;
        }
    }
    if !seen || d.no_store || d.no_cache || d.private {
        return None;
    }
    let ttl = match (d.s_maxage, d.max_age) {
        (Some(s), _) => s,
        (None, Some(m)) if d.public => m,
        _ => return None,
    };
    let age_s = age.unwrap_or(0);
    let ttl = ttl.saturating_sub(age_s);
    if ttl == 0 {
        return None;
    }
    let stale = |s: Option<u32>| match d.must_revalidate {
        true => 0,
        false => s.unwrap_or(0).min(max_stale_s),
    };
    Some(Freshness {
        age_s,
        ttl_s: ttl,
        swr_s: stale(d.swr),
        sie_s: stale(d.sie),
        strict: d.must_revalidate,
        varies,
    })
}

#[derive(Default)]
struct Parsed {
    public: bool,
    private: bool,
    no_store: bool,
    no_cache: bool,
    must_revalidate: bool,
    max_age: Option<u32>,
    s_maxage: Option<u32>,
    swr: Option<u32>,
    sie: Option<u32>,
}

impl Parsed {
    /// Директивы одной строки `Cache-Control`. `None` — неоднозначность.
    fn feed(&mut self, value: &[u8]) -> Option<()> {
        for item in value.split(|&b| b == b',') {
            let item = trim(item);
            if item.is_empty() {
                continue;
            }
            let (name, arg) = match item.iter().position(|&b| b == b'=') {
                Some(i) => (trim(&item[..i]), Some(trim(&item[i + 1..]))),
                None => (item, None),
            };
            let lower = |s: &[u8]| name.eq_ignore_ascii_case(s);
            let flag = |f: &mut bool| -> Option<()> {
                // `private="Set-Cookie"` и т.п. — тоже `private`.
                if *f {
                    return None;
                }
                *f = true;
                Some(())
            };
            let secs = |slot: &mut Option<u32>| -> Option<()> {
                if slot.is_some() {
                    return None;
                }
                *slot = Some(seconds(arg?)?);
                Some(())
            };
            if lower(b"public") {
                flag(&mut self.public)?;
            } else if lower(b"private") {
                self.private = true;
            } else if lower(b"no-store") {
                self.no_store = true;
            } else if lower(b"no-cache") {
                self.no_cache = true;
            } else if lower(b"must-revalidate") || lower(b"proxy-revalidate") {
                self.must_revalidate = true;
            } else if lower(b"max-age") {
                secs(&mut self.max_age)?;
            } else if lower(b"s-maxage") {
                secs(&mut self.s_maxage)?;
            } else if lower(b"stale-while-revalidate") {
                secs(&mut self.swr)?;
            } else if lower(b"stale-if-error") {
                secs(&mut self.sie)?;
            }
            // Прочие директивы (immutable, no-transform…)
            // на хранение в этом кэше не влияют.
        }
        Some(())
    }
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Число секунд (можно в кавычках); больше [`MAX_AGE_S`] — [`MAX_AGE_S`].
fn seconds(s: &[u8]) -> Option<u32> {
    let s = match s {
        [b'"', inner @ .., b'"'] => inner,
        s => s,
    };
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: u64 = 0;
    for &d in s {
        n = (n * 10 + u64::from(d - b'0')).min(u64::from(MAX_AGE_S));
    }
    Some(n as u32)
}
