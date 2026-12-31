//! Кэш ответов (этап 9). Что хранить, допуск TinyLFU,
//! вытеснение CLOCK, объединение промахов и инвалидацию решает крейт
//! `wsos-respcache`; здесь — память и ожидание.
//!
//! Бюджет (`cache_mib` манифеста) считается в страницах. Запись, которую в
//! момент вытеснения кто-то отдаёт клиенту, живёт до конца отдачи.
//!
//! Хранится заголовок ответа без hop-by-hop и без `Age`
//! (`Response::write_stored`) и тело. Ответ из кэша получает `Age`,
//! `X-Cache: hit` или `stale` и свой `Connection`.
//!
//! Сбрасывают кэш программы (запись в `/sys/wsos/cache`) и консоль: их команды
//! ядро передаёт событием ([`purge`]). Программа сбрасывает только свои ответы,
//! и бюджет программы делят поровну (`wsos_respcache::Cache::share`).

use crate::counts::count;
use crate::{clock, sys};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::future::poll_fn;
use core::task::{Poll, Waker};
use embassy_futures::select::{Either, select};
use wsos_gateway::{BODY_CHUNK, Metric};
use wsos_gateway::ring3::{CacheState, MAX_BUF, Op, PAGE, Purging, Put, Settings};
use wsos_http1::{Body, Method, Request, Response};
use wsos_httpd::local::Local;
use wsos_respcache::directives::{accepted, freshness, spare, understood};
use wsos_respcache::{Cache, Config, Fill, Freshness, Insert, Key, Lookup, Purge, Term};

/// Наибольший кусок тела: столько ядро берёт за одну запись, а куча держит в
/// списках. Размеры кусков — степени двойки: столько же берёт куча, и место
/// вытесненной записи подходит следующей.
const PIECE: usize = 64 * 1024;
/// Устаревшие записи удаляются с таким шагом.
const SWEEP_US: u64 = 10_000_000;

/// Страниц под записями, включая вытесненные, которые ещё отдаются.
static IN_USE: Local<usize> = Local::new(0);
/// Из них у каждой программы.
static HELD: Local<Vec<(u16, usize)>> = Local::new(Vec::new());

/// Меняет счёт страниц программы `owner`; возвращает новый.
fn hold(owner: u16, change: impl FnOnce(usize) -> usize) -> usize {
    let mut held = HELD.get();
    let at = held.iter().position(|h| h.0 == owner);
    let pages = change(at.map_or(0, |i| held[i].1));
    match at {
        Some(i) if pages == 0 => drop(held.swap_remove(i)),
        Some(i) => held[i].1 = pages,
        None if pages > 0 => held.push((owner, pages)),
        None => {}
    }
    pages
}

/// Байт памяти под записями.
pub fn memory() -> usize {
    *IN_USE.get() * PAGE
}

/// Страниц под запись: ответ, адрес `key` и учёт.
fn pages(key: &Key, head: usize, body: usize) -> Option<usize> {
    let own = key.memory() + head.next_power_of_two();
    Some(body.checked_add(own)?.div_ceil(PAGE))
}

/// Есть ли место ещё под `more` страниц принимаемого ответа программы `owner`.
///
/// Память берётся до вставки, где бюджет проверяется (FAILURES С14): много
/// одновременных заполнений взяли бы её сверх бюджета. Сверх бюджета — только
/// четверть запасом: прежний ответ по адресу держит своё место, пока новый не
/// принят. Запас программы делят: недочитанные ответы одного сайта не закрывают
/// кэш остальным.
fn fits(owner: u16, more: usize) -> bool {
    let known = with(|c| ((c.cache.config(), c.cache.owned(owner).1), Vec::new()));
    let Some((config, stored)) = known else {
        return false;
    };
    let over = (*IN_USE.get() + more).saturating_sub(config.frames);
    let moving = hold(owner, |held| held).saturating_sub(stored);
    over == 0 || wsos_gateway::seats::spares(config.frames / 4, config.owners, over, moving)
}

/// Ответ: заголовок и тело кусками.
pub struct Stored {
    head: Vec<u8>,
    body: Vec<Vec<u8>>,
    pages: usize,
    owner: u16,
}

impl Stored {
    fn new(head: Vec<u8>, body: usize, pages: usize, owner: u16) -> Self {
        *IN_USE.get() += pages;
        hold(owner, |held| held + pages);
        let mut pieces = Vec::new();
        let mut left = body;
        while left > 0 {
            let whole = left.next_multiple_of(PAGE).min(PIECE);
            let size = (1 << whole.ilog2()).min(left);
            pieces.push(Vec::with_capacity(size));
            left -= size;
        }
        Self {
            head,
            body: pieces,
            pages,
            owner,
        }
    }

    /// Отпускает собранное: ответ не сохранится, а клиенту уходит ещё долго, и
    /// место нужно другим.
    fn abandon(&mut self) {
        (self.head, self.body) = (Vec::new(), Vec::new());
        let pages = core::mem::take(&mut self.pages);
        *IN_USE.get() -= pages;
        hold(self.owner, |held| held - pages);
    }
}

impl Drop for Stored {
    fn drop(&mut self) {
        self.abandon();
    }
}

pub type Entry = Rc<Stored>;

struct State {
    cache: Cache<Entry>,
    seed: u64,
    max_stale_s: u32,
    soft_purge_us: u64,
    swept: u64,
    /// Программы, между которыми поделён бюджет.
    owners: Vec<u16>,
    /// Итог изменился: ядро покажет его в консоли и `/sys/wsos/cache`.
    changed: bool,
    /// Занятые страницы, которые ядро уже знает.
    told: usize,
    purged: u32,
    evicted: u32,
}

static CACHE: Local<Option<State>> = Local::new(None);
/// Ждущие ведущий промах: номер ожидания, хеш адреса и waker.
static WAITERS: Local<Vec<(u64, u64, Waker)>> = Local::new(Vec::new());

/// Место в [`WAITERS`]: уходит вместе с ожиданием — и по сроку, и когда
/// клиент оборвал соединение. Иначе каждый ушедший оставлял бы waker до
/// конца ведущего, а при медленной программе их накопилось бы без предела.
struct Waiting(u64);

impl Waiting {
    fn new() -> Self {
        static NEXT: Local<u64> = Local::new(0);
        let mut next = NEXT.get();
        *next += 1;
        Waiting(*next)
    }

    fn register(&self, hash: u64, waker: &Waker) {
        let mut list = WAITERS.get();
        match list.iter_mut().find(|(id, _, _)| *id == self.0) {
            Some((_, _, w)) => w.clone_from(waker),
            None => list.push((self.0, hash, waker.clone())),
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITERS.get().retain(|(id, _, _)| *id != self.0);
    }
}

/// Включает кэш, если у него есть бюджет. Бюджет задаётся один раз: подмена
/// выпуска его не меняет.
pub fn configure(s: &Settings, owners: Vec<u16>) {
    let mut cache = CACHE.get();
    if let Some(c) = cache.as_mut() {
        c.cache.set_owners(owners.len());
        // Ответы программ, которых больше нет, некому обновлять, и место они
        // держали бы как свою долю.
        let now = clock::now_us();
        let before = core::mem::replace(&mut c.owners, owners);
        for gone in before.iter().filter(|port| !c.owners.contains(port)) {
            c.evicted += c.cache.retire(*gone, now).len() as u32;
        }
        c.changed = true;
        drop(cache);
        wake_all();
        return;
    }
    let pages = (s.cache_memory / PAGE as u64) as usize;
    if pages == 0 {
        return;
    }
    let config = Config {
        frames: pages,
        max_object_frames: s.cache_object as usize / PAGE,
        pass_us: s.cache_pass_ms * 1000,
        owners: owners.len(),
    };
    *cache = Some(State {
        cache: Cache::new(config),
        seed: s.salt,
        max_stale_s: s.cache_max_stale_s as u32,
        soft_purge_us: s.cache_soft_purge_s * 1_000_000,
        swept: 0,
        owners,
        changed: true,
        told: 0,
        purged: 0,
        evicted: 0,
    });
}

/// Операция с кэшем. Освобождённые записи отпускаются после неё.
fn with<R>(f: impl FnOnce(&mut State) -> (R, Vec<Entry>)) -> Option<R> {
    let (r, gone) = f(CACHE.get().as_mut()?);
    drop(gone);
    Some(r)
}

/// Будит ждущих по адресу.
fn wake(hash: u64) {
    let woken: Vec<_> = WAITERS.get().extract_if(.., |w| w.1 == hash).collect();
    woken.into_iter().for_each(|(_, _, w)| w.wake());
}

/// Будит всех ждущих: сброс отменил ответы, которых они ждут.
fn wake_all() {
    let woken = core::mem::take(&mut *WAITERS.get());
    woken.into_iter().for_each(|(_, _, w)| w.wake());
}

/// Адрес запроса и набор сжатий клиента (`directives::accepted`).
pub struct Ask {
    address: Key,
    /// Выпуск программы, который в ключе.
    generation: u64,
    accepted: u8,
    /// Сколько секунд ответ годится вместо ошибки по воле владельца
    /// (`stale_on_error`); 0 — как разрешила программа.
    spare: u32,
}

/// Ключ запроса, если запрос может быть отдан из кэша: `GET` или `HEAD` без
/// тела, без `Authorization` и `Range`. `None` — мимо кэша (или кэш выключен).
/// `upstream` — порт программы, которой ушёл бы запрос: без него две
/// программы на разных портах с одинаковыми `Host` и путём делили бы ответы
/// (аудит 8 декабря 2026, находка 2). Выпуск программы — тоже в ключе: после
/// подмены на ходу ответы прежней версии не отдаются, а запоздавшая запись
/// старой ключ новой не заполнит (находка 7).
///
/// `epoch` — из [`Begun`](wsos_gateway::ring3::Begun).
pub fn key(
    request: &Request,
    head: &[u8],
    proto: &[u8],
    upstream: u16,
    epoch: u32,
    stale_on_error: u32,
) -> Option<Ask> {
    let seed = CACHE.get().as_ref()?.seed;
    // `Range`, `If-Match` и `If-Unmodified-Since` — мимо кэша: ответы 206 и 412
    // хранить нельзя, а пометка «мимо кэша» по их итогу задела бы обычные
    // запросы к тому же адресу.
    let accepted = accepted(request.fields(head));
    if !matches!(request.method, Method::Get | Method::Head)
        || accepted.is_none()
        || request.body != Body::None
        || request.header(head, b"authorization").is_some()
        || [&b"range"[..], b"if-match", b"if-unmodified-since"]
            .iter()
            .any(|name| request.header(head, name).is_some())
    {
        count(Metric::CacheBypass);
        return None;
    }
    let generation = generation(upstream, epoch);
    // Схема — в ключе: ответ программы может зависеть от `X-Forwarded-Proto`
    // (редиректы, абсолютные адреса), и ответ для HTTPS не уходит по HTTP.
    // Порт и поколение — десятичными цифрами и `|` в начале: `Key::new` приводит байты
    // имени к нижнему регистру (двоичный порт `0x41..` совпал бы с `0x61..`),
    // а `Host` клиента идёт после неизменной части и границу не сдвинет.
    // Посетитель с cookie копии на случай ошибки не оставляет и не получает.
    // Адреса у них с остальными разные: иначе его ответ, который хранить
    // нельзя, помечал бы адрес «мимо кэша» и для них.
    let known = request.fields(head).any(|(n, v)| n.eq_ignore_ascii_case(b"cookie") && !v.is_empty());
    let spare = if known { 0 } else { stale_on_error };
    let mut host = Vec::with_capacity(7 + proto.len() + 3 + 64);
    if spare != 0 {
        host.push(b'!');
    }
    push_decimal(&mut host, upstream.into());
    host.push(b'.');
    push_decimal(&mut host, generation);
    host.push(b'|');
    host.extend_from_slice(proto);
    host.extend_from_slice(b"://");
    host.extend_from_slice(request.header(head, b"host").unwrap_or(b""));
    Some(Ask {
        address: Key::new(seed, upstream, &host, request.target(head)),
        generation,
        accepted: accepted?,
        spare,
    })
}

/// Выпуск, которому ушёл бы запрос к программе на `port`. Ядро спрашивается,
/// только когда ответ мог смениться.
fn generation(port: u16, epoch: u32) -> u64 {
    static KNOWN: Local<(u32, Vec<(u16, u64)>)> = Local::new((0, Vec::new()));
    let mut known = KNOWN.get();
    if known.0 != epoch {
        *known = (epoch, Vec::new());
    }
    if let Some((_, generation)) = known.1.iter().find(|k| k.0 == port) {
        return *generation;
    }
    let generation = sys::call(Op::Generation, 0, port.into(), &mut []).max(0) as u64;
    known.1.push((port, generation));
    generation
}

/// Десятичные цифры `n` в конец `out` (без `format!` и его аллокации).
fn push_decimal(out: &mut Vec<u8>, mut n: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

/// Право записать ответ: при уходе (ответ сохранён, не сохранён, клиент
/// ушёл) ждущие по адресу смотрят в кэш снова.
pub struct FillGuard {
    fill: Option<Fill>,
    key: Key,
    generation: u64,
    accepted: u8,
    spare: u32,
}

impl Drop for FillGuard {
    fn drop(&mut self) {
        if let Some(fill) = self.fill.take() {
            let hash = fill.hash();
            with(|c| (c.cache.finish(fill), Vec::new()));
            wake(hash);
        }
    }
}

impl FillGuard {
    /// Ответ по адресу хранить нельзя: пометка «мимо кэша», и ждущие
    /// отпускаются сразу, не дожидаясь конца тела.
    fn pass(&mut self) {
        count(Metric::CacheUncacheable);
        self.leave(true);
    }

    /// Отдаёт право записи; `mark` — с пометкой «мимо кэша».
    fn leave(&mut self, mark: bool) {
        if let Some(fill) = self.fill.take() {
            let hash = fill.hash();
            with(|c| {
                if mark {
                    c.cache.pass(&fill, clock::now_us());
                }
                (c.cache.finish(fill), Vec::new())
            });
            wake(hash);
        }
    }
}

impl wsos_gateway::Fill for FillGuard {
    type Capture = Capture;

    /// Начинает сохранение ответа `response` (заголовок — `head`), если его
    /// можно хранить. Иначе адрес на время идёт мимо кэша.
    fn capture(
        &mut self,
        response: &Response,
        head: &[u8],
        traced: bool,
        generation: u32,
    ) -> Option<Capture> {
        // Пока запрос ждал допуска, выпуск сменился: по ключу прежнего ответ
        // нового вышел бы к клиентам после отката.
        if self.generation != generation.into() {
            return None;
        }
        // 304 — ответ на условный запрос клиента (If-None-Match): адрес сам
        // по себе может быть кэшируемым, просто этот ответ не хранится.
        if response.status == 304 {
            return None;
        }
        // 406 — ответ на `Accept*` этого клиента: другому тот же адрес отдаст
        // страницу. Ждущие отпускаются сразу, без пометки.
        if response.status == 406 {
            self.leave(false);
            return None;
        }
        // Вместо тела — путь к файлу, и права клиента проверила программа:
        // обновление в фоне сохранило бы пустой ответ.
        if response
            .fields(head)
            .any(|(name, _)| name.eq_ignore_ascii_case(b"x-accel-redirect"))
        {
            self.pass();
            return None;
        }
        let received_us = clock::now_us();
        let max_stale_s = CACHE.get().as_ref()?.max_stale_s;
        let fresh = freshness(response.status, response.fields(head), max_stale_s);
        let length = match response.body {
            Body::Length(n) => Some(n),
            _ => None,
        };
        let fresh = match fresh.filter(|_| length.is_some()) {
            // `must-revalidate` программы сильнее настройки владельца.
            Some(fresh) if fresh.strict => Some(fresh),
            Some(fresh) => Some(Freshness {
                sie_s: fresh.sie_s.max(self.spare),
                ..fresh
            }),
            None if self.spare != 0 && response.body != Body::UntilClose => {
                spare(response.status, response.fields(head), self.spare)
            }
            None => None,
        };
        let Some(fresh) = fresh else {
            self.pass();
            return None;
        };
        // Кэш сбросили, пока программа отвечала: сохранить уже нельзя, и ждать
        // этого ответа другим незачем.
        let fill = self.fill.as_ref()?;
        if with(|c| (c.cache.outdated(fill), Vec::new()))? {
            self.leave(false);
            return None;
        }
        // Ответ в сжатии, которого клиент не называл, другим с тем же набором
        // не отдать.
        if fresh.varies && !understood(response.fields(head), self.accepted) {
            self.pass();
            return None;
        }
        if fresh.varies && self.key.encodings().is_none() {
            let fill = self.fill.as_mut()?;
            let address = fill.hash();
            let mut split = |c: &mut State| c.cache.split(fill, &self.key, self.accepted);
            self.key = with(|c| (split(c), Vec::new()))?;
            wake(address);
        }
        // Копию на случай ошибки одновременные запросы не ждут: им она не ответ.
        if fresh.ttl_s == 0
            && let Some(fill) = self.fill.as_ref()
        {
            with(|c| (c.cache.pass(fill, clock::now_us()), Vec::new()));
            wake(fill.hash());
        }
        let mut stored_head = Vec::new();
        response.write_stored_traced(head, traced, &mut stored_head);
        let owner = self.key.owner();
        let config = with(|c| (c.cache.config(), Vec::new()))?;
        let body = usize::try_from(length.unwrap_or(0)).ok()?;
        let pages = pages(&self.key, stored_head.len(), body)?;
        if pages > config.max_object_frames {
            self.pass();
            return None;
        }
        if !fits(owner, pages) {
            count(Metric::CacheRejected);
            return None;
        }
        Some(Capture {
            stored: Stored::new(stored_head, body, pages, owner),
            piece: 0,
            left: body,
            fresh,
            received_us,
            open: length.is_none(),
        })
    }

    /// Сохраняет полностью полученный ответ.
    fn store(self, mut capture: Capture) {
        let Some(fill) = &self.fill else { return };
        if capture.left != 0 || !capture.close(&self.key) {
            return;
        }
        let pages = capture.stored.pages;
        let value = Rc::new(capture.stored);
        with(|c| {
            let now = clock::now_us();
            let (fresh, received) = (capture.fresh, capture.received_us);
            let cache = &mut c.cache;
            let r = cache.insert_received(fill, &self.key, value, pages, fresh, received, now);
            c.changed = true;
            let gone = match r {
                Insert::Stored { evicted } => {
                    count(Metric::CacheStored);
                    c.evicted += evicted.len() as u32;
                    evicted
                }
                Insert::Rejected { value, mut evicted } => {
                    count(Metric::CacheRejected);
                    evicted.push(value);
                    evicted
                }
                Insert::TooLarge(v) | Insert::Outdated(v) => alloc::vec![v],
            };
            ((), gone)
        });
    }
}

/// Ответ, который сохраняется по мере пересылки клиенту.
pub struct Capture {
    stored: Stored,
    /// Кусок, который заполняется, и сколько байт тела ещё не пришло.
    piece: usize,
    left: usize,
    fresh: Freshness,
    /// Когда пришёл заголовок: от него считаются сроки.
    received_us: u64,
    /// Длина тела неизвестна (chunked): куски добавляются по мере прихода.
    open: bool,
}

impl Capture {
    /// Место ещё под один кусок тела неизвестной длины.
    fn extend(&mut self) -> bool {
        const MORE: usize = PIECE / 4;
        if !self.grow(MORE / PAGE) {
            return false;
        }
        self.stored.body.push(Vec::with_capacity(MORE));
        true
    }

    /// Берёт ещё `more` страниц под запись.
    fn grow(&mut self, more: usize) -> bool {
        let Some(config) = with(|c| (c.cache.config(), Vec::new())) else {
            return false;
        };
        if self.stored.pages + more > config.max_object_frames || !fits(self.stored.owner, more) {
            count(Metric::CacheRejected);
            return false;
        }
        self.stored.pages += more;
        *IN_USE.get() += more;
        hold(self.stored.owner, |held| held + more);
        true
    }

    /// Дописывает длину тела, которое пришло без неё.
    fn close(&mut self, key: &Key) -> bool {
        if !self.open {
            return true;
        }
        let body: usize = self.stored.body.iter().map(Vec::len).sum();
        self.stored.head.extend_from_slice(b"Content-Length: ");
        push_decimal(&mut self.stored.head, body as u64);
        self.stored.head.extend_from_slice(b"\r\n");
        // Дописанная строка могла занять ещё страницу.
        let need = pages(key, self.stored.head.len(), body).unwrap_or(usize::MAX);
        let more = need.saturating_sub(self.stored.pages);
        more == 0 || self.grow(more)
    }
}

impl wsos_gateway::Capture for Capture {
    fn push(&mut self, mut data: &[u8]) {
        if self.open {
            while !data.is_empty() && self.left == 0 {
                let room = self.stored.body.last().map_or(0, |p| p.capacity() - p.len());
                if room == 0 {
                    // Не поместился: `left` не ноль — ответ не сохранится.
                    if !self.extend() {
                        self.stored.abandon();
                        self.left = 1;
                    }
                    continue;
                }
                let n = data.len().min(room);
                if let Some(piece) = self.stored.body.last_mut() {
                    piece.extend_from_slice(&data[..n]);
                }
                data = &data[n..];
            }
            return;
        }
        data = &data[..data.len().min(self.left)];
        self.left -= data.len();
        while let Some(piece) = self.stored.body.get_mut(self.piece) {
            let n = data.len().min(piece.capacity() - piece.len());
            piece.extend_from_slice(&data[..n]);
            data = &data[n..];
            if data.is_empty() {
                return;
            }
            self.piece += 1;
        }
    }
}

/// Найденный ответ.
pub struct Hit {
    pub stored: Entry,
    pub age_s: u32,
    /// Устаревший в окне `stale-while-revalidate` или вместо ошибки.
    pub stale: bool,
    /// Копия на случай ошибки: её срок проверяется ещё раз, когда ошибка есть.
    spare: Option<Spare>,
}

struct Spare {
    key: Key,
    term: Term,
}

impl Hit {
    /// Программа ответила ошибкой: годится ли копия и сейчас. Ожидание могло
    /// пережить её срок, а сброс — отменить её саму.
    pub fn renew(&mut self) -> bool {
        let Some(s) = &self.spare else { return true };
        let now = clock::now_us();
        let valid = now < s.term.until_us
            && with(|c| {
                // Сброс мог быть и о других адресах. Просто вытесненная копия
                // остаётся годной.
                let same = c.cache.epoch_of(&s.key) == s.term.epoch
                    || (c.cache.fallback(&s.key, now)).is_some_and(|(v, _)| Rc::ptr_eq(&v, &self.stored));
                (same, Vec::new())
            })
            .unwrap_or(false);
        if valid {
            self.age_s = s.term.aged.at(now);
            self.spare = None;
        }
        valid
    }

    /// Заголовок: сохранённый, `Age`, `X-Cache`, `Connection`.
    pub fn head(&self, keep: bool) -> Vec<u8> {
        let stored = &self.stored.head;
        // Место и под начало тела, если оно уйдёт вместе с заголовком. Под
        // длинное не просить: такой буфер больше мест кучи, и каждый ответ
        // отображал бы память заново.
        let first = self.stored.body.first().map_or(0, Vec::len);
        let first = if first <= BODY_CHUNK { first } else { 0 };
        let mut head = Vec::with_capacity(stored.len() + 96 + first);
        head.extend_from_slice(stored);
        head.extend_from_slice(b"Age: ");
        push_decimal(&mut head, self.age_s.into());
        head.extend_from_slice(if self.stale {
            &b"\r\nX-Cache: stale"[..]
        } else {
            b"\r\nX-Cache: hit"
        });
        head.extend_from_slice(if keep {
            &b"\r\nConnection: keep-alive\r\n\r\n"[..]
        } else {
            b"\r\nConnection: close\r\n\r\n"
        });
        head
    }

    pub fn body(&self) -> impl Iterator<Item = &[u8]> {
        self.stored.body.iter().map(Vec::as_slice)
    }
}

pub type Found = wsos_gateway::Found<Hit, FillGuard>;

/// Ответ для `HEAD`: что отдал бы кэш на `GET` сейчас; к программе кэш за ним
/// не ходит.
pub fn peek(ask: &Ask) -> Option<Hit> {
    let (stored, age_s, stale) = with(|c| {
        let now = clock::now_us();
        let key = c.cache.variant(&ask.address, ask.accepted, now);
        (c.cache.peek(&key, now), Vec::new())
    })??;
    count(if stale {
        Metric::CacheStale
    } else {
        Metric::CacheHits
    });
    Some(Hit {
        stored,
        age_s,
        stale,
        spare: None,
    })
}

/// Ищет ответ. Если по адресу уже идёт запрос к программе — ждёт его до
/// `deadline_us` (затем — к программе сам). Ведущий кончился, а ответа в
/// кэше нет (программа не ответила, срок, клиент ушёл) — ждавшие идут к
/// программе сами, а не по очереди: иначе каждый следующий становился бы
/// ведущим и ждал провала предыдущего (восемь одинаковых запросов с
/// жёстким сроком 2 с отвечали через 2, 4, …, 16 с). `refresh` получает
/// право обновить устаревший ответ в фоне.
pub async fn lookup(ask: &Ask, deadline_us: u64, refresh: impl FnOnce(FillGuard)) -> Found {
    let refresh = Cell::new(Some(refresh));
    let mut waited: Option<Key> = None;
    let mut coalesced = false;
    loop {
        let Some((found, key, fallback)) = with(|c| {
            let now = clock::now_us();
            let key = c.cache.variant(&ask.address, ask.accepted, now);
            let found = c.cache.lookup(&key, now);
            let fallback = match found {
                Lookup::Hit { .. } | Lookup::Stale { .. } => None,
                _ => c.cache.fallback(&key, now).zip(c.cache.fallback_term(&key, now)),
            };
            let fallback = fallback.map(|((stored, age_s), term)| Hit {
                stored,
                age_s,
                stale: true,
                spare: Some(Spare {
                    key: key.clone(),
                    term,
                }),
            });
            ((found, key, fallback), Vec::new())
        }) else {
            return Found::Fetch {
                fill: None,
                fallback: None,
            };
        };
        // Ответ ведущего оказался разным для разных сжатий — у этого клиента
        // теперь свой адрес, и его он ещё не ждал.
        let waited_here = waited.as_ref() == Some(&key);
        let guard = |fill| FillGuard {
            fill: Some(fill),
            key: key.clone(),
            generation: ask.generation,
            accepted: ask.accepted,
            spare: ask.spare,
        };
        match found {
            Lookup::Hit { value, age_s } => {
                count(Metric::CacheHits);
                return Found::Hit(Hit {
                    stored: value,
                    age_s,
                    stale: false,
                    spare: None,
                });
            }
            Lookup::Stale {
                value,
                age_s,
                refresh: fill,
            } => {
                count(Metric::CacheStale);
                if let (Some(fill), Some(r)) = (fill, refresh.take()) {
                    r(guard(fill));
                }
                return Found::Hit(Hit {
                    stored: value,
                    age_s,
                    stale: true,
                    spare: None,
                });
            }
            Lookup::Miss(fill) => {
                // Ждавший ведущего заполнение отпускает сразу: другие ждавшие
                // тоже проснутся и пойдут сами.
                let mut fill = Some(guard(fill));
                if waited_here {
                    fill = None;
                } else {
                    count(Metric::CacheMisses);
                }
                return Found::Fetch { fill, fallback };
            }
            Lookup::Pass => {
                count(Metric::CachePass);
                return Found::Fetch {
                    fill: None,
                    fallback,
                };
            }
            // Ждали одного ведущего — нового не ждут.
            Lookup::Wait if waited_here => {
                return Found::Fetch {
                    fill: None,
                    fallback,
                };
            }
            Lookup::Wait => {
                if !core::mem::replace(&mut coalesced, true) {
                    count(Metric::CacheCoalesced);
                }
                waited = Some(key.clone());
                let epoch = || with(|c| (c.cache.epoch_of(&key), Vec::new()));
                let begun = epoch();
                // Ждать именно этого ведущего: пока задача просыпается, право
                // мог взять уже другой запрос.
                let awaited = || with(|c| (c.cache.awaited(&key), Vec::new())).flatten();
                let Some(leader) = awaited() else { continue };
                let waiting = Waiting::new();
                let done = poll_fn(|cx| {
                    waiting.register(key.hash(), cx.waker());
                    match awaited() == Some(leader) {
                        true => Poll::Pending,
                        false => Poll::Ready(()),
                    }
                });
                let late = clock::sleep_until(deadline_us);
                if let Either::Second(()) = select(done, late).await {
                    return Found::Fetch {
                        fill: None,
                        fallback,
                    };
                }
                // Ведущего отменил сброс, а не провал: новый ответ сохранит
                // первый из ждавших, остальные ждут уже его.
                if epoch() != begun {
                    waited = None;
                }
            }
        }
    }
}

/// Команд сброса подряд. Каждая обходит кэш, а программа шлёт новые, пока
/// выполняются прежние: без предела поток занимался бы только ими.
const PURGES: usize = 16;

/// Выполняет команды сброса, накопившиеся в ядре: первые сразу, остальные —
/// порциями между другими задачами.
pub fn purge() {
    static GOING: Local<bool> = Local::new(false);
    if *GOING.get() || !purge_some() {
        return;
    }
    *GOING.get() = true;
    wsos_httpd::task::spawn(async {
        loop {
            wsos_httpd::task::yield_now().await;
            if !purge_some() {
                break;
            }
        }
        *GOING.get() = false;
    });
}

/// Очередная порция; `false` — команд больше нет.
fn purge_some() -> bool {
    let mut buf = [0; MAX_BUF];
    for _ in 0..PURGES {
        if sys::call(Op::Purge, 0, 0, &mut buf) != 1 {
            return false;
        }
        let Some(p) = Purging::get(&buf) else { return false };
        let what = match p.path {
            _ if p.all => Purge::All,
            path if p.prefix => Purge::Prefix(path),
            path => Purge::Path(path),
        };
        let owner = (p.owner != 0).then_some(p.owner);
        let n = with(|c| {
            let now = clock::now_us();
            let (n, gone) = if p.soft {
                c.cache.purge_soft(what, owner, now, c.soft_purge_us)
            } else {
                let gone = c.cache.purge(what, owner, now);
                (gone.len(), gone)
            };
            c.changed = true;
            c.purged += n as u32;
            (n, gone)
        });
        wake_all();
        publish();
        sys::call(Op::Purged, p.ticket, n.unwrap_or(0) as u64, &mut []);
    }
    true
}

/// Удаляет записи, у которых истекло и окно устаревшего ответа.
pub fn sweep() {
    let now = clock::now_us();
    with(|c| {
        if now < c.swept + SWEEP_US {
            return ((), Vec::new());
        }
        c.swept = now;
        let gone = c.cache.sweep(now);
        c.changed |= !gone.is_empty();
        ((), gone)
    });
}

/// Изменения кэша — ядру: их показывают консоль, метрики и `/sys/wsos/cache`.
pub fn publish() {
    let mut cache = CACHE.get();
    let in_use = *IN_USE.get();
    // Место записи, удалённой во время отдачи, освобождается позже неё.
    let Some(c) = cache.as_mut().filter(|c| c.changed || c.told != in_use) else {
        return;
    };
    (c.changed, c.told) = (false, in_use);
    let state = CacheState {
        entries: c.cache.entries() as u32,
        pages: c.cache.frames() as u32,
        in_use: in_use as u32,
        share: c.cache.share() as u32,
        purged: core::mem::take(&mut c.purged),
        evicted: core::mem::take(&mut c.evicted),
    };
    let mut buf = [0; MAX_BUF];
    let mut p = Put::new(&mut buf);
    state.put(&mut p);
    for &port in &c.owners {
        let (entries, pages) = c.cache.owned(port);
        p.u32(port.into());
        p.u32(entries as u32);
        p.u32(pages as u32);
    }
    let len = p.len();
    sys::call(Op::Cache, 0, 0, &mut buf[..len]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::GENERATION;
    use core::pin::pin;
    use core::task::Context;
    use std::sync::{Mutex, MutexGuard};
    use wsos_gateway::{Capture as _, Fill as _};

    const S: u64 = 1_000_000;

    /// Кэш и часы — одни на процесс, а тесты идут в разных потоках.
    static ALONE: Mutex<()> = Mutex::new(());

    /// Пустой кэш в 1 МиБ на одну программу, часы — с нуля.
    fn start() -> MutexGuard<'static, ()> {
        let alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
        drop(CACHE.get().take());
        *clock::NOW_US.get() = 0;
        *GENERATION.get() = 0;
        let settings = Settings {
            cache_memory: 1024 * 1024,
            cache_object: 256 * 1024,
            cache_max_stale_s: 600,
            cache_pass_ms: 5000,
            ..Settings::default()
        };
        configure(&settings, alloc::vec![3000]);
        alone
    }

    /// Запрос к `path` с полями `fields`; эпоха меняется вместе с выпуском.
    fn ask(path: &str, fields: &str, stale_on_error: u32) -> Ask {
        let head = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n");
        let request = wsos_http1::parse_request(head.as_bytes()).unwrap();
        let epoch = *GENERATION.get();
        key(&request, head.as_bytes(), b"http", 3000, epoch, stale_on_error).unwrap()
    }

    fn found(ask: &Ask) -> Found {
        let refresh = |guard| drop::<FillGuard>(guard);
        let found = pin!(lookup(ask, u64::MAX, refresh));
        match found.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(found) => found,
            Poll::Pending => panic!("waits for another request"),
        }
    }

    fn leader(ask: &Ask) -> FillGuard {
        match found(ask) {
            Found::Fetch { fill: Some(fill), .. } => fill,
            _ => panic!("no right to store"),
        }
    }

    /// Заголовок ответа с полями `fields` от выпуска `generation`.
    fn begin(fill: &mut FillGuard, fields: &str, generation: u32) -> Option<Capture> {
        let head = format!("HTTP/1.1 200 OK\r\n{fields}\r\n");
        let response = wsos_http1::parse_response(head.as_bytes(), Method::Get).unwrap();
        fill.capture(&response, head.as_bytes(), false, generation)
    }

    fn sized(body: &[u8], fields: &str) -> String {
        format!("Content-Length: {}\r\n{fields}", body.len())
    }

    /// Программа отвечает на `ask` телом `body`, и ответ сохраняется.
    fn answer(ask: &Ask, fields: &str, body: &[u8]) {
        let mut fill = leader(ask);
        let mut capture = begin(&mut fill, fields, *GENERATION.get()).expect("refused");
        capture.push(body);
        fill.store(capture);
    }

    fn body(hit: &Hit) -> Vec<u8> {
        hit.body().collect::<Vec<_>>().concat()
    }

    /// Свежий ответ из кэша.
    fn hit(ask: &Ask) -> Option<Vec<u8>> {
        match found(ask) {
            Found::Hit(hit) => Some(body(&hit)),
            Found::Fetch { .. } => None,
        }
    }

    /// Ответ вместо ошибки программы: возраст и тело.
    fn rescued(ask: &Ask) -> Option<(u32, Vec<u8>)> {
        let Found::Fetch { fallback: Some(mut hit), .. } = found(ask) else {
            return None;
        };
        hit.renew().then(|| (hit.age_s, body(&hit)))
    }

    /// Занимает кэш, пока свободных страниц не останется `left`.
    fn occupy(left: usize) {
        for i in 0.. {
            let free = 256 - *IN_USE.get();
            if free <= left {
                return;
            }
            let pages = (free - left).min(60);
            let body = alloc::vec![b'x'; (pages - 1) * PAGE];
            answer(&ask(&format!("/other/{i}"), "", 0), &sized(&body, "Cache-Control: s-maxage=600\r\n"), &body);
        }
    }

    /// В полном кэше копия на случай ошибки обновляется и ответом без длины.
    #[test]
    fn a_full_cache_renews_a_copy_of_unknown_length() {
        let chunked = "Transfer-Encoding: chunked\r\n";
        for unknown in [false, true] {
            let _alone = start();
            let ask = ask("/page", "", 600);
            for version in [b'1', b'2'] {
                let page = alloc::vec![version; 4 * PAGE - 512];
                let fields = if unknown { chunked.into() } else { sized(&page, "") };
                answer(&ask, &fields, &page);
                occupy(0);
                assert_eq!(*IN_USE.get(), 256);
                let now = clock::now_us() + 6 * S;
                *clock::NOW_US.get() = now;
            }
            let (_, page) = rescued(&ask).unwrap();
            assert_eq!(page[0] as char, '2', "unknown length: {unknown}");
        }
    }

    /// Запас сверх бюджета — предел и для ответов без длины.
    #[test]
    fn answers_of_unknown_length_stay_within_the_reserve() {
        let _alone = start();
        occupy(0);
        let mut going = Vec::new();
        for i in 0..8 {
            let mut fill = leader(&ask(&format!("/{i}"), "", 600));
            if let Some(mut capture) = begin(&mut fill, "Transfer-Encoding: chunked\r\n", 0) {
                capture.push(&alloc::vec![b'x'; 40 * PAGE]);
                assert!(*IN_USE.get() <= 256 + 64);
                going.push((fill, capture));
            }
        }
        assert!(*IN_USE.get() > 256);
        drop(going);
        assert_eq!(*IN_USE.get(), 256);
    }

    /// Возраст копии на случай ошибки — вместе с тем, с которым она пришла.
    #[test]
    fn a_spare_copy_keeps_its_age() {
        for (age, shown) in [("", 12), ("Age: 0\r\n", 12), ("Age: 120\r\n", 132), ("Age: x\r\n", 12)] {
            for length in ["Content-Length: 2\r\n", "Transfer-Encoding: chunked\r\n"] {
                let _alone = start();
                let ask = ask("/page", "", 600);
                let mut fill = leader(&ask);
                let mut capture = begin(&mut fill, &format!("{length}{age}"), 0).unwrap();
                // Тело шло четыре секунды.
                *clock::NOW_US.get() = 4 * S;
                capture.push(b"ok");
                fill.store(capture);
                *clock::NOW_US.get() = 12 * S;
                assert_eq!(rescued(&ask), Some((shown, b"ok".to_vec())), "{length}{age}");
            }
        }
    }

    /// Временно нет памяти: адрес остаётся кэшируемым для следующего запроса.
    #[test]
    fn a_shortage_of_memory_does_not_mark_the_address() {
        let _alone = start();
        occupy(0);
        let fresh = "Cache-Control: s-maxage=60\r\n";
        let mut other = leader(&ask("/big", "", 0));
        let big = alloc::vec![b'x'; 63 * PAGE];
        let held = begin(&mut other, &sized(&big, fresh), 0);
        assert!(held.is_some());
        let ask = ask("/page", "", 0);
        let mut fill = leader(&ask);
        assert!(begin(&mut fill, &sized(b"ok", fresh), 0).is_none());
        drop((held, fill));
        let mut fill = leader(&ask);
        assert!(begin(&mut fill, &sized(b"ok", fresh), 0).is_some());
    }

    /// Выпуск сменился между поиском в кэше и ответом: после отката ответа
    /// отменённого выпуска в кэше нет. То же с обновлением в фоне.
    #[test]
    fn an_answer_of_another_release_is_not_stored() {
        let _alone = start();
        let fields = sized(b"B", "Cache-Control: s-maxage=3600\r\n");
        let old = ask("/page", "", 0);
        let mut fill = leader(&old);
        *GENERATION.get() = 1;
        if let Some(mut capture) = begin(&mut fill, &fields, 1) {
            capture.push(b"B");
            fill.store(capture);
        } else {
            drop(fill);
        }
        *GENERATION.get() = 0;
        assert_eq!(hit(&old), None);

        answer(&old, &sized(b"A", "Cache-Control: s-maxage=1, stale-while-revalidate=60\r\n"), b"A");
        *clock::NOW_US.get() = 2 * S;
        let mut taken = None;
        let refresh = |guard| taken = Some(guard);
        let stale = pin!(lookup(&old, u64::MAX, refresh)).poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(stale, Poll::Ready(Found::Hit(hit)) if body(&hit) == b"A"));
        let mut fill = taken.expect("a refresh");
        if let Some(mut capture) = begin(&mut fill, &fields, 1) {
            capture.push(b"B");
            fill.store(capture);
        } else {
            drop(fill);
        }
        assert_eq!(hit(&old).as_deref(), Some(&b"A"[..]));

        // Новый выпуск сохраняет под своим ключом.
        *GENERATION.get() = 1;
        let new = ask("/page", "", 0);
        answer(&new, &fields, b"B");
        assert_eq!(hit(&new).as_deref(), Some(&b"B"[..]));
    }

    /// Программа перестала сжимать ответ: он снова один на всех.
    #[test]
    fn an_answer_without_vary_serves_every_client() {
        let _alone = start();
        let gzip = ask("/page", "Accept-Encoding: gzip\r\n", 0);
        let varies = "Vary: Accept-Encoding\r\nCache-Control: s-maxage=1\r\n";
        answer(&gzip, &sized(b"1", varies), b"1");
        *clock::NOW_US.get() = 2 * S;
        answer(&gzip, &sized(b"2", "Cache-Control: s-maxage=600\r\n"), b"2");
        for fields in ["Accept-Encoding: gzip\r\n", "Accept-Encoding: br\r\n", ""] {
            let got = hit(&ask("/page", fields, 0));
            assert_eq!(got.as_deref(), Some(&b"2"[..]), "{fields:?}");
        }
        assert_eq!(CACHE.get().as_ref().unwrap().cache.entries(), 1);
    }
}
