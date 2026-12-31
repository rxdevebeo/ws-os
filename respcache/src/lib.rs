//! Кэш ответов входной точки WS-OS (этап 9): что хранить, что
//! вытеснять, кто идёт к приложению.
//!
//! Крейт ведёт только учёт; байты ответа хранит ядро (кадры физической
//! памяти) в значении `V`, которое крейт держит и возвращает при вытеснении.
//!
//! - **Что хранить** — [`directives::freshness`]: только `GET`, только с явным
//!   `Cache-Control` для общего кэша.
//! - **Бюджет** — в кадрах (4 КиБ): запись занимает кадры заголовка и тела.
//! - **Вытеснение** — CLOCK (второй шанс): запись, к которой обращались после
//!   прошлого прохода стрелки, переживает ещё один проход. Записи с истёкшим
//!   сроком (и окном `stale-while-revalidate`) уходят первыми.
//! - **Допуск** — TinyLFU ([`sketch`]): когда места нет, новая запись вытесняет
//!   жертв CLOCK только если к её адресу обращались чаще, чем к каждой из
//!   них. Перебор редких адресов не выдавливает горячие ответы.
//! - **Объединение промахов** — по адресу к приложению идёт один запрос
//!   ([`Lookup::Miss`] — ведущий); остальные ждут ([`Lookup::Wait`]) и
//!   берут его ответ из кэша. Если ответ хранить нельзя, адрес помечается
//!   «мимо кэша» ([`Lookup::Pass`]): иначе одновременные запросы к
//!   некэшируемому адресу ждали бы друг друга. Раз в `pass_us` один запрос
//!   проверяет, не стал ли ответ кэшируемым; остальные его не ждут.
//! - **`stale-while-revalidate`** — устаревший ответ отдаётся в пределах окна,
//!   заданного приложением; обновление одно на адрес ([`Lookup::Stale`] с
//!   `refresh`).
//! - **Инвалидация** — [`Cache::purge`] по событию от приложения. Каждая
//!   инвалидация сдвигает эпоху: ответ, запрошенный у приложения до неё,
//!   не сохраняется (он мог быть получен до изменения данных).
//!   Мягкая ([`Cache::purge_soft`]) не удаляет ответы, а делает их
//!   устаревшими: к приложению по адресу идёт один запрос, остальные получают
//!   прежний ответ, пока он не вернулся.
//! - **`stale-if-error`** — ответ, у которого срок вышел, а окно — нет, отдаётся
//!   вместо ошибки приложения ([`Cache::fallback`]).
//! - **Копия на случай ошибки** ([`directives::spare`]) — ответ, который
//!   приложение хранить не разрешало: только вместо ошибки, а обновляет его
//!   тот самый один запрос раз в `pass_us`.
//! - **`Vary: Accept-Encoding`** — у адреса, который так ответил, ключ
//!   дополняется набором сжатий клиента ([`Cache::variant`]); у остальных
//!   адресов ответ один на всех.
//! - **Программы** — у каждого адреса есть владелец ([`Key::owner`]).
//!   Инвалидация от программы трогает только её ответы, эпоху и пометки
//!   «мимо кэша»; доля бюджета (`frames / owners`) закреплена за каждой:
//!   чужая запись вытесняет её ответы, только пока она занимает больше.

#![no_std]

extern crate alloc;

pub mod directives;
pub mod sketch;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
pub use directives::Freshness;
use sketch::Sketch;

/// Ключ кэша: `Host` и цель запроса (путь с запросом).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    hash: u64,
    /// Хеш адреса без набора сжатий: у общего ключа — он же.
    address: u64,
    /// `host` `\0` `target`.
    bytes: Vec<u8>,
    path: usize,
    owner: u16,
    /// Набор сжатий клиента ([`directives::accepted`]), если ответ от него
    /// зависит.
    encodings: Option<u8>,
}

impl Key {
    /// `seed` — случайное число ядра: хеш не предсказать снаружи. `owner` —
    /// чей ответ (порт программы).
    pub fn new(seed: u64, owner: u16, host: &[u8], target: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(host.len() + 1 + target.len());
        // Регистр имени хоста не важен (RFC 9110, 4.2.3).
        bytes.extend(host.iter().map(u8::to_ascii_lowercase));
        bytes.push(0);
        bytes.extend_from_slice(target);
        let mut h = seed ^ 0xCBF2_9CE4_8422_2325;
        for &b in &bytes {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
        }
        // splitmix64: перемешать старшие биты (по ним индексы sketch).
        h ^= h >> 30;
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        Self {
            hash: h,
            address: h,
            bytes,
            path: host.len() + 1,
            owner,
            encodings: None,
        }
    }

    /// Ключ того же адреса для клиентов с набором сжатий `accepted`.
    pub fn with_encodings(&self, accepted: u8) -> Self {
        Self {
            hash: self.variant_hash(accepted),
            encodings: Some(accepted),
            ..self.clone()
        }
    }

    fn variant_hash(&self, accepted: u8) -> u64 {
        // Хеш адреса уже случаен; умножение на нечётное разводит наборы.
        let odd = 2 * u64::from(accepted) + 3;
        self.address.rotate_left(17).wrapping_mul(odd)
    }

    /// Ключ, под которым хранить ответ: `varies` — зависит ли он от
    /// `Accept-Encoding`. Нет — он один на всех, хотя спрашивали вариант.
    /// Клиенту, который сжатий не назвал, программа могла просто не сжать и
    /// не сказать о `Vary`: о других клиентах такой ответ не говорит.
    fn place(&self, varies: bool) -> Self {
        let general = !varies && self.encodings.is_some_and(|set| set != 0);
        Self {
            hash: if general { self.address } else { self.hash },
            encodings: self.encodings.filter(|_| !general),
            ..self.clone()
        }
    }

    pub fn encodings(&self) -> Option<u8> {
        self.encodings
    }

    /// Программа, которой принадлежит ответ.
    pub fn owner(&self) -> u16 {
        self.owner
    }

    pub fn hash(&self) -> u64 {
        self.hash
    }

    /// Байт памяти, которые запись занимает кроме самого ответа: адрес и учёт.
    /// Адрес выбирает клиент, до размера заголовка запроса: без него в
    /// бюджете короткие ответы по длинным адресам занимали бы память сверх
    /// `cache_mib`. Куча отдаёт блоки степени двойки.
    pub fn memory(&self) -> usize {
        self.bytes.len().next_power_of_two() + ENTRY
    }

    /// Цель запроса (путь).
    pub fn path(&self) -> &[u8] {
        &self.bytes[self.path..]
    }
}

/// Наборов сжатий, которые различает кэш ([`directives::accepted`]).
const VARIANTS: u8 = 16;

/// Место записи в таблицах кэша, с запасом на рост `slots` вдвое.
const ENTRY: usize = 2 * size_of::<Entry<usize>>() + 64;

#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Бюджет, кадров по 4 КиБ.
    pub frames: usize,
    /// Наибольшая запись, кадров.
    pub max_object_frames: usize,
    /// Сколько адрес с некэшируемым ответом идёт мимо кэша, мкс.
    pub pass_us: u64,
    /// Сколько программ делят бюджет.
    pub owners: usize,
}

struct Entry<V> {
    key: Key,
    /// Хеш канонического пути ([`canonical`]) и совпадает ли с ним путь клиента:
    /// инвалидация не разбирает каждый путь заново.
    canonical: u64,
    plain: bool,
    frames: usize,
    aged: Aged,
    fresh_until_us: u64,
    stale_until_us: u64,
    /// До какого времени ответ годится вместо ошибки.
    error_until_us: u64,
    strict: bool,
    referenced: bool,
    value: V,
}

/// Откуда считать возраст ответа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aged {
    /// Когда получен заголовок ответа.
    received_us: u64,
    /// Возраст при получении ([`Freshness::age_s`]).
    age_s: u32,
}

impl Aged {
    /// Возраст, секунды. Считается сразу от получения: сумма округлённых
    /// частей отставала бы.
    pub fn at(&self, now_us: u64) -> u32 {
        u32::try_from(now_us.saturating_sub(self.received_us) / 1_000_000)
            .unwrap_or(u32::MAX)
            .saturating_add(self.age_s)
    }
}

/// До чего годится ответ [`Cache::fallback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Term {
    pub until_us: u64,
    /// Эпоха инвалидаций, при которой он найден.
    pub epoch: u64,
    pub aged: Aged,
}

/// Начатый запрос к приложению.
struct Filling {
    hash: u64,
    address: u64,
    id: u64,
    epoch: u64,
    owner: u16,
}

/// Право записать ответ по адресу: у ведущего промаха или у обновления
/// устаревшего ответа. Отдаётся обратно в [`Cache::finish`] — тогда
/// ждущие ([`Lookup::Wait`]) смотрят в кэш снова.
#[derive(Debug, PartialEq, Eq)]
pub struct Fill {
    hash: u64,
    address: u64,
    id: u64,
    epoch: u64,
    owner: u16,
}

impl Fill {
    pub fn hash(&self) -> u64 {
        self.hash
    }
}

/// Итог поиска.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup<V> {
    /// Свежий ответ.
    Hit { value: V, age_s: u32 },
    /// Устаревший в окне `stale-while-revalidate`; `refresh` — право
    /// обновить (если обновление по адресу ещё не идёт).
    Stale {
        value: V,
        age_s: u32,
        refresh: Option<Fill>,
    },
    /// Промах, этот запрос — ведущий: идёт к приложению и сохраняет ответ.
    Miss(Fill),
    /// Промах, к приложению уже идёт ведущий: ждать его.
    Wait,
    /// Адрес недавно отдал некэшируемый ответ: к приложению без ожидания.
    Pass,
}

/// Итог записи.
#[derive(Debug, PartialEq, Eq)]
pub enum Insert<V> {
    /// Сохранён; `evicted` — вытесненные значения (освободить память).
    Stored { evicted: Vec<V> },
    /// Не допущен TinyLFU: жертвы встречаются чаще.
    Rejected { value: V, evicted: Vec<V> },
    /// Больше предела записи или всего бюджета.
    TooLarge(V),
    /// Была инвалидация после начала запроса к приложению, сроки ответа вышли,
    /// пока он передавался, или по адресу уже есть ответ новее.
    Outdated(V),
}

/// Путь для сверки инвалидации: `%XX` раскрыты, `#…` отброшен, повторные
/// `/` и сегменты `.` убраны, `..` отменяет сегмент перед собой; запрос после `?` — как есть.
pub fn canonical(target: &[u8]) -> Vec<u8> {
    let target = target.split(|&b| b == b'#').next().unwrap_or(&[]);
    let (path, query) = match target.iter().position(|&b| b == b'?') {
        Some(i) => target.split_at(i),
        None => (target, &[][..]),
    };
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut decoded = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        match (
            path[i],
            path.get(i + 1).copied().and_then(hex),
            path.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                decoded.push(h << 4 | l);
                i += 3;
            }
            (b, ..) => {
                decoded.push(b);
                i += 1;
            }
        }
    }
    let trailing = [&b"/"[..], b"/.", b"/.."].iter().any(|end| decoded.ends_with(end));
    let mut out = Vec::with_capacity(target.len());
    for seg in decoded.split(|&b| b == b'/') {
        if seg == b".." {
            out.truncate(out.iter().rposition(|&b| b == b'/').unwrap_or(0));
        } else if !matches!(seg, b"" | b".") {
            out.push(b'/');
            out.extend_from_slice(seg);
        }
    }
    if trailing || out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(query);
    out
}

/// Совпадение хешей у разных путей безопасно: лишняя запись запросится заново.
fn path_hash(canonical: &[u8]) -> u64 {
    let step = |h: u64, &b: &u8| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
    canonical.iter().fold(0xCBF2_9CE4_8422_2325, step)
}

/// Работа одной программы на инвалидации за секунду, примерно по 10 нс:
/// выполняет её поток, который обслуживает всех. Сверх неё сбрасываются сразу
/// все ответы программы: это дёшево, и устаревшего никто не получит.
pub const PURGE_WORK: usize = 4_000_000;
/// Сверка записи с префиксом: путь лежит отдельно от записи.
const PREFIX_WORK: usize = 8;

/// Что инвалидировать.
#[derive(Debug, Clone, Copy)]
pub enum Purge<'a> {
    /// Ровно этот путь (с запросом), на любом `Host`.
    Path(&'a [u8]),
    /// Пути с этим началом.
    Prefix(&'a [u8]),
    All,
}

pub struct Cache<V> {
    cfg: Config,
    slots: Vec<Option<Entry<V>>>,
    free: Vec<usize>,
    index: BTreeMap<u64, usize>,
    hand: usize,
    used: usize,
    sketch: Sketch,
    fills: Vec<Filling>,
    next_fill: u64,
    /// Адреса мимо кэша: до какого времени.
    pass: Marks<u64>,
    /// Адреса, чей ответ зависит от `Accept-Encoding`.
    varies: Marks<()>,
    /// Занято кадров и эпоха инвалидаций по владельцам.
    owners: BTreeMap<u16, Owner>,
}

/// Пометки адресов, у каждой программы — свои: свои она и вытесняет, иначе
/// тысячи её адресов стёрли бы пометки остальных.
struct Marks<T>(BTreeMap<u16, BTreeMap<u64, T>>);

impl<T> Marks<T> {
    fn get(&self, key: &Key) -> Option<&T> {
        self.0.get(&key.owner)?.get(&key.hash)
    }

    /// Пометок у программы — не больше `limit`; при полном наборе уходят те,
    /// что выберет `old`, а нет таких — любая.
    fn set(&mut self, owner: u16, hash: u64, mark: T, limit: usize, old: impl Fn(&T) -> bool) {
        let own = self.0.entry(owner).or_default();
        if own.len() >= limit && !own.contains_key(&hash) {
            own.retain(|_, m| !old(m));
            while own.len() >= limit {
                own.pop_first();
            }
        }
        own.insert(hash, mark);
    }

    fn remove(&mut self, owner: u16, hash: u64) {
        if let Some(own) = self.0.get_mut(&owner) {
            own.remove(&hash);
        }
    }
}

#[derive(Default)]
struct Owner {
    used: usize,
    entries: usize,
    epoch: u64,
    /// Секунда и работа на инвалидации в ней ([`PURGE_WORK`]).
    second: u64,
    work: usize,
}

impl<V: Clone> Cache<V> {
    pub fn new(cfg: Config) -> Self {
        let cfg = Config {
            max_object_frames: cfg.max_object_frames.clamp(1, cfg.frames.max(1)),
            owners: cfg.owners.max(1),
            ..cfg
        };
        Self {
            cfg,
            slots: Vec::new(),
            free: Vec::new(),
            index: BTreeMap::new(),
            hand: 0,
            used: 0,
            sketch: Sketch::new(cfg.frames),
            fills: Vec::new(),
            next_fill: 0,
            pass: Marks(BTreeMap::new()),
            varies: Marks(BTreeMap::new()),
            owners: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    /// Записей в кэше.
    pub fn entries(&self) -> usize {
        self.index.len()
    }

    /// Занято кадров.
    pub fn frames(&self) -> usize {
        self.used
    }

    /// Записей и кадров у программы `owner`.
    pub fn owned(&self, owner: u16) -> (usize, usize) {
        self.owners
            .get(&owner)
            .map_or((0, 0), |o| (o.entries, o.used))
    }

    fn used_by(&self, owner: u16) -> usize {
        self.owned(owner).1
    }

    /// Бюджет делят `owners` программ: подмена выпуска меняет их число.
    pub fn set_owners(&mut self, owners: usize) {
        self.cfg.owners = owners.max(1);
    }

    /// Доля бюджета, которую чужие записи у программы не отнимают.
    pub fn share(&self) -> usize {
        self.cfg.frames / self.cfg.owners
    }

    /// Пометок ([`Marks`]) у одной программы — не больше этого.
    fn marks(&self) -> usize {
        self.share().max(64)
    }

    fn epoch(&self, owner: u16) -> u64 {
        self.owners.get(&owner).map_or(0, |o| o.epoch)
    }

    /// Запрос к приложению по этому адресу, чей ответ ещё можно сохранить:
    /// начатого до инвалидации ждать незачем.
    fn leader(&self, key: &Key) -> Option<&Filling> {
        let mut own = self.fills.iter().filter(|f| f.hash == key.hash);
        own.find(|f| f.epoch == self.epoch(f.owner))
    }

    /// Идёт ли запрос к приложению по этому адресу.
    pub fn filling(&self, key: &Key) -> bool {
        self.leader(key).is_some()
    }

    /// Обновляется ли ответ с ключом `key`; общий — и тем запросом, чей ответ
    /// оказался вариантом.
    fn refreshing(&self, key: &Key) -> bool {
        let of_address = |f: &Filling| f.address == key.hash && f.epoch == self.epoch(f.owner);
        self.filling(key) || self.fills.iter().any(of_address)
    }

    /// Номер запроса, которого ждать по этому адресу; `None` — ждать нечего:
    /// он кончился или его ответ другим не достанется.
    pub fn awaited(&self, key: &Key) -> Option<u64> {
        if self.pass.get(key).is_some() {
            return None;
        }
        self.leader(key).map(|f| f.id)
    }

    /// Была инвалидация после начала запроса: его ответ не сохранить.
    pub fn outdated(&self, fill: &Fill) -> bool {
        fill.epoch != self.epoch(fill.owner)
    }

    fn fill(&mut self, key: &Key) -> Fill {
        self.next_fill += 1;
        let (id, epoch) = (self.next_fill, self.epoch(key.owner));
        self.fills.push(Filling {
            hash: key.hash,
            address: key.address,
            id,
            epoch,
            owner: key.owner,
        });
        Fill {
            hash: key.hash,
            address: key.address,
            id,
            epoch,
            owner: key.owner,
        }
    }

    fn find(&self, key: &Key) -> Option<usize> {
        let &i = self.index.get(&key.hash)?;
        self.slots[i].as_ref().filter(|e| e.key == *key).map(|_| i)
    }

    /// Запись с хешем `hash`, если она о том же адресе, что `key`.
    fn of_address(&self, key: &Key, hash: u64) -> Option<usize> {
        let &i = self.index.get(&hash)?;
        let same = |e: &&Entry<V>| e.key.owner == key.owner && e.key.bytes == key.bytes;
        self.slots[i].as_ref().filter(same).map(|_| i)
    }

    fn remove(&mut self, i: usize) -> V {
        let e = self.slots[i].take().expect("live slot");
        self.index.remove(&e.key.hash);
        self.used -= e.frames;
        if let Some(o) = self.owners.get_mut(&e.key.owner) {
            o.used -= e.frames;
            o.entries -= 1;
        }
        self.free.push(i);
        e.value
    }

    /// Ищет ответ по ключу и отмечает обращение (частота для допуска).
    pub fn lookup(&mut self, key: &Key, now_us: u64) -> Lookup<V> {
        self.sketch.increment(key.hash);
        let pass = self.pass.get(key).copied();
        let passing = pass.is_some_and(|until| now_us < until);
        if let Some(i) = self.find(key) {
            let e = self.slots[i].as_mut().expect("live slot");
            let age_s = e.aged.at(now_us);
            if now_us < e.fresh_until_us {
                e.referenced = true;
                return Lookup::Hit {
                    value: e.value.clone(),
                    age_s,
                };
            }
            if now_us < e.stale_until_us {
                e.referenced = true;
                let value = e.value.clone();
                // Прошлое обновление принесло ответ, который не хранится:
                // до срока пометки новых не начинать.
                let refresh = if passing || self.refreshing(key) {
                    None
                } else {
                    Some(self.fill(key))
                };
                return Lookup::Stale {
                    value,
                    age_s,
                    refresh,
                };
            }
        }
        // Адрес с некэшируемым ответом не ждёт ведущего. Пометка снимается
        // только сохранением ответа: после её срока один запрос идёт к
        // приложению ведущим (проверка, не стал ли ответ кэшируемым), а
        // одновременные с ним — мимо кэша.
        if self.filling(key) {
            return if pass.is_some() {
                Lookup::Pass
            } else {
                Lookup::Wait
            };
        }
        if passing {
            return Lookup::Pass;
        }
        Lookup::Miss(self.fill(key))
    }

    /// Ключ, по которому искать и хранить ответ клиенту с набором сжатий
    /// `accepted`: сам `address` или его вариант. Общий ответ, который ещё
    /// можно отдать, — последний полный ([`Cache::insert`] убрал бы его вместе
    /// с сохранением варианта), и пометка его не прячет. Пометку могли вытеснить
    /// другие адреса: сохранённый вариант и начатый за ним запрос находятся и
    /// без неё.
    pub fn variant(&self, address: &Key, accepted: u8, now_us: u64) -> Key {
        let general = self.find(address).and_then(|i| self.slots[i].as_ref());
        let served = general.is_some_and(|e| now_us < e.stale_until_us);
        let hash = address.variant_hash(accepted);
        let filled = |f: &Filling| f.hash == hash && f.epoch == self.epoch(f.owner);
        let known = || {
            self.varies.get(address).is_some()
                || self.of_address(address, hash).is_some()
                || self.fills.iter().any(filled)
        };
        if !served && known() {
            address.with_encodings(accepted)
        } else {
            address.clone()
        }
    }

    /// Ответ по `address` зависит от `Accept-Encoding`: право `fill`
    /// переходит к варианту для набора `accepted`, его ключ — в ответе.
    /// Ждущих по `address` надо разбудить: их вариант может быть другим.
    pub fn split(&mut self, fill: &mut Fill, address: &Key, accepted: u8) -> Key {
        let limit = self.marks();
        self.varies.set(address.owner, address.hash, (), limit, |()| false);
        let key = address.with_encodings(accepted);
        for f in self.fills.iter_mut().filter(|f| f.id == fill.id) {
            f.hash = key.hash;
        }
        fill.hash = key.hash;
        key
    }

    /// Ответ, который можно отдать вместо ошибки приложения
    /// (`stale-if-error`), и его возраст.
    pub fn fallback(&self, key: &Key, now_us: u64) -> Option<(V, u32)> {
        let e = self.spare(key, now_us)?;
        Some((e.value.clone(), e.aged.at(now_us)))
    }

    /// Запись по ключу или, пока варианта нет, прежний общий ответ: он не сжат
    /// и годится всем.
    fn spare(&self, key: &Key, now_us: u64) -> Option<&Entry<V>> {
        let of = |hash: u64| self.slots[self.of_address(key, hash)?].as_ref();
        let mut found = [key.hash, key.address].into_iter().filter_map(of);
        found.find(|e| now_us < e.error_until_us)
    }

    /// До какого времени годится ответ [`Cache::fallback`] и при какой эпохе
    /// инвалидаций: к ошибке приложения пройти могло и то и другое.
    pub fn fallback_term(&self, key: &Key, now_us: u64) -> Option<Term> {
        let e = self.spare(key, now_us)?;
        Some(Term {
            until_us: e.error_until_us,
            epoch: self.epoch(key.owner),
            aged: e.aged,
        })
    }

    /// Эпоха инвалидаций программы, которой принадлежит адрес.
    pub fn epoch_of(&self, key: &Key) -> u64 {
        self.epoch(key.owner)
    }

    /// Ответ, который ещё можно отдать, — без права записи и без отметки об
    /// обращении: `HEAD` по адресу `GET`. `true` — устаревший.
    pub fn peek(&self, key: &Key, now_us: u64) -> Option<(V, u32, bool)> {
        let e = self.slots[self.find(key)?].as_ref()?;
        (now_us < e.stale_until_us)
            .then(|| (e.value.clone(), e.aged.at(now_us), now_us >= e.fresh_until_us))
    }

    /// Возвращает право записи: ждущие по адресу смотрят в кэш снова.
    pub fn finish(&mut self, fill: Fill) {
        self.fills.retain(|f| f.id != fill.id);
    }

    /// Ответ по адресу хранить нельзя: на `pass_us` — мимо кэша. Ответ на
    /// запрос до инвалидации о нынешнем состоянии не говорит.
    pub fn pass(&mut self, fill: &Fill, now_us: u64) {
        if self.outdated(fill) {
            return;
        }
        let (limit, until) = (self.marks(), now_us + self.cfg.pass_us);
        // И у общего ответа, который этот запрос обновлял.
        let general = (fill.address != fill.hash && self.index.contains_key(&fill.address))
            .then_some(fill.address);
        for hash in [Some(fill.hash), general].into_iter().flatten() {
            self.pass.set(fill.owner, hash, until, limit, |&until| until <= now_us);
        }
    }

    /// Сохраняет ответ, полученный по праву `fill`. Значение, которое не
    /// сохранено, возвращается (освободить память). Не допущенный ответ
    /// ([`Insert::Rejected`]) прежний по тому же адресу не трогает: тот ещё
    /// может отдаваться в своём окне `stale-while-revalidate`.
    pub fn insert(
        &mut self,
        fill: &Fill,
        key: &Key,
        value: V,
        frames: usize,
        fresh: Freshness,
        now_us: u64,
    ) -> Insert<V> {
        self.insert_received(fill, key, value, frames, fresh, now_us, now_us)
    }

    /// [`Cache::insert`] для ответа, заголовок которого пришёл в `received_us`:
    /// сроки и возраст идут оттуда, сколько бы ни передавалось тело. Все сроки
    /// уже вышли — не сохраняется.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_received(
        &mut self,
        fill: &Fill,
        key: &Key,
        value: V,
        frames: usize,
        fresh: Freshness,
        received_us: u64,
        now_us: u64,
    ) -> Insert<V> {
        let frames = frames.max(1);
        if frames > self.cfg.max_object_frames {
            return Insert::TooLarge(value);
        }
        if fill.epoch != self.epoch(key.owner) || fill.hash != key.hash {
            return Insert::Outdated(value);
        }
        let fresh_until_us = received_us + u64::from(fresh.ttl_s) * 1_000_000;
        let stale_until_us = fresh_until_us + u64::from(fresh.swr_s) * 1_000_000;
        let error_until_us =
            stale_until_us.max(fresh_until_us + u64::from(fresh.sie_s) * 1_000_000);
        if error_until_us <= now_us {
            return Insert::Outdated(value);
        }
        let mut evicted = Vec::new();
        // Прежний ответ по адресу (или чужой с тем же хешем) заменяется:
        // его место — новому, но освобождается оно после допуска.
        // Ответы того же адреса в другом виде — старая версия, и её место тоже
        // свободно: иначе с потерей пометки о сжатиях она вернулась бы.
        let place = key.place(fresh.varies);
        let mut old = self.replaced(&place);
        // Тело этого ответа шло дольше, чем у запроса, начатого позже: прежняя
        // версия новую не заменяет.
        let same = self.of_address(&place, place.hash);
        let newer = |&i: &usize| {
            self.slots[i].as_ref().is_some_and(|e| e.aged.received_us > received_us)
        };
        if old.iter().chain(&same).any(newer) {
            return Insert::Outdated(value);
        }
        old.extend(self.index.get(&place.hash));
        let Some(victims) = self.victims(key, frames, &old, now_us) else {
            return Insert::Rejected { value, evicted };
        };
        // Копия на случай ошибки (`directives::spare`): адрес остаётся «мимо
        // кэша», одновременные запросы друг друга не ждут.
        if fresh.ttl_s > 0 {
            self.pass.remove(key.owner, key.hash);
            self.pass.remove(key.owner, key.address);
        }
        for i in old.into_iter().chain(victims) {
            evicted.push(self.remove(i));
        }
        if place.encodings.is_none() {
            self.varies.remove(place.owner, place.hash);
        }
        let path = canonical(key.path());
        let hash = place.hash;
        let entry = Entry {
            key: place,
            canonical: path_hash(&path),
            plain: path == key.path(),
            frames,
            aged: Aged {
                received_us,
                age_s: fresh.age_s,
            },
            fresh_until_us,
            stale_until_us,
            error_until_us,
            strict: fresh.strict,
            referenced: false,
            value,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.slots[i] = Some(entry);
                i
            }
            None => {
                self.slots.push(Some(entry));
                self.slots.len() - 1
            }
        };
        self.index.insert(hash, i);
        self.used += frames;
        let o = self.owners.entry(key.owner).or_default();
        o.used += frames;
        o.entries += 1;
        Insert::Stored { evicted }
    }

    /// Ответы, которые отменяет новый по ключу `key`: вариант — общий, общий —
    /// все варианты.
    fn replaced(&self, key: &Key) -> Vec<usize> {
        let others = if key.encodings.is_some() {
            vec![key.address]
        } else {
            (0..VARIANTS).map(|set| key.variant_hash(set)).collect()
        };
        others.iter().filter_map(|&h| self.of_address(key, h)).collect()
    }

    /// Жертвы CLOCK, освобождающие место под `frames` кадров, если новая
    /// запись встречается чаще каждой из них (истёкшие — без сравнения).
    /// `old` — записи, которые новая заменит: их место уже считается
    /// свободным, в список они не входят.
    ///
    /// Чужая программа теряет записи, только пока занимает больше своей доли
    /// ([`Cache::share`]). Программе, которая до своей доли ещё не дошла,
    /// такие записи уступают без сравнения частот: иначе сосед с частыми
    /// адресами не пускал бы её в кэш вовсе.
    fn victims(
        &mut self,
        key: &Key,
        frames: usize,
        old: &[usize],
        now_us: u64,
    ) -> Option<Vec<usize>> {
        let candidate = self.sketch.frequency(key.hash);
        let share = self.share();
        let mut victims: Vec<usize> = Vec::new();
        let replaced = old.iter().filter_map(|&i| self.slots[i].as_ref());
        let mut freed: usize = replaced.map(|e| e.frames).sum();
        let entitled =
            self.used_by(key.owner) - freed.min(self.used_by(key.owner)) + frames <= share;
        // Сколько уже отнято у чужих программ.
        let mut taken: BTreeMap<u16, usize> = BTreeMap::new();
        let n = self.slots.len();
        // Два оборота: на первом снимаются биты обращения.
        for _ in 0..2 * n + 1 {
            if self.used - freed + frames <= self.cfg.frames {
                return Some(victims);
            }
            if n == 0 {
                break;
            }
            let i = self.hand;
            self.hand = (self.hand + 1) % n;
            if old.contains(&i) || victims.contains(&i) {
                continue;
            }
            let Some((owner, size, stale)) = self.slots[i]
                .as_ref()
                .map(|e| (e.key.owner, e.frames, e.stale_until_us <= now_us))
            else {
                continue;
            };
            let foreign = owner != key.owner;
            // Копия на случай ошибки ещё нужна: чужую бережёт доля.
            let spare = self.slots[i].as_ref().is_some_and(|e| now_us < e.error_until_us);
            let left = self.used_by(owner) - taken.get(&owner).copied().unwrap_or(0);
            if foreign && left <= share && spare {
                continue;
            }
            if stale {
                victims.push(i);
                freed += size;
                *taken.entry(owner).or_default() += size;
                continue;
            }
            let Some(e) = self.slots[i].as_mut() else {
                continue;
            };
            if e.referenced {
                e.referenced = false;
                continue;
            }
            if !(foreign && entitled) && self.sketch.frequency(e.key.hash) >= candidate {
                // Место в своей доле держит и сосед: очередь до него дойдёт.
                let over = |(&o, own): (&u16, &Owner)| {
                    o != key.owner && own.used - taken.get(&o).copied().unwrap_or(0) > share
                };
                if entitled && self.owners.iter().any(over) {
                    continue;
                }
                return None;
            }
            victims.push(i);
            freed += size;
            *taken.entry(owner).or_default() += size;
        }
        (self.used - freed + frames <= self.cfg.frames).then_some(victims)
    }

    /// Инвалидация; возвращает удалённые значения. `owner` — только ответы
    /// этой программы: её эпоха и её пометки «мимо кэша»; `None` — все.
    pub fn purge(&mut self, what: Purge<'_>, owner: Option<u16>, now_us: u64) -> Vec<V> {
        let (hit, _) = self.invalidate(what, owner, now_us);
        hit.into_iter().map(|i| self.remove(i)).collect()
    }

    /// Программы `owner` больше нет: её ответы и пометки уходят, а начатые
    /// запросы ничего не сохранят.
    pub fn retire(&mut self, owner: u16, now_us: u64) -> Vec<V> {
        self.varies.0.remove(&owner);
        self.purge(Purge::All, Some(owner), now_us)
    }

    /// Мягкая инвалидация: ответы остаются, но уже устарели — следующий
    /// запрос обновит ответ, и до `window_us` прежний отдаётся остальным. Дольше
    /// он не служит и вместо ошибки приложения, что бы ни разрешал его
    /// `stale-if-error`: владелец назвал его неверным. Чего отдавать устаревшим нельзя (`must-revalidate`) или и так не отдать —
    /// удаляется. Возвращает число ответов и удалённые значения.
    pub fn purge_soft(
        &mut self,
        what: Purge<'_>,
        owner: Option<u16>,
        now_us: u64,
        window_us: u64,
    ) -> (usize, Vec<V>) {
        let (hit, over) = self.invalidate(what, owner, now_us);
        let n = hit.len();
        let mut gone = Vec::new();
        for i in hit {
            let Some(e) = self.slots[i].as_mut() else {
                continue;
            };
            // Уже устаревшему окно не продлевается, только сокращается: иначе
            // повторный сброс держал бы старый ответ вечно.
            if over || e.strict || e.stale_until_us <= now_us {
                gone.push(self.remove(i));
            } else {
                let limit = now_us + window_us;
                e.stale_until_us = if now_us < e.fresh_until_us {
                    limit
                } else {
                    e.stale_until_us.min(limit)
                };
                e.fresh_until_us = e.fresh_until_us.min(now_us);
                e.error_until_us = e.error_until_us.min(limit).max(e.stale_until_us);
            }
        }
        (n, gone)
    }

    /// Сдвигает эпоху и находит записи под `what`. `true` — программа исчерпала
    /// [`PURGE_WORK`]: найдены все её записи, и их надо удалить.
    fn invalidate(
        &mut self,
        what: Purge<'_>,
        owner: Option<u16>,
        now_us: u64,
    ) -> (Vec<usize>, bool) {
        let mut left = usize::MAX;
        match owner {
            Some(o) => {
                let of_pass = self.pass.0.remove(&o).map_or(0, |own| own.len());
                let o = self.owners.entry(o).or_default();
                o.epoch += 1;
                let second = now_us / 1_000_000;
                if o.second != second {
                    (o.second, o.work) = (second, 0);
                }
                o.work = o.work.saturating_add(of_pass);
                left = PURGE_WORK.saturating_sub(o.work);
                let none = o.entries == 0;
                if none {
                    return (Vec::new(), false);
                }
            }
            None => {
                // И у тех, чьи первые ответы ещё в пути: записи о них нет, а
                // право записать уже выдано.
                let filling = self.fills.iter().map(|f| f.owner);
                for o in filling {
                    self.owners.entry(o).or_default();
                }
                self.owners.values_mut().for_each(|o| o.epoch += 1);
                self.pass.0.clear();
            }
        }
        // Сверка — по каноническому виду: ключ — путь клиента как есть, и
        // `//item/1`, `/./item/1`, `/%69tem/1` иначе пережили бы `purge
        // /item/1` (аудит 2026-12-16, M8). Лишнее совпадение безопасно —
        // запись просто запросится заново.
        let want = match what {
            Purge::Path(p) | Purge::Prefix(p) => canonical(p),
            Purge::All => Vec::new(),
        };
        let hash = path_hash(&want);
        let own = |e: &Entry<V>| owner.is_none_or(|o| e.key.owner == o);
        let mut hit = Vec::new();
        let mut work = 0usize;
        for (i, e) in self.slots.iter().enumerate() {
            work += 1;
            let Some(e) = e.as_ref().filter(|e| own(e)) else {
                continue;
            };
            let path = e.key.path();
            let found = match what {
                Purge::Path(_) => e.canonical == hash,
                Purge::Prefix(_) if e.plain => {
                    work += PREFIX_WORK;
                    path.starts_with(&want)
                }
                Purge::Prefix(_) => {
                    work += PREFIX_WORK + path.len();
                    canonical(path).starts_with(&want)
                }
                Purge::All => true,
            };
            if found {
                hit.push(i);
            }
            if work > left {
                break;
            }
        }
        if let Some(o) = owner.and_then(|o| self.owners.get_mut(&o)) {
            o.work = o.work.saturating_add(work);
        }
        let over = work > left;
        if over {
            let all = self.slots.iter().enumerate();
            let all = all.filter(|(_, e)| e.as_ref().is_some_and(own));
            hit = all.map(|(i, _)| i).collect();
        }
        (hit, over)
    }

    /// Удаляет записи, которые больше никому не отдать.
    pub fn sweep(&mut self, now_us: u64) -> Vec<V> {
        let old: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, e)| e.as_ref().is_some_and(|e| e.error_until_us <= now_us))
            .map(|(i, _)| i)
            .collect();
        old.into_iter().map(|i| self.remove(i)).collect()
    }

    /// Проверка внутренней согласованности (тесты).
    pub fn check(&self) -> Result<(), &'static str> {
        let live: usize = self.slots.iter().flatten().map(|e| e.frames).sum();
        if live != self.used {
            return Err("used frames mismatch");
        }
        if self.used > self.cfg.frames {
            return Err("over budget");
        }
        for (&owner, o) in &self.owners {
            let own = || self.slots.iter().flatten().filter(|e| e.key.owner == owner);
            if o.used != own().map(|e| e.frames).sum::<usize>() || o.entries != own().count() {
                return Err("owner account mismatch");
            }
        }
        if self.slots.iter().flatten().count() != self.index.len() {
            return Err("index size mismatch");
        }
        for (&h, &i) in &self.index {
            if self.slots[i].as_ref().is_none_or(|e| e.key.hash != h) {
                return Err("index points to a wrong slot");
            }
        }
        Ok(())
    }
}
