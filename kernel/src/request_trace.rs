//! Идентификаторы запросов входной точки, ограниченный журнал результатов и
//! самописец: последние запросы с временем по фазам (`trace` в консоли). Он
//! пишет всегда и только в память.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::IpAddr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wsos_gateway::digest;
use wsos_http1::{Method, TraceContext};

const SLOW_US: u64 = 250_000;
const LOG_LIMITS: [u8; 2] = [8, 8];
static PREFIX: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(1);
static BUDGET: IrqMutex<Budget> = IrqMutex::new(
    "request trace budget",
    Budget {
        second: 0,
        used: [0; 2],
    },
);

struct Budget {
    second: u64,
    used: [u8; 2],
}

fn request_id(prefix: u64, seq: u64) -> [u8; 16] {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&prefix.to_be_bytes());
    id[8..].copy_from_slice(&seq.to_be_bytes());
    id
}

pub fn init() {
    for (ring, size) in RECENT.lock().iter_mut().zip(RINGS) {
        let _ = ring.records.try_reserve_exact(size);
    }
    let mut seed = [0; 8];
    if crate::rng::fill(&mut seed).is_ok() {
        PREFIX.store(u64::from_be_bytes(seed).max(1), Ordering::Relaxed);
    } else {
        log!(
            "trace",
            "WARNING: request identifiers unavailable without RNG"
        );
    }
}

const PHASES: usize = digest::MARKS;
const PHASE_NAMES: [&str; PHASES] = ["route", "cache", "cache", "queue", "connect", "send", "app"];
/// Начало пути запроса, которое хранится (без параметров: в них бывают
/// секреты).
const PATH: usize = 64;
// Шлюз передаёт на байт больше, чем хранит журнал запросов.
const _: () = assert!(wsos_gateway::ring3::MAX_TARGET == wsos_logrec::access::MAX_PATH + 1);
/// Записей в кольцах: последние, медленные, ошибки. Отдельные кольца — чтобы
/// поток обычных запросов не вытеснял редкие сбои.
const RINGS: [usize; 3] = [2048, 512, 512];
/// Сколько запросов показывать без числа и не больше скольких.
const SHOWN: usize = 20;
const SHOWN_MAX: usize = 500;

/// Законченный запрос. Время фазы — мкс от начала, 0 — не было.
#[derive(Clone, Copy)]
struct Record {
    seq: u64,
    /// Который по счёту в кольце последних.
    nth: u64,
    start_us: u64,
    total_us: u32,
    marks: [u32; PHASES],
    client: Option<IpAddr>,
    status: u16,
    port: u16,
    /// Метка сервера манифеста и порт программы (`Report`), 0 — нет.
    server: u32,
    target: u16,
    method: Method,
    h2: bool,
    background: bool,
    completed: bool,
    /// Клиент и программа видели идентификатор (`trace_sample`).
    named: bool,
    path: [u8; PATH],
    path_len: u8,
    path_cut: bool,
}

struct Ring {
    records: Vec<Record>,
    next: usize,
    /// Записано с загрузки.
    pushed: u64,
}

static RECENT: IrqMutex<[Ring; 3]> = IrqMutex::new(
    "request trace rings",
    [const {
        Ring {
            records: Vec::new(),
            next: 0,
            pushed: 0,
        }
    }; 3],
);

impl Ring {
    /// Память выделена в [`init`]; не хватило — кольцо пустое.
    fn push(&mut self, record: Record) {
        self.pushed += 1;
        if self.records.len() < self.records.capacity() {
            self.records.push(record);
        } else if let Some(old) = self.records.get_mut(self.next) {
            *old = record;
            self.next = (self.next + 1) % self.records.len();
        }
    }

    /// Последние `n`, старые — первыми.
    fn last(&self, n: usize) -> Vec<Record> {
        let len = self.records.len();
        let n = n.min(len);
        (len - n..len)
            .map(|i| self.records[(self.next + i) % len])
            .collect()
    }

    /// Номер самой старой записи, которая ещё в кольце.
    fn oldest(&self) -> u64 {
        self.pushed - self.records.len() as u64
    }

    /// Запись по номеру: не старше [`Self::oldest`] и меньше `pushed`.
    fn nth(&self, n: u64) -> Option<&Record> {
        let i = usize::try_from(n.checked_sub(self.oldest())?).ok()?;
        (i < self.records.len()).then(|| &self.records[(self.next + i) % self.records.len()])
    }
}

/// Запрос, который сейчас ведёт экземпляр программы: подозреваемый, если
/// она сделает запрещённое (`breach.rs`).
#[derive(Clone, Copy)]
pub struct Working {
    instance: u16,
    pub seq: u64,
    pub client: IpAddr,
    method: Method,
    path: [u8; PATH],
    path_len: u8,
    path_cut: bool,
}

impl Working {
    /// `GET /путь from адрес`: путь — от посетителя, экранирован.
    pub fn describe(&self, out: &mut String) {
        let method = alloc::format!("{:?}", self.method).to_ascii_uppercase();
        let _ = write!(out, "{method} ");
        for &b in &self.path[..self.path_len as usize] {
            let _ = write!(out, "{}", core::ascii::escape_default(b));
        }
        if self.path_cut {
            out.push_str("...");
        }
        let _ = write!(out, " from {}", self.client);
    }
}

/// Запросов в работе помнится не больше; место — по номеру в запросе.
const WORKING: usize = 4096;
struct InWork {
    slots: Vec<Option<Working>>,
    free: Vec<u32>,
}
static IN_WORK: IrqMutex<InWork> = IrqMutex::new(
    "requests in work",
    InWork {
        slots: Vec::new(),
        free: Vec::new(),
    },
);
/// Места нет.
const NO_SLOT: u32 = u32::MAX;

/// Запросы в работе у экземпляра на порту `instance`.
pub fn working(instance: u16) -> Vec<Working> {
    if instance == 0 {
        return Vec::new();
    }
    let all = IN_WORK.lock();
    all.slots.iter().flatten().filter(|w| w.instance == instance).copied().collect()
}

impl Drop for RequestTrace {
    fn drop(&mut self) {
        let slot = *self.slot.get_mut();
        if slot != NO_SLOT {
            let mut all = IN_WORK.lock();
            all.slots[slot as usize] = None;
            all.free.push(slot);
        }
    }
}

pub struct RequestTrace {
    /// Место в [`IN_WORK`].
    slot: AtomicU32,
    pub(crate) id: [u8; 16],
    context: Option<TraceContext>,
    seq: u64,
    method: Method,
    port: u16,
    via_h2: bool,
    pub(crate) sampled: bool,
    start: u64,
    background: bool,
    pub tls_connection: Option<u64>,
    marks: [AtomicU32; PHASES],
    client: Option<IpAddr>,
    path: [u8; PATH],
    path_len: u8,
    path_cut: bool,
    /// Путь длиннее [`PATH`] — журналу запросов, если он ведётся.
    long: Vec<u8>,
}

impl RequestTrace {
    /// `sample` — `trace_sample` манифеста: без него у запроса нет
    /// идентификатора и строки в логе, только запись в кольце (`trace` в
    /// консоли).
    pub fn new(
        sample: Option<u16>,
        method: Method,
        port: u16,
        via_h2: bool,
        background: bool,
    ) -> Self {
        let prefix = PREFIX.load(Ordering::Relaxed);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed).max(1);
        let id = request_id(prefix, seq);
        let sampled = sample.is_some_and(|sample| {
            (seq.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ prefix) % 1000 < u64::from(sample)
        });
        let context = (sample.is_some() && prefix != 0)
            .then(|| TraceContext::new(id, seq.to_be_bytes(), sampled));
        Self {
            slot: AtomicU32::new(NO_SLOT),
            id,
            context,
            seq,
            method,
            port,
            via_h2,
            sampled,
            start: crate::time::uptime_us(),
            background,
            tls_connection: None,
            marks: Default::default(),
            client: None,
            path: [0; PATH],
            path_len: 0,
            path_cut: false,
            long: Vec::new(),
        }
    }

    pub fn context(&self) -> Option<&TraceContext> {
        self.context.as_ref()
    }

    pub fn request(&mut self, client: IpAddr, target: &[u8]) {
        self.client = Some(client);
        let path = target.split(|&b| b == b'?').next().unwrap_or(b"");
        let n = path.len().min(PATH);
        self.path[..n].copy_from_slice(&path[..n]);
        self.path_len = n as u8;
        self.path_cut = path.len() > n;
        // На байт больше предела: запись узнает, что путь обрезан.
        let whole = path.len().min(wsos_logrec::access::MAX_PATH + 1);
        if self.path_cut && crate::accesslog::on() && self.long.try_reserve_exact(whole).is_ok() {
            self.long.extend_from_slice(&path[..whole]);
        }
    }

    /// Запрос отдан экземпляру на порту `port`.
    pub fn instance(&self, port: u16) {
        let Some(client) = self.client else { return };
        let entry = Working {
            instance: port,
            seq: self.seq,
            client,
            method: self.method,
            path: self.path,
            path_len: self.path_len,
            path_cut: self.path_cut,
        };
        let mut all = IN_WORK.lock();
        let mut slot = self.slot.load(Ordering::Relaxed);
        if slot == NO_SLOT {
            slot = match all.free.pop() {
                Some(free) => free,
                None if all.slots.len() < WORKING => {
                    all.slots.push(None);
                    all.slots.len() as u32 - 1
                }
                None => return,
            };
            self.slot.store(slot, Ordering::Relaxed);
        }
        all.slots[slot as usize] = Some(entry);
    }

    pub fn client(&self) -> Option<IpAddr> {
        self.client
    }

    /// Фазы, которые прошёл процесс HTTP: мкс от начала, 0 — не было.
    pub fn marks(&self, at: &[u32; PHASES]) {
        for (mark, &at) in self.marks.iter().zip(at) {
            if at != 0 {
                mark.store(at, Ordering::Relaxed);
            }
        }
    }

    pub fn mark(&self, phase: wsos_gateway::Phase) {
        let at = crate::time::uptime_us().saturating_sub(self.start);
        let at = u32::try_from(at).unwrap_or(u32::MAX).max(1);
        self.marks[phase as usize].store(at, Ordering::Relaxed);
    }

    /// `server` и `target` — из `Report`: что из них есть в манифесте, решает
    /// тот, кто показывает.
    pub fn finish(self, status: Option<u16>, completed: bool, server: u32, target: u16) {
        let now = crate::time::uptime_us();
        let elapsed = now.saturating_sub(self.start);
        let mut record = Record {
            seq: self.seq,
            nth: 0,
            start_us: self.start,
            total_us: u32::try_from(elapsed).unwrap_or(u32::MAX),
            marks: self.marks.each_ref().map(|m| m.load(Ordering::Relaxed)),
            client: self.client,
            status: status.unwrap_or(0),
            port: self.port,
            server,
            target,
            method: self.method,
            h2: self.via_h2,
            background: self.background,
            completed,
            named: self.context.is_some(),
            path: self.path,
            path_len: self.path_len,
            path_cut: self.path_cut,
        };
        {
            let mut rings = RECENT.lock();
            record.nth = rings[0].pushed;
            rings[0].push(record);
            // Отказы по вине клиента (4xx, в том числе 429) — только среди
            // последних: сканер вытеснил бы сбои программ.
            if record.failed() {
                rings[2].push(record);
            } else if elapsed >= SLOW_US {
                rings[1].push(record);
            }
        }
        if crate::accesslog::on() {
            let long = !self.long.is_empty();
            crate::accesslog::put(&wsos_logrec::access::Entry {
                unix_us: crate::clock::now_unix_us(),
                total_us: record.total_us,
                server,
                target,
                port: self.port,
                status: record.status,
                client: self.client,
                method: self.method.name(),
                path: if long { &self.long } else { &self.path[..self.path_len as usize] },
                cut: self.path_cut && !long,
                h2: self.via_h2,
                hit: record.marks[wsos_gateway::Phase::Hit as usize] != 0,
                refresh: self.background,
                completed,
            });
        }
        if status == Some(404)
            && let Some(client) = self.client
        {
            let reached = record.marks[wsos_gateway::Phase::Admitted as usize] != 0;
            crate::scans::not_found(client, &self.path[..self.path_len as usize], reached);
        }
        let Some(context) = &self.context else { return };
        let error = !completed || status.is_some_and(|code| code >= 400);
        if !error && !self.sampled && elapsed < SLOW_US {
            return;
        }
        let mut budget = BUDGET.lock();
        let second = now / 1_000_000;
        if second != budget.second {
            budget.second = second;
            budget.used = [0; 2];
        }
        let class = usize::from(error);
        if budget.used[class] >= LOG_LIMITS[class] {
            crate::metrics::GW_TRACE_SUPPRESSED.inc();
            return;
        }
        budget.used[class] += 1;
        drop(budget);
        // Поля после ID: метод, порт, флаги (h2, ответ завершён, фон),
        // HTTP-статус (0 без ответа) и длительность в микросекундах.
        let flags =
            u8::from(self.via_h2) | (u8::from(completed) << 1) | (u8::from(self.background) << 2);
        let connection = self.tls_connection.unwrap_or(0);
        log!(
            "trace",
            "request {} {:?} {} {flags} {} {elapsed} {connection:016x}",
            context.id(),
            self.method,
            self.port,
            status.unwrap_or(0)
        );
    }
}

impl Record {
    fn failed(&self) -> bool {
        digest::failed(self.status, self.completed)
    }

    /// Строка: время, код, длительность, запрос, затем фазы от 0,1 мс.
    fn line(&self, out: &mut String) {
        // Время начала — по нынешним часам: сверка могла их поправить.
        let ago = crate::time::uptime_us().saturating_sub(self.start_us);
        let at = crate::clock::now_unix_us().saturating_sub(ago);
        let _ = write!(out, "{} ", crate::clock::format(at));
        let _ = match self.status {
            0 => write!(out, "---"),
            code => write!(out, "{code}"),
        };
        let ms = |us: u32| (us / 1000, us % 1000 / 100);
        let (whole, tenth) = ms(self.total_us);
        let method = alloc::format!("{:?}", self.method).to_ascii_uppercase();
        let _ = write!(out, " {whole:>6}.{tenth} ms  {method} :{}", self.port);
        for &b in &self.path[..self.path_len as usize] {
            let _ = write!(out, "{}", core::ascii::escape_default(b));
        }
        if self.path_cut {
            out.push_str("...");
        }
        if let Some(client) = self.client {
            let _ = write!(out, "  {client}");
        }
        for (on, name) in [
            (self.h2, "h2"),
            (self.marks[wsos_gateway::Phase::Hit as usize] != 0, "hit"),
            (self.background, "refresh"),
            (!self.completed && self.status == 0, "cut off"),
        ] {
            if on {
                let _ = write!(out, "  {name}");
            }
        }
        out.push(' ');
        let mut from = 0;
        let last = self.marks.iter().any(|&m| m != 0);
        let ends = PHASE_NAMES.iter().zip(self.marks);
        let rest = &digest::PHASES[digest::last_phase(&self.marks, self.failed())];
        for (name, end) in ends.chain(last.then_some((rest, self.total_us))) {
            if end == 0 {
                continue;
            }
            let (whole, tenth) = ms(end.saturating_sub(from));
            if whole != 0 || tenth != 0 {
                let _ = write!(out, " {name} {whole}.{tenth}");
            }
            from = end;
        }
        if self.named {
            let id = request_id(PREFIX.load(Ordering::Relaxed), self.seq);
            out.push_str("  id ");
            for b in id {
                let _ = write!(out, "{b:02x}");
            }
        }
        out.push('\n');
    }
}

/// `trace last|slow|errors [N]` в консоли; `None` — команда не та.
pub fn text(which: &str, n: Option<&str>) -> Option<String> {
    let ring = ["last", "slow", "errors"].iter().position(|&w| w == which)?;
    let n = match n {
        None => SHOWN,
        Some(n) => n.parse::<usize>().ok()?.min(SHOWN_MAX),
    };
    let records = RECENT.lock()[ring].last(n);
    let mut out = String::new();
    if records.is_empty() {
        out.push_str("no such requests since boot\n");
    }
    for record in &records {
        record.line(&mut out);
    }
    Some(out)
}

/// Записей, прочитанных под замком за раз: кольцо целиком держало бы
/// прерывания выключенными.
const BATCH: usize = 32;

/// Имена из манифестов, которые ядро ещё помнит; нынешний — первым. Домен —
/// из манифеста, а не из запроса: `Host` пишет клиент.
pub struct Known {
    servers: Vec<(u32, String)>,
    programs: Vec<(u16, &'static str)>,
}

impl Known {
    pub fn now() -> Known {
        let all = crate::apps::manifests();
        let programs = all.iter().flat_map(|m| &m.programs);
        Known {
            servers: all.iter().flat_map(|m| &m.servers).map(|s| (s.tag(), s.label())).collect(),
            programs: programs.filter_map(|p| Some((p.port?, p.process.name.as_str()))).collect(),
        }
    }

    pub fn domain(&self, tag: u32) -> &str {
        self.servers.iter().find(|s| s.0 == tag).map_or("", |s| &s.1)
    }

    pub fn program(&self, port: u16) -> &str {
        self.programs.iter().find(|p| p.0 == port).map_or("", |p| p.1)
    }
}

/// `trace watch`: что уже отдано в этом потоке.
pub struct Follow {
    /// Номер следующей записи каждого кольца.
    at: [u64; 3],
    since_us: Option<u64>,
    names: digest::Names,
}

impl Follow {
    pub fn new() -> Self {
        Follow {
            at: [0; 3],
            since_us: None,
            names: digest::Names::default(),
        }
    }

    /// Строка потока: свод запросов, законченных с прошлой строки; первая —
    /// обо всех, что ещё в памяти. Запросы, вытесненные из кольца последних,
    /// в свод не попадают, кроме медленных и сбоев: те лежат отдельно.
    pub async fn line(&mut self) -> String {
        let now = crate::time::uptime_us();
        let mut since = self.since_us;
        let first = since.is_none();
        let mut sum = digest::Digest::default();
        let known = Known::now();
        let mut counted = 0u64;
        // Номера, которых в кольце последних уже не застали.
        let mut missed: Vec<(u64, u64)> = Vec::new();
        let (start, end) = {
            let rings = RECENT.lock();
            let start = if first { rings[0].oldest() } else { self.at[0] };
            (start, rings[0].pushed)
        };
        self.at[0] = start;
        for ring in 0..RINGS.len() {
            loop {
                let mut batch = [None::<Record>; BATCH];
                {
                    let rings = RECENT.lock();
                    let from = &rings[ring];
                    let oldest = from.oldest();
                    if self.at[ring] < oldest {
                        if ring == 0 {
                            missed.push((self.at[0], oldest.min(end)));
                        }
                        self.at[ring] = oldest;
                    }
                    for slot in &mut batch {
                        // Законченные после `end` — следующей строке.
                        let Some(r) = from.nth(self.at[ring]).filter(|r| r.nth < end) else {
                            break;
                        };
                        *slot = Some(*r);
                        self.at[ring] += 1;
                    }
                }
                let mut read = 0;
                for r in batch.iter().flatten() {
                    read += 1;
                    if ring != 0 && !missed.iter().any(|&(a, b)| (a..b).contains(&r.nth)) {
                        continue;
                    }
                    if first {
                        let from = digest::since(start > 0, r.start_us, r.total_us.into());
                        since = Some(since.map_or(from, |s| s.min(from)));
                    }
                    counted += 1;
                    sum.add(
                        &mut self.names,
                        &digest::Finished {
                            method: r.method,
                            port: r.port,
                            domain: known.domain(r.server),
                            program: known.program(r.target),
                            status: r.status,
                            completed: r.completed,
                            total_us: r.total_us,
                            marks: r.marks,
                            path: &r.path[..usize::from(r.path_len)],
                            cut: r.path_cut,
                        },
                    );
                }
                if read < BATCH {
                    break;
                }
                crate::user::yield_now().await;
            }
        }
        self.since_us = Some(now);
        // Вытеснение могло увести дальше: пропавшее после `end` — в следующей.
        self.at[0] = end;
        let mut j = wsos_manifest::json::Json::answer();
        j.key("uptime_us").num(now);
        j.key("span_us").num(now.saturating_sub(since.unwrap_or(0)));
        j.key("requests").num(end.saturating_sub(start));
        j.key("counted").num(counted);
        j.key("paths").arr(|j| {
            for (key, g) in sum.top() {
                j.obj(|j| {
                    j.key("method").str(&key.method).key("port").num(key.port);
                    j.key("domain").str(&key.domain).key("program").str(&key.program);
                    j.key("path").str(&key.path);
                    j.key("requests").num(g.requests);
                    j.key("errors").num(g.errors);
                    j.key("refused").num(g.refused);
                    j.key("hits").num(g.hits);
                    j.key("total_us").num(g.total_us);
                    j.key("max_us").num(g.max_us);
                    j.key("phases_us").obj(|j| {
                        for (name, us) in digest::PHASES.iter().zip(g.phases_us) {
                            j.key(name).num(us);
                        }
                    });
                    j.key("latency_us").arr(|j| {
                        for (top, n) in g.latency() {
                            j.arr(|j| {
                                j.num(top).num(n);
                            });
                        }
                    });
                });
            }
        });
        j.end()
    }
}
