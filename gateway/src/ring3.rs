//! Договор ядра и процесса HTTP (`wsos:http`, кольцо 3).
//!
//! Процесс один на все соединения, как терминатор TLS. Соединения клиентов и
//! каналы к программам — его дескрипторы: чтение, запись и `epoll` обычные. Всё
//! остальное — системный вызов [`SYSCALL`]: номер действия ([`Op`]),
//! дескриптор клиента, число и буфер, общий для вопроса и ответа.
//!
//! Решает ядро: чей это клиент, пускать ли запрос, какому экземпляру он
//! достанется, с каким портом соединиться. Состояние запроса (место в очереди,
//! экземпляр, запись журнала) ядро держит при соединении клиента, и смерть
//! процесса освобождает его целиком.

use crate::files::Accepted;
use crate::{Metric, Outcome, Phase};
use core::net::{IpAddr, Ipv6Addr};
use wsos_http1::Method;

/// Вызов [`Op`]: rdi — действие, rsi — дескриптор клиента, rdx — число, r10 и
/// r8 — буфер и его длина. Ответ отрицательный — код ошибки Linux.
pub const SYSCALL: u64 = 500;
/// События ядра: соединения, допуски, вытеснение ([`Event`]).
pub const HOST_FD: u32 = 3;
pub const EPOLL_FD: u32 = 4;
/// Наибольший буфер вызова.
pub const MAX_BUF: usize = 4096;
/// Байт пути для журнала запросов: на один больше, чем он хранит
/// (`wsos_logrec::access::MAX_PATH`), — по лишнему видно, что путь обрезан.
pub const MAX_TARGET: usize = 513;
/// Страница — единица бюджета кэша ответов.
pub const PAGE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Op {
    /// Настройки ([`Settings`]).
    Settings,
    /// Накопившиеся события: ответ — сколько их в буфере.
    Events,
    /// Клиент за терминатором назван строкой PROXY: адрес и порт в буфере.
    /// Нет такого соединения — ошибка.
    Proxied,
    /// Адрес клиента назвал доверенный балансировщик.
    Client,
    /// Запрещён ли адрес, который назвал балансировщик: 1 или 0.
    Banned,
    /// Запрос клиента не разобран (сигнал фильтру).
    BadRequest,
    /// Адрес — доверенного балансировщика: 1 или 0.
    TrustedProxy,
    /// Соединение клиента с терминатором ещё живо.
    Alive,
    /// Клиент ушёл: 1; 0 — нет, об изменении сообщит [`Event::Ready`].
    Gone,
    /// Начать запрос ([`Begin`], `a` байт): ответ — [`Begun`].
    Begin,
    /// Допуск к программе на порту `a` (бит 16 — тело запроса ещё идёт от
    /// клиента, [`UPLOAD`]): [`Admitted`] сразу или событием (`EINPROGRESS`).
    Open,
    /// Тело запроса, допущенного с [`UPLOAD`], пришло целиком.
    Received,
    /// Запрос больше не ждёт допуска.
    Cancel,
    /// Канал к выбранному экземпляру: дескриптор.
    Connect,
    /// Ответ оказался долгим: место у программы отпускается, она ответила за
    /// `a` мкс.
    Release,
    /// Сколько байт программа забрала из канала `a`.
    Taken,
    /// Сбросить канал `a`.
    Reset,
    /// Итог запроса ([`Report`]).
    Finish,
    /// Место туннеля (`a` = 0) или долгого ответа по каналу `up`
    /// (`up << 1 | 1`) для клиента с этим адресом: 0 или код HTTP.
    Slot,
    /// Через долгий ответ прошли байты.
    Touch,
    SlotDrop,
    /// Клиент и канал `a` — туннель WebSocket: дальше их ведёт ядро, а
    /// дескрипторы процесса пусты.
    Tunnel,
    Close,
    /// Здорова ли машина: 1 или 0.
    Healthy,
    /// Готовый ответ вместо программы (карантин): `a` — держать ли соединение
    /// (бит 0), `HEAD` ли это (бит 1) и порт программы (с бита 2); ответ —
    /// длина, 0 — к программе.
    Notice,
    /// Текст манифеста с места `a`: ответ — сколько байт в буфере.
    Manifest,
    /// Счётчики без запроса ([`Counts`]).
    Count,
    /// Файл выпуска для пути ([`AssetAsk`], `a` байт): [`AssetFound`].
    Asset,
    /// Файл хранилища `/files` программы, путь которого назвал её последний
    /// ответ в канале `a` (`X-Accel-Redirect`). Ответ — дескриптор, в буфере —
    /// длина u64 и тег (длина u8, байты); `EAGAIN` — ядро потеряло границы
    /// ответов этого канала.
    Stored,
    /// Поверит ли ядро в канале `a` ответу на следующий запрос: 1 или 0.
    Believed,
    /// Клиенту — заголовок и байты файла `a`: в буфере начало и конец байт
    /// файла (u64), длина заголовка (u32) и заголовок. Ответ — сколько байт
    /// того и другого ушло; `EINPROGRESS` — файл ещё читается с диска, после
    /// [`Event::Loaded`] повторить.
    Send,
    /// Выпуск программы на порту `a`, которому сейчас ушёл бы запрос.
    Generation,
    /// Клиент без соединения: сама машина обновляет ответ в кэше. `a` — порт
    /// входной точки, ответ — дескриптор.
    Local,
    /// Состояние кэша ответов ([`CacheState`] и по три u32 на программу: порт,
    /// записи, страницы).
    Cache,
    /// Очередная команда сброса кэша ([`Purging`]): 1 — есть, 0 — больше нет.
    Purge,
    /// Команда с номером в rsi выполнена, сброшено `a` ответов.
    Purged,
    /// Запрос с адреса в буфере — к имени, которого у сервера нет.
    UnknownHost,
    /// Чтение соединения, канала или файла выпуска (у файла ответ — число байт, 0 — конец): `a` — адрес, длина — до [`MAX_IO`].
    /// Ответ — байты и отметки [`MORE`] и [`END`]; без них о новых данных и
    /// конце сообщит [`Event::Ready`]. Нет ничего — `EAGAIN`.
    Read,
    /// Запись, как [`Op::Read`]: вошло не всё (или `EAGAIN`) — о месте сообщит
    /// [`Event::Ready`]. Длиннее [`MAX_IO`] — берётся только столько, и это ещё
    /// не конец места. Четвёртый аргумент не 0 — следом сейчас же будет ещё
    /// запись, и короткое начало уйдёт клиенту вместе с ней.
    Write,
    /// Байты канала (младшие 32 бита `a`) — клиенту, не заходя в память
    /// процесса, не больше старших 32 бит `a` и [`MAX_IO`]. Ответ — как у
    /// [`Op::Read`] о канале; 0 без отметок — он пуст, и о новом сообщит
    /// [`Event::Ready`]. `EAGAIN` — у клиента нет места, событие будет о нём.
    Relay,
}

/// [`Op::Open`]: тело запроса ещё идёт от клиента.
pub const UPLOAD: u64 = 1 << 16;

/// Байт за одно чтение или запись.
/// Помещается порция тела запроса вместе с заголовком.
pub const MAX_IO: usize = 80 * 1024;
/// Ответ [`Op::Read`]: прочитано ещё не всё.
pub const MORE: i64 = 1 << 32;
/// Ответ [`Op::Read`]: это последние данные, собеседник закончил.
pub const END: i64 = 1 << 33;

impl Op {
    const ALL: [Op; 40] = [
        Op::Settings,
        Op::Events,
        Op::Proxied,
        Op::Client,
        Op::Banned,
        Op::BadRequest,
        Op::TrustedProxy,
        Op::Alive,
        Op::Gone,
        Op::Begin,
        Op::Open,
        Op::Received,
        Op::Cancel,
        Op::Connect,
        Op::Release,
        Op::Taken,
        Op::Reset,
        Op::Finish,
        Op::Slot,
        Op::Touch,
        Op::SlotDrop,
        Op::Tunnel,
        Op::Close,
        Op::Healthy,
        Op::Notice,
        Op::Manifest,
        Op::Count,
        Op::Asset,
        Op::Stored,
        Op::Believed,
        Op::Send,
        Op::Generation,
        Op::Local,
        Op::Cache,
        Op::Purge,
        Op::Purged,
        Op::UnknownHost,
        Op::Read,
        Op::Write,
        Op::Relay,
    ];

    pub fn from(n: u64) -> Option<Self> {
        Self::ALL.get(usize::try_from(n).ok()?).copied()
    }
}

/// Метрики автомата в том порядке, в каком их несёт [`Report`].
pub const METRICS: [Metric; 40] = [
    Metric::Requests,
    Metric::H2Conns,
    Metric::ProxyRejected,
    Metric::H2Streams,
    Metric::RejectedHeap,
    Metric::BodyTooLarge,
    Metric::WebsocketRejected,
    Metric::WebsocketTotal,
    Metric::AbandonedQueued,
    Metric::AbandonedUpstream,
    Metric::AbandonedResponse,
    Metric::Yielded,
    Metric::Upstream,
    Metric::UpstreamReused,
    Metric::UpstreamRetried,
    Metric::StaleIfError,
    Metric::Responses,
    Metric::Responses5xx,
    Metric::ConnSlow,
    Metric::DeadlineExceeded,
    Metric::UpstreamErrors,
    Metric::Rejected,
    Metric::CacheHits,
    Metric::CacheStale,
    Metric::CacheMisses,
    Metric::CacheCoalesced,
    Metric::CachePass,
    Metric::CacheBypass,
    Metric::CacheStored,
    Metric::CacheRejected,
    Metric::CacheUncacheable,
    Metric::CacheRefreshes,
    Metric::CacheRefreshFailed,
    Metric::DomainUnknown,
    Metric::DomainMisdirected,
    Metric::DomainForbidden,
    Metric::DomainLimited,
    Metric::LimitOverflow,
    Metric::Files,
    Metric::SourceWithheld,
];

/// Сколько раз случилось каждое из [`METRICS`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Counts(pub [u8; METRICS.len()]);

impl Counts {
    pub const NONE: Self = Self([0; METRICS.len()]);

    pub fn count(&mut self, metric: Metric) {
        if let Some(i) = METRICS.iter().position(|m| *m == metric) {
            self.0[i] = self.0[i].saturating_add(1);
        }
    }
}

impl Default for Counts {
    fn default() -> Self {
        Self::NONE
    }
}

const METHODS: [Method; Method::ALL.len()] = Method::ALL;

pub const PHASES: usize = 7;

/// Запись в буфер вызова.
pub struct Put<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl<'a> Put<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }
    /// Не поместившееся отбрасывается: читатель увидит короткое сообщение.
    pub fn bytes(&mut self, b: &[u8]) {
        let end = self.at + b.len();
        if let Some(place) = self.buf.get_mut(self.at..end) {
            place.copy_from_slice(b);
            self.at = end;
        }
    }
    pub fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }
    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn addr(&mut self, a: IpAddr) {
        let v6 = match a {
            IpAddr::V4(a) => a.to_ipv6_mapped(),
            IpAddr::V6(a) => a,
        };
        self.bytes(&v6.octets());
    }
    pub fn len(&self) -> usize {
        self.at
    }
    pub fn is_empty(&self) -> bool {
        self.at == 0
    }
}

/// Чтение сообщения; `None` — оно короче, чем должно быть.
pub struct Get<'a>(pub &'a [u8]);

impl<'a> Get<'a> {
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.bytes(1)?[0])
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }
    pub fn addr(&mut self) -> Option<IpAddr> {
        let b: [u8; 16] = self.bytes(16)?.try_into().ok()?;
        Some(Ipv6Addr::from(b).to_canonical())
    }
}

macro_rules! settings {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// Настройки автомата и часы ядра.
        #[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
        pub struct Settings {
            $($(#[$doc])* pub $name: u64,)*
        }

        impl Settings {
            pub const SIZE: usize = 8 * [$(stringify!($name)),*].len();

            pub fn put(&self, out: &mut Put<'_>) {
                $(out.u64(self.$name);)*
            }

            pub fn get(buf: &[u8]) -> Option<Self> {
                let mut g = Get(buf);
                Some(Self { $($name: g.u64()?,)* })
            }
        }
    };
}

settings! {
    /// Такт TSC в начале отсчёта и микросекунд на такт, доля 2^-32.
    tsc_base,
    us_per_tick,
    /// Unix-время начала отсчёта, мс.
    unix_ms,
    first_byte_ms,
    header_timeout_ms,
    header_pressure_ms,
    keepalive_ms,
    response_timeout_ms,
    stream_idle_ms,
    write_progress_ms,
    max_body,
    min_body_rate,
    send_rate_window_ms,
    min_send_rate,
    cache_slow_leader_ms,
    deadline_grace_ms,
    /// Срок ответа программы; 0 — без срока.
    deadline_ms,
    /// 1 — срок задан манифестом, 0 — общий.
    deadline_set,
    /// Запросам нужны идентификаторы (`trace_sample`).
    tracing,
    upstream_idle,
    upstream_idle_ms,
    /// Клиент, не забравший за это время ни байта, отключается.
    send_stall_ms,
    /// Памяти у процесса, байт, без кэша ответов.
    memory,
    /// Предел одновременных соединений.
    conns,
    /// Случайное число этого запуска: таблицы адресов и ключей.
    salt,
    /// Длина манифеста ([`Op::Manifest`]).
    manifest_len,
    /// Бюджет кэша ответов и наибольший ответ в нём, байт; 0 — кэша нет.
    cache_memory,
    cache_object,
    cache_pass_ms,
    cache_max_stale_s,
    cache_soft_purge_s,
}

/// Событие ядра, [`Event::SIZE`] байт.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// Новое соединение клиента.
    Client {
        fd: u32,
        port: u16,
        from_terminator: bool,
        from_proxy: bool,
        /// Почти все места заняты: срок заголовка короче.
        pressure: bool,
        peer: IpAddr,
    },
    /// Ответ на [`Op::Open`], который пришлось ждать.
    Admitted { fd: u32, result: Admitted },
    /// Место долгого ответа клиента `fd` отдано другому.
    Evicted { fd: u32 },
    /// Свободные каналы к этому экземпляру закрыть; 0 — всех прежних выпусков.
    Drain { port: u16, generation: u32 },
    /// Перечитать настройки и манифест.
    Settings,
    /// Есть команды сброса кэша ([`Op::Purge`]).
    Purge,
    /// Порция файла, которую ждал [`Op::Send`] клиента `fd`, прочитана.
    Loaded { fd: u32 },
    /// У соединения или канала изменилось то, чего ждали [`Op::Read`],
    /// [`Op::Gone`] (`read`) или [`Op::Write`] (`write`).
    Ready { fd: u32, read: bool, write: bool },
    /// Часы ядра ушли от отданного начала отсчёта: взять его из [`Settings`]
    /// заново, прочие настройки прежние.
    Clock,
}

impl Event {
    pub const SIZE: usize = 32;

    pub fn put(&self, out: &mut Put<'_>) {
        let mut b = [0; Self::SIZE];
        let p = &mut Put::new(&mut b);
        match *self {
            Event::Client {
                fd,
                port,
                from_terminator,
                from_proxy,
                pressure,
                peer,
            } => {
                p.u8(0);
                p.u32(fd);
                p.u32(port.into());
                p.u8(
                    u8::from(from_terminator)
                        | u8::from(from_proxy) << 1
                        | u8::from(pressure) << 2,
                );
                p.addr(peer);
            }
            Event::Admitted { fd, result } => {
                p.u8(1);
                p.u32(fd);
                result.put(p);
            }
            Event::Evicted { fd } => {
                p.u8(2);
                p.u32(fd);
            }
            Event::Drain { port, generation } => {
                p.u8(3);
                p.u32(port.into());
                p.u32(generation);
            }
            Event::Settings => p.u8(4),
            Event::Purge => p.u8(5),
            Event::Loaded { fd } => {
                p.u8(6);
                p.u32(fd);
            }
            Event::Ready { fd, read, write } => {
                p.u8(7);
                p.u32(fd);
                p.u8(u8::from(read) | u8::from(write) << 1);
            }
            Event::Clock => {
                p.u8(8);
            }
        }
        out.bytes(&b);
    }

    pub fn get(b: &[u8]) -> Option<Self> {
        let g = &mut Get(b);
        Some(match g.u8()? {
            0 => {
                let (fd, port, flags) = (g.u32()?, g.u32()? as u16, g.u8()?);
                Event::Client {
                    fd,
                    port,
                    from_terminator: flags & 1 != 0,
                    from_proxy: flags & 2 != 0,
                    pressure: flags & 4 != 0,
                    peer: g.addr()?,
                }
            }
            1 => Event::Admitted {
                fd: g.u32()?,
                result: Admitted::get(g)?,
            },
            2 => Event::Evicted { fd: g.u32()? },
            3 => Event::Drain {
                port: g.u32()? as u16,
                generation: g.u32()?,
            },
            4 => Event::Settings,
            5 => Event::Purge,
            6 => Event::Loaded { fd: g.u32()? },
            7 => {
                let (fd, bits) = (g.u32()?, g.u8()?);
                Event::Ready {
                    fd,
                    read: bits & 1 != 0,
                    write: bits & 2 != 0,
                }
            }
            8 => {
                Event::Clock
            }
            _ => return None,
        })
    }
}

/// Итог допуска.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admitted {
    /// Экземпляр и его выпуск: свободный канал годится только к ним.
    Instance { port: u16, generation: u32 },
    /// Отказ: код HTTP и через сколько секунд повторить (0 — не говорить).
    Refused { status: u16, retry_s: u32 },
}

impl Admitted {
    pub const SIZE: usize = 9;

    pub fn put(&self, p: &mut Put<'_>) {
        let (kind, a, b) = match *self {
            Admitted::Instance { port, generation } => (0, port, generation),
            Admitted::Refused { status, retry_s } => (1, status, retry_s),
        };
        p.u8(kind);
        p.u32(a.into());
        p.u32(b);
    }

    pub fn get(g: &mut Get<'_>) -> Option<Self> {
        let (kind, a, b) = (g.u8()?, g.u32()? as u16, g.u32()?);
        Some(match kind {
            0 => Admitted::Instance {
                port: a,
                generation: b,
            },
            1 => Admitted::Refused {
                status: a,
                retry_s: b,
            },
            _ => return None,
        })
    }
}

/// Начало запроса.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Begin<'a> {
    pub method: Method,
    pub h2: bool,
    pub client: IpAddr,
    /// Номер соединения TLS из PROXY (0 — нет).
    pub connection: u64,
    /// Путь для журнала, не длиннее [`MAX_TARGET`].
    pub target: &'a [u8],
}

impl<'a> Begin<'a> {
    pub fn put(&self, p: &mut Put<'_>) {
        let method = METHODS.iter().position(|m| *m == self.method).unwrap_or(0);
        p.u8(method as u8 | u8::from(self.h2) << 7);
        p.addr(self.client);
        p.u64(self.connection);
        p.bytes(&self.target[..self.target.len().min(MAX_TARGET)]);
    }

    pub fn get(b: &'a [u8]) -> Option<Self> {
        let g = &mut Get(b);
        let first = g.u8()?;
        Some(Self {
            method: *METHODS.get(usize::from(first & 0x7f))?,
            h2: first & 0x80 != 0,
            client: g.addr()?,
            connection: g.u64()?,
            target: g.0.get(..g.0.len().min(MAX_TARGET))?,
        })
    }
}

/// Что ядро ответило на [`Begin`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Begun {
    /// Секунд до повтора, если лимит адреса исчерпан; 0 — можно.
    pub retry_s: u32,
    pub heap_low: bool,
    /// После этого ответа соединение закрыть: его место ждут другие.
    pub should_yield: bool,
    /// Почти все места заняты: срок заголовка короче.
    pub pressure: bool,
    /// Вместо программы отвечает ядро ([`Op::Notice`]).
    pub notice: bool,
    /// Адрес свободен от лимитов.
    pub trusted: bool,
    /// Сначала разобрать события ядра: среди них сброс кэша.
    pub events: bool,
    /// Меняется, когда экземпляры начинают или перестают слушать или сменился
    /// выпуск: ответы [`Op::Generation`] верны, пока он прежний.
    pub epoch: u32,
    /// Идентификатор запроса, если их ставят.
    pub id: Option<([u8; 16], bool)>,
    /// Адрес, по которому считать лимиты.
    pub key: IpAddr,
}

impl Default for Begun {
    fn default() -> Self {
        Self {
            retry_s: 0,
            heap_low: false,
            should_yield: false,
            pressure: false,
            notice: false,
            trusted: false,
            events: false,
            epoch: 0,
            id: None,
            key: Ipv6Addr::UNSPECIFIED.into(),
        }
    }
}

impl Begun {
    pub const SIZE: usize = 41;

    pub fn put(&self, p: &mut Put<'_>) {
        let flags = [
            self.heap_low,
            self.should_yield,
            self.pressure,
            self.id.is_some(),
            self.id.is_some_and(|(_, sampled)| sampled),
            self.notice,
            self.trusted,
            self.events,
        ];
        p.u32(self.retry_s);
        p.u8((0..).zip(flags).map(|(i, f)| u8::from(f) << i).sum());
        p.bytes(&self.id.unwrap_or_default().0);
        p.addr(self.key);
        p.u32(self.epoch);
    }

    pub fn get(b: &[u8]) -> Option<Self> {
        let g = &mut Get(b);
        let (retry_s, flags) = (g.u32()?, g.u8()?);
        let id = g.bytes(16)?.try_into().ok()?;
        let on = |i: u8| flags & 1 << i != 0;
        Some(Self {
            retry_s,
            heap_low: on(0),
            should_yield: on(1),
            pressure: on(2),
            notice: on(5),
            trusted: on(6),
            events: on(7),
            id: on(3).then_some((id, on(4))),
            key: g.addr()?,
            epoch: g.u32()?,
        })
    }
}

/// Итог запроса.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Report {
    pub counts: Counts,
    /// Запрос в окне метрик: длительность, мкс, и успех.
    pub timed: Option<(u64, bool)>,
    /// Итог для контура.
    pub outcome: Verdict,
    /// Экземпляр ответил или не ответил — для его карантина.
    pub suspect: Option<bool>,
    /// Ошибка ли ответ программы — для отката её подмены.
    pub answered: Option<bool>,
    /// Программа ответила, что пароль неверен (`login_failed` манифеста).
    pub login_failed: bool,
    /// Код ответа клиенту и дошёл ли ответ — для журнала.
    pub status: Option<(Option<u16>, bool)>,
    /// Фазы: мкс от начала запроса, 0 — не было.
    pub phases: [u32; PHASES],
    /// Метка сервера манифеста (`Server::tag`), 0 — не выбран.
    pub server: u32,
    /// Порт программы, которой достался запрос, 0 — ответила входная точка.
    pub target: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Verdict {
    #[default]
    Ignore,
    Ok {
        rtt_us: u64,
    },
    Failed,
}

impl From<Outcome> for Verdict {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::Ok { rtt_us } => Verdict::Ok { rtt_us },
            Outcome::Failed => Verdict::Failed,
            _ => Verdict::Ignore,
        }
    }
}

impl From<Verdict> for Outcome {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Ok { rtt_us } => Outcome::Ok { rtt_us },
            Verdict::Failed => Outcome::Failed,
            Verdict::Ignore => Outcome::Ignore,
        }
    }
}

impl Report {
    pub const SIZE: usize = METRICS.len() + 9 + 9 + 1 + 4 + 4 * PHASES + 4 + 2;

    pub fn mark(&mut self, phase: Phase, at: u32) {
        self.phases[phase as usize] = at.max(1);
    }

    pub fn put(&self, p: &mut Put<'_>) {
        p.bytes(&self.counts.0);
        let (us, ok) = self.timed.unwrap_or_default();
        p.u8(u8::from(self.timed.is_some()) | u8::from(ok) << 1 | u8::from(self.login_failed) << 2);
        p.u64(us);
        let (kind, rtt) = match self.outcome {
            Verdict::Ignore => (0, 0),
            Verdict::Ok { rtt_us } => (1, rtt_us),
            Verdict::Failed => (2, 0),
        };
        p.u8(kind);
        p.u64(rtt);
        p.u8(self.answered.map_or(0, |error| 1 + u8::from(error)));
        let (status, completed) = self.status.unwrap_or_default();
        p.u8(u8::from(self.status.is_some()) | u8::from(completed) << 1);
        p.bytes(&status.unwrap_or(0).to_le_bytes());
        p.u8(self.suspect.map_or(0, |ok| 1 + u8::from(ok)));
        self.phases.iter().for_each(|&at| p.u32(at));
        p.u32(self.server);
        p.bytes(&self.target.to_le_bytes());
    }

    pub fn get(b: &[u8]) -> Option<Self> {
        let g = &mut Get(b);
        let counts = g.bytes(METRICS.len())?.try_into().ok().map(Counts)?;
        let (flags, us) = (g.u8()?, g.u64()?);
        let outcome = match (g.u8()?, g.u64()?) {
            (1, rtt_us) => Verdict::Ok { rtt_us },
            (2, _) => Verdict::Failed,
            _ => Verdict::Ignore,
        };
        let answered = match g.u8()? {
            0 => None,
            n => Some(n == 2),
        };
        let seen = g.u8()?;
        let code = u16::from_le_bytes(g.bytes(2)?.try_into().ok()?);
        let suspect = match g.u8()? {
            0 => None,
            n => Some(n == 2),
        };
        let mut phases = [0; PHASES];
        for at in &mut phases {
            *at = g.u32()?;
        }
        Some(Self {
            counts,
            timed: (flags & 1 != 0).then_some((us, flags & 2 != 0)),
            outcome,
            suspect,
            answered,
            login_failed: flags & 4 != 0,
            status: (seen & 1 != 0).then_some((
                (100..600).contains(&code).then_some(code),
                seen & 2 != 0,
            )),
            phases,
            server: g.u32()?,
            target: u16::from_le_bytes(g.bytes(2)?.try_into().ok()?),
        })
    }
}

/// Вопрос о файле выпуска: блок манифеста и разобранный путь.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AssetAsk<'a> {
    pub server: u32,
    pub location: Option<u32>,
    /// Какие варианты файла берёт клиент.
    pub accepted: Accepted,
    /// Не путь запроса, а страница ошибки блока для этого кода; 0 — путь.
    pub page: u16,
    pub path: &'a [u8],
}

impl<'a> AssetAsk<'a> {
    pub const MAX_PATH: usize = 3072;

    pub fn put(&self, p: &mut Put<'_>) {
        p.u32(self.server);
        p.u32(self.location.map_or(0, |l| l + 1));
        p.u8((0..).zip(self.accepted).fold(0, |bits, (i, on)| bits | u8::from(on) << i));
        p.u32(self.page.into());
        p.bytes(self.path);
    }

    pub fn get(b: &'a [u8]) -> Option<Self> {
        let g = &mut Get(b);
        let (server, location, accepted, page) = (g.u32()?, g.u32()?, g.u8()?, g.u32()?);
        Some(Self {
            server,
            location: location.checked_sub(1),
            accepted: core::array::from_fn(|i| accepted >> i & 1 != 0),
            page: u16::try_from(page).ok()?,
            path: g.0,
        })
    }
}

/// Итог поиска файла выпуска.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AssetFound<'a> {
    File {
        fd: u32,
        len: u64,
        /// Выпуск, из которого файл.
        generation: u32,
        /// Сжатый вариант: номер в `files::ENCODINGS`.
        encoding: Option<u8>,
        /// От чего зависит ответ (`files::Asset::vary`).
        vary: u8,
        /// Страница вместо отсутствующего файла.
        fallback: bool,
        /// Имя без окончания сжатого варианта.
        name: &'a [u8],
    },
    /// Каталог без `/` в конце.
    Slash,
    /// К программе с этим номером в манифесте.
    Program(u32),
    Status(u16),
}

impl<'a> AssetFound<'a> {
    pub fn put(&self, p: &mut Put<'_>) {
        match *self {
            AssetFound::File {
                fd,
                len,
                generation,
                encoding,
                vary,
                fallback,
                name,
            } => {
                p.u8(0);
                p.u32(fd);
                p.u64(len);
                p.u32(generation);
                p.u8(encoding.map_or(0, |e| e + 1));
                p.u8(vary | u8::from(fallback) << 2);
                p.u32(name.len() as u32);
                p.bytes(name);
            }
            AssetFound::Slash => p.u8(1),
            AssetFound::Program(i) => {
                p.u8(2);
                p.u32(i);
            }
            AssetFound::Status(code) => {
                p.u8(3);
                p.u32(code.into());
            }
        }
    }

    pub fn get(b: &'a [u8]) -> Option<Self> {
        let g = &mut Get(b);
        Some(match g.u8()? {
            0 => {
                let (fd, len, generation) = (g.u32()?, g.u64()?, g.u32()?);
                let (encoding, flags) = (g.u8()?, g.u8()?);
                let name = g.u32()? as usize;
                AssetFound::File {
                    fd,
                    len,
                    generation,
                    encoding: encoding.checked_sub(1),
                    vary: flags & 3,
                    fallback: flags & 4 != 0,
                    name: g.bytes(name)?,
                }
            }
            1 => AssetFound::Slash,
            2 => AssetFound::Program(g.u32()?),
            3 => AssetFound::Status(g.u32()? as u16),
            _ => return None,
        })
    }
}

/// Состояние кэша ответов для консоли и метрик.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CacheState {
    pub entries: u32,
    pub pages: u32,
    /// Вместе с вытесненными, которые ещё отдаются.
    pub in_use: u32,
    /// Доля одной программы.
    pub share: u32,
    /// Сброшено и вытеснено с прошлого раза.
    pub purged: u32,
    pub evicted: u32,
}

impl CacheState {
    pub fn put(&self, p: &mut Put<'_>) {
        for v in [
            self.entries,
            self.pages,
            self.in_use,
            self.share,
            self.purged,
            self.evicted,
        ] {
            p.u32(v);
        }
    }

    pub fn get(g: &mut Get<'_>) -> Option<Self> {
        Some(Self {
            entries: g.u32()?,
            pages: g.u32()?,
            in_use: g.u32()?,
            share: g.u32()?,
            purged: g.u32()?,
            evicted: g.u32()?,
        })
    }
}

/// Команда сброса кэша.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Purging<'a> {
    pub ticket: u32,
    /// Только ответы программы с этим портом; 0 — все.
    pub owner: u16,
    /// Прежний ответ отдаётся, пока новый не получен.
    pub soft: bool,
    /// Всё, а не по `path`.
    pub all: bool,
    /// `path` — начало пути.
    pub prefix: bool,
    pub path: &'a [u8],
}

impl<'a> Purging<'a> {
    pub const MAX_PATH: usize = MAX_BUF - 13;

    pub fn put(&self, p: &mut Put<'_>) {
        p.u32(self.ticket);
        p.u32(self.owner.into());
        p.u8(u8::from(self.soft) | u8::from(self.all) << 1 | u8::from(self.prefix) << 2);
        p.u32(self.path.len() as u32);
        p.bytes(self.path);
    }

    pub fn get(b: &'a [u8]) -> Option<Self> {
        let g = &mut Get(b);
        let (ticket, owner, flags) = (g.u32()?, g.u32()? as u16, g.u8()?);
        let len = g.u32()? as usize;
        Some(Self {
            ticket,
            owner,
            soft: flags & 1 != 0,
            all: flags & 2 != 0,
            prefix: flags & 4 != 0,
            path: g.bytes(len)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_survive_the_trip() {
        let mut buf = [0; MAX_BUF];
        let peer: IpAddr = "203.0.113.7".parse().unwrap();
        let six: IpAddr = "2001:db8::1".parse().unwrap();
        let instance = Admitted::Instance {
            port: 3001,
            generation: u32::MAX,
        };
        let refused = Admitted::Refused {
            status: 503,
            retry_s: 5,
        };
        for event in [
            Event::Client {
                fd: 4095,
                port: 65535,
                from_terminator: true,
                from_proxy: false,
                pressure: true,
                peer,
            },
            Event::Client {
                fd: 5,
                port: 80,
                from_terminator: false,
                from_proxy: true,
                pressure: false,
                peer: six,
            },
            Event::Admitted {
                fd: 7,
                result: instance,
            },
            Event::Admitted {
                fd: 7,
                result: refused,
            },
            Event::Evicted { fd: 9 },
            Event::Drain {
                port: 3000,
                generation: 4,
            },
            Event::Settings,
            Event::Purge,
            Event::Loaded { fd: 11 },
            Event::Ready {
                fd: 4,
                read: true,
                write: false,
            },
            Event::Clock,
        ] {
            let mut p = Put::new(&mut buf);
            event.put(&mut p);
            assert_eq!(p.len(), Event::SIZE);
            assert_eq!(Event::get(&buf[..Event::SIZE]), Some(event));
        }
        for method in METHODS {
            let begin = Begin {
                method,
                h2: true,
                client: six,
                connection: 42,
                target: b"/a?b=1",
            };
            let mut p = Put::new(&mut buf);
            begin.put(&mut p);
            let n = p.len();
            assert_eq!(Begin::get(&buf[..n]), Some(begin));
        }
        for id in [None, Some(([7; 16], false)), Some(([7; 16], true))] {
            let begun = Begun {
                retry_s: 3,
                heap_low: false,
                should_yield: true,
                pressure: false,
                notice: true,
                trusted: false,
                events: true,
                epoch: 8,
                id,
                key: six,
            };
            let mut p = Put::new(&mut buf);
            begun.put(&mut p);
            assert_eq!(p.len(), Begun::SIZE);
            assert_eq!(Begun::get(&buf), Some(begun));
        }
        let mut report = Report {
            timed: Some((123, true)),
            outcome: Verdict::Ok { rtt_us: 9 },
            suspect: Some(false),
            answered: Some(true),
            status: Some((Some(502), false)),
            server: 0x0102_0304,
            target: 3000,
            ..Report::default()
        };
        METRICS.iter().for_each(|m| report.counts.count(*m));
        report.mark(Phase::Answered, 0);
        assert!(report.counts.0.iter().all(|&n| n == 1));
        for report in [Report::default(), report] {
            let mut p = Put::new(&mut buf);
            report.put(&mut p);
            assert_eq!(p.len(), Report::SIZE);
            assert_eq!(Report::get(&buf[..Report::SIZE]), Some(report));
        }
        let settings = Settings {
            tsc_base: 1,
            upstream_idle_ms: 2,
            ..Settings::default()
        };
        let mut p = Put::new(&mut buf);
        settings.put(&mut p);
        assert_eq!(p.len(), Settings::SIZE);
        assert_eq!(Settings::get(&buf), Some(settings));
        let ask = AssetAsk {
            server: 1,
            location: Some(0),
            accepted: [false, true, true, false],
            page: 503,
            path: b"/a",
        };
        let mut p = Put::new(&mut buf);
        ask.put(&mut p);
        let n = p.len();
        assert_eq!(AssetAsk::get(&buf[..n]), Some(ask));
        let file = AssetFound::File {
            fd: 3,
            len: 1 << 40,
            generation: 2,
            encoding: Some(1),
            vary: 3,
            fallback: false,
            name: b"a.js",
        };
        for found in [
            file,
            AssetFound::Slash,
            AssetFound::Program(2),
            AssetFound::Status(404),
        ] {
            let mut p = Put::new(&mut buf);
            found.put(&mut p);
            let n = p.len();
            assert_eq!(AssetFound::get(&buf[..n]), Some(found));
        }
        let purging = Purging {
            ticket: 9,
            owner: 3000,
            soft: true,
            all: false,
            prefix: true,
            path: b"/news",
        };
        let mut p = Put::new(&mut buf);
        purging.put(&mut p);
        let n = p.len();
        assert_eq!(Purging::get(&buf[..n]), Some(purging));
    }

    /// По этим числам ядро выбирает экземпляр и показывает кэш.
    #[test]
    fn outcome_and_cache_state_survive_the_trip() {
        for outcome in [Outcome::Ignore, Outcome::Failed, Outcome::Ok { rtt_us: 7 }] {
            assert_eq!(Outcome::from(Verdict::from(outcome)), outcome);
        }
        let state = CacheState {
            entries: 1,
            pages: 2,
            in_use: 3,
            share: 4,
            purged: 5,
            evicted: 6,
        };
        let mut buf = [0; 64];
        let mut p = Put::new(&mut buf);
        state.put(&mut p);
        let n = p.len();
        assert_eq!(CacheState::get(&mut Get(&buf[..n])), Some(state));
        assert_eq!(CacheState::get(&mut Get(&buf[..n - 1])), None);
    }

    /// Процесс мог быть захвачен: любые байты — отказ, а не паника ядра.
    #[test]
    fn any_bytes_are_survived() {
        let mut state = 1u64;
        for n in 0..20_000usize {
            let mut b = [0u8; 400];
            for x in &mut b {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *x = (state >> 56) as u8;
            }
            let b = &b[..n % b.len()];
            let _ = (Begin::get(b), Report::get(b), Settings::get(b));
            let _ = (Event::get(b), Begun::get(b));
            let _ = (AssetAsk::get(b), CacheState::get(&mut Get(b)));
        }
        assert!((0..300).all(|n| Op::from(n).is_none_or(|op| op as u64 == n)));
    }
}
