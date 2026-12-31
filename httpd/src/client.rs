//! Соединение клиента: окружение автомата `wsos_gateway::run`.

use crate::assets::{self, File};
use crate::cache::{self, FillGuard, Found, Hit};
use crate::counts::{self, count};
use crate::domains::{self, ConnGuard, Decision};
use crate::io::Conn;
use crate::upstream::{self, Channel};
use crate::{HEAP, clock, sys};
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::future::{Future, poll_fn};
use core::net::{IpAddr, Ipv4Addr};
use core::ops::Range;
use core::task::{Poll, Waker};
use embassy_futures::select::{Either, select};
use wsos_gateway::ring3::{
    Admitted, Begin, Begun, Event, Get, MAX_BUF, MAX_TARGET, Op, Put, Report, Settings, UPLOAD,
};
use wsos_gateway::source;
use wsos_gateway::{
    Capture as _, Config, Conn as Info, Deadline, Env as _, Fill as _, Flight, Instance, Metric,
    Outcome, Phase, Read, Stop, Trace, Upstream as _, Wait, Write, accel,
};
use wsos_http1::{Body, Method, Request, TraceContext, Upstream};
use wsos_httpd::local::Local;
use wsos_manifest::Manifest;
use wsos_manifest::server::{Names, neighbours};

const EINPROGRESS: i64 = 115;

pub const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Настройки ядра и манифест. Соединение держит те, с которыми начато.
pub struct Setup {
    pub settings: Settings,
    pub manifest: Manifest,
    /// Имена серверов манифеста.
    pub names: Names,
    /// Соседи сервера по домену ([`neighbours`]), уже посчитанные: у сотен
    /// доменов перебор на каждый запрос заметен.
    beside: RefCell<BTreeMap<(usize, usize), (bool, bool)>>,
    config: Config,
}

impl Setup {
    /// [`neighbours`] для сервера `s` и программы `program`.
    pub fn neighbours(&self, s: usize, program: usize) -> (bool, bool) {
        let mut known = self.beside.borrow_mut();
        *known
            .entry((s, program))
            .or_insert_with(|| neighbours(&self.manifest.servers, s, program))
    }
}

static SETUP: Local<Option<Rc<Setup>>> = Local::new(None);

/// Манифест в работе. Если его сменят, пока он читается, ядро пришлёт
/// [`Event::Settings`] ещё раз.
fn manifest(len: u64) -> Option<Manifest> {
    let mut text = Vec::new();
    while (text.len() as u64) < len {
        let mut part = [0; MAX_BUF];
        let n = sys::call(Op::Manifest, 0, text.len() as u64, &mut part);
        let part = part.get(..usize::try_from(n).ok()?)?;
        if part.is_empty() {
            return None;
        }
        text.extend_from_slice(part);
    }
    Manifest::parse(core::str::from_utf8(&text).ok()?).ok()
}

fn settings() -> Settings {
    let mut buf = [0; Settings::SIZE];
    sys::call(Op::Settings, 0, 0, &mut buf);
    Settings::get(&buf).unwrap_or_default()
}

pub fn load_settings() {
    let s = settings();
    let Some(manifest) = manifest(s.manifest_len) else {
        return;
    };
    clock::set(s.tsc_base, s.us_per_tick, s.unix_ms);
    let config = Config {
        first_byte_ms: s.first_byte_ms,
        header_timeout_ms: s.header_timeout_ms,
        header_pressure_ms: s.header_pressure_ms,
        keepalive_idle_ms: s.keepalive_ms,
        response_timeout_ms: s.response_timeout_ms,
        stream_idle_ms: s.stream_idle_ms,
        write_progress_timeout_ms: s.write_progress_ms,
        max_body: Some(s.max_body),
        min_body_rate: s.min_body_rate,
        send_rate_window_ms: s.send_rate_window_ms,
        cache_slow_leader_ms: s.cache_slow_leader_ms,
        deadline_grace_ms: s.deadline_grace_ms,
    };
    let programs = manifest.programs.iter().filter(|p| !p.acme);
    cache::configure(&s, programs.filter_map(|p| p.port).collect());
    domains::forget_limits();
    *SETUP.get() = Some(Rc::new(Setup {
        settings: s,
        names: Names::of(&manifest.servers),
        beside: RefCell::default(),
        manifest,
        config,
    }));
}

/// Соединения по номеру дескриптора: кому событие ядра.
static CLIENTS: Local<Vec<Option<Rc<State>>>> = Local::new(Vec::new());

/// События ядра.
pub fn events() -> bool {
    let mut buf = [0; MAX_BUF];
    let mut any = false;
    loop {
        let n = sys::call(Op::Events, 0, 0, &mut buf).max(0) as usize;
        for event in buf
            .as_chunks::<{ Event::SIZE }>()
            .0
            .iter()
            .take(n)
            .filter_map(|e| Event::get(e))
        {
            handle(event);
        }
        any |= n != 0;
        if n < MAX_BUF / Event::SIZE {
            return any;
        }
    }
}

fn handle(event: Event) {
    let find = |fd: u32| CLIENTS.get().get(fd as usize).cloned().flatten();
    match event {
        Event::Client {
            fd,
            port,
            from_terminator,
            from_proxy,
            pressure,
            peer,
        } => {
            let info = Info {
                peer,
                port,
                from_terminator,
                from_proxy,
            };
            if let Some(listed) = Listed::new(Conn::new(fd), pressure) {
                wsos_httpd::task::spawn(serve(listed, info));
            }
        }
        Event::Admitted { fd, result } => {
            if let Some(c) = find(fd)
                && matches!(c.admission.get(), Admission::Waiting)
            {
                c.admission.set(Admission::Done(result));
                c.wake();
            }
        }
        Event::Evicted { fd } => {
            if let Some(c) = find(fd) {
                c.evicted.set(true);
                c.wake();
            }
        }
        Event::Loaded { fd } => {
            if let Some(c) = find(fd) {
                c.loaded.set(true);
                c.wake();
            }
        }
        Event::Drain { port, generation } => {
            upstream::drain(port, generation);
            if port == 0 {
                assets::forget(generation);
            }
        }
        Event::Ready { fd, read, write } => crate::io::raise(fd, read, write),
        Event::Settings => load_settings(),
        Event::Purge => cache::purge(),
        Event::Clock => {
            let s = settings();
            clock::set(s.tsc_base, s.us_per_tick, s.unix_ms);
        }
    }
}

/// Соединение, которое находят события ядра.
pub struct Listed(Rc<State>);

impl Listed {
    pub fn new(conn: Conn, pressure: bool) -> Option<Self> {
        let at = conn.fd() as usize;
        let state = Rc::new(State {
            conn,
            setup: SETUP.get().clone()?,
            begun: Cell::new(Begun {
                pressure,
                ..Begun::default()
            }),
            start: Cell::new(0),
            report: RefCell::default(),
            blocked: Cell::new((0, 0)),
            admission: Cell::new(Admission::None),
            long: Cell::new(false),
            evicted: Cell::new(false),
            loaded: Cell::new(false),
            waker: Cell::new(None),
            pages: Cell::new(None),
            login_failed: Cell::new(None),
        });
        let mut all = CLIENTS.get();
        if all.len() <= at {
            all.resize(at + 1, None);
        }
        all[at] = Some(state.clone());
        Some(Self(state))
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        CLIENTS.get()[self.0.conn.fd() as usize] = None;
    }
}

async fn serve(listed: Listed, info: Info) {
    let env = Env {
        client: listed.0.clone(),
        port: info.port,
    };
    let (mut rd, mut wr) = (Reader(env.client.clone()), Writer(env.client.clone()));
    wsos_gateway::run(&env, &mut rd, &mut wr, info).await;
}

#[derive(Clone, Copy)]
enum Admission {
    None,
    Waiting,
    Done(Admitted),
}

pub struct State {
    conn: Conn,
    pub setup: Rc<Setup>,
    /// Что ядро сказало о последнем запросе.
    begun: Cell<Begun>,
    /// Начало запроса, мкс.
    start: Cell<u64>,
    /// Итог, который уйдёт ядру в конце запроса.
    pub report: RefCell<Report>,
    /// Окно проверки скорости клиента: сколько ждали места, мкс, и сколько
    /// байт отдали.
    blocked: Cell<(u64, u64)>,
    admission: Cell<Admission>,
    /// Ответ долгий: место у программы отпускается до его конца.
    long: Cell<bool>,
    /// Место долгого ответа отдано другому.
    evicted: Cell<bool>,
    /// Порция файла хранилища прочитана с диска.
    loaded: Cell<bool>,
    /// Ждёт допуска, вытеснения или порции файла: сразу двух не бывает.
    waker: Cell<Option<Waker>>,
    /// Блок (сервер и `location`), чьи страницы ошибок получит этот запрос;
    /// `None` — короткий ответ: их нет или спрашивает не браузер.
    pub pages: Cell<Option<(usize, Option<usize>)>>,
    /// Запрос несёт пароль, и этот код ответа программы значит, что он неверен.
    pub login_failed: Cell<Option<u16>>,
}

impl State {
    pub fn call(&self, op: Op, a: u64, buf: &mut [u8]) -> i64 {
        sys::call(op, self.conn.fd(), a, buf)
    }

    /// Действие `op` об адресе.
    pub fn about(&self, op: Op, addr: IpAddr, port: u16) -> i64 {
        let mut buf = [0; 20];
        let mut p = Put::new(&mut buf);
        p.addr(addr);
        p.u32(port.into());
        self.call(op, 0, &mut buf)
    }

    /// Адрес, по которому считать лимиты клиента, и свободен ли он от них.
    pub fn limits(&self) -> (IpAddr, bool) {
        let begun = self.begun.get();
        (begun.key, begun.trusted)
    }

    /// Ждёт флага, который ставит событие ядра.
    async fn raised(&self, flag: &Cell<bool>) {
        poll_fn(|cx| {
            if flag.get() {
                return Poll::Ready(());
            }
            self.waker.set(Some(cx.waker().clone()));
            Poll::Pending
        })
        .await
    }

    /// Отдаёт клиенту байты вызовом `write` (`None` — места пока нет). Клиент,
    /// который не забирает ни байта или забирает слишком медленно,
    /// отключается: иначе он держал бы соединение и канал к программе.
    async fn push(
        &self,
        mut write: impl FnMut() -> Option<Result<usize, ()>>,
    ) -> Result<usize, ()> {
        let s = &self.setup.settings;
        let slow = || {
            count(Metric::ConnSlow);
            Err(())
        };
        let mut from = None;
        let sent = loop {
            if let Some(done) = write() {
                break done?;
            }
            let from = *from.get_or_insert_with(clock::now_us);
            let late = clock::sleep_until(from + s.send_stall_ms * 1000);
            if let Either::Second(()) = select(self.conn.room(), late).await {
                return slow();
            }
        };
        let (mut blocked_us, mut bytes) = self.blocked.get();
        bytes += sent as u64;
        if let Some(from) = from {
            blocked_us += clock::now_us().saturating_sub(from);
            if blocked_us >= s.send_rate_window_ms * 1000 {
                if bytes < s.min_send_rate * blocked_us / 1_000_000 {
                    return slow();
                }
                (blocked_us, bytes) = (0, 0);
            }
        }
        self.blocked.set((blocked_us, bytes));
        Ok(sent)
    }

    fn wake(&self) {
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }

    fn instance(&self) -> Option<(u16, u32)> {
        match self.admission.get() {
            Admission::Done(Admitted::Instance { port, generation }) => Some((port, generation)),
            _ => None,
        }
    }

    /// Итог запроса — ядру.
    fn finish(&self) {
        let mut buf = [0; Report::SIZE];
        let mut report = self.report.take();
        report.counts = counts::take();
        report.put(&mut Put::new(&mut buf));
        let tight = self.call(Op::Finish, 0, &mut buf) == 1;
        if let Some((port, _)) = self.instance()
            && tight
        {
            upstream::make_room(port);
        }
        self.admission.set(Admission::None);
        self.long.set(false);
    }
}

struct Reader(Rc<State>);

impl Read for Reader {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        self.0.conn.read(buf).await
    }
}

struct Writer(Rc<State>);

impl Write for Writer {
    async fn write(&mut self, data: &[u8]) -> Result<usize, ()> {
        self.0.push(|| self.0.conn.try_write(data, false)).await
    }

    async fn write_more(&mut self, data: &[u8]) -> Result<usize, ()> {
        self.0.push(|| self.0.conn.try_write(data, true)).await
    }

    /// Доставку остатка доводит ядро, и после закрытия тоже.
    async fn flush(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

pub struct Traced {
    client: Rc<State>,
    method: Method,
    h2: bool,
    connection: u64,
    context: Option<TraceContext>,
}

impl Trace for Traced {
    fn context(&self) -> Option<&TraceContext> {
        self.context.as_ref()
    }

    fn request(&mut self, client: IpAddr, target: &[u8]) {
        let mut buf = [0; 32 + MAX_TARGET];
        let begin = Begin {
            method: self.method,
            h2: self.h2,
            client,
            connection: self.connection,
            target,
        };
        let mut p = Put::new(&mut buf);
        begin.put(&mut p);
        let len = p.len();
        self.client.start.set(clock::now_us());
        self.client.call(Op::Begin, len as u64, &mut buf);
        let begun = Begun::get(&buf).unwrap_or_default();
        self.context = begun.id.map(|(id, sampled)| {
            let mut span = [0; 8];
            span.copy_from_slice(&id[8..]);
            TraceContext::new(id, span, sampled)
        });
        self.client.begun.set(begun);
        // Программа могла сбросить кэш до этого запроса.
        if begun.events {
            events();
        }
    }

    fn mark(&self, phase: Phase) {
        let us = clock::now_us().saturating_sub(self.client.start.get());
        let at = u32::try_from(us).unwrap_or(u32::MAX);
        self.client.report.borrow_mut().mark(phase, at);
    }

    fn tls_connection(&mut self, number: u64) {
        self.connection = number;
    }

    fn finish(self, status: Option<u16>, completed: bool) {
        self.client.report.borrow_mut().status = Some((status, completed));
        self.client.finish();
    }
}

/// Место запроса в контуре.
pub struct Ticket(Rc<State>);

impl Flight for Ticket {
    fn set_outcome(&mut self, outcome: Outcome) {
        if self.0.long.get()
            && let Outcome::Ok { rtt_us } = outcome
        {
            self.0.call(Op::Release, rtt_us, &mut []);
        }
        self.0.report.borrow_mut().outcome = outcome.into();
    }

    fn received(&mut self) {
        self.0.call(Op::Received, 0, &mut []);
    }
}

/// Запрос ждёт допуска; сброс — больше не ждёт.
struct Waits<'a>(&'a State);

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        if matches!(self.0.admission.get(), Admission::Waiting) {
            self.0.admission.set(Admission::None);
            self.0.call(Op::Cancel, 0, &mut []);
        }
    }
}

pub struct Place(u16);

impl Instance for Place {
    fn port(&self) -> u16 {
        self.0
    }
}

/// Место долгого ответа или туннеля.
pub struct Slot(Rc<State>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.call(Op::SlotDrop, 0, &mut []);
    }
}

pub struct Env {
    client: Rc<State>,
    /// Порт входной точки.
    port: u16,
}

impl Env {
    /// `long` — канал долгого ответа, `None` — туннель.
    /// `addr` — чей: за балансировщиком его адрес один на всех клиентов.
    fn slot(&self, long: Option<&Channel>, addr: IpAddr) -> Result<Slot, u16> {
        self.client.evicted.set(false);
        let a = long.map_or(0, |up| u64::from(up.fd()) << 1 | 1);
        let mut buf = [0; 16];
        Put::new(&mut buf).addr(addr);
        match self.client.call(Op::Slot, a, &mut buf) {
            0 => {
                self.client.long.set(long.is_some());
                Ok(Slot(self.client.clone()))
            }
            code => Err(u16::try_from(code).unwrap_or(503)),
        }
    }
}

impl wsos_gateway::Env for Env {
    type Up = Channel;
    type Trace = Traced;
    type Client = ();
    type Flight = Ticket;
    type Instance = Place;
    type Fill = FillGuard;
    type Hit = Hit;
    type Slot = Slot;
    type Hold = ConnGuard;
    type File = File;

    fn config(&self) -> &Config {
        &self.client.setup.config
    }

    fn now_us(&self) -> u64 {
        clock::now_us()
    }

    fn sleep_until(&self, deadline_us: u64) -> impl Future<Output = ()> {
        clock::sleep_until(deadline_us)
    }

    fn count(&self, metric: Metric) {
        count(metric);
    }

    fn peer_gone(&self) -> impl Future<Output = ()> {
        self.client.conn.gone()
    }

    fn peer_gone_now(&self) -> bool {
        self.client.conn.gone_now()
    }

    fn should_yield(&self) -> bool {
        self.client.begun.get().should_yield
    }

    fn under_pressure(&self) -> bool {
        self.client.begun.get().pressure
    }

    fn client_connected(&self, addr: IpAddr, port: u16) -> Option<()> {
        (self.client.about(Op::Proxied, addr, port) == 0).then_some(())
    }

    fn client_alive(&self, (): ()) -> bool {
        self.client.call(Op::Alive, 0, &mut []) == 1
    }

    fn set_client(&self, addr: IpAddr) {
        self.client.about(Op::Client, addr, 0);
    }

    fn trusted_proxy(&self, addr: IpAddr) -> bool {
        self.client.about(Op::TrustedProxy, addr, 0) == 1
    }

    fn client_banned(&self, addr: IpAddr) -> bool {
        self.client.about(Op::Banned, addr, 0) == 1
    }

    fn signal_bad_request(&self, client: IpAddr) {
        self.client.about(Op::BadRequest, client, 0);
    }

    fn admit_addr(&self, _: IpAddr) -> Result<(), u32> {
        match self.client.begun.get().retry_s {
            0 => Ok(()),
            s => Err(s),
        }
    }

    /// Кончается куча ядра или память процесса.
    fn heap_low(&self) -> bool {
        let (used, _) = HEAP.usage();
        let own = used.saturating_sub(cache::memory()) as u64;
        self.client.begun.get().heap_low || own > self.client.setup.settings.memory / 2
    }

    fn healthy(&self) -> bool {
        self.client.call(Op::Healthy, 0, &mut []) == 1
    }

    fn deadline(&self) -> Deadline {
        let s = &self.client.setup.settings;
        match (s.deadline_ms, s.deadline_set) {
            (0, _) => Deadline::Off,
            (ms, 0) => Deadline::Default(ms),
            (ms, _) => Deadline::Set(ms),
        }
    }

    fn unix_ms(&self) -> u64 {
        clock::unix_ms()
    }

    fn trace(&self, method: Method, h2: bool) -> Option<Traced> {
        Some(Traced {
            client: self.client.clone(),
            method,
            h2,
            connection: 0,
            context: None,
        })
    }

    fn record(&self, duration_us: u64, ok: bool) {
        self.client.report.borrow_mut().timed = Some((duration_us, ok));
    }

    fn domains(&self) -> bool {
        !self.client.setup.manifest.servers.is_empty()
    }

    async fn decide(
        &self,
        request: &Request,
        head: &[u8],
        scheme: wsos_gateway::Scheme<'_>,
        client: IpAddr,
    ) -> Decision {
        self.client.pages.set(None);
        self.client.login_failed.set(None);
        let decision = domains::decide(&self.client, self.port, request, head, scheme, client).await;
        if let Decision::Proxy(p) = &decision {
            self.client.report.borrow_mut().target = p.port;
        }
        decision
    }

    fn notice(&self, target: u16, request: &Request) -> Option<(Vec<u8>, bool)> {
        if !self.client.begun.get().notice {
            return None;
        }
        let keep = request.keep_alive && matches!(request.body, Body::None | Body::Length(0));
        let head = request.method == Method::Head;
        let mut page = alloc::vec![0; MAX_BUF];
        let flags = u64::from(keep) | u64::from(head) << 1 | u64::from(target) << 2;
        let n = self.client.call(Op::Notice, flags, &mut page);
        page.truncate(n.max(0) as usize);
        (!page.is_empty()).then_some((page, keep))
    }

    async fn error_page(&self, code: u16) -> Option<Vec<u8>> {
        let block = self.client.pages.get()?;
        assets::error_page(&self.client, block, code).await
    }

    fn answered(&self, _: u16, status: Option<u16>, error: bool) {
        let mut report = self.client.report.borrow_mut();
        report.answered = Some(error);
        report.login_failed = status.is_some() && status == self.client.login_failed.get();
    }

    async fn cache_lookup(
        &self,
        request: &Request,
        head: &[u8],
        up: &Upstream<'_>,
        target: u16,
        h2: bool,
        wait: Wait,
        stale_on_error: u32,
    ) -> Option<Found> {
        let key = cache::key(request, head, up.proto, target, self.client.begun.get().epoch, stale_on_error)?;
        if request.method == Method::Head {
            return Some(Found::Hit(cache::peek(&key)?));
        }
        let deadline_us = clock::now_us() + wait.header_ms * 1000;
        let found = cache::lookup(&key, deadline_us, |guard| {
            refresh(self.port, (request, head, up, h2), target, wait, guard)
        });
        Some(found.await)
    }

    fn hit_head(&self, hit: &Hit, keep: bool) -> Vec<u8> {
        hit.head(keep)
    }

    fn hit_body<'a>(&self, hit: &'a Hit) -> impl Iterator<Item = &'a [u8]> {
        hit.body()
    }

    fn hit_renew(&self, hit: &mut Hit) -> bool {
        hit.renew()
    }

    /// Проверено на серверах этих сред; у `python`, `native` и прочих сервер
    /// может быть любым (`http.server` тело не дочитывает).
    fn drains(&self, target: u16) -> bool {
        const DRAIN: [&str; 6] = ["bun", "node", "go", "php", "frankenphp", "ruby"];
        let programs = &self.client.setup.manifest.programs;
        let program = programs.iter().find(|p| p.port == Some(target));
        program.is_some_and(|p| DRAIN.contains(&p.process.profile.name))
    }

    fn stores(&self, target: u16) -> bool {
        let programs = &self.client.setup.manifest.programs;
        programs
            .iter()
            .any(|p| p.port == Some(target) && p.process.files)
    }

    fn sandboxes(&self, target: u16) -> bool {
        let programs = &self.client.setup.manifest.programs;
        !programs
            .iter()
            .any(|p| p.port == Some(target) && !p.files_sandbox)
    }

    /// Путь ядро прочло в том же ответе само: слову процесса оно не верит.
    fn stored(&self, up: &Channel, _: &str) -> Result<Option<accel::Found<File>>, Stop> {
        assets::stored(&self.client, up.fd())
    }

    fn relays(&self) -> bool {
        true
    }

    async fn arrived(&self, up: &Channel) {
        up.conn().filled().await;
    }

    async fn relay(&self, up: &Channel, max: u64) -> Result<Option<usize>, ()> {
        let client = &self.client;
        let empty = Cell::new(false);
        let once = || {
            let done = up.conn().relay(&client.conn, max)?;
            Some(done.map(|n| {
                empty.set(n.is_none());
                n.unwrap_or(0)
            }))
        };
        let n = client.push(once).await?;
        Ok((!empty.get()).then_some(n))
    }

    async fn send_file<W: Write>(
        &self,
        wr: &mut W,
        mut head: &[u8],
        file: &File,
        mut range: Range<u64>,
    ) -> Result<(), Stop> {
        const FIELDS: usize = 20;
        while head.len() > MAX_BUF - FIELDS {
            let n = wr.write(head).await.map_err(|()| Stop::Close)?;
            head = &head[n..];
        }
        let client = &self.client;
        let mut buf = alloc::vec![0; FIELDS + head.len()];
        while !head.is_empty() || !range.is_empty() {
            client.loaded.set(false);
            let mut p = Put::new(&mut buf);
            p.u64(range.start);
            p.u64(range.end);
            p.u32(head.len() as u32);
            p.bytes(head);
            let len = p.len();
            let send = || {
                let call = |fd| sys::call(Op::Send, fd, file.0.into(), &mut buf[..len]);
                Some(match client.conn.send(call)? {
                    // Порции на диске ещё нет: её ждут ниже.
                    n if n == -EINPROGRESS => Ok(0),
                    n => usize::try_from(n).map_err(|_| ()),
                })
            };
            let n = client.push(send).await.map_err(|()| Stop::Close)?;
            if n == 0 {
                client.raised(&client.loaded).await;
                continue;
            }
            let of_head = n.min(head.len());
            head = &head[of_head..];
            range.start += (n - of_head) as u64;
        }
        Ok(())
    }

    fn websocket(&self, client: IpAddr) -> Result<Slot, u16> {
        self.slot(None, client)
    }

    fn stream(&self, up: &Channel, client: IpAddr) -> Result<Slot, u16> {
        self.slot(Some(up), client)
    }

    fn stream_alive(&self, _: &Slot) -> bool {
        self.client.call(Op::Touch, 0, &mut []) == 1
    }

    fn stream_evicted(&self, _: &Slot) -> impl Future<Output = ()> {
        self.client.raised(&self.client.evicted)
    }

    async fn acquire(&self, target: u16, _: IpAddr, upload: bool) -> Result<Ticket, Stop> {
        let mut buf = [0; Admitted::SIZE];
        let ask = u64::from(target) | if upload { UPLOAD } else { 0 };
        let ret = self.client.call(Op::Open, ask, &mut buf);
        let done = if ret == -EINPROGRESS {
            self.client.admission.set(Admission::Waiting);
            let _waits = Waits(&self.client);
            poll_fn(|cx| match self.client.admission.get() {
                Admission::Done(done) => Poll::Ready(done),
                _ => {
                    self.client.waker.set(Some(cx.waker().clone()));
                    Poll::Pending
                }
            })
            .await
        } else {
            Admitted::get(&mut Get(&buf))
                .filter(|_| ret == 0)
                .ok_or(Stop::Close)?
        };
        self.client.admission.set(Admission::Done(done));
        match done {
            Admitted::Instance { .. } => Ok(Ticket(self.client.clone())),
            Admitted::Refused { status, retry_s } => {
                let reason = match status {
                    429 => "Too Many Requests",
                    502 => "Bad Gateway",
                    504 => "Gateway Timeout",
                    _ => "Service Unavailable",
                };
                let retry = Some(retry_s).filter(|&s| s != 0);
                Err(Stop::Error(status, reason, retry))
            }
        }
    }

    async fn instance(&self, target: u16) -> Place {
        Place(self.client.instance().map_or(target, |(port, _)| port))
    }

    fn idle_take(&self, port: u16) -> Option<Channel> {
        let (_, generation) = self.client.instance()?;
        upstream::take(
            port,
            generation,
            self.client.setup.settings.upstream_idle_ms * 1000,
        )
    }

    fn idle_put(&self, port: u16, up: Channel, had_body: bool) {
        // Каналу, где ядро больше не верит ответам (`wsos_http1::Exchanges`),
        // файлов `/files` не дадут: следующий запрос возьмёт новый.
        let programs = &self.client.setup.manifest.programs;
        let stores = |p: &wsos_manifest::Program| {
            p.process.files && p.port.is_some_and(|base| (base..base + p.instances).contains(&port))
        };
        if programs.iter().any(stores) && (had_body || !up.is_believed()) {
            return;
        }
        // Программа ответила, не забрав тело: его остаток она прочла бы как
        // начало следующего, чужого запроса.
        if had_body && !up.all_taken() {
            return;
        }
        let s = &self.client.setup.settings;
        upstream::put(
            port,
            up,
            s.upstream_idle as usize,
            s.upstream_idle_ms * 1000,
        );
    }

    async fn connect(&self, port: u16) -> Result<Channel, Stop> {
        let mut buf = [0; 4];
        let ret = self.client.call(Op::Connect, 0, &mut buf);
        if ret < 0 {
            return Err(match ret {
                -503 => Stop::Error(503, "Service Unavailable", Some(1)),
                _ => Stop::Error(502, "Bad Gateway", None),
            });
        }
        let limit = self.client.setup.settings.upstream_idle as usize;
        if ret >> 32 != 0 || upstream::many(port, limit) {
            upstream::make_room(port);
        }
        // С допуска выпуск мог смениться: и запрос, и канал — нынешнего.
        let generation = u32::from_le_bytes(buf);
        self.client.admission.set(Admission::Done(Admitted::Instance { port, generation }));
        Ok(Channel::new(ret as u32, generation))
    }

    /// Четверть памяти процесса: при половине он уже закрывает соединения.
    fn body_memory(&self, bytes: usize, take: bool) -> bool {
        static HELD: Local<usize> = Local::new(0);
        let mut held = HELD.get();
        if !take {
            *held -= bytes;
            return true;
        }
        let fits = (*held + bytes) as u64 <= self.client.setup.settings.memory / 4;
        if fits {
            *held += bytes;
        }
        fits
    }

    fn suspect(&self, _: u16, ok: bool) {
        self.client.report.borrow_mut().suspect = Some(ok);
    }

    /// Соединения дальше ведёт ядро; у процесса остаются пустые дескрипторы.
    async fn tunnel(&self, up: &Channel, _: Option<&Slot>) {
        self.client.finish();
        self.client.call(Op::Tunnel, up.fd().into(), &mut []);
    }
}

impl Env {
    /// Соединение без клиента: запрос от имени самой машины.
    pub fn of(listed: &Listed, port: u16) -> Self {
        Self {
            client: listed.0.clone(),
            port,
        }
    }
}

/// Запрос клиента, по которому обновляется ответ.
type Asked<'a> = (&'a Request, &'a [u8], &'a Upstream<'a>, bool);

/// Обновляет устаревший ответ в фоне (`stale-while-revalidate`): тот же запрос
/// к программе от имени самой машины, ответ — в кэш.
fn refresh(
    port: u16,
    (request, head, up, h2): Asked<'_>,
    target: u16,
    wait: Wait,
    guard: FillGuard,
) {
    let fd = sys::call(Op::Local, 0, port.into(), &mut []);
    let Ok(fd) = u32::try_from(fd) else { return };
    let Some(listed) = Listed::new(Conn::new(fd), false) else {
        return;
    };
    let env = Env {
        client: listed.0.clone(),
        port,
    };
    let Some(mut trace) = env.trace(request.method, h2) else {
        return;
    };
    trace.request(LOOPBACK, request.target(head));
    let up = Upstream {
        keep_alive: false,
        http11: false,
        ..*up
    };
    let mut out = Vec::new();
    request.write_upstream_traced(head, &up, trace.context(), &mut out);
    wsos_gateway::conditional::drop_conditions(&mut out);
    wsos_httpd::task::spawn(async move {
        let _listed = listed;
        count(Metric::CacheRefreshes);
        let completed = fetch(&env, target, &out, wait, guard, trace.context().is_some()).await;
        if completed.is_err() {
            count(Metric::CacheRefreshFailed);
        }
        trace.finish(None, completed.is_ok());
    });
}

async fn fetch(
    env: &Env,
    target: u16,
    request: &[u8],
    wait: Wait,
    guard: FillGuard,
    traced: bool,
) -> Result<(), ()> {
    let mut ticket = env.acquire(target, LOOPBACK, false).await.map_err(|_| ())?;
    let port = env.instance(target).await.port();
    let up = match env.connect(port).await {
        Ok(up) => up,
        Err(e) => {
            // 503 — места не нашлось до программы: ей не в вину.
            if !matches!(e, Stop::Error(503, ..)) {
                ticket.set_outcome(Outcome::Failed);
            }
            return Err(());
        }
    };
    count(Metric::Upstream);
    let mut late = false;
    let result = exchange(env, &up, request, wait, guard, traced, &mut late).await;
    ticket.set_outcome(match result {
        Ok(rtt_us) => Outcome::Ok { rtt_us },
        Err(()) if late => Outcome::Ignore,
        Err(()) => Outcome::Failed,
    });
    // Обмен прерван (срок, ошибка): программа узнаёт сразу (RST).
    if result.is_err() {
        up.reset();
    }
    result.map(|_| ())
}

/// Ответ программы в кэш. Возвращает, за сколько мкс она ответила.
async fn exchange(
    env: &Env,
    up: &Channel,
    request: &[u8],
    wait: Wait,
    mut guard: FillGuard,
    traced: bool,
    late: &mut bool,
) -> Result<u64, ()> {
    // Программа, которая не читает, не держит место контура без срока.
    let written = clock::sleep_until(clock::now_us() + wait.header_ms * 1000);
    let send = async {
        let mut rest = request;
        while !rest.is_empty() {
            let n = up.write(rest).await?;
            rest = &rest[n..];
        }
        Ok(())
    };
    match select(send, written).await {
        Either::First(sent) => sent?,
        Either::Second(()) => return Err(()),
    }
    let sent_at = clock::now_us();
    let config = env.config();
    // Срок, как у запроса клиента: обновление не держит место контура дольше;
    // по жёсткому сроку — не сбой экземпляра.
    let deadline = sent_at + wait.header_ms * 1000;
    let mut buf = Vec::new();
    let mut chunk = alloc::vec![0; 16 * 1024];
    let (response, end) = loop {
        let mut scan = wsos_http1::HeadScan::default();
        let end = loop {
            if let Some(n) = scan.scan(&buf).map_err(|_| ())? {
                break n;
            }
            let Some(got) = read_until(deadline, up, &mut chunk).await else {
                if wait.hard {
                    *late = true;
                    count(Metric::DeadlineExceeded);
                }
                return Err(());
            };
            buf.extend_from_slice(&chunk[..got?]);
        };
        let response = wsos_http1::parse_response(&buf[..end], Method::Get).map_err(|_| ())?;
        if !response.informational() {
            break (response, end);
        }
        buf.drain(..end);
    };
    let rtt_us = clock::now_us() - sent_at;
    let Some(mut capture) = guard.capture(&response, &buf[..end], traced, up.generation()) else {
        return Ok(rtt_us);
    };
    let Body::Length(mut left) = response.body else {
        return Ok(rtt_us);
    };
    let page = source::suspect(&response, &buf[..end]);
    let mut shown = source::named(&response, &buf[..end])
        || page && source::shown(&response, &buf[end..]) == Some(true);
    let body = &buf[end..];
    capture.push(body);
    left = left.saturating_sub(body.len() as u64);
    while left > 0 {
        let want = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let deadline = clock::now_us() + config.response_timeout_ms * 1000;
        let n = read_until(deadline, up, &mut chunk[..want]).await;
        let n = n.ok_or(())??;
        capture.push(&chunk[..n]);
        left -= n as u64;
        if page && !shown && buf.len() - end < source::LOOK {
            buf.extend_from_slice(&chunk[..n.min(source::LOOK)]);
            shown = source::shown(&response, &buf[end..]) == Some(true);
        }
    }
    // Исходник вместо страницы в кэш не попадает: оттуда ушёл бы клиентам.
    if shown {
        count(Metric::SourceWithheld);
        return Ok(rtt_us);
    }
    guard.store(capture);
    Ok(rtt_us)
}

/// Чтение ответа до срока; конец потока — ошибка.
async fn read_until(deadline: u64, up: &Channel, buf: &mut [u8]) -> Option<Result<usize, ()>> {
    match select(up.read(buf), clock::sleep_until(deadline)).await {
        Either::First(Ok(0)) => Some(Err(())),
        Either::First(n) => Some(n),
        Either::Second(()) => None,
    }
}
