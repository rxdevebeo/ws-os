//! Манифест образа в ядре (этап 7, крейт `wsos-manifest`): программы,
//! экземпляры, разовые задания и политика каждого процесса — профиль
//! системных вызовов, порты, исходящие адреса, бюджеты.
//!
//! Манифест — раздел `manifest` ramdisk-контейнера (`tools/build.sh
//! MANIFEST=…`; без него `build.sh` синтезирует манифест из `WSOS_INIT` с
//! профилем `unrestricted` для сборок тестов). Ошибка в манифесте — в лог, и
//! ни одна программа не запускается: ядро не угадывает намерения.

use crate::net::tcp::Listen;
use crate::sync::IrqMutex;
use crate::user::{self, Process};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wsos_manifest::{Budget, Manifest, Profile, Rule, When};
use wsos_manifest::commands::{Code, Refusal};

static MANIFEST: IrqMutex<Option<&'static Manifest>> = IrqMutex::new("manifest", None);

/// Поколение выпуска, которое сейчас в работе (этап 15, сине-зелёная
/// подмена): ему входная точка отдаёт новые запросы, его файлы видят новые
/// процессы. При загрузке — 0, подмена выпуска на ходу (`swap.rs`) — следующее.
static LIVE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Поколение в работе.
pub fn live() -> u32 {
    LIVE.load(core::sync::atomic::Ordering::Acquire)
}

/// Новое поколение в работе (подмена, `swap.rs`). С ним меняется и
/// манифест, который отдаёт [`get`].
/// `back` — это возврат к прежнему поколению.
pub fn set_live(generation: u32, back: bool) {
    let next = MANIFESTS
        .lock()
        .iter()
        .find(|(g, _)| *g == generation)
        .map(|(_, t)| *t);
    let mut current = MANIFEST.lock();
    let old = LIVE.swap(generation, core::sync::atomic::Ordering::AcqRel);
    crate::net::pipe::changed();
    let Some(next) = next else { return };
    if current.is_some_and(|m| core::ptr::eq(m, next.manifest)) {
        return;
    }
    *current = Some(next.manifest);
    drop(current);
    crate::rules::adopt(next.manifest, generation, old, back);
    adopt(next);
}

/// Манифест и его текст. Не освобождаются: на манифест ссылаются процессы и
/// задачи надзора. Повторная выкатка того же текста памяти не берёт
/// ([`parsed`]).
#[derive(Clone, Copy)]
pub struct Parsed {
    pub text: &'static [u8],
    pub manifest: &'static Manifest,
}

static PARSED: IrqMutex<Vec<Parsed>> = IrqMutex::new("parsed manifests", Vec::new());
/// Манифесты поколений; поколение без записи — с тем, что в работе.
static MANIFESTS: IrqMutex<Vec<(u32, Parsed)>> = IrqMutex::new("generation manifests", Vec::new());

/// Разобранный манифест выпуска.
pub fn parsed(text: &[u8]) -> Result<Parsed, String> {
    if let Some(p) = PARSED.lock().iter().find(|p| p.text == text) {
        return Ok(*p);
    }
    let utf8 = core::str::from_utf8(text).map_err(|_| "manifest is not UTF-8")?;
    let m = Manifest::parse(utf8).map_err(|e| alloc::format!("manifest line {}: {}", e.line, e.msg))?;
    let p = Parsed {
        text: Box::leak(text.to_vec().into_boxed_slice()),
        manifest: Box::leak(Box::new(m)),
    };
    PARSED.lock().push(p);
    Ok(p)
}

/// Манифест в работе вместе с текстом.
pub fn current() -> Option<Parsed> {
    let m = get()?;
    let all = PARSED.lock();
    all.iter().find(|p| core::ptr::eq(p.manifest, m)).copied()
}

/// Поколение `generation` работает с манифестом `p`.
pub fn set_manifest(generation: u32, p: Parsed) {
    let mut all = MANIFESTS.lock();
    all.retain(|(g, _)| *g != generation);
    all.push((generation, p));
}

/// Имена программ и заданий всех поколений.
pub fn known_names() -> Vec<&'static str> {
    let all = MANIFESTS.lock();
    let of = |(_, p): &(u32, Parsed)| {
        let m = p.manifest;
        let programs = m.programs.iter().map(|p| p.process.name.as_str());
        programs.chain(m.jobs.iter().map(|j| j.process.name.as_str()))
    };
    all.iter().flat_map(of).collect()
}

/// Нынешний манифест, затем остальных поколений.
pub fn manifests() -> Vec<&'static Manifest> {
    let live = get();
    let all = MANIFESTS.lock();
    let others = all.iter().map(|(_, p)| p.manifest);
    let others = others.filter(|m| !live.is_some_and(|l| core::ptr::eq(l, *m)));
    live.into_iter().chain(others).collect()
}

/// Поколение освобождено.
pub fn forget_manifest(generation: u32) {
    MANIFESTS.lock().retain(|(g, _)| *g != generation);
}

/// Манифест поколения.
pub fn of(generation: u32) -> Option<&'static Manifest> {
    let own = MANIFESTS
        .lock()
        .iter()
        .find(|(g, _)| *g == generation)
        .map(|(_, p)| p.manifest);
    own.or_else(get)
}

/// В работе другой манифест: всё, что ядро держит отдельно от него.
/// Процессы нового поколения уже запущены по нему.
fn adopt(next: Parsed) {
    let m = next.manifest;
    crate::release::set_running_manifest(next.text);
    crate::tls::adopt(m);
    crate::signals::adopt(m);
    crate::tuning::set_defaults(&m.gateway);
    crate::gateway::ring3::settings_changed();
    crate::gateway::replaced();
    for port in m.public_ports() {
        crate::gateway::ensure(port);
        crate::gateway::set_per_ip(port);
    }
    if m.programs.iter().any(|p| p.port.is_some()) {
        crate::respcache::init(m.cache_mib.unwrap_or_else(crate::config::response_cache_mib));
        crate::gateway::ring3::widen();
    }
    crate::schedule::spawn(m);
    crate::audit::record(
        "manifest",
        &alloc::format!("live: {} programs, {} jobs", m.programs.len(), m.jobs.len()),
    );
    log!(
        "apps",
        "manifest replaced without a reboot: {} programs, {} jobs, {} servers",
        m.programs.len(),
        m.jobs.len(),
        m.servers.len()
    );
}

/// Поколения, заменённые новыми или не прошедшие подмену: их экземпляры
/// надзор не перезапускает.
static RETIRED: IrqMutex<Vec<u32>> = IrqMutex::new("retired generations", Vec::new());

pub fn retired(generation: u32) -> bool {
    RETIRED.lock().contains(&generation)
}

pub fn retire(generation: u32) {
    let mut r = RETIRED.lock();
    if !r.contains(&generation) {
        r.push(generation);
    }
}

/// Поколение снова может работать (`swap::revert`: возврат к прежнему).
pub fn unretire(generation: u32) {
    RETIRED.lock().retain(|&g| g != generation);
}

/// Программы с `replace = "stop-first"`: в каком поколении запущен их надзор.
/// Подмена, которой они не касаются, его не сменяет.
static SINGLE: IrqMutex<Vec<(String, u32)>> = IrqMutex::new("programs replaced in place", Vec::new());

/// Надзору программы `name`, начатому в поколении `generation`, пора
/// кончаться.
pub fn replaced(name: &str, generation: u32) -> bool {
    let single = || SINGLE.lock().iter().any(|(n, g)| n == name && *g == generation);
    retired(generation) && !single()
}

/// Процесс программы пережил своё поколение: подмена её не касалась.
pub fn kept(name: &str, generation: u32) -> bool {
    retired(generation) && SINGLE.lock().iter().any(|(n, g)| n == name && *g == generation)
}

/// Экземпляры, остановленные на время подмены, чтобы хватило памяти:
/// (имя, поколение).
static PARKED: IrqMutex<Vec<(String, u32)>> = IrqMutex::new("parked instances", Vec::new());
/// Поколения, которые начали с одного экземпляра программы; `true` — остальным
/// пока нет памяти.
static LEAN: IrqMutex<Vec<(u32, bool)>> = IrqMutex::new("lean generations", Vec::new());

pub fn parked(name: &str, generation: u32) -> bool {
    PARKED.lock().iter().any(|(n, g)| n == name && *g == generation)
}

/// Мягко останавливает экземпляр до [`unpark`].
pub async fn park(name: &str, port: Option<u16>, timeout_s: u32, generation: u32) {
    PARKED.lock().push((String::from(name), generation));
    if let Some(proc) = user::find_process_in(name, generation) {
        stop_process(&proc, port, timeout_s).await;
        // Сокеты закрывает последняя ссылка на процесс: с этой порт остался бы
        // открыт до конца ожидания ниже.
        drop(proc);
        if let Some(port) = port {
            // Порт закрывается чуть позже выхода процесса: до того запрос
            // попал бы в очередь остановленного экземпляра (502).
            let until = crate::time::uptime_us() + PORT_CLOSE_MS * 1000;
            while crate::net::pipe::listening_in(port, generation)
                && crate::time::uptime_us() < until
            {
                crate::timer::sleep_ms(STOP_POLL_MS).await;
            }
            if crate::net::pipe::listening_in(port, generation) {
                log!("apps", "WARNING: {name}: port {port} is still open after the stop");
            }
            crate::gateway::drain(port, false);
        }
    }
}

/// Сколько ждать закрытия порта остановленного экземпляра, мс.
const PORT_CLOSE_MS: u64 = 5_000;

/// Идёт подмена, при которой у программ по одному экземпляру.
pub fn one_instance() -> bool {
    !LEAN.lock().is_empty() || !PARKED.lock().is_empty()
}

pub fn unpark(generation: u32) {
    PARKED.lock().retain(|(_, g)| *g != generation);
}

/// Второй и следующие экземпляры поколения ждут памяти.
pub fn waits_for_memory(generation: u32) -> bool {
    LEAN.lock().contains(&(generation, true))
}

/// Память есть: остальные экземпляры поколения запускаются.
pub fn start_rest(generation: u32) {
    for (g, waits) in LEAN.lock().iter_mut() {
        *waits &= *g != generation;
    }
}

/// Поколение начинает с одного экземпляра (`on`) или уже работает всеми.
pub fn set_lean(generation: u32, on: bool) {
    let mut lean = LEAN.lock();
    lean.retain(|(g, _)| *g != generation);
    if on {
        lean.push((generation, true));
    }
}

/// Программу `name` сейчас остановят: её надзор не перезапустит её.
pub fn release_single(name: &str) {
    SINGLE.lock().retain(|(n, _)| n != name);
}

/// Поколения, у которых задание `before` не прошло при подмене, с именем
/// задания и кодом: подмена отменяется (при загрузке задание повторяется —
/// FAILURES П1).
static JOB_FAILED: IrqMutex<Vec<(u32, &'static str, i32)>> =
    IrqMutex::new("failed generations", Vec::new());

/// Первое не прошедшее задание поколения: имя и код.
pub fn job_failed(generation: u32) -> Option<(&'static str, i32)> {
    let failed = JOB_FAILED.lock();
    let first = failed.iter().find(|(g, ..)| *g == generation)?;
    Some((first.1, first.2))
}

/// Поколение освобождено: записи о его заданиях не нужны, а номера
/// поколений не повторяются — таблицы росли бы с каждой подменой. `RETIRED`
/// остаётся: опоздавшая задача не должна принять его за живое.
pub fn forget_generation(generation: u32) {
    JOB_FAILED.lock().retain(|(g, ..)| *g != generation);
    JOBS_DONE.lock().retain(|(g, _)| *g != generation);
    MIGRATED.lock().retain(|g| *g != generation);
}

/// Манифест есть, но не разобран: загрузка нездорова (`boot.rs`), пробный
/// выпуск с таким манифестом откатывается.
static MANIFEST_ERROR: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn manifest_error() -> bool {
    MANIFEST_ERROR.load(core::sync::atomic::Ordering::Acquire)
}

pub fn init(text: Option<&'static [u8]>) {
    let Some(text) = text else {
        log!("apps", "no manifest: no programs");
        return;
    };
    match parsed(text) {
        Ok(p) => {
            let m = p.manifest;
            log!(
                "apps",
                "manifest: {} programs, {} jobs",
                m.programs.len(),
                m.jobs.len()
            );
            for p in &m.programs {
                log!(
                    "apps",
                    "  {}: {} (profile {}{}{}{})",
                    p.process.name,
                    p.process.command.join(" "),
                    p.process.profile.name,
                    p.port
                        .map_or(String::new(), |port| alloc::format!(", port {port}")),
                    if p.instances > 1 {
                        alloc::format!(", {} instances", p.instances)
                    } else {
                        String::new()
                    },
                    if p.tls {
                        alloc::format!(", TLS on {}", m.tls_port)
                    } else {
                        String::new()
                    },
                );
            }
            set_manifest(0, p);
            crate::config::set_ssh_port(m.ssh_port);
            *MANIFEST.lock() = Some(m);
            crate::net::pipe::changed();
        }
        Err(e) => {
            MANIFEST_ERROR.store(true, core::sync::atomic::Ordering::Release);
            log!("apps", "ERROR: {e}: no programs");
        }
    }
}

pub fn get() -> Option<&'static Manifest> {
    *MANIFEST.lock()
}

/// Экземпляров у программы за входной точкой, у которой их больше всего.
pub fn most_instances() -> usize {
    let programs = get().map_or(&[][..], |m| &m.programs);
    let served = programs.iter().filter(|p| p.port.is_some());
    served.map(|p| usize::from(p.instances)).max().unwrap_or(1)
}

/// Экземпляров всех программ за входной точкой (без манифеста — 1).
pub fn instance_count() -> usize {
    get().map_or(1, |m| {
        m.programs
            .iter()
            .filter(|p| p.port.is_some())
            .map(|p| usize::from(p.instances))
            .sum::<usize>()
            .max(1)
    })
}

/// Внешний порт входной точки: базовый порт программы, а с доменами
/// (секции `server`) — только порт HTTP ядра.
pub fn is_gateway_port(port: u16) -> bool {
    get().is_some_and(|m| {
        if m.servers.is_empty() {
            m.programs.iter().any(|p| p.port == Some(port))
        } else {
            port == crate::domains::HTTP_PORT
        }
    })
}

fn claims(m: &Manifest, port: u16) -> bool {
    port == m.tls_port
        || m.instance_of(port).is_some()
        || m.programs.iter().any(|p| p.may_listen(port, m.tls_port))
}

/// Отдан ли порт манифестом программе: временным портом чужого сокета он не
/// бывает, иначе владелец не смог бы его занять.
pub fn is_claimed(port: u16) -> bool {
    get().is_some_and(|m| claims(m, port))
}

/// Порт входной точки или терминатора TLS перед ней.
pub fn is_front_port(port: u16) -> bool {
    is_gateway_port(port) || get().is_some_and(|m| m.tls_port == port)
}

/// Программы и задания, которых `outbound` пускает к порту `port` этой машины,
/// кроме самой `server`: им ядро держит место на этом порту
/// (`user::neighbours`). Правила консоли сюда не входят: такая программа
/// учитывается с первого соединения.
pub fn local_clients(server: &Policy, port: u16) -> Vec<String> {
    use core::net::{Ipv4Addr, Ipv6Addr};
    let Some(m) = server.manifest else {
        return Vec::new();
    };
    let mut own = crate::net::own::all();
    own.extend([IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    let host = |r: &wsos_manifest::Rule| match r.base() {
        wsos_manifest::Rule::Addr { net: Some(n), port: p } => {
            p.is_none_or(|p| p == port) && own.iter().any(|ip| n.contains(*ip))
        }
        _ => false,
    };
    m.processes()
        .filter(|p| p.name != server.name && p.outbound.iter().any(host))
        .map(|p| p.name.clone())
        .collect()
}

/// Порты экземпляров программы за внешним портом `port`.
pub fn instance_ports(port: u16) -> core::ops::Range<u16> {
    get()
        .and_then(|m| m.programs.iter().find(|p| p.port == Some(port)))
        .map_or(port..port + 1, |p| port..port + p.instances)
}

/// Область `/files` программы, чей экземпляр поколения `generation` на порту
/// `port`, если у неё есть это право: файлы оттуда входная точка шлёт сама
/// (`X-Accel-Redirect`). Поколение — того, кто ответит: пока новый выпуск не
/// слушает, отвечает прежний, а порт в новом манифесте бывает у другой программы.
pub fn files_area(port: u16, generation: u32) -> Option<alloc::string::String> {
    let m = of(generation)?;
    let process = &m.programs[m.instance_of(port)?.0].process;
    process.files.then(|| process.area.clone())
}

/// Имя процессов SSH в `ps`, логе и учёте процессора; в манифесте такого быть
/// не может (двоеточие).
pub const SSH_PROCESS: &str = "wsos:ssh";

/// Политика процесса: что ему можно.
pub struct Policy {
    /// Манифест, по которому процесс запущен: номер `program` — в нём (при
    /// подмене на ходу у нового поколения манифест свой).
    pub manifest: Option<&'static Manifest>,
    pub profile: Profile,
    /// Профиль после запечатывания (`seal` программы).
    pub sealed: Option<Profile>,
    /// Имя программы или задания манифеста: по нему — действующие исходящие
    /// (`rules.rs`, меняются с консоли); `outbound` — для процессов вне
    /// манифеста.
    pub name: String,
    pub outbound: Vec<Rule>,
    /// Пределы соединений по правилам (`outbound_conns_to`).
    pub conns_to: Vec<(Rule, u32)>,
    pub budget: Budget,
    /// Программа манифеста (для портов), `None` — задание или процесс вне
    /// манифеста.
    pub program: Option<usize>,
    /// Управляющий процесс (этап 8): пишет в `/sys/wsos`.
    pub control: Option<wsos_manifest::ControlMode>,
    /// Поколение выпуска (этап 15): чьи файлы программ процесс видит.
    pub generation: u32,
    /// Подмены путей (`fs::with_view`): процесс манифеста видит `/data` и
    /// `/tmp` как свои подкаталоги, чужого кода не видит, пишет только в
    /// подмены. `None` — всё дерево (процессы вне манифеста).
    pub binds: Option<wsos_tmpfs::Binds>,
    /// Счёт области `/data` (`fs::DataOwner`); `None` — вне манифеста.
    pub data: Option<alloc::sync::Arc<crate::fs::DataOwner>>,
    /// Область в хранилище `/files` (`files = true`).
    pub files: Option<alloc::sync::Arc<str>>,
    /// Область `/db` (`dbstore.rs`); `None` — программа его не видит.
    pub db: Option<Arc<str>>,
    /// `/data`, `/files` и `/db` — чужие и только для чтения
    /// (`data_read_only`).
    pub data_read_only: bool,
    /// Читает сведения о всей машине в `/sys/wsos` (`machine_stats`).
    pub machine_stats: bool,
    /// Каталог, в котором процесс начинает: существует, путь канонический.
    pub cwd: String,
    /// Вывод процесса — сюда, а не в лог (проверка конфига).
    pub capture: Option<Arc<IrqMutex<wsos_manifest::configs::Report>>>,
}

/// Как программа слушает порт.
pub enum ListenMode {
    /// Порт экземпляра: 127.0.0.1, снаружи — входная точка ядра.
    Instance,
    /// Порт терминатора TLS: снаружи напрямую.
    Tls,
    /// Только для этой машины.
    Local,
}

impl Policy {
    /// Без ограничений (программы `user-init` в сборках тестов).
    #[cfg_attr(not(feature = "user-init"), allow(dead_code))]
    pub fn unrestricted() -> Self {
        Self {
            manifest: get(),
            profile: Profile::unrestricted(),
            sealed: None,
            name: String::new(),
            outbound: Vec::new(),
            conns_to: Vec::new(),
            budget: Budget::DEFAULT,
            program: None,
            control: None,
            generation: live(),
            binds: None,
            data: None,
            files: None,
            db: None,
            data_read_only: false,
            machine_stats: true,
            cwd: String::from("/"),
            capture: None,
        }
    }

    /// Процесс SSH одного соединения (`ssh.rs`): вне манифеста и поколений
    /// выпуска — подмена выпуска его не завершает.
    pub fn ssh() -> Self {
        Self {
            manifest: get(),
            profile: Profile::ssh(),
            sealed: None,
            name: String::from(SSH_PROCESS),
            outbound: Vec::new(),
            conns_to: Vec::new(),
            budget: Budget {
                memory_mib: 4,
                kernel_heap_kib: 256,
                kernel_heap_shared: false,
                kernel_heap_grows: false,
                threads: 1,
                fds: 5,
                cpu_percent: 0,
                tmp_mib: 1,
                data_mib: 0,
                data_files: 0,
                files_mib: 0,
                files_count: 0,
                db_mib: 0,
                outbound_kib_s: 0,
                response_kib_s: 0,
                outbound_conns: 0,
                outbound_conns_min: 0,
            },
            program: None,
            control: None,
            generation: u32::MAX,
            binds: None,
            data: None,
            files: None,
            db: None,
            data_read_only: false,
            machine_stats: false,
            cwd: String::from("/"),
            capture: None,
        }
    }

    /// Программа манифеста, по которой запущен процесс.
    pub fn spec(&self) -> Option<&'static wsos_manifest::Program> {
        self.manifest?.programs.get(self.program?)
    }

    /// Процесс манифеста (программа или задание), по которому он запущен.
    pub fn declared(&self) -> Option<&'static wsos_manifest::Process> {
        self.manifest?.processes().find(|p| p.name == self.name)
    }

    /// Процесс HTTP входной точки (`gateway::ring3`).
    pub fn is_http(&self) -> bool {
        self.program.is_none() && self.name == crate::user::HTTP_PROCESS
    }

    pub fn is_ssh(&self) -> bool {
        self.program.is_none() && self.name == SSH_PROCESS
    }

    /// Предел памяти процесса, страниц (0 — нет): `memory_mib`, без ключа —
    /// доля машины ([`check_memory`]). Сборки тестов вне манифеста — без него.
    pub fn page_limit(&self) -> u64 {
        let mib = if self.name.is_empty() { self.budget.memory_mib } else { memory_mib(&self.budget) };
        u64::from(mib) * 256
    }

    /// Куча ядра на процесс, КиБ: `kernel_heap_kib`, без ключа у программы с
    /// портом — доля машины ([`check_memory`]).
    pub fn heap_kib(&self) -> u32 {
        heap_kib(&self.budget)
    }

    pub fn is_unrestricted(&self) -> bool {
        self.profile.is_unrestricted()
    }

    /// Читает ли процесс сведения о всей машине в `/sys/wsos`.
    pub fn sees_machine(&self) -> bool {
        self.machine_stats || self.control.is_some() || self.is_unrestricted()
    }

    /// Внешний порт программы (владелец её ответов в кэше, `respcache`).
    /// Клиент ACME порт имеет, но приложением не является: сбрасывать кэш
    /// сервера и банить клиентов ему незачем (аудит 2026-12-16, H10).
    pub fn app_port(&self) -> Option<u16> {
        let p = self.spec()?;
        p.port.filter(|_| !p.acme)
    }

    /// Можно ли слушать `port` и как. `Err` — порт не из манифеста программы.
    /// `bind` на порт `port` (не 0): порт другой программы манифеста —
    /// только тому, кому манифест его даёт. Иначе захваченная программа
    /// занимала бы порт соседа или терминатора TLS, пока тот
    /// перезапускается, — и тот не поднимался (аудит 2026-12-16, H10).
    /// Свободные порты — как прежде.
    pub fn may_bind(&self, port: u16) -> bool {
        if self.is_unrestricted() {
            return true;
        }
        let Some(m) = self.manifest else {
            return true;
        };
        !claims(m, port) || self.listen_mode(port).is_ok()
    }

    pub fn listen_mode(&self, port: u16) -> Result<ListenMode, ()> {
        let Some(m) = self.manifest else {
            return if self.is_unrestricted() {
                Ok(ListenMode::Local)
            } else {
                Err(())
            };
        };
        let mine = self.spec();
        let mode = if m.instance_of(port).is_some() {
            ListenMode::Instance
        } else if port == m.tls_port && m.programs.iter().any(|p| p.tls) {
            ListenMode::Tls
        } else {
            ListenMode::Local
        };
        if self.is_unrestricted() || mine.is_some_and(|p| p.may_listen(port, m.tls_port)) {
            Ok(mode)
        } else {
            Err(())
        }
    }

    /// Порт одного из нескольких экземпляров этой программы: занят другим —
    /// значит, программа слушает не `PORT`, а число из кода.
    pub fn shares_port(&self, port: u16) -> bool {
        self.spec().is_some_and(|p| {
            p.instances > 1 && (0..p.instances).any(|k| p.instance_port(k) == Some(port))
        })
    }

    /// Можно ли соединяться (или слать UDP) на `ip:port`. Терминатору TLS
    /// всегда можно во входную точку на своём адресе.
    /// Процесс — терминатор TLS манифеста (`tls = true`).
    pub fn is_tls_terminator(&self) -> bool {
        self.spec().is_some_and(|p| p.tls)
    }

    /// Программа обслуживает входную точку (порт или TLS): ей — своя доля
    /// кучи ядра (П9); задания и программы без порта делят другую.
    pub fn serves(&self) -> bool {
        match self.program {
            Some(_) => self.spec().is_some_and(|p| p.port.is_some() || p.tls),
            // Процесс вне манифеста (тесты без манифеста) — как прежде.
            None => self.name.is_empty() || self.manifest.is_none(),
        }
    }

    /// Процесс — `config_check`: имя у него как у программы, поэтому всё, что
    /// решают по имени (правила сети, учёт взломов, проба выпуска), его
    /// исключает.
    pub fn is_check(&self) -> bool {
        self.capture.is_some()
    }

    pub fn may_connect(&self, ip: IpAddr, port: u16) -> bool {
        // Проверке конфига сеть не нужна.
        if self.is_check() {
            return false;
        }
        if self.is_unrestricted() {
            return true;
        }
        if self.is_tls_terminator() && crate::net::primary() == Some(ip) && is_gateway_port(port) {
            return true;
        }
        // Свой внешний адрес машины — как петля: соединение с ним остаётся
        // внутри машины и попадает к соседям (`listen = "local"`) и на
        // доверенные служебные маршруты. Только правилом манифеста ровно на
        // этот адрес, не `*:порт` и не по имени (аудит 2026-12-16, H9).
        let ip = ip.to_canonical();
        if crate::net::own::is_own(ip) && !ip.is_loopback() {
            let network = crate::net::links::name_of(ip);
            return self.outbound.iter().any(|r| {
                r.network() == network
                    && matches!(r.base(), wsos_manifest::Rule::Addr { net: Some(n), port: p }
                    if n.is_host() && n.contains(ip) && p.is_none_or(|p| p == port))
            });
        }
        let dns = crate::net::dns_servers();
        if let Some(allowed) = crate::rules::outbound_allows(self, ip, port, &dns) {
            return allowed;
        }
        self.outbound
            .iter()
            .any(|r| crate::net::links::allows(r, ip, port, &dns, &crate::net::names::resolves))
    }
}

/// Почему программе нельзя отправить это DNS-серверу.
pub enum DnsDenied {
    /// Имени нет в её правилах.
    Name(String),
    /// Не обычный вопрос резолвера ([`wsos_manifest::dns::plain_question`]).
    Form,
}

impl Policy {
    /// Разрешённое [`Self::may_connect`] назначение `ip:port` и содержимое:
    /// к DNS-серверу по одному правилу `dns` — только вопросы об именах из
    /// правил программы, чтобы данные нельзя было вынести в имени. `data` —
    /// датаграмма или сообщение в потоке TCP.
    pub fn may_ask(&self, ip: IpAddr, port: u16, data: &[u8]) -> Result<(), DnsDenied> {
        use wsos_manifest::Rule;
        let servers = crate::net::dns_servers();
        if port != 53 || self.is_unrestricted() || !servers.contains(&ip.to_canonical()) {
            return Ok(());
        }
        let check = |rules: &[Rule]| {
            let free = rules.iter().any(|r| {
                !matches!(r, Rule::Dns)
                    && crate::net::links::allows(
                        r,
                        ip,
                        port,
                        &servers,
                        &crate::net::names::resolves,
                    )
            });
            if free {
                return Ok(());
            }
            let question = wsos_manifest::dns::plain_question(data);
            match question {
                None => Err(DnsDenied::Form),
                Some(name) if Rule::may_ask(rules, &name) => Ok(()),
                Some(name) => Err(DnsDenied::Name(name)),
            }
        };
        crate::rules::with_outbound(&self.name, self.generation, check).unwrap_or_else(|| check(&self.outbound))
    }
}

/// Есть ли имя `host` в правилах `outbound` манифеста или консоли
/// (FAILURES П11): таблица имён помнит только их — программа, спрашивающая
/// DNS о тысячах имён, не вытесняет имена чужих правил.
pub fn outbound_name(host: &str) -> bool {
    let named = |l: &[wsos_manifest::Rule]| {
        l.iter().any(|r| matches!(r.base(), wsos_manifest::Rule::Name { host: h, .. } if h.eq_ignore_ascii_case(host)))
    };
    get().is_some_and(|m| {
        m.programs.iter().any(|p| named(&p.process.outbound))
            || m.jobs.iter().any(|j| named(&j.process.outbound))
    }) || crate::rules::names_host(host)
}

/// Окружение процесса: базовое, из манифеста, от ядра.
fn env<'a>(
    p: &'a wsos_manifest::Process,
    extra: &[String],
) -> (Vec<String>, Vec<crate::vault::EnvAccess<'a>>) {
    let mut env = alloc::vec![
        String::from("PATH=/bin:/usr/bin"),
        alloc::format!("HOME={}", crate::fs::HOME),
        String::from("TERM=dumb")
    ];
    // Без него Bun и фреймворки Node отвечают на необработанное исключение
    // страницей разработки: стек и строки исходника — любому посетителю.
    // Профиль у них бывает и другой, поэтому решает и имя программы.
    let binary = p.command.first().and_then(|c| c.rsplit('/').next());
    if [Some(p.profile.name), binary]
        .into_iter()
        .flatten()
        .any(|name| matches!(name, "bun" | "node"))
    {
        env.push(String::from("NODE_ENV=production"));
    }
    // То же у Rails и Rack: без них — режим разработки, где страница ошибки
    // показывает исходник, параметры и переменные окружения.
    if p.profile.name == "ruby" {
        env.push(String::from("RAILS_ENV=production"));
        env.push(String::from("RACK_ENV=production"));
        // Кэш путей Bootsnap — в файлах выпуска: дописывать его нельзя (см.
        // ниже о Python). Кэш кода он при промахе пишет и с этим ключом.
        env.push(String::from("BOOTSNAP_READONLY=1"));
    }
    // Без готового байт-кода Python при первом импорте пишет `__pycache__`
    // рядом с модулем: в файлах выпуска это отказ и признак взлома
    // (`breach.rs`), а клиент того запроса — под подозрением.
    if p.profile.name == "python" {
        env.push(String::from("PYTHONDONTWRITEBYTECODE=1"));
    }
    // Свой предел шлюз делит между программами: сам он его не видит.
    if binary == Some("wsos-out") && p.budget.outbound_conns_min != 0 {
        env.push(alloc::format!("OUT_CONNS_MIN={}", p.budget.outbound_conns_min));
    }
    // Манифест и значения с консоли (`env set`, `envset.rs`).
    env.extend(crate::envset::env_for(p));
    // Секреты в окружении (`secret_env`): значения на момент запуска.
    let (secrets, accesses) = crate::vault::env_for(p);
    env.extend(secrets);
    env.extend(extra.iter().cloned());
    // Одно имя — одно значение, последнее: манифест переопределяет
    // базовые `PATH`/`HOME`/`TERM`, а переменные ядра (`extra`) — всё, что
    // раньше. Дубли давали программе два значения на выбор её libc (аудит
    // 2026-12-14, п. 3.4).
    let key = |e: &str| e.split_once('=').map_or(e, |(k, _)| k).len();
    let mut out: Vec<String> = Vec::with_capacity(env.len());
    for e in env {
        let k = &e[..key(&e)];
        match out.iter().position(|x| &x[..key(x)] == k) {
            // Прежнее значение могло быть секретом: затирается.
            Some(i) => drop(wsos_vault::Zeroizing::new(core::mem::replace(
                &mut out[i],
                e,
            ))),
            None => out.push(e),
        }
    }
    (out, accesses)
}

async fn start(
    m: &'static Manifest,
    p: &'static wsos_manifest::Process,
    name: &str,
    program: Option<usize>,
    extra: &[String],
    generation: u32,
) -> Result<Arc<Process>, user::elf::ElfError> {
    start_as(m, p, name, program, extra, generation, None).await
}

/// Проверка конфига вместо самой программы: права её, порты — нет.
struct Trial<'a> {
    command: &'a [String],
    configs: Vec<(String, Arc<str>)>,
    report: Arc<IrqMutex<wsos_manifest::configs::Report>>,
}

/// `config_check` программы с файлами `configs`: код возврата и вывод. Дольше
/// срока — `SIGKILL`, код 137.
pub async fn check_config(
    p: &'static wsos_manifest::Program,
    configs: Vec<(String, Arc<str>)>,
) -> Result<(i32, wsos_manifest::configs::Report), user::elf::ElfError> {
    use embassy_futures::select::{Either, select};
    use wsos_manifest::configs::{CHECK_TIMEOUT_S, Report};
    let m = get().ok_or(user::elf::ElfError::Unsupported("no manifest"))?;
    let generation = live();
    let name = alloc::format!("{}.check", p.process.name);
    let report = Arc::new(IrqMutex::new("config check", Report::new(p.config_check_error.clone())));
    let trial = Trial {
        command: &p.config_check,
        configs,
        report: report.clone(),
    };
    let mut extra = alloc::vec![String::from("WSOS_INSTANCE=0")];
    extra.extend(p.port.map(|port| alloc::format!("PORT={port}")));
    let started = start_as(m, &p.process, &name, None, &extra, generation, Some(trial)).await;
    let code = match &started {
        Ok(proc) => {
            let limit = crate::timer::sleep_ms(u64::from(CHECK_TIMEOUT_S) * 1000);
            let code = match select(proc.finished(), limit).await {
                Either::First(code) => code,
                Either::Second(()) => {
                    proc.kill();
                    proc.finished().await;
                    137
                }
            };
            proc.end_output();
            code
        }
        Err(_) => 0,
    };
    crate::fs::end_trial(generation, &name).await;
    started?;
    let report = core::mem::replace(&mut *report.lock(), Report::new(None));
    Ok((code, report))
}

async fn start_as(
    m: &'static Manifest,
    p: &'static wsos_manifest::Process,
    name: &str,
    program: Option<usize>,
    extra: &[String],
    generation: u32,
    trial: Option<Trial<'_>>,
) -> Result<Arc<Process>, user::elf::ElfError> {
    if held(m, p) {
        return Err(user::elf::ElfError::Unsupported("in quarantine"));
    }
    // `{PORT}` в `command` — порт экземпляра: `php -S` и другие серверы берут
    // адрес из аргументов, а не из окружения.
    let port = extra.iter().find_map(|e| e.strip_prefix("PORT="));
    let args: Vec<String> = trial
        .as_ref()
        .map_or(&p.command[..], |t| t.command)
        .iter()
        .map(|a| port.map_or_else(|| a.clone(), |port| a.replace("{PORT}", port)))
        .collect();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let (env_owned, secret_env) = env(p, extra);
    // Строки окружения с секретами затираются, когда процесс уже получил
    // свою копию (аудит 2026-12-14, п. 3.5).
    let env_owned = wsos_vault::Zeroizing::new(env_owned);
    let envp: Vec<&str> = env_owned.iter().map(String::as_str).collect();
    zone_present(&envp, generation)?;
    let checking = trial.is_some();
    let spec = program.map(|i| &m.programs[i]);
    let control = spec.and_then(|s| s.control);
    let sealed = spec
        .filter(|s| s.seal)
        .and_then(|prog| p.profile.sealed_keeping(&prog.seal_keep));
    let configs = match &trial {
        Some(t) => t.configs.clone(),
        None => crate::configs::for_process(m, &p.name, generation),
    };
    let binds = crate::fs::areas(generation, p, name, &configs, trial.is_some()).await.map_err(|_| {
        user::elf::ElfError::Unsupported(
            "no room for the /data and /tmp areas or no directory for writable",
        )
    })?;
    let cwd = match &p.workdir {
        None => String::from("/"),
        Some(dir) => match crate::fs::with_view(generation, Some(&binds), |t| t.lookup("/", dir, true)) {
            Ok(Ok((path, node))) if matches!(node.kind, crate::fs::Kind::Dir) => path,
            _ => return Err(user::elf::ElfError::Unsupported("workdir: no such directory")),
        },
    };
    let alone = m.areas().len() < 2;
    let (mib, files) = (p.budget.data_mib, p.budget.data_files);
    let data = crate::fs::limit_area(&p.area, mib, files, alone);
    let files = (p.files && trial.is_none()).then(|| {
        let sharing = m.files_areas().len();
        let b = &p.budget;
        crate::filestore::open_area(&p.area, b.files_mib, b.files_count, sharing)
    });
    let db = (p.db && trial.is_none()).then(|| {
        let sharing = m.db_areas().len();
        crate::dbstore::open_area(&p.area, p.budget.db_mib, sharing)
    });
    let policy = Policy {
        manifest: Some(m),
        profile: p.profile.clone(),
        sealed,
        name: p.name.clone(),
        outbound: p.outbound.clone(),
        conns_to: p.outbound_conns_to.clone(),
        budget: p.budget,
        program,
        control,
        generation,
        binds: Some(binds),
        data: Some(data),
        files,
        db,
        // У проверки конфига /data своя и пустая.
        data_read_only: p.data_read_only && trial.is_none(),
        machine_stats: p.machine_stats,
        cwd,
        capture: trial.map(|t| t.report),
    };
    if let Some(mode) = control {
        crate::tuning::control_started(mode);
    }
    #[cfg(feature = "slow-job-test")]
    if program.is_none() && !checking {
        crate::timer::sleep_ms(5_000).await;
    }
    // Пока готовились файлы, машина начала останавливаться или поколение
    // вывели: остановка этого задания не видела, и его запись попала бы в
    // последнюю фиксацию или в снимок. Дальше до запуска ожиданий нет.
    if program.is_none() && !checking && (user::shutting_down() || retired(generation)) {
        return Err(user::elf::ElfError::Unsupported("stopping"));
    }
    let proc = user::spawn_path_with(name, argv[0], &argv, &envp, policy, &secret_env)?;
    // Карантин мог начаться, пока процесс создавался, и его не увидеть.
    if held(m, p) {
        proc.kill();
    }
    Ok(proc)
}

/// Программа или задание не запускается: карантин (`quarantine.rs`).
fn held(m: &'static Manifest, p: &'static wsos_manifest::Process) -> bool {
    crate::quarantine::on(&p.name)
        || m.jobs
            .iter()
            .any(|j| core::ptr::eq(&j.process, p) && crate::quarantine::holds(m, j))
}

/// Пояс из `TZ` (ключ `timezone`, `env`, `env set`) есть в rootfs. Без файла
/// libc молча живёт в UTC, а `zoneinfo` Python падает — лучше не запускать.
/// Строки POSIX вида `MSK-3` (есть цифра, нет `/`) файла не требуют.
fn zone_present(envp: &[&str], generation: u32) -> Result<(), user::elf::ElfError> {
    let Some(tz) = envp.iter().find_map(|e| e.strip_prefix("TZ=")) else {
        return Ok(());
    };
    let name = tz.strip_prefix(':').unwrap_or(tz);
    let posix =
        !tz.starts_with(':') && !name.contains('/') && name.bytes().any(|b| b.is_ascii_digit());
    if name.is_empty() || posix {
        return Ok(());
    }
    if !wsos_manifest::timezone_ok(name) {
        return Err(user::elf::ElfError::Unsupported(
            "TZ: invalid zone name in /usr/share/zoneinfo",
        ));
    }
    let path = alloc::format!("/usr/share/zoneinfo/{name}");
    match crate::fs::lookup(generation, "/", &path, true) {
        Ok((_, node)) if matches!(node.kind, crate::fs::Kind::File(_)) => Ok(()),
        _ => Err(user::elf::ElfError::Unsupported(
            "TZ: no such zone in /usr/share/zoneinfo of the rootfs",
        )),
    }
}

/// Запускает программы манифеста: для каждой — задания `before`, затем
/// экземпляры под надзором (перезапуск после падения).
pub fn spawn_all() {
    let Some(m) = get() else { return };
    if m.audit {
        crate::audit::enable();
        crate::audit::record(
            "manifest",
            &alloc::format!("{} programs, {} jobs", m.programs.len(), m.jobs.len()),
        );
    }
    // Белые списки портов и исходящие (этап 5): манифест и изменения с
    // консоли, сохранённые на томе (`rules.rs`).
    crate::rules::init(m);
    // Сертификат TLS: образ или том (`tls.rs`).
    crate::tls::init(m);
    // Пороги решений по адресам (`signals.rs`).
    crate::signals::init(m);
    // Секреты программ (`vault.rs`).
    crate::vault::init(m);
    crate::envset::init(m);
    crate::configs::init(m);
    crate::quarantine::init();
    crate::scans::start();
    crate::acme::init();
    crate::user::load_crashes();
    if m.gateway != wsos_manifest::GatewayLimits::default() {
        crate::tuning::set_defaults(&m.gateway);
        log!("apps", "gateway limits from the manifest: {:?}", m.gateway);
    }
    if m.programs.iter().any(|p| p.port.is_some()) {
        crate::respcache::init(m.cache_mib.unwrap_or_else(crate::config::response_cache_mib));
    }
    check_memory(m);
    for name in m.exposed_code() {
        log!(
            "apps",
            "WARNING: {name}: no code = [...]: other programs can read its files in the release"
        );
    }
    let open = m.may_run_written();
    if !open.is_empty() {
        log!(
            "apps",
            "no noexec = true, files written to /data and /tmp can run as code: {}",
            open.join(", ")
        );
    }
    for warning in m.cut_answers() {
        log!("apps", "WARNING: {warning}");
    }
    for problem in start_problems() {
        log!("apps", "WARNING: {problem}");
    }
    // Цикл перезагрузок: программы ждут `boot clear` (`boot.rs`), кроме
    // помощника оповещений: о режиме восстановления и должен узнать владелец.
    match crate::boot::begin() {
        crate::boot::Begin::Start => start_programs(),
        crate::boot::Begin::Counting => {}
        crate::boot::Begin::Recovery => start_notifier(m),
    }
}

/// Что не даст программам работать (FAILURES П15): файла команды нет в
/// образе или выпуске, у секрета из `secret_env` нет значения (переменная
/// была бы пустой). Входит в здоровье загрузки: пробный выпуск с такой
/// ошибкой не подтверждается. Секрет, заданный потом с консоли
/// (`secret set`), снимает своё замечание.
pub fn start_problems() -> Vec<String> {
    let Some(m) = get() else { return Vec::new() };
    let mut out = missing_files(m, live());
    for p in m
        .programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
    {
        // Программа без секретов на томе не запущена, а ждёт их.
        let waits =
            crate::vaultkey::enforced() && m.programs.iter().any(|q| core::ptr::eq(&q.process, p));
        for (var, name) in &p.secret_env {
            if !waits && !crate::vault::has(p, name) {
                out.push(alloc::format!(
                    "{}: secret {name} has no value ({var} would be empty)",
                    p.name
                ));
            }
        }
    }
    out
}

/// Файлы, которые манифест называет, а в выпуске поколения `generation` их
/// нет. Живая замена с ними не начинается: программа всё равно не встанет.
pub fn missing_files(m: &Manifest, generation: u32) -> Vec<String> {
    let mut out = Vec::new();
    for p in m
        .programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
    {
        if let Some(cmd) = p.command.first()
            && cmd.starts_with('/')
            && !matches!(crate::fs::lookup(generation, "/", cmd, true), Ok((_, n)) if !matches!(n.kind, wsos_tmpfs::Kind::Dir))
        {
            out.push(alloc::format!(
                "{}: command {cmd} is not in the image",
                p.name
            ));
        }
        use crate::fs::Place;
        let mut check = |key: &str, path: &str, place: Place| {
            if !crate::fs::is_release_path(generation, path, place) {
                out.push(alloc::format!(
                    "{}: {key}: {path} is not a {} of the image (or goes through a link)",
                    p.name,
                    place.name()
                ));
            }
        };
        for path in &p.code {
            check("code", path, Place::Any);
        }
        // `/data` и `/tmp` — не из выпуска.
        for path in p.workdir.iter().filter(|w| *w != "/data" && *w != "/tmp") {
            check("workdir", path, Place::Directory);
        }
        for path in &p.writable {
            check("writable", path, Place::Directory);
        }
        let configs = m.programs.iter().filter(|q| core::ptr::eq(&q.process, p));
        for path in configs.flat_map(|q| &q.config) {
            check("config", path, Place::File);
        }
    }
    out
}

/// Предел памяти процесса манифеста, МиБ: без ключа — доля машины.
fn memory_mib(budget: &Budget) -> u32 {
    match budget.memory_mib {
        0 => DEFAULT_MEMORY_MIB.load(Ordering::Relaxed),
        mib => mib,
    }
}

fn heap_kib(budget: &Budget) -> u32 {
    let own = budget.kernel_heap_kib;
    if budget.kernel_heap_grows {
        let heap = HEAP_FOR_PROGRAMS_KIB.load(Ordering::Relaxed);
        return budget.grown_heap_kib(LISTEN_EXTRA_KIB.load(Ordering::Relaxed), heap);
    }
    if !budget.kernel_heap_shared {
        return own;
    }
    if own != wsos_manifest::TLS_HEAP_KIB {
        return match DEFAULT_HEAP_KIB.load(Ordering::Relaxed) {
            u32::MAX => own,
            share => share,
        };
    }
    match DEFAULT_TLS_HEAP_KIB.load(Ordering::Relaxed) {
        u32::MAX => own,
        share => share,
    }
}

/// Предел памяти процесса без `memory_mib`, МиБ (0 — ещё не посчитан).
static DEFAULT_MEMORY_MIB: AtomicU32 = AtomicU32::new(0);
/// Куча ядра программы с портом без `kernel_heap_kib`, КиБ.
static DEFAULT_HEAP_KIB: AtomicU32 = AtomicU32::new(u32::MAX);
/// Добавка к умолчанию программ только с `listen`, КиБ, и куча, от которой
/// считается её предел. До расчёта — без добавки.
static LISTEN_EXTRA_KIB: AtomicU32 = AtomicU32::new(0);
static HEAP_FOR_PROGRAMS_KIB: AtomicU64 = AtomicU64::new(0);
/// То же терминатора TLS: его умолчание — [`wsos_manifest::TLS_HEAP_KIB`].
static DEFAULT_TLS_HEAP_KIB: AtomicU32 = AtomicU32::new(u32::MAX);
/// Больше ядро терминатору само не даёт, КиБ: около 1 300 клиентов.
const TLS_HEAP_MOST_KIB: u64 = 256 * 1024;
/// Гарантированная доля процесса, страниц ([`wsos_manifest::MemoryPlan`]):
/// обычно и пока работают два поколения выпуска; предел меньше — он.
static FAIR_PAGES: [AtomicU64; 2] = [AtomicU64::new(u64::MAX), AtomicU64::new(u64::MAX)];
/// Идёт смена поколений: старое и новое работают вместе.
static OVERLAP: AtomicU32 = AtomicU32::new(0);

/// Держится, пока работают два поколения выпуска ([`fair_pages`]).
pub struct Overlap(());

pub fn overlap() -> Overlap {
    OVERLAP.fetch_add(1, Ordering::Relaxed);
    Overlap(())
}

impl Drop for Overlap {
    fn drop(&mut self) {
        OVERLAP.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Сколько страниц из предела `limit` процесс получает и тогда, когда
/// память машины кончается: сверх этого ему отказывают раньше, чем соседям
/// (`vm::AddressSpace::populate`).
pub fn fair_pages(limit: u64) -> u64 {
    let two = usize::from(OVERLAP.load(Ordering::Relaxed) != 0);
    limit.min(FAIR_PAGES[two].load(Ordering::Relaxed))
}

/// Пределы памяти (FAILURES П8, блок Ж): процесс без `memory_mib` получает
/// долю свободной памяти, иначе одна утечка забирала бы все кадры — у других
/// `SIGKILL`, у тома и диска отказ в кадре. Пределы вместе больше памяти —
/// не отказ, а предупреждение и гарантированная доля каждому: тот же
/// манифест законен и на меньшей машине.
pub fn check_memory(m: &Manifest) {
    // Память для процессов — по замеру до их запуска: с новым манифестом
    // делится она же, а не то, что осталось от работающих.
    static POOL_MIB: AtomicU64 = AtomicU64::new(0);
    if POOL_MIB.load(Ordering::Relaxed) == 0 {
        let (_, free) = crate::memory::usage();
        let cache = m.cache_mib.unwrap_or_else(crate::config::response_cache_mib);
        let taken =
            crate::fs::mem_left() + crate::memory::user_reserve() + (u64::from(cache) << 20);
        // Память, которую куча оставила за собой, вычитается ниже.
        let kept = crate::memory::heap_size() - crate::memory::heap_base();
        POOL_MIB.store((free + kept).saturating_sub(taken) >> 20, Ordering::Relaxed);
    }
    // Тот же манифест — тот же раздел.
    static DONE: AtomicU64 = AtomicU64::new(0);
    let this = core::ptr::from_ref(m).addr() as u64;
    if DONE.swap(this, Ordering::Relaxed) == this {
        return;
    }
    let tmp = m.tmp_claims_mib();
    crate::fs::claim_tmp(tmp << 20);
    let most = crate::fs::tmp_limit() >> 20;
    if tmp > most {
        log!(
            "apps",
            "WARNING: tmp_mib of all processes is {tmp} MiB, /tmp of this machine holds {most} MiB"
        );
    }
    let most = crate::fs::mem_limit() >> 20;
    for p in m.programs.iter().map(|p| &p.process) {
        if u64::from(p.budget.data_mib) > most {
            log!(
                "apps",
                "WARNING: {}: data_mib is {} MiB, /data of this machine holds {most} MiB",
                p.name,
                p.budget.data_mib
            );
        }
    }
    // Куча при старте, а не сейчас: рост не обещан — память могли занять
    // программы, — а доли не должны зависеть от минуты перезагрузки манифеста.
    let heap_kib = crate::memory::heap_base().saturating_sub(crate::memory::heap_headroom()) >> 10;
    let (shared, mut front) = m.heap_shares(heap_kib);
    // Терминатору без ключа — до 1/8 предела кучи: через него идут все
    // клиенты. Прирост куча берёт у машины сразу, доли программ прежние.
    let most = (crate::memory::heap_limit() / 8 / 1024).min(TLS_HEAP_MOST_KIB) as u32;
    let own = m.programs.iter().any(|p| p.tls && p.process.budget.kernel_heap_shared);
    let extra = most.saturating_sub(front);
    if own && extra > 0 && crate::memory::heap_keep(u64::from(extra) << 10) {
        front = most;
    } else {
        crate::memory::heap_keep(0);
    }
    if own {
        log!("apps", "TLS terminator: {front} KiB of kernel heap without kernel_heap_kib");
    }
    let kept = crate::memory::heap_kept() - crate::memory::heap_base();
    let plan = m.memory_plan(POOL_MIB.load(Ordering::Relaxed).saturating_sub(kept >> 20));
    // Обещанная доля — без того, что ещё может занять куча ядра.
    let grown = (crate::memory::heap_limit() - crate::memory::heap_kept()) >> 20;
    let mut sure = plan.clone();
    sure.pool_mib = sure.pool_mib.saturating_sub(grown);
    DEFAULT_MEMORY_MIB.store(plan.default_mib, Ordering::Relaxed);
    for (cell, generations) in FAIR_PAGES.iter().zip(1..) {
        let pages = sure.fair_mib(generations).map_or(u64::MAX, |mib| mib * 256);
        cell.store(pages, Ordering::Relaxed);
    }
    let processes = m.programs.iter().map(|p| &p.process);
    let names: Vec<&str> = processes
        .chain(m.jobs.iter().map(|j| &j.process))
        .filter(|p| p.budget.memory_mib == 0)
        .map(|p| p.name.as_str())
        .collect();
    if !names.is_empty() {
        log!(
            "apps",
            "no memory_mib, limit {} MiB per process: {}",
            plan.default_mib,
            names.join(", ")
        );
    }
    let together = plan.most_mib();
    if together > plan.claims_mib()
        && let Some(fair) = sure.fair_mib(1)
    {
        log!(
            "apps",
            "scheduled jobs that run at the same time bring memory limits to {together} MiB of {} MiB: when memory runs out, a process keeps {fair} MiB of its limit",
            sure.pool_mib
        );
    }
    // Предупреждать — только о пределах из манифеста: умолчания владелец не
    // задавал, а рост кучи их сумму превышает всегда.
    if plan.claims_mib() > plan.pool_mib
        && let Some(fair) = sure.fair_mib(1)
    {
        log!(
            "apps",
            "WARNING: memory limits of all processes are {} MiB, memory for them {} MiB: when memory runs out, a process keeps {fair} MiB of its limit",
            plan.claims_mib(),
            sure.pool_mib
        );
    }
    // Куча ядра (FAILURES П9): бюджеты `kernel_heap_kib` всех экземпляров и
    // заданий против кучи без запаса ядра. Сумма больше — одна программа
    // может забрать кучу, на которой экземпляры с портом принимают
    // соединения (`accept` → 502/503).
    let heap_kib = heap_kib + (kept >> 10);
    DEFAULT_HEAP_KIB.store(shared, Ordering::Relaxed);
    DEFAULT_TLS_HEAP_KIB.store(front, Ordering::Relaxed);
    let extra = m.listen_extra_kib(heap_kib, shared, front);
    HEAP_FOR_PROGRAMS_KIB.store(heap_kib, Ordering::Relaxed);
    LISTEN_EXTRA_KIB.store(extra, Ordering::Relaxed);
    for p in m.programs.iter().filter(|p| p.process.budget.kernel_heap_grows) {
        let b = &p.process.budget;
        let heap = b.grown_heap_kib(extra, heap_kib);
        if heap != b.kernel_heap_kib {
            log!("apps", "{}: {heap} KiB of kernel heap without kernel_heap_kib", p.process.name);
        }
    }
    if shared != Budget::DEFAULT.kernel_heap_kib
        && m.programs.iter().any(|p| p.process.budget.kernel_heap_shared && !p.tls)
    {
        log!(
            "apps",
            "programs with a port share the kernel heap: {shared} KiB per process without kernel_heap_kib"
        );
    }
    let progs: u64 = m
        .programs
        .iter()
        .map(|p| {
            let b = &p.process.budget;
            let heap = match b.kernel_heap_shared {
                true if p.tls => front,
                true => shared,
                // С добавкой: она не больше оставшегося, и предупреждения не даёт.
                false if b.kernel_heap_grows => b.grown_heap_kib(extra, heap_kib),
                false => b.kernel_heap_kib,
            };
            u64::from(heap) * u64::from(p.instances)
        })
        .sum();
    let jobs = m.jobs_heap_kib();
    if progs + jobs > heap_kib {
        log!(
            "apps",
            "WARNING: kernel_heap_kib of all instances and jobs is {} KiB, kernel heap for programs {} KiB: one program can starve the others (lower kernel_heap_kib of programs without a port)",
            progs + jobs,
            heap_kib
        );
    }
}

/// Порты входной точки: с доменами — один порт HTTP, без них — по порту
/// на программу с портом (`start_programs`). Пулы входной точки делят между
/// ними кучу (`config::gateway_conns`).
pub fn gateway_ports() -> usize {
    // Спрашивают на каждом запросе, а меняется только с выпуском.
    static KNOWN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let epoch = u64::from(crate::net::pipe::epoch()) + 1;
    let known = KNOWN.load(core::sync::atomic::Ordering::Relaxed);
    if known >> 16 == epoch {
        return (known & 0xffff) as usize;
    }
    let ports = count_gateway_ports();
    KNOWN.store(
        epoch << 16 | ports as u64 & 0xffff,
        core::sync::atomic::Ordering::Relaxed,
    );
    ports
}

fn count_gateway_ports() -> usize {
    get().map_or(1, |m| {
        if m.servers.is_empty() {
            m.programs.iter().filter(|p| p.port.is_some()).count()
        } else {
            1
        }
    })
}

/// Помощник оповещений режиму восстановления, который начался позже.
pub fn notifier() {
    if let Some(m) = get() {
        start_notifier(m);
    }
}

/// Почему выпуску нельзя работать на этом томе: вид записи журнала и текст.
fn release_refusal(m: &Manifest) -> Option<(&'static str, String)> {
    os_epoch_refusal(crate::about::EPOCH)
        .or_else(|| format_refusal(m))
        .or_else(|| crate::release::revoked_refusal().map(|why| ("release-revoked", why)))
        .or_else(|| crate::release::policy::refusal().map(|why| ("release", why)))
}

/// Почему программам, которые ждали секретов, их не получить.
fn unlocked_refusal(m: &'static Manifest) -> Option<String> {
    crate::volume::lost_refusal().or_else(|| release_refusal(m).map(|(_, why)| why))
}

/// Помощник оповещений (`notify = true`) — один раз за загрузку. Он — код
/// выпуска: непринятому выпуску и его нельзя (аудит 25 декабря 2026, 13).
fn start_notifier(m: &'static Manifest) {
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if crate::vaultkey::refusal().is_none()
        && crate::volume::lost_refusal().is_none()
        && release_refusal(m).is_none()
        && let Some(i) = m.programs.iter().position(|p| p.notify)
        && !STARTED.swap(true, core::sync::atomic::Ordering::AcqRel)
    {
        crate::executor::spawn(program(m, i, 0, true));
    }
}

/// Запускает программы манифеста (один раз за загрузку).
pub fn start_programs() {
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let Some(m) = get() else { return };
    if STARTED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    start_notifier(m);
    // Прежняя проба с миграцией: данные — к снимку до проверки формата и до
    // программ.
    // Запертый том данных не отдаст, и программы всё равно ждут перезагрузки.
    if !crate::volume::closed() && crate::migrate::unsettled() {
        crate::executor::spawn(async move {
            crate::migrate::settle_before_start().await;
            start_checked(m);
        });
        return;
    }
    start_checked(m);
    #[cfg(feature = "memory-out-test")]
    crate::memory::run_out_for_test();
}

/// Программы манифеста `m` после проверок формата данных и отзыва выпуска.
fn start_checked(m: &'static Manifest) {
    if let Some(why) = crate::vaultkey::refusal() {
        log!("apps", "ERROR: {why}: no programs started");
        crate::audit::record("vault-key", &why);
        crate::executor::spawn(async move {
            while crate::vaultkey::refusal().is_some() {
                crate::timer::sleep_ms(SECRETS_POLL_MS).await;
            }
            start_notifier(m);
            start_checked(m);
        });
        return;
    }
    // Пропали запреты с тома: ждать, пока администратор примет потерю.
    if let Some(why) = crate::volume::lost_refusal() {
        log!("apps", "ERROR: {why}: no programs started");
        *FORMAT_REFUSED.lock() = Some(why);
        crate::executor::spawn(async move {
            while crate::volume::lost_refusal().is_some() {
                crate::timer::sleep_ms(SECRETS_POLL_MS).await;
            }
            *FORMAT_REFUSED.lock() = None;
            start_notifier(m);
            start_checked(m);
        });
        return;
    }
    let refusal = release_refusal(m);
    if let Some((kind, why)) = refusal {
        log!("apps", "ERROR: {why}: no programs started");
        crate::audit::record(kind, &why);
        *FORMAT_REFUSED.lock() = Some(why);
        // Запертая машина судит по непроверенным файлам: откроется ключ — решить
        // заново.
        if crate::vaultkey::locked() {
            crate::executor::spawn(async move {
                while crate::vaultkey::locked() {
                    crate::timer::sleep_ms(SECRETS_POLL_MS).await;
                }
                *FORMAT_REFUSED.lock() = None;
                start_notifier(m);
                start_checked(m);
            });
        }
        return;
    }
    // С доменами снаружи — один порт HTTP, программы — только на 127.0.0.1.
    let domains = !m.servers.is_empty();
    if domains {
        crate::gateway::ensure(crate::domains::HTTP_PORT);
        crate::assets::check_roots(m, live());
    }
    for p in &m.programs {
        if let Some(port) = p.port
            && !domains
        {
            crate::gateway::ensure(port);
        }
    }
    let spawn = move || {
        for (i, p) in m.programs.iter().enumerate() {
            if !p.notify {
                crate::executor::spawn(program(m, i, 0, true));
            }
        }
        // Задания по расписанию тоже пишут в /data: не раньше снимка.
        crate::schedule::spawn(m);
    };
    // Пробный выпуск с миграцией: сначала снимок тома (О9,
    // `migrate.rs`), затем программы и их задания `before`.
    match crate::release::running() {
        (Some((_, true)), Some(sha256))
            if crate::migrate::has_jobs(m) && crate::volume::mounted() =>
        {
            crate::executor::spawn(async move {
                if crate::migrate::prepare_trial(m, &sha256).await {
                    spawn();
                }
            });
        }
        _ => spawn(),
    }
    crate::gateway::ring3::supervise();
    crate::executor::spawn(watch_loops());
}

/// Как часто проверять циклы событий экземпляров, мс.
const LOOP_POLL_MS: u64 = 250;

/// Циклы событий экземпляров (аудит F8). Главный поток не возвращался в
/// `epoll_wait` дольше [`crate::config::LOOP_STALL_MS`] — экземпляр вне выбора
/// входной точки, пока не вернётся: новые запросы идут другим, а не ждут за
/// долгим вычислением. Перезапуск — только если цикл стоит дольше
/// [`crate::config::LOOP_HUNG_MS`]: один тяжёлый запрос снаружи не должен
/// перезапускать программу (POST-COMPROMISE).
async fn watch_loops() {
    loop {
        crate::timer::sleep_ms(LOOP_POLL_MS).await;
        let Some(m) = get() else { return };
        let now = crate::time::uptime_us();
        for p in &m.programs {
            for (pname, port) in instances_of(p) {
                let Some(port) = port else { continue };
                let proc = user::find_process(&pname);
                let busy = proc.as_ref().map_or(0, |proc| proc.loop_stalled_us(now));
                let report = crate::config::LOOP_REPORT_MS * 1000;
                if let Some(proc) = &proc
                    && (report..report + LOOP_POLL_MS * 1000).contains(&busy)
                {
                    log!(
                        "apps",
                        "WARNING: {pname}: event loop busy for {} s, threads: {}",
                        busy / 1_000_000,
                        proc.describe_calls(now)
                    );
                }
                crate::gateway::set_stalled(port, busy > crate::config::LOOP_STALL_MS * 1000);
                if busy > crate::config::LOOP_HUNG_MS * 1000 {
                    let pid = proc.as_ref().map(|p| p.pid);
                    restart_hung(port, pid, "event loop busy for 5 minutes");
                }
            }
        }
    }
}

/// Служебный файл тома с форматом данных (`.wsos/format`, О9).
pub(crate) const FORMAT_FILE: &str = "format";

/// Почему программы не запущены из-за формата данных (для здоровья).
static FORMAT_REFUSED: IrqMutex<Option<String>> = IrqMutex::new("data format refusal", None);

/// Служебный файл тома с эпохой выпусков (`.wsos/epoch`, `release_epoch`).
pub(crate) const EPOCH_FILE: &str = "epoch";
/// То же с эпохой безопасности ОС (`wsos_manifest::contracts::EPOCH`).
pub(crate) const OS_EPOCH_FILE: &str = "os-epoch";

/// Число из служебного файла тома; `None` — не записано (или тома нет).
pub(crate) fn recorded(file: &str) -> Option<u32> {
    let text = crate::volume::kernel_file(file)?;
    core::str::from_utf8(&text).ok()?.trim().parse().ok()
}

/// Почему программы манифеста не запускаются на этом томе (вид записи
/// журнала и текст):
/// - `data_format` (нет — 0) меньше записанного: старый код на данных
///   после несовместимой миграции — понятная ошибка вместо порчи данных;
/// - `release_epoch` (нет — 0) меньше записанной: выпуск до исправления
///   уязвимости — подписанный старый выпуск (залитый `release set` или
///   `release rollback`) не запускается, даже если формат данных тот же.
pub fn format_refusal(m: &Manifest) -> Option<(&'static str, String)> {
    floor_refusal(m.data_format.unwrap_or(0), m.release_epoch.unwrap_or(0))
}

/// Почему ядро с эпохой безопасности `epoch` не годится этому тому: на нём уже
/// работало ядро с исправлением, к которому возвращаться нельзя.
pub fn os_epoch_refusal(epoch: u32) -> Option<(&'static str, String)> {
    let have = recorded(OS_EPOCH_FILE).filter(|&have| epoch < have)?;
    Some((
        "os-epoch",
        alloc::format!(
            "security epoch {epoch} of the kernel is below {have} recorded on the volume (a newer kernel fixed a vulnerability): use a kernel of epoch >= {have}"
        ),
    ))
}

/// То же по самим значениям (`release rollback`: границы выпуска из
/// заголовка диска выпусков, `wsos_manifest::release::Floors`).
pub fn floor_refusal(data_format: u32, release_epoch: u32) -> Option<(&'static str, String)> {
    let want = data_format;
    if let Some(have) = recorded(FORMAT_FILE).filter(|&have| want < have) {
        return Some((
            "data-format",
            alloc::format!(
                "data_format {want} of this manifest is older than {have} of the data on the volume (written by a newer release after its migration): roll forward with a release of data_format >= {have}"
            ),
        ));
    }
    let want = release_epoch;
    let have = recorded(EPOCH_FILE).filter(|&have| want < have)?;
    Some((
        "release-epoch",
        alloc::format!(
            "release_epoch {want} of this manifest is below {have} recorded on the volume (a newer release raised it, e.g. after a security fix): roll forward with a release of release_epoch >= {have}"
        ),
    ))
}

/// Причина отказа по формату данных (`boot::health`).
pub fn format_refused() -> Option<String> {
    FORMAT_REFUSED.lock().clone()
}

/// Записать `data_format` манифеста на том, если он больше записанного:
/// после успешных заданий `before` (миграции) и при подтверждении загрузки
/// (`confirmed`; миграция в entrypoint программы). `release_epoch` — только
/// при подтверждении.
pub async fn record_format(m: &Manifest, confirmed: bool) {
    if FORMAT_REFUSED.lock().is_some() {
        return;
    }
    if let Some(want) = m.data_format {
        record_floor(
            FORMAT_FILE,
            want,
            "data-format",
            "data format",
            "data_format",
        )
        .await;
    }
    if confirmed {
        record_floor(
            OS_EPOCH_FILE,
            crate::about::EPOCH,
            "os-epoch",
            "security epoch of WS-OS",
            "kernel epoch",
        )
        .await;
    }
    // Эпоха — только при подтверждении загрузки (здоровый выпуск), а не после
    // миграции: выпуск, который не поднялся, не отрезает откат.
    if let Some(want) = m.release_epoch
        && confirmed
    {
        record_floor(
            EPOCH_FILE,
            want,
            "release-epoch",
            "release epoch",
            "release_epoch",
        )
        .await;
    }
}

/// Записать `want` в служебный файл тома, если он больше записанного.
async fn record_floor(file: &'static str, want: u32, kind: &str, what: &str, key: &str) {
    if recorded(file).is_some_and(|have| have >= want) {
        return;
    }
    match crate::volume::write_kernel_file(file, || alloc::format!("{want}\n").into_bytes()).await {
        Ok(()) => {
            log!(
                "apps",
                "{what} {want} recorded on the volume: releases with a lower {key} will not start"
            );
            crate::audit::record(kind, &alloc::format!("recorded {want}"));
        }
        Err(-19) => {}
        Err(e) => log!("apps", "WARNING: {what} {want} not recorded (error {e})"),
    }
}

/// Тестовый образ с манифестом, синтезированным `tools/build.sh` при
/// `WSOS_RESTART=0`: программы завершаются намеренно, перезапуска нет.
const NO_RESTART: bool = match option_env!("WSOS_MANIFEST_NORESTART") {
    Some(v) => v.len() == 1 && v.as_bytes()[0] == b'1',
    None => false,
};

/// Пауза между повторами неуспешного задания `before`, мс: 10 с,
/// удваивается до 10 минут (FAILURES П1: упавшая миграция не оставляет
/// приложение незапущенным до перезагрузки — временная причина, например
/// недоступная база, проходит сама).
const JOB_RETRY_MIN_MS: u64 = 10_000;
const JOB_RETRY_MAX_MS: u64 = 600_000;

/// Программы, чьё задание `before` ещё не прошло (для здоровья загрузки,
/// `boot.rs`, и `status`).
static BLOCKED: IrqMutex<Vec<String>> = IrqMutex::new("blocked programs", Vec::new());

/// Программы, ждущие успешного задания `before`.
pub fn blocked() -> Vec<String> {
    let mut out = BLOCKED.lock().clone();
    out.retain(|n| !crate::quarantine::on(n));
    out
}

/// Карантин снят, программа запускается сначала: прежний отказ её задания
/// `before` больше не в счёт.
pub fn unblock(name: &str) {
    BLOCKED.lock().retain(|n| n != name);
}

/// Программа `i` манифеста в поколении выпуска `generation`: задания
/// `before` (если `jobs`), затем экземпляры под надзором. При загрузке
/// поколение 0; при подмене на ходу (`swap.rs`) — новое, и неудачное
/// задание `before` не повторяется, а отменяет подмену. Возврат к прежнему
/// поколению (`swap::revert`) — без заданий: они в нём уже прошли.
pub async fn program(m: &'static Manifest, i: usize, generation: u32, jobs: bool) {
    let p = &m.programs[i];
    let Some(watch) = crate::quarantine::Watch::new(&p.process.name) else {
        return;
    };
    // Карантин, наложенный и снятый во время ожидания, запустил для программы
    // другую такую задачу: эта после каждого ожидания уступает ей.
    if !wait_after(m, &p.process, generation).await
        || !wait_secrets(&p.process, generation).await
        || watch.over()
    {
        return;
    }
    let mut migrated = false;
    for job in m.jobs.iter().filter(|j| jobs && j.when == When::Before(i)) {
        migrated = true;
        if !wait_secrets(&job.process, generation).await || watch.over() {
            return;
        }
        let mut delay = JOB_RETRY_MIN_MS;
        loop {
            let code = do_job(job, generation, Some(watch)).await;
            if watch.over() {
                return;
            }
            // Задание оборвала остановка: это не отказ, повторит его загрузка.
            if code != 0 && user::shutting_down() {
                return;
            }
            if code == 0 {
                break;
            }
            crate::metrics::APP_JOB_FAILURES.inc();
            if generation != 0 {
                log!(
                    "apps",
                    "{}: job {} failed with code {code}: release not applied",
                    p.process.name,
                    job.process.name
                );
                crate::audit::record(
                    "job-failed",
                    &alloc::format!("{} code {code}", job.process.name),
                );
                JOB_FAILED
                    .lock()
                    .push((generation, job.process.name.as_str(), code));
                return;
            }
            {
                let mut b = BLOCKED.lock();
                if !b.contains(&p.process.name) {
                    b.push(p.process.name.clone());
                }
            }
            log!(
                "apps",
                "{}: job {} failed with code {code}: not started, retry in {} s",
                p.process.name,
                job.process.name,
                delay / 1000
            );
            crate::audit::record(
                "job-failed",
                &alloc::format!("{} code {code}", job.process.name),
            );
            // Пока задание ждёт повтора, выпуск могли заменить: прежняя
            // миграция поверх нового выпуска испортила бы его данные.
            let until = crate::time::uptime_us() + delay * 1000;
            while crate::time::uptime_us() < until && !retired(generation) && !watch.over() {
                crate::timer::sleep_ms(500).await;
            }
            if watch.over() {
                return;
            }
            if retired(generation) {
                BLOCKED.lock().retain(|n| *n != p.process.name);
                return;
            }
            delay = (delay * 2).min(JOB_RETRY_MAX_MS);
        }
    }
    BLOCKED.lock().retain(|n| *n != p.process.name);
    if migrated {
        JOBS_DONE.lock().push((generation, p.process.name.clone()));
        record_format(m, false).await;
    }
    if p.stop_first {
        release_single(&p.process.name);
        SINGLE.lock().push((p.process.name.clone(), generation));
    }
    let mut extra: Vec<String> = Vec::new();
    if p.tls {
        if !crate::tls::any() {
            // Первый сертификат может прийти с консоли (`tls set`): без него
            // терминатор ждёт, а не остаётся незапущенным до перезагрузки.
            log!(
                "apps",
                "{}: no certificate (tls/cert.pem and tls/key.pem, volume): waiting for tls set or ACME",
                p.process.name
            );
            while !crate::tls::any() {
                crate::timer::sleep_ms(500).await;
            }
            log!("apps", "{}: certificate arrived: starting", p.process.name);
        }
        let first = if m.servers.is_empty() {
            m.programs.iter().find_map(|q| q.port)
        } else {
            Some(crate::domains::HTTP_PORT)
        };
        let Some(upstream) = first else {
            log!(
                "apps",
                "{}: no program with a gateway port: not started",
                p.process.name
            );
            return;
        };
        extra.push(alloc::format!("TLS_PORT={}", m.tls_port));
        extra.push(alloc::format!("UPSTREAM_PORT={upstream}"));
    }
    for k in 0..p.instances {
        // Программа могла мигрировать базу сама, при запуске: сначала один
        // экземпляр, остальные — когда он готов.
        if jobs && k == 1 && p.port.is_some() {
            first_ready(p, generation).await;
        }
        while k >= 1 && waits_for_memory(generation) && !retired(generation) {
            crate::timer::sleep_ms(50).await;
        }
        let mut extra = extra.clone();
        if let Some(port) = p.instance_port(k) {
            extra.push(alloc::format!("PORT={port}"));
        }
        extra.push(alloc::format!("WSOS_INSTANCE={k}"));
        let name: &'static str = if p.instances > 1 {
            instance_name(&p.process.name, k)
        } else {
            &p.process.name
        };
        let tls = p.tls;
        let restart = if NO_RESTART {
            user::Restart::Never
        } else if p.port.is_some() || p.tls || p.restart_always {
            user::Restart::Always
        } else if p.restart {
            user::Restart::OnFailure
        } else {
            user::Restart::Never
        };
        // Терминатор TLS один на все поколения (порт открыт снаружи): при
        // перезапуске берёт файлы поколения в работе.
        let tied = if tls { None } else { Some(generation) };
        crate::executor::spawn(user::supervise(name, Some(watch), restart, tied, async move || {
            let mut extra = extra.clone();
            if tls {
                // Сертификаты — файлом `/run/wsos/tls` (`tls.rs`, этап 14):
                // терминатор читает его при запуске и по `SIGHUP`.
                if !crate::tls::any() {
                    return Err(user::elf::ElfError::Unsupported("no TLS certificate"));
                }
                extra.push(String::from("TLS_SET=/run/wsos/tls"));
                extra.push(String::from("TLS_TICKETS=/run/wsos/tls-tickets"));
                // Терминатор освобождает места раньше, чем кончится его куча
                // ядра: иначе `accept` перестал бы сообщать о новых клиентах.
                let heap = (u64::from(heap_kib(&p.process.budget)) * 1024).min(crate::memory::heap_kept());
                // Часть дескрипторов — под файлы, опрос и сам порт.
                let fds = u64::from(p.process.budget.fds).saturating_sub(32);
                let sockets = user::socket::terminator_sockets(heap).min(fds);
                extra.push(alloc::format!("TLS_SOCKETS={sockets}"));
                // По памяти он считает и места, и общий предел своих очередей.
                extra.push(alloc::format!("TLS_MEMORY_MIB={}", memory_mib(&p.process.budget)));
                // Предел оператора — на соединения и с TLS, и без него.
                if let Some(n) = get().and_then(|m| m.gateway.conns_per_ip) {
                    extra.push(alloc::format!("MAX_CONNS_PER_IP={n}"));
                }
                // Адрес мог смениться (DHCP): берётся при каждом запуске.
                let Some(addr) = crate::net::primary() else {
                    return Err(user::elf::ElfError::Unsupported(
                        "no network address for the gateway",
                    ));
                };
                extra.push(alloc::format!("UPSTREAM_HOST={addr}"));
            }
            // Программа, пережившая подмену, перезапускается уже в поколении
            // в работе: файлов её прежнего может не быть.
            let home = tied.filter(|&g| !kept(&p.process.name, g));
            let proc = start(m, &p.process, name, Some(i), &extra, home.unwrap_or_else(live)).await?;
            // Готовность — начал слушать свой порт: трасса вызовов после
            // старта, с `seal` — запечатывание.
            // Все порты программы: внешний (или TLS) и `listen` — иначе
            // второй `listen` после запечатывания завершил бы процесс.
            let main = if tls {
                Some(m.tls_port)
            } else {
                p.instance_port(k)
            };
            if let (Some(port), false) = (main, tls) {
                crate::readiness::start(p, &proc, port, generation);
            }
            if let Some(main) = main {
                let mut ports = p.listen.clone();
                ports.push(main);
                let watched = proc.clone();
                let seal = p.seal;
                // Порт пока только с UDP: DNS-сервер следом открывает на том
                // же номере TCP (AdGuard Home — через миллисекунды), и
                // запечатанного до этого `listen` завершил бы. Будет ли TCP,
                // манифест не говорит: столько проверок его ждут.
                const TCP_CHECKS: u32 = 40;
                crate::executor::spawn(async move {
                    let mut udp_only = 0;
                    while watched.finished_code().is_none() {
                        // Порт экземпляра слушает сам этот процесс: пул TCP на
                        // 127.0.0.1 у поколений общий, а порт прежнего запуска
                        // мог ещё не закрыться — запечатанный до своего старта
                        // процесс падает на первом же вызове.
                        let listening = |port: u16| {
                            if !tls && port == main {
                                watched.instance_port.load(Ordering::Relaxed) == port
                                    && crate::net::pipe::listening_in(port, generation)
                            } else {
                                user::socket::listening(port)
                            }
                        };
                        if ports.iter().all(|&port| listening(port)) {
                            let udp = ports.iter().any(|&port| user::socket::without_tcp(port));
                            if !udp || udp_only == TCP_CHECKS {
                                watched.mark_ready(seal);
                                // С проверками — когда пройдут они (`readiness`).
                                if !tls && crate::readiness::settled(main, generation) {
                                    crate::gateway::recovered(main, generation);
                                }
                                break;
                            }
                            udp_only += 1;
                        }
                        crate::timer::sleep_ms(50).await;
                    }
                });
            }
            Ok(proc)
        }));
    }
}

/// Имя экземпляра `k`. Живёт вечно, поэтому одно и то же — одна строка на все
/// подмены выпуска.
fn instance_name(program: &str, k: u16) -> &'static str {
    static NAMES: IrqMutex<Vec<&'static str>> = IrqMutex::new("instance names", Vec::new());
    let name = alloc::format!("{program}.{k}");
    let mut names = NAMES.lock();
    if let Some(known) = names.iter().find(|n| **n == name) {
        return known;
    }
    let name: &'static str = Box::leak(name.into_boxed_str());
    names.push(name);
    name
}

/// Программы, чьи задания `before` прошли: (поколение, имя).
static JOBS_DONE: IrqMutex<Vec<(u32, String)>> = IrqMutex::new("migrated programs", Vec::new());
/// Поколения, чьё задание `before` изменило данные или могло изменить.
static MIGRATED: IrqMutex<Vec<u32>> = IrqMutex::new("generations that migrated", Vec::new());

/// Имена заданий `before` всех поколений в памяти: их вывод показывает
/// выкатка.
pub fn starting_jobs() -> Vec<&'static str> {
    let all = MANIFESTS.lock();
    let jobs = all.iter().flat_map(|(_, p)| p.manifest.jobs.iter());
    jobs.filter(|j| matches!(j.when, When::Before(_)))
        .map(|j| j.process.name.as_str())
        .collect()
}

/// Задания `before` программы в этом поколении прошли.
pub fn jobs_done(generation: u32, program: &str) -> bool {
    let done = JOBS_DONE.lock();
    done.iter().any(|(g, n)| *g == generation && n == program)
}

/// Все задания `before` поколения прошли и данных не изменили.
pub fn jobs_changed_nothing(generation: u32) -> bool {
    let Some(m) = of(generation) else { return false };
    let done = JOBS_DONE.lock();
    m.jobs.iter().all(|j| match j.when {
        When::Before(i) => done
            .iter()
            .any(|(g, n)| *g == generation && *n == m.programs[i].process.name),
        _ => true,
    }) && !MIGRATED.lock().contains(&generation)
}

/// Ждёт, пока первый экземпляр программы начнёт слушать. При загрузке — не
/// дольше `start_timeout_s`: он может и падать, а остальные — работать. При
/// подмене на ходу срок — у неё самой.
async fn first_ready(p: &wsos_manifest::Program, generation: u32) {
    let Some((name, _)) = instances_of(p).into_iter().next() else {
        return;
    };
    let deadline = crate::time::uptime_us() + u64::from(p.start_timeout_s) * 1_000_000;
    while !user::find_process_in(&name, generation).is_some_and(|proc| proc.is_ready())
        && !retired(generation)
        && (generation != 0 || crate::time::uptime_us() < deadline)
    {
        crate::timer::sleep_ms(20).await;
    }
}

/// Код [`run_job`]: задание уже выполняется.
pub const JOB_BUSY: i32 = i32::MIN;
/// Код [`run_job`]: задание или его программа в карантине.
pub const JOB_QUARANTINED: i32 = i32::MIN + 1;

/// Задания сейчас не запускать: машина останавливается или поколение в
/// работе остановлено ради тома (монопольная миграция, откат с данными —
/// `swap.rs`), и запись задания в `/data` испортила бы снимок или миграцию.
pub fn jobs_held() -> bool {
    user::shutting_down() || retired(live())
}

/// Останавливает задания расписания и консоли поколения: `SIGTERM`, через
/// [`wsos_manifest::STOP_TIMEOUT_S`] — `SIGKILL`. `all` — и начатые прежними
/// поколениями: подмена их не трогает, а данные у них общие. Ошибка — что не
/// остановилось.
pub async fn stop_jobs(generation: u32, all: bool) -> Result<(), String> {
    let mut jobs: Vec<(String, u32)> = Vec::new();
    if let Some(m) = of(generation) {
        let own = m.jobs.iter().filter(|j| !matches!(j.when, When::Before(_)));
        jobs.extend(own.map(|j| (j.process.name.clone(), generation)));
    }
    if all {
        let begun = ACTIVE.lock().clone();
        jobs.extend(begun.into_iter().filter(|j| j.1 != generation).map(|(n, g)| (String::from(n), g)));
    }
    for (name, generation) in jobs {
        if let Some(proc) = user::find_process_in(&name, generation) {
            let how = stop_process(&proc, None, wsos_manifest::STOP_TIMEOUT_S).await;
            log!("apps", "job {name}: {how}");
        }
    }
    jobs_over((!all).then_some(generation)).await
}

/// Задания расписания и консоли, начатые и не оконченные: от подготовки файлов
/// до выхода процесса.
static ACTIVE: IrqMutex<Vec<(&'static str, u32)>> = IrqMutex::new("active jobs", Vec::new());

/// Право выполнять задание `name`: второго с тем же именем нет — у них общие
/// файлы.
struct Active(&'static str);

impl Active {
    fn take(name: &'static str, generation: u32) -> Option<Self> {
        let mut all = ACTIVE.lock();
        if all.iter().any(|(n, _)| *n == name) {
            return None;
        }
        all.push((name, generation));
        Some(Self(name))
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.lock().retain(|(n, _)| *n != self.0);
    }
}

/// Ждёт заданий, которые остановка застала в подготовке: процесса у них не
/// будет, но файлы они ещё готовят. Не дольше [`wsos_manifest::STOP_TIMEOUT_S`].
/// Ошибка — имена тех, что не закончились.
async fn jobs_over(generation: Option<u32>) -> Result<(), String> {
    let until = crate::time::uptime_us() + u64::from(wsos_manifest::STOP_TIMEOUT_S) * 1_000_000;
    let left = || -> Vec<&'static str> {
        let all = ACTIVE.lock();
        let ours = all.iter().filter(|(_, g)| generation.is_none_or(|own| *g == own));
        let mut names: Vec<_> = ours.map(|(n, _)| *n).collect();
        if generation.is_none() {
            names.extend(running_jobs());
        }
        names
    };
    while !left().is_empty() {
        if crate::time::uptime_us() >= until {
            let names = left().join(", ");
            log!("apps", "WARNING: jobs still stopping: {names}");
            return Err(alloc::format!("jobs still stopping: {names}"));
        }
        crate::timer::sleep_ms(STOP_POLL_MS).await;
    }
    Ok(())
}

/// Выполняет задание и ждёт его кода возврата, не дольше `timeout_s`
/// (FAILURES П2): дольше — `SIGKILL`, код 137. Вывод — в лог ядра, как у
/// любой программы. Задание расписания и консоли — отдельной задачей: закрытый
/// сеанс консоли не снимает с него ни срока, ни права на имя.
pub async fn run_job(job: &'static wsos_manifest::Job, generation: u32) -> i32 {
    if matches!(job.when, When::Before(_)) {
        return do_job(job, generation, None).await;
    }
    let Some(active) = Active::take(&job.process.name, generation) else {
        return JOB_BUSY;
    };
    let result = Arc::new(IrqMutex::new("job result", None));
    let reply = result.clone();
    crate::executor::spawn(async move {
        let code = do_job(job, generation, None).await;
        drop(active);
        *reply.lock() = Some(code);
    });
    loop {
        if let Some(code) = result.lock().take() {
            return code;
        }
        crate::timer::sleep_ms(JOB_POLL_MS).await;
    }
}

/// Как часто [`run_job`] смотрит, окончено ли задание, мс.
const JOB_POLL_MS: u64 = 20;

/// `watch` — надзор за программой, которую готовит задание `before`: закончился,
/// пока оно ждало, — задание не начинается.
async fn do_job(
    job: &'static wsos_manifest::Job,
    generation: u32,
    watch: Option<crate::quarantine::Watch>,
) -> i32 {
    use embassy_futures::select::{Either, select};
    let Some(m) = of(generation) else { return -1 };
    if held(m, &job.process) {
        return JOB_QUARANTINED;
    }
    if !wait_after(m, &job.process, generation).await {
        return -1;
    }
    if watch.is_some_and(|w| w.over()) {
        return JOB_QUARANTINED;
    }
    if !matches!(job.when, When::Before(_)) && user::find_process(&job.process.name).is_some() {
        return JOB_BUSY;
    }
    // `run` с консоли: программы с `tpm = "required"` ждут, и задания тоже.
    if let Some(why) = crate::vaultkey::refusal() {
        log!("apps", "job {}: not started: {why}", job.process.name);
        return -1;
    }
    let missing = crate::vault::awaited(&job.process);
    if !missing.is_empty() {
        log!(
            "apps",
            "job {}: not started: secrets {} have no value (secret set)",
            job.process.name,
            missing.join(", ")
        );
        return -1;
    }
    log!(
        "apps",
        "job {}: {}",
        job.process.name,
        job.process.command.join(" ")
    );
    let _running = matches!(job.when, When::Before(_)).then(|| Running::new(&job.process.name));
    match start(m, &job.process, &job.process.name, None, &[], generation).await {
        Ok(proc) => {
            let deadline = crate::timer::sleep_ms(u64::from(job.timeout_s) * 1000);
            let code = match select(proc.finished(), deadline).await {
                Either::First(code) => code,
                Either::Second(()) => {
                    log!(
                        "apps",
                        "job {}: still running after {} s: killed",
                        job.process.name,
                        job.timeout_s
                    );
                    proc.kill();
                    proc.finished().await
                }
            };
            log!("apps", "job {}: exited with code {code}", job.process.name);
            if matches!(job.when, When::Before(_)) {
                if proc.changes.any() {
                    MIGRATED.lock().push(generation);
                } else {
                    log!("apps", "job {}: changed no data", job.process.name);
                }
            }
            code
        }
        Err(e) => {
            log!("apps", "job {}: cannot start: {e}", job.process.name);
            -1
        }
    }
}

/// Наибольший запрос команды `sql` и ответ на него.
pub const SQL_MAX_QUERY: usize = 64 * 1024;
pub const SQL_MAX_ANSWER: u64 = 8 << 20;
/// Ответ внутри документа JSON: он собирается в куче ядра целиком.
pub const SQL_MAX_JSON: u64 = 64 << 10;
/// Сколько текста ошибки клиента базы показывать.
const SQL_MAX_ERROR: usize = 4 * 1024;

/// Чем кончился запрос ([`run_sql`]).
pub enum SqlEnd {
    /// Код возврата клиента и его stderr.
    Done(i32, String),
    Busy,
    Quarantined,
    NotStarted(String),
    TooLong,
    TimedOut,
    /// Сеанс закрыт: читать ответ некому.
    Gone,
}

impl SqlEnd {
    /// Для журнала.
    pub fn word(&self) -> String {
        String::from(match self {
            SqlEnd::Done(code, _) => return alloc::format!("code={code}"),
            SqlEnd::Busy => "busy",
            SqlEnd::Quarantined => "quarantine",
            SqlEnd::NotStarted(_) => "not-started",
            SqlEnd::TooLong => "too-long",
            SqlEnd::TimedOut => "timeout",
            SqlEnd::Gone => "gone",
        })
    }
}

/// Процесс, который не переживёт свой запрос: сеанс закрыт — [`run_sql`]
/// брошен посреди ожидания.
struct Reap(Arc<Process>);

impl Drop for Reap {
    fn drop(&mut self) {
        self.0.kill();
    }
}

/// Выполняет запрос заданием с ключом `sql`: `query` — его stdin, stdout — в
/// `out`, не больше `most` байт, stderr — в ответе. Клиент разбирает ответ базы у себя в ring 3, а
/// ядро видит только байты. Второе — сколько байт ушло в `out`.
///
/// Время держит ядро: срок запроса внутри базы клиент снимает сам.
pub async fn run_sql(
    job: &'static wsos_manifest::Job,
    query: &str,
    most: u64,
    out: &mut impl crate::volume::archive::Sink,
) -> (SqlEnd, u64) {
    use crate::net::pipe;
    use embassy_futures::join::join;
    use embassy_futures::select::{Either, select};
    let generation = live();
    let p = &job.process;
    let not = |why: String| (SqlEnd::NotStarted(why), 0);
    let Some(m) = of(generation) else {
        return not("no manifest".into());
    };
    if held(m, p) {
        return (SqlEnd::Quarantined, 0);
    }
    let Some(_active) = Active::take(&p.name, generation) else {
        return (SqlEnd::Busy, 0);
    };
    // Процесс брошенного запроса ещё завершается.
    if user::find_process(&p.name).is_some() {
        return (SqlEnd::Busy, 0);
    }
    if let Some(why) = crate::vaultkey::refusal() {
        return not(why);
    }
    if let Some(name) = crate::vault::awaited(p).first() {
        return not(alloc::format!("no value of its secret: ssh HOST secret set {} {name} < FILE", p.name));
    }
    if let Some(name) = p.after.iter().find(|a| !ready(m, a, generation)) {
        return not(alloc::format!("{name} is not ready (see ps)"));
    }
    let (input, stdin) = pipe::pair(SQL_MAX_QUERY, None);
    let (output, stdout) = pipe::pair(32 * 1024, None);
    let (errors, stderr) = pipe::pair(SQL_MAX_ERROR, None);
    // Канал вмещает весь запрос: ждать здесь нечего.
    if input.write_async(query.as_bytes()).await.is_err() {
        return not("no room for the query".into());
    }
    input.shutdown_write();
    let proc = match start(m, p, &p.name, None, &[], generation).await {
        Ok(proc) => Reap(proc),
        Err(e) => return not(alloc::format!("{e}")),
    };
    // Поток уже в очереди исполнителя, но до первого ожидания здесь туда не
    // попадёт, как у [`user::spawn_ssh`].
    {
        let mut files = proc.0.files.lock();
        for (fd, end) in [(0, stdin), (1, stdout), (2, stderr)] {
            files.preopen(fd, user::socket::Socket::from_pipe(end), false);
        }
    }
    let mut sent = 0u64;
    let mut said = Vec::new();
    let end = {
        let answer = async {
            let mut buf = alloc::vec![0u8; 8 * 1024];
            loop {
                let n = match output.read_async(&mut buf).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => n,
                };
                if sent + n as u64 > most {
                    proc.0.kill();
                    return Some(SqlEnd::TooLong);
                }
                if out.send(&buf[..n]).await.is_err() {
                    proc.0.kill();
                    return Some(SqlEnd::Gone);
                }
                sent += n as u64;
            }
        };
        let complaints = async {
            let mut buf = [0u8; 512];
            while let Ok(n @ 1..) = errors.read_async(&mut buf).await {
                let room = SQL_MAX_ERROR - said.len();
                said.extend_from_slice(&buf[..n.min(room)]);
            }
        };
        let work = async {
            let (cut, ()) = join(answer, complaints).await;
            (cut, proc.0.finished().await)
        };
        select(work, crate::timer::sleep_ms(u64::from(job.timeout_s) * 1000)).await
    };
    let end = match end {
        Either::First((Some(cut), _)) => cut,
        Either::First((None, code)) => SqlEnd::Done(code, String::from_utf8_lossy(&said).into_owned()),
        Either::Second(()) => {
            proc.0.kill();
            proc.0.finished().await;
            SqlEnd::TimedOut
        }
    };
    log!("apps", "job {}: query from the console: {}", p.name, end.word());
    (end, sent)
}

/// Задания `before`, которые сейчас идут.
static RUNNING: IrqMutex<Vec<&'static str>> = IrqMutex::new("running before jobs", Vec::new());

struct Running(&'static str);

impl Running {
    fn new(name: &'static str) -> Self {
        RUNNING.lock().push(name);
        Self(name)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut all = RUNNING.lock();
        if let Some(i) = all.iter().position(|n| *n == self.0) {
            all.swap_remove(i);
        }
    }
}

/// Имена заданий `before`, которые сейчас идут.
pub fn running_jobs() -> Vec<&'static str> {
    RUNNING.lock().clone()
}

/// Наибольшее время заданий `before` работающего выпуска, мс.
pub fn jobs_most_ms() -> u64 {
    let Some(m) = of(live()) else { return 0 };
    let before = m.jobs.iter().filter(|j| matches!(j.when, When::Before(_)));
    before.map(|j| u64::from(j.timeout_s) * 1000).sum()
}

/// Кто ждёт `after` или секретов и чего (для `ps` и здоровья загрузки).
static WAITING: IrqMutex<Vec<(String, String)>> = IrqMutex::new("waiting programs", Vec::new());

/// Ждущие программы и задания: (имя, чего ждут).
pub fn waiting() -> Vec<(String, String)> {
    let mut out = WAITING.lock().clone();
    out.retain(|(n, _)| !crate::quarantine::on(n));
    out
}

/// Ждёт ли кто-нибудь секретов.
pub fn awaiting_secrets() -> bool {
    waiting().iter().any(|(_, on)| on.starts_with(SECRETS))
}

const SECRETS: &str = "secrets ";

/// Готовность программы для `after`: все её экземпляры слушают свои порты.
/// Программы в карантине не ждут: соседи должны запуститься и без неё.
/// При подмене на ходу рядом ещё работает прежнее поколение: его экземпляры не
/// в счёт, иначе программа начала бы раньше, чем у соседа прошла миграция.
fn ready(m: &Manifest, name: &str, generation: u32) -> bool {
    if crate::quarantine::on(name) {
        return true;
    }
    let Some(p) = m.programs.iter().find(|p| p.process.name == name) else {
        return true;
    };
    // Терминатор TLS и программы, которых подмена не касается, остаются от
    // прежнего поколения.
    let stays = generation == live()
        || p.tls
        || get().is_some_and(|now| now.kept_programs(m).iter().any(|k| k == name));
    let process = |pname: &str| {
        let own = user::find_process_in(pname, generation);
        own.or_else(|| user::find_process(pname).filter(|_| stays))
    };
    // Остальные экземпляры ждут, пока прежнее поколение освободит память.
    let wanted = if waits_for_memory(generation) { 1 } else { usize::MAX };
    instances_of(p).iter().take(wanted).all(|(pname, _)| {
        process(pname).is_some_and(|proc| {
            // Без внешнего порта готовность не отмечается: свои порты.
            if p.port.is_none() && !p.tls {
                p.listen.iter().all(|&port| user::socket::listening(port))
            } else {
                proc.is_ready()
            }
        })
    })
}

/// Ждёт, пока программы из `after` не начнут слушать порты. Только порядок
/// старта: если они потом упадут, эту никто не останавливает. `false` —
/// поколение тем временем выведено ([`wait_secrets`]).
async fn wait_after(
    m: &'static Manifest,
    process: &wsos_manifest::Process,
    generation: u32,
) -> bool {
    let missing = || -> Vec<&str> {
        process
            .after
            .iter()
            .map(String::as_str)
            .filter(|a| !ready(m, a, generation))
            .collect()
    };
    let mut left = missing();
    if left.is_empty() {
        return true;
    }
    let name = &process.name;
    log!("apps", "{name}: waiting for {} (after)", left.join(", "));
    let start = crate::time::uptime_us();
    // Остановка машины ждёт и таких заданий ([`jobs_over`]).
    let alone = |j: &wsos_manifest::Job| {
        core::ptr::eq(&j.process, process) && !matches!(j.when, When::Before(_))
    };
    let job = m.jobs.iter().any(alone);
    while !left.is_empty() {
        if retired(generation) || (job && user::shutting_down()) {
            WAITING.lock().retain(|(n, _)| n != name);
            return false;
        }
        {
            let mut w = WAITING.lock();
            w.retain(|(n, _)| n != name);
            w.push((name.clone(), alloc::format!("{} (after)", left.join(", "))));
        }
        crate::timer::sleep_ms(AFTER_POLL_MS).await;
        left = missing();
    }
    WAITING.lock().retain(|(n, _)| n != name);
    log!(
        "apps",
        "{name}: {} ready after {} ms: starting",
        process.after.join(", "),
        (crate::time::uptime_us() - start) / 1000
    );
    true
}

/// Ждёт секретов, которых у процесса ещё нет ([`crate::vault::awaited`]):
/// без них он прочёл бы пустые значения. `false` — поколение тем временем
/// выведено: возврат к нему запускает его программы заново.
async fn wait_secrets(process: &wsos_manifest::Process, generation: u32) -> bool {
    let name = &process.name;
    let mut said = false;
    let mut held = false;
    let here = loop {
        let left = crate::vault::awaited(process);
        // Проверки перед запуском прошли на запертой машине, по непроверенным
        // файлам. Секреты появились — ключ открыт, и решают уже проверенные.
        let refused = if said && left.is_empty() { get().and_then(unlocked_refusal) } else { None };
        if left.is_empty() && refused.is_none() {
            break true;
        }
        if retired(generation) {
            break false;
        }
        if let Some(why) = refused {
            if !held {
                log!("apps", "ERROR: {name}: {why}: not started");
                held = true;
            }
            let mut w = WAITING.lock();
            w.retain(|(n, _)| n != name);
            w.push((name.clone(), why));
            drop(w);
            crate::timer::sleep_ms(SECRETS_POLL_MS).await;
            continue;
        }
        let what = alloc::format!("{SECRETS}{} (secret set)", left.join(", "));
        if !said {
            log!("apps", "{name}: waiting for {what}");
            said = true;
        }
        {
            let mut w = WAITING.lock();
            w.retain(|(n, _)| n != name);
            w.push((name.clone(), what));
        }
        crate::timer::sleep_ms(SECRETS_POLL_MS).await;
    };
    if said {
        WAITING.lock().retain(|(n, _)| n != name);
        if here {
            log!("apps", "{name}: the secrets are here: starting");
        }
    }
    here
}

const SECRETS_POLL_MS: u64 = 500;
const AFTER_POLL_MS: u64 = 100;

/// Процессы программы: имя процесса и порт экземпляра на 127.0.0.1
/// (у программы без порта — `None`).
pub fn instances_of(p: &wsos_manifest::Program) -> Vec<(String, Option<u16>)> {
    let name = &p.process.name;
    if p.instances > 1 {
        (0..p.instances)
            .map(|k| (alloc::format!("{name}.{k}"), p.instance_port(k)))
            .collect()
    } else {
        alloc::vec![(name.clone(), p.port)]
    }
}

/// Опрос при мягкой остановке, мс.
const STOP_POLL_MS: u64 = 20;

/// Мягкая остановка процесса (FAILURES П14): экземпляр выводится из выбора
/// входной точки, начатые запросы дорабатывают, затем `SIGTERM`; не вышел
/// за `timeout_s` от начала — `SIGKILL`. Строка — как закончилось.
/// Экземпляр остаётся выведенным: вернуть — вызывающему.
async fn stop_process(proc: &user::Process, port: Option<u16>, timeout_s: u32) -> &'static str {
    let deadline = crate::time::uptime_us() + u64::from(timeout_s) * 1_000_000;
    let left_ms = || deadline.saturating_sub(crate::time::uptime_us()) / 1000;
    if let Some(port) = port {
        crate::gateway::drain(port, true);
        while crate::gateway::in_flight(port) > 0 && left_ms() > 0 && proc.finished_code().is_none()
        {
            crate::timer::sleep_ms(STOP_POLL_MS).await;
        }
    }
    if proc.finished_code().is_some() {
        return "exited";
    }
    proc.ask_to_stop();
    use embassy_futures::select::{Either, select};
    match select(proc.finished(), crate::timer::sleep_ms(left_ms())).await {
        Either::First(_) => "exited on SIGTERM",
        Either::Second(()) => {
            proc.kill();
            proc.finished().await;
            "killed after stop_timeout_s"
        }
    }
}

/// Программы, которые сейчас перезапускаются по одному.
static RESTARTING: IrqMutex<Vec<String>> = IrqMutex::new("apps restarting", Vec::new());

/// Номер последнего начатого перезапуска и наибольший номер неудачного.
static RESTARTS: AtomicU64 = AtomicU64::new(0);
static FAILED_RESTART: AtomicU64 = AtomicU64::new(0);

/// Отметка для [`restart_failed_since`].
pub fn restarts() -> u64 {
    RESTARTS.load(Ordering::Acquire)
}

/// Не удался ли перезапуск, начатый после отметки. Начатые раньше не в счёт:
/// план не отвечает за чужой перезапуск, который кончился во время его шага.
/// Проблемы, которые тот оставил, план видит сам (`status::problem_names`).
pub fn restart_failed_since(mark: u64) -> bool {
    FAILED_RESTART.load(Ordering::Acquire) > mark
}

/// `restart ПРОГРАММА` с консоли: экземпляры по одному мягко
/// останавливаются (`stop_timeout_s`), надзор запускает их снова — с
/// текущими секретами и сертификатом; следующий — когда предыдущий снова
/// слушает. Пока экземпляр выведен, запросы идут другим, а у программы с
/// одним экземпляром — ждут замену во входной точке. Число — экземпляров.
pub fn restart(name: &str) -> Result<usize, Refusal> {
    let m = get().ok_or("no manifest")?;
    let p = m
        .programs
        .iter()
        .find(|p| p.process.name == name)
        .ok_or_else(|| Code::NotFound.with("no such program in the manifest"))?;
    if crate::quarantine::on(name) {
        return Err(Code::Already.with("the program is in quarantine (quarantine lift NAME)"));
    }
    let list = instances_of(p);
    let n = list
        .iter()
        .filter(|(n, _)| user::find_process(n).is_some())
        .count();
    if HUNG_RESTARTING.lock().iter().any(|(n, _)| n == name) {
        return Err(Code::Busy.with("a hung instance of this program is being restarted: try again later"));
    }
    {
        let mut r = RESTARTING.lock();
        if r.iter().any(|x| x == name) {
            return Err(Code::Busy.with("a restart of this program is already in progress"));
        }
        r.push(String::from(name));
    }
    let number = RESTARTS.fetch_add(1, Ordering::AcqRel) + 1;
    crate::audit::record("restart-console", name);
    let name: &'static str = &p.process.name;
    let (timeout_s, ready_s) = (p.stop_timeout_s, p.start_timeout_s);
    let listen: &'static [u16] = &p.listen;
    // По одному экземпляру (FAILURES В8): не стал готов — остальные не
    // трогаются, а изменения секретов и окружения с консоли, не проверенные
    // перезапуском, откатываются, и экземпляр поднимается с прежними.
    crate::executor::spawn(async move {
        let total = list.len();
        let mut failed = None;
        for (i, (pname, port)) in list.into_iter().enumerate() {
            let pid = user::find_process(&pname).map(|p| p.pid);
            let mut up = restart_one(&pname, port, timeout_s, ready_s).await;
            if let (true, None, Some(pid)) = (up, port, pid) {
                up = replaced_well(&pname, pid, listen, ready_s).await;
            }
            if !up {
                failed = Some((pname, port, total - i - 1));
                break;
            }
        }
        match failed {
            None => {
                crate::vault::settle(name);
                crate::envset::settle(name);
                crate::configs::settle(name);
                log!("apps", "restart {name}: done");
            }
            Some((pname, port, left)) => {
                crate::metrics::RESTART_FAILED.inc();
                FAILED_RESTART.fetch_max(number, Ordering::AcqRel);
                log!(
                    "apps",
                    "WARNING: restart {name}: {pname} did not get ready in {} s: {left} other instances not restarted",
                    ready_s
                );
                crate::audit::record("restart-failed", &pname);
                let secrets = crate::vault::revert(name).await;
                let env = crate::envset::revert(name).await;
                let configs = crate::configs::revert(name).await;
                if secrets || env || configs {
                    log!(
                        "apps",
                        "restart {name}: console changes reverted, restarting {pname} with the previous values"
                    );
                    // Надзор мог остановить экземпляр, падавший с новыми
                    // значениями: запуск снова.
                    if user::request_start(&pname).is_err() {
                        restart_one(&pname, port, timeout_s, ready_s).await;
                    }
                }
            }
        }
        RESTARTING.lock().retain(|x| x != name);
    });
    Ok(n)
}

/// Идёт ли перезапуск программы командой `restart`.
pub fn restarting(name: &str) -> bool {
    RESTARTING.lock().iter().any(|x| x == name)
}

/// Идёт ли перезапуск какой-нибудь программы командой `restart`.
pub fn restarting_any() -> bool {
    !RESTARTING.lock().is_empty()
}

/// Запускает остановленные экземпляры программы: сколько их.
pub fn start_stopped(name: &str) -> usize {
    let program = get().and_then(|m| m.programs.iter().find(|p| p.process.name == name));
    let stopped = program.map(instances_of).unwrap_or_default();
    stopped
        .iter()
        .filter(|(n, _)| user::find_process(n).is_none() && user::request_start(n).is_ok())
        .count()
}

/// Сколько процесс без портов должен проработать после перезапуска, мс.
const RESTART_ALIVE_MS: u64 = 5_000;

/// Поднялся ли после перезапуска процесс `old` программы без внешнего порта
/// (база, рабочий процесс): замена слушает `listen`, а без него работает
/// [`RESTART_ALIVE_MS`] с тех пор, как появилась, даже если срок за это время
/// выйдет. Вышла раньше — нет. Долгое восстановление базы — не отказ: к
/// сроку она жива, но об этом говорит строка в логе.
async fn replaced_well(pname: &str, old: u32, listen: &[u16], ready_s: u32) -> bool {
    let start = crate::time::uptime_us();
    let mut seen: Option<Arc<Process>> = None;
    let mut born = start;
    loop {
        let now = crate::time::uptime_us();
        let is_late = now.saturating_sub(start) / 1000 >= u64::from(ready_s) * 1000;
        let is_steady = now.saturating_sub(born) / 1000 >= RESTART_ALIVE_MS;
        match &seen {
            None => {
                seen = user::find_process(pname).filter(|p| p.pid != old);
                born = now;
                if seen.is_none() && is_late {
                    return false;
                }
            }
            Some(p) if p.finished_code().is_some() => return p.finished_code() == Some(0),
            Some(_) if !listen.is_empty() && listen.iter().all(|&port| user::socket::listening(port)) => {
                return true;
            }
            Some(_) if listen.is_empty() && is_steady => return true,
            Some(_) if is_steady && is_late => {
                log!("apps", "WARNING: restart: {pname} runs, but does not listen yet after {ready_s} s");
                return true;
            }
            Some(_) => {}
        }
        crate::timer::sleep_ms(STOP_POLL_MS).await;
    }
}

/// Мягкий перезапуск одного экземпляра: вывод из выбора, остановка, ждать,
/// пока замена слушает, вернуть в выбор.
/// `false` — экземпляр с портом не стал готов за `ready_s`.
async fn restart_one(pname: &str, port: Option<u16>, timeout_s: u32, ready_s: u32) -> bool {
    match user::find_process(pname) {
        Some(proc) => restart_process(proc, pname, port, timeout_s, ready_s).await,
        None => true,
    }
}

/// [`restart_one`] для процесса `proc`: за время до остановки под именем мог
/// появиться другой.
async fn restart_process(proc: Arc<user::Process>, pname: &str, port: Option<u16>, timeout_s: u32, ready_s: u32) -> bool {
    if proc.finished_code().is_some() {
        return true;
    }
    let pid = proc.pid;
    let generation = proc.policy.generation;
    // Экземпляр, который и до перезапуска не был готов (нет базы), готовым
    // после него не обязан стать: ждать только прослушивания.
    let settled = port.is_some_and(|port| crate::readiness::settled(port, generation));
    proc.request_restart();
    let how = stop_process(&proc, port, timeout_s).await;
    drop(proc);
    let mut ready = true;
    if let Some(port) = port {
        let start = crate::time::uptime_us();
        let up = || {
            user::find_process(pname)
                .is_some_and(|p| p.pid != pid && p.is_ready() && instance_listening(port))
                && (!settled || crate::readiness::settled(port, generation))
        };
        while !up() && crate::time::uptime_us().saturating_sub(start) < u64::from(ready_s) * 1_000_000 {
            crate::timer::sleep_ms(STOP_POLL_MS).await;
        }
        ready = up();
        crate::gateway::drain(port, false);
    }
    log!("apps", "restart {pname}: {how}");
    ready
}

/// Адрес машины сменился (FAILURES С10): терминатор TLS получил адрес
/// входной точки при запуске (`UPSTREAM_HOST`) и подключался бы к старому —
/// мягкий перезапуск с новым. Слушающие сокеты входной точки к адресу не
/// привязаны (`tcp::Listen::Public`).
pub fn address_changed() {
    let Some(m) = get() else { return };
    for p in m.programs.iter().filter(|p| p.tls) {
        match restart(&p.process.name) {
            Ok(n) if n > 0 => log!(
                "apps",
                "address changed: TLS terminator {} restarted for the new gateway address",
                p.process.name
            ),
            Ok(_) => {}
            Err(e) => log!(
                "apps",
                "address changed: TLS terminator {}: {e}",
                p.process.name
            ),
        }
    }
    crate::acme::network_changed();
}

/// Программы, экземпляр которых (порт) перезапускается как зависший: не
/// больше одного на программу сразу, из какого бы источника ни пришёл повод.
static HUNG_RESTARTING: IrqMutex<Vec<(String, u16)>> = IrqMutex::new("hung restarts", Vec::new());

/// Чем кончился перезапуск зависшего экземпляра.
enum Replaced {
    Ready,
    Quarantined,
    Late,
}

/// Стала ли готова замена зависшего экземпляра за `ready_s`.
/// [`restart_one`] этого не знает: зависший и сам был не готов, и от его
/// замены она ждёт только прослушивания. Программа в карантине — не отказ.
async fn became_ready(program: &str, pname: &str, port: u16, ready_s: u32) -> Replaced {
    let start = crate::time::uptime_us();
    loop {
        let ready = user::find_process(pname).is_some_and(|p| {
            p.is_ready()
                && instance_listening(port)
                && crate::readiness::settled(port, p.policy.generation)
        });
        if crate::quarantine::on(program) {
            return Replaced::Quarantined;
        }
        if ready {
            return Replaced::Ready;
        }
        if crate::time::uptime_us().saturating_sub(start) >= u64::from(ready_s) * 1_000_000 {
            return Replaced::Late;
        }
        crate::timer::sleep_ms(STOP_POLL_MS).await;
    }
}

/// Путь, которым ядро спрашивает экземпляр на порту `port`: `health` его
/// программы, а без него — корень.
pub fn health_path(port: u16) -> &'static str {
    let owner = get().and_then(|m| {
        let mut all = m.programs.iter();
        all.find(|p| instances_of(p).into_iter().any(|(_, q)| q == Some(port)))
    });
    owner.and_then(|p| p.health.as_deref()).unwrap_or("/")
}

/// Зависший экземпляр на порту `port` (FAILURES П5: снова ошибки 502–504
/// после 30 с вне выбора входной точки; аудит F8: цикл событий стоит
/// [`crate::config::LOOP_HUNG_MS`]) — мягкий перезапуск. `false` — такого
/// экземпляра нет или его программа уже перезапускается (и другой её
/// экземпляр: все сразу не останавливаются). `pid` — процесс, который завис:
/// при подмене выпуска под тем же именем и портом работают два, и
/// перезапускать другой нельзя.
pub fn restart_hung(port: u16, pid: Option<u32>, why: &str) -> bool {
    let Some(m) = get() else { return false };
    let Some((p, pname)) = m.programs.iter().find_map(|p| {
        instances_of(p)
            .into_iter()
            .find(|(_, q)| *q == Some(port))
            .map(|(n, _)| (p, n))
    }) else {
        return false;
    };
    let Some(proc) = user::find_process(&pname).filter(|f| pid.is_none_or(|pid| f.pid == pid)) else {
        return false;
    };
    if RESTARTING.lock().contains(&p.process.name) {
        return false;
    }
    {
        let mut h = HUNG_RESTARTING.lock();
        if h.iter().any(|(n, _)| *n == p.process.name) {
            return false;
        }
        h.push((p.process.name.clone(), port));
    }
    crate::metrics::GW_INSTANCE_RESTARTED.inc();
    log!("apps", "WARNING: {pname}: {why}: restarting the instance");
    crate::audit::record("restart-hung", &pname);
    let (timeout_s, ready_s) = (p.stop_timeout_s, p.start_timeout_s);
    crate::executor::spawn(async move {
        let up = restart_process(proc, &pname, Some(port), timeout_s, ready_s).await;
        HUNG_RESTARTING.lock().retain(|(_, q)| *q != port);
        let end = match up || crate::quarantine::on(&p.process.name) {
            true => became_ready(&p.process.name, &pname, port, ready_s).await,
            false => Replaced::Late,
        };
        match end {
            Replaced::Ready => crate::metrics::GW_INSTANCE_RESTART_READY.inc(),
            Replaced::Quarantined => crate::metrics::GW_INSTANCE_RESTART_QUARANTINED.inc(),
            Replaced::Late => {
                crate::metrics::GW_INSTANCE_RESTART_FAILED.inc();
                log!(
                    "apps",
                    "WARNING: {pname}: did not get ready in {} s after the restart",
                    ready_s
                );
                crate::audit::record("restart-hung-failed", &pname);
            }
        }
    });
    true
}

/// Порт процесса и сколько секунд дать ему на остановку — по манифесту его
/// поколения; `None` — это не программа и не идущее задание: запись задания в
/// `/data` оборвал бы сброс машины, а миграция писала бы поверх замены данных.
fn stops(proc: &user::Process) -> Option<(Option<u16>, u32)> {
    let m = of(proc.policy.generation)?;
    let program = m.programs.iter().find_map(|p| {
        let mut all = instances_of(p).into_iter();
        let (_, port) = all.find(|(name, _)| *name == proc.name)?;
        Some((port, p.stop_timeout_s))
    });
    program.or_else(|| {
        m.jobs
            .iter()
            .any(|j| j.process.name == proc.name)
            .then_some((None, wsos_manifest::STOP_TIMEOUT_S))
    })
}

/// Штатная остановка (перезагрузка с консоли, `boot::reboot_clean`): все
/// программы мягко, разом; ждать — до самого долгого `stop_timeout_s`.
/// Надзор их больше не перезапускает.
///
/// Ошибка — кто не вышел за срок: данные под ним не менять.
pub async fn stop_all() -> Result<(), String> {
    user::begin_shutdown();
    if get().is_none() {
        return Ok(());
    }
    #[cfg(feature = "migrate-fault-test")]
    if crate::migrate::faulty("fault-stop").await {
        return Err(String::from("programs still stopping: test"));
    }
    let mut procs: Vec<(Arc<user::Process>, Option<u16>, u64)> = Vec::new();
    let start = crate::time::uptime_us();
    // Все поколения, а не только то, что в работе: посреди подмены выпуска
    // прежнее ещё дорабатывает запросы, а новое уже могло писать на том.
    for proc in user::alive() {
        if let Some((port, timeout_s)) = stops(&proc) {
            procs.push((proc, port, start + u64::from(timeout_s) * 1_000_000));
        }
    }
    if procs.is_empty() {
        return jobs_over(None).await;
    }
    for (_, port, _) in &procs {
        if let Some(port) = port {
            crate::gateway::drain(*port, true);
        }
    }
    let now = || crate::time::uptime_us();
    // Начатые запросы.
    while procs.iter().any(|(p, port, until)| {
        port.is_some_and(|port| crate::gateway::in_flight(port) > 0)
            && now() < *until
            && p.finished_code().is_none()
    }) {
        crate::timer::sleep_ms(STOP_POLL_MS).await;
    }
    for (p, _, _) in &procs {
        p.ask_to_stop();
    }
    // Убитая программа ещё отдаёт память и файлы: пока она не вышла, данные
    // под ней менять рано.
    let last = procs.iter().map(|(_, _, until)| *until).max().unwrap_or(start);
    let last = last + u64::from(wsos_manifest::STOP_TIMEOUT_S) * 1_000_000;
    let mut stopped = Ok(());
    loop {
        procs.retain(|(p, ..)| p.finished_code().is_none());
        if procs.is_empty() {
            break;
        }
        if now() >= last {
            let names: Vec<&str> = procs.iter().map(|(p, ..)| p.name.as_str()).collect();
            let why = alloc::format!("programs still stopping: {}", names.join(", "));
            log!("apps", "WARNING: {why}");
            stopped = Err(why);
            break;
        }
        for (p, _, until) in &mut procs {
            if now() >= *until {
                p.kill();
                *until = u64::MAX;
            }
        }
        crate::timer::sleep_ms(STOP_POLL_MS).await;
    }
    let stopped = stopped.and(jobs_over(None).await);
    if stopped.is_ok() {
        log!("apps", "programs stopped in {} ms", (now() - start) / 1000);
    }
    stopped
}

/// Задание консоли по имени.
pub fn console_job(name: &str) -> Option<&'static wsos_manifest::Job> {
    get()?
        .jobs
        .iter()
        .find(|j| j.when == When::Console && j.process.name == name)
}

/// Задания консоли.
pub fn console_jobs() -> impl Iterator<Item = &'static wsos_manifest::Job> {
    get()
        .into_iter()
        .flat_map(|m| m.jobs.iter().filter(|j| j.when == When::Console))
}

/// Режим пула для `listen` (для `socket.rs`).
pub fn pool_listen(mode: &ListenMode) -> Listen {
    match mode {
        ListenMode::Instance => Listen::Loopback,
        ListenMode::Tls => Listen::Any,
        ListenMode::Local => Listen::Local,
    }
}

/// Слушает ли порт экземпляра какая-нибудь программа. По каналам входной точки,
/// а не по пулу TCP: пул закрывается позже, и запрос в этом промежутке ушёл бы
/// к уже остановленному экземпляру (502).
pub fn instance_listening(port: u16) -> bool {
    crate::net::pipe::listening(port)
}
