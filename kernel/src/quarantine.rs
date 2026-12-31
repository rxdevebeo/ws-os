//! Карантин программы (блок Ж): `quarantine ИМЯ` с
//! консоли, когда программу считают захваченной.
//!
//! - Процессы программы убиваются сразу, без `SIGTERM` и `stop_timeout_s`:
//!   с ними закрываются её соединения HTTP, туннели WebSocket и исходящие.
//!   Ни надзор, ни подмена выпуска, ни `start` её не запускают, как и её
//!   задания (`before` и те, что работают в её области `/data`). Запрет стоит
//!   в одном месте — `apps::start`, остальное лишь не ждёт напрасно.
//! - Входная точка отвечает на запросы к программе страницей обслуживания
//!   (503, [`page`]); её ответы из кэша убраны.
//! - `/data` не трогается — для разбора (`ssh HOST volume …`).
//! - Здоровье загрузки карантин не портит: выпуск, который лечит программу,
//!   должен подтвердиться, а мониторинг — не выводить машину с соседями. Виден
//!   в `status`, `ps`, метрике `programs_quarantined` и журнале.
//! - Список — служебный файл тома `.wsos/quarantine`: переживает перезагрузку
//!   и выпуск; архив тома его не меняет. Без тома и при ошибке записи — до
//!   перезагрузки: об этом говорят ответ команды, `status` (`not-saved`) и,
//!   при ошибке записи, код отказа, а повтор команды дописывает список на том.
//! - Снимает только `quarantine lift ИМЯ`, и на том же выпуске, что работал
//!   при захвате, — лишь с `--same-release`.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use wsos_manifest::{Job, Manifest, When};
use wsos_manifest::commands::{Code, Refusal};

/// Файл списка на томе.
pub const FILE: &str = "quarantine";

struct Entry {
    name: String,
    /// Выпуск, который работал ([`release_id`]).
    release: String,
    since: u64,
}

static LIST: IrqMutex<Vec<Entry>> = IrqMutex::new("quarantine", Vec::new());
/// Длина списка: у обычной машины проверка на каждый запрос — одно чтение.
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// Счётчик карантинов: надзор, начатый до последнего, больше не действует
/// ([`Watch`]), даже если карантин уже снят.
static EPOCH: AtomicU32 = AtomicU32::new(0);
/// Последний карантин программы: (имя, номер).
static LAST: IrqMutex<Vec<(String, u32)>> = IrqMutex::new("quarantine epochs", Vec::new());

/// Надзор за программой, начатый сейчас.
#[derive(Clone, Copy)]
pub struct Watch {
    name: &'static str,
    epoch: u32,
}

impl Watch {
    /// `None` — программа в карантине.
    pub fn new(name: &'static str) -> Option<Watch> {
        let epoch = EPOCH.load(Ordering::Acquire);
        (!on(name)).then_some(Watch { name, epoch })
    }

    /// Программу с тех пор отправляли в карантин: этот надзор закончен, после
    /// снятия её запускает новый.
    pub fn over(&self) -> bool {
        EPOCH.load(Ordering::Acquire) != self.epoch
            && LAST
                .lock()
                .iter()
                .any(|(n, e)| n == self.name && *e > self.epoch)
    }
}

/// В карантине ли программа или задание манифеста с этим именем.
pub fn on(name: &str) -> bool {
    COUNT.load(Ordering::Acquire) != 0 && LIST.lock().iter().any(|e| e.name == name)
}

/// Имена в карантине.
pub fn names() -> Vec<String> {
    if COUNT.load(Ordering::Acquire) == 0 {
        return Vec::new();
    }
    LIST.lock().iter().map(|e| e.name.clone()).collect()
}

/// Не запускать ли задание: оно само в карантине, готовит такую программу
/// или работает в области `/data`, где без карантина не осталось никого.
pub fn holds(m: &Manifest, job: &Job) -> bool {
    if COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    if on(&job.process.name) {
        return true;
    }
    if let When::Before(i) = job.when {
        return on(&m.programs[i].process.name);
    }
    let mut same = m
        .programs
        .iter()
        .filter(|p| p.process.area == job.process.area)
        .peekable();
    same.peek().is_some() && same.all(|p| on(&p.process.name))
}

/// Внешний порт программы в карантине.
fn port_held(port: u16) -> bool {
    crate::apps::get().is_some_and(|m| {
        m.programs
            .iter()
            .any(|p| p.port == Some(port) && on(&p.process.name))
    })
}

/// Отвечает ли за программу на `port` входная точка.
fn held(port: u16) -> bool {
    any() && port_held(port)
}

/// Есть ли хоть одна программа в карантине.
pub fn any() -> bool {
    COUNT.load(Ordering::Acquire) != 0
}

/// Страница обслуживания. Всё своё, без внешних файлов: любой путь программы
/// отвечает ею же. Логотип — `logo.svg`.
const BODY: &str = include_str!("quarantine.html");
/// Место под заголовки в [`page`].
const HEAD_ROOM: usize = 256;
// Ответ длиннее буфера запроса входная точка молча не отдала бы.
const _: () = assert!(BODY.len() + HEAD_ROOM <= wsos_gateway::ring3::MAX_BUF);

/// Ответ входной точки на запрос к программе в карантине; `None` — программа
/// работает.
/// `keep` — держать ли соединение, `head` — ответ без тела.
pub fn page(port: u16, keep: bool, head: bool) -> Option<Vec<u8>> {
    if !held(port) {
        return None;
    }
    let body = if head { "" } else { BODY };
    let out = alloc::format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\n\
Content-Length: {}\r\nRetry-After: 600\r\nCache-Control: no-store\r\nConnection: {}\r\n\r\n{body}",
        BODY.len(),
        if keep { "keep-alive" } else { "close" },
    );
    Some(out.into_bytes())
}

/// Что сейчас работает: SHA-256 контейнера выпуска или образа; `-` — неизвестно.
fn release_id() -> String {
    match crate::release::running().1 {
        Some(sha) => sha.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }),
        None => crate::boot::image_id(),
    }
}

fn counted(list: &[Entry]) {
    COUNT.store(list.len(), Ordering::Release);
    crate::metrics::PROGRAMS_QUARANTINED.set(list.len() as u64);
}

fn render() -> Vec<u8> {
    LIST.lock()
        .iter()
        .fold(String::new(), |mut s, e| {
            let _ = writeln!(s, "{} {} {}", e.name, e.release, e.since);
            s
        })
        .into_bytes()
}

/// Список с тома; зовётся до запуска программ.
pub fn init() {
    let Some(text) = crate::volume::kernel_file(FILE) else {
        return;
    };
    let mut list = LIST.lock();
    // Второй раз — после запасного ключа (`vaultkey.rs`): начатое без него
    // остаётся.
    let before = core::mem::take(&mut *list);
    for line in String::from_utf8_lossy(&text).lines() {
        let mut w = line.split_whitespace();
        // Испорченный хвост строки карантин не снимает.
        let Some(name) = w.next() else { continue };
        list.push(Entry {
            name: String::from(name),
            release: String::from(w.next().unwrap_or("-")),
            since: w.next().and_then(|s| s.parse().ok()).unwrap_or(0),
        });
    }
    for e in before {
        if !list.iter().any(|x| x.name == e.name) {
            list.push(e);
        }
    }
    counted(&list);
    for e in list.iter() {
        log!(
            "quarantine",
            "WARNING: {} is in quarantine: not started (ssh HOST quarantine)",
            e.name
        );
    }
}

pub async fn save() -> &'static str {
    if !crate::volume::mounted() {
        return "in effect until reboot: no data volume";
    }
    match crate::volume::write_kernel_file(FILE, render).await {
        Ok(()) => "saved on the data volume",
        Err(_) => "in effect, but NOT saved on the volume: lasts until reboot",
    }
}

/// Имена процессов программы или задания.
fn processes(m: &Manifest, name: &str) -> Option<Vec<String>> {
    if let Some(p) = m.programs.iter().find(|p| p.process.name == name) {
        let mut out: Vec<String> = crate::apps::instances_of(p)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        out.extend(
            m.jobs
                .iter()
                .filter(|j| holds(m, j))
                .map(|j| j.process.name.clone()),
        );
        return Some(out);
    }
    let job = m.jobs.iter().find(|j| j.process.name == name)?;
    Some(alloc::vec![job.process.name.clone()])
}

fn purge(m: &Manifest, name: &str) {
    let port = m
        .programs
        .iter()
        .find(|p| p.process.name == name)
        .and_then(|p| p.port);
    if let Some(port) = port {
        crate::respcache::forget_owner(port);
    }
}

/// `quarantine ИМЯ`.
pub async fn enter(name: &str) -> Result<String, Refusal> {
    let m = crate::apps::get().ok_or("no manifest")?;
    if processes(m, name).is_none() {
        return Err(Code::NotFound.with(alloc::format!("no program or job {name} in the manifest")));
    }
    if on(name) && crate::volume::unsaved(FILE) {
        let saved = save().await;
        return Ok(alloc::format!("{name}: already in quarantine; {saved}\n"));
    }
    {
        let mut list = LIST.lock();
        if list.iter().any(|e| e.name == name) {
            return Err(Code::Already.with(alloc::format!("{name} is already in quarantine")));
        }
        list.push(Entry {
            name: String::from(name),
            release: release_id(),
            since: crate::clock::now_unix_us() / 1_000_000,
        });
        counted(&list);
    }
    {
        let mut last = LAST.lock();
        let epoch = EPOCH.load(Ordering::Acquire) + 1;
        last.retain(|(n, _)| n != name);
        last.push((String::from(name), epoch));
        EPOCH.store(epoch, Ordering::Release);
    }
    // Запуск, начатый до запрета, `apps::start` обрывает сам.
    let killed = crate::user::kill_named(&processes(m, name).unwrap_or_default()).await;
    // После процессов: ответ, который они успели отдать, уже записан.
    purge(m, name);
    log!(
        "quarantine",
        "WARNING: {name}: {killed} processes killed, not started again until quarantine lift"
    );
    crate::audit::record("quarantine", &alloc::format!("{name} killed {killed}"));
    let saved = save().await;
    Ok(alloc::format!(
        "{name}: in quarantine: {killed} processes killed, /data untouched; {saved}\n"
    ))
}

/// `quarantine lift ИМЯ [--same-release]`.
pub async fn lift(name: &str, same_release: bool) -> Result<String, Refusal> {
    // Не посреди подмены выпуска: программа запустилась бы в поколении,
    // которое уже останавливают.
    let _turn = crate::release::begin()?;
    let now = release_id();
    {
        let mut list = LIST.lock();
        let i = list
            .iter()
            .position(|e| e.name == name)
            .ok_or_else(|| Code::Already.with(alloc::format!("{name} is not in quarantine")))?;
        if !same_release && (list[i].release == now || now == "-") {
            return Err(Code::Failed.with(
                "the same release is running as when the program was quarantined: deploy a trusted one first, \
or quarantine lift NAME --same-release if the release is not to blame and /data is checked",
            ));
        }
        list.remove(i);
        counted(&list);
    }
    crate::audit::record("quarantine-lift", name);
    log!("quarantine", "{name}: lifted from the console");
    let saved = save().await;
    if let Some(m) = crate::apps::get() {
        purge(m, name);
        if let Some(i) = m.programs.iter().position(|p| p.process.name == name) {
            for pname in processes(m, name).unwrap_or_default() {
                crate::fs::clean_tmp(crate::apps::live(), &pname).await;
            }
            // В режиме восстановления программы ждут `boot clear`.
            if !crate::boot::recovery() {
                crate::apps::unblock(name);
                crate::executor::spawn(crate::apps::program(m, i, crate::apps::live(), true));
            }
        }
    }
    Ok(alloc::format!("{name}: out of quarantine; {saved}\n"))
}

/// Текст команды `quarantine`.
pub fn text() -> String {
    let mut t = String::new();
    for e in LIST.lock().iter() {
        let short = e.release.get(..12).unwrap_or(&e.release);
        let _ = writeln!(
            t,
            "{:<16} since {} (unix time), release {short}",
            e.name, e.since
        );
    }
    if t.is_empty() {
        t.push_str("no programs in quarantine\n");
    }
    t
}
