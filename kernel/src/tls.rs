//! Сертификаты TLS во время работы: по серверам манифеста (этап 14),
//! продление и замена без нового образа (`tls`, `ssh HOST tls set [СЕРВЕР]
//! < пакет.pem`, `tls reset [СЕРВЕР]`).
//!
//! - Место сертификата — общее (без имени: `tls/cert.pem`, `tls/key.pem` в
//!   секретах, файл тома `.wsos/tls`) и по одному у каждого сервера с
//!   `ssl_certificate` `file` или `acme` (`tls/ИМЯ/cert.pem`, `tls/ИМЯ/key.pem`,
//!   файл тома `.wsos/tls.ИМЯ`). Терминатор выбирает по SNI запись сервера
//!   (точное имя, затем маска), иначе — общий сертификат, а без него — сервер
//!   `default_server`.
//! - У места два источника: образ и том (с консоли или от ACME). При загрузке
//!   действует выпущенный позже из действующих сейчас (`not_before ≤ now <
//!   not_after`). Новая метка `rules_reset` манифеста отбрасывает пакеты тома.
//!   Пакет с консоли ACME не заменяет ([`install`]).
//! - Терминатор получает набор файлом `/run/wsos/tls` (читает его только он,
//!   [`set_file`]) и перечитывает по `SIGHUP`: смена одного сервера не рвёт
//!   соединения других. После смены ядро проверяет рукопожатием TLS 1.2 с SNI
//!   этого сервера, что терминатор отдаёт новый сертификат ([`handshake`]);
//!   иначе возвращает прежний. На томе пакет сохраняется только после
//!   проверки. Смены идут по одной и отдельной задачей: обрыв сеанса SSH не
//!   оставляет их на полпути.
//! - Ключи билетов сессий TLS — файлом `/run/wsos/tls-tickets`
//!   ([`tickets_file`]): сессии переживают перезапуск терминатора и продление
//!   сертификата, но не `tls set` и `tls reset`.
//! - Пакет сервера должен покрывать все его `server_name`.
//! - Срок: `tls_cert_not_after` в метриках — ближайший конец срока среди
//!   действующих, предупреждение в логе раз в сутки по каждому месту, когда
//!   до конца меньше 14 дней.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use embassy_futures::select::{Either, select};
use sha2::{Digest, Sha256};
use wsos_manifest::server::Certificate;
use wsos_manifest::tls::{self, Bundle, CertInfo};

/// Файл общего пакета на томе; у сервера — `tls.ИМЯ`.
const FILE: &str = "tls";
/// Предупреждать, когда до конца срока меньше стольких дней.
const WARN_DAYS: i64 = 14;
/// Ожидание терминатора, который ещё не запущен (ждал первого сертификата
/// или перезапускается: надзор — с задержкой до минуты).
const START_WAIT_MS: u64 = 70_000;
/// Ожидание нового сертификата в рукопожатии после `SIGHUP`.
const RELOAD_WAIT_MS: u64 = 10_000;
/// Пауза после `SIGHUP` до первой проверки: терминатор успевает перечитать.
const RELOAD_SETTLE_MS: u64 = 1_000;
/// Ожидание ответа на проверочное рукопожатие.
const PROBE_WAIT_MS: u64 = 5_000;
const SIGHUP: u32 = 1;

/// Откуда пакет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Image,
    Console,
    Acme,
}

impl Origin {
    fn name(self) -> &'static str {
        match self {
            Origin::Image => "image",
            Origin::Console => "console",
            Origin::Acme => "acme",
        }
    }
}

/// Пакет: PEM цепочки и ключа, сведения о сертификате (если разобрался).
struct Pem {
    cert: String,
    /// Закрытый ключ: затирается, когда пакет больше не нужен (аудит
    /// 2026-12-16, M12).
    key: wsos_vault::Zeroizing<String>,
    info: Option<CertInfo>,
    origin: Origin,
}

impl Pem {
    fn new(b: Bundle, origin: Origin) -> Self {
        Pem {
            cert: b.cert_pem,
            key: wsos_vault::Zeroizing::new(b.key_pem),
            info: Some(b.info),
            origin,
        }
    }
}

/// Место сертификата: общее или сервера.
struct Slot {
    /// Имя сервера; пусто — общий.
    server: String,
    /// `server_name` сервера.
    names: Vec<String>,
    acme: bool,
    image: Option<Arc<Pem>>,
    volume: Option<Arc<Pem>>,
    /// Действует пакет тома.
    use_volume: bool,
}

impl Slot {
    fn current(&self) -> Option<&Arc<Pem>> {
        if self.use_volume {
            self.volume.as_ref()
        } else {
            self.image.as_ref()
        }
    }

    fn label(&self) -> &str {
        if self.server.is_empty() {
            "common"
        } else {
            &self.server
        }
    }

    fn file(&self) -> String {
        if self.server.is_empty() {
            String::from(FILE)
        } else {
            alloc::format!("{FILE}.{}", self.server)
        }
    }
}

static STATE: IrqMutex<Vec<Slot>> = IrqMutex::new("tls", Vec::new());

fn now() -> i64 {
    (crate::clock::now_unix_us() / 1_000_000) as i64
}

/// Пакеты образа и тома; зовётся до запуска программ.
pub fn init(m: &wsos_manifest::Manifest) {
    if !m.programs.iter().any(|p| p.tls) {
        return;
    }
    read(m);
    crate::executor::spawn(watch_expiry());
}

/// Пакеты заново, когда ключ хранилища открылся во время работы: терминатор
/// ждёт первого ([`any`]) или перечитывает набор.
pub fn reload(m: &wsos_manifest::Manifest) {
    let Some(name) = terminator() else { return };
    read(m);
    if let Some(p) = crate::user::find_process(name) {
        crate::user::post_signal(&p, SIGHUP);
    }
}

fn read(m: &wsos_manifest::Manifest) {
    let mut slots = places(m);
    for slot in &mut slots {
        load(slot, m);
    }
    let lines: Vec<String> = slots
        .iter()
        .filter(|s| s.current().is_some())
        .map(summary_line)
        .collect();
    *STATE.lock() = slots;
    if lines.is_empty() {
        log!(
            "tls",
            "no certificate yet: the terminator waits for tls set or ACME"
        );
    }
    for l in lines {
        log!("tls", "{l}");
    }
    update_metric();
}

/// Серверы нового манифеста (подмена на ходу): места прежних серверов — с их
/// пакетами, у новых — из образа или с тома; терминатор перечитывает набор.
pub fn adopt(m: &wsos_manifest::Manifest) {
    let Some(name) = terminator() else { return };
    let mut slots = places(m);
    let mut fresh: Vec<usize> = Vec::new();
    {
        let st = STATE.lock();
        let same = st.len() == slots.len()
            && st
                .iter()
                .zip(&slots)
                .all(|(a, b)| a.server == b.server && a.names == b.names && a.acme == b.acme)
            && *SITES.lock() == tls::set::sites(m);
        if same {
            return;
        }
        for (i, slot) in slots.iter_mut().enumerate() {
            match st.iter().find(|s| s.server == slot.server) {
                Some(s) => {
                    slot.image = s.image.clone();
                    slot.volume = s.volume.clone();
                    slot.use_volume = s.use_volume;
                }
                None => fresh.push(i),
            }
        }
    }
    for i in fresh {
        load(&mut slots[i], m);
        log!("tls", "{}", summary_line(&slots[i]));
    }
    {
        // Пока сертификаты новых серверов читались, `tls set` мог поставить
        // пакет прежнему.
        let mut st = STATE.lock();
        for slot in &mut slots {
            if let Some(s) = st.iter().find(|s| s.server == slot.server) {
                slot.image = s.image.clone();
                slot.volume = s.volume.clone();
                slot.use_volume = s.use_volume;
            }
        }
        *st = slots;
    }
    update_metric();
    if let Some(p) = crate::user::find_process(name) {
        crate::user::post_signal(&p, SIGHUP);
    }
}

/// Места сертификатов по манифесту, пока пустые.
fn places(m: &wsos_manifest::Manifest) -> Vec<Slot> {
    let mut slots = alloc::vec![Slot {
        server: String::new(),
        names: Vec::new(),
        acme: false,
        image: None,
        volume: None,
        use_volume: false
    }];
    for s in m
        .servers
        .iter()
        .filter(|s| s.certificate != Certificate::Off)
    {
        slots.push(Slot {
            server: s.name.clone(),
            names: s.names.iter().map(|n| alloc::format!("{n}")).collect(),
            acme: s.certificate == Certificate::Acme,
            image: None,
            volume: None,
            use_volume: false,
        });
    }
    slots
}

/// Пакеты места из секретов и с тома; выбор действующего.
fn load(slot: &mut Slot, m: &wsos_manifest::Manifest) {
    let text = |name: &str| crate::secrets::get(name).and_then(|b| core::str::from_utf8(b).ok());
    let dir = if slot.server.is_empty() {
        String::from("tls")
    } else {
        alloc::format!("tls/{}", slot.server)
    };
    slot.image = match (
        text(&alloc::format!("{dir}/cert.pem")),
        text(&alloc::format!("{dir}/key.pem")),
    ) {
        (Some(cert), Some(key)) => Some(Arc::new(
            match tls::bundle(&alloc::format!("{cert}\n{key}"), i64::MIN) {
                Ok(b) => Pem::new(b, Origin::Image),
                // Терминатор, возможно, разберёт то, что не разобрал этот
                // разбор: пакет образа передаётся как есть, без сведений.
                Err(e) => {
                    log!(
                        "tls",
                        "{}: image certificate: {e}: passed to the terminator as is",
                        slot.label()
                    );
                    Pem {
                        cert: String::from(cert),
                        key: wsos_vault::Zeroizing::new(String::from(key)),
                        info: None,
                        origin: Origin::Image,
                    }
                }
            },
        )),
        _ => None,
    };
    if let Some(data) = crate::volume::kernel_file(&slot.file()).filter(|d| !d.is_empty())
        && let Some(plain) = open_saved(slot.label(), data)
    {
        let text = String::from_utf8_lossy(&plain);
        let saved_reset = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("# reset "))
            .map(str::trim);
        let origin = match text
            .lines()
            .find_map(|l| l.trim().strip_prefix("# origin "))
            .map(str::trim)
        {
            Some("acme") => Origin::Acme,
            _ => Origin::Console,
        };
        if m.rules_reset.is_some() && saved_reset != m.rules_reset.as_deref() {
            log!(
                "tls",
                "{}: certificate on the volume dropped: rules_reset of the manifest is new",
                slot.label()
            );
        } else {
            match tls::bundle(&text, i64::MIN) {
                Ok(b) => slot.volume = Some(Arc::new(Pem::new(b, origin))),
                Err(e) => log!(
                    "tls",
                    "{}: certificate on the volume: {e}: ignored",
                    slot.label()
                ),
            }
        }
    }
    choose(slot);
}

/// Выбор действующего пакета места: от времени зависит, поэтому после
/// перевода часов — заново ([`clock_stepped`]).
fn choose(slot: &mut Slot) {
    let issued = |p: &Option<Arc<Pem>>| {
        p.as_ref()
            .and_then(|p| p.info.as_ref())
            .map(|i| i.not_before)
    };
    // Действующий сейчас: `not_before ≤ now < not_after`. Пакет образа без
    // сведений (не разобрался) считается действующим: его проверит
    // терминатор.
    let t = now();
    let valid = |p: &Option<Arc<Pem>>| {
        p.as_ref()
            .is_some_and(|p| p.info.as_ref().is_none_or(|i| i.valid_at(t)))
    };
    let newer = slot.volume.is_some()
        && (slot.image.is_none() || issued(&slot.volume) >= issued(&slot.image));
    slot.use_volume = match (valid(&slot.volume), valid(&slot.image)) {
        (true, true) => newer,
        (true, false) => true,
        (false, true) => false,
        (false, false) => {
            if slot.volume.is_some() || slot.image.is_some() {
                log!(
                    "tls",
                    "WARNING: {}: no certificate is valid now (expired or not yet valid): renew: ssh HOST tls set < bundle.pem",
                    slot.label()
                );
            }
            newer
        }
    };
    for (p, from, chosen) in [
        (&slot.image, "image", !slot.use_volume),
        (&slot.volume, "volume", slot.use_volume),
    ] {
        if p.is_some() && !valid(p) && !chosen {
            log!(
                "tls",
                "{}: certificate from the {from} is not valid now: skipped",
                slot.label()
            );
        }
    }
}

/// Часы переведены шагом: при загрузке с неверным временем действующим мог
/// быть выбран не тот пакет. Терминатор перечитывает набор, если выбор
/// сменился.
pub fn clock_stepped() {
    if STATE.lock().is_empty() {
        return;
    }
    crate::executor::spawn(async {
        // Смена сертификата с консоли идёт — сначала её итог.
        let _turn = OP.lock().await;
        let mut changed = Vec::new();
        for slot in STATE.lock().iter_mut() {
            let was = slot.use_volume;
            choose(slot);
            if slot.use_volume != was {
                changed.push(summary_line(slot));
            }
        }
        update_metric();
        if changed.is_empty() {
            return;
        }
        for line in changed {
            log!("tls", "clock set, {line}");
        }
        if let Some(p) = terminator().and_then(crate::user::find_process) {
            crate::user::post_signal(&p, SIGHUP);
        }
    });
}

/// Есть ли хоть один сертификат: без него терминатор ждёт `tls set`.
pub fn any() -> bool {
    STATE.lock().iter().any(|s| s.current().is_some())
}

/// Ключи билетов сессий для терминатора (`/run/wsos/tls-tickets`): живут
/// только в памяти ядра, меняются при чтении по сроку.
static TICKETS: IrqMutex<tls::tickets::Keys> =
    IrqMutex::new("tls tickets", tls::tickets::Keys::new());

pub fn tickets_file() -> wsos_vault::Zeroizing<String> {
    let mut fresh = wsos_vault::Zeroizing::new([0u8; tls::tickets::KEY]);
    let random = crate::rng::fill(&mut *fresh).is_ok();
    let text = TICKETS
        .lock()
        .text(crate::time::uptime_us() / 1_000_000, random.then_some(*fresh));
    wsos_vault::Zeroizing::new(text)
}

/// Владелец заменил сертификат сам: ключ мог быть украден, и сессии со
/// старым сертификатом больше не возобновляются.
fn forget_tickets() {
    TICKETS.lock().forget();
}

/// Имена и программы, которые терминатор прочитал последними.
static SITES: IrqMutex<String> = IrqMutex::new("tls sites", String::new());

/// Набор для терминатора (`/run/wsos/tls`, `wsos_manifest::tls::set`).
/// Запись `default` — общий сертификат, без него — сервер
/// `default_server`.
pub fn set_file() -> wsos_vault::Zeroizing<String> {
    let default_server = crate::apps::get()
        .and_then(|m| m.servers.iter().find(|s| s.default))
        .map(|s| s.name.clone());
    let st = STATE.lock();
    let common = st
        .iter()
        .any(|s| s.server.is_empty() && s.current().is_some());
    let mut entries: Vec<tls::set::Entry> = st
        .iter()
        .filter_map(|s| {
            let p = s.current()?;
            let default = if common {
                s.server.is_empty()
            } else {
                default_server.as_deref() == Some(s.server.as_str())
            };
            Some(tls::set::Entry {
                server: s.server.clone(),
                default,
                names: s.names.clone(),
                cert_pem: p.cert.clone(),
                key_pem: String::clone(&p.key),
            })
        })
        .collect();
    let sites = crate::apps::get().map(tls::set::sites).unwrap_or_default();
    let text = wsos_vault::Zeroizing::new(tls::set::render_with(&sites, &entries));
    *SITES.lock() = sites;
    for e in &mut entries {
        drop(wsos_vault::Zeroizing::new(core::mem::take(&mut e.key_pem)));
    }
    text
}

fn update_metric() {
    let after = STATE
        .lock()
        .iter()
        .filter_map(|s| {
            s.current()
                .and_then(|p| p.info.as_ref())
                .map(|i| i.not_after.max(0) as u64)
        })
        .min()
        .unwrap_or(0);
    crate::metrics::TLS_CERT_NOT_AFTER.set(after);
}

fn describe(i: &CertInfo) -> String {
    let days = (i.not_after - now()).div_euclid(86_400);
    alloc::format!(
        "{} until {} ({days} days)",
        i.names.join(" "),
        tls::date(i.not_after)
    )
}

fn summary_line(s: &Slot) -> String {
    match s.current() {
        Some(p) => match &p.info {
            Some(i) => alloc::format!(
                "{}: certificate from {}: {}",
                s.label(),
                p.origin.name(),
                describe(i)
            ),
            None => alloc::format!(
                "{}: certificate from {} (not parsed)",
                s.label(),
                p.origin.name()
            ),
        },
        None => alloc::format!("{}: no certificate", s.label()),
    }
}

/// Отпечаток SHA-256 сертификата сервера (первого в цепочке), как у
/// `openssl x509 -fingerprint -sha256`, без двоеточий.
fn fingerprint(cert_pem: &str) -> String {
    let der = tls::pem_blocks(cert_pem)
        .ok()
        .and_then(|b| b.into_iter().next())
        .map(|b| b.der)
        .unwrap_or_default();
    Sha256::digest(&der).iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Серверы, у которых есть сертификат, строками `have` файла состояния. Без
/// отпечатка: ACME меняет сертификат сам.
pub fn facts() -> Vec<String> {
    STATE
        .lock()
        .iter()
        .filter(|s| s.image.is_some() || s.volume.is_some())
        .map(|s| alloc::format!("have tls {}", s.label()))
        .collect()
}

/// Текст команды `tls`.
pub fn text() -> String {
    let st = STATE.lock();
    if st.is_empty() {
        return String::from("no TLS terminator\n");
    }
    let mut t = String::new();
    for s in st.iter() {
        if s.server.is_empty() && s.image.is_none() && s.volume.is_none() && st.len() > 1 {
            continue;
        }
        let names = if s.names.is_empty() {
            String::new()
        } else {
            alloc::format!(" ({})", s.names.join(" "))
        };
        let _ = writeln!(
            t,
            "{}{names}{}",
            s.label(),
            if s.acme { ", ssl_certificate acme" } else { "" }
        );
        if s.image.is_none() && s.volume.is_none() {
            let _ = writeln!(t, "    no certificate");
        }
        for (p, from, active) in [
            (&s.image, "image ", !s.use_volume),
            (&s.volume, "volume", s.use_volume),
        ] {
            let Some(p) = p else { continue };
            let mark = if active { "*" } else { " " };
            let origin = if p.origin == Origin::Image {
                String::new()
            } else {
                alloc::format!(" ({})", p.origin.name())
            };
            match &p.info {
                Some(i) => {
                    let _ = writeln!(t, "  {mark} {from}{origin}  {}", describe(i));
                }
                None => {
                    let _ = writeln!(t, "  {mark} {from}{origin}  (not parsed)");
                }
            }
            let _ = writeln!(t, "            sha256 {}", fingerprint(&p.cert));
        }
    }
    t.push_str(&crate::acme::results_text());
    if OP.busy() {
        let _ = writeln!(t, "a tls set or tls reset is in progress");
    }
    let _ = writeln!(
        t,
        "* in effect; set: ssh HOST tls set [SERVER] < fullchain-and-key.pem; tls reset [SERVER]: back to the image"
    );
    t
}

/// Имя программы-терминатора.
fn terminator() -> Option<&'static str> {
    crate::apps::get()?
        .programs
        .iter()
        .find(|p| p.tls)
        .map(|p| p.process.name.as_str())
}

/// Имя для SNI проверочного рукопожатия места: первое точное имя сервера
/// (маска — с меткой `wsos-probe`), у общего — имя, которого нет у серверов.
fn probe_sni(s: &Slot) -> String {
    match s
        .names
        .iter()
        .find(|n| !n.starts_with("*."))
        .or(s.names.first())
    {
        Some(n) => match n.strip_prefix("*.") {
            Some(suffix) => alloc::format!("wsos-probe.{suffix}"),
            None => n.clone(),
        },
        None => String::from("wsos-probe.invalid"),
    }
}

/// Терминатор перечитывает набор (`SIGHUP`; если он ещё не запущен —
/// прочтёт при запуске), затем ядро ждёт, что в рукопожатии с SNI места
/// `server` он отдаёт действующий там сертификат. `Ok` — как проверено,
/// `Err` — причина.
async fn apply(server: &str) -> Result<&'static str, String> {
    let name = terminator().ok_or("no TLS terminator in the manifest")?;
    let port = crate::apps::get().map_or(443, |m| m.tls_port);
    let (sni, expected) = {
        let st = STATE.lock();
        let s = st
            .iter()
            .find(|s| s.server == server)
            .ok_or("no such certificate place")?;
        // Своего сертификата у места не осталось (`tls reset` до выпуска
        // ACME): сравнивать не с чем, набор только перечитывается.
        if s.current().is_none() {
            drop(st);
            if let Some(p) = crate::user::find_process(name) {
                crate::user::post_signal(&p, SIGHUP);
            }
            return Ok("no certificate of its own now: the default one is served");
        }
        let expected = s
            .current()
            .and_then(|p| tls::pem_blocks(&p.cert).ok())
            .and_then(|b| b.into_iter().find(|b| b.label == "CERTIFICATE"))
            .map(|b| b.der);
        (probe_sni(s), expected)
    };
    let wait_ms = match crate::user::find_process(name) {
        Some(p) => {
            crate::user::post_signal(&p, SIGHUP);
            // Терминатор перечитывает набор в цикле событий (просыпается не
            // реже раза в 500 мс): раньше рукопожатие застало бы прежние
            // настройки — а при том же сертификате и чужом ключе приняло бы
            // пакет, который терминатор затем пропустит.
            crate::timer::sleep_ms(RELOAD_SETTLE_MS).await;
            RELOAD_WAIT_MS
        }
        None => START_WAIT_MS,
    };
    let started = crate::time::uptime_us();
    loop {
        let r = if crate::net::tcp::pool_exists(port) {
            handshake(port, &sni, expected.as_deref()).await
        } else {
            Err(String::from(
                "the terminator did not listen on the TLS port",
            ))
        };
        match r {
            Ok(checked) => return Ok(checked),
            Err(why) if crate::time::uptime_us() - started > wait_ms * 1000 => return Err(why),
            Err(_) => crate::timer::sleep_ms(300).await,
        }
    }
}

/// Проверка рукопожатием TLS 1.2 (`wsos_manifest::tls::probe`): ядро
/// соединяется с терминатором на 127.0.0.1 с SNI `sni`, читает ответ до
/// сертификата сервера и сравнивает его с `expected`. Так видно, что
/// терминатор принимает соединения, договаривается о шифре и отдаёт именно
/// новый сертификат. Ключ проверяет сам терминатор (ключ не от сертификата —
/// запись пропускается, отдаётся прежний). Если TLS 1.2 в терминаторе
/// выключен (alert `protocol_version`), сертификат в TLS 1.3 зашифрован и
/// не сравнить: это отказ, как и сертификат, который не разобран.
async fn handshake(port: u16, sni: &str, expected: Option<&[u8]>) -> Result<&'static str, String> {
    use tls::probe::{ALERT_PROTOCOL_VERSION, Answer, probe_client_hello, probe_response};
    let mut random = [0u8; 32];
    if crate::rng::fill(&mut random).is_err() {
        random = Sha256::digest(crate::time::uptime_us().to_le_bytes()).into();
    }
    let hello = probe_client_hello(&random, Some(sni));
    let answer = probe_exchange(port, &hello, probe_response).await?;
    // Без ожидаемого сертификата сравнивать не с чем: принять любой ответ
    // значило бы не проверить ничего (аудит 2026-12-14, п. 3.3).
    let Some(expected) = expected else {
        return Err(String::from(
            "the new certificate does not parse as PEM: nothing to compare the handshake with",
        ));
    };
    match answer {
        Answer::Certificate(der) if *expected == der => {
            Ok("TLS handshake checked: the terminator serves this certificate")
        }
        Answer::Certificate(_) => Err(String::from(
            "the terminator serves another certificate in the TLS handshake (does the key match?)",
        )),
        // TLS 1.3 шифрует сертификат: проверка «отвечает на рукопожатие»
        // не говорит, тот ли он. Не проверено — не принято.
        Answer::Alert(ALERT_PROTOCOL_VERSION) => Err(String::from(
            "TLS 1.2 is off in the terminator: the certificate cannot be compared (TLS 1.3 encrypts it)",
        )),
        Answer::Alert(code) => Err(alloc::format!(
            "the terminator refused the TLS handshake (alert {code})"
        )),
    }
}

/// Соединение с 127.0.0.1:`port`: отправить `hello`, читать, пока `parse`
/// не даст ответ, не дольше [`PROBE_WAIT_MS`]. Сокет затем сбрасывается.
/// Байт ответа терминатора на пробу рукопожатия — не больше.
const PROBE_MAX: usize = 64 * 1024;

async fn probe_exchange<T>(
    port: u16,
    hello: &[u8],
    parse: impl Fn(&[u8]) -> Result<Option<T>, &'static str>,
) -> Result<T, String> {
    use crate::net::tcp;
    use core::task::Poll;
    use smoltcp::socket::tcp::State as S;
    let local = crate::user::socket::ephemeral_port()
        .map_err(|_| String::from("handshake check: no free local port"))?;
    let h = tcp::connect_local(port, local, 16 * 1024, 4 * 1024)
        .ok_or_else(|| String::from("handshake check: no memory for a socket"))?;
    let work = async {
        let mut sent = 0usize;
        let mut got = alloc::vec::Vec::new();
        core::future::poll_fn(|cx| {
            tcp::with_socket(h, |s| {
                match s.state() {
                    S::SynSent | S::SynReceived => {}
                    S::Established | S::CloseWait => {
                        if sent < hello.len() && s.can_send() {
                            sent += s.send_slice(&hello[sent..]).unwrap_or(0);
                        }
                        while s.can_recv() {
                            let _ = s.recv(|d| {
                                got.extend_from_slice(d);
                                (d.len(), ())
                            });
                            // Ответ на пробу — сертификаты рукопожатия: больше
                            // 64 КиБ не бывает, захваченный терминатор растил
                            // бы кучу ядра без предела (аудит 2026-12-16, H7).
                            if got.len() > PROBE_MAX {
                                return Poll::Ready(Err(String::from(
                                    "handshake check: the terminator answered too much",
                                )));
                            }
                        }
                        match parse(&got) {
                            Ok(Some(a)) => return Poll::Ready(Ok(a)),
                            Err(e) => {
                                return Poll::Ready(Err(alloc::format!("handshake check: {e}")));
                            }
                            Ok(None) if s.state() == S::CloseWait => {
                                return Poll::Ready(Err(String::from(
                                    "the terminator closed the connection during the TLS handshake",
                                )));
                            }
                            Ok(None) => {}
                        }
                    }
                    _ => {
                        return Poll::Ready(Err(String::from(
                            "handshake check: the connection was refused or reset",
                        )));
                    }
                }
                s.register_recv_waker(cx.waker());
                s.register_send_waker(cx.waker());
                Poll::Pending
            })
        })
        .await
    };
    let r = match select(work, crate::timer::sleep_ms(PROBE_WAIT_MS)).await {
        Either::First(r) => r,
        Either::Second(()) => Err(alloc::format!(
            "the terminator did not answer the TLS handshake in {} s",
            PROBE_WAIT_MS / 1000
        )),
    };
    tcp::abort_detached(h);
    r
}

/// Ключ файлов TLS на томе — из `vault/key`, как у ключа хоста SSH, со своим
/// доменом. Без `vault/key` файлы открыты (как прежде).
fn file_key() -> Option<wsos_vault::Zeroizing<[u8; 32]>> {
    let master = crate::vaultkey::master()?;
    let mut h = Sha256::new();
    h.update(b"wsos-tls-file");
    h.update(&master[..]);
    Some(wsos_vault::Zeroizing::new(h.finalize().into()))
}

/// Текст файла места с тома: зашифрованный — открыт ключом хранилища. Открытый
/// годится только без ключа: при заданном `vault/key` его мог положить лишь
/// тот, кто пишет на диск мимо ядра (аудит 2026-12-21, У-10).
fn open_saved(label: &str, data: Vec<u8>) -> Option<wsos_vault::Zeroizing<Vec<u8>>> {
    if data.starts_with(b"# WS-OS") {
        if file_key().is_some() {
            log!(
                "tls",
                "WARNING: {label}: certificate on the volume is not encrypted although vault/key is set: ignored (tls set again)"
            );
            wsos_vault::Zeroize::zeroize(&mut { data });
            return None;
        }
        return Some(wsos_vault::Zeroizing::new(data));
    }
    let opened = file_key()
        .ok_or("encrypted, but secrets have no vault/key")
        .and_then(|k| wsos_vault::open_file(&k, &data));
    match opened {
        Ok(p) => Some(p),
        Err(e) => {
            log!("tls", "{label}: certificate on the volume: {e}: ignored");
            None
        }
    }
}

/// Сохраняет пакет места на томе (или пустой файл — пакета нет). С
/// `vault/key` — зашифрованным: закрытый ключ не лежит на томе и в
/// `volume export --system` открытым текстом (аудит 2026-12-16, M12).
async fn save(file: &str, p: Option<&Pem>) -> &'static str {
    if !crate::volume::mounted() {
        return "in effect until reboot: no data volume";
    }
    let mut text = wsos_vault::Zeroizing::new(String::from(
        "# WS-OS: TLS certificate chain and key (tls set or ACME)\n",
    ));
    if let Some(r) = crate::apps::get().and_then(|m| m.rules_reset.as_deref()) {
        let _ = writeln!(text, "# reset {r}");
    }
    match p {
        Some(p) => {
            let _ = writeln!(text, "# origin {}", p.origin.name());
            text.push_str(&p.cert);
            text.push_str(&p.key);
        }
        None => text.clear(),
    }
    let data = match file_key() {
        Some(k) if !text.is_empty() => {
            let mut nonce = [0u8; 12];
            if crate::rng::fill(&mut nonce).is_err() {
                return "in effect, but not saved on the volume (no randomness): lasts until reboot";
            }
            wsos_vault::seal_file(&k, &nonce, text.as_bytes())
        }
        _ => text.as_bytes().to_vec(),
    };
    match crate::volume::write_kernel_file(file, || data).await {
        Ok(()) => "saved on the data volume",
        Err(_) => "in effect, but not saved on the volume: lasts until reboot",
    }
}

/// Смены сертификата — по одной: две `tls set` подряд не перезагружают
/// терминатор наперебой и не откатывают друг друга.
static OP: crate::sync::AsyncLock = crate::sync::AsyncLock::new("tls operation");

fn busy() -> String {
    String::from(
        "another tls set or tls reset is in progress: try again in a minute (ssh HOST tls)",
    )
}

/// Место по имени сервера из консоли (`None` — общее).
fn slot_name(server: Option<&str>) -> Result<String, String> {
    let name = server.unwrap_or("");
    if STATE.lock().iter().any(|s| s.server == name) {
        return Ok(String::from(name));
    }
    if STATE.lock().is_empty() {
        return Err(String::from("no TLS terminator in the manifest"));
    }
    Err(alloc::format!(
        "no server {name} with a certificate (ssl_certificate = \"file\" or \"acme\" in the manifest)"
    ))
}

/// `tls set [СЕРВЕР]`: новый пакет из `text`. Операция идёт отдельной
/// задачей: обрыв сеанса SSH не прерывает её между перезагрузкой
/// терминатора, откатом и записью на том.
pub async fn set(server: Option<&str>, text: &str) -> Result<String, String> {
    let slot = slot_name(server)?;
    let turn = OP.try_lock().ok_or_else(busy)?;
    let text = wsos_vault::Zeroizing::new(String::from(text));
    crate::executor::detached(async move {
        let _turn = turn;
        install(&slot, &text, Origin::Console).await
    })
    .await
}

/// Пакет от ACME (`acme.rs`) для сервера `server`.
pub async fn set_acme(server: &str, text: &str) -> Result<String, String> {
    let _turn = OP.lock().await;
    install(server, text, Origin::Acme).await
}

/// Нужен ли серверу с `ssl_certificate = "acme"` выпуск: нет действующего
/// сертификата или до конца срока меньше `days` дней — и у пакета с консоли
/// или из образа тоже (FAILURES В3: иначе ACME начинал только после
/// истечения, и сервер оставался без HTTPS, пока выпуск не пройдёт).
/// За сколько секунд до конца срока продлевать: `days`, но не больше трети
/// срока сертификата (FAILURES В5): 6-дневный сертификат с окном 30 дней
/// был бы «пора» всегда, и выпуск шёл бы без конца.
fn renew_window(not_before: i64, not_after: i64, days: i64) -> i64 {
    ((not_after - not_before).max(0) / 3).min(days * 86_400)
}

pub fn acme_due(server: &str, days: i64) -> bool {
    let st = STATE.lock();
    let Some(s) = st.iter().find(|s| s.server == server && s.acme) else {
        return false;
    };
    let t = now();
    match s.current() {
        None => true,
        Some(p) => match &p.info {
            None => false,
            Some(i) => {
                !i.valid_at(t) || i.not_after - t < renew_window(i.not_before, i.not_after, days)
            }
        },
    }
}

/// `tls reset [СЕРВЕР]`: снова пакет образа (отдельной задачей, как `set`).
pub async fn reset(server: Option<&str>) -> Result<String, String> {
    let slot = slot_name(server)?;
    let turn = OP.try_lock().ok_or_else(busy)?;
    crate::executor::detached(async move {
        let _turn = turn;
        reset_now(&slot).await
    })
    .await
}

async fn install(server: &str, text: &str, origin: Origin) -> Result<String, String> {
    let name = terminator().ok_or("no TLS terminator in the manifest")?;
    let _kept = crate::user::keep_running(name);
    let b = tls::bundle(text, now())?;
    if origin == Origin::Acme
        && let Some(why) = b.info.not_from_acme()
    {
        return Err(String::from(why));
    }
    let (names, file, label) = {
        let st = STATE.lock();
        let s = st
            .iter()
            .find(|s| s.server == server)
            .ok_or("no such certificate place")?;
        // Сертификат с консоли ACME не заменяет, пока до конца срока больше
        // `RENEW_DAYS`; ближе к концу — заменяет (FAILURES В3).
        if origin == Origin::Acme
            && let Some(p) = s.volume.as_ref().filter(|p| p.origin == Origin::Console)
            && p.info.as_ref().is_some_and(|i| {
                i.valid_at(now())
                    && i.not_after - now()
                        >= renew_window(i.not_before, i.not_after, crate::acme::RENEW_DAYS)
            })
        {
            return Err(String::from(
                "a certificate from the console is in effect: ACME leaves it (tls reset SERVER to hand it back)",
            ));
        }
        (s.names.clone(), s.file(), String::from(s.label()))
    };
    let missing: Vec<&str> = names
        .iter()
        .filter(|n| !b.info.names.iter().any(|c| tls::covers(c, n)))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(alloc::format!(
            "the certificate does not cover server_name of {label}: {}",
            missing.join(" ")
        ));
    }
    // Пару проверит только терминатор, а при прежнем сертификате по пробе не
    // отличить, взял он новый ключ или оставил прежний.
    if !b.key_checked
        && STATE.lock().iter().any(|s| {
            s.server == server
                && s.current()
                    .is_some_and(|p| p.cert == b.cert_pem && p.key.as_str() != b.key_pem)
        })
    {
        return Err(String::from(
            "the key is new, the certificate is the same, and the key file has no public part to compare: convert it (openssl pkey) and retry",
        ));
    }
    let fp = fingerprint(&b.cert_pem);
    let desc = describe(&b.info);
    let new = Arc::new(Pem::new(b, origin));
    if origin == Origin::Console {
        forget_tickets();
    }
    let prev = {
        let mut st = STATE.lock();
        let s = st
            .iter_mut()
            .find(|s| s.server == server)
            .ok_or("no such certificate place")?;
        let prev = (s.volume.replace(new.clone()), s.use_volume);
        s.use_volume = true;
        prev
    };
    log!(
        "tls",
        "{label}: new certificate {desc} ({}): reloading {name}",
        origin.name()
    );
    let checked = match apply(server).await {
        Ok(checked) => checked,
        Err(why) => {
            {
                let mut st = STATE.lock();
                if let Some(s) = st.iter_mut().find(|s| s.server == server) {
                    s.volume = prev.0;
                    s.use_volume = prev.1;
                }
            }
            log!(
                "tls",
                "{label}: new certificate refused: {why}; {name} goes back to the previous one"
            );
            crate::audit::record(
                "tls",
                &alloc::format!("{label}: set refused: {why}: sha256 {fp}"),
            );
            let back = match apply(server).await {
                Ok(_) => "the previous certificate is in effect again",
                Err(_) if !any() => "no certificate is in effect",
                Err(_) => "the terminator does not serve the previous certificate either: see log",
            };
            return Err(alloc::format!("{why}\n{back}"));
        }
    };
    log!("tls", "{label}: {checked}");
    update_metric();
    crate::audit::record(
        "tls",
        &alloc::format!("{label}: set {desc} ({}) sha256 {fp}", origin.name()),
    );
    let saved = save(&file, Some(&new)).await;
    Ok(alloc::format!(
        "{label}: certificate {desc}\nsha256 {fp}\n{name} reloaded it\n{checked}\n{saved}\n"
    ))
}

async fn reset_now(server: &str) -> Result<String, String> {
    let name = terminator().ok_or("no TLS terminator in the manifest")?;
    let _kept = crate::user::keep_running(name);
    // Сертификата уже нет, а на томе он остался (запись не удалась): без
    // этого он вернулся бы после перезагрузки.
    let left = STATE
        .lock()
        .iter()
        .find(|s| s.server == server && s.volume.is_none())
        .map(|s| (s.file(), String::from(s.label())));
    if let Some((file, label)) = left
        && crate::volume::unsaved(&file)
    {
        let saved = save(&file, None).await;
        return Ok(alloc::format!("{label}: already reset; {saved}\n"));
    }
    let (prev, file, label) = {
        let mut st = STATE.lock();
        let s = st
            .iter_mut()
            .find(|s| s.server == server)
            .ok_or("no such certificate place")?;
        if s.volume.is_none() {
            return Ok(alloc::format!(
                "{}: no certificate from the console or ACME: nothing to reset\n",
                s.label()
            ));
        }
        if s.image.is_none() && !s.acme {
            return Err(alloc::format!(
                "{}: no certificate in the image: nothing to go back to",
                s.label()
            ));
        }
        let prev = (s.volume.take(), s.use_volume);
        s.use_volume = false;
        (prev, s.file(), String::from(s.label()))
    };
    forget_tickets();
    if prev.1
        && let Err(why) = apply(server).await
        && any()
    {
        let mut st = STATE.lock();
        if let Some(s) = st.iter_mut().find(|s| s.server == server) {
            s.volume = prev.0;
            s.use_volume = prev.1;
        }
        drop(st);
        let _ = apply(server).await;
        return Err(alloc::format!("{why}: the certificate is kept"));
    }
    update_metric();
    crate::audit::record(
        "tls",
        &alloc::format!("{label}: reset to the image certificate"),
    );
    let saved = save(&file, None).await;
    let line = STATE
        .lock()
        .iter()
        .find(|s| s.server == server)
        .map(summary_line)
        .unwrap_or_default();
    Ok(alloc::format!("{line}\n{saved}\n"))
}

/// Раз в час: если до конца срока меньше `WARN_DAYS`, строка в логе (раз в
/// сутки по каждому месту).
async fn watch_expiry() {
    let mut warned: Vec<(String, i64)> = Vec::new();
    loop {
        let infos: Vec<(String, CertInfo, bool)> = STATE
            .lock()
            .iter()
            .filter_map(|s| {
                s.current()
                    .and_then(|p| p.info.clone())
                    .map(|i| (String::from(s.label()), i, s.acme))
            })
            .collect();
        for (label, i, acme) in infos {
            let left = i.not_after - now();
            let day = now().div_euclid(86_400);
            if left < WARN_DAYS * 86_400 && !warned.iter().any(|(l, d)| *l == label && *d == day) {
                warned.retain(|(l, _)| *l != label);
                warned.push((label.clone(), day));
                let how = if acme {
                    "ACME renews it"
                } else {
                    "renew: ssh HOST tls set SERVER < bundle.pem"
                };
                if left <= 0 {
                    log!(
                        "tls",
                        "WARNING: {label}: the certificate has expired: {}",
                        describe(&i)
                    );
                } else {
                    log!(
                        "tls",
                        "WARNING: {label}: the certificate expires soon: {}; {how}",
                        describe(&i)
                    );
                }
            }
        }
        crate::timer::sleep_ms(3_600_000).await;
    }
}
