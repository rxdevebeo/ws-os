//! Связь ядра с клиентом ACME (этап 14): программа с
//! `acme = true` (`/bin/wsos-acme`) читает `/run/wsos/acme` — каталог и
//! серверы с `ssl_certificate = "acme"`, которым нужен выпуск, — и пишет туда
//! же выпущенный пакет:
//!
//! ```text
//! server shop
//! -----BEGIN CERTIFICATE----- ... (цепочка)
//! -----BEGIN PRIVATE KEY----- ...
//! ```
//!
//! Ядро ставит пакет как `tls set` (`tls::set_acme`): проверка имён,
//! перезагрузка терминатора, рукопожатие, откат, запись на том. Ответ на
//! проверку HTTP-01 отдаёт сам клиент: входная точка шлёт ему
//! `/.well-known/acme-challenge/` (`domains.rs`). `tls renew СЕРВЕР` с
//! консоли выпускает сертификат заново и будит клиента сигналом SIGHUP.

use crate::daily::{Daily, Now};
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_manifest::server::{Certificate, Name};

/// Каталог по умолчанию (`acme_directory` манифеста меняет его).
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// За сколько дней до конца срока выпускать заново (Let's Encrypt советует
/// треть срока: 30 из 90).
pub const RENEW_DAYS: i64 = 30;
/// Пауза после отказа ядра поставить выпущенный пакет: 1 час, удваивается
/// до суток (FAILURES В2: клиент выпускал снова через 10 минут, и лимит
/// Let's Encrypt — 5 одинаковых сертификатов в неделю — кончался за час).
const REFUSED_WAIT_S: i64 = 3600;
const REFUSED_WAIT_MAX_S: i64 = 24 * 3600;
/// Сдач клиента по серверу за сутки, после которых — ожидание.
const MAX_SUBMITS_DAY: usize = 3;
/// Счёт сдач и отказов — на томе: сервер, который перезагружается, пока ядро
/// отвергает сертификат, исчерпал бы недельный предел УЦ.
const SUBMITS_FILE: &str = "acme-submits";
const REFUSED_FILE: &str = "acme-refused";
/// Шаг часов меньше этого причиной отказа не был, мкс.
const CLOCK_MATTERS_US: u64 = 60_000_000;
/// Прочитан ли счёт прошлых загрузок: до этого не выпускать.
static LOADED: AtomicBool = AtomicBool::new(false);
const SIGHUP: u32 = 1;

struct State {
    /// Серверы после `tls renew` (выпуск, даже если сертификат действует).
    forced: Vec<String>,
    /// Итог последней сдачи по серверу.
    results: Vec<(String, String)>,
    /// Отказы подряд по серверу: (сервер, число, не выпускать до, секунд от
    /// включения).
    refused: Vec<(String, u32, i64)>,
    /// Сдачи по серверу за последние сутки.
    submits: Daily,
    /// Серверы, чья сдача ещё ставится.
    busy: Vec<String>,
}

static STATE: IrqMutex<State> = IrqMutex::new(
    "acme",
    State {
        forced: Vec::new(),
        results: Vec::new(),
        refused: Vec::new(),
        submits: Daily::new(MAX_SUBMITS_DAY),
        busy: Vec::new(),
    },
);

impl State {
    /// До какого времени серверу не выпускать (отказы, предел сдач в сутки),
    /// секунд от включения.
    fn wait_until(&self, server: &str, now: Now) -> Option<i64> {
        let refused = self
            .refused
            .iter()
            .find(|(s, _, _)| s == server)
            .map(|&(_, _, t)| t)
            .filter(|&t| t > now.up);
        let capped = (self.submits.count(server, now) >= MAX_SUBMITS_DAY)
            .then(|| self.submits.first(server, now).unwrap_or(now.up) + crate::daily::DAY_S);
        refused.max(capped)
    }

    /// Отказы для файла на томе: «UTC число сервер».
    fn render_refused(&self, now: Now) -> Vec<u8> {
        let mut t = String::new();
        for (server, n, until) in &self.refused {
            let _ = writeln!(t, "{} {n} {server}", now.to_unix(*until));
        }
        t.into_bytes()
    }

    fn restore_refused(&mut self, data: &[u8], now: Now) {
        for line in String::from_utf8_lossy(data).lines() {
            let mut parts = line.splitn(3, ' ');
            let (Some(Ok(until)), Some(Ok(n)), Some(server)) = (
                parts.next().map(str::parse::<i64>),
                parts.next().map(str::parse::<u32>),
                parts.next(),
            ) else {
                continue;
            };
            // Часы ушли назад — ждать не дольше наибольшей паузы.
            let left = until.saturating_sub(now.unix).clamp(0, REFUSED_WAIT_MAX_S);
            self.refused.push((server.into(), n, now.up + left));
        }
    }
}

/// Счёт прошлых загрузок — с тома. До ключа хранилища файл не проверить.
pub fn init() {
    if !crate::vaultkey::locked() {
        return load();
    }
    crate::executor::spawn(async {
        while crate::vaultkey::locked() {
            crate::timer::sleep_ms(500).await;
        }
        load();
    });
}

fn load() {
    let submits = crate::volume::kernel_file(SUBMITS_FILE);
    let refused = crate::volume::kernel_file(REFUSED_FILE);
    let mut st = STATE.lock();
    if let Some(data) = submits {
        st.submits.restore(&data);
    }
    if let Some(data) = refused {
        st.restore_refused(&data, Now::read());
    }
    LOADED.store(true, Ordering::Release);
}

/// Без тома счёт — до перезагрузки.
async fn save() {
    let submits = || STATE.lock().submits.render(Now::read());
    let refused = || STATE.lock().render_refused(Now::read());
    let files: [(&str, &(dyn Fn() -> Vec<u8> + Sync)); 2] =
        [(SUBMITS_FILE, &submits), (REFUSED_FILE, &refused)];
    if crate::volume::mounted()
        && let Err(e) = crate::volume::write_kernel_files(&files).await
    {
        log!("acme", "the count of issued certificates is not saved on the volume (error {e})");
    }
}

/// Серверы с `ssl_certificate = "acme"`: имя и `server_name`.
fn servers() -> Vec<(String, Vec<String>)> {
    let Some(m) = crate::apps::get() else {
        return Vec::new();
    };
    m.servers
        .iter()
        .filter(|s| s.certificate == Certificate::Acme)
        .map(|s| {
            let names = s
                .names
                .iter()
                .filter_map(|n| {
                    if let Name::Exact(n) = n {
                        Some(n.clone())
                    } else {
                        None
                    }
                })
                .collect();
            (s.name.clone(), names)
        })
        .collect()
}

/// Программа-клиент.
fn client() -> Option<&'static str> {
    crate::apps::get()?
        .programs
        .iter()
        .find(|p| p.acme)
        .map(|p| p.process.name.as_str())
}

/// Содержимое `/run/wsos/acme` для клиента.
pub fn status_text() -> String {
    let directory = crate::apps::get()
        .and_then(|m| m.acme_directory.as_deref())
        .unwrap_or(LETS_ENCRYPT);
    let mut t = alloc::format!("directory {directory}\n");
    let st = STATE.lock();
    let now = Now::read();
    for (server, names) in servers() {
        let forced = st.forced.contains(&server);
        let due = forced || crate::tls::acme_due(&server, RENEW_DAYS);
        // Ждёт после отказа или предела сдач: клиент видит не `due`.
        // `tls renew` с консоли — решение владельца, ожидание не действует.
        let state = match (due, st.wait_until(&server, now)) {
            // Сертификат на томе есть, но пока закрыт: новый не нужен.
            _ if crate::vaultkey::locked() || !LOADED.load(Ordering::Acquire) => "wait",
            // Часы ещё не выставлены: любой сертификат выглядел бы ещё не
            // действующим, и клиент зря потратил бы выпуск из предела УЦ.
            (true, _) if !crate::clock::plausible() => "wait",
            // Сданный пакет ещё ставится. Клиент, разбуженный SIGHUP (часы,
            // адрес), заказал бы второй такой же из недельного предела УЦ.
            _ if st.busy.contains(&server) => "wait",
            (true, Some(_)) if !forced => "wait",
            (true, _) => "due",
            (false, _) => "ok",
        };
        let _ = writeln!(t, "server {server} {state}");
        for n in names {
            let _ = writeln!(t, "name {n}");
        }
    }
    t
}

/// Запись клиента в `/run/wsos/acme`: `server ИМЯ`, затем пакет. Ставится
/// отдельной задачей (перезагрузка терминатора — секунды); итог — в логе и
/// в `tls`. Ошибка — только формат.
pub fn submit(text: &str) -> Result<(), ()> {
    let (first, bundle) = text.split_once('\n').ok_or(())?;
    let server = first.strip_prefix("server ").map(str::trim).ok_or(())?;
    // Захваченный клиент писал бы сюда без конца: каждая сдача — задача с
    // копией пакета в куче ядра. Пакет — не больше предела `tls set`, по
    // одной сдаче на сервер, в пределах сдач за сутки и пауз после отказов
    // (аудит 2026-12-16, H7).
    if bundle.len() > wsos_manifest::tls::MAX_BUNDLE
        || !servers().iter().any(|(s, _)| s == server)
        || bundle.trim().is_empty()
    {
        return Err(());
    }
    let server = String::from(server);
    {
        let now = Now::read();
        let mut st = STATE.lock();
        // `tls renew` с консоли снимает ожидание и здесь, на одну сдачу: клиент
        // уже видел `due` и выпустил сертификат — отказ выбросил бы его.
        let forced = st.forced.contains(&server);
        if !LOADED.load(Ordering::Acquire)
            || st.busy.contains(&server)
            || (!forced && st.wait_until(&server, now).is_some())
        {
            return Err(());
        }
        st.submits.add(&server, now);
        st.busy.push(server.clone());
    }
    let bundle = String::from(bundle);
    crate::executor::spawn(async move {
        // До установки: сбой посреди неё сдачу не забывает.
        save().await;
        let r = crate::tls::set_acme(&server, &bundle).await;
        let line = match &r {
            Ok(out) => {
                log!("acme", "{server}: certificate installed");
                String::from(out.lines().next().unwrap_or("installed"))
            }
            Err(why) => {
                log!(
                    "acme",
                    "{server}: certificate refused: {}",
                    why.lines().next().unwrap_or("")
                );
                alloc::format!("refused: {}", why.lines().next().unwrap_or(""))
            }
        };
        // `tls renew` исполнен и при отказе: иначе клиент повторял бы выпуск,
        // который ядро не ставит (например, действует сертификат с консоли).
        let mut st = STATE.lock();
        st.busy.retain(|s| *s != server);
        st.forced.retain(|s| *s != server);
        st.results.retain(|(s, _)| *s != server);
        let count = st
            .refused
            .iter()
            .find(|(s, _, _)| *s == server)
            .map_or(0, |&(_, n, _)| n);
        st.refused.retain(|(s, _, _)| *s != server);
        if r.is_err() {
            let n = count + 1;
            let wait = (REFUSED_WAIT_S << (n - 1).min(8)).min(REFUSED_WAIT_MAX_S);
            st.refused
                .push((server.clone(), n, Now::read().up + wait));
            log!(
                "acme",
                "{server}: no new issue for {} min ({n} refused in a row)",
                wait / 60
            );
        }
        st.results.push((server, line));
        drop(st);
        save().await;
    });
    Ok(())
}

/// Строки для команды `tls`: итоги сдач клиента.
pub fn results_text() -> String {
    let mut t = String::new();
    let servers = servers();
    let now = Now::read();
    let st = STATE.lock();
    for (s, _) in &servers {
        if let Some((_, r)) = st.results.iter().find(|(n, _)| n == s) {
            let _ = writeln!(t, "acme {s}: {r}");
        }
        if let Some(until) = st.wait_until(s, now) {
            let _ = writeln!(
                t,
                "acme {s}: next issue in {} min at the earliest",
                (until - now.up) / 60 + 1
            );
        }
    }
    t
}

/// Адрес машины или DNS сменились (DHCP ответил позже запасного адреса):
/// неудача клиента до этого — из-за сети, а не УЦ. SIGHUP сбрасывает его
/// паузу (15 минут и дольше), и выпуск повторяется сразу; сертификат не
/// выпускается заново, если он уже действует.
pub fn network_changed() {
    let Some(name) = client() else { return };
    if let Some(p) = crate::user::find_process(name) {
        crate::user::post_signal(&p, SIGHUP);
        log!("acme", "address changed: {name} retries now");
    }
}

/// Часы переведены: отказы до этого (сертификат «ещё не действует», TLS до УЦ
/// не проверяется) — из-за них. Счёт отказов — заново, клиент повторяет сразу.
/// Кроме малого шага: RTC идёт в целых секундах, и такой бывает почти при
/// каждой загрузке — пауза, сохранённая на томе, кончалась бы с перезагрузкой.
pub fn clock_stepped(by: i64) {
    if by.unsigned_abs() < CLOCK_MATTERS_US {
        return;
    }
    let had = !core::mem::take(&mut STATE.lock().refused).is_empty();
    if had {
        crate::executor::spawn(save());
    }
    let Some(name) = client() else { return };
    if let Some(p) = crate::user::find_process(name) {
        crate::user::post_signal(&p, SIGHUP);
        log!("acme", "clock set: {name} retries now");
    }
}

/// `tls renew СЕРВЕР`.
pub fn renew(server: &str) -> Result<String, String> {
    let name = client().ok_or("no ACME client in the manifest (a program with acme = true)")?;
    if !servers().iter().any(|(s, _)| s == server) {
        return Err(alloc::format!(
            "no server {server} with ssl_certificate = \"acme\""
        ));
    }
    {
        let mut st = STATE.lock();
        if !st.forced.iter().any(|s| s == server) {
            st.forced.push(String::from(server));
        }
    }
    crate::audit::record("tls", &alloc::format!("{server}: renew requested"));
    match crate::user::find_process(name) {
        Some(p) => {
            crate::user::post_signal(&p, SIGHUP);
            Ok(alloc::format!(
                "{server}: {name} issues a new certificate: see log and tls\n"
            ))
        }
        None => Ok(alloc::format!(
            "{server}: {name} is not running: it issues the certificate when it starts\n"
        )),
    }
}
