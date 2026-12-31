//! Готовность экземпляров отдельно от живости (PLAN, этап 18).
//!
//! Экземпляр может быть жив, но не готов: ему отвечает отказом общая база.
//! Перезапуск такого не лечит, а по кругу перезапущенные исправные
//! экземпляры сами становятся простоем. Поэтому опрос различает:
//!
//! - `health`: нет ответа за срок — экземпляр завис,
//!   [`wsos_manifest::HEALTH_FAILURES`] раз подряд — мягкий перезапуск;
//!   ответ 5xx — экземпляр жив, но не готов;
//! - `ready`: любой ответ, кроме 2xx, и его отсутствие — не готов.
//!
//! Срок ответа — 2 с; у экземпляра, который в это время отвечает на другие
//! запросы, — до 30 с: опрос стоит в его очереди. Не дождался и за них, а
//! экземпляр всё это время отвечал, — опрос не считается: экземпляр медленный
//! (`php -S` с очередью страниц по 10 с), а не зависший.
//!
//! Не готовый экземпляр входная точка не выбирает; не готов ни один —
//! быстрый 503. Нет свободного места в очереди сокета — не ответ: такой
//! опрос не считается, пока экземпляр отвечает на другие запросы. Не отвечает
//! и на них дольше [`BUSY_MS`] — очередь стоит, и это молчание.

use crate::sync::IrqMutex;
use crate::user::{self, Process};
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use wsos_manifest::{HEALTH_FAILURES, HEALTH_INTERVAL_S, HEALTH_TIMEOUT_MS};

/// Опрос, пока проверка ещё не проходила и пока экземпляр не готов, мс.
const START_MS: u64 = 500;
const RETRY_MS: u64 = 2_000;
/// Отказов подряд до вывода из выбора и успехов подряд до возврата.
const STREAK: u32 = 2;
/// Сколько опрос ждёт у экземпляра, который отвечает на другие запросы, мс,
/// и как недавно он должен был ответить.
const BUSY_MS: u64 = 30_000;
const ANSWER_MS: u64 = 10_000;
const BUSY_POLL_MS: u64 = 500;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Health,
    Ready,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::Health => "health",
            Kind::Ready => "ready",
        }
    }
}

struct Check {
    port: u16,
    generation: u32,
    kind: Kind,
    /// Программа манифеста (не имя экземпляра).
    program: String,
    /// Проверка хоть раз прошла у этого запуска экземпляра.
    passed: bool,
    ready: bool,
    why: String,
}

static CHECKS: IrqMutex<Vec<Check>> = IrqMutex::new("readiness", Vec::new());

/// Меняет запись проверки (создаёт при первом опросе запуска).
fn update(port: u16, generation: u32, kind: Kind, change: impl FnOnce(&mut Check)) {
    let mut c = CHECKS.lock();
    if let Some(c) = c
        .iter_mut()
        .find(|c| c.port == port && c.generation == generation && c.kind == kind)
    {
        change(c);
    }
    count(&c);
}

fn count(checks: &[Check]) {
    let out = checks.iter().filter(|c| !c.ready).count();
    crate::metrics::USER_NOT_READY.set(out as u64);
}

/// Экземпляры остановлены подменой: отметки тех, для кого `gone(поколение,
/// порт, программа)`, больше ни к кому не относятся.
pub fn forget(gone: impl Fn(u32, u16, &str) -> bool) {
    let mut c = CHECKS.lock();
    c.retain(|c| !gone(c.generation, c.port, &c.program));
    count(&c);
}

/// Начат новый запуск экземпляра: прежние отметки к нему не относятся.
/// С `ready` экземпляр не получает запросов до первого успеха.
pub fn begin(program: &str, port: u16, generation: u32, kind: Kind) {
    {
        let mut c = CHECKS.lock();
        c.retain(|c| {
            !(c.port == port && c.generation == generation && c.kind == kind)
                && (c.generation == generation || user::generation_alive(c.generation, &[]))
        });
        c.push(Check {
            port,
            generation,
            kind,
            program: String::from(program),
            passed: false,
            ready: kind == Kind::Health,
            why: String::from("not checked yet"),
        });
    }
    update(port, generation, kind, |_| {});
}

/// Экземпляр на `port` поколения `generation` выведен проверкой.
pub fn unready(port: u16, generation: u32) -> bool {
    CHECKS
        .lock()
        .iter()
        .any(|c| c.port == port && c.generation == generation && !c.ready)
}

/// Все проверки экземпляра прошли, и он готов (проверок нет — тоже).
pub fn settled(port: u16, generation: u32) -> bool {
    CHECKS
        .lock()
        .iter()
        .filter(|c| c.port == port && c.generation == generation)
        .all(|c| c.passed && c.ready)
}

/// Программы поколения, у которых не готов ни один экземпляр: имя и причина.
pub fn down(generation: u32) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    {
        let c = CHECKS.lock();
        let of = |x: &Check, program: &str| x.generation == generation && x.program == program;
        for x in c.iter().filter(|x| x.generation == generation && !x.ready) {
            let ready = |port: u16| {
                !c.iter()
                    .any(|y| of(y, &x.program) && y.port == port && !y.ready)
            };
            if !c.iter().any(|y| of(y, &x.program) && ready(y.port)) {
                push(&mut out, x);
            }
        }
    }
    out.retain(|(n, _)| !crate::quarantine::on(n));
    out
}

/// Программы поколения, у экземпляра которых проверка ещё не проходила.
pub fn never(generation: u32) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for x in CHECKS.lock().iter() {
        if x.generation == generation && !x.passed {
            push(&mut out, x);
        }
    }
    out.retain(|(n, _)| !crate::quarantine::on(n));
    out
}

/// Не готовые экземпляры поколения: «программа:порт» и причина (`ps`).
pub fn list(generation: u32) -> Vec<(String, String)> {
    CHECKS
        .lock()
        .iter()
        .filter(|c| c.generation == generation && !c.ready)
        .map(|c| {
            (
                format!("{}:{}", c.program, c.port),
                format!("{} {}", c.kind.key(), c.why),
            )
        })
        .collect()
}

fn push(out: &mut Vec<(String, String)>, x: &Check) {
    if !out.iter().any(|(n, _)| *n == x.program) {
        out.push((x.program.clone(), format!("{} {}", x.kind.key(), x.why)));
    }
}

enum Answer {
    Status(u16),
    /// Соединение закрыто без ответа HTTP или срок вышел.
    Silent(String),
    /// Опросить не удалось: очередь непринятых соединений полна, или опрос
    /// не дождался своей очереди у экземпляра, который отвечает на другие.
    Busy,
}

/// Экземпляр отвечает на другие запросы. С запросами в работе ответы идут не
/// чаще, чем страницы готовятся: живым считается ответивший за срок, который
/// ответу дал манифест.
fn answering(port: u16, generation: u32, ms: u64) -> bool {
    use crate::gateway::{answered_within, busy, longest_answer_ms};
    answered_within(port, generation, ms)
        || (busy(port, generation) && answered_within(port, generation, longest_answer_ms()))
}

/// `GET` по каналу входной точки, как у обычного запроса.
async fn probe(port: u16, generation: u32, path: &str) -> Answer {
    use embassy_futures::select::{Either, select};
    let Some(end) = crate::net::pipe::connect(port, generation, 1024, 1024) else {
        return if crate::net::pipe::listening_in(port, generation) {
            Answer::Busy
        } else {
            Answer::Silent(String::from("the port is not listened on any more"))
        };
    };
    let ask = async {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: wsos-health\r\nConnection: close\r\n\r\n"
        );
        let mut sent = 0;
        while sent < request.len() {
            match end.write_async(&request.as_bytes()[sent..]).await {
                Ok(n) => sent += n,
                Err(_) => return Answer::Silent(String::from("connection closed")),
            }
        }
        let mut head = [0u8; 16];
        let mut got = 0;
        while got < head.len() {
            match end.read_async(&mut head[got..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        // "HTTP/1.1 200 ..."
        core::str::from_utf8(&head[..got])
            .ok()
            .and_then(|s| s.split(' ').nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .map_or_else(
                || Answer::Silent(String::from("no HTTP response")),
                Answer::Status,
            )
    };
    // Программа с одним запросом за раз (`php -S`) под нагрузкой отвечает на
    // опрос в порядке очереди: пока другие запросы получают ответы, она
    // занята, а не зависла.
    let answering = || answering(port, generation, ANSWER_MS);
    let limit = async {
        let mut waited = u64::from(HEALTH_TIMEOUT_MS);
        crate::timer::sleep_ms(waited).await;
        while waited < BUSY_MS && answering() {
            crate::timer::sleep_ms(BUSY_POLL_MS).await;
            waited += BUSY_POLL_MS;
        }
        waited
    };
    match select(ask, limit).await {
        Either::First(r) => r,
        Either::Second(_) if answering() => Answer::Busy,
        Either::Second(ms) => Answer::Silent(format!("no answer in {ms} ms")),
    }
}

/// Чем плох ответ экземпляра на `GET path` ядра: 5xx или молчание. `None` —
/// ответ есть, и ошибается не программа.
pub async fn failing(port: u16, generation: u32, path: &str) -> Option<String> {
    match probe(port, generation, path).await {
        Answer::Status(s) if s >= 500 => Some(format!("HTTP {s}")),
        Answer::Silent(why) => Some(why),
        Answer::Status(_) | Answer::Busy => None,
    }
}

/// Отвечает ли экземпляр хоть чем-то на `GET path` ядра.
pub async fn answers(port: u16, generation: u32, path: &str) -> bool {
    match probe(port, generation, path).await {
        Answer::Status(_) => true,
        Answer::Busy => answering(port, generation, ANSWER_MS),
        Answer::Silent(_) => false,
    }
}

/// Опрос одного запуска экземпляра, пока процесс жив. Процесс — слабой
/// ссылкой, и в паузе, и пока идёт опрос: сильная держала бы память уже
/// завершившегося до конца ожидания ответа.
pub async fn watch(
    proc: Weak<Process>,
    port: u16,
    generation: u32,
    path: &'static str,
    kind: Kind,
) {
    let interval = u64::from(HEALTH_INTERVAL_S) * 1000;
    let (mut silent, mut bad, mut good) = (0, 0, 0);
    let (mut passed, mut ready) = (false, kind == Kind::Health);
    let mut pause = START_MS;
    // С каких пор опрос не удаётся, мкс.
    let mut busy_since = None;
    let alive = || proc.upgrade().filter(|p| p.finished_code().is_none());
    loop {
        crate::timer::sleep_ms(pause).await;
        pause = if !passed { START_MS } else { RETRY_MS };
        let Some(listening) = alive().map(|p| p.is_ready()) else {
            return;
        };
        if !listening {
            continue;
        }
        let answer = probe(port, generation, path).await;
        // Пока шёл опрос, процесс мог завершиться: отметки — уже замены.
        let Some(proc) = alive() else { return };
        let key = kind.key();
        let answer = match answer {
            Answer::Busy => {
                let now = crate::time::uptime_us();
                if answering(port, generation, BUSY_MS) {
                    busy_since = Some(now);
                }
                let stuck_ms = (now - *busy_since.get_or_insert(now)) / 1000;
                // Ни одного ответа с тех пор, как место в очереди кончилось:
                // её никто не разбирает.
                if stuck_ms < BUSY_MS {
                    continue;
                }
                Answer::Silent(format!("the queue is full and nothing was answered in {stuck_ms} ms"))
            }
            answer => {
                busy_since = None;
                answer
            }
        };
        let (fine, why) = match answer {
            Answer::Busy => continue,
            Answer::Status(s) => {
                silent = 0;
                let fine = match kind {
                    Kind::Health => s < 500,
                    Kind::Ready => (200..300).contains(&s),
                };
                (fine, format!("{path}: HTTP {s}"))
            }
            Answer::Silent(why) if kind == Kind::Health => {
                // Молчание — дело живости: готовность по нему не меняется
                // (медленного и так обойдут `suspect` и `stalled`).
                silent += 1;
                crate::metrics::USER_HEALTH_FAILURES.inc();
                if silent < HEALTH_FAILURES {
                    log!("apps", "{}[{}]: health {path}: {why}", proc.name, proc.pid);
                    pause = interval;
                    continue;
                }
                let (name, pid) = (proc.name.clone(), proc.pid);
                drop(proc);
                if crate::apps::restart_hung(
                    port,
                    Some(pid),
                    &format!("health {path} failed {silent} times in a row ({why})"),
                ) {
                    crate::metrics::USER_HEALTH_RESTARTS.inc();
                    return;
                }
                // Перезапускается другой экземпляр программы: этот — после.
                // Или он из выпуска, который ещё не в работе: о нём решает
                // подмена (`swap::ready`), а под его именем и портом
                // отвечает исправный прежний.
                log!(
                    "apps",
                    "{name}: health {path}: {why}: not restarted now: another instance is restarting, or this one is not in service"
                );
                pause = interval;
                continue;
            }
            Answer::Silent(why) => (false, format!("{path}: {why}")),
        };
        if fine {
            (bad, good) = (0, good + 1);
            if ready && passed {
                pause = interval;
            } else if !passed || good >= STREAK {
                if !ready {
                    log!("apps", "{}[{}]: {key} {path}: ready", proc.name, proc.pid);
                }
                (passed, ready) = (true, true);
                update(port, generation, kind, |c| {
                    (c.passed, c.ready) = (true, true);
                });
                if settled(port, generation) {
                    crate::gateway::recovered(port, generation);
                }
                pause = interval;
            }
        } else {
            (good, bad) = (0, bad + 1);
            crate::metrics::USER_HEALTH_FAILURES.inc();
            if (ready && bad >= STREAK) || (!ready && bad == 1) {
                log!(
                    "apps",
                    "WARNING: {}[{}]: {key} {why}: not ready, no requests until it recovers",
                    proc.name,
                    proc.pid
                );
                ready = false;
            }
            update(port, generation, kind, |c| {
                c.ready = ready;
                c.why = why;
            });
        }
    }
}

/// Запускает проверки программы для нового запуска экземпляра.
pub fn start(p: &'static wsos_manifest::Program, proc: &Arc<Process>, port: u16, generation: u32) {
    for (kind, path) in [(Kind::Health, &p.health), (Kind::Ready, &p.ready)] {
        let Some(path) = path else { continue };
        begin(&p.process.name, port, generation, kind);
        crate::executor::spawn(watch(Arc::downgrade(proc), port, generation, path, kind));
    }
}
