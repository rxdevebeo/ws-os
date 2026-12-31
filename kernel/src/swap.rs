//! Подмена выпуска на ходу (этап 15, сине-зелёная выкладка): записанный
//! `release set` выпуск начинает работать без перезагрузки и без потери
//! запросов.
//!
//! `release live` с консоли ([`apply`]):
//!
//! 1. Слой приложения выпуска читается из слота в память
//!    (`release::stage`): подпись, те же сайт и база, что у работающего.
//!    Иное — отказ с подсказкой `reboot`. Манифест может быть другим: поколение
//!    работает по своему (`apps::of`), а то, что ядро читает только при
//!    загрузке, — тоже отказ (`Manifest::live_obstacles`).
//! 2. Новое поколение файлов программ (`fs::add_generation`): база и новый
//!    слой; том `/data` общий, `/tmp` свой.
//! 3. Программы манифеста запускаются в новом поколении рядом со старыми:
//!    задания `before` (миграции — совместимый режим),
//!    затем экземпляры. Порт экземпляра тот же: очереди входной точки — по
//!    паре (порт, поколение), `net::pipe`. Запросы пока идут старому.
//! 4. Все новые экземпляры слушают — входная точка переключается на новое
//!    поколение (`apps::set_live`): новые запросы — ему, свободные
//!    соединения со старыми закрываются.
//! 5. Старые экземпляры дорабатывают начатые запросы, затем `SIGTERM`, через
//!    `stop_timeout_s` — `SIGKILL`; надзор их больше не перезапускает.
//! 6. Файлы и память старого поколения освобождаются, когда его процессов
//!    не осталось.
//!
//! Не поднялось за отведённое время или задание `before` не прошло —
//! новое поколение останавливается и удаляется, старое работает как
//! работало, записанный выпуск отменяется (`release cancel`). Поднялось —
//! выпуск на пробе, как после загрузки: через 5 минут без сбоя
//! подтверждается (`boot::confirm_later`).
//!
//! Файлы прежнего поколения на время пробы остаются в памяти (процессы его
//! остановлены). Проба нездорова или владелец сказал `release rollback` —
//! [`revert`]: программы снова запускаются в прежнем поколении (без заданий
//! `before` — они там уже прошли), входная точка переключается на него,
//! новое дорабатывает начатое и останавливается, проба отменена — без
//! перезагрузки. Не поднялось и прежнее — отмена с перезагрузкой, как после
//! пробной загрузки. Подтверждение освобождает прежнее поколение.
//!
//! Монопольная миграция (`mode = "exclusive"` у задания или
//! `release live --exclusive`, О9) — другой
//! порядок ([`apply_exclusive`]): входная точка перестаёт отдавать запросы и
//! держит новые (до `gateway::DRAIN_HOLD_MS`), старые экземпляры
//! дорабатывают начатое и останавливаются, снимок тома, задание, новые
//! экземпляры, очередь уходит им. Неудача — том к снимку, старые снова
//! запускаются, очередь уходит им. Откат такой пробы — код и данные.
//! Совместимая миграция тоже идёт после снимка (`migrate::prepare`), но
//! том к нему сам не возвращается: старые экземпляры писали рядом.
//!
//! Старые экземпляры отвечают ошибками, пока идёт совместимая миграция, —
//! она оказалась ломающей: входная точка держит запросы до переключения
//! ([`guard`]).
//!
//! Памяти на два полных поколения нет ([`short_of_memory`]) — они делят её:
//! у старого остаётся по одному экземпляру программы, новое поднимает по
//! одному, остальные — после переключения и остановки старых.
//!
//! Терминатор TLS не перезапускается: его порт открыт снаружи, а файлы — из
//! той же базы. Программы, которых не бывает две разом (`replace =
//! "stop-first"`: базы, порты `listen`), подмена не трогает, если они не
//! изменились (`Manifest::kept_programs`); изменились — порядок тот же, что у
//! монопольной миграции: остановка, снимок, запуск.

use crate::apps;
use crate::sync::IrqMutex;
use crate::user;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicU32, Ordering};
use wsos_manifest::commands::{Code, Refusal};

/// Следующее поколение (0 — загрузка).
static NEXT: AtomicU32 = AtomicU32::new(1);
/// Выпуски поколений в памяти (у поколения 0 — память загрузки).
static STAGED: IrqMutex<Vec<(u32, crate::release::Staged)>> =
    IrqMutex::new("staged releases", Vec::new());

/// Состав живого поколения, если оно подменено на ходу; `None` — работает
/// загруженное.
pub fn components() -> Option<Option<alloc::sync::Arc<[u8]>>> {
    let live = apps::live();
    STAGED.lock().iter().find(|(g, _)| *g == live).map(|(_, s)| s.components.clone())
}

/// Прежнее поколение на время пробы подменённого выпуска: к нему
/// возвращается [`revert`].
struct Previous {
    generation: u32,
    running: crate::release::Running,
    /// Ответы программ при переключении и недавно до него — для доли ошибок
    /// на пробе.
    answers: Vec<Before>,
}

/// Проба нездорова, если у программы ошибок больше этой доли ответов,
/// процентов, и на столько же больше, чем было у неё до подмены...
const ERROR_PCT: u64 = 10;
/// ...и ответов с переключения не меньше этого (иначе доля — случайность).
const ERROR_MIN_RESPONSES: u64 = 20;
/// «До подмены» — последние столько минут, в мкс, до двух таких сроков.
const BEFORE_US: u64 = 300_000_000;

/// Ошибки достались меньшему числу клиентов — их мог вызвать один клиент
/// запросами, на которых ошибается и исправный выпуск. Тогда о программе судит
/// опрос ядра ([`proven`]), а не доля.
const ERROR_MIN_CLIENTS: u32 = 5;
/// Опросов подряд, и все неудачные, чтобы признать программу неисправной.
const PROBES: u32 = 3;
const PROBE_PAUSE_MS: u64 = 1_000;

/// Разные клиенты (адрес IPv4 или сеть /64 IPv6) — отметками в битовой карте:
/// их может быть сколько угодно, а место и работа на ответ постоянны.
/// Совпавшие отметки число только уменьшают.
#[derive(Clone, Copy, Default)]
struct Clients([u64; 16]);

impl Clients {
    fn add(&mut self, client: IpAddr) {
        let h = match client {
            IpAddr::V4(a) => wsos_store::hash(4, &a.octets()),
            IpAddr::V6(a) => wsos_store::hash(6, &a.octets()[..8]),
        };
        self.0[(h >> 6) as usize % self.0.len()] |= 1 << (h & 63);
    }

    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
}

/// Ответы программы: все и ошибки (её 5xx, 502/504 входной точки).
#[derive(Clone, Copy, Default)]
struct Count {
    all: u64,
    errors: u64,
}

impl Count {
    fn since(self, from: Count) -> Count {
        Count {
            all: self.all.saturating_sub(from.all),
            errors: self.errors.saturating_sub(from.errors),
        }
    }
}

/// Счёт программы по внешнему порту: с загрузки и на начало нынешнего и
/// прошлого срока [`BEFORE_US`].
struct Answers {
    port: u16,
    total: Count,
    marks: [Count; 2],
    marked_us: u64,
    /// Клиенты с последнего [`answers_now`]: все и получившие ошибку.
    clients: Clients,
    failed: Clients,
    /// Опрос этого срока показал, что программа неисправна.
    broken: bool,
    /// О всплеске, который выпуск не откатил, уже сказано.
    warned: bool,
}

struct Before {
    port: u16,
    /// Счёт при переключении.
    at: Count,
    /// Недавний до него.
    recent: Count,
}

static ANSWERS: IrqMutex<Vec<Answers>> = IrqMutex::new("program answers", Vec::new());

/// Ответ программы с внешним портом `port` ([`wsos_gateway::Env::answered`]).
pub fn answered(port: u16, client: IpAddr, error: bool) {
    let now = crate::time::uptime_us();
    let mut all = ANSWERS.lock();
    let i = match all.iter().position(|a| a.port == port) {
        Some(i) => i,
        None => {
            all.push(Answers {
                port,
                total: Count::default(),
                marks: [Count::default(); 2],
                marked_us: now,
                clients: Clients::default(),
                failed: Clients::default(),
                broken: false,
                warned: false,
            });
            all.len() - 1
        }
    };
    let a = &mut all[i];
    if now.saturating_sub(a.marked_us) >= BEFORE_US {
        a.marks = [a.marks[1], a.total];
        a.marked_us = now;
    }
    a.total.all += 1;
    a.total.errors += u64::from(error);
    a.clients.add(client);
    if error {
        a.failed.add(client);
    }
}

/// Отсчёт для [`worse_than`]: клиенты и опросы — тоже с этого места.
fn answers_now() -> Vec<Before> {
    let mut all = ANSWERS.lock();
    all.iter_mut()
        .map(|a| {
            (a.clients, a.failed) = Default::default();
            (a.broken, a.warned) = (false, false);
            Before {
                port: a.port,
                at: a.total,
                recent: a.total.since(a.marks[0]),
            }
        })
        .collect()
}

/// Программа, у которой ошибок стало больше.
struct Worse {
    port: u16,
    why: String,
    /// Причина ясна и без опроса: ошибки у многих клиентов, или опрос уже был.
    sure: bool,
}

/// Подтверждает [`worse_than`]: ошибки у немногих клиентов — опросом
/// программы. Сама она отвечает — выпуск исправен, а владельцу — строка.
async fn proven(found: Worse) -> Option<String> {
    let Worse { port, why, sure } = found;
    if sure {
        return Some(why);
    }
    let path = apps::health_path(port);
    let generation = apps::live();
    let mut last = String::new();
    for i in 0..PROBES {
        if i != 0 {
            crate::timer::sleep_ms(PROBE_PAUSE_MS).await;
        }
        match crate::readiness::failing(port, generation, path).await {
            Some(what) => last = what,
            None => {
                let first = ANSWERS.lock().iter_mut().find(|a| a.port == port).is_some_and(|a| {
                    a.broken = false;
                    !core::mem::replace(&mut a.warned, true)
                });
                if first {
                    log!(
                        "swap",
                        "WARNING: {why}; only a few clients got them and GET {path} works: the release is not reverted, see the log"
                    );
                }
                return None;
            }
        }
    }
    if let Some(a) = ANSWERS.lock().iter_mut().find(|a| a.port == port) {
        a.broken = true;
    }
    Some(alloc::format!("{why}; GET {path}: {last}"))
}

/// Программа подменённого выпуска, у которой доля ошибок выше порога и это
/// вина выпуска, а не одного клиента: текст причины. `None` — подмены на
/// пробе нет или ошибок мало. Программа, которая ошибалась так же и до
/// подмены, выпуск не откатывает: он может быть тем, что лечит другую
/// (блок Ж).
pub fn errors_bad() -> Option<String> {
    since_switch().filter(|w| w.sure).map(|w| w.why)
}

/// То же, а ошибки у немногих клиентов проверяет опросом ([`proven`]).
pub async fn errors_checked() -> Option<String> {
    proven(since_switch()?).await
}

fn since_switch() -> Option<Worse> {
    let previous = PREVIOUS.lock();
    worse_than(&previous.as_ref()?.answers, "the switch")
}

/// Программа, у которой с отсчёта `before` (`what`) ошибок стало больше.
fn worse_than(before: &[Before], what: &str) -> Option<Worse> {
    let all = ANSWERS.lock();
    let mut found = all.iter().filter_map(|a| {
        let b = before.iter().find(|b| b.port == a.port);
        let n = a.total.since(b.map_or(Count::default(), |b| b.at));
        let old = b.map_or(Count::default(), |b| b.recent);
        if n.all < ERROR_MIN_RESPONSES || n.errors * 100 <= n.all * ERROR_PCT {
            return None;
        }
        let pct = |c: Count| c.errors * 100 / c.all.max(1);
        if pct(n) <= pct(old) + ERROR_PCT {
            return None;
        }
        let m = apps::get()?;
        let name = m.programs.iter().find(|p| p.port == Some(a.port))?;
        let (failed, clients) = (a.failed.count(), a.clients.count());
        let wide = failed >= ERROR_MIN_CLIENTS
            && u64::from(failed) * 100 > u64::from(clients) * ERROR_PCT;
        Some(Worse {
            port: a.port,
            why: alloc::format!(
                "{}: {} of {} responses since {what} are errors (5xx, 502/504), more than {ERROR_PCT}% and than before it ({} of {})",
                name.process.name, n.errors, n.all, old.errors, old.all
            ),
            sure: wide || a.broken,
        })
    });
    // Ясный случай — вперёд: сомнительный у одной программы не должен
    // заслонять поломку другой.
    let first = found.next()?;
    if first.sure {
        return Some(first);
    }
    Some(found.find(|w| w.sure).unwrap_or(first))
}

static PREVIOUS: IrqMutex<Option<Previous>> = IrqMutex::new("previous generation", None);

const POLL_MS: u64 = 50;
const GUARD_POLL_MS: u64 = 200;
/// Как часто проверять, что процессов прежнего поколения не осталось, мс.
const FREE_POLL_MS: u64 = 5_000;
/// Столько возврат данных ждёт память сорванного выпуска.
const FREE_WAIT_MS: u64 = 20_000;

/// Программы, которые подменяются: все, кроме терминатора TLS.
/// И кроме `kept`, которых она не касается.
fn programs(
    m: &'static wsos_manifest::Manifest,
    kept: &[String],
) -> impl Iterator<Item = (usize, &'static wsos_manifest::Program)> {
    m.programs
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.tls && !crate::quarantine::on(&p.process.name))
        .filter(|(_, p)| !kept.contains(&p.process.name))
}

/// Поколение больше не в работе: его экземпляры не перезапускаются. Надзор
/// программ `kept` продолжается.
fn retire(generation: u32, kept: &[String]) {
    apps::retire(generation);
    let Some(m) = apps::of(generation) else { return };
    for (_, p) in programs(m, kept).filter(|(_, p)| p.stop_first) {
        apps::release_single(&p.process.name);
    }
}

/// Присмотр за старыми экземплярами, пока идёт совместимая миграция: ошибок
/// стало больше — миграция ломает старый код, и запросы ждут переключения во
/// входной точке (до `gateway::DRAIN_HOLD_MS`). Не кончается; `held` — с
/// какого времени запросы ждут.
async fn guard(ports: &[u16], held: &core::cell::Cell<Option<u64>>) {
    let before = answers_now();
    loop {
        crate::timer::sleep_ms(GUARD_POLL_MS).await;
        let found = worse_than(&before, "the migration started");
        let why = match found {
            Some(found) => proven(found).await,
            None => None,
        };
        if let Some(why) = why {
            log!(
                "swap",
                "WARNING: {why}: the migration breaks the running release, requests wait for the new one"
            );
            hold(ports, true);
            held.set(Some(crate::time::uptime_us()));
            break;
        }
    }
    core::future::pending().await
}

/// Запускает программы поколения `generation` по его манифесту; `jobs` — с
/// заданиями `before`.
fn start(generation: u32, jobs: bool, kept: &[String]) {
    let Some(m) = apps::of(generation) else { return };
    for (i, _) in programs(m, kept) {
        crate::executor::spawn(apps::program(m, i, generation, jobs));
    }
}

/// `release live`: подмена на записанный выпуск. Текст — итог. Под уже взятым
/// `release::begin` (`release set --live`: запись и подмена без окна для
/// другого сеанса).
pub async fn apply_held(
    exclusive: bool,
    config: Option<wsos_manifest::configs::Choice>,
) -> Result<String, Refusal> {
    let m = apps::get().ok_or("no manifest")?;
    if crate::boot::recovery() {
        return Err(Code::Recovery.with(
            "recovery mode: programs are not running (ssh HOST boot clear, then reboot to apply)",
        ));
    }
    if let Some(why) = crate::vaultkey::refusal() {
        return Err(Code::Failed.with(alloc::format!("{why}: programs are not running")));
    }
    // Новая миграция удалила бы снимок, к которому данные ещё не вернулись.
    if let Some(why) = crate::migrate::held() {
        return Err(Code::Failed.with(alloc::format!("{why}: programs are not running")));
    }
    let staged = crate::release::stage().await?;
    let next = staged.manifest;
    // Секреты, появившиеся в новом манифесте, `secret set` уже принимает:
    // программы без них ждали бы, а запросы — их. Проверка — до файлов
    // поколения: отказ не оставляет их в дереве.
    if let Some(next) = &next {
        crate::vault::prepare(next.manifest);
        let awaited = next.manifest.processes().find_map(|p| {
            let left = crate::vault::awaited(p);
            (!left.is_empty()).then(|| alloc::format!("{}: {}", p.name, left.join(", ")))
        });
        if let Some(what) = awaited {
            staged.free();
            return Err(Code::NeedsReboot.with(alloc::format!(
                "secrets without a value ({what}): ssh HOST secret set PROGRAM NAME < FILE, then ssh HOST release live; or apply with a reboot, the programs wait for secret set"
            )));
        }
    }
    // Нарушения пробы — с этой подмены: новое поколение стартует сейчас.
    crate::boot::trial_reset();
    let _overlap = apps::overlap();
    let generation = NEXT.fetch_add(1, Ordering::AcqRel);
    match crate::fs::add_generation(generation, &staged.layers).await {
        Ok(stats) => log!(
            "swap",
            "release {} as generation {generation}: {} files, {} KiB",
            staged.id,
            stats.files,
            stats.bytes / 1024
        ),
        Err(e) => {
            staged.free();
            return Err(Code::Failed.with(alloc::format!(
                "no memory for the release files (error {e})"
            )));
        }
    }
    // Файлы двух выпусков — в куче сразу; её росту нужна свободная память.
    crate::memory::heap_ahead();
    // Правки конфигов с консоли: после записи выпуска их могли поменять.
    let target = next.as_ref().map_or(m, |n| n.manifest);
    let missing = apps::missing_files(target, generation);
    if !missing.is_empty() {
        crate::fs::remove_generation(generation).await;
        staged.free();
        crate::release::staged_failed().await;
        return Err(Code::ProgramFailed.with(alloc::format!(
            "{}: the release is cancelled, the running one keeps serving\n{}",
            missing.join("; "),
            crate::release::cancel_note()
        )));
    }
    if let Some(why) = staged.gateway_refusal(generation, target).await {
        crate::fs::remove_generation(generation).await;
        staged.free();
        crate::release::staged_failed().await;
        crate::audit::record("release", &alloc::format!("refused: code-only key: {why}"));
        return Err(Code::BadRelease.with(alloc::format!("{why}\n{}", crate::release::cancel_note())));
    }
    let alone = exclusive || crate::migrate::exclusive_in(target);
    if alone
        && crate::migrate::has_jobs(target)
        && let Err(e) = crate::migrate::returnable().await
    {
        crate::fs::remove_generation(generation).await;
        staged.free();
        crate::release::staged_failed().await;
        return Err(Code::Failed.with(alloc::format!(
            "the exclusive migration does not start: {e}\n{}",
            crate::release::cancel_note()
        )));
    }
    let accepted = match crate::configs::accept_live(target, generation, config) {
        Ok(mut v) => crate::configs::adopt(&mut v).await.map(|_| v.chosen()),
        Err(e) => Err(e),
    };
    // Выбор остаётся и после неудачи: следующая попытка о нём не спросит.
    let choice = match accepted {
        Ok(text) => text,
        Err(mut e) => {
            crate::fs::remove_generation(generation).await;
            staged.free();
            crate::release::staged_failed().await;
            let note = crate::release::cancel_note();
            if !note.is_empty() {
                e.text = alloc::format!("{}\n{note}", e.text);
            }
            return Err(e);
        }
    };
    let (slot, id, full_id, sha256) = (
        staged.slot,
        staged.id.clone(),
        staged.full_id.clone(),
        staged.sha256,
    );
    let before = crate::release::running();
    STAGED.lock().push((generation, staged));
    crate::audit::record(
        "release",
        &alloc::format!(
            "live: {id} sha256 {} as generation {generation}",
            wsos_manifest::release::sha_short(&sha256)
        ),
    );
    // Дальше `m` — манифест нового поколения.
    let running = m;
    let m = match next {
        Some(next) => {
            let rights = m.rights_diff(next.manifest);
            for line in &rights {
                log!("swap", "manifest: {line}");
            }
            let what = if rights.is_empty() {
                String::from("rights are the same")
            } else {
                rights.join("; ")
            };
            crate::audit::record(
                "release",
                &alloc::format!("live with another manifest: {what}"),
            );
            crate::rules::stage(generation, next.manifest, false);
            apps::set_manifest(generation, next);
            next.manifest
        }
        None => {
            if let Some(p) = apps::current() {
                apps::set_manifest(generation, p);
            }
            m
        }
    };
    crate::assets::check_roots(m, generation);
    let old = apps::live();
    let jobs = crate::migrate::has_jobs(m);
    let ignored = if exclusive && !jobs {
        "--exclusive had no effect: this release has no before jobs. To stop the old version of one program first, set replace = \"stop-first\" for it\n"
    } else {
        ""
    };
    let exclusive = jobs && (exclusive || crate::migrate::exclusive_in(m));
    let in_place = running.replaced_in_place(m);
    if exclusive || !in_place.is_empty() {
        let release = Release {
            slot,
            id,
            full_id,
            sha256,
        };
        let done = apply_stopped(generation, old, release, before, exclusive, &in_place).await;
        return match done {
            Ok(text) => Ok(text + &choice),
            Err(mut e) => {
                e.text += &choice;
                Err(e)
            }
        };
    }
    if jobs && let Err(e) = crate::migrate::prepare(m, &sha256, false).await {
        log!("swap", "WARNING: no snapshot before the migration: {e}");
    }
    let kept = running.kept_programs(m);
    if !kept.is_empty() {
        log!("swap", "{}: not changed, keeps running", kept.join(", "));
    }
    let started = crate::time::uptime_us();
    let lean = make_room(old, generation, &kept).await;
    start(generation, true, &kept);
    let ports = instance_ports(generation, old);
    let held = core::cell::Cell::new(None);
    let up = async {
        let guard = async {
            if jobs {
                guard(&ports, &held).await;
            } else {
                core::future::pending().await
            }
        };
        match embassy_futures::select::select(ready(generation, &kept), guard).await {
            embassy_futures::select::Either::First(r) => r,
            embassy_futures::select::Either::Second(()) => Ok(()),
        }
    }
    .await;
    // Выпуск не отменён и не заменён за время запуска (находка 4 обзора).
    let ready = match up {
        Ok(()) => crate::release::claim(slot, sha256, &full_id),
        Err(e) => Err(e),
    };
    if let Err(e) = ready {
        log!(
            "swap",
            "WARNING: generation {generation}: {e}: stopped, release {id} cancelled; generation {old} keeps serving"
        );
        crate::audit::record("release", &alloc::format!("live failed: {e}"));
        retire(generation, &kept);
        stop(generation, false, &kept).await;
        if held.get().is_some() {
            hold(&ports, false);
        }
        if lean {
            let _ = gone(generation, &[], GONE_S).await;
            apps::set_lean(generation, false);
            apps::unpark(old);
        }
        crate::release::staged_failed().await;
        free_later(generation);
        // Совместимая миграция могла примениться наполовину: старые
        // экземпляры писали рядом, поэтому том к снимку сам не возвращается.
        let hint = match crate::migrate::for_release(&sha256) {
            Some(r) if apps::job_failed(generation).is_some() => alloc::format!(
                "the migration may be partly applied: ssh HOST volume restore {} returns /data to the state before it ({})\n",
                r.snapshot,
                crate::migrate::loss_of_data(&r)
            ),
            _ => String::new(),
        };
        crate::migrate::over().await;
        return Err(Code::ProgramFailed.with(alloc::format!(
            "{e}: the release is cancelled, the running one keeps serving\n{hint}{ignored}{}{choice}",
            crate::release::cancel_note()
        )));
    }
    let up_ms = (crate::time::uptime_us() - started) / 1000;
    // Переключение: новые запросы — новому поколению.
    apps::set_live(generation, false);
    let mut notes = choice + ignored;
    if let Some(since) = held.get() {
        hold(&ports, false);
        let ms = (crate::time::uptime_us() - since) / 1000;
        notes += &alloc::format!(
            "the running release answered with errors during the migration: requests waited {ms} ms for the new one; a breaking migration goes with --exclusive\n"
        );
        log!("swap", "requests waited {ms} ms for generation {generation}");
    }
    crate::gateway::close_idle_of(old);
    log!(
        "swap",
        "generation {generation} in service ({up_ms} ms to start): stopping generation {old}"
    );
    retire(old, &kept);
    let stop_start = crate::time::uptime_us();
    stop(old, true, &kept).await;
    settle_memory();
    if lean {
        apps::unpark(old);
        fill(generation, &kept).await;
        notes.push_str(LEAN);
    }
    let stop_ms = (crate::time::uptime_us() - stop_start) / 1000;
    log!(
        "swap",
        "generation {old} stopped in {stop_ms} ms; its files are kept until the release is confirmed"
    );
    // Файлы прежнего — до подтверждения: к ним возвращается откат. Прежнее
    // прежнего (подмена во время пробы) больше не нужно.
    let answers = answers_now();
    if let Some(p) = PREVIOUS.lock().replace(Previous {
        generation: old,
        running: before,
        answers,
    }) {
        free_later(p.generation);
    }
    if jobs && crate::migrate::nothing_changed(m, generation).await {
        notes.push_str(NOTHING_CHANGED);
    }
    // Проба, как после загрузки: подтверждение или откат к прежнему.
    crate::executor::spawn(crate::boot::confirm_later());
    Ok(alloc::format!(
        "release {id} is live (started in {up_ms} ms, previous stopped in {stop_ms} ms)\n{notes}\
         trial: confirmed after 5 min without a fault (or release confirm); otherwise back to the previous one without a reboot\n"
    ))
}

const LEAN: &str = "not enough memory for two releases at once: each program served with one instance during the switch\n";
const NOTHING_CHANGED: &str =
    "the migration changed nothing in /data: no snapshot is kept, a rollback returns only the code\n";

/// Выпуск, который подменяется.
struct Release {
    slot: u8,
    id: String,
    full_id: String,
    sha256: [u8; 32],
}

/// Порты экземпляров программ обоих поколений (127.0.0.1).
fn instance_ports(a: u32, b: u32) -> Vec<u16> {
    let mut ports: Vec<u16> = [a, b]
        .into_iter()
        .filter_map(apps::of)
        .flat_map(|m| programs(m, &[]))
        .flat_map(|(_, p)| apps::instances_of(p))
        .filter_map(|(_, port)| port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Страниц памяти, которых не хватит поколению `next` рядом с работающим
/// `now`: новые экземпляры займут столько же, сколько занимают нынешние
/// (неизвестная программа — сколько самая большая).
fn short_of_memory(now: u32, next: u32, kept: &[String]) -> Option<u64> {
    let (now, next) = (apps::of(now)?, apps::of(next)?);
    let pages = |p: &wsos_manifest::Program| {
        let all = apps::instances_of(p).into_iter();
        all.filter_map(|(name, _)| user::find_process(&name))
            .map(|proc| proc.space.lock().pages().0)
            .max()
    };
    let used: Vec<(&str, u64)> = programs(now, kept)
        .filter_map(|(_, p)| Some((p.process.name.as_str(), pages(p)?)))
        .collect();
    let largest = used.iter().map(|u| u.1).max()?;
    let need: u64 = programs(next, kept)
        .map(|(_, p)| {
            let known = used.iter().find(|u| u.0 == p.process.name);
            known.map_or(largest, |u| u.1) * u64::from(p.instances)
        })
        .sum();
    let (_, free) = crate::memory::usage();
    let left = free.saturating_sub(3 * crate::memory::user_reserve()) / 4096;
    (need > left).then(|| need - left)
}

/// Освобождает память для поколения `next`: у работающего `now` остаётся по
/// одному экземпляру программы, и `next` запускает по одному. `true` — так и
/// сделано.
async fn make_room(now: u32, next: u32, kept: &[String]) -> bool {
    let Some(short) = short_of_memory(now, next, kept) else {
        return false;
    };
    let Some(m) = apps::of(now) else { return false };
    log!(
        "swap",
        "WARNING: not enough memory for two releases ({} MiB short): one instance of a program at a time until the switch",
        short.div_ceil(256)
    );
    apps::set_lean(next, true);
    for (_, p) in programs(m, kept).filter(|(_, p)| !p.stop_first) {
        for (name, port) in apps::instances_of(p).into_iter().skip(1) {
            apps::park(&name, port, p.stop_timeout_s, now).await;
        }
    }
    true
}

/// Остальные экземпляры поколения в работе: памяти теперь хватает.
async fn fill(generation: u32, kept: &[String]) {
    apps::start_rest(generation);
    if let Err(e) = ready(generation, kept).await {
        log!("swap", "WARNING: generation {generation}: the other instances: {e}");
    }
    apps::set_lean(generation, false);
}

/// Входная точка держит новые запросы к экземплярам (`on`) или снова
/// отдаёт их.
fn hold(ports: &[u16], on: bool) {
    for &port in ports {
        crate::gateway::drain(port, on);
    }
}

type Stopped = Vec<alloc::sync::Arc<user::Process>>;

/// Сколько ждать выхода после `SIGKILL`: прежде чем отменить подмену и прежде
/// чем оставить прежний выпуск без программ, с.
const GONE_S: u64 = 10;
const RETURN_S: u64 = 60;

/// Ждёт, пока процессов поколения и остановленных [`stop`] (`stopped`: среди
/// них бывают оставленные от прежних поколений) не останется: `SIGKILL` только
/// просит выйти, файлы закрываются позже. Терминатор
/// TLS не в счёт: подмена его не останавливает ([`programs`]), и поколение, в
/// котором он запущен, живёт до его перезапуска — ожидание длилось бы весь
/// срок, а запросы всё это время стоят. Ошибка — срок вышел: данные под ними
/// не менять.
async fn gone(generation: u32, stopped: &[alloc::sync::Arc<user::Process>], wait_s: u64) -> Result<(), String> {
    let until = crate::time::uptime_us() + wait_s * 1_000_000;
    let stays: Vec<String> = apps::of(generation)
        .map(|m| m.programs.iter().filter(|p| p.tls).map(|p| p.process.name.clone()).collect())
        .unwrap_or_default();
    loop {
        let left = stopped.iter().find(|p| p.finished_code().is_none());
        if left.is_none() && !user::generation_alive(generation, &stays) {
            break;
        }
        if crate::time::uptime_us() >= until {
            let who = left.map_or_else(
                || alloc::format!("programs of generation {generation} are"),
                |p| alloc::format!("{} is", p.name),
            );
            return Err(alloc::format!("{who} still stopping"));
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
    Ok(())
}

/// Снова запускает прежнее поколение `back` (его задания уже прошли) и
/// отдаёт ему запросы. Ошибка — не поднялось.
async fn restart_previous(back: u32) -> Result<(), String> {
    apps::unretire(back);
    start(back, false, &[]);
    let r = ready(back, &[]).await;
    apps::set_live(back, true);
    r
}

/// [`restart_previous`], если данные вернулись к снимку (`returned`). Не
/// вернулись — прежний код на новой схеме испортил бы их: он не запускается,
/// а возврат повторит загрузка (`migrate::settle_before_start`).
async fn restart_on(back: u32, returned: bool) -> Result<(), String> {
    if returned {
        return restart_previous(back).await;
    }
    let why = "/data is not back to the snapshot before the migration, a reboot tries again";
    crate::migrate::hold(String::from(why));
    Err(String::from(why))
}

/// Подмена с монопольной миграцией (`exclusive`) или с программами `in_place`,
/// которые рядом с прежними не живут: старые останавливаются до задания и
/// новых, запросы ждут во входной точке.
async fn apply_stopped(
    generation: u32,
    old: u32,
    release: Release,
    before: crate::release::Running,
    exclusive: bool,
    in_place: &[String],
) -> Result<String, Refusal> {
    let what = if exclusive {
        String::from("an exclusive migration")
    } else {
        alloc::format!("replacing {} in place", in_place.join(", "))
    };
    let ports = instance_ports(generation, old);
    let started = crate::time::uptime_us();
    log!(
        "swap",
        "{what}: holding requests, stopping generation {old}"
    );
    hold(&ports, true);
    retire(old, &[]);
    crate::gateway::close_idle_of(old);
    let procs = stop(old, true, &[]).await;
    let jobs = apps::stop_jobs(old, exclusive).await;
    // Идущее задание мешает только миграции: рядом с новой программой оно
    // работает и при обычной подмене.
    let stopped = gone(old, &procs, GONE_S).await.and(if exclusive { jobs } else { Ok(()) });
    let stop_ms = (crate::time::uptime_us() - started) / 1000;
    // Без снимка неудачу не вернуть, а прежние программы писали бы вместе с
    // новыми: монопольная миграция не начинается.
    let snapshot = match apps::of(generation) {
        _ if let Err(e) = &stopped => Err(e.clone()),
        Some(m) => crate::migrate::prepare(m, &release.sha256, true).await,
        None => Err(String::from("the new manifest is gone")),
    };
    if let (Err(e), false) = (&snapshot, exclusive) {
        log!("swap", "WARNING: no snapshot before {what}: {e}");
    }
    let fail = match snapshot {
        // Новая рядом с прежней не живёт.
        _ if let Err(e) = &stopped => Some(e.clone()),
        Err(e) if exclusive => Some(alloc::format!(
            "no snapshot before the exclusive migration ({e})"
        )),
        _ => {
            start(generation, true, &[]);
            let ready = match ready(generation, &[]).await {
                Ok(()) => crate::release::claim(release.slot, release.sha256, &release.full_id),
                Err(e) => Err(e),
            };
            ready.err()
        }
    };
    if let Some(e) = fail {
        log!(
            "swap",
            "WARNING: generation {generation}: {e}: stopped, release {} cancelled; generation {old} starts again",
            release.id
        );
        crate::audit::record("release", &alloc::format!("live failed: {e}"));
        retire(generation, &[]);
        stop(generation, false, &[]).await;
        let stopped = gone(generation, &[], GONE_S).await;
        // Возврат держит в памяти вторую копию /data: сорванный выпуск место
        // ей уступает. Отмена пробы — после возврата: сбой питания между ними
        // оставил бы прежнему выпуску новые данные.
        let freed = core::pin::pin!(free(generation));
        let kept = embassy_futures::select::select(freed, crate::timer::sleep_ms(FREE_WAIT_MS)).await;
        let mut returned = true;
        let data = if crate::migrate::for_release(&release.sha256).is_some() {
            let done = match stopped {
                Ok(()) => crate::migrate::restore(&alloc::format!("{what} failed")).await,
                e => e.map(|()| String::new()),
            };
            match done {
                Ok(text) => text
                    .lines()
                    .find(|l| l.starts_with("WARNING"))
                    .map_or_else(
                        || String::from("/data is back to the snapshot before the migration"),
                        String::from,
                    ),
                Err(why) => {
                    returned = false;
                    alloc::format!("WARNING: /data is not back to the snapshot: {why}")
                }
            }
        } else {
            String::from("no snapshot of /data was taken")
        };
        // Прежние ещё выходят: рядом с ними не запустить и их самих.
        let back = match gone(old, &procs, RETURN_S).await {
            Err(e) if returned => Err(e),
            _ => restart_on(old, returned).await,
        };
        hold(&ports, false);
        crate::release::staged_failed().await;
        if matches!(kept, embassy_futures::select::Either::Second(())) {
            free_later(generation);
        }
        return Err(Code::ProgramFailed.with(match back {
            Ok(()) => alloc::format!(
                "{e}: the release is cancelled; {data}; the running release serves again\n{}",
                crate::release::cancel_note()
            ),
            Err(b) => alloc::format!(
                "{e}: the release is cancelled; {data}; the running release did not start again ({b}): ssh HOST reboot\n{}",
                crate::release::cancel_note()
            ),
        }));
    }
    let up_ms = (crate::time::uptime_us() - started) / 1000;
    apps::set_live(generation, false);
    settle_memory();
    hold(&ports, false);
    log!(
        "swap",
        "generation {generation} in service ({what}): requests held {up_ms} ms"
    );
    let mut notes = "";
    if !exclusive {
        crate::migrate::made_compatible().await;
    } else if in_place.is_empty()
        && let Some(m) = apps::of(generation)
        && crate::migrate::nothing_changed(m, generation).await
    {
        notes = NOTHING_CHANGED;
    }
    let after = if crate::migrate::for_release(&release.sha256).is_some_and(|r| r.exclusive) {
        "a rollback returns code and data to the snapshot before the migration"
    } else {
        "otherwise back to the previous one without a reboot"
    };
    let answers = answers_now();
    if let Some(p) = PREVIOUS.lock().replace(Previous {
        generation: old,
        running: before,
        answers,
    }) {
        free_later(p.generation);
    }
    crate::executor::spawn(crate::boot::confirm_later());
    Ok(alloc::format!(
        "release {} is live after {what} (requests held {up_ms} ms, previous stopped in {stop_ms} ms)\n{notes}\
         trial: confirmed after 5 min without a fault (or release confirm); {after}\n",
        release.id
    ))
}

/// Есть прежнее поколение, к которому можно вернуться без перезагрузки.
pub fn can_revert() -> bool {
    PREVIOUS.lock().is_some()
}

/// Выпуск подтверждён: прежнее поколение больше не нужно.
pub fn confirmed() {
    crate::rules::settled();
    if let Some(p) = PREVIOUS.lock().take() {
        log!(
            "swap",
            "release confirmed: generation {} freed when idle",
            p.generation
        );
        free_later(p.generation);
    }
}

/// Назад к прежнему поколению без перезагрузки: проба нездорова
/// (`boot::confirm_later`) или `release rollback`. Ошибка — вернуться не
/// вышло (прежнее не поднялось), подменённое работает; решает вызывающий.
pub async fn revert(why: &str) -> Result<String, Refusal> {
    revert_if(why, || true).await
}

/// [`revert`] того выпуска, о котором решали: `same` спрашивают, когда
/// дождались очереди, — за это время могли включить другой.
pub async fn revert_if(why: &str, same: impl Fn() -> bool) -> Result<String, Refusal> {
    let data = crate::migrate::for_trial().is_some_and(|r| r.exclusive);
    revert_held(why, data, same).await
}

/// [`revert`]; `data` — и данные к снимку миграции (монопольная миграция или
/// `release rollback --data`): тогда подменённое поколение сначала
/// останавливается (запросы ждут во входной точке), затем том к снимку,
/// затем прежнее поколение.
pub async fn revert_with(why: &str, data: bool) -> Result<String, Refusal> {
    revert_held(why, data, || true).await
}

async fn revert_held(why: &str, data: bool, same: impl Fn() -> bool) -> Result<String, Refusal> {
    if data && crate::migrate::for_trial().is_none() {
        return Err(Code::NoTrial.with("no migration snapshot of the trial release"));
    }
    let Some(_verdict) = crate::release::reverting().await else {
        return Err(Code::NoTrial.with("the release is no longer on trial"));
    };
    if !same() {
        return Err(Code::NoTrial.with("another release is on trial now"));
    }
    let Some(prev) = PREVIOUS.lock().take() else {
        return Err(Code::NoRelease.with("no previous generation in memory"));
    };
    let (back, cur) = (prev.generation, apps::live());
    // Надзор прежних экземпляров завершился вместе с ними (поколение было
    // выведено); живой экземпляр — тот, что ещё дорабатывает. Терминатор
    // TLS может жить в этом поколении — он не в счёт.
    let m = apps::of(back).ok_or("no manifest")?;
    let now = apps::of(cur).ok_or("no manifest")?;
    let kept = now.kept_programs(m);
    let stopping = programs(m, &kept).any(|(_, p)| {
        apps::instances_of(p)
            .iter()
            .any(|(name, _)| user::find_process_in(name, back).is_some())
    });
    if stopping {
        PREVIOUS.lock().replace(prev);
        return Err(Code::Busy.with(alloc::format!("generation {back} is still stopping")));
    }
    let _overlap = apps::overlap();
    // Его манифест — другой: списки прежнего поколения снова нужны.
    if apps::get().is_some_and(|live| !core::ptr::eq(live, m)) {
        crate::rules::stage(back, m, true);
    }
    log!(
        "swap",
        "WARNING: back to generation {back} ({why}): starting it"
    );
    crate::audit::record(
        "release",
        &alloc::format!("revert to generation {back}: {why}"),
    );
    if data || !now.replaced_in_place(m).is_empty() {
        return revert_stopped(prev, cur, why, data).await;
    }
    let started = crate::time::uptime_us();
    apps::unretire(back);
    let lean = make_room(cur, back, &kept).await;
    start(back, false, &kept);
    if let Err(e) = ready(back, &kept).await {
        log!(
            "swap",
            "WARNING: generation {back} did not start ({e}): generation {cur} keeps serving"
        );
        retire(back, &kept);
        stop(back, false, &kept).await;
        apps::set_lean(back, false);
        apps::unpark(cur);
        free_later(back);
        return Err(Code::ProgramFailed.with(alloc::format!("the previous release did not start: {e}")));
    }
    let up_ms = (crate::time::uptime_us() - started) / 1000;
    apps::set_live(back, true);
    crate::gateway::close_idle_of(cur);
    crate::release::revert_running(prev.running).await;
    crate::migrate::over().await;
    retire(cur, &kept);
    log!(
        "swap",
        "generation {back} in service again ({up_ms} ms to start): stopping generation {cur}"
    );
    stop(cur, true, &kept).await;
    settle_memory();
    if lean {
        apps::unpark(cur);
        fill(back, &kept).await;
    }
    free_later(cur);
    crate::audit::record(
        "release",
        &alloc::format!("reverted: generation {back} in service, trial cancelled"),
    );
    Ok(alloc::format!(
        "back to the previous release without a reboot (started in {up_ms} ms); the trial release is cancelled\n{}",
        crate::release::cancel_note()
    ))
}

/// Назад к прежнему поколению с остановкой: подменённое — стоп, с `data` том —
/// к снимку миграции, прежнее — запуск; запросы всё это время ждут.
async fn revert_stopped(
    prev: Previous,
    cur: u32,
    why: &str,
    data: bool,
) -> Result<String, Refusal> {
    let back = prev.generation;
    let ports = instance_ports(back, cur);
    let started = crate::time::uptime_us();
    hold(&ports, true);
    retire(cur, &[]);
    crate::gateway::close_idle_of(cur);
    let procs = stop(cur, true, &[]).await;
    let jobs = apps::stop_jobs(cur, data).await;
    let stopped = gone(cur, &procs, GONE_S).await;
    let alive = stopped.clone().err();
    let data = match (data, stopped.and(jobs)) {
        (true, Ok(())) => Some(crate::migrate::restore(why).await),
        (true, Err(e)) => Some(Err(e)),
        (false, _) => None,
    };
    let up = match (&data, alive) {
        // Прежняя рядом с той, что ещё выходит, не живёт.
        (None, Some(e)) => Err(e),
        _ => restart_on(back, !matches!(data, Some(Err(_)))).await,
    };
    settle_memory();
    hold(&ports, false);
    if up.is_ok() {
        crate::release::revert_running(prev.running).await;
        crate::migrate::over().await;
    } else {
        // Прежнее не поднялось: проба остаётся отменённой только на диске —
        // вызывающий перезагружает машину в действующий выпуск.
        crate::release::staged_failed().await;
    }
    free_later(cur);
    let held_ms = (crate::time::uptime_us() - started) / 1000;
    let data = match data {
        None => String::from("/data stays as it is"),
        Some(Ok(_)) => String::from("/data is back to the snapshot before the migration"),
        Some(Err(e)) => alloc::format!("WARNING: /data is not back to the snapshot: {e}"),
    };
    crate::audit::record(
        "release",
        &alloc::format!("reverted: generation {back}: {data}"),
    );
    match up {
        Ok(()) => Ok(alloc::format!(
            "back to the previous release without a reboot (requests held {held_ms} ms); {data}; the trial release is cancelled\n{}",
            crate::release::cancel_note()
        )),
        Err(e) => Err(Code::ProgramFailed.with(alloc::format!(
            "{data}; the previous release did not start: {e}"
        ))),
    }
}

/// Ждёт, пока экземпляры поколения слушают (у программ без порта — запущены).
async fn ready(generation: u32, kept: &[String]) -> Result<(), String> {
    let m = apps::of(generation).ok_or("no manifest")?;
    let jobs_s: u64 = programs(m, kept)
        .flat_map(|(i, _)| {
            m.jobs
                .iter()
                .filter(move |j| j.when == wsos_manifest::When::Before(i))
        })
        .map(|j| u64::from(j.timeout_s))
        .sum();
    // Сколько ждать, пока новые экземпляры начнут слушать, сверх заданий.
    let start_s = programs(m, kept).map(|(_, p)| u64::from(p.start_timeout_s)).max().unwrap_or(0);
    let mut deadline = crate::time::uptime_us() + (start_s + jobs_s) * 1_000_000;
    let began = crate::clock::now_unix_us();
    // Срок задания — предел, а не ожидание: с концом последнего остаётся
    // `start_s`, иначе неудачный выпуск висел бы до отката `timeout_s`.
    let mut waits_jobs: Vec<&str> = programs(m, kept)
        .filter(|&(i, _)| m.jobs.iter().any(|j| j.when == wsos_manifest::When::Before(i)))
        .map(|(_, p)| p.process.name.as_str())
        .collect();
    // Проверки готовности нового поколения должны пройти (404 на пути — отказ
    // выпуска), кроме программ, которые не готовы и сейчас: пока нет базы,
    // выпуск с исправлением не хуже прежнего.
    let before: Vec<String> = match apps::live() {
        live if live != generation => crate::readiness::down(live),
        _ => Vec::new(),
    }
    .into_iter()
    .map(|(name, _)| name)
    .collect();
    loop {
        if let Some((job, code)) = apps::job_failed(generation) {
            return Err(alloc::format!(
                "before job {job} failed with code {code} (its output: ssh HOST log)"
            ));
        }
        if !waits_jobs.is_empty() {
            waits_jobs.retain(|name| !apps::jobs_done(generation, name));
            if waits_jobs.is_empty() {
                deadline = deadline.min(crate::time::uptime_us() + start_s * 1_000_000);
            }
        }
        let listens = |p: &wsos_manifest::Program| {
            let own = p.port.is_some() || p.listen.iter().all(|&l| crate::user::socket::listening(l));
            let wanted = if apps::waits_for_memory(generation) { 1 } else { usize::MAX };
            own && apps::instances_of(p).iter().take(wanted).all(|(name, port)| {
                user::find_process_in(name, generation).is_some_and(|proc| {
                    port.is_none_or(|port| {
                        proc.is_ready() && crate::net::pipe::listening_in(port, generation)
                    })
                })
            })
        };
        let up = programs(m, kept).all(|(_, p)| listens(p));
        let unready: Vec<String> = crate::readiness::never(generation)
            .into_iter()
            .filter(|(name, _)| !before.contains(name))
            .map(|(name, why)| alloc::format!("{name}: {why}"))
            .collect();
        if up && unready.is_empty() {
            return Ok(());
        }
        if crate::time::uptime_us() >= deadline {
            if up {
                return Err(alloc::format!("not ready: {}", unready.join("; ")));
            }
            // Программа не слушает, потому что падает: причина — сразу в ответ.
            let silent: Vec<String> = programs(m, kept)
                .filter(|(_, p)| !listens(p))
                .map(|(_, p)| {
                    let crash = apps::instances_of(p)
                        .iter()
                        .find_map(|(name, _)| user::crash_since(name, began));
                    let name = p.process.name.as_str();
                    match crash {
                        Some(why) => alloc::format!("{name} ({why}; its output: ssh HOST log)"),
                        None => String::from(name),
                    }
                })
                .collect();
            return Err(alloc::format!(
                "new instances did not start listening in {} s{}: {}",
                start_s,
                if jobs_s > 0 { " after the before jobs" } else { "" },
                silent.join(", ")
            ));
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
}

/// Останавливает экземпляры поколения: `gentle` — дождаться начатых
/// запросов (соединений входной точки с ним), `SIGTERM`, через
/// `stop_timeout_s` — `SIGKILL`; иначе сразу `SIGKILL` (поколение запросов
/// не получало). Задания `before`, если ещё идут, тоже. Программа с
/// `replace = "stop-first"` могла работать с прежнего поколения. Ответ — кого
/// останавливали: после `SIGKILL` они ещё выходят ([`gone`]).
async fn stop(generation: u32, gentle: bool, kept: &[String]) -> Stopped {
    let Some(m) = apps::of(generation) else { return Vec::new() };
    let now = crate::time::uptime_us;
    let start = now();
    let mut procs: Vec<(alloc::sync::Arc<user::Process>, Option<u16>, u64)> = Vec::new();
    for (_, p) in programs(m, kept) {
        for (name, port) in apps::instances_of(p) {
            let here = user::find_process_in(&name, generation);
            let proc = here.or_else(|| user::find_process(&name).filter(|_| p.stop_first));
            if let Some(proc) = proc {
                procs.push((proc, port, start + u64::from(p.stop_timeout_s) * 1_000_000));
            }
        }
    }
    if !gentle {
        // Экземпляры, задания `before` и всё прочее поколения.
        user::kill_generation(generation, kept);
        crate::readiness::forget(|g, _, name| g == generation && !kept.iter().any(|k| k == name));
        return Vec::new();
    }
    loop {
        // Соединение, отпущенное после ответа, возвращается в свободные, пока
        // поколение ещё в работе (монопольная миграция останавливает его до
        // переключения): закрывать их на каждом шаге, иначе остановка ждёт
        // `stop_timeout_s` целиком.
        crate::gateway::close_idle_of(generation);
        if !procs.iter().any(|(p, port, until)| {
            port.is_some_and(|port| crate::net::pipe::open(port, generation) > 0)
                && now() < *until
                && p.finished_code().is_none()
        }) {
            break;
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
    for (p, _, _) in &procs {
        p.ask_to_stop();
    }
    loop {
        let mut waiting = false;
        for (p, _, until) in &procs {
            if p.finished_code().is_none() {
                if now() >= *until {
                    p.kill();
                } else {
                    waiting = true;
                }
            }
        }
        if !waiting {
            break;
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
    crate::readiness::forget(|g, at, _| {
        procs.iter().any(|(p, port, _)| p.policy.generation == g && *port == Some(at))
    });
    procs.into_iter().map(|(p, _, _)| p).collect()
}

/// Прежнее поколение остановлено: память делят программы нынешнего.
fn settle_memory() {
    if let Some(m) = apps::get() {
        apps::check_memory(m);
    }
}

/// Файлы и память поколения — когда его процессов не осталось (терминатор
/// TLS держит поколение, в котором запущен, до своего перезапуска).
fn free_later(generation: u32) {
    crate::executor::spawn(free(generation));
}

/// То же, дождавшись. Прерванное начало повторить можно.
async fn free(generation: u32) {
    while user::generation_alive(generation, &[]) {
        crate::timer::sleep_ms(FREE_POLL_MS).await;
    }
    crate::rules::forget(generation);
    apps::forget_manifest(generation);
    apps::forget_generation(generation);
    let nodes = crate::fs::remove_generation(generation).await;
    // Файл выпуска мог ещё уходить клиенту: его байты — память слоя.
    while crate::assets::pinned(generation) {
        crate::timer::sleep_ms(FREE_POLL_MS).await;
    }
    let staged = {
        let mut s = STAGED.lock();
        s.iter()
            .position(|e| e.0 == generation)
            .map(|i| s.remove(i).1)
    };
    if let Some(st) = staged {
        st.free();
    }
    log!("swap", "generation {generation} freed ({nodes} files)");
}
