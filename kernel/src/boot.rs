//! Защита от цикла перезагрузок и подтверждение загрузки по здоровью
//! (FAILURES О1, О4, О5, Х1): ядро после фатального сбоя перезагружает
//! машину (`interrupts::fatal`, panic), и дефект, который повторяется при
//! каждом запуске программ, иначе крутил бы её без конца.
//!
//! - Служебный файл тома `.wsos/boot`: образ (`image` — раздел `id`
//!   ramdisk-контейнера из `tools/bundle.py`), число неподтверждённых
//!   аварийных загрузок, отметка «загрузка закончилась штатно» (`clean`:
//!   `reboot` с консоли, откат) и времена аварийных загрузок за последний час.
//! - Загрузка подтверждается по здоровью, а не по времени: через
//!   [`HEALTHY_MS`] манифест разобран, задания `before` прошли, все
//!   экземпляры программ с портом и терминатор TLS (если у него есть
//!   сертификат) слушают, и ни одна программа не падала последние
//!   [`QUIET_MS`]. Срок считается с конца последнего задания `before`:
//!   долгая миграция — не нездоровье. Тогда счётчик снова 0, пробный выпуск —
//!   действующий.
//!   Пробный выпуск, нездоровый к этому сроку, отменяется, машина
//!   перезагружается в прежний (или, если это не его вина, ждёт владельца:
//!   [`owner_decides`]); нездоровая загрузка без пробы перепроверяется
//!   каждые [`RECHECK_MS`].
//! - Проба, на которой программы делали вызовы вне профиля (режим «только
//!   в лог») или исходящие соединения вне `outbound`, сама не
//!   подтверждается и не отменяется (разбор атак 2026-12-15, п. 2):
//!   захваченный выпуск так не становится действующим молча. Владелец
//!   смотрит лог и решает: `release confirm` или `release cancel`.
//! - Штатная перезагрузка (`reboot` с консоли) аварийной не считается.
//! - Больше [`MAX_ATTEMPTS`] неподтверждённых аварийных загрузок подряд того
//!   же образа или [`MAX_CRASHES_HOUR`] аварийных за час (паника позже
//!   подтверждения) — режим восстановления: программы и задания не
//!   запускаются, SSH-консоль, правила и том работают. Сначала — откат на
//!   прежний выпуск, если он есть и с этого образа ещё не откатывались;
//!   иначе программы запускаются сами через паузу 1, 5, 30 минут (растёт с
//!   каждым следующим сбоем). `boot clear` — сбросить счётчики и запустить
//!   сразу.
//! - `volume = true` в манифесте, а тома нет (отцеплен, порядок дисков,
//!   испорчены суперблоки) — режим восстановления: иначе программы приняли
//!   бы записи в `/data` в памяти и потеряли бы их при перезагрузке.
//!   `boot clear --no-volume` — запустить без тома.
//! - Новый образ начинает с нуля: исправленный выпуск поднимается сам.
//! - Без тома счётчика нет. Сбой раньше, чем счётчик записан на том
//!   (первые миллисекунды после монтирования), не считается.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use crate::status::Problem;
use wsos_manifest::commands::{Code, Refusal};

pub const FILE: &str = "boot";
/// Неподтверждённых аварийных загрузок подряд, после которых — режим
/// восстановления.
pub const MAX_ATTEMPTS: u32 = 3;
/// Аварийных загрузок за час, после которых — режим восстановления, даже
/// если каждая успела подтвердиться.
pub const MAX_CRASHES_HOUR: usize = 3;
/// Сколько проработать до первой проверки здоровья, мс.
#[cfg(not(feature = "short-trial"))]
pub const HEALTHY_MS: u64 = 5 * 60_000;
#[cfg(feature = "short-trial")]
pub const HEALTHY_MS: u64 = 20_000;
/// Как часто на пробе подменённого выпуска смотреть долю ошибок, мс.
const ERRORS_POLL_MS: u64 = 2_000;
/// Сколько программы должны проработать без падений, мс.
pub const QUIET_MS: u64 = 60_000;
/// Перепроверка нездоровой загрузки, мс.
#[cfg(not(feature = "short-trial"))]
const RECHECK_MS: u64 = 30_000;
#[cfg(feature = "short-trial")]
const RECHECK_MS: u64 = 5_000;
/// Паузы перед запуском программ из режима восстановления, мс.
const RECOVERY_PAUSES_MS: [u64; 3] = [60_000, 5 * 60_000, 30 * 60_000];
const HOUR_S: u64 = if cfg!(feature = "no-rtc-test") { 120 } else { 3600 };

#[derive(Clone, Default)]
struct Saved {
    image: String,
    /// Неподтверждённых аварийных загрузок, считая эту.
    attempts: u32,
    /// Эта загрузка закончилась штатно (записывается перед `reboot`).
    clean: bool,
    /// Времена аварийных загрузок, с Unix, за последний час.
    crashes: Vec<u64>,
    /// Образы, с которых уже откатывались на прежний выпуск (переживают
    /// смену образа: два плохих выпуска не откатываются друг на друга без
    /// конца).
    rolled_back: Vec<String>,
    /// Порт SSH последней подтверждённой загрузки; 0 — не записан.
    ssh_port: u16,
}

impl Saved {
    fn parse(data: &[u8]) -> (Self, bool) {
        let mut s = Self::default();
        let mut has_clean = false;
        for line in String::from_utf8_lossy(data).lines() {
            if let Some(v) = line.strip_prefix("image ") {
                s.image = String::from(v.trim());
            } else if let Some(v) = line.strip_prefix("attempts ") {
                s.attempts = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("clean ") {
                has_clean = true;
                s.clean = v.trim() == "1";
            } else if let Some(v) = line.strip_prefix("crashes ") {
                s.crashes = v.split(',').filter_map(|t| t.trim().parse().ok()).collect();
            } else if let Some(v) = line.strip_prefix("rolledback ") {
                s.rolled_back = v
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(String::from)
                    .collect();
            } else if let Some(v) = line.strip_prefix("ssh_port ") {
                s.ssh_port = v.trim().parse().unwrap_or(0);
            }
        }
        (s, has_clean)
    }

    fn render(&self) -> Vec<u8> {
        let crashes: Vec<String> = self.crashes.iter().map(|t| alloc::format!("{t}")).collect();
        (alloc::format!(
            "# WS-OS: boot attempts not yet confirmed (boot.rs)\nimage {}\nattempts {}\nclean {}\ncrashes {}\nrolledback {}\nssh_port {}\n",
            self.image,
            self.attempts,
            u8::from(self.clean),
            crashes.join(","),
            self.rolled_back.join(","),
            self.ssh_port
        ) + &crate::volume::listed_text())
        .into_bytes()
    }
}

/// Состояние этой загрузки.
static STATE: IrqMutex<Saved> = IrqMutex::new(
    "boot",
    Saved {
        image: String::new(),
        attempts: 0,
        clean: false,
        crashes: Vec::new(),
        rolled_back: Vec::new(),
        ssh_port: 0,
    },
);
/// Сколько образов помнить в `rolledback`.
const ROLLED_BACK_MAX: usize = 4;
static RECOVERY: AtomicBool = AtomicBool::new(false);
/// Причина режима восстановления.
static REASON: AtomicU8 = AtomicU8::new(0);
const REASON_CRASHES: u8 = 1;
const REASON_NO_VOLUME: u8 = 2;
const REASON_NOT_COUNTED: u8 = 3;

/// Отпечаток образа: раздел `id` контейнера или SHA-256 манифеста.
pub fn set_image(id: Option<&[u8]>, manifest: Option<&[u8]>) {
    use sha2::{Digest, Sha256};
    let id = match id
        .and_then(|b| core::str::from_utf8(b).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => String::from(s),
        None => Sha256::digest(manifest.unwrap_or(&[]))
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            }),
    };
    STATE.lock().image = id;
}

pub fn image_id() -> String {
    let state = STATE.lock();
    if state.image.len() == 64 && state.image.bytes().all(|b| b.is_ascii_hexdigit()) {
        state.image.clone()
    } else {
        String::from("-")
    }
}

fn now_s() -> u64 {
    crate::clock::now_unix_us() / 1_000_000
}

pub async fn save() -> Result<(), i64> {
    if cfg!(feature = "boot-save-test") {
        return Err(-5); // EIO
    }
    crate::volume::write_kernel_file(FILE, || STATE.lock().render()).await
}

/// Сколько раз пробовать записать начало загрузки и пауза между ними, мс.
const COUNT_TRIES: u32 = 3;
const COUNT_PAUSE_MS: u64 = 1_000;

/// Записывает на том, что загрузка началась. Без этой записи следующая прочла
/// бы прежний счётчик, и машина, которую роняют программы, перезагружалась бы
/// без конца.
async fn count_start() -> Result<(), String> {
    let mut why = String::new();
    for left in (0..COUNT_TRIES).rev() {
        // Запись — отдельной задачей: срок её не обрывает на полпути.
        match in_time(SAVE_WAIT_MS, crate::executor::detached(save())).await {
            Some(Ok(())) => return Ok(()),
            Some(Err(e)) => why = alloc::format!("error {e}"),
            None => return Err(String::from("the disk does not answer")),
        }
        if left > 0 {
            crate::timer::sleep_ms(COUNT_PAUSE_MS).await;
        }
    }
    Err(why)
}

/// Что делать с программами в начале загрузки.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Begin {
    Start,
    /// Начало загрузки ещё пишется на том: запустит [`begin`] сама.
    Counting,
    /// Режим восстановления.
    Recovery,
}

/// Начало загрузки, до программ.
pub fn begin() -> Begin {
    let volume_required = crate::apps::get().is_some_and(|m| m.volume);
    if !crate::volume::mounted() {
        if volume_required {
            enter_recovery(REASON_NO_VOLUME);
            log!(
                "boot",
                "WARNING: recovery mode: volume = true, but the data volume is not mounted: programs are not started (writes to /data would be lost, {ON_VOLUME}); ssh HOST boot clear --no-volume starts them anyway"
            );
            crate::audit::record("boot", "recovery mode: no data volume");
            return Begin::Recovery;
        }
        // Счётчика нет, но пробный выпуск подтверждается так же.
        crate::executor::spawn(confirm_later());
        return Begin::Start;
    }
    let image = STATE.lock().image.clone();
    let (saved, has_clean) = crate::volume::kernel_file(FILE)
        .map(|d| Saved::parse(&d))
        .unwrap_or_default();
    let now = now_s();
    let same = saved.image == image;
    if !same && saved.rolled_back.contains(&saved.image) {
        log!(
            "boot",
            "WARNING: {} was rolled back after crashed boots: this is the release before it",
            saved.image
        );
    }
    let mut st = Saved {
        image: image.clone(),
        clean: false,
        rolled_back: saved.rolled_back,
        ssh_port: saved.ssh_port,
        ..Saved::default()
    };
    if same {
        // Штатно законченная загрузка не считается: её попытку снимаем.
        // Файл старого формата (без `clean`) — как раньше: считается.
        st.attempts = if saved.clean {
            saved.attempts.saturating_sub(1)
        } else {
            saved.attempts
        };
        st.crashes = wsos_clock::recent(&saved.crashes, now, HOUR_S);
        // Прошлая загрузка оборвалась без `reboot`: паника, исключение в
        // ядре, сторож, сброс гипервизором, питание.
        if has_clean && !saved.clean {
            st.crashes.push(now);
        }
    }
    st.attempts = st.attempts.saturating_add(1);
    let attempts = st.attempts;
    let crashes = st.crashes.len();
    *STATE.lock() = st;
    crate::metrics::BOOT_ATTEMPTS.set(u64::from(attempts));
    crate::metrics::BOOT_CRASHES_HOUR.set(crashes as u64);
    if crashes > 0 {
        crate::executor::spawn(forget_crashes());
    }
    let recovery = attempts > MAX_ATTEMPTS || crashes >= MAX_CRASHES_HOUR;
    if !recovery {
        crate::executor::spawn(async move {
            if let Err(why) = count_start().await {
                enter_recovery(REASON_NOT_COUNTED);
                let pause = RECOVERY_PAUSES_MS[0];
                log!(
                    "boot",
                    "WARNING: recovery mode: attempt {attempts} is not saved on the volume ({why}), so a loop of crashes would not be noticed: programs start by themselves in {} min, ssh HOST boot clear starts them now",
                    pause / 60_000
                );
                crate::audit::record("boot", "recovery mode: the boot counter is not saved");
                crate::apps::notifier();
                crate::timer::sleep_ms(pause).await;
                if !leave_recovery() {
                    return;
                }
                log!("boot", "recovery pause over: starting programs");
            }
            crate::apps::start_programs();
            confirm_later().await;
        });
        if attempts > 1 {
            log!(
                "boot",
                "attempt {attempts} of this image ({} unconfirmed before)",
                attempts - 1
            );
        }
        if crashes > 0 {
            log!(
                "boot",
                "{crashes} crashed boots of this image in the last hour (recovery at {MAX_CRASHES_HOUR})"
            );
        }
        return Begin::Counting;
    }
    enter_recovery(REASON_CRASHES);
    let why = if attempts > MAX_ATTEMPTS {
        alloc::format!(
            "{} boots in a row did not last {} s",
            attempts - 1,
            HEALTHY_MS / 1000
        )
    } else {
        alloc::format!("{crashes} crashed boots in the last hour")
    };
    log!(
        "boot",
        "WARNING: recovery mode: {why}: programs are not started; ssh HOST boot clear starts them"
    );
    crate::audit::record("boot", &alloc::format!("recovery mode: {why}"));
    // Сначала — прежний выпуск, один раз с этого образа.
    let rolled = STATE.lock().rolled_back.contains(&image);
    if !rolled && crate::release::running_slot().is_some() {
        // Пробный выпуск с монопольной миграцией: прежний код на новой схеме
        // не работает, поэтому и том — к снимку (аудит 2026-12-17, P2-M1).
        // Узнать до `rollback`: после него проба уже не идёт.
        let exclusive = crate::migrate::for_trial().is_some_and(|r| r.exclusive);
        crate::executor::spawn(async move {
            match crate::release::rollback().await {
                Ok(msg) => {
                    log!("boot", "rolling back: {}", msg.lines().next().unwrap_or(""));
                    if exclusive
                        && let Err(e) =
                            crate::migrate::restore("crashed boots: the trial release is rolled back").await
                    {
                        log!("migrate", "WARNING: data not returned to the snapshot: {e}");
                    }
                    {
                        let mut st = STATE.lock();
                        if st.rolled_back.len() >= ROLLED_BACK_MAX {
                            st.rolled_back.remove(0);
                        }
                        st.rolled_back.push(image);
                        st.clean = true;
                    }
                    if let Err(e) = save().await {
                        log!("boot", "the rollback mark is not saved (error {e})");
                    }
                    let _ = save_data().await;
                    crate::serial::flush();
                    crate::arch::reset()
                }
                Err(e) => {
                    log!("boot", "no rollback: {e}");
                    recover_later(attempts, crashes);
                }
            }
        });
        return Begin::Recovery;
    }
    recover_later(attempts, crashes);
    Begin::Recovery
}

/// Час работы — и прежние аварийные загрузки больше не «за последний час».
/// По одним часам этого не решить: без RTC каждая загрузка начинается с одного
/// и того же времени, и редкие сбои за годы складывались бы в режим
/// восстановления.
async fn forget_crashes() {
    crate::timer::sleep_ms(HOUR_S * 1000).await;
    STATE.lock().crashes.clear();
    crate::metrics::BOOT_CRASHES_HOUR.set(0);
    if let Err(e) = save().await {
        log!("boot", "crashed boots of the past hour not cleared (error {e})");
    }
}

/// Режим восстановления без отката: программы запустятся позже.
fn recover_later(attempts: u32, crashes: usize) {
    // Программы — сами через паузу: режим восстановления не вечный.
    let excess = (attempts.saturating_sub(MAX_ATTEMPTS + 1) as usize)
        .max(crashes.saturating_sub(MAX_CRASHES_HOUR));
    let pause = RECOVERY_PAUSES_MS[excess.min(RECOVERY_PAUSES_MS.len() - 1)];
    log!(
        "boot",
        "programs start by themselves in {} min",
        pause / 60_000
    );
    crate::executor::spawn(async move {
        if let Err(e) = save().await {
            log!(
                "boot",
                "attempt {attempts} not saved on the volume (error {e})"
            );
        }
        crate::timer::sleep_ms(pause).await;
        if leave_recovery() {
            log!("boot", "recovery pause over: starting programs");
            crate::audit::record("boot", "recovery pause over: programs started");
            crate::apps::start_programs();
            confirm_later().await;
        }
    });
}

fn enter_recovery(reason: u8) {
    REASON.store(reason, Ordering::Release);
    RECOVERY.store(true, Ordering::Release);
    crate::metrics::BOOT_RECOVERY.set(1);
}

/// Выход из режима восстановления; `false` — уже вышли (`boot clear`).
fn leave_recovery() -> bool {
    let left = RECOVERY.swap(false, Ordering::AcqRel);
    if left {
        crate::metrics::BOOT_RECOVERY.set(0);
    }
    left
}

/// Причины, по которым загрузка нездорова; пусто — здорова.
pub fn health() -> Vec<Problem> {
    let mut bad = Vec::new();
    if crate::apps::manifest_error() {
        bad.push(Problem::new("manifest", "the manifest does not parse"));
    }
    if recovery() {
        bad.push(Problem::new("recovery", "recovery mode"));
    }
    if let Some(why) = crate::apps::format_refused() {
        bad.push(Problem::new("data-format", why));
    }
    if let Some(why) = crate::migrate::held() {
        bad.push(Problem::new("migration", why));
    }
    bad.extend(crate::vaultkey::problem());
    for name in crate::apps::blocked() {
        bad.push(Problem::of("job-failed", &name, "its before job fails"));
    }
    for (name, on) in crate::apps::waiting() {
        bad.push(Problem::of(
            "waiting",
            &name,
            format_args!("waiting for {on}"),
        ));
    }
    if let Some(m) = crate::apps::get() {
        // Карантин — решение владельца, а не поломка (`quarantine.rs`).
        let programs = m.programs.iter();
        for p in programs.filter(|p| !crate::quarantine::on(&p.process.name)) {
            if let Some(port) = p.port {
                // При нехватке памяти на время подмены экземпляр один.
                let wanted = if crate::apps::one_instance() { 1 } else { p.instances };
                for k in 0..wanted {
                    if !crate::net::tcp::pool_exists(port + k) {
                        bad.push(Problem::of(
                            "not-listening",
                            &p.process.name,
                            format_args!("port {} is not listening", port + k),
                        ));
                    }
                }
            }
            // Терминатор без сертификата ждёт `tls set` или ACME — это не
            // поломка выпуска.
            if p.tls && crate::tls::any() && !crate::net::tcp::pool_exists(m.tls_port) {
                bad.push(Problem::of(
                    "not-listening",
                    &p.process.name,
                    format_args!("TLS port {} is not listening", m.tls_port),
                ));
            }
        }
    }
    // Подменённый на ходу выпуск: доля ошибок входной точки с переключения.
    if let Some(why) = crate::swap::errors_bad() {
        bad.push(Problem::new("error-rate", why));
    }
    let start = crate::apps::start_problems();
    bad.extend(start.into_iter().map(|t| Problem::new("image", t)));
    // Проба, где проверка готовности не прошла ни разу, — поломка выпуска.
    // Действующий выпуск без базы загрузку не портит (`monitor_health`).
    if crate::release::trial_running() {
        for (name, why) in crate::readiness::never(crate::apps::live()) {
            bad.push(Problem::of("not-ready", &name, why));
        }
    }
    for name in crate::user::crash_looping() {
        bad.push(Problem::of(
            "crash-loop",
            name,
            "in a crash loop (5 crashes in 10 min)",
        ));
    }
    for (name, ago) in crate::user::crashed_lately(QUIET_MS * 1000) {
        bad.push(Problem::of(
            "crashed",
            name,
            format_args!("crashed {} s ago", ago / 1_000_000),
        ));
    }
    bad
}

/// Выпуск сменил порт SSH, и на новом ещё никто не вошёл: его может закрывать
/// файрвол площадки. Подтвердить такую пробу — отрезать владельца от машины.
fn ssh_port_untried() -> Option<Problem> {
    let port = crate::config::ssh_port();
    let known = match STATE.lock().ssh_port {
        0 => wsos_manifest::SSH_PORT,
        p => p,
    };
    (port != known && crate::release::trial_running() && crate::metrics::SSH_LOGINS.get() == 0)
        .then(|| {
            Problem::new(
                "ssh-port",
                alloc::format!("nobody has logged in on the new SSH port {port}"),
            )
        })
}

/// Проба нездорова (`bad`), но отменять её не время — решает владелец.
/// Почему:
/// - `release set --hold`: владелец сам отвечает за эту пробу;
/// - нездоровы только программы, которые падали и до подмены: выпуск может
///   лечить их или другую, а захваченная программа не должна срывать своё
///   исправление (аудит 2026-12-21, П-6);
/// - ошибки 5xx при монопольной миграции: откат стёр бы записи пробы, а
///   набрать ошибки может и клиент извне (аудит 2026-12-17, P2-H1);
/// - программы ждут секретов: доставить их (`secret set`) можно, только пока
///   выпуск, который их объявил, работает.
fn owner_decides(bad: &[Problem]) -> Option<&'static str> {
    if bad.is_empty() || !crate::release::trial_running() {
        return None;
    }
    if crate::release::trial_held() {
        return Some("the release was set with --hold");
    }
    let exclusive = crate::migrate::for_trial().is_some_and(|r| r.exclusive);
    let before = |p: &Problem| {
        p.program
            .as_deref()
            .is_some_and(crate::user::crashed_before_trial)
    };
    if bad.iter().all(before) {
        return Some("it was crashing before the trial too");
    }
    if crate::apps::awaiting_secrets()
        && bad
            .iter()
            .all(|p| matches!(p.code, "waiting" | "not-listening"))
    {
        return Some("secret set gives the programs what they wait for");
    }
    bad.iter()
        .all(|p| before(p) || (exclusive && p.code == "error-rate"))
        .then_some("the migration is exclusive, so a revert would roll /data back")
}

/// Срок сертификата, после которого мониторинг считает машину нездоровой, с.
const CERT_WARN_S: u64 = 7 * 86_400;
/// Заполнение тома, после которого — тоже, процентов.
const VOLUME_WARN_PCT: u64 = 90;

/// Здоровье для внешнего мониторинга (`/.wsos/healthz` входной точки,
/// FAILURES С13, В4): [`health`] и то, что ещё не поломка, но скоро ею
/// станет — сертификат кончается, том почти полон, — и отказ диска тома. Причины — только на
/// консоли (`boot`): ответ входной точки их не раскрывает.
pub fn monitor_health() -> Vec<Problem> {
    let mut bad = health();
    for (name, why) in crate::readiness::down(crate::apps::live()) {
        bad.push(Problem::of(
            "not-ready",
            &name,
            format_args!("no instance is ready ({why})"),
        ));
    }
    let not_after = crate::metrics::TLS_CERT_NOT_AFTER.get();
    if not_after != 0 && not_after < now_s() + CERT_WARN_S {
        let days = CERT_WARN_S / 86_400;
        bad.push(Problem::new(
            "certificate",
            alloc::format!("the TLS certificate expires in less than {days} days"),
        ));
    }
    if let Some(s) = crate::volume::failing_s() {
        bad.push(Problem::new(
            "volume-error",
            alloc::format!(
                "the data volume does not save for {s} s: disk error, or the disk is detached"
            ),
        ));
    }
    if crate::metrics::FILES_ROLLED_BACK.get() != 0 {
        bad.push(Problem::new(
            "files-rolled-back",
            String::from("the newest state of /files was damaged: its last commit is lost"),
        ));
    }
    if crate::metrics::DB_ROLLED_BACK.get() != 0 {
        bad.push(Problem::new(
            "db-rolled-back",
            String::from("the newest state of /db was damaged: its last commit is lost"),
        ));
    }
    let (used, total) = (
        crate::metrics::VOL_USED_BLOCKS.get(),
        crate::metrics::VOL_BLOCKS.get(),
    );
    if total != 0 && used * 100 >= total * VOLUME_WARN_PCT {
        let pct = used * 100 / total;
        bad.push(Problem::new(
            "volume-full",
            alloc::format!("the data volume is {pct}% full"),
        ));
    }
    bad
}

/// Номер последнего запуска [`confirm_later`]: прежние задачи (таймер
/// загрузки после подмены выпуска на ходу, `swap.rs`) завершаются, ничего
/// не меняя, — иначе старый таймер подтвердил бы новый выпуск раньше срока
/// или отменил бы чужой (обзор ядра 8 декабря 2026, находка 5).
static CONFIRM_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Нарушения на пробе выпуска: вызовы вне профиля (`ENOSYS` вместо
/// завершения) и исходящие вне `outbound`. Пока они есть, проба сама не
/// подтверждается ([`confirm_later`]).
/// По программам: (имя, вызовы, исходящие).
static TRIAL: IrqMutex<Vec<(String, u64, u64)>> = IrqMutex::new("trial denials", Vec::new());
/// Доля ошибок превысила порог на пробе, которую ошибки не отменяют
/// ([`owner_decides`]): сама она уже не подтвердится.
static TRIAL_ERRORS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Что нарушила программа на пробе выпуска.
pub enum TrialDenial {
    Syscall,
    Outbound,
}

/// Отказ программе `name`: на пробе выпуска — в счёт нарушений пробы. Отказы,
/// какие у неё были и до подмены, сюда не приходят (`user::denials`).
pub fn trial_denial(name: &str, kind: TrialDenial) {
    if !crate::release::trial_running() {
        return;
    }
    let mut all = TRIAL.lock();
    let i = match all.iter().position(|(n, ..)| n == name) {
        Some(i) => i,
        None => {
            all.push((String::from(name), 0, 0));
            all.len() - 1
        }
    };
    match kind {
        TrialDenial::Syscall => all[i].1 += 1,
        TrialDenial::Outbound => all[i].2 += 1,
    }
}

/// Новая проба (подмена выпуска на ходу): счёт нарушений с нуля. Проба
/// загрузки начинает с нуля сама.
pub fn trial_reset() {
    crate::user::denials::trial_begins();
    crate::user::trial_begins();
    TRIAL.lock().clear();
    TRIAL_ERRORS.store(false, Ordering::Relaxed);
}

/// Нарушения идущей пробы: текст для лога. `None` — их нет.
fn trial_violations() -> Option<String> {
    let mut out = String::new();
    if TRIAL_ERRORS.load(Ordering::Relaxed) {
        out.push_str(
            "the error rate passed the limit during the trial; ",
        );
    }
    for (name, s, o) in TRIAL.lock().iter() {
        let _ = write!(
            out,
            "{name}: {s} system calls outside the profile and {o} outbound connections outside the manifest during the trial; "
        );
    }
    // Была готова и перестала: может быть и база, и выпуск — решать рано.
    for (name, why) in crate::readiness::down(crate::apps::live()) {
        let _ = write!(out, "{name}: no instance is ready ({why}); ");
    }
    out.truncate(out.trim_end_matches("; ").len());
    (!out.is_empty()).then_some(out)
}

/// Подтверждение через [`HEALTHY_MS`] здоровья — загрузки или выпуска,
/// подменённого на ходу. Новый вызов заменяет прежний: срок отсчитывается
/// заново.
///
/// Прежний срок отменяет уже сам вызов, а не первый шаг задачи: до него
/// прежняя задача успела бы осудить новый выпуск.
pub fn confirm_later() -> impl Future<Output = ()> {
    confirm(CONFIRM_EPOCH.fetch_add(1, Ordering::AcqRel) + 1)
}

async fn confirm(epoch: u64) {
    let current = || CONFIRM_EPOCH.load(Ordering::Acquire) == epoch;
    // Проба подменённого выпуска: доля ошибок смотрится всё время пробы —
    // при всплеске 5xx назад к прежнему поколению сразу, не через 5 минут.
    let mut until = crate::time::uptime_us() + HEALTHY_MS * 1000;
    // Пока идёт задание `before`, программа не слушает, и судить о выпуске
    // рано: срок — с конца последнего, иначе долгую миграцию обрывала бы
    // отмена пробы. Повторы упавшего задания продлевают его не дальше суммы
    // `timeout_s`.
    let last = until + crate::apps::jobs_most_ms() * 1000;
    while crate::time::uptime_us() < until {
        crate::timer::sleep_ms(ERRORS_POLL_MS.min(HEALTHY_MS)).await;
        if !current() {
            return;
        }
        if !crate::apps::running_jobs().is_empty() {
            until = last.min(crate::time::uptime_us() + HEALTHY_MS * 1000);
        }
        // Во время `release set` и `release live` судить нечего: проба вот-вот
        // станет чужой, а у нового выпуска свой срок.
        if let Some(why) = crate::swap::errors_checked().await
            && crate::release::trial_running()
            && crate::release::begin().is_ok()
        {
            // Только удержание, дальше — как с нарушениями пробы (ниже).
            let exclusive = crate::migrate::for_trial().is_some_and(|r| r.exclusive);
            if exclusive || crate::release::trial_held() {
                if !TRIAL_ERRORS.swap(true, Ordering::Relaxed) {
                    let (note, data) = if exclusive {
                        (
                            "the migration is exclusive, so a revert would roll /data back",
                            " or release rollback --data",
                        )
                    } else {
                        ("the release was set with --hold", "")
                    };
                    log!(
                        "boot",
                        "WARNING: trial release held, not reverted: {why}; {note}; see the log, then release confirm, release cancel{data}"
                    );
                    crate::audit::record("release", &alloc::format!("trial held: {why}"));
                    crate::metrics::BOOT_TRIAL_HELD.set(1);
                }
                continue;
            }
            match crate::swap::revert_if(&why, current).await {
                Ok(_) => return,
                // Пока ждали очереди, выпуск сменили: у нового свой срок.
                Err(_) if !current() => return,
                // Пока ждали очереди, пробу подтвердили или отменили.
                Err(_) if !crate::release::trial_running() => continue,
                Err(e) => {
                    // Не вернулись: проба с ошибками не должна дожить до
                    // подтверждения — отмена и перезагрузка в прежний выпуск.
                    log!(
                        "boot",
                        "WARNING: no revert without a reboot ({e}): trial cancelled, rebooting into the release in effect"
                    );
                    crate::audit::record(
                        "release",
                        &alloc::format!("trial unhealthy, cancelled: {why}"),
                    );
                    crate::migrate::undo_trial("the trial release is cancelled").await;
                    crate::release::cancel_for_reboot().await;
                    crate::notify::drain().await;
                    reboot_clean().await;
                }
            }
        }
    }
    let mut warned = false;
    let mut held = false;
    // Не подтверждать и не отменять: решает владелец. Ушла проба (`release
    // confirm`, `cancel`) — ждать нечего.
    let hold = |held: &mut bool, why: &str| {
        if !core::mem::replace(held, true) {
            log!(
                "boot",
                "WARNING: trial release not confirmed automatically: {why}; see the log, then release confirm or release cancel"
            );
            crate::audit::record("release", &alloc::format!("trial held: {why}"));
            crate::metrics::BOOT_TRIAL_HELD.set(1);
        }
    };
    loop {
        if !current() {
            return;
        }
        let mut bad = health();
        bad.extend(ssh_port_untried());
        if let Some(note) = owner_decides(&bad) {
            crate::metrics::BOOT_UNHEALTHY.set(1);
            hold(
                &mut held,
                &alloc::format!("{} ({note})", crate::status::join(&bad)),
            );
            crate::timer::sleep_ms(RECHECK_MS).await;
            continue;
        }
        if bad.is_empty() {
            crate::metrics::BOOT_UNHEALTHY.set(0);
            // Подтверждение стирает путь назад, а том не принял бы ни данных
            // нового выпуска, ни границ версий: проба ждёт диска.
            if crate::release::trial_running() {
                let lost = unsaved().await;
                if !lost.is_empty() {
                    hold(&mut held, &alloc::format!("not saved: {}", lost.join(", ")));
                    crate::timer::sleep_ms(RECHECK_MS).await;
                    continue;
                }
                if !current() {
                    return;
                }
            }
            // Идёт `release set` или `release live`: его проба не наша.
            // Иначе таймер загрузки, дождавшись замка выпуска, подтвердил бы
            // выпуск, только что записанный подменой, без её пробы (поколение
            // стартовало дольше срока, `tools/test-swap.sh`). Подмена
            // запустит свой таймер, и этот завершится (`current`).
            if crate::release::begin().is_err() {
                crate::timer::sleep_ms(ERRORS_POLL_MS).await;
                continue;
            }
            if crate::release::trial_running()
                && let Some(why) = trial_violations()
            {
                hold(&mut held, &why);
                crate::timer::sleep_ms(RECHECK_MS).await;
                continue;
            }
            crate::metrics::BOOT_TRIAL_HELD.set(0);
            if held && !crate::release::trial_running() {
                return;
            }
            let c = confirm_now().await;
            if let Err(why) = &c.release {
                // Проба осталась пробой: без повтора она откатилась бы сама.
                hold(&mut held, why);
                crate::metrics::BOOT_TRIAL_HELD.set(1);
            } else if c.saved.is_ok() {
                return;
            }
            // Счётчик загрузок не записан: следующая сочла бы эту
            // неподтверждённой.
            crate::timer::sleep_ms(RECHECK_MS).await;
            continue;
        }
        if crate::release::trial_running() && crate::release::begin().is_err() {
            crate::timer::sleep_ms(ERRORS_POLL_MS).await;
            continue;
        }
        crate::metrics::BOOT_UNHEALTHY.set(1);
        let why = crate::status::join(&bad);
        if crate::release::trial_running() && crate::swap::can_revert() {
            // Подменённый на ходу выпуск: назад к прежнему поколению без
            // перезагрузки; не вышло — как у пробной загрузки, ниже.
            let why = alloc::format!(
                "trial release unhealthy after {} s: {why}",
                HEALTHY_MS / 1000
            );
            match crate::swap::revert_if(&why, current).await
            {
                Ok(_) => {
                    crate::metrics::BOOT_UNHEALTHY.set(0);
                    return;
                }
                Err(_) if !current() => return,
                Err(e) => log!("boot", "WARNING: no revert without a reboot: {e}"),
            }
        }
        if crate::release::trial_running() {
            log!(
                "boot",
                "WARNING: trial release unhealthy after {} s ({why}): cancelled, rebooting into the release in effect",
                HEALTHY_MS / 1000
            );
            crate::audit::record(
                "release",
                &alloc::format!("trial unhealthy, cancelled: {why}"),
            );
            crate::migrate::undo_trial("the trial release is cancelled").await;
            crate::release::cancel_for_reboot().await;
            crate::notify::drain().await;
            reboot_clean().await;
        }
        if !warned {
            log!(
                "boot",
                "WARNING: boot not confirmed: {why}; checking again every {} s",
                RECHECK_MS / 1000
            );
            crate::audit::record("boot", &alloc::format!("unhealthy: {why}"));
            warned = true;
        }
        crate::timer::sleep_ms(RECHECK_MS).await;
    }
}

/// Штатная перезагрузка: мягкая остановка программ, отметка `clean` на
/// томе (не аварийная загрузка), фиксация тома, сброс.
pub async fn reboot_clean() -> ! {
    stop_clean().await;
    crate::arch::reset()
}

/// Штатное выключение по кнопке питания ACPI (`acpi::spawn_power_button`):
/// та же остановка, что у перезагрузки, затем S5. Без `\_S5` или если
/// машина не выключилась — остановка процессора: провайдер выключит её сам,
/// данные уже на диске.
pub async fn power_off_clean() -> ! {
    stop_clean().await;
    crate::net::release_address();
    log!("boot", "clean stop done: powering off");
    crate::serial::flush();
    crate::acpi::power_off();
    // Нет `\_S5` в таблицах прошивки. Без этого сторож через 45 с счёл бы
    // остановку зависанием: отчёт о сбое, сброс, отмена пробного выпуска.
    crate::watchdog::disarm();
    log!("boot", "WARNING: ACPI power off failed: halting");
    crate::serial::flush();
    crate::arch::halt_forever()
}

/// Остановка машины решена: команды консоли больше не принимаются.
static LEAVING: AtomicBool = AtomicBool::new(false);

/// Перезагрузка или выключение начнётся сейчас. Программы останавливаются до
/// `stop_timeout_s`, и всё это время консоль ещё отвечает: команда, начатая
/// тут, пропала бы без ответа, а `release` показала бы прежний выпуск тому,
/// кто ждёт новой загрузки.
pub fn leave() {
    LEAVING.store(true, Ordering::Release);
}

pub fn leaving() -> bool {
    LEAVING.load(Ordering::Acquire)
}

/// Мягкая остановка программ, отметка `clean` на томе, фиксация тома.
async fn stop_clean() {
    leave();
    // Программы — мягко: начатые запросы, SIGTERM, `stop_timeout_s`
    // (FAILURES П14); их последние записи попадают в фиксацию тома ниже.
    // Кто не вышел, сказано в логе: перезагрузка его не ждёт.
    let _ = crate::apps::stop_all().await;
    // Сверенное время — в RTC (до секунды ожидания): следующая загрузка
    // начнётся с него, даже без сети.
    crate::clock::save_rtc().await;
    // Сначала данные программ: об отказе остаётся запись в журнале на томе.
    // `clean` — «остановка намеренная», а не «всё сохранено».
    let _ = save_data().await;
    if crate::volume::mounted() {
        STATE.lock().clean = true;
        // Замолчавший диск остановку не держит: иначе машина осталась бы без
        // программ и без перезагрузки, пока её не выключат снаружи.
        let last = crate::executor::detached(save_last());
        if in_time(LAST_WAIT_MS, last).await.is_none() {
            log!("boot", "WARNING: the disk of /data does not answer: stopping without the end of the log");
        }
    }
    crate::serial::flush();
}

/// Отметка `clean` и журналы: последние записи перед остановкой.
async fn save_last() {
    if let Err(e) = save().await {
        log!("boot", "clean reboot mark not saved (error {e})");
    }
    crate::scans::save().await;
    crate::logfile::flush().await;
    crate::accesslog::flush().await;
    if let Err(e) = crate::volume::sync().await {
        log!("boot", "WARNING: the end of the log is not saved on the volume (error {e})");
    }
}

/// Сколько ждать [`save_last`], мс.
const LAST_WAIT_MS: u64 = 30_000;
/// Сколько ждать ответа хранилищ в [`unsaved`], мс: диск может молчать.
const SAVE_WAIT_MS: u64 = 10_000;
/// Попыток записать данные перед остановкой и пауза между ними.
const SAVE_TRIES: u32 = 3;
const SAVE_PAUSE_MS: u64 = 1_000;

/// Фиксирует все подключённые хранилища; строки — о тех, что не приняли
/// данных. Пусто — всё, что изменено до вызова, на дисках.
pub async fn unsaved() -> Vec<String> {
    use crate::{dbstore, filestore, volume};
    let mut lost = Vec::new();
    let mut check = |name: &str, r: Option<Result<(), i64>>| match r {
        Some(Ok(())) => {}
        Some(Err(e)) => lost.push(alloc::format!("{name} (error {e})")),
        None => lost.push(alloc::format!("{name} (the disk does not answer)")),
    };
    if volume::mounted() {
        check("/data", in_time(SAVE_WAIT_MS, volume::sync()).await);
    }
    if dbstore::mounted() {
        check("/db", in_time(SAVE_WAIT_MS, dbstore::commit(dbstore::Scope::All)).await);
    }
    if filestore::mounted() {
        check("/files", in_time(SAVE_WAIT_MS, filestore::commit()).await);
    }
    lost
}

/// Файлы `/files`, часть которых диск мог потерять раньше, хотя сейчас он
/// отвечает: общая фиксация о них молчит. Новой записью это не исправить, и
/// пробу выпуска такая потеря не держит.
pub fn doubtful() -> Option<String> {
    let n = crate::filestore::doubtful();
    (n > 0).then(|| alloc::format!("/files ({n} files written during a disk error)"))
}

async fn in_time<T>(ms: u64, work: impl Future<Output = T>) -> Option<T> {
    use embassy_futures::select::{Either, select};
    match select(work, crate::timer::sleep_ms(ms)).await {
        Either::First(r) => Some(r),
        Either::Second(()) => None,
    }
}

/// Данные программ — на диски перед остановкой машины; `false` — часть не
/// записана, и это в журнале.
async fn save_data() -> bool {
    let mut lost = unsaved().await;
    for _ in 1..SAVE_TRIES {
        if lost.is_empty() {
            break;
        }
        crate::timer::sleep_ms(SAVE_PAUSE_MS).await;
        lost = unsaved().await;
    }
    lost.extend(doubtful());
    if lost.is_empty() {
        return true;
    }
    let lost = lost.join(", ");
    log!("boot", "WARNING: the last writes are lost, not saved: {lost}");
    crate::audit::record("boot", &alloc::format!("stopped with unsaved data: {lost}"));
    false
}

/// Что вышло из подтверждения загрузки.
pub struct Confirmed {
    /// О пробном выпуске; `None` — подтверждать было нечего, ошибка — он
    /// остался пробным.
    pub release: Result<Option<String>, String>,
    /// Записан ли на том сброшенный счётчик загрузок.
    pub saved: Result<(), i64>,
}

/// Загрузка подтверждена (здорова через [`HEALTHY_MS`] или владелец
/// подтвердил выпуск с консоли, `release confirm`): счётчик 0, пробный
/// выпуск — действующий.
pub async fn confirm_now() -> Confirmed {
    let released = crate::release::confirm().await;
    crate::metrics::BOOT_TRIAL_HELD.set(0);
    // Проба подтверждена (не «слот держит другой контейнер»): прежнее
    // поколение подмены больше не нужно.
    if matches!(released, Ok(Some(_))) && !crate::release::trial_running() {
        crate::swap::confirmed();
    }
    if let Ok(Some(t)) | Err(t) = &released {
        log!("release", "{t}");
    }
    if !crate::volume::mounted() {
        return Confirmed {
            release: released,
            saved: Ok(()),
        };
    }
    // Работает не действующий выпуск (заголовок не записался или проба
    // отменена и ждёт перезагрузки): границы не поднимаются, иначе
    // действующий после перезагрузки не запустился бы.
    let settled = crate::release::running_in_effect();
    if settled {
        crate::migrate::confirmed().await;
        if let Some(m) = crate::apps::get() {
            crate::apps::record_format(m, true).await;
        }
    } else {
        log!(
            "boot",
            "the running release is not the one in effect: its versions and SSH port are not recorded"
        );
    }
    let attempts = {
        let mut st = STATE.lock();
        let attempts = core::mem::replace(&mut st.attempts, 0);
        // Проба не стала действующей: её порт ещё не прежний.
        if settled {
            st.ssh_port = crate::config::ssh_port();
        }
        attempts
    };
    let saved = save().await;
    match saved {
        Ok(()) => {
            crate::metrics::BOOT_ATTEMPTS.set(0);
            log!("boot", "boot confirmed");
            // Раньше нельзя: прежнее ядро, к которому вернула бы отмена пробы,
            // номера не знает.
            if settled {
                crate::executor::spawn(crate::volume::number(false));
            }
        }
        Err(e) => {
            // На диске прежний счётчик: `boot` показывает его.
            STATE.lock().attempts = attempts;
            log!("boot", "boot confirmation not saved (error {e})");
        }
    }
    Confirmed {
        release: released,
        saved,
    }
}

/// Команда консоли `boot confirm`: подтвердить загрузку сейчас, не дожидаясь
/// проверки здоровья. Аварийные загрузки за час остаются — их сбрасывает
/// только `boot clear`.
pub async fn confirm_console() -> Result<String, Refusal> {
    if recovery() {
        return Err(Code::Recovery.with(
            "recovery mode: boot clear starts the programs",
        ));
    }
    crate::audit::record("boot", "confirmed from the console");
    let done = confirm_now().await;
    let mut t = String::new();
    if let Ok(Some(r)) | Err(r) = &done.release {
        let _ = writeln!(t, "{r}");
    }
    if let Err(e) = done.saved {
        return Err(Code::Failed.with(alloc::format!(
            "{t}boot NOT confirmed: the volume did not save it (error {e}); it is tried again every {} s",
            RECHECK_MS / 1000
        )));
    }
    t.push_str(if crate::volume::mounted() {
        "boot confirmed\n"
    } else {
        "boot confirmed (no data volume: nothing to save)\n"
    });
    if done.release.is_err() {
        return Err(Code::Failed.with(t));
    }
    Ok(t)
}

/// Режим восстановления (программы не запущены).
pub fn recovery() -> bool {
    RECOVERY.load(Ordering::Acquire)
}

/// Чего нет без тома, кроме `/data`.
const ON_VOLUME: &str = "quarantine, rules and login keys changed from the console are on the volume and do not apply";

/// Команда консоли `boot`.
pub fn text() -> String {
    let st = STATE.lock().clone();
    let mut t = String::new();
    let _ = writeln!(t, "image {}", st.image);
    if recovery() && REASON.load(Ordering::Acquire) == REASON_NO_VOLUME {
        let _ = writeln!(
            t,
            "RECOVERY MODE: volume = true, but no data volume is mounted; boot clear --no-volume starts programs with /data in memory; {ON_VOLUME}"
        );
        return t;
    }
    if !crate::volume::mounted() {
        t.push_str("no data volume: boot attempts are not counted\n");
    } else {
        let _ = writeln!(
            t,
            "unconfirmed boots: {} (recovery after {MAX_ATTEMPTS}; confirmed when healthy after {} s)",
            st.attempts,
            HEALTHY_MS / 1000
        );
        let _ = writeln!(
            t,
            "crashed boots in the last hour: {} (recovery at {MAX_CRASHES_HOUR})",
            st.crashes.len()
        );
    }
    if crate::volume::unsaved(FILE) || recovery() && REASON.load(Ordering::Acquire) == REASON_NOT_COUNTED {
        t.push_str("WARNING: these counters are not saved on the data volume: the next boot will not know about this one\n");
    }
    let bad = monitor_health();
    if bad.is_empty() {
        t.push_str("health: ok\n");
    } else {
        let _ = writeln!(t, "health: {}", crate::status::join(&bad));
    }
    if recovery() {
        t.push_str("RECOVERY MODE: programs are not started; boot clear starts them\n");
    }
    let _ = writeln!(t, "{}", crate::memory::secure_boot_text());
    t.push_str(&crate::tpm::text());
    t.push_str(&crate::user::speculation::text());
    t.push_str(&crate::crash::text(20));
    t
}

/// Команда консоли `boot clear [--no-volume|--lost]`: счётчики 0; в режиме
/// восстановления — запустить программы. Отчёт о сбое ядра гасит только
/// администратор (`admin`): ключ, который лишь перезапускает, стёр бы
/// единственный след.
pub async fn clear(no_volume: bool, lost: bool, admin: bool) -> Result<String, Refusal> {
    if lost {
        let Some(why) = crate::volume::lost_refusal() else {
            return Err(Code::Failed.with("no system files of the volume are lost"));
        };
        crate::audit::record("boot", &alloc::format!("clear --lost: {why}"));
        if let Err(e) = crate::volume::accept_lost().await {
            return Err(Code::Failed.with(alloc::format!("the volume is not written (error {e}): nothing changed")));
        }
        return Ok(String::from(
            "the loss is accepted: programs start; set quarantine, rules and revocations again\n",
        ));
    }
    if recovery() && REASON.load(Ordering::Acquire) == REASON_NO_VOLUME && !no_volume {
        return Err(Code::Failed.with(alloc::format!(
            "no data volume: programs would write /data in memory and lose it on reboot; {ON_VOLUME}; boot clear --no-volume starts them anyway"
        )));
    }
    let (attempts, crashes) = {
        let mut st = STATE.lock();
        let crashes = st.crashes.len();
        st.crashes.clear();
        (core::mem::take(&mut st.attempts), crashes)
    };
    crate::metrics::BOOT_ATTEMPTS.set(0);
    crate::metrics::BOOT_CRASHES_HOUR.set(0);
    let report = if admin {
        if let Err(e) = crate::crash::clear().await {
            log!("boot", "{e}");
        }
        ""
    } else if crate::crash::reported() {
        "the report of the kernel failure stays: only an admin key hides it\n"
    } else {
        ""
    };
    let mut is_saved = true;
    let saved = if crate::volume::mounted() {
        match save().await {
            Ok(()) => "saved on the data volume",
            Err(_) => {
                is_saved = false;
                "not saved on the volume: the old count returns after a reboot"
            }
        }
    } else {
        "no data volume"
    };
    let done = |text: String| if is_saved { Ok(text) } else { Err(Code::Failed.with(text)) };
    crate::audit::record(
        "boot",
        &alloc::format!(
            "clear{}: attempts {attempts}, crashed boots {crashes}",
            if no_volume { " --no-volume" } else { "" }
        ),
    );
    if leave_recovery() {
        log!(
            "boot",
            "recovery mode left from the console: starting programs"
        );
        crate::apps::start_programs();
        crate::executor::spawn(confirm_later());
        let missing = if no_volume && !crate::volume::mounted() {
            alloc::format!("; {ON_VOLUME}")
        } else {
            String::new()
        };
        return done(alloc::format!(
            "boot attempts cleared ({saved}); programs started{missing}\n{report}"
        ));
    }
    done(alloc::format!("boot attempts cleared ({saved})\n{report}"))
}
