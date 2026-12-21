//! Задания по расписанию (`schedule` у `[job.X]`, этап 16): разбор —
//! `wsos_manifest::schedule`, запуск — [`crate::apps::run_job`].
//!
//! - Время — UTC. Запуски, пропущенные из-за простоя машины или скачка
//!   часов вперёд, не догоняются.
//! - Запуски одного задания не накладываются: не закончилось к следующему
//!   сроку или его запустили с консоли — срок пропускается
//!   (`job_skipped`, предупреждение в логе).
//! - Неуспех — до `retries` повторов через 10 с с удвоением паузы; не
//!   помогло — предупреждение (его шлёт `notify`), `job_failures` и журнал.
//! - Пока том возвращается к снимку или идёт монопольная миграция
//!   ([`crate::apps::jobs_held`]), срок ждёт её конца; при остановке машины
//!   ничего не запускается. В режиме восстановления программы не запущены —
//!   расписания тоже.

use crate::apps;
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use wsos_manifest::{Job, Manifest};

/// Как часто сверяться с часами, с: их могли перевести.
const CLOCK_POLL_S: i64 = 20;
/// Проспали срок больше чем на столько — часы перевели вперёд, с.
const LATE_S: i64 = 60;
/// Часы ушли назад не больше чем на столько — срок, который уже был, второй
/// раз не наступает, с. Больше — прежнее время было ошибкой.
const BACK_S: i64 = 3 * 3600;
/// Пауза перед первым повтором, мс; дальше удваивается.
const RETRY_MS: u64 = 10_000;
const HOLD_POLL_MS: u64 = 1_000;

/// Последний запуск задания.
struct Last {
    name: &'static str,
    at: i64,
    code: i32,
    attempts: u32,
}

static LAST: IrqMutex<Vec<Last>> = IrqMutex::new("job results", Vec::new());

fn now() -> i64 {
    (crate::clock::now_unix_us() / 1_000_000) as i64
}

fn time(unix: i64) -> String {
    let mut text = crate::clock::format(unix.max(0) as u64 * 1_000_000);
    // Без миллисекунд.
    text.truncate(text.len().saturating_sub(4));
    text
}

/// Чьи расписания действуют: номер последнего [`spawn`].
static EPOCH: AtomicU32 = AtomicU32::new(0);

/// Запускает расписания манифеста (с программами и при смене манифеста на
/// ходу). Прежние больше не наступают; идущее задание дорабатывает.
pub fn spawn(m: &'static Manifest) {
    let epoch = EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    for job in m.jobs.iter().filter(|j| j.schedule.is_some()) {
        crate::executor::spawn(keep(job, epoch));
    }
}

fn replaced(epoch: u32) -> bool {
    EPOCH.load(Ordering::Acquire) != epoch
}

/// Ближайший срок после `now`; `done` — последний уже наступивший.
fn next(job: &Job, now: i64, done: i64) -> Option<i64> {
    let from = if done > now && done - now <= BACK_S {
        done
    } else {
        now
    };
    job.schedule.as_ref()?.next_after(from)
}

async fn keep(job: &'static Job, epoch: u32) {
    let name: &'static str = &job.process.name;
    let mut done = i64::MIN;
    loop {
        let mut seen = now();
        let Some(mut due) = next(job, seen, done) else {
            return;
        };
        loop {
            if replaced(epoch) {
                return;
            }
            let t = now();
            if t < seen {
                // Часы перевели назад.
                match next(job, t, done) {
                    Some(n) => due = n,
                    None => return,
                }
            }
            seen = t;
            if t >= due {
                break;
            }
            let ms = (due - t).min(CLOCK_POLL_S) as u64 * 1000;
            crate::timer::sleep_ms(ms).await;
        }
        done = due;
        if seen - due > LATE_S {
            log!(
                "jobs",
                "job {name}: the clock jumped over {} UTC: not run",
                time(due)
            );
            continue;
        }
        while apps::jobs_held() {
            crate::timer::sleep_ms(HOLD_POLL_MS).await;
        }
        run(job, name, epoch).await;
        // Сроки, прошедшие за время работы.
        if let Some(missed) = next(job, done, done).filter(|&n| n <= now()) {
            crate::metrics::JOB_SKIPPED.inc();
            log!(
                "jobs",
                "WARNING: job {name}: still busy at its next time {} UTC: skipped",
                time(missed)
            );
        }
        done = done.max(now());
    }
}

/// Один срок: запуск и повторы.
async fn run(job: &'static Job, name: &'static str, epoch: u32) {
    let at = now();
    let mut delay = RETRY_MS;
    for attempt in 1..=job.retries + 1 {
        while apps::jobs_held() {
            crate::timer::sleep_ms(HOLD_POLL_MS).await;
        }
        if replaced(epoch) {
            return;
        }
        let code = match apps::run_job(job, apps::live()).await {
            apps::JOB_BUSY => {
                crate::metrics::JOB_SKIPPED.inc();
                log!("jobs", "WARNING: job {name}: already running: skipped");
                return;
            }
            apps::JOB_QUARANTINED => {
                crate::metrics::JOB_SKIPPED.inc();
                log!("jobs", "job {name}: in quarantine: skipped");
                return;
            }
            code => code,
        };
        crate::metrics::JOB_RUNS.inc();
        {
            let mut last = LAST.lock();
            last.retain(|l| l.name != name);
            last.push(Last {
                name,
                at,
                code,
                attempts: attempt,
            });
        }
        if code == 0 {
            return;
        }
        crate::metrics::JOB_FAILURES.inc();
        if attempt <= job.retries {
            log!(
                "jobs",
                "job {name}: failed with code {code}, retry {attempt} of {} in {} s",
                job.retries,
                delay / 1000
            );
            crate::timer::sleep_ms(delay).await;
            delay *= 2;
        } else {
            log!(
                "jobs",
                "WARNING: job {name}: failed with code {code} ({attempt} attempts)"
            );
            crate::audit::record("job-failed", &alloc::format!("{name} code {code}"));
        }
    }
}

/// Расписание, следующий срок и последний запуск — для команды `jobs`.
pub fn text(job: &Job) -> Option<String> {
    let s = job.schedule.as_ref()?;
    let mut text = alloc::format!("schedule \"{s}\" UTC");
    if let Some(n) = s.next_after(now()) {
        text.push_str(&alloc::format!(", next {}", time(n)));
    }
    match LAST.lock().iter().find(|l| l.name == job.process.name) {
        Some(l) => text.push_str(&alloc::format!(
            ", last {}: code {} (attempt {})",
            time(l.at),
            l.code,
            l.attempts
        )),
        None => text.push_str(", not run since boot"),
    }
    Some(text)
}
