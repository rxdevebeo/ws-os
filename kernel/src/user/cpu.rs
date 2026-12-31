//! Бюджет процессора на программу (аудит F8, как `cpu.max` cgroup v2 и
//! пропускная способность CFS в Linux).
//!
//! Один счёт на программу манифеста — по её имени: все экземпляры, потоки
//! и поколения выпуска тратят его вместе, а перезапуск и новый PID его не
//! пополняют. Раз в [`PERIOD_US`] на счёт прибавляется квота, но не выше
//! одной квоты: копить впрок нельзя, а перерасход (поток узнаёт об
//! исчерпании на ближайшем тике) переходит долгом на следующие периоды.
//! Долг не прощается: иначе программа, выбирающая долгие вызовы, тратила бы
//! больше квоты. В QEMU без KVM ядро бывает без тика сотни миллисекунд —
//! там после такой записи программа ждёт несколько периодов
//! (`largest charge` в `ps`).
//!
//! Исчерпавшая бюджет программа не убивается: её потоки не получают новый
//! заход в программу до пополнения ([`CpuBudget::refilled`]), поток на
//! другом ядре возвращается на ближайшем тике таймера. Ядро ОС на CPU 0
//! (входная точка, сеть, консоль) и системные программы (терминатор TLS,
//! клиент ACME, управляющий процесс) живут в запасе [`RESERVE_PERCENT`]: по
//! умолчанию программе — все ядра без него. Пока CPU 0 простаивает, запас
//! не пропадает: исчерпавшей квоту по умолчанию программе исполнитель даёт
//! время взаймы без возврата ([`lend`]). Заданный `cpu_percent` — предел
//! жёсткий.
//!
//! Время, когда ядро процессора не работало (остановка ВМ), на счёт не
//! идёт: по счётчику KVM ([`crate::steal`]), без него — см.
//! [`USER_SPAN_MAX_US`].
//!
//! На счёт идёт время в программе и в ядре по её просьбе: системные вызовы
//! и страницы по обращению на CPU 0 (`run_thread`), а на других ядрах — всё
//! время задания, кроме ожидания на месте (`futex`, `epoll`): программа и
//! её «быстрые» вызовы (`smp::run_job`). Чтение с диска ведёт отдельная задача
//! ядра, и её время платит программа, которой понадобились данные
//! ([`billed`]). Другие ядра только вычитают из
//! атомарного счёта: ни блокировок, ни памяти.

use super::poll::Waiters;
use super::pressure::{self, Pressure};
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use core::task::Poll;

/// Период пополнения, мкс (как `cfs_period_us` по умолчанию).
pub const PERIOD_US: u64 = 100_000;
/// Запас для ядра ОС и системных программ, % одного ядра: по умолчанию
/// программа получает все ядра без него.
pub const RESERVE_PERCENT: u32 = 20;
/// Сколько программа получает за раз сверх квоты по умолчанию, пока CPU 0
/// простаивает, мкс: дольше ядро своей очереди не ждёт и так ([`TURN_US`]).
/// `WSOS_CPU_LEND=0` при сборке — ничего (замеры).
const LEND_US: i64 = match option_env!("WSOS_CPU_LEND") {
    Some(s) => crate::smp::parse_u64(s) as i64,
    None => TURN_US as i64,
};
/// Непрерывный заход в программу длиннее этого, мкс, — время сверх него не
/// идёт на счёт. В кольце 3 прерывания разрешены, тик таймера приходит
/// каждую миллисекунду и выводит программу в ядро; сама она запретить их
/// не может (IOPL 0, RFLAGS из кадра сигнала чистятся). Заход дольше
/// нескольких тиков значит, что ядро процессора в это время не работало:
/// гипервизор отдал процессор другой ВМ (steal time, как исключает Linux с
/// паравиртуальными часами). Без этого такая остановка записывалась бы
/// программе как процессор и долгом держала бы её десятки секунд.
///
/// QEMU без KVM (TCG) задерживает прерывания таймера, пока ядро крутит
/// плотный цикл программы, — до секунд. Там это время программа на самом
/// деле считала, и счёт выходит меньше настоящего (`user_cpu_stolen_us`);
/// на железе и под KVM тики приходят вовремя.
pub const USER_SPAN_MAX_US: u64 = 10_000;

/// Часть непрерывного захода в программу длиной `span_us`, которая не идёт
/// на счёт. `steal_at_entry` — [`crate::steal::now_us`] перед заходом: с
/// учётом KVM это время, отнятое гипервизором за заход, без него — сверх
/// [`USER_SPAN_MAX_US`]. Вызывается на том же ядре, что и заход.
pub fn stolen(span_us: u64, steal_at_entry: Option<u64>) -> u64 {
    let stolen = match (steal_at_entry, crate::steal::now_us()) {
        (Some(before), Some(after)) => after.saturating_sub(before).min(span_us),
        _ => span_us.saturating_sub(USER_SPAN_MAX_US),
    };
    if stolen > 0 {
        crate::metrics::USER_CPU_STOLEN_US.add(stolen);
    }
    stolen
}

/// Время потоков одной программы на CPU 0 за круг исполнителя, мкс: дальше —
/// очередь других. Иначе сотня потоков одной программы держала бы соседа с
/// одним сотню заходов (аудит 21 декабря 2026, Я-2).
const TURN_US: u64 = 2_000;

pub struct CpuBudget {
    name: String,
    /// Номер, который больше ни у какого счёта не повторится: по нему ядро
    /// процессора узнаёт смену программы (`speculation::run`). Ни адрес счёта,
    /// ни [`Self::number`] не годятся: их получает и следующий счёт, и тогда
    /// предсказатель переходов не сбросился бы.
    pub id: u64,
    /// Счёт программы или задания манифеста: уходит вместе с именем.
    listed: bool,
    /// Номер счёта: программа в очереди ядер (`runq`). Освобождается со
    /// счётом, иначе после многих выпусков у двух программ был бы один.
    pub number: u8,
    /// Круг исполнителя и время в нём, мкс ([`Self::turn_over`]).
    turn: AtomicU64,
    turn_us: AtomicU64,
    /// Сколько CPU 0 получили считающие потоки программы ([`Self::batch_us`]).
    batch_us: AtomicU64,
    /// Квота на период, мкс; 0 — без предела.
    quota_us: AtomicU64,
    /// Квота по умолчанию: сверх неё — простой ([`lend`]).
    soft: AtomicBool,
    /// Потоков, ждущих пополнения.
    waiting: AtomicU32,
    /// Остаток на этот период, мкс (меньше нуля — долг).
    left_us: AtomicI64,
    /// Всего на счёте, мкс (для консоли).
    used_us: AtomicU64,
    /// Сколько потоки ждали пополнения, мкс, и сколько раз.
    throttled_us: AtomicU64,
    throttles: AtomicU64,
    /// Был исчерпан к последнему пополнению (для счёта периодов).
    exhausted: AtomicBool,
    periods_throttled: AtomicU64,
    /// Наибольшая разовая запись, мкс, и её источник ([`Source`]).
    max_charge_us: AtomicU64,
    max_source: core::sync::atomic::AtomicU8,
    refill: Waiters,
    /// Сколько программа ждала ядра, квоты и диска.
    pub pressure: Pressure,
}

/// Откуда запись на счёт (для разбора долгов в `ps`).
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Source {
    /// Программа на CPU 0.
    User = 0,
    /// Системный вызов на CPU 0.
    Syscall = 1,
    /// Страница по обращению на CPU 0.
    Fault = 2,
    /// Задание другого ядра (программа и «быстрые» вызовы).
    Ap = 3,
    /// Чтение `/files` и `/db` с диска ([`billed`]).
    Disk = 4,
}

const SOURCES: [&str; 5] = ["user", "syscall", "fault", "ap", "disk"];

static BUDGETS: IrqMutex<Vec<Arc<CpuBudget>>> = IrqMutex::new("cpu budgets", Vec::new());
static STARTED: AtomicBool = AtomicBool::new(false);
/// 0 — программы нет.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Квота по умолчанию, % одного ядра: все ядра без запаса.
pub fn default_percent() -> u32 {
    crate::smp::count() as u32 * 100 - RESERVE_PERCENT
}

/// Квота программы с политикой `policy`, % одного ядра; 0 — без предела.
fn percent_for(policy: &crate::apps::Policy) -> u32 {
    let system = policy.control.is_some()
        || policy.is_http()
        || policy
            .spec()
            .is_some_and(|p| p.tls || p.acme);
    if system {
        return 0;
    }
    match policy.budget.cpu_percent {
        0 => default_percent(),
        p => p,
    }
}

/// Счёт программы `policy.name` (общий для её процессов; квота — из
/// политики последнего запущенного).
pub fn for_policy(policy: &crate::apps::Policy) -> Arc<CpuBudget> {
    let quota_us = u64::from(percent_for(policy)) * PERIOD_US / 100;
    let known = crate::apps::known_names();
    let budget = {
        let mut all = BUDGETS.lock();
        // Программы этого имени нет ни в одном поколении, и процессов её нет.
        all.retain(|b| {
            !b.listed || Arc::strong_count(b) > 1 || known.contains(&b.name.as_str())
        });
        match all.iter().find(|b| b.name == policy.name) {
            Some(b) => b.clone(),
            None => {
                let b = Arc::new(CpuBudget {
                    name: policy.name.clone(),
                    id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                    listed: policy.manifest.is_some() && !policy.is_http() && !policy.is_ssh(),
                    number: (0..u8::MAX)
                        .find(|n| all.iter().all(|b| b.number != *n))
                        .unwrap_or(u8::MAX),
                    turn: AtomicU64::new(0),
                    turn_us: AtomicU64::new(0),
                    batch_us: AtomicU64::new(0),
                    quota_us: AtomicU64::new(quota_us),
                    soft: AtomicBool::new(false),
                    waiting: AtomicU32::new(0),
                    left_us: AtomicI64::new(quota_us as i64),
                    used_us: AtomicU64::new(0),
                    throttled_us: AtomicU64::new(0),
                    throttles: AtomicU64::new(0),
                    exhausted: AtomicBool::new(false),
                    periods_throttled: AtomicU64::new(0),
                    max_charge_us: AtomicU64::new(0),
                    max_source: core::sync::atomic::AtomicU8::new(0),
                    refill: Waiters::new(),
                    pressure: Pressure::new(),
                });
                all.push(b.clone());
                b
            }
        }
    };
    budget.quota_us.store(quota_us, Ordering::Relaxed);
    budget.soft.store(policy.budget.cpu_percent == 0, Ordering::Relaxed);
    if !STARTED.swap(true, Ordering::Relaxed) {
        crate::executor::spawn(refiller());
    }
    budget
}

/// За сколько мкс считается средняя нагрузка.
#[cfg(not(feature = "short-trial"))]
const LOAD_WINDOW_US: u64 = 3600 * 1_000_000;
#[cfg(feature = "short-trial")]
const LOAD_WINDOW_US: u64 = 60 * 1_000_000;
/// Предупреждение, когда программа держит больше этой доли квоты, %...
const LOAD_WARN_PCT: u64 = 50;
/// ...и снова — только если успела упасть ниже.
const LOAD_REARM_PCT: u64 = 40;

/// Счёт программы по времени: отметки (время, `used_us`) раз в 1/12 окна.
struct Load {
    name: String,
    marks: Vec<(u64, u64)>,
    told: bool,
}

static LOADS: IrqMutex<Vec<Load>> = IrqMutex::new("cpu loads", Vec::new());

/// Предупреждает о программе, которая час подряд занимает больше половины
/// своей квоты: майнер или чужая работа идут ниже предела и иначе не видны.
/// Только сигнал. Зовётся раз в несколько секунд.
pub fn watch_load() {
    let now = crate::time::uptime_us();
    let budgets: Vec<Arc<CpuBudget>> = BUDGETS.lock().clone();
    for b in &budgets {
        b.pressure.mark();
    }
    let mut loads = LOADS.lock();
    loads.retain(|l| budgets.iter().any(|b| b.name == l.name));
    for b in budgets {
        let quota = b.quota_us.load(Ordering::Relaxed);
        if quota == 0 {
            continue;
        }
        let used = b.used_us.load(Ordering::Relaxed);
        let i = match loads.iter().position(|l| l.name == b.name) {
            Some(i) => i,
            None => {
                loads.push(Load {
                    name: b.name.clone(),
                    marks: Vec::new(),
                    told: false,
                });
                loads.len() - 1
            }
        };
        let l = &mut loads[i];
        if l.marks
            .last()
            .is_none_or(|(t, _)| now - t >= LOAD_WINDOW_US / 12)
        {
            l.marks.push((now, used));
        }
        while l.marks.len() > 1 && now - l.marks[1].0 >= LOAD_WINDOW_US {
            l.marks.remove(0);
        }
        let (since, before) = l.marks[0];
        if now - since < LOAD_WINDOW_US {
            continue;
        }
        let periods = ((now - since) / PERIOD_US).max(1);
        let pct = used.saturating_sub(before) * 100 / (periods * quota);
        if pct > LOAD_WARN_PCT && !l.told {
            l.told = true;
            log!(
                "user",
                "WARNING: {}: {pct}% of its CPU quota on average over {} min (cpu_percent {})",
                b.name,
                (now - since) / 60_000_000,
                quota * 100 / PERIOD_US
            );
        } else if pct < LOAD_REARM_PCT {
            l.told = false;
        }
    }
}

/// Пополняет все счета раз в период.
async fn refiller() {
    let mut next = crate::time::uptime_us() + PERIOD_US;
    loop {
        crate::timer::sleep_until(next).await;
        next += PERIOD_US;
        let now = crate::time::uptime_us();
        // Исполнитель задержался на несколько периодов — пополнение одно:
        // пропущенные периоды не копятся.
        if next <= now {
            next = now + PERIOD_US;
        }
        let all: Vec<Arc<CpuBudget>> = BUDGETS.lock().clone();
        for b in all {
            b.refill_once();
        }
    }
}

impl CpuBudget {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Потоки программы уже отработали своё в круге `turn` исполнителя
    /// CPU 0. Только CPU 0.
    pub fn turn_over(&self, turn: u64) -> bool {
        self.turn.load(Ordering::Relaxed) == turn
            && self.turn_us.load(Ordering::Relaxed) >= TURN_US
    }

    /// Поток программы занимал CPU 0 `us` мкс в круге `turn`. Только CPU 0.
    pub fn took_turn(&self, turn: u64, us: u64) {
        let before = if self.turn.load(Ordering::Relaxed) == turn {
            self.turn_us.load(Ordering::Relaxed)
        } else {
            0
        };
        self.turn.store(turn, Ordering::Relaxed);
        self.turn_us.store(before + us, Ordering::Relaxed);
    }

    /// Сколько мкс CPU 0 получили считающие потоки программы. `floor` — столько
    /// получила та, что шла последней: программа, которая долго не считала,
    /// начинает с неё, а не навёрстывает пропущенное. Только CPU 0.
    pub fn batch_us(&self, floor: u64) -> u64 {
        self.batch_us.load(Ordering::Relaxed).max(floor)
    }

    pub fn took_batch(&self, floor: u64, us: u64) {
        self.batch_us.store(self.batch_us(floor) + us, Ordering::Relaxed);
    }

    /// Программа с квотой, а не процесс HTTP, терминатор TLS или консоль: те
    /// отвечают за всех, и долгий счёт их назад не ставит.
    pub fn limited(&self) -> bool {
        self.quota_us.load(Ordering::Relaxed) != 0
    }

    fn refill_once(&self) {
        let quota = self.quota_us.load(Ordering::Relaxed) as i64;
        if self.exhausted.swap(false, Ordering::Relaxed) {
            self.periods_throttled.fetch_add(1, Ordering::Relaxed);
        }
        let left = if quota == 0 {
            self.left_us.store(0, Ordering::Relaxed);
            0
        } else {
            // Долг переносится весь: прощённый долг — лишний процессор, а
            // долгие вызовы программа выбирает сама. Перерасход другими
            // ядрами между чтением и записью — не теряется.
            match self
                .left_us
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |l| {
                    Some((l + quota).min(quota))
                }) {
                Ok(l) | Err(l) => (l + quota).min(quota),
            }
        };
        // Будятся все ждущие, как только остаток положительный, а не только
        // если он был исчерпан к пополнению: другое ядро могло списать время
        // между проверкой и пополнением, и поток, уснувший в этом окне,
        // иначе не проснулся бы никогда (единственный работающий поток
        // программы — и её запросы получали 504 по сроку).
        if quota == 0 || left > 0 {
            self.refill.wake_all();
        }
    }

    /// Записывает `us` мкс на счёт. `true` — бюджет исчерпан. Можно с
    /// любого ядра.
    pub fn charge(&self, us: u64, source: Source) -> bool {
        self.used_us.fetch_add(us, Ordering::Relaxed);
        if us > self.max_charge_us.fetch_max(us, Ordering::Relaxed) {
            self.max_source.store(source as u8, Ordering::Relaxed);
        }
        if self.quota_us.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let left = self.left_us.fetch_sub(us as i64, Ordering::Relaxed) - us as i64;
        if left <= 0 {
            self.exhausted.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Бюджет на этот период кончился (потокам — ждать [`Self::refilled`]).
    pub fn exhausted(&self) -> bool {
        self.quota_us.load(Ordering::Relaxed) != 0 && self.left_us.load(Ordering::Relaxed) <= 0
    }

    /// Ждёт пополнения или конца процесса: `leaving` подписывает на него и
    /// говорит, начался ли он. Долг программы конца не задерживает и остаётся
    /// за ней. Время ожидания идёт в счёт ограничения.
    pub async fn throttle(&self, leaving: impl Fn(&core::task::Waker) -> bool) {
        let start = crate::time::uptime_us();
        crate::metrics::USER_CPU_THROTTLES.inc();
        self.throttles.fetch_add(1, Ordering::Relaxed);
        {
            let _wait = pressure::Wait::new(&self.pressure.quota);
            let _place = Waiting::new(self);
            core::future::poll_fn(|cx| {
                // Сначала подписка, потом проверка: пополнение или конец между
                // ними не теряются.
                self.refill.register(cx.waker());
                match leaving(cx.waker()) || !self.exhausted() {
                    true => Poll::Ready(()),
                    false => Poll::Pending,
                }
            })
            .await;
        }
        let us = crate::time::uptime_us() - start;
        self.throttled_us.fetch_add(us, Ordering::Relaxed);
        crate::metrics::USER_CPU_THROTTLED_US.add(us);
    }
}

/// Выполняет `work` на счёт программы `by`: суммы и расшифровка прочитанного с
/// диска иначе шли бы мимо её квоты. Время ожидания диска не считается.
/// `None` — читает само ядро. Только CPU 0.
pub async fn billed(by: Option<Arc<CpuBudget>>, work: impl Future<Output = ()>) {
    let Some(budget) = by else {
        return work.await;
    };
    let mut work = core::pin::pin!(work);
    core::future::poll_fn(|cx| {
        let start = crate::time::uptime_us();
        let done = work.as_mut().poll(cx);
        let us = crate::time::uptime_us().saturating_sub(start);
        budget.charge(us, Source::Disk);
        crate::metrics::USER_CPU_DISK_US.add(us);
        done
    })
    .await;
}

/// Поток ждёт пополнения; сколько таких всего — [`WAITING`].
struct Waiting<'a>(&'a CpuBudget);

static WAITING: AtomicU32 = AtomicU32::new(0);

impl<'a> Waiting<'a> {
    fn new(budget: &'a CpuBudget) -> Self {
        WAITING.fetch_add(1, Ordering::Relaxed);
        budget.waiting.fetch_add(1, Ordering::Relaxed);
        Self(budget)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
        WAITING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// CPU 0 остался без дела: программам, исчерпавшим квоту по умолчанию, —
/// [`LEND_US`]. Долг при этом прощается: время, которое никому больше не
/// понадобилось, соседей не ущемило. Из исполнителя, перед сном.
pub fn lend() {
    if LEND_US == 0 || WAITING.load(Ordering::Relaxed) == 0 {
        return;
    }
    let budgets = BUDGETS.lock();
    for b in budgets.iter() {
        if b.soft.load(Ordering::Relaxed) && b.waiting.load(Ordering::Relaxed) != 0 && b.exhausted() {
            b.left_us.store(LEND_US, Ordering::Relaxed);
            crate::metrics::USER_CPU_LENT_US.add(LEND_US as u64);
            b.refill.wake_all();
        }
    }
}

/// Потерянное время по программам ([`pressure`]): консоль.
pub fn pressure_report(out: &mut String) {
    let all = BUDGETS.lock().clone();
    pressure::report(&all, out);
}

/// То же для метрик.
pub fn pressure_render(out: &mut String) {
    let all = BUDGETS.lock().clone();
    pressure::render(&all, out);
}

/// Счета для `ps --json`: время нарастающим итогом, долю за промежуток
/// считает читающий.
pub fn json(j: &mut wsos_manifest::json::Json) {
    let all: Vec<Arc<CpuBudget>> = BUDGETS.lock().clone();
    j.key("cpu").arr(|j| {
        for b in all {
            j.obj(|j| {
                j.key("name").str(&b.name);
                j.key("used_us").num(b.used_us.load(Ordering::Relaxed));
                j.key("throttled_us")
                    .num(b.throttled_us.load(Ordering::Relaxed));
                // 0 — предела нет.
                j.key("limit_percent")
                    .num(b.quota_us.load(Ordering::Relaxed) * 100 / PERIOD_US);
            });
        }
    });
}

/// Строки консоли: имя, квота (% ядра), всего, ожидание пополнения.
pub fn report(out: &mut String) {
    use core::fmt::Write;
    let all: Vec<Arc<CpuBudget>> = BUDGETS.lock().clone();
    for b in all {
        let quota = b.quota_us.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "cpu {}: quota {} used {} ms throttled {} ms ({} times, {} periods), largest charge {} us ({})",
            b.name,
            if quota == 0 {
                String::from("none")
            } else {
                alloc::format!("{}%", quota * 100 / PERIOD_US)
            },
            b.used_us.load(Ordering::Relaxed) / 1000,
            b.throttled_us.load(Ordering::Relaxed) / 1000,
            b.throttles.load(Ordering::Relaxed),
            b.periods_throttled.load(Ordering::Relaxed),
            b.max_charge_us.load(Ordering::Relaxed),
            SOURCES[usize::from(b.max_source.load(Ordering::Relaxed)) % SOURCES.len()],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::advance;
    use core::task::{Context, Waker};

    #[test]
    fn reading_the_disk_is_charged_to_the_program_without_the_wait() {
        let _guard = crate::testing::setup();
        let budget = for_policy(&crate::apps::Policy::test("reader", 10));
        let work = |steps: u32| {
            let mut left = steps;
            core::future::poll_fn(move |_| {
                advance(4_000);
                left -= 1;
                if left == 0 { Poll::Ready(()) } else { Poll::Pending }
            })
        };
        let run = |by: Option<Arc<CpuBudget>>| {
            let mut task = core::pin::pin!(billed(by, work(3)));
            while task.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending() {
                // Ждём диска: это время ничьё.
                advance(1_000_000);
            }
        };
        run(None);
        assert_eq!(budget.used_us.load(Ordering::Relaxed), 0);
        assert!(!budget.exhausted());
        run(Some(budget.clone()));
        assert_eq!(budget.used_us.load(Ordering::Relaxed), 12_000);
        assert_eq!(crate::metrics::USER_CPU_DISK_US.get(), 12_000);
        // Квота — 10 мс за период: чтение её исчерпало.
        assert!(budget.exhausted());
        let mut text = String::new();
        report(&mut text);
        assert!(text.contains("cpu reader: quota 10% used 12 ms") && text.contains("4000 us (disk)"), "{text}");
    }
}
