//! Очереди потоков программ на других ядрах (шаг 1).
//!
//! Задача потока (`user::run_thread`) отдаёт поток ядрам и ждёт [`Job`], как
//! и без очередей, но занятое ядро — не отказ: поток встаёт в очередь. Поток,
//! которому нечего делать (`epoll_wait`, `FUTEX_WAIT`, чтение пустого
//! соединения), не возвращается на CPU 0: ядро сохраняет его контекст и
//! берёт следующий. Будит его тот, кто изменил объект, с любого ядра, — в
//! очередь прежнего или свободного ядра. На CPU 0 поток уходит только ради
//! вызова, который здесь не выполнить, сигнала, исключения и бюджета.
//!
//! Кто где стоит, решает крейт `runq` под блокировкой [`QUEUE`]; его
//! переходы и порядок действий этого файла проверены перебором чередований
//! (`runq/tests/model.rs`). Блокировка — последняя в порядке: под ней ничего
//! не берётся, а будить можно и из-под чужих.
//!
//! Владение местом ([`Place`]): `job` пишет CPU 0 до постановки; `state`
//! (накопленное время, ожидание) — тот, у кого поток: ядро, пока он
//! `Running`, CPU 0 после `Done`. Передача идёт через [`QUEUE`], поэтому
//! после `park`, `requeue` и `finish` ядро к месту и потоку не обращается:
//! поток может уже идти на другом ядре, а процесс — освободиться.

use super::{
    AP_SLICE_MAX_US, CPUS, Cpu, HALT_TIMEOUT_MS, Job as Thread, MAX_APS, Ran, SPIN_US,
    call_idle_bsp, flush_bsp_ipi, notify_remote, parse_u64, sampler_cpu,
};
use crate::sync::IrqMutex;
use crate::user::fast::{self, Outcome, Wait, Waiting};
use crate::user::trap::{self, Exit, UserContext};
use crate::{apic, memory, metrics, time};
use core::cell::UnsafeCell;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use wsos_runq::{Load, RunQueue, Spin, State, Streak, Withdrawn, Yielded};
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::registers::model_specific::FsBase;

/// `WSOS_AP_QUEUE=0` при сборке — одно задание на ядро, как раньше (замеры).
/// Без вызовов на других ядрах (`WSOS_AP_FAST=0`) потоку негде ждать, и
/// очередей тоже нет.
pub const ENABLED: bool = super::AP_FAST
    && match option_env!("WSOS_AP_QUEUE") {
        Some(s) => parse_u64(s) != 0,
        None => true,
    };

/// Потоков у других ядер не больше; лишние выполняет CPU 0.
const JOBS: usize = 512;
/// Квант, мкс, если ядра ждут другие потоки.
const SLICE_US: u64 = 2_000;
/// Отработавший квант уступает проснувшемуся не раньше: тик таймера может
/// прийти сразу после смены потока.
const YIELD_US: u64 = 500;

static QUEUE: IrqMutex<RunQueue<MAX_APS, JOBS>> = IrqMutex::new("run queue", RunQueue::new());
/// Ядра с очередью и занятые ядра (`RunQueue::load`): ядра и CPU 0 смотрят
/// сюда, не трогая [`QUEUE`]. Маски читаются порознь, так что решает всё
/// равно очередь; перед сном ядро проверяет её под блокировкой.
static QUEUED: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicU64 = AtomicU64::new(0);
/// Ядра, в чьей очереди есть проснувшиеся ([`RunQueue::spend`]).
static FRESH: AtomicU64 = AtomicU64::new(0);
/// Отработавшие квант ждут ядра не дольше: дальше их очередь, даже если
/// проснувшихся хватает на всё время ядра.
const STARVE_US: u64 = 4_000;

/// Ядра рядом с CPU 0: логические ядра того же физического. 0 — их нет, или
/// другого физического ядра у машины нет.
static BESIDE_BSP: AtomicU64 = AtomicU64::new(0);
/// У первого ядра каждого остального физического — все его логические ядра, у
/// прочих 0.
static PHYSICAL: [AtomicU64; MAX_APS] = [const { AtomicU64::new(0) }; MAX_APS];
/// Сколько мкс на ядре шли программы.
static BUSY_US: [AtomicU64; MAX_APS] = [const { AtomicU64::new(0) }; MAX_APS];
/// Ответ [`avoid`] и время, когда он посчитан; [`BUSY_US`] на тот момент.
static AVOID: AtomicU64 = AtomicU64::new(0);
static AVOID_AT: AtomicU64 = AtomicU64::new(0);
static BUSY_THEN: [AtomicU64; MAX_APS] = [const { AtomicU64::new(0) }; MAX_APS];

/// Занятость ядер [`avoid`] считает заново не чаще.
const AVOID_US: u64 = 10_000;
/// Физическое ядро простаивает, если программы заняли не больше такой доли
/// времени.
const CALM: u64 = 8;

/// Находит ядра, которые делят физическое ядро, по номерам APIC: младшие биты
/// у логических ядер свои, остальные общие (лист 0xB CPUID, уровень 0). `bsp` —
/// номер CPU 0. `WSOS_SMT=0` при сборке — все ядра равны (замеры).
pub(super) fn find_shared_cores(bsp: u32) {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    if matches!(option_env!("WSOS_SMT"), Some("0")) || __cpuid(0).eax < 0xb {
        return;
    }
    let level = __cpuid_count(0xb, 0);
    let bits = level.eax & 0x1f;
    if level.ecx >> 8 & 0xff != 1 || level.ebx & 0xffff < 2 {
        return;
    }
    let same = |id: u32| {
        CPUS.iter().enumerate().fold(0, |m, (i, cpu)| {
            let near = cpu.online() && cpu.apic_id.load(Ordering::Relaxed) >> bits == id >> bits;
            m | u64::from(near) << i
        })
    };
    let beside = same(bsp);
    let mut others = 0;
    for (i, cpu) in CPUS.iter().enumerate() {
        let mask = same(cpu.apic_id.load(Ordering::Relaxed));
        if cpu.online() && beside >> i & 1 == 0 && mask.trailing_zeros() as usize == i {
            PHYSICAL[i].store(mask, Ordering::Relaxed);
            others += 1;
        }
    }
    if beside != 0 && others != 0 {
        log!(
            "smp",
            "{} CPU shares the core of CPU 0: programs go to {others} other cores first",
            beside.count_ones()
        );
        BESIDE_BSP.store(beside, Ordering::Release);
    }
}

/// Ядра рядом с CPU 0, если другое физическое ядро простаивает. CPU 0 под
/// нагрузкой занят сетью, и входная точка на соседнем логическом ядре отвечала
/// на 15 % реже, а попав туда при запуске, там и оставалась. Если же программы
/// заняли все физические ядра, меняться ядрами им незачем.
fn avoid(now: u64) -> u64 {
    let beside = BESIDE_BSP.load(Ordering::Acquire);
    if beside == 0 {
        return 0;
    }
    let at = AVOID_AT.load(Ordering::Relaxed);
    let passed = now.saturating_sub(at);
    if passed < AVOID_US
        || AVOID_AT
            .compare_exchange(at, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return AVOID.load(Ordering::Relaxed);
    }
    let busy: [u64; MAX_APS] = core::array::from_fn(|i| {
        let total = BUSY_US[i].load(Ordering::Relaxed);
        total.saturating_sub(BUSY_THEN[i].swap(total, Ordering::Relaxed))
    });
    let calm = PHYSICAL.iter().any(|mask| {
        let mask = mask.load(Ordering::Relaxed);
        let used: u64 = (0..MAX_APS).filter(|&i| mask >> i & 1 != 0).map(|i| busy[i]).sum();
        mask != 0 && used <= passed / CALM
    });
    let avoid = if calm { beside } else { 0 };
    AVOID.store(avoid, Ordering::Relaxed);
    avoid
}

fn load() -> Load {
    Load {
        // SeqCst — в паре с отметкой сна CPU 0 (`bsp_may_halt`).
        queued: QUEUED.load(Ordering::SeqCst),
        busy: BUSY.load(Ordering::SeqCst),
        fresh: FRESH.load(Ordering::Relaxed),
    }
}
/// Места, вернувшиеся на CPU 0 и ещё не разбуженные ([`poll`]).
static DONE: [AtomicU64; JOBS / 64] = [const { AtomicU64::new(0) }; JOBS / 64];

/// Что поток накопил у ядер с тех пор, как его отдал CPU 0.
struct Progress {
    ran: Ran,
    user_us: u64,
    parked_us: u64,
    fast: u32,
    wait: Option<Wait>,
    /// Сколько поток считает с последнего ожидания, мкс.
    burst_us: u64,
}

impl Progress {
    const fn new(burst_us: u64) -> Self {
        Self {
            burst_us,
            ran: Ran::Preempted,
            user_us: 0,
            parked_us: 0,
            fast: 0,
            wait: None,
        }
    }
}

struct Place {
    job: UnsafeCell<Thread>,
    state: UnsafeCell<Progress>,
    /// Только CPU 0.
    waker: UnsafeCell<Option<Waker>>,
    /// Поток вернулся. Пишется под [`QUEUE`].
    done: AtomicBool,
    /// Когда поток встал в очередь, мкс от старта.
    queued_at: AtomicU64,
    /// Поток готов, но не идёт: стоит в очереди или ждёт CPU 0 — отмечено в
    /// [`ready`]. Меняется под [`QUEUE`].
    ready: AtomicBool,
}

/// Поток места `slot` готов и ждёт ядра (`on`) или уже идёт, ждёт события,
/// вернулся в задачу. Зовётся под [`QUEUE`], пока место занято: его поток
/// держит задача на CPU 0, значит, процесс жив.
fn ready(slot: usize, on: bool, now: u64) {
    let place = &PLACES[slot];
    if place.ready.swap(on, Ordering::Relaxed) != on {
        // SAFETY: задание места записано в `post` до постановки и не меняется
        // до `take`; процесс жив (см. выше).
        unsafe { fast::waits_cpu((*place.job.get()).owner, on, now) };
    }
}

// SAFETY: поля переходят между ядрами по состоянию места в QUEUE (см. начало
// файла), `waker` — только CPU 0.
unsafe impl Sync for Place {}

static PLACES: [Place; JOBS] = [const {
    Place {
        job: UnsafeCell::new(Thread::EMPTY),
        state: UnsafeCell::new(Progress::new(0)),
        waker: UnsafeCell::new(None),
        done: AtomicBool::new(false),
        queued_at: AtomicU64::new(0),
        ready: AtomicBool::new(false),
    }
}; JOBS];

/// Меняет очереди и обновляет [`QUEUED`].
fn with<T>(f: impl FnOnce(&mut RunQueue<MAX_APS, JOBS>) -> T) -> T {
    let mut q = QUEUE.lock();
    let r = f(&mut q);
    let load = q.load();
    let was_overloaded = overloaded();
    // Строку кэша, которую читают все ядра, без нужды не трогаем.
    for (mask, now) in [(&QUEUED, load.queued), (&BUSY, load.busy), (&FRESH, load.fresh)] {
        if mask.load(Ordering::Relaxed) != now {
            mask.store(now, Ordering::SeqCst);
        }
    }
    if !was_overloaded && super::on_ap() && overloaded() {
        call_idle_bsp();
    }
    r
}

/// Будит ядро `index`, если оно спит. Спящее ядро блокировок не держит, так
/// что звать можно и из-под чужих.
fn signal(index: usize) {
    super::wake(index);
}

/// Ядра в `hlt` (`RunQueue::set_asleep`).
fn asleep() -> u64 {
    CPUS.iter().enumerate().fold(0, |m, (i, cpu)| {
        m | u64::from(cpu.halted.load(Ordering::Relaxed)) << i
    })
}

fn signal_all() {
    for (i, cpu) in CPUS.iter().enumerate() {
        if cpu.online() {
            signal(i);
        }
    }
}

// ---- Пробуждение потока ----------------------------------------------------

static WAKER: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, |_| {});

fn clone(p: *const ()) -> RawWaker {
    RawWaker::new(p, &WAKER)
}

/// Будит поток на месте `p`. Запись, пережившая свой поток, будит нового
/// хозяина места зря: он один раз перепроверит своё условие.
fn wake(p: *const ()) {
    let slot = p as usize - 1;
    let now = time::uptime_us();
    let (asleep, avoid) = (asleep(), avoid(now));
    let cpu = with(|q| {
        q.set_asleep(asleep);
        q.set_avoid(avoid);
        let cpu = q.wake(slot);
        if cpu.is_some() {
            PLACES[slot].queued_at.store(now, Ordering::Relaxed);
            ready(slot, true, now);
        }
        cpu
    });
    if let Some(cpu) = cpu {
        signal(cpu);
    }
}

fn waker(slot: usize) -> Waker {
    // SAFETY: функции таблицы берут из указателя только номер места; он
    // хранится со сдвигом на 1, чтобы указатель места 0 не был нулевым.
    unsafe { Waker::from_raw(clone((slot + 1) as *const ())) }
}

// ---- Другое ядро -----------------------------------------------------------

/// Чем кончился заход потока на ядре.
enum End {
    /// Нужен CPU 0.
    Finish(Ran),
    /// Ждёт: контекст остаётся, ядро свободно.
    Park,
    /// Квант или просьба CPU 0: в очередь.
    Requeue,
}

pub(super) fn ap_loop(cpu: &'static Cpu, index: usize) -> ! {
    let mut ticking = false;
    let mut spin = Spin::new(SPIN_US);
    let mut streak = Streak::new(STREAK_US);
    let mut fed = time::uptime_us();
    with(|q| q.set_usable(index, true));
    loop {
        let free = time::uptime_us();
        let slot = next(cpu, index, &mut ticking, spin.us(), &mut streak, &mut fed);
        spin.arrived(time::uptime_us() - free);
        run(cpu, slot, &mut ticking);
        super::check_canary(cpu);
    }
}

fn sampling(cpu: &Cpu) -> bool {
    crate::profile::active() && core::ptr::eq(cpu, sampler_cpu())
}

/// Сколько ядро берёт подряд потоки одной программы ([`Streak`]).
/// `WSOS_STREAK_US=N` при сборке — `N`, 0 — строго по очереди (замеры).
const STREAK_US: u64 = match option_env!("WSOS_STREAK_US") {
    Some(s) => super::parse_u64(s),
    None => 500,
};

/// Ждёт поток: сначала активно, `spin_us` ([`Spin`]), потом в `hlt`. `fed` —
/// когда ядро в последний раз брало отработавшего квант или таких не было.
fn next(
    cpu: &'static Cpu,
    index: usize,
    ticking: &mut bool,
    spin_us: u64,
    streak: &mut Streak,
    fed: &mut u64,
) -> usize {
    let mut since = time::uptime_us();
    // Ядро проснулось по таймеру-страховке: работы нет, и ждать её активно
    // снова незачем — иначе простой стоил бы `spin_us` каждые
    // [`HALT_TIMEOUT_MS`].
    let mut by_timer = false;
    // С какого момента ядро ждёт активно; `None` — ещё не искало или нашло сразу.
    let mut spinning: Option<u64> = None;
    let spun = |from: Option<u64>| {
        if let Some(from) = from {
            super::add_own(&cpu.spin_us, time::uptime_us().saturating_sub(from));
        }
    };
    loop {
        if sampling(cpu) {
            spun(spinning.take());
            with(|q| q.set_usable(index, false));
            signal_all();
            crate::profile::sampler_loop();
            with(|q| q.set_usable(index, true));
            since = time::uptime_us();
            continue;
        }
        if load().worth(index)
            && let Some(slot) = with(|q| {
                let now = time::uptime_us();
                let hungry = now.saturating_sub(*fed) >= STARVE_US;
                let slot = q.next_fair(index, streak.prefer(now), hungry)?;
                if q.is_spent(slot) || !q.spent_waits(index) {
                    *fed = now;
                }
                streak.took(q.program(slot), now);
                ready(slot, false, now);
                Some(slot)
            })
        {
            if by_timer
                && time::uptime_us() - PLACES[slot].queued_at.load(Ordering::Relaxed) > 1_000
            {
                metrics::AP_LOST_WAKEUPS.inc();
            }
            spun(spinning);
            return slot;
        }
        *fed = time::uptime_us();
        streak.idle(*fed);
        spinning.get_or_insert(*fed);
        if !by_timer && time::uptime_us() - since < spin_us {
            core::hint::spin_loop();
            continue;
        }
        if *ticking {
            apic::timer_stop();
            *ticking = false;
        }
        cpu.woke_kick.store(false, Ordering::Relaxed);
        cpu.halted.store(true, Ordering::SeqCst);
        // Поток, поставленный раньше отметки, виден здесь; позже — шлёт
        // прерывание, и оно останется ожидающим до `hlt`.
        if QUEUE.lock().has_work(index) {
            cpu.halted.store(false, Ordering::Relaxed);
            continue;
        }
        // Таймер — страховка от пропавшего прерывания.
        apic::timer_once(HALT_TIMEOUT_MS);
        spun(spinning.take());
        let slept = time::uptime_us();
        x86_64::instructions::interrupts::enable_and_hlt();
        x86_64::instructions::interrupts::disable();
        super::add_own(&cpu.sleep_us, time::uptime_us().saturating_sub(slept));
        cpu.halted.store(false, Ordering::Relaxed);
        #[cfg(feature = "gve-ap")]
        flush_bsp_ipi(cpu);
        by_timer = !cpu.woke_kick.load(Ordering::Relaxed);
        since = time::uptime_us();
    }
}

fn run(cpu: &'static Cpu, slot: usize, ticking: &mut bool) {
    super::ap_panic_test();
    let place = &PLACES[slot];
    // SAFETY: поток выдан этому ядру (`Running`): место, контекст и область
    // FPU — его до `park`, `requeue` или `finish`; процесс держит задача на
    // CPU 0, пока не заберёт поток.
    // `state` — сырой указатель, а `&mut` берётся на один заход: после
    // `finish`/`returned` место забирает CPU 0 (`Job::take`, `post`), и
    // живая ссылка на него к тому времени была бы недействительной.
    let (job, state) = unsafe { (*place.job.get(), place.state.get()) };
    let ctx = unsafe { &mut *job.ctx };
    let waited = time::uptime_us().saturating_sub(place.queued_at.load(Ordering::Relaxed));
    metrics::AP_PICKUP_US_MAX.max(waited);
    metrics::AP_QUEUE_US.add(waited);
    cpu.phase.store(1, Ordering::Relaxed);
    cpu.entries.store(0, Ordering::Relaxed);
    // Взяв поток, ядро могло занять последнее свободное место ([`with`]).
    flush_bsp_ipi(cpu);
    loop {
        // SAFETY: место наше до `park`, `requeue` или `finish`; ссылка
        // живёт только в этом вызове.
        let end = slice(cpu, slot, &job, ctx, unsafe { &mut *state }, ticking);
        cpu.phase.store(5, Ordering::Relaxed);
        match end {
            End::Park => {
                // SAFETY: место наше, пока поток не ушёл ждать.
                unsafe { (*state).burst_us = 0 };
                if with(|q| q.park(slot)) {
                    metrics::AP_PARKS.inc();
                    return;
                }
                // Разбудили раньше: проверить условие снова.
            }
            End::Requeue => {
                metrics::USER_PREEMPTIONS.inc();
                place.queued_at.store(time::uptime_us(), Ordering::Relaxed);
                // Отозванный поток (`Job::drop`) уходит в `Done`.
                // SAFETY: место ещё наше: `requeue` ниже.
                let spent = unsafe { behind(job.owner, (*state).burst_us) };
                let done = with(|q| {
                    ready(slot, true, time::uptime_us());
                    if spent {
                        q.spend(slot);
                    }
                    let done = q.requeue(slot) == Yielded::Done;
                    if done {
                        returned(slot);
                    }
                    done
                });
                if done {
                    notify_remote(cpu);
                }
                return;
            }
            End::Finish(ran) => {
                // SAFETY: место ещё наше: `finish` ниже.
                unsafe { (*state).ran = ran };
                with(|q| {
                    q.finish(slot);
                    returned(slot);
                });
                notify_remote(cpu);
                return;
            }
        }
    }
}

/// Уступает ли поток проснувшимся: столько он считает и не ждал.
///
/// # Safety
/// Процесс потока жив.
unsafe fn behind(owner: fast::Owner, burst_us: u64) -> bool {
    // SAFETY: см. контракт.
    burst_us >= super::BURST_US && unsafe { fast::shares_cpu(owner) }
}

/// Отметка о возвращении — под [`QUEUE`]: иначе CPU 0 успел бы отдать место
/// новому потоку, и отметка досталась бы ему.
fn returned(slot: usize) {
    ready(slot, true, time::uptime_us());
    PLACES[slot].done.store(true, Ordering::Release);
    DONE[slot / 64].fetch_or(1 << (slot % 64), Ordering::SeqCst);
}

/// Один заход потока на ядро: загружает его, выполняет и выгружает.
fn slice(
    cpu: &'static Cpu,
    slot: usize,
    job: &Thread,
    ctx: &mut UserContext,
    state: &mut Progress,
    ticking: &mut bool,
) -> End {
    let start = time::uptime_us();
    // Сколько времени захода уже записано на бюджет программы, мкс.
    let mut charged = 0u64;
    // Время, которое ядро стояло (`user::cpu::stolen`): на счёт не идёт.
    let mut stolen = 0u64;
    // SAFETY: таблица процесса жива, пока поток на ядре (CPU 0 её не
    // освободит: процесс держит поток); запись CR3 сбрасывает TLB.
    unsafe {
        Cr3::write(
            x86_64::structures::paging::PhysFrame::containing_address(x86_64::PhysAddr::new(
                job.pml4,
            )),
            Cr3Flags::empty(),
        )
    };
    // SAFETY: процесс потока жив, пока он на ядре.
    crate::user::speculation::run(unsafe { fast::program(job.owner) });
    FsBase::write(x86_64::VirtAddr::new(ctx.fs_base));
    // SAFETY: область потока, им сейчас никто больше не пользуется.
    unsafe { crate::user::fpu::restore_area(job.fpu) };
    if !*ticking {
        apic::timer_start();
        *ticking = true;
    }
    // SAFETY: процесс потока жив, пока он на ядре.
    let polite = unsafe { behind(job.owner, state.burst_us) };
    // Поток ждал: его вызов ещё не окончен.
    let mut resume = state.wait.is_some();
    // Ожидание уже отмечено (`fast::calling`).
    let mut waited = resume;
    if let Some(wait) = &mut state.wait {
        state.parked_us += wait.resumed();
    }
    // Пока поток ждал или стоял в очереди, бюджет мог кончиться: списанное
    // при уходе с ядра и другими потоками программы видно только здесь.
    let mut check = true;
    let end = loop {
        if cpu.kick.swap(false, Ordering::AcqRel) {
            break End::Requeue;
        }
        let exit = if core::mem::take(&mut resume) {
            Exit::Syscall
        // SAFETY: процесс потока жив, пока он на ядре.
        } else if core::mem::take(&mut check) && unsafe { fast::exhausted(job.owner) } {
            // Вызов, которого поток ждал, уже окончен, его ответ — в `ctx`.
            break End::Finish(Ran::Preempted);
        } else {
            cpu.phase.store(2, Ordering::Relaxed);
            cpu.entries.fetch_add(1, Ordering::Relaxed);
            let entered = time::uptime_us();
            let steal_entered = crate::steal::now_us();
            #[cfg(feature = "nvme-irq-test")]
            crate::interrupts::test_queue_nvme_on_user_entry(crate::interrupts::IrqContext::ApUser);
            // SAFETY: пространство процесса активно, контекст — этого ядра.
            let exit = unsafe { trap::enter(ctx) };
            stolen += crate::user::cpu::stolen(time::uptime_us() - entered, steal_entered);
            exit
        };
        cpu.phase.store(3, Ordering::Relaxed);
        cpu.last_vector.store(
            match exit {
                Exit::Syscall => 0x100,
                Exit::Trap { vector, .. } => u64::from(vector),
            },
            Ordering::Relaxed,
        );
        match exit {
            Exit::Syscall => {
                let mut waiting = Waiting::new(waker(slot), &mut state.wait);
                // SAFETY: процесс и сигналы потока живы, пока он на ядре;
                // таблица процесса загружена.
                match unsafe { fast::syscall(ctx, job.owner, job.pml4, Some(&mut waiting)) } {
                    Outcome::Done(ret) => {
                        if core::mem::take(&mut waited) {
                            // SAFETY: процесс и сигналы потока живы, пока он на ядре.
                            unsafe { fast::calling(job.owner, None) };
                        }
                        ctx.gprs.rax = ret as u64;
                        state.fast += 1;
                    }
                    Outcome::Yield => {
                        ctx.gprs.rax = 0;
                        state.fast += 1;
                        if QUEUED.load(Ordering::Relaxed) != 0 {
                            break End::Requeue;
                        }
                    }
                    Outcome::Cpu0 => break End::Finish(Ran::Syscall),
                    Outcome::Wait => {
                        if !waited {
                            // SAFETY: как выше.
                            unsafe { fast::calling(job.owner, Some(ctx.gprs.rax)) };
                        }
                        break End::Park;
                    }
                }
            }
            Exit::Trap { vector, error } => match vector {
                v if v == apic::TIMER_VECTOR => {
                    crate::interrupts::handle_apic_irq(
                        vector,
                        crate::interrupts::IrqContext::ApUser,
                    );
                    let ran = time::uptime_us() - start;
                    let used = ran.saturating_sub(stolen);
                    // SAFETY: процесс потока жив.
                    let exhausted =
                        unsafe { fast::charge(job.owner, used.saturating_sub(charged)) };
                    charged = charged.max(used);
                    // SAFETY: процесс и сигналы потока живы.
                    if exhausted || unsafe { fast::needs_cpu0(job.owner) } {
                        break End::Finish(Ran::Preempted);
                    }
                    // Поток, который уже отработал квант, уступает проснувшемуся
                    // на первом же тике, но после миллисекунды: иначе очередь
                    // отработавших ([`STARVE_US`]) ничего бы им не дала.
                    let yields = polite
                        && ran >= YIELD_US
                        && FRESH.load(Ordering::Relaxed) & (1 << super::index_of(cpu)) != 0;
                    if yields
                        || (ran >= SLICE_US && QUEUED.load(Ordering::Relaxed) != 0)
                        || ran >= AP_SLICE_MAX_US
                        || sampling(cpu)
                    {
                        break End::Requeue;
                    }
                }
                2 => {
                    // SAFETY: процесс потока жив, пока он на ядре.
                    let pid = unsafe { fast::pid(job.owner) };
                    crate::profile::sample_user(super::index_of(cpu), pid, ctx.rip);
                }
                v if crate::interrupts::handle_apic_irq(
                    v,
                    crate::interrupts::IrqContext::ApUser,
                ) => {}
                _ => {
                    let cr2 = x86_64::registers::control::Cr2::read_raw();
                    // SAFETY: как у системного вызова выше.
                    let handled =
                        vector == 14 && unsafe { fast::page_fault(job.owner, cr2, error) };
                    if !handled {
                        break End::Finish(Ran::Fault { vector, error, cr2 });
                    }
                }
            },
        }
        flush_bsp_ipi(cpu);
    };
    cpu.phase.store(4, Ordering::Relaxed);
    // SAFETY: как restore_area выше.
    unsafe { crate::user::fpu::save_area(job.fpu) };
    // SAFETY: таблица ядра действительна всегда; таблицу процесса не держим.
    unsafe { Cr3::write(memory::kernel_pml4(), Cr3Flags::empty()) };
    flush_bsp_ipi(cpu);
    let us = (time::uptime_us() - start).saturating_sub(stolen);
    // SAFETY: процесс потока жив до `park`, `requeue` или `finish`.
    unsafe { fast::stolen(job.owner, stolen) };
    state.user_us += us;
    state.burst_us += us;
    super::add_own(&BUSY_US[super::index_of(cpu) as usize], us);
    metrics::AP_USER_US.add(us);
    // SAFETY: процесс потока жив до `park`, `requeue` или `finish`.
    unsafe {
        fast::charge(job.owner, us.saturating_sub(charged));
        fast::account(job.owner, us);
    }
    end
}

// ---- CPU 0 -----------------------------------------------------------------

/// Отдаёт поток другим ядрам (см. [`super::post`]).
pub(super) fn post(
    ctx: &mut UserContext,
    fpu: *mut u8,
    pml4: u64,
    owner: fast::Owner,
    hint: Option<usize>,
    burst_us: u64,
) -> Option<Job> {
    let now = time::uptime_us();
    let (asleep, avoid) = (asleep(), avoid(now));
    // SAFETY: процесс потока держит задача, которая его отдаёт.
    let program = unsafe { fast::program_number(owner) };
    // SAFETY: как выше.
    let spent = unsafe { behind(owner, burst_us) };
    let (slot, cpu) = with(|q| {
        q.set_asleep(asleep);
        q.set_avoid(avoid);
        let Some((slot, cpu)) = q.post_as(pml4, program, hint, spent) else {
            // Единственное ядро снимает профиль: места ни при чём, а их
            // перебор на каждом заходе попал бы в этот же профиль.
            if !q.has_core() {
                return None;
            }
            // Доля программы кончилась: место отдаёт её поток, который ждёт
            // дольше всех, а этот заход — на CPU 0.
            let since = |s: usize| PLACES[s].queued_at.load(Ordering::Relaxed);
            if let Some(slot) = q.evict(program, since) {
                // SAFETY: поток ждал, а не шёл: место — у CPU 0.
                unsafe { (*PLACES[slot].state.get()).ran = Ran::Reclaimed };
                returned(slot);
            }
            return None;
        };
        let place = &PLACES[slot];
        // SAFETY: место только что выделено; поток выдаётся ядрам под этой
        // же блокировкой, значит, после записи.
        unsafe {
            *place.job.get() = Thread {
                ctx,
                fpu,
                pml4,
                owner,
            };
            *place.state.get() = Progress::new(burst_us);
        }
        place.queued_at.store(now, Ordering::Relaxed);
        ready(slot, true, now);
        Some((slot, cpu))
    })?;
    signal(cpu);
    metrics::AP_RUNS.inc();
    Some(Job { slot, cpu })
}

/// Поток у других ядер; готов, когда ему понадобился CPU 0. Сброс отзывает
/// поток, где бы он ни был, и ждёт: контекст живёт дольше.
pub struct Job {
    slot: usize,
    cpu: usize,
}

/// Итог: причина, время в программе, вызовов здесь, время ожидания (мкс) и
/// незаконченное ожидание (у [`Ran::Reclaimed`] и у [`Ran::Syscall`], который
/// уже ждал).
pub struct Returned {
    pub ran: Ran,
    pub user_us: u64,
    pub fast: u32,
    pub parked_us: u64,
    pub wait: Option<Wait>,
    /// Сколько поток считает с последнего ожидания, мкс.
    pub burst_us: u64,
}

impl Job {
    pub fn cpu(&self) -> usize {
        self.cpu
    }

    fn take(&self) -> Returned {
        let place = &PLACES[self.slot];
        // SAFETY: поток вернулся (`done` прочитан с Acquire), место — у CPU 0.
        let state = unsafe {
            *place.waker.get() = None;
            core::mem::replace(&mut *place.state.get(), Progress::new(0))
        };
        with(|q| {
            place.done.store(false, Ordering::Relaxed);
            ready(self.slot, false, time::uptime_us());
            q.take(self.slot);
        });
        Returned {
            ran: state.ran,
            user_us: state.user_us,
            fast: state.fast,
            parked_us: state.parked_us,
            wait: state.wait,
            burst_us: state.burst_us,
        }
    }
}

impl Future for Job {
    type Output = Returned;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Returned> {
        let place = &PLACES[self.slot];
        if place.done.load(Ordering::Acquire) {
            let r = self.take();
            self.slot = JOBS;
            return Poll::Ready(r);
        }
        // SAFETY: waker — только CPU 0 (здесь и в `poll`).
        unsafe { *place.waker.get() = Some(cx.waker().clone()) };
        Poll::Pending
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.slot == JOBS {
            return;
        }
        let place = &PLACES[self.slot];
        if !place.done.load(Ordering::Acquire) {
            match with(|q| withdraw(q, self.slot)) {
                None => {}
                Some(cpu) => {
                    let cpu = &CPUS[cpu];
                    super::kick_until(cpu, || place.done.load(Ordering::Acquire));
                }
            }
        }
        drop(self.take());
    }
}

/// Отзыв: `None` — поток уже у CPU 0 (`Done`), иначе ядро, где он идёт.
fn withdraw(q: &mut RunQueue<MAX_APS, JOBS>, slot: usize) -> Option<usize> {
    if q.state(slot) == State::Done {
        return None;
    }
    match q.withdraw(slot) {
        Withdrawn::Running(cpu) => Some(cpu),
        Withdrawn::Returned => {
            returned(slot);
            None
        }
    }
}

/// Запрет на процесс, чьи отображения меняет CPU 0: снимается при сбросе.
pub(super) fn hold(pml4: u64) {
    let mask = with(|q| q.hold(pml4));
    clear(mask, pml4);
}

pub(super) fn release() {
    if with(RunQueue::release) {
        signal_all();
    }
}

/// Выводит ядра `mask` из программы и ждёт, пока потоки процесса с них уйдут.
/// Без запрета ([`hold`]) они могут сразу вернуться: так нужно `membarrier`.
fn clear(mask: u64, pml4: u64) {
    for (i, cpu) in CPUS.iter().enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        metrics::AP_EVICTIONS.inc();
        super::kick_until(cpu, || QUEUE.lock().running_in(Some(pml4)) & (1 << i) == 0);
    }
}

/// `membarrier`: каждое ядро, где сейчас идёт поток процесса, прошло через
/// ядро ОС. Ушедший поток этого уже добился сам, поэтому достаточно увидеть,
/// что ядро хоть раз вышло из программы.
pub(super) fn barrier(pml4: u64) {
    let mask = QUEUE.lock().running_in(Some(pml4));
    for (i, cpu) in CPUS.iter().enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        metrics::AP_EVICTIONS.inc();
        super::kick_until(cpu, || {
            // Просьбу ядро снимает, только выйдя из программы.
            !cpu.kick.load(Ordering::Acquire)
                || QUEUE.lock().running_in(Some(pml4)) & (1 << i) == 0
        });
    }
}

/// CPU 0 нечего делать, а все ядра заняты: забирает поток из очереди себе.
pub(super) fn reclaim() -> bool {
    if !overloaded() {
        return false;
    }
    /// Программа потоков, взятых CPU 0. Пишется под [`QUEUE`].
    static STREAK: IrqMutex<Streak> =
        IrqMutex::new("cpu 0 streak", Streak::new(STREAK_US));
    let got = with(|q| {
        let mut streak = STREAK.lock();
        let now = time::uptime_us();
        let slot = q.reclaim(streak.prefer(now))?;
        streak.took(q.program(slot), now);
        // SAFETY: поток снят с очереди, место — у CPU 0.
        unsafe { (*PLACES[slot].state.get()).ran = Ran::Reclaimed };
        returned(slot);
        Some(())
    });
    if got.is_some() {
        metrics::AP_RECLAIMS.inc();
    }
    got.is_some()
}

/// Все ядра заняты, а потоки ждут.
pub(super) fn overloaded() -> bool {
    let load = load();
    load.queued != 0 && load.busy == (1 << MAX_APS) - 1
}

/// Будит задачи, чьи потоки вернулись.
pub(super) fn poll() {
    for (w, word) in DONE.iter().enumerate() {
        if word.load(Ordering::Acquire) == 0 {
            continue;
        }
        let mut bits = word.swap(0, Ordering::AcqRel);
        while bits != 0 {
            let slot = w * 64 + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            // SAFETY: waker — только CPU 0.
            if let Some(w) = unsafe { (*PLACES[slot].waker.get()).take() } {
                w.wake();
            }
        }
    }
}

pub(super) fn has_done() -> bool {
    DONE.iter().any(|w| w.load(Ordering::SeqCst) != 0)
}
