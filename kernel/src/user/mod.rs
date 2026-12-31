//! Программы пользователя: слой совместимости с Linux x86-64.
//!
//! Поток — асинхронная задача ядра (`run_thread`): она входит в программу
//! ([`trap::enter`]), а когда программа возвращается в ядро, обрабатывает
//! системный вызов (`syscall.rs`), тик таймера (уступает исполнителю —
//! вытеснение), page fault (страница по обращению) или исключение (завершает
//! процесс). Так программа в бесконечном цикле не останавливает сеть: на каждом
//! тике (1 мс) задачи ядра получают своё время.
//!
//! Процесс ([`Process`]) — общее состояние потоков: адресное пространство,
//! куча, код выхода. Потоки создаются `clone`/`clone3` (только потоки:
//! `CLONE_VM | CLONE_THREAD`; `fork` не поддерживается), ждут друг друга через
//! `futex` (`futex.rs`). Состояние FPU/SSE/AVX у каждого потока своё (`fpu.rs`).
//! Общие данные процесса — под `IrqMutex` и никогда не держатся через `await`.

pub mod budget;
pub mod cpu;
pub mod changes;
mod copied;
mod crash;
mod dbfile;
pub mod denials;
pub use crash::report as crash_report;
pub use crash::since as crash_since;
pub mod elf;
pub mod fast;
mod exhausted;
pub mod files;
pub(crate) mod fpu;
mod futex;
mod pi;
pub mod huge;
mod ifaddrs;
mod inotify;
mod io;
mod itimer;
mod locks;
mod locktable;
pub mod neighbours;
pub mod netbudget;
mod per_minute;
pub mod poll;
mod posix_timer;
pub mod pressure;
pub mod sealing;
mod signal;
pub mod socket;
pub mod speculation;
mod stored;
mod syscall;
mod ticks;
mod timerfd;
pub mod trap;
mod uaddr;
pub mod usage;
mod vdso;
pub use fast::drain as fast_drain;
pub use vdso::update as vdso_update;
pub mod vm;

use crate::metrics;
use crate::serial;
use crate::smp::Ran;
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Poll};
use trap::{Exit, UserContext};
use vm::{AddressSpace, Refused};
use x86_64::registers::model_specific::FsBase;
use wsos_manifest::commands::{Code, Refusal};

/// Следующий номер. `WSOS_NEXT_PID` при сборке — начать с него (проверка
/// оборота, `tools/test-abi.sh`).
static NEXT_ID: AtomicU32 = AtomicU32::new(match option_env!("WSOS_NEXT_PID") {
    Some(n) => crate::smp::parse_u64(n) as u32,
    None => 1,
});
/// Номеров процессов и потоков: в слове futex владельцу отведено 30 бит, и
/// `kill` не принимает отрицательных.
const ID_MAX: u32 = 1 << 30;
/// После оборота — с этого номера, как в Linux: первые — у долгих программ.
const ID_AGAIN: u32 = 300;
/// Номера уже шли по кругу: свободен ли следующий, надо проверять.
static ID_WRAPPED: AtomicBool = AtomicBool::new(false);

/// Номер нового процесса или потока, которого нет ни у одного живого.
fn next_id() -> u32 {
    loop {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        if !(1..ID_MAX).contains(&id) {
            ID_WRAPPED.store(true, Ordering::Relaxed);
            NEXT_ID.store(ID_AGAIN, Ordering::Relaxed);
            continue;
        }
        if !ID_WRAPPED.load(Ordering::Relaxed) || !id_taken(id) {
            return id;
        }
    }
}

fn id_taken(id: u32) -> bool {
    let all: Vec<Arc<Process>> = PROCESSES.lock().iter().filter_map(|w| w.upgrade()).collect();
    all.iter()
        .any(|p| p.pid == id || p.threads.lock().iter().any(|t| t.tid == id))
}

/// Включает инструкцию `syscall` и состояние FPU/SSE для программ.
///
/// STAR: при `syscall` CS = 0x08, SS = 0x10 (ядро); база для возврата 0x10
/// (данные пользователя 0x18, код 0x20 — см. `gdt.rs`). SFMASK выключает
/// прерывания (IF), трассировку (TF), флаг направления (DF) и AC при входе.
///
/// FPU/SSE: ядро собрано без SSE и регистры XMM не трогает, поэтому на этапе 1
/// (один поток) их не нужно сохранять; с потоками (этап 3) — FXSAVE/XSAVE.
pub fn init() {
    use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};
    use x86_64::registers::model_specific::{Efer, EferFlags, LStar, SFMask};
    use x86_64::registers::rflags::RFlags;
    // SAFETY: настройка регистров управления при старте, до первой программы.
    unsafe {
        Efer::update(|f| f.insert(EferFlags::SYSTEM_CALL_EXTENSIONS));
        // STAR вручную: биты 47:32 — сегмент ядра, 63:48 — база возврата.
        let star: u64 = (0x10u64 << 48) | (0x08u64 << 32);
        x86_64::registers::model_specific::Msr::new(0xC000_0081).write(star);
        LStar::write(x86_64::VirtAddr::new(
            trap::wsos_syscall_entry as *const () as u64,
        ));
        // NT тоже: программа ставит его popfq, а iretq с NT=1 в длинном режиме —
        // #GP в кольце 0 (как Linux: ещё IOPL, RF, ID).
        SFMask::write(
            RFlags::INTERRUPT_FLAG
                | RFlags::TRAP_FLAG
                | RFlags::DIRECTION_FLAG
                | RFlags::ALIGNMENT_CHECK
                | RFlags::NESTED_TASK
                | RFlags::IOPL_HIGH
                | RFlags::IOPL_LOW
                | RFlags::RESUME_FLAG
                | RFlags::ID,
        );
        Cr0::update(|f| {
            f.remove(Cr0Flags::EMULATE_COPROCESSOR);
            f.insert(Cr0Flags::MONITOR_COPROCESSOR);
        });
        // Биты прошивки снимаются: с FSGSBASE программа задала бы базу GS, по
        // которой ядро узнаёт свою (`trap::KernelGs`), с PCE — читала бы
        // счётчики процессора.
        Cr4::update(|f| {
            f.remove(
                Cr4Flags::FSGSBASE
                    | Cr4Flags::PERFORMANCE_MONITOR_COUNTER
                    | Cr4Flags::TIMESTAMP_DISABLE
                    | Cr4Flags::PROTECTION_KEY_USER,
            );
            f.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE);
        });
    }
    log!(
        "user",
        "syscall entry at {:#x}, trap stack top {:#x}",
        trap::wsos_syscall_entry as *const () as u64,
        crate::gdt::bsp_trap_stack_top()
    );
    protect();
    fpu::init();
}

/// Защита ядра от программы средствами процессора (находка 12):
/// - SMEP: ядро не исполняет код со страниц программы (переход по адресу,
///   подложенному программой, даёт #PF, а не исполнение её кода в кольце 0);
/// - SMAP: ядро не читает и не пишет страницы программы по её адресам. Ядро
///   обращается к памяти программы только через отображение физической памяти
///   (`vm.rs`, `AddressSpace::read`/`write` с проверкой прав области), поэтому
///   `stac`/`clac` не нужны: обращение по адресу программы — ошибка ядра;
/// - UMIP: `sgdt`, `sidt`, `sldt`, `smsw`, `str` в кольце 3 дают #GP — адреса
///   таблиц ядра программе не видны.
///
/// Процессор без них (QEMU без `-cpu max`) — предупреждение в лог.
fn protect() {
    use core::arch::x86_64::__cpuid_count;
    use x86_64::registers::control::{Cr4, Cr4Flags};
    // CPUID.(EAX=7, ECX=0): EBX бит 7 — SMEP, бит 20 — SMAP; ECX бит 2 — UMIP.
    let max_leaf = __cpuid_count(0, 0).eax;
    let leaf7 = if max_leaf >= 7 {
        __cpuid_count(7, 0)
    } else {
        core::arch::x86_64::CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        }
    };
    let mut flags = Cr4Flags::empty();
    let mut on = String::new();
    let mut off = String::new();
    for (has, flag, name) in [
        (
            leaf7.ebx & (1 << 7) != 0,
            Cr4Flags::SUPERVISOR_MODE_EXECUTION_PROTECTION,
            "SMEP",
        ),
        (
            leaf7.ebx & (1 << 20) != 0,
            Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION,
            "SMAP",
        ),
        (
            leaf7.ecx & (1 << 2) != 0,
            Cr4Flags::USER_MODE_INSTRUCTION_PREVENTION,
            "UMIP",
        ),
    ] {
        let list = if has { &mut on } else { &mut off };
        list.push(' ');
        list.push_str(name);
        if has {
            flags |= flag;
        }
    }
    // SAFETY: ядро не исполняет и не трогает страницы программы по её адресам
    // (см. выше); бит U у страниц ядра не ставится.
    unsafe { Cr4::update(|f| f.insert(flags)) };
    if off.is_empty() {
        log!("user", "cpu protection:{on}");
    } else {
        serial::record(
            Some(wsos_logrec::Level::Warning),
            "user",
            format_args!("cpu protection:{on}; WARNING: not supported:{off}"),
            &[],
        );
    }
}

/// Программа, встроенная при сборке (`WSOS_USER_INIT` — путь к ELF), запускается
/// после старта сервера, по процессу на имя из `WSOS_USER_INIT_NAME` (через
/// запятую). Для тестов этапов слоя Linux.
#[cfg(feature = "user-init")]
pub fn spawn_init(executor: &mut crate::executor::Executor) {
    static INIT: &[u8] = include_bytes!(env!("WSOS_USER_INIT"));
    let _ = executor;
    // Несколько имён через запятую — несколько процессов из одного ELF
    // (сценарии hostile рядом с приложением на сервере).
    for name in env!("WSOS_USER_INIT_NAME")
        .split(',')
        .filter(|n| !n.is_empty())
    {
        let restart = if RESTART {
            Restart::OnFailure
        } else {
            Restart::Never
        };
        crate::executor::spawn(supervise(name, None, restart, None, async move || {
            spawn_process(
                name,
                name,
                INIT,
                &[name],
                &["PATH=/bin", "HOME=/"],
                crate::apps::Policy::unrestricted(),
                &[],
            )
        }));
    }
    crate::apps::spawn_all();
}

#[cfg(not(feature = "user-init"))]
pub fn spawn_init(_executor: &mut crate::executor::Executor) {
    crate::apps::spawn_all();
}

/// Перезапуск программ `user-init` после падения (`WSOS_RESTART=0` при
/// сборке — выключен; так собирают тесты, где программа завершается
/// намеренно). У программ манифеста — ключ `restart`.
#[cfg_attr(not(feature = "user-init"), allow(dead_code))]
const RESTART: bool = match option_env!("WSOS_RESTART") {
    Some(v) => !(v.len() == 1 && v.as_bytes()[0] == b'0'),
    None => true,
};
/// Задержка перед перезапуском: 1 с, удваивается до минуты; если процесс
/// проработал дольше минуты, снова 1 с.
const RESTART_MIN_MS: u64 = 1_000;
const RESTART_MAX_MS: u64 = 60_000;
/// Как часто в паузе смотреть, не заменено ли поколение, мс.
const RESTART_POLL_MS: u64 = 100;

/// Программы, которые надзор держит запущенными при любом выходе, пока
/// ядро меняет им окружение (смена сертификата TLS: новый терминатор может
/// упасть с неподходящим ключом, и откату нужен следующий запуск даже при
/// `restart = false`).
static KEPT: IrqMutex<alloc::vec::Vec<String>> =
    IrqMutex::new("kept programs", alloc::vec::Vec::new());

/// Пока жив guard, программа `name` перезапускается после любого выхода.
pub fn keep_running(name: &str) -> KeepRunning {
    KEPT.lock().push(String::from(name));
    KeepRunning(String::from(name))
}

pub struct KeepRunning(String);

impl Drop for KeepRunning {
    fn drop(&mut self) {
        let mut kept = KEPT.lock();
        if let Some(i) = kept.iter().position(|n| *n == self.0) {
            kept.swap_remove(i);
        }
    }
}

fn kept(name: &str) -> bool {
    KEPT.lock().iter().any(|n| n == name)
}

/// Когда надзор запускает программу снова.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// После любого выхода: программа с портом или терминатор TLS — без
    /// неё сервис лежит (FAILURES П3, П4). Код 0 — тоже: Bun выходит с ним
    /// на `SIGTERM`.
    Always,
    /// После падения (код не 0); код 0 — намеренная остановка.
    OnFailure,
    /// Никогда (`restart = false` у программы без порта).
    Never,
}

/// Время последнего падения программы (выход не по просьбе), мкс с
/// загрузки; 0 — не падали. Для здоровья загрузки (`boot.rs`).
/// Машина штатно останавливается (`apps::stop_all`): надзор больше не
/// перезапускает программы.
static SHUTDOWN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn begin_shutdown() {
    SHUTDOWN.store(true, Ordering::Release);
}

pub fn shutting_down() -> bool {
    SHUTDOWN.load(Ordering::Acquire)
}

/// Цикл падений (FAILURES П6): столько падений одной программы за окно.
/// Пауза перезапуска растёт до 60 с и сбрасывается после минуты работы —
/// падение раз в 61 с иначе не видно ни в здоровье, ни в метриках.
const CRASH_LOOP_COUNT: usize = 5;
const CRASH_LOOP_WINDOW_US: u64 = 10 * 60 * 1_000_000;
/// Падения пореже — столько за сутки: программу роняют понемногу (перебор
/// адресов памяти, отказ по заказу), а цикл падений этого не видит.
#[cfg(not(feature = "short-trial"))]
const CRASH_DAY_COUNT: usize = 20;
#[cfg(feature = "short-trial")]
const CRASH_DAY_COUNT: usize = 7;
const CRASH_DAY_US: u64 = 24 * 3600 * 1_000_000;
/// Последние падения за сутки; у каждой программы — не больше
/// [`CRASH_DAY_COUNT`].
static CRASHES: IrqMutex<alloc::vec::Vec<Crash>> = IrqMutex::new("crashes", alloc::vec::Vec::new());
/// Число падений за сутки — и прошлых загрузок: программа, которая роняет
/// машину или перезагружается вместе с ней, иначе не дошла бы до
/// предупреждения.
static CRASH_DAYS: IrqMutex<crate::daily::Daily> =
    IrqMutex::new("crash days", crate::daily::Daily::new(CRASH_DAY_COUNT));
const CRASH_FILE: &str = "crashes";
/// Запись счёта уже идёт или ждёт: частые падения не ставят её в очередь.
static CRASH_SAVE: AtomicBool = AtomicBool::new(false);

/// Счёт прошлых загрузок — с тома.
pub fn load_crashes() {
    if !crate::volume::mounted() {
        return;
    }
    crate::executor::spawn(async {
        // До ключа хранилища файл не проверить.
        while crate::vaultkey::locked() {
            crate::timer::sleep_ms(500).await;
        }
        if let Some(data) = crate::volume::kernel_file(CRASH_FILE) {
            CRASH_DAYS.lock().restore(&data);
        }
    });
}

fn save_crashes() {
    if !crate::volume::mounted()
        || crate::vaultkey::locked()
        || CRASH_SAVE.swap(true, Ordering::AcqRel)
    {
        return;
    }
    crate::executor::spawn(async {
        // Без тома или на полном счёт — до перезагрузки.
        let _ = crate::volume::write_kernel_file(CRASH_FILE, || {
            CRASH_SAVE.store(false, Ordering::Release);
            CRASH_DAYS.lock().render(crate::daily::Now::read())
        })
        .await;
        CRASH_SAVE.store(false, Ordering::Release);
    });
}

/// Программы, которые падали и до идущей пробы выпуска ([`trial_begins`]).
static CRASHED_BEFORE: IrqMutex<alloc::vec::Vec<&'static str>> =
    IrqMutex::new("crashed before the trial", alloc::vec::Vec::new());

/// Падение программы (экземпляра).
#[derive(Clone, Copy)]
struct Crash {
    name: &'static str,
    at_us: u64,
    /// Поколение выпуска; `None` — программа вне поколений (терминатор TLS).
    generation: Option<u32>,
}

impl Crash {
    /// Падение программы, которая и сейчас в работе. Падение экземпляра
    /// ушедшего поколения о нынешнем ничего не говорит: иначе захваченная
    /// программа, упав несколько раз перед самой подменой, отменяла бы
    /// выпуск, который её лечит (аудит 2026-12-21, П-6).
    fn current(&self) -> bool {
        self.generation
            .is_none_or(|g| g == crate::apps::live() || crate::apps::kept(self.name, g))
    }
}

/// Имя программы без номера экземпляра: `app.1` → `app`.
fn program_of(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((program, k)) if k.bytes().all(|b| b.is_ascii_digit()) => program,
        _ => name,
    }
}

/// Начинается проба подменённого выпуска: кто падал и до неё — хотя бы
/// дважды за [`CRASH_LOOP_WINDOW_US`] (одно падение — ещё не привычка).
pub fn trial_begins() {
    let now = crate::time::uptime_us();
    let mut before = CRASHED_BEFORE.lock();
    before.clear();
    let crashes = CRASHES.lock();
    let recent = |c: &&Crash| now.saturating_sub(c.at_us) < CRASH_LOOP_WINDOW_US && c.current();
    for c in crashes.iter().filter(recent) {
        let name = program_of(c.name);
        let same = |c: &&Crash| program_of(c.name) == name;
        if !before.contains(&name) && crashes.iter().filter(recent).filter(same).count() >= 2 {
            before.push(name);
        }
    }
}

/// Падала ли программа и до идущей пробы.
pub fn crashed_before_trial(name: &str) -> bool {
    CRASHED_BEFORE.lock().contains(&program_of(name))
}

/// Последнее падение среди программ, которые сейчас в работе, не раньше
/// `within_us` назад: у каждой — имя и сколько прошло, мкс.
pub fn crashed_lately(within_us: u64) -> alloc::vec::Vec<(&'static str, u64)> {
    let now = crate::time::uptime_us();
    let mut out: alloc::vec::Vec<(&'static str, u64)> = alloc::vec::Vec::new();
    // Новые — в конце списка.
    for c in CRASHES.lock().iter().rev().filter(|c| c.current()) {
        let ago = now.saturating_sub(c.at_us);
        if ago < within_us && !out.iter().any(|(n, _)| *n == c.name) {
            out.push((c.name, ago));
        }
    }
    out
}

/// Падение `name`: ввело ли оно программу в цикл падений и стало ли за
/// сутки [`CRASH_DAY_COUNT`]-м.
fn note_crash(name: &'static str, generation: Option<u32>, now: u64) -> (bool, bool) {
    let day = {
        let mut days = CRASH_DAYS.lock();
        let at = crate::daily::Now::read();
        let day = days.count(name, at) + 1;
        days.add(name, at);
        day
    };
    save_crashes();
    let mut c = CRASHES.lock();
    c.retain(|c| now.saturating_sub(c.at_us) < CRASH_DAY_US);
    if c.iter().filter(|c| c.name == name).count() >= CRASH_DAY_COUNT
        && let Some(i) = c.iter().position(|c| c.name == name)
    {
        c.remove(i);
    }
    c.push(Crash {
        name,
        at_us: now,
        generation,
    });
    let recent =
        |c: &&Crash| c.name == name && now.saturating_sub(c.at_us) < CRASH_LOOP_WINDOW_US;
    (
        c.iter().filter(recent).count() == CRASH_LOOP_COUNT,
        day == CRASH_DAY_COUNT,
    )
}

/// Программы в цикле падений сейчас (по окну [`CRASH_LOOP_WINDOW_US`]).
pub fn crash_looping() -> alloc::vec::Vec<&'static str> {
    let now = crate::time::uptime_us();
    let c = CRASHES.lock();
    let mut out: alloc::vec::Vec<&'static str> = alloc::vec::Vec::new();
    let recent = |c: &&Crash| now.saturating_sub(c.at_us) < CRASH_LOOP_WINDOW_US && c.current();
    for x in c.iter().filter(recent) {
        if !out.contains(&x.name)
            && c.iter().filter(recent).filter(|c| c.name == x.name).count() >= CRASH_LOOP_COUNT
        {
            out.push(x.name);
        }
    }
    out
}

/// Остановленные программы, которым консоль велела запуститься (`start`).
static START_REQUESTS: IrqMutex<alloc::vec::Vec<String>> =
    IrqMutex::new("start requests", alloc::vec::Vec::new());
/// Остановленные программы (надзор ждёт `start`).
static STOPPED: IrqMutex<alloc::vec::Vec<String>> =
    IrqMutex::new("stopped programs", alloc::vec::Vec::new());

/// Команда консоли `start ПРОГРАММА`: `Err`, если такая программа не
/// остановлена (работает или её нет).
pub fn request_start(name: &str) -> Result<(), Refusal> {
    if !STOPPED.lock().iter().any(|n| n == name) {
        return Err(Code::Already.with("not stopped (running, restarting or no such program)"));
    }
    START_REQUESTS.lock().push(String::from(name));
    Ok(())
}

/// Остановленные программы (для `ps` и `status`).
pub fn stopped() -> alloc::vec::Vec<String> {
    STOPPED.lock().clone()
}

/// Ждёт `start` с консоли: остановка — не вечное состояние, но и не
/// перезапуск без спроса.
async fn wait_start(name: &str, over: impl Fn() -> bool) {
    // Второй `start` подряд достался бы этой остановке, и она не состоялась бы.
    START_REQUESTS.lock().retain(|n| n != name);
    STOPPED.lock().push(String::from(name));
    while !over() {
        {
            let mut req = START_REQUESTS.lock();
            if let Some(i) = req.iter().position(|n| n == name) {
                req.swap_remove(i);
                break;
            }
        }
        crate::timer::sleep_ms(500).await;
    }
    // Только своя запись: программа нового поколения с тем же именем могла
    // остановиться тоже.
    let mut stopped = STOPPED.lock();
    if let Some(i) = stopped.iter().position(|n| n == name) {
        stopped.remove(i);
    }
}

/// Запускает приложение и перезапускает его по `restart`. Остановленная
/// программа ждёт `start` с консоли. `generation` — поколение выпуска
/// экземпляра (этап 15): после подмены на ходу прежнее поколение не
/// перезапускается (`apps::retired`). `watch` — надзор кончается с карантином
/// программы (`quarantine.rs`).
pub async fn supervise(
    name: &'static str,
    watch: Option<crate::quarantine::Watch>,
    restart: Restart,
    generation: Option<u32>,
    start: impl AsyncFn() -> Result<Arc<Process>, elf::ElfError>,
) {
    let mut delay = RESTART_MIN_MS;
    let over = || watch.is_some_and(|w| w.over());
    // Поколение могут заменить и тогда, когда процесса нет: в паузе перед
    // перезапуском или пока программа ждёт `start`. Остановка поколения такой
    // программы не видит, а запуск после неё вернул бы прежний код и не дал бы
    // откатиться без перезагрузки.
    let replaced = || generation.is_some_and(|g| crate::apps::replaced(name, g));
    loop {
        if over() {
            return;
        }
        if replaced() {
            log!("user", "{name}: not started again (release replaced)");
            return;
        }
        let started = crate::time::uptime_us();
        let run = start().await;
        // Пока готовились файлы, поколение могли заменить или остановить:
        // остановка этого процесса ещё не видела.
        if let Ok(proc) = &run
            && (over()
                || replaced()
                || SHUTDOWN.load(Ordering::Acquire)
                || generation.is_some_and(|g| crate::apps::parked(name, g)))
        {
            proc.kill();
        }
        let (code, requested, generation_run) = match run {
            Ok(proc) => (
                proc.finished().await,
                proc.restart_requested(),
                Some((proc.policy.generation, proc.policy.name.clone())),
            ),
            Err(err) => {
                log!("user", "{name}: cannot start: {err}");
                (-1, false, None)
            }
        };
        if over() {
            log!("user", "{name}: stopped with code {code} (quarantine)");
            return;
        }
        if SHUTDOWN.load(Ordering::Acquire) {
            log!("user", "{name}: stopped with code {code} (shutting down)");
            core::future::pending::<()>().await;
        }
        if let Some(g) = generation
            && crate::apps::replaced(name, g)
        {
            log!(
                "user",
                "{name}: generation {g} stopped with code {code} (release replaced)"
            );
            return;
        }
        // Подмена выпуска освобождает память: экземпляр вернётся, если она
        // не удастся.
        if let Some(g) = generation
            && crate::apps::parked(name, g)
        {
            // Копии держат место, пока программа ждёт.
            crate::fs::clear_own(g, name).await;
            while crate::apps::parked(name, g) && !crate::apps::replaced(name, g) && !over() {
                crate::timer::sleep_ms(100).await;
            }
            if crate::apps::replaced(name, g) {
                return;
            }
            if SHUTDOWN.load(Ordering::Acquire) {
                core::future::pending::<()>().await;
            }
            continue;
        }
        // Свои файлы в /tmp — до следующего запуска (FAILURES П10).
        if let Some((g, program)) = generation_run {
            let gone = crate::fs::clean_tmp(g, name).await;
            if !program.is_empty() {
                crate::fs::clear_tmp(g, &program, || !program_alive(&program, g)).await;
            }
            if gone > 0 {
                log!("user", "{name}: removed {gone} files it left in /tmp");
            }
        }
        if requested {
            log!("user", "{name}: restarting on request");
            continue;
        }
        if code != 0 {
            let now = crate::time::uptime_us().max(1);
            let (looping, daily) = note_crash(name, generation, now);
            if daily {
                log!(
                    "user",
                    "WARNING: {name}: {CRASH_DAY_COUNT} crashes in 24 hours (log, ssh HOST ps)"
                );
                crate::audit::record("crash-day", name);
            }
            if looping {
                log!(
                    "user",
                    "WARNING: {name} is in a crash loop: {CRASH_LOOP_COUNT} crashes in {} min (log, ssh HOST boot)",
                    CRASH_LOOP_WINDOW_US / 60_000_000
                );
                crate::audit::record("crash-loop", name);
            }
        }
        let again = match restart {
            Restart::Always => true,
            Restart::OnFailure => code != 0,
            Restart::Never => false,
        };
        if !kept(name) && !again {
            let hint = match restart {
                Restart::OnFailure => " (restart_always = true restarts it after code 0 too)",
                _ => "",
            };
            log!(
                "user",
                "{name}: stopped with code {code}; ssh HOST start {name} starts it{hint}"
            );
            crate::audit::record("stopped", &alloc::format!("{name} code {code}"));
            wait_start(name, || over() || replaced()).await;
            if over() || replaced() {
                return;
            }
            log!("user", "{name}: starting on request");
            crate::audit::record("start-console", name);
            delay = RESTART_MIN_MS;
            continue;
        }
        if crate::time::uptime_us() - started > RESTART_MAX_MS * 1000 {
            delay = RESTART_MIN_MS;
        }
        metrics::USER_RESTARTS.inc();
        // Падение — предупреждение: о нём говорят `log warnings` и `notify`.
        serial::record(
            (code != 0).then_some(wsos_logrec::Level::Warning),
            "user",
            format_args!("{name}: exited with code {code}, restarting in {delay} ms"),
            &[],
        );
        crate::audit::record("restart", &alloc::format!("{name} code {code}"));
        // Частями: возврат к этому поколению заводит новый надзор, и прежний
        // должен кончиться раньше.
        let until = crate::time::uptime_us() + delay * 1000;
        while crate::time::uptime_us() < until && !over() && !replaced() {
            crate::timer::sleep_ms(delay.min(RESTART_POLL_MS)).await;
        }
        delay = (delay * 2).min(RESTART_MAX_MS);
    }
}

/// Предел потоков процесса (`clone` сверх него — `EAGAIN`, как при
/// RLIMIT_NPROC в Linux).
pub const MAX_THREADS: u32 = 256;
/// Оценка кучи ядра на поток (задача исполнителя с состоянием вызова,
/// XSAVE, сигналы) для проверки запаса перед `clone`.
pub const THREAD_HEAP: u64 = 32 * 1024;

/// Флаг IF и обязательный бит 1 регистра RFLAGS.
const RFLAGS_USER: u64 = 0x202;

/// Общее состояние потоков процесса.
/// Живые процессы (для консоли: `ps`, `syscalls`).
/// Изменения через отображения MAP_SHARED всех процессов — в карты
/// изменённых страниц файлов (перед фиксацией тома, FAILURES Х6).
pub async fn harvest_shared() {
    let all: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .collect();
    for p in all {
        let mut at = 0;
        loop {
            {
                let mut space = p.space.lock();
                let Some(piece) = space.next_shared(at) else {
                    break;
                };
                space.harvest(piece.start(), piece.end());
                at = piece.end();
            }
            yield_now().await;
        }
    }
}

/// Файл `file` стал короче: его страницы с номера `from` — из отображений
/// MAP_SHARED всех процессов. Порциями, уступая между ними процессор: сколько
/// раз файл отображён, решает программа.
pub async fn revoke_pages(file: &crate::fs::MemFile, from: u64) {
    for p in alive() {
        let mut at = Some(0);
        while let Some(next) = at {
            at = p.space.lock().revoke(file, from, next);
            if at.is_some() {
                yield_now().await;
            }
        }
    }
}

/// Живой процесс с наименьшим номером больше `pid`; `true` — таких нет, и
/// отсчёт начат сначала.
fn after(pid: u32) -> (alloc::sync::Weak<Process>, bool) {
    // Ссылки отпускаются без лока: последняя из них освобождает процесс.
    let all: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .collect();
    let next = |from: u32| {
        all.iter()
            .filter(|p| p.pid > from)
            .min_by_key(|p| p.pid)
            .map(Arc::downgrade)
    };
    match next(pid) {
        Some(found) => (found, false),
        None => (next(0).unwrap_or_default(), true),
    }
}

static PROCESSES: IrqMutex<alloc::vec::Vec<alloc::sync::Weak<Process>>> =
    IrqMutex::new("processes", alloc::vec::Vec::new());

/// Строка о каждом живом процессе: `f(процесс)`.
/// Вызов вне профиля (FAILURES П7). `true` — завершить процесс:
/// - снятый печатью вызов — `ENOSYS`, процесс жив; кроме `listen` и
///   `memfd_create` и `seal strict` с консоли;
/// - вне профиля вообще — завершение, а на пробе выпуска — `ENOSYS` и запись
///   (режим «только в лог», решение владельца 13 декабря 2026): трасса
///   идёт в следующий выпуск.
///
/// В лог и журнал — первый раз на номер у процесса.
fn deny(
    proc: &Process,
    profile: &str,
    (nr, args): (u64, [u64; 2]),
    sealed: bool,
    bit: Option<(usize, u64)>,
) -> bool {
    use core::sync::atomic::Ordering;
    let name = wsos_manifest::profile::name(nr).unwrap_or("?");
    let by_seal = sealed && proc.policy.profile.dropped_by_seal(nr, args);
    let fatal = if by_seal {
        wsos_manifest::profile::SEAL_FATAL.contains(&name)
            || proc.seal_strict.load(Ordering::Acquire)
    } else {
        !crate::release::trial_running()
    };
    metrics::USER_SYSCALL_DENIED.inc();
    if by_seal {
        metrics::USER_SEAL_DENIED.inc();
    } else if !fatal && !proc.policy.is_check() {
        crate::boot::trial_denial(&proc.policy.name, crate::boot::TrialDenial::Syscall);
    }
    let first =
        bit.is_none_or(|(w, m)| proc.denied_logged[w].fetch_or(m, Ordering::Relaxed) & m == 0);
    if fatal || first {
        let act = if fatal { crate::breach::Act::Syscall } else { crate::breach::Act::Sealed };
        crate::breach::report(proc, act, &alloc::format!("{name} ({nr})"));
        let what = match (fatal, by_seal) {
            (true, _) => "killed",
            (false, true) => "ENOSYS",
            (false, false) => "ENOSYS (trial release: logged only; add it to the profile)",
        };
        serial::record(
            Some(wsos_logrec::Level::Warning),
            "user",
            format_args!(
                "{}[{}]: syscall {nr} ({name}) is outside profile {profile}{}: {what}{}",
                proc.name,
                proc.pid,
                if sealed { " (sealed)" } else { "" },
                proc.policy.profile.hint(nr)
            ),
            &[],
        );
        crate::audit::record(
            "profile-denied",
            &alloc::format!(
                "{} syscall {nr} ({name}){}{}",
                proc.name,
                if sealed { " sealed" } else { "" },
                if fatal { "" } else { " enosys" }
            ),
        );
    }
    fatal
}

pub fn each_process(mut f: impl FnMut(&Process)) {
    let list: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .collect();
    for p in list.iter().filter(|p| p.state.lock().finished.is_none()) {
        f(p);
    }
}

/// Живой процесс по имени (программа манифеста).
/// Сигнал процессу от ядра (`signal::post_kernel`).
pub fn post_signal(proc: &Process, sig: u32) {
    signal::post_kernel(proc, sig);
}

/// Строки `census_*` в `metrics` (`mem-profile`): перепись памяти процессов.
#[cfg(feature = "mem-profile")]
pub fn census(out: &mut alloc::string::String) {
    use core::fmt::Write as _;
    let list: alloc::vec::Vec<Arc<Process>> =
        PROCESSES.lock().iter().filter_map(|p| p.upgrade()).collect();
    let kinds = ["reads", "writes", "kernel_reads", "kernel_writes"];
    for (kind, n) in kinds.iter().zip(&vm::ANON_FAULTS) {
        let n = n.load(core::sync::atomic::Ordering::Relaxed);
        let _ = writeln!(out, "census_anon_first_{kind} {n}");
    }
    for p in list {
        let c = p.space.lock().census();
        let _ = writeln!(
            out,
            "census {}:{} areas={} pages={} tables={} image={} anon={} zero={} clean={} copies={} copies_clean={} blocks={} block_pages={} half={} full={}",
            p.name, p.pid, c.areas, c.pages, c.tables, c.image, c.anon, c.anon_zero, c.anon_clean,
            c.copies, c.copies_clean, c.blocks, c.block_pages, c.blocks_half, c.blocks_full
        );
    }
}

pub fn find_process(name: &str) -> Option<Arc<Process>> {
    // Во время подмены выпуска на ходу (этап 15) под именем два процесса:
    // сначала — поколения в работе.
    let live = crate::apps::live();
    let all: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|p| p.name == name && p.state.lock().finished.is_none())
        .collect();
    all.iter()
        .find(|p| p.policy.generation == live)
        .or(all.first())
        .cloned()
}

/// Все живые процессы, во всех поколениях.
pub fn alive() -> alloc::vec::Vec<Arc<Process>> {
    PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|p| p.state.lock().finished.is_none())
        .collect()
}

/// Живой процесс `name` поколения выпуска `generation`.
pub fn find_process_in(name: &str, generation: u32) -> Option<Arc<Process>> {
    PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .find(|p| {
            p.name == name && p.policy.generation == generation && p.state.lock().finished.is_none()
        })
}

/// Завершает все процессы поколения выпуска `generation` (`SIGKILL`).
/// `keep` — программы, которые остаются работать.
pub fn kill_generation(generation: u32, keep: &[String]) {
    let all: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .collect();
    for p in all
        .iter()
        .filter(|p| p.policy.generation == generation && p.state.lock().finished.is_none())
        .filter(|p| !keep.contains(&p.policy.name))
    {
        p.kill();
    }
}

/// Завершает процессы с этими именами во всех поколениях (`SIGKILL`) и ждёт
/// конца каждого (карантин). Число — процессов.
pub async fn kill_named(names: &[String]) -> usize {
    let all: alloc::vec::Vec<Arc<Process>> = PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|p| names.iter().any(|n| *n == p.name) && p.state.lock().finished.is_none())
        .collect();
    for p in &all {
        p.kill();
    }
    for p in &all {
        p.finished().await;
    }
    all.len()
}

/// Есть ли живые процессы программы `program` поколения `generation`.
fn program_alive(program: &str, generation: u32) -> bool {
    PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .any(|p| {
            p.policy.name == program
                && p.policy.generation == generation
                && p.state.lock().finished.is_none()
        })
}

/// Есть ли живые процессы поколения выпуска `generation`.
/// Программы `keep` не в счёт.
pub fn generation_alive(generation: u32, keep: &[String]) -> bool {
    PROCESSES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .any(|p| {
            p.policy.generation == generation
                && p.state.lock().finished.is_none()
                && !keep.contains(&p.policy.name)
        })
}

impl Process {
    /// Поток `tid` входит в `epoll_wait` на `epfd`. Цикл событий — у главного
    /// потока (у Bun он исполняет JavaScript); остальные со своим epoll
    /// (сборщик мусора, JIT, клиент HTTP) не в счёт. Если же в epoll главного
    /// потока входит и другой поток (Go: опрос сети делает любой поток, а
    /// главный, опросив раз, спит в futex), цикл ничей — следить не за кем.
    /// Только атомики: зовётся и на AP.
    pub fn loop_enter(&self, tid: u32, epfd: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        let id = epfd.wrapping_add(1);
        if tid == self.pid {
            self.loop_epfd.store(id, Relaxed);
        } else if self.loop_epfd.load(Relaxed) == id {
            self.loop_shared.store(true, Relaxed);
        } else {
            return;
        }
        self.loop_busy_since.store(0, Relaxed);
    }

    /// Поток `tid` вышел из `epoll_wait` — цикл событий снова занят.
    pub fn loop_leave(&self, tid: u32) {
        if tid == self.pid && !self.loop_shared.load(core::sync::atomic::Ordering::Relaxed) {
            self.loop_busy_since.store(
                crate::time::uptime_us().max(1),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    /// Сколько (мкс) цикл событий главного потока не возвращался в
    /// `epoll_wait`; 0 — ждёт в нём (свободен) или его нет (программа не
    /// на `epoll`).
    pub fn loop_stalled_us(&self, now: u64) -> u64 {
        match self
            .loop_busy_since
            .load(core::sync::atomic::Ordering::Relaxed)
        {
            0 => 0,
            since => now.saturating_sub(since),
        }
    }

    /// Срок `setitimer(ITIMER_PROF)` прошёл, сигнал ещё не послан.
    fn prof_expired(&self) -> bool {
        self.prof.expired(self.cpu_us.load(Ordering::Relaxed))
    }

    /// Что делают потоки — для лога о застрявшем цикле событий и `syscalls`: «поток вызов
    /// сколько», главный — первым.
    pub fn describe_calls(&self, now: u64) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for t in self.threads.lock().iter().take(48) {
            let (call, us) = t.at(now);
            let name = match call {
                Some(nr) => wsos_manifest::profile::name(nr).unwrap_or("?"),
                None => "running",
            };
            let sep = if out.is_empty() { "" } else { ", " };
            let _ = write!(out, "{sep}{} {name} {} ms", t.tid, us / 1000);
        }
        out
    }

    pub fn finished_code(&self) -> Option<i32> {
        self.state.lock().finished
    }

    /// Отметить, что следующий выход — ради перезапуска (мягкая остановка,
    /// `apps.rs`): надзор запустит программу сразу и не сочтёт выход
    /// падением, каким бы ни был код.
    pub fn request_restart(&self) {
        self.restart_requested.store(true, Ordering::Release);
    }

    /// Программа начала слушать свой порт.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Завершение по сроку (задание дольше `timeout_s`): как SIGKILL.
    pub fn kill(&self) {
        self.note_ended();
        self.exit_group(128 + 9);
    }

    /// Просьба ядра завершиться: `SIGTERM`.
    pub fn ask_to_stop(&self) {
        self.note_ended();
        const SIGTERM: u32 = 15;
        signal::post_kernel(self, SIGTERM);
    }

    /// Дальше процесс завершается по решению ядра. Уже выходящий — сам.
    fn note_ended(&self) {
        if self.state.lock().exit_code.is_none() {
            self.ended_by_kernel.store(true, Ordering::Release);
        }
    }

    fn ended_by_kernel(&self) -> bool {
        self.ended_by_kernel.load(Ordering::Acquire)
    }

    fn restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::Acquire)
    }

    /// Потоков сейчас и предел.
    fn thread_limit(&self) -> (u32, u32) {
        let most = MAX_THREADS.min(self.policy.budget.threads);
        (self.threads(), most)
    }

    pub fn threads(&self) -> u32 {
        self.state.lock().threads
    }

    /// Номера вызовов, которые процесс делал.
    pub fn syscalls_used(&self) -> String {
        self.syscalls.used()
    }

    /// Самые частые вызовы процесса: «номер×число».
    pub fn syscalls_top(&self, n: usize) -> String {
        self.syscalls.top(n)
    }

    /// Время главного потока по категориям (мс) и самые долгие по сумме
    /// вызовы на CPU 0 (`номер×число/мс`).
    pub fn main_time_text(&self) -> String {
        use core::fmt::Write as _;
        let mut s = String::new();
        for (i, name) in MAIN_TIME.iter().enumerate() {
            let _ = write!(
                s,
                "{}{name} {}",
                if i == 0 { "" } else { ", " },
                self.main_time[i].load(Ordering::Relaxed) / 1000
            );
        }
        let mut calls: alloc::vec::Vec<(u64, (u64, u64))> = self
            .main_calls
            .lock()
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        calls.sort_by_key(|c| core::cmp::Reverse(c.1.1));
        s.push_str("\n  main thread calls on CPU 0:");
        for (nr, (n, us)) in calls.iter().take(12) {
            let _ = write!(s, " {nr}x{n}/{}ms", us / 1000);
        }
        s
    }

    /// Программа начала слушать свой порт: дальше — трасса вызовов после
    /// старта; с `seal` — запечатывание.
    pub fn mark_ready(&self, seal: bool) {
        use core::sync::atomic::Ordering;
        if self.ready.swap(true, Ordering::AcqRel) {
            return;
        }
        if seal && let Some(p) = &self.policy.sealed {
            self.sealed.store(true, Ordering::Release);
            log!(
                "user",
                "{}[{}]: listening: sealed: profile {} {} -> {} calls, files read-only outside {} and /tmp",
                self.name,
                self.pid,
                p.name,
                self.policy.profile.count().unwrap_or(0),
                p.count().unwrap_or(0),
                crate::volume::MOUNT
            );
            crate::audit::record("seal", &alloc::format!("{}[{}]", self.name, self.pid));
        } else {
            log!(
                "user",
                "{}[{}]: listening: calls after start are logged",
                self.name,
                self.pid
            );
        }
    }

    pub fn is_sealed(&self) -> bool {
        self.sealed.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Вызовы после старта (номера).
    pub fn calls_after_ready(&self) -> alloc::vec::Vec<u64> {
        (0..512u64)
            .filter(|&nr| {
                self.after_ready[(nr / 64) as usize].load(core::sync::atomic::Ordering::Relaxed)
                    & (1 << (nr % 64))
                    != 0
            })
            .collect()
    }
}

pub struct Process {
    /// [`Self::http_slot`].
    http_slot: core::sync::atomic::AtomicU8,
    /// Сужение печати с консоли (`sealing.rs`): снятые исключения
    /// `seal_keep` (биты номеров) и «завершать, а не `ENOSYS`».
    pub seal_dropped: [core::sync::atomic::AtomicU64; 8],
    pub seal_strict: core::sync::atomic::AtomicBool,
    /// `umask`: права, которых не получают новые файлы и каталоги.
    pub umask: core::sync::atomic::AtomicU32,
    /// Вызовы вне профиля, уже записанные в лог (`ENOSYS` пишется один раз
    /// на номер).
    denied_logged: [core::sync::atomic::AtomicU64; 8],
    /// Отчёт о падении уже записан (`crash.rs`).
    crashed: core::sync::atomic::AtomicBool,
    /// Счёт файлов процесса в `/tmp` (FAILURES П10, `fs::tmp_owner`).
    pub tmp: Arc<crate::fs::TmpOwner>,
    pub pid: u32,
    pub started_us: u64,
    pub name: String,
    /// Путь исполняемого файла (`/proc/self/exe`).
    pub exe: String,
    pub space: IrqMutex<AddressSpace>,
    pub state: IrqMutex<ProcState>,
    /// Куча программы (`brk`). Свой замок, а не [`ProcState`]: под ним с
    /// других ядер уходят потоки процесса, а они в ядре ждут `state`.
    pub brk: IrqMutex<Brk>,
    pub files: IrqMutex<files::FdTable>,
    /// Потоки, ждущие в системном вызове: выход процесса прерывает ожидание.
    exit_waiters: poll::Waiters,
    /// Действия сигналов (`rt_sigaction`).
    actions: signal::Actions,
    /// Сигнальные состояния живых потоков (для `kill`, `tgkill`).
    threads: signal::ThreadList,
    /// Куча ядра, занятая объектами процесса (`budget.rs`).
    pub heap: Arc<budget::HeapBudget>,
    /// Какой epoll на какой подписан (`poll.rs`).
    pub epoll_nesting: poll::Nesting,
    /// Вызовы процесса по номерам (лог при выходе).
    syscalls: syscall::Counts,
    /// Об отказе `inotify` в логе уже сказано.
    watch_refused: core::sync::atomic::AtomicBool,
    /// Прочитано и записано (`/proc/self/io`).
    io: io::Io,
    /// Из них выполненные CPU 0: поток ради них уходит со своего ядра.
    syscalls_bsp: syscall::Counts,
    /// Что процессу можно (манифест, `apps.rs`).
    pub policy: crate::apps::Policy,
    /// Ядро завершило процесс, чтобы запустить снова (`restart` с консоли,
    /// новый сертификат TLS): надзор перезапускает его сразу и независимо
    /// от `restart` манифеста — это не падение.
    restart_requested: core::sync::atomic::AtomicBool,
    /// Процесс завершает ядро: срок задания, карантин, брошенный запрос,
    /// остановка. В отчёт о падениях ([`crash`]) это не идёт.
    ended_by_kernel: core::sync::atomic::AtomicBool,
    /// `state.exit_code` задан: читается без лока на каждом шаге потока.
    exiting: core::sync::atomic::AtomicBool,
    /// Время процессора всех потоков, мкс (`CLOCK_PROCESS_CPUTIME_ID`).
    pub cpu_us: core::sync::atomic::AtomicU64,
    /// Таймер этого времени (`setitimer(ITIMER_PROF)`).
    prof: itimer::ProfTimer,
    /// Таймеры POSIX (`timer_create`).
    timers: IrqMutex<posix_timer::Timers>,
    /// Бюджет процессора программы (общий для её процессов, `cpu.rs`).
    pub cpu: Arc<cpu::CpuBudget>,
    /// Бюджет сети программы, один на все её процессы.
    pub net: Arc<netbudget::NetBudget>,
    /// С какого времени (мкс) главный поток вне `epoll_wait` — его цикл
    /// событий не оборачивается; 0 — ждёт в нём или ещё ни разу не входил
    /// (аудит F8, [`Process::loop_stalled_us`]).
    loop_busy_since: core::sync::atomic::AtomicU64,
    /// epoll цикла главного потока (номер + 1; 0 — ещё не входил) и вошёл ли
    /// в него другой поток ([`Process::loop_enter`]).
    loop_epfd: core::sync::atomic::AtomicU64,
    loop_shared: core::sync::atomic::AtomicBool,
    /// Куда идёт время главного потока (он исполняет JavaScript у Bun), мкс:
    /// [`MAIN_TIME`] по категориям и вызовы на CPU 0 по номерам (число, мкс).
    main_time: [core::sync::atomic::AtomicU64; MAIN_TIME.len()],
    main_calls: IrqMutex<alloc::collections::BTreeMap<u64, (u64, u64)>>,
    /// Программа начала слушать свой порт (`apps.rs`): с этого момента
    /// первый вызов каждого номера пишется в лог (трасса для профиля после
    /// старта, [`wsos_manifest::profile::BUN_STARTUP_ONLY`]).
    ready: core::sync::atomic::AtomicBool,
    after_ready: [core::sync::atomic::AtomicU64; 8],
    /// Порт экземпляра за входной точкой, который слушает процесс; 0 — нет.
    pub instance_port: core::sync::atomic::AtomicU16,
    /// Изменило ли задание данные.
    pub changes: changes::Changes,
    /// Запечатан (`seal` манифеста): профиль — `policy.sealed`, файлы вне
    /// `/data` и `/tmp` — только чтение. Обратно нельзя.
    sealed: core::sync::atomic::AtomicBool,
    /// Последним: поля сбрасываются по порядку, файлы и память уже отпущены.
    _db_shared: dbfile::Sweep,
}

impl Drop for Process {
    fn drop(&mut self) {
        locks::exited(self.pid);
    }
}

/// Начало и текущий конец кучи программы (`brk`).
pub struct Brk {
    pub start: u64,
    pub end: u64,
}

pub struct ProcState {
    /// Код выхода, когда процесс завершается (`exit_group`, исключение,
    /// выход последнего потока). Потоки, увидев его, заканчиваются.
    pub exit_code: Option<i32>,
    /// Живые потоки.
    pub threads: u32,
    /// Код последнего `exit` потока: код процесса, если не было `exit_group`.
    pub last_code: i32,
    /// Код выхода, когда завершился последний поток (`Process::finished`).
    pub finished: Option<i32>,
    /// Незаконченная строка вывода программы (stdout/stderr идут в лог) и
    /// сколько её байт уже не поместилось в [`OUT_LINE`].
    pub out_line: [Vec<u8>; 2],
    pub out_cut: [usize; 2],
    /// Свой запас строк вывода (FAILURES П11); подавленные с последней
    /// выведенной.
    pub out_lines: Lines,
    pub out_suppressed: wsos_logrec::Notice,
}

/// Строк вывода программы в лог: в секунду и запас (FAILURES П11) — одна
/// программа не заливает лог, строки ядра и безопасности не теряются. Столько
/// есть у каждой всегда.
const OUT_LINES_PER_S: u64 = 50;
const OUT_LINES_BURST: u64 = 200;
/// Сверх того — на все программы вместе, в секунду и запас: журнал запросов
/// сервера не теряется, пока соседи молчат. Больше не вместило бы кольцо
/// (`serial::RING_SIZE`).
const OUT_SPARE: u64 = 500;
static SPARE_LINES: IrqMutex<Lines> = IrqMutex::new(
    "spare log lines",
    Lines {
        left: OUT_SPARE * LINE,
        at_us: 0,
    },
);
/// Длинная строка стоит как несколько по столько байт.
const OUT_LINE_UNIT: usize = 200;
/// Строка в счёте [`Lines`].
const LINE: u64 = 1_000_000;
/// Строка длиннее обрезается.
const OUT_LINE: usize = 4096;

/// Сколькими строками считается строка в `len` байт.
pub fn line_price(len: usize) -> u64 {
    1 + (len / OUT_LINE_UNIT) as u64
}

/// Запас строк: в миллионных строки (в тысячных пополнение за несколько мкс
/// округлялось до нуля, и пишущий без остановки не получал ничего), и когда
/// пополнялся, мкс.
pub struct Lines {
    left: u64,
    at_us: u64,
}

impl Lines {
    fn take(&mut self, lines: u64, per_s: u64, most: u64) -> bool {
        let now = crate::time::uptime_us();
        let refill = now.saturating_sub(self.at_us).saturating_mul(per_s);
        self.left = self.left.saturating_add(refill).min(most * LINE);
        self.at_us = now;
        let left = self.left.checked_sub(LINE * lines);
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }
}

/// Стандартный поток вывода программы.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Out = 0,
    Err = 1,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Out => "stdout",
            Stream::Err => "stderr",
        }
    }
}

impl Process {
    /// Выводит байты программы в лог построчно; `stream` — `stdout` или
    /// `stderr`, строки у них отдельные.
    ///
    /// Замок состояния — на порцию, а не на всю запись: её размер выбирает
    /// программа. Запас строк кончился — остальные до конца записи только
    /// считаются.
    fn output(&self, stream: Stream, bytes: &[u8]) {
        const PART: usize = 4096;
        let mut dry = false;
        for part in bytes.chunks(PART) {
            self.output_part(stream, part, &mut dry);
        }
    }

    fn output_part(&self, stream: Stream, bytes: &[u8], dry: &mut bool) {
        let mut st = self.state.lock();
        for &b in bytes {
            let line = &mut st.out_line[stream as usize];
            if b == b'\n' && *dry {
                line.clear();
                st.out_cut[stream as usize] = 0;
                st.out_suppressed.add();
                metrics::USER_LOG_SUPPRESSED.inc();
            } else if b == b'\n' {
                let mut line = core::mem::take(line);
                let cut = core::mem::take(&mut st.out_cut[stream as usize]);
                if cut > 0 {
                    line.extend_from_slice(alloc::format!("... ({cut} more bytes)").as_bytes());
                }
                *dry = !self.output_line(&mut st, stream, &line);
            } else if line.len() < OUT_LINE {
                line.push(b);
            } else {
                st.out_cut[stream as usize] += 1;
            }
        }
    }

    /// `lines` строк из запаса программы, а кончился — при `spare` из общего;
    /// `false` — нет и там.
    fn take_lines(st: &mut ProcState, lines: u64, spare: bool) -> bool {
        let taken = st.out_lines.take(lines, OUT_LINES_PER_S, OUT_LINES_BURST)
            || spare && SPARE_LINES.lock().take(lines, OUT_SPARE, OUT_SPARE);
        if !taken {
            st.out_suppressed.add();
            metrics::USER_LOG_SUPPRESSED.inc();
        }
        taken
    }

    /// Можно ли ядру написать `lines` строк о действии, которое программа
    /// может повторять: из её же запаса строк, но не из общего.
    pub fn may_log(&self, lines: u64) -> bool {
        Self::take_lines(&mut self.state.lock(), lines, false)
    }

    /// Незаконченные строки вывода — в [`crate::apps::Policy::capture`].
    pub fn end_output(&self) {
        let Some(report) = &self.policy.capture else { return };
        let lines = core::mem::take(&mut self.state.lock().out_line);
        for (i, line) in lines.iter().enumerate().filter(|(_, l)| !l.is_empty()) {
            report.lock().line(i == Stream::Err as usize, line);
        }
    }

    /// `false` — запас строк программы кончился.
    fn output_line(&self, st: &mut ProcState, stream: Stream, line: &[u8]) -> bool {
        if let Some(report) = &self.policy.capture {
            report.lock().line(stream == Stream::Err, line);
            return true;
        }
        if !Self::take_lines(st, line_price(line.len()), true) {
            return false;
        }
        if let Some(suppressed) = st.out_suppressed.due(crate::time::uptime_us()) {
            log!(
                "user",
                "{}[{}]: ({suppressed} lines suppressed: more than {OUT_LINES_PER_S} a second and the {OUT_SPARE} that all programs share; a line counts once per {OUT_LINE_UNIT} bytes)",
                self.name,
                self.pid
            );
        }
        use wsos_logrec::{Level, PID, PROGRAM, STREAM};
        serial::record(
            Some(Level::Info),
            "user",
            format_args!("{}", String::from_utf8_lossy(line)),
            &[
                (PROGRAM, self.name.as_str().into()),
                (PID, u64::from(self.pid).into()),
                (STREAM, stream.name().into()),
            ],
        );
        true
    }

    /// Ждёт, пока завершится последний поток; код выхода процесса.
    pub fn finished(&self) -> impl core::future::Future<Output = i32> + '_ {
        core::future::poll_fn(move |cx| {
            if let Some(code) = self.state.lock().finished {
                return core::task::Poll::Ready(code);
            }
            self.exit_waiters.register(cx.waker());
            match self.state.lock().finished {
                Some(code) => core::task::Poll::Ready(code),
                None => core::task::Poll::Pending,
            }
        })
    }

    /// Общий у экземпляров и потоков одной программы: номер её счёта
    /// процессора.
    fn program_id(&self) -> u64 {
        self.cpu.id
    }

    /// Процесс HTTP входной точки: только ему доступны вызовы
    /// `gateway::ring3`.
    /// Место процесса HTTP (`gateway::ring3::Slot`).
    pub fn http_slot(&self) -> usize {
        self.http_slot.load(core::sync::atomic::Ordering::Relaxed).into()
    }

    pub fn is_http(&self) -> bool {
        self.policy.is_http()
    }

    fn exiting(&self) -> bool {
        self.exiting.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Завершает процесс с кодом `code` (если он ещё не завершается) и будит
    /// потоки, ждущие на futex, чтобы они увидели выход.
    fn exit_group(&self, code: i32) {
        {
            let mut st = self.state.lock();
            if st.exit_code.is_none() {
                st.exit_code = Some(code);
            }
            self.exiting
                .store(true, core::sync::atomic::Ordering::Release);
        }
        futex::wake_all(self.pid);
        locks::exited(self.pid);
        self.exit_waiters.wake_all();
    }

    /// Будит `waker`, когда процесс начнёт завершаться.
    fn register_exit(&self, waker: &core::task::Waker) {
        self.exit_waiters.register(waker);
    }
}

/// Поток: свои регистры, TLS, FPU и `tid`; общий процесс.
pub struct Thread {
    pub tid: u32,
    pub proc: Arc<Process>,
    pub ctx: UserContext,
    fpu: fpu::FpuState,
    /// `CLONE_CHILD_CLEARTID` / `set_tid_address`: при выходе потока сюда
    /// записывается 0 и будится futex (так ждёт `pthread_join`).
    pub clear_child_tid: u64,
    /// Голова списка мьютексов потока (`set_robust_list`); 0 — нет.
    pub robust_list: u64,
    /// Имя потока (`PR_SET_NAME`).
    pub comm: [u8; 16],
    /// Поток вызвал `exit` (только себя).
    pub exited: bool,
    /// Маска и ожидающие сигналы (общая часть, см. `signal.rs`).
    pub sig: Arc<signal::ThreadSig>,
    pub altstack: signal::AltStack,
    /// Маска до `rt_sigsuspend`: вернётся через кадр сигнала.
    pub saved_mask: Option<u64>,
    /// Номер вызова, ожидание в котором прервал сигнал (для перезапуска).
    pub interrupted: Option<u64>,
    /// Дескрипторы и файлы ждущего вызова: повтор операции после ожидания
    /// берёт эти файлы, а не то, что теперь под номерами.
    pub pinned: files::Pinned,
    /// Срок вызова, который уже ждал на другом ядре ([`fast::Wait`]), мкс от
    /// старта: на CPU 0 он не начинается заново.
    pub deadline: Option<u64>,
    /// Сколько байт вызов уже записал до ожидания: сигнал обрывает его
    /// короткой записью, а не `EINTR` — повтор записал бы их ещё раз.
    pub written: u64,
    /// Вызов записал в файл, открытый с `O_DSYNC`: ответ — после фиксации.
    pub durable: core::sync::atomic::AtomicBool,
    /// Куча ядра под поток, записанная на процесс.
    _heap: budget::Charge,
    /// Время процессора потока, мкс (`CLOCK_THREAD_CPUTIME_ID`).
    pub cpu_us: u64,
    /// Последнее исключение, отданное обработчику сигнала программы: если
    /// после него процесс завершит сигнал (обработчик вернул действие по
    /// умолчанию и повторил сигнал — так делают Python, Node, Go), отчёт
    /// называет исключение, а не только номер сигнала.
    pub last_fault: Option<Fault>,
}

/// Исключение программы для отчёта о падении.
#[derive(Clone, Copy)]
pub struct Fault {
    vector: u8,
    error: u64,
    cr2: u64,
    rip: u64,
    rsp: u64,
    rbp: u64,
    /// Сигнал, которым исключение стало для программы.
    sig: u32,
}

/// Страницу по обращению взять неоткуда: процесс завершается, как OOM в Linux.
/// Программа это не перехватывает — продолжить она всё равно не может.
fn out_of_memory(t: &Thread, error: u64, cr2: u64) {
    let proc = &t.proc;
    let fault = Fault {
        vector: 14,
        error,
        cr2,
        rip: t.ctx.rip,
        rsp: t.ctx.rsp,
        rbp: t.ctx.gprs.rbp,
        sig: signal::SIGKILL,
    };
    let (used, limit) = proc.space.lock().pages();
    let mut cause = alloc::format!(
        "killed by signal 9 (SIGKILL): out of memory, {} MiB used",
        used / 256
    );
    if limit != 0 {
        let _ = write!(cause, " of {} MiB", limit / 256);
    }
    let _ = write!(cause, "; {}", fault_report(proc, &fault));
    crash::thread(t, &cause, true, Some(&fault));
    // Страницу отображённого файла не дал предел `/tmp` или `/data`, а не
    // память: назвать его, как при отказе записи.
    if limit == 0 || used < limit {
        exhausted::explain(proc, 0, exhausted::ENOSPC);
    } else {
        exhausted::killed(proc, used, limit);
    }
    metrics::USER_OOM_KILLS.inc();
    proc.kill();
}

/// Отчёт о падении в духе Linux (`segfault at … ip … sp … error … in
/// файл+смещение`): по нему находят место в коде (`addr2line -e файл
/// смещение` для PIE и библиотек) без дампа памяти.
fn fault_report(proc: &Process, f: &Fault) -> String {
    let what = match f.vector {
        0 => "divide error",
        1 => "debug trap",
        3 => "int3",
        6 => "invalid opcode",
        11 => "segment not present",
        12 => "stack segment fault",
        13 => "general protection fault",
        14 if f.sig == signal::SIGKILL => "page fault",
        14 => "segfault",
        16 => "x87 floating point error",
        17 => "alignment check",
        19 => "SIMD floating point error",
        _ => "exception",
    };
    let mut s = alloc::format!("exception {}: {what}", f.vector);
    if f.vector == 14 {
        let _ = write!(s, " at {:#x}", f.cr2);
    }
    let _ = write!(s, " ip {:#x} sp {:#x} error {:#x}", f.rip, f.rsp, f.error);
    let space = proc.space.lock();
    match space.image_at(f.rip) {
        Some((path, off)) => {
            let _ = write!(s, " in {path}+{off:#x}");
        }
        None if space.vma_at(f.rip).is_some() => s.push_str(" in anonymous memory"),
        None => s.push_str(" in unmapped memory"),
    }
    if f.vector == 14
        && let Some((path, off)) = space.image_at(f.cr2)
    {
        let _ = write!(s, ", address in {path}+{off:#x}");
    }
    s
}

/// Запускает программу из файлов rootfs (`fs.rs`) по абсолютному пути.
/// Программа из rootfs под именем `name` с политикой `policy`.
pub fn spawn_path_with(
    name: &str,
    path: &str,
    argv: &[&str],
    envp: &[&str],
    policy: crate::apps::Policy,
    secret_env: &[crate::vault::EnvAccess<'_>],
) -> Result<Arc<Process>, elf::ElfError> {
    let (canon, node) = crate::fs::lookup(policy.generation, "/", path, true)
        .map_err(|_| elf::ElfError::Unsupported("file not found"))?;
    let crate::fs::Kind::File(bytes) = node.kind else {
        return Err(elf::ElfError::Unsupported("not a file"));
    };
    spawn_process(name, &canon, bytes, argv, envp, policy, secret_env)
}

/// Процесс SSH одного соединения (`sshd`, собирает `kernel/build.rs`): байты
/// соединения, запросы к ядру и данные консоли (`wsos_sshmon`).
pub fn spawn_ssh(
    net: crate::net::pipe::End,
    control: crate::net::pipe::End,
    data: crate::net::pipe::End,
) -> Result<Arc<Process>, elf::ElfError> {
    use wsos_sshmon::{CONTROL_FD, DATA_FD, NET_FD};
    static ELF: &[u8] = include_bytes!(env!("WSOS_SSHD"));
    let name = crate::apps::SSH_PROCESS;
    let start = || spawn_process(name, name, ELF, &[name], &[], crate::apps::Policy::ssh(), &[]);
    let proc = match start() {
        // Память заняли программы и кэши: последние отдают своё, как и при
        // обращении программы к странице.
        Err(elf::ElfError::Vm(vm::VmError::NoMemory)) if crate::reclaim::caches() > 0 => start()?,
        started => started?,
    };
    // Поток уже в очереди исполнителя, но до возврата туда не начнётся.
    let mut files = proc.files.lock();
    for (fd, end, nonblocking) in [
        (NET_FD, net, true),
        (CONTROL_FD, control, false),
        (DATA_FD, data, true),
    ] {
        files.preopen(fd, socket::Socket::from_pipe(end), nonblocking);
    }
    drop(files);
    Ok(proc)
}

pub const HTTP_PROCESS: &str = "wsos:http";

/// Память процесса HTTP, МиБ: соединение с запросом в работе занимает до
/// 40 КиБ (буферы и задача), вдвое больше — запас на раздробленность. Из
/// постоянной части 4 МиБ — таблицы `limit_req` (`httpd/src/domains.rs`), при
/// росте — в полтора раза больше.
pub fn http_memory_mib() -> u64 {
    20 + crate::gateway::ring3::conns_each() as u64 * 80 / 1024
}

/// Пределы процесса HTTP — по его доле соединений всех портов входной точки: страниц,
/// кучи ядра (КиБ) и дескрипторов.
fn http_limits() -> (u64, u64, usize) {
    let conns = crate::gateway::ring3::conns_each();
    // Кэш ответов — сверх того, с запасом на отдаваемые вытесненные записи и
    // раздробленность.
    let cache = crate::respcache::budget() >> 20;
    let pages = ((http_memory_mib() + cache * 2) << 20) / crate::memory::PAGE_SIZE;
    // На клиента — его соединение и канал к программе; сверх них —
    // свободные каналы.
    (pages, 256 + conns as u64 * 2, conns * 2 + 1024)
}

/// Выпуск открыл новый порт или увеличил кэш ответов: пределы работающего
/// процесса HTTP растут. Меньше они не становятся: занятое уже занято.
pub fn widen_http(proc: &Process) {
    let (pages, heap_kib, fds) = http_limits();
    let pages = proc.space.lock().raise_page_limit(pages);
    proc.heap.raise_limit(heap_kib * 1024);
    let (was, fds) = proc.files.lock().raise_limit(fds);
    if fds > was {
        log!(
            "user",
            "{HTTP_PROCESS}: limits raised: {} MiB, {} KiB of kernel heap, {fds} descriptors instead of {was}",
            (pages * crate::memory::PAGE_SIZE) >> 20,
            proc.heap.limit() >> 10
        );
    }
}

/// Процесс HTTP: ведёт соединения клиентов (`gateway::ring3`).
pub fn spawn_http(slot: usize) -> Result<Arc<Process>, elf::ElfError> {
    static ELF: &[u8] = include_bytes!(env!("WSOS_HTTPD"));
    let (pages, heap_kib, fds) = http_limits();
    let mut policy = crate::apps::Policy::ssh();
    policy.name = HTTP_PROCESS.into();
    policy.profile = wsos_manifest::Profile::http(wsos_gateway::ring3::SYSCALL);
    policy.budget.memory_mib = ((pages * crate::memory::PAGE_SIZE) >> 20) as u32;
    policy.budget.kernel_heap_kib = heap_kib as u32;
    let proc = spawn_process(HTTP_PROCESS, HTTP_PROCESS, ELF, &[HTTP_PROCESS], &[], policy, &[])?;
    // Место — до первого вызова: главный поток ждёт дескрипторов.
    proc.http_slot.store(slot as u8, core::sync::atomic::Ordering::Relaxed);
    proc.files.lock().open_http(&proc, fds);
    Ok(proc)
}

/// Загружает статический ELF и запускает главный поток процесса.
fn spawn_process(
    name: &str,
    exe: &str,
    elf_bytes: &'static [u8],
    argv: &[&str],
    envp: &[&str],
    policy: crate::apps::Policy,
    secret_env: &[crate::vault::EnvAccess<'_>],
) -> Result<Arc<Process>, elf::ElfError> {
    let service = policy.is_ssh();
    let mut space = AddressSpace::new(service)?;
    space.set_page_limit(policy.page_limit());
    let loaded = elf::load(&mut space, elf_bytes, exe, argv, envp, policy.generation, policy.profile.exec)?;
    let pid = next_id();
    let limit = u64::from(policy.heap_kib()) * 1024;
    let heap = if service {
        budget::HeapBudget::for_service(limit)
    } else {
        budget::HeapBudget::new(limit, !policy.serves())
    };
    let fds = policy.budget.fds as usize;
    let cwd = files::first_dir(&policy).ok_or(elf::ElfError::Unsupported("workdir: no such directory"))?;
    let files = files::FdTable::new(fds, heap.clone(), cwd);
    let main_heap = heap
        .charge(THREAD_HEAP)
        .ok_or(elf::ElfError::Vm(vm::VmError::NoMemory))?;
    let fpu = fpu::FpuState::new().ok_or(elf::ElfError::Vm(vm::VmError::NoMemory))?;
    let cpu = cpu::for_policy(&policy);
    let net = netbudget::for_policy(&policy);
    let (strict, dropped) = sealing::initial(&policy.name);
    let proc = Arc::new(Process {
        crashed: core::sync::atomic::AtomicBool::new(false),
        seal_dropped: dropped.map(core::sync::atomic::AtomicU64::new),
        seal_strict: core::sync::atomic::AtomicBool::new(strict),
        umask: core::sync::atomic::AtomicU32::new(0o022),
        denied_logged: [const { core::sync::atomic::AtomicU64::new(0) }; 8],
        tmp: crate::fs::tmp_owner(name, policy.budget.tmp_mib),
        heap,
        epoll_nesting: poll::Nesting::new(),
        cpu,
        net,
        loop_busy_since: core::sync::atomic::AtomicU64::new(0),
        loop_epfd: core::sync::atomic::AtomicU64::new(0),
        loop_shared: core::sync::atomic::AtomicBool::new(false),
        pid,
        started_us: crate::time::uptime_us(),
        policy,
        name: String::from(name),
        exe: String::from(exe),
        space: IrqMutex::new("process space", space),
        files: IrqMutex::new("process files", files),
        exit_waiters: poll::Waiters::new(),
        syscalls: syscall::Counts::new(),
        watch_refused: core::sync::atomic::AtomicBool::new(false),
        io: io::Io::new(),
        syscalls_bsp: syscall::Counts::new(),
        restart_requested: core::sync::atomic::AtomicBool::new(false),
        ended_by_kernel: core::sync::atomic::AtomicBool::new(false),
        exiting: core::sync::atomic::AtomicBool::new(false),
        cpu_us: core::sync::atomic::AtomicU64::new(0),
        prof: itimer::ProfTimer::new(),
        timers: IrqMutex::new("posix timers", posix_timer::Timers::default()),
        main_time: [const { core::sync::atomic::AtomicU64::new(0) }; MAIN_TIME.len()],
        main_calls: IrqMutex::new("main thread calls", alloc::collections::BTreeMap::new()),
        ready: core::sync::atomic::AtomicBool::new(false),
        after_ready: [const { core::sync::atomic::AtomicU64::new(0) }; 8],
        instance_port: core::sync::atomic::AtomicU16::new(0),
        http_slot: core::sync::atomic::AtomicU8::new(0),
        changes: changes::Changes::default(),
        sealed: core::sync::atomic::AtomicBool::new(false),
        _db_shared: dbfile::Sweep,
        actions: signal::Actions::new(),
        threads: IrqMutex::new("process threads", alloc::vec::Vec::new()),
        brk: IrqMutex::new(
            "process brk",
            Brk {
                start: loaded.brk,
                end: loaded.brk,
            },
        ),
        state: IrqMutex::new(
            "process state",
            ProcState {
                exit_code: None,
                threads: 1,
                last_code: 0,
                finished: None,
                out_line: [Vec::new(), Vec::new()],
                out_cut: [0; 2],
                out_lines: Lines {
                    left: OUT_LINES_BURST * LINE,
                    at_us: crate::time::uptime_us(),
                },
                out_suppressed: wsos_logrec::Notice::new(),
            },
        ),
    });
    let sig = signal::ThreadSig::new(pid, 0);
    proc.threads.lock().push(sig.clone());
    let thread = Thread {
        tid: pid,
        proc,
        ctx: UserContext {
            rip: loaded.entry,
            rsp: loaded.stack_pointer,
            rflags: RFLAGS_USER,
            ..UserContext::default()
        },
        fpu,
        clear_child_tid: 0,
        robust_list: 0,
        comm: comm(name),
        exited: false,
        sig,
        altstack: signal::AltStack::none(),
        saved_mask: None,
        interrupted: None,
        pinned: files::Pinned::default(),
        deadline: None,
        written: 0,
        durable: core::sync::atomic::AtomicBool::new(false),
        _heap: main_heap,
        cpu_us: 0,
        last_fault: None,
    };
    if !thread.proc.policy.is_ssh() {
        metrics::USER_PROCESSES.inc();
    }
    {
        let mut list = PROCESSES.lock();
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(&thread.proc));
    }
    if !thread.proc.policy.is_ssh() {
        log!("user", "{name}[{pid}]: started at {:#x}", thread.ctx.rip);
    }
    let proc = thread.proc.clone();
    crate::audit::process(&proc, None);
    for access in secret_env {
        crate::audit::vault_access(&proc, "env", access.result, Some(access.secret));
    }
    crate::executor::spawn_for(proc.cpu.clone(), run_thread(thread));
    Ok(proc)
}

/// Новый поток процесса (`clone`): копия регистров и FPU родителя. Ещё не
/// заведён и не идёт ([`start_thread`]): его можно просто отпустить.
/// `None` — нет кучи под состояние FPU (`clone` отвечает `EAGAIN`).
pub fn prepare_thread(
    parent: &Thread,
    ctx: UserContext,
    clear_child_tid: u64,
    heap: budget::Charge,
) -> Option<Thread> {
    let fpu = fpu::FpuState::copy_of(u64::from(parent.tid), &parent.fpu)?;
    let tid = next_id();
    // Новый поток наследует маску сигналов; альтернативный стек — нет.
    let sig = signal::ThreadSig::new(tid, parent.sig.mask());
    Some(Thread {
        tid,
        proc: parent.proc.clone(),
        ctx,
        fpu,
        clear_child_tid,
        robust_list: 0,
        comm: parent.comm,
        exited: false,
        sig,
        altstack: signal::AltStack::none(),
        saved_mask: None,
        interrupted: None,
        pinned: files::Pinned::default(),
        deadline: None,
        written: 0,
        durable: core::sync::atomic::AtomicBool::new(false),
        _heap: heap,
        cpu_us: 0,
        last_fault: None,
    })
}

/// Заводит и запускает поток из [`prepare_thread`].
pub fn start_thread(thread: Thread) {
    let proc = thread.proc.clone();
    proc.state.lock().threads += 1;
    proc.threads.lock().push(thread.sig.clone());
    metrics::USER_THREADS.inc();
    crate::executor::spawn_for(proc.cpu.clone(), run_thread(thread));
}

/// Имя главного потока — имя программы, первые 15 байт.
fn comm(name: &str) -> [u8; 16] {
    let mut comm = [0u8; 16];
    let n = name.len().min(15);
    comm[..n].copy_from_slice(&name.as_bytes()[..n]);
    comm
}

/// Опрос прервала уступка ([`YieldNow`]), а не ожидание события: поток готов
/// идти дальше. Только CPU 0.
static YIELDED: AtomicBool = AtomicBool::new(false);

/// Уступить исполнителю один раз (после тика таймера в программе).
struct YieldNow(bool);

impl Future for YieldNow {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            YIELDED.store(true, Ordering::Relaxed);
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

pub(crate) fn yield_now() -> impl Future<Output = ()> {
    YieldNow(false)
}

/// Поток уступает исполнителю, если занимал его дольше этого (мкс). Тик
/// таймера в кольце 3 вытесняет программу сам, но тики, пришедшие в ядре
/// (системные вызовы подряд, страницы по обращению), вытеснения не дают:
/// запись файла на 40 МиБ по 1 МиБ за вызов держала исполнитель 470 мс.
const THREAD_SLICE_US: u64 = 2_000;
/// То же для потока, который долго не ждал: вызовы подряд прерывание не
/// снимет, а проснувшийся сосед ждёт каждого такого куска.
const BEHIND_SLICE_US: u64 = 500;
/// Заход на другом ядре «пустой»: ни одного вызова там и меньше стольких мкс
/// в программе.
const AP_IDLE_TRIP_US: u64 = 20;
/// Столько пустых заходов подряд — поток возвращается на CPU 0.
const AP_IDLE_TRIPS: u32 = 8;

/// Категории времени главного потока ([`Process::main_time_text`]).
const MAIN_TIME: [&str; 7] = [
    "ap run",
    "ap handoff",
    "cpu0 user",
    "cpu0 call",
    "call wait",
    "yield",
    "cpu0 fault",
];
const MT_AP_RUN: usize = 0;
const MT_HANDOFF: usize = 1;
const MT_BSP_USER: usize = 2;
const MT_CALL: usize = 3;
const MT_CALL_WAIT: usize = 4;
const MT_YIELD: usize = 5;
const MT_FAULT: usize = 6;

/// Время процессора потока и процесса (мкс).
/// Время процессора потока; `budget` — и на счёт программы (время на
/// другом ядре туда записывает само ядро, `smp::run_job`).
fn charge_cpu(t: &mut Thread, us: u64, budget: Option<cpu::Source>) {
    t.cpu_us += us;
    // С очередями время процесса записывает само ядро (`fast::account`).
    if budget.is_some() || !crate::smp::QUEUES {
        t.proc.cpu_us.fetch_add(us, Ordering::Relaxed);
    }
    if let Some(source) = budget {
        t.proc.cpu.charge(us, source);
    }
}

/// Отказ в вызове — тоже время ядра по просьбе программы: иначе цикл
/// запрещённых вызовов шёл бы мимо её счёта. Возвращает время сейчас.
fn charge_refusal(t: &mut Thread, since: u64) -> u64 {
    let now = crate::time::uptime_us();
    charge_cpu(t, now.saturating_sub(since), Some(cpu::Source::Syscall));
    now
}

/// Выполняет поток до его выхода или завершения процесса.
async fn run_thread(mut t: Thread) {
    let proc = t.proc.clone();
    // Последнее чтение часов: шаг цикла читает их там, где время и так
    // нужно (выход из программы, конец опроса вызова), а не в каждой точке
    // замера — rdtsc на каждый вызов было 6% CPU 0 под HTTPS.
    let mut now = crate::time::uptime_us();
    let mut slice_start = now;
    // Поток пробыл в программе долго (считает) — следующий заход на другом
    // ядре (`smp`); короткие заходы между вызовами — здесь, на CPU 0. Время
    // считается от последнего системного вызова: прерывания (сеть, таймер) и
    // page fault дробят счёт на короткие заходы, но не заканчивают его.
    //
    // Поток, чьи вызовы другое ядро выполняет само (`fast`: соединения с
    // входной точкой, epoll, futex, страницы по обращению), уходит туда и с
    // короткими заходами: переход между ядрами тогда — только на ожидание,
    // а не на каждый вызов. Ушедший поток туда и возвращается, пока его
    // заходы там не станут пустыми (ни своих вызовов, ни времени в
    // программе) [`AP_IDLE_TRIPS`] раз подряд: иначе после одного вызова
    // для CPU 0 тяжёлый JavaScript всех экземпляров шёл по очереди на CPU 0
    // (у `shop.js` — 23% CPU 0 и вдвое меньше запросов).
    let mut prefer_ap = false;
    let mut burst_us = 0u64;
    let mut idle_trips = 0u32;
    // Сколько поток считает с последнего ожидания, мкс, на любом ядре: после
    // [`smp::BURST_US`](crate::smp::BURST_US) он уступает проснувшимся.
    let mut computing = 0u64;
    let behind = |computing: u64| computing >= crate::smp::BURST_US && proc.cpu.limited();
    let give_way = |computing: u64| {
        if behind(computing) {
            crate::executor::behind();
        }
    };
    // Ядро, где поток был в прошлый раз.
    let mut ap_hint = None;
    // Поток забран из очереди занятых ядер: следующий заход — здесь.
    let mut local = false;
    // С этого времени ядро разбирало исключение программы, и никто за него не
    // заплатил: иначе цикл из одних исключений шёл бы мимо её доли.
    let mut unpaid = None;
    loop {
        if proc.exiting() {
            break;
        }
        if let Some(since) = unpaid.take() {
            now = crate::time::uptime_us();
            charge_cpu(&mut t, now.saturating_sub(since), Some(cpu::Source::Fault));
        }
        let main = t.tid == proc.pid;
        let note = |k: usize, us: u64| {
            if main {
                proc.main_time[k].fetch_add(us, Ordering::Relaxed);
            }
        };
        // Бюджет процессора программы кончился — новый заход только после
        // пополнения (`cpu.rs`): программа замедляется, а не завершается.
        // Выход процесса пополнения не ждёт.
        if proc.cpu.exhausted() {
            let leaving = |waker: &core::task::Waker| {
                proc.register_exit(waker);
                proc.exiting()
            };
            proc.cpu.throttle(leaving).await;
            now = crate::time::uptime_us();
            slice_start = now;
            continue;
        }
        let slice = match behind(computing) {
            true => BEHIND_SLICE_US,
            false => THREAD_SLICE_US,
        };
        if now - slice_start >= slice {
            let s = crate::time::uptime_us();
            give_way(computing);
            YieldNow(false).await;
            now = crate::time::uptime_us();
            note(MT_YIELD, now - s);
            slice_start = now;
        }
        if proc.prof_expired() {
            itimer::fire(&proc);
        }
        // Кадр сигнала меняет место, с которого пойдёт программа.
        let before = (t.ctx.rip, t.ctx.rsp);
        let delivered = signal::deliver(&mut t);
        if before != (t.ctx.rip, t.ctx.rsp) {
            let since = now;
            now = crate::time::uptime_us();
            charge_cpu(&mut t, now.saturating_sub(since), Some(cpu::Source::Fault));
        }
        if let Err(sig) = delivered {
            // После исключения, которое программа поймала и повторила, —
            // его отчёт: номер сигнала один ничего не говорит.
            let crash = matches!(
                sig,
                signal::SIGSEGV
                    | signal::SIGBUS
                    | signal::SIGILL
                    | signal::SIGFPE
                    | signal::SIGTRAP
                    | signal::SIGABRT
            );
            let last = t.last_fault.filter(|_| crash);
            let fault = last
                .map(|f| alloc::format!(" after {}", fault_report(&proc, &f)))
                .unwrap_or_default();
            let cause = alloc::format!(
                "killed by signal {sig} ({}){fault}",
                crash::signal_name(sig)
            );
            // Тот же сигнал, что у исключения, — программа его повторила:
            // место падения там. Иначе (abort) — где поток сейчас.
            crash::thread(&t, &cause, crash, last.filter(|f| f.sig == sig).as_ref());
            proc.exit_group(128 + sig as i32);
            break;
        }
        let tid = u64::from(t.tid);
        let mut remote = None;
        let mut carried = None;
        // Вызов другого ядра, который продолжал CPU 0, мкс его времени.
        let mut resumed_us = 0;
        // Путь к входу в программу на CPU 0, мкс: таблица страниц, FPU,
        // предсказатель переходов. Программа, которая выходит каждые несколько
        // микросекунд, тратила на него четверть времени мимо своего счёта.
        let mut entry_us = 0;
        if !core::mem::take(&mut local) && prefer_ap && crate::smp::available() {
            let root = proc.space.lock().root();
            t.fpu.release(tid);
            let owner = fast::Owner::new(&proc, &t.sig);
            let area = t.fpu.area();
            if let Some(job) =
                crate::smp::post(&mut t.ctx, area, root, owner, ap_hint, computing)
            {
                ap_hint = Some(job.cpu());
                let s = now;
                let r = job.await;
                computing = r.burst_us;
                let (mut ran, user_us, fast_calls, parked_us) =
                    (r.ran, r.user_us, r.fast, r.parked_us);
                let mut wait = r.wait;
                if matches!(ran, Ran::Reclaimed) && wait.is_some() {
                    // Вызов, в котором поток ждал, продолжается на CPU 0.
                    let pending = core::future::poll_fn(|cx| {
                        let mut w = fast::Waiting::new(cx.waker().clone(), &mut wait);
                        // SAFETY: процесс и сигналы держит эта задача; потоки
                        // процесса меняют таблицу страниц только на CPU 0, то
                        // есть не во время вызова.
                        let s = crate::time::uptime_us();
                        let done = unsafe { fast::syscall(&t.ctx, owner, root, Some(&mut w)) };
                        resumed_us += crate::time::uptime_us() - s;
                        match done {
                            fast::Outcome::Wait => core::task::Poll::Pending,
                            o => core::task::Poll::Ready(o.done()),
                        }
                    });
                    match pending.await {
                        Some(ret) => t.ctx.gprs.rax = ret as u64,
                        None => ran = Ran::Syscall,
                    }
                }
                // Вызов уже ждал на том ядре: CPU 0 продолжает его с тем же
                // файлом и тем же сроком.
                if matches!(ran, Ran::Syscall) {
                    carried = wait.map(fast::Wait::carried);
                }
                now = crate::time::uptime_us();
                let total = now - s;
                note(MT_AP_RUN, user_us.min(total));
                note(MT_CALL_WAIT, parked_us.min(total));
                note(MT_HANDOFF, total.saturating_sub(user_us + parked_us));
                remote = Some((ran, user_us, fast_calls));
            } else {
                metrics::AP_FULL.inc();
            }
        }
        let on_ap = remote.is_some();
        let (ran, user_us, fast_calls) = match remote {
            Some(r) => r,
            None => {
                proc.space.lock().activate();
                speculation::run(proc.program_id());
                FsBase::write(x86_64::VirtAddr::new(t.ctx.fs_base));
                t.fpu.activate(tid);
                let user_start = crate::time::uptime_us();
                // `now` — последний замер, и после него поток ничего не ждал.
                entry_us = user_start.saturating_sub(now).min(cpu::USER_SPAN_MAX_US);
                let steal_start = crate::steal::now_us();
                crate::smp::bsp_in_user(true);
                #[cfg(feature = "nvme-irq-test")]
                crate::interrupts::test_queue_nvme_on_user_entry(
                    crate::interrupts::IrqContext::BspUser,
                );
                // SAFETY: пространство процесса активно, контекст живёт в задаче.
                let exit = unsafe { trap::enter(&mut t.ctx) };
                crate::smp::bsp_in_user(false);
                now = crate::time::uptime_us();
                let us = now - user_start;
                metrics::BSP_USER_US.add(us);
                metrics::BSP_USER_US_MAX.max(us);
                note(MT_BSP_USER, us);
                let stolen = cpu::stolen(us, steal_start);
                proc.cpu.pressure.stolen(stolen);
                computing += us - stolen;
                let ran = match exit {
                    Exit::Syscall => Ran::Syscall,
                    Exit::Trap { vector, error } => {
                        // CR2 читается до включения прерываний: дальше его может
                        // перезаписать другой page fault.
                        let cr2 = x86_64::registers::control::Cr2::read_raw();
                        if handle_trap(vector, proc.pid, t.ctx.rip) {
                            Ran::Fault { vector, error, cr2 }
                        } else {
                            Ran::Preempted
                        }
                    }
                };
                x86_64::instructions::interrupts::enable();
                (ran, us - stolen, 0)
            }
        };
        charge_cpu(&mut t, user_us + entry_us, (!on_ap).then_some(cpu::Source::User));
        if resumed_us != 0 {
            charge_cpu(&mut t, resumed_us, Some(cpu::Source::Syscall));
        }
        burst_us += user_us;
        if on_ap {
            idle_trips = if fast_calls == 0 && user_us < AP_IDLE_TRIP_US {
                idle_trips + 1
            } else {
                0
            };
        }
        prefer_ap = burst_us >= crate::smp::AP_MIN_RUN_US
            || (crate::smp::AP_FAST
                && ((on_ap && idle_trips < AP_IDLE_TRIPS)
                    || fast_calls > 0
                    || (matches!(ran, Ran::Syscall) && fast::eligible(t.ctx.gprs.rax))));
        if matches!(ran, Ran::Syscall) {
            burst_us = 0;
        }
        match ran {
            Ran::Syscall => {
                metrics::USER_SYSCALLS.inc();
                t.proc.syscalls.count(t.ctx.gprs.rax);
                t.proc.syscalls_bsp.count(t.ctx.gprs.rax);
                // Ожидание внутри вызова (epoll_wait, poll, read, futex…)
                // прерывается выходом процесса или сигналом: вызов отвечает
                // EINTR или перезапускается (см. signal::deliver).
                let nr = t.ctx.gprs.rax;
                // После старта — первый вызов каждого номера в лог.
                if proc.ready.load(core::sync::atomic::Ordering::Relaxed) && nr < 512 {
                    let (w, m) = ((nr / 64) as usize, 1u64 << (nr % 64));
                    if proc.after_ready[w].fetch_or(m, core::sync::atomic::Ordering::Relaxed) & m
                        == 0
                    {
                        log!(
                            "user",
                            "{}[{}]: after start: {nr} ({})",
                            proc.name,
                            proc.pid,
                            wsos_manifest::profile::name(nr).unwrap_or("?")
                        );
                    }
                }
                // Профиль вызовов из манифеста: вызов вне профиля завершает
                // процесс (как SIGSYS от seccomp в Linux). Запечатанный
                // процесс — по профилю после старта.
                let sealed = proc.is_sealed();
                let profile = match &proc.policy.sealed {
                    Some(p) if sealed => p,
                    _ => &proc.policy.profile,
                };
                let bit = (nr < 512).then(|| ((nr / 64) as usize, 1u64 << (nr % 64)));
                let dropped = sealed
                    && bit.is_some_and(|(w, m)| {
                        proc.seal_dropped[w].load(core::sync::atomic::Ordering::Relaxed) & m != 0
                    });
                let args = [t.ctx.gprs.rdi, t.ctx.gprs.rsi];
                let verdict = profile.check(nr, args);
                // Тихий отказ: программа обходится без вызова (попытка
                // запустить программу, io_uring) — отказ без лога.
                if !dropped && verdict == wsos_manifest::profile::Verdict::Quiet {
                    metrics::USER_SYSCALL_QUIET.inc();
                    t.ctx.gprs.rax = syscall::refusal(nr) as u64;
                    now = charge_refusal(&mut t, now);
                    continue;
                }
                if dropped || verdict == wsos_manifest::profile::Verdict::Deny {
                    if deny(&proc, profile.name, (nr, args), sealed, bit) {
                        let cause = alloc::format!(
                            "syscall {nr} ({}) is outside profile {}{}",
                            wsos_manifest::profile::name(nr).unwrap_or("?"),
                            profile.name,
                            if sealed { " (sealed)" } else { "" }
                        );
                        crash::attach(&t, &cause, true, None);
                        proc.exit_group(128 + 31);
                        break;
                    }
                    t.ctx.gprs.rax = syscall::refusal(nr) as u64;
                    now = charge_refusal(&mut t, now);
                    continue;
                }
                let sig = t.sig.clone();
                let call_start = now;
                // Время ядра в вызове — сумма опросов его футуры; ожидание
                // между опросами (сон, epoll_wait) временем процессора не
                // считается. Первый опрос начинается сразу (`call_start`),
                // конец последнего — `last`.
                let spent = core::cell::Cell::new(0u64);
                let last = core::cell::Cell::new(0u64);
                let waited = core::cell::Cell::new(false);
                if let Some((file, deadline)) = carried.take() {
                    // Дескриптор у вызовов с ожиданием — первый аргумент.
                    if let Some(f) = file {
                        t.pinned.add(t.ctx.gprs.rdi, &f);
                    }
                    t.deadline = deadline;
                }
                sig.calling(Some(nr), call_start);
                let interrupted = {
                    let mut call = core::pin::pin!(syscall::dispatch(&mut t));
                    let timed = core::future::poll_fn(|cx| {
                        let s = if last.get() == 0 {
                            call_start
                        } else {
                            crate::time::uptime_us()
                        };
                        YIELDED.store(false, Ordering::Relaxed);
                        let r = call.as_mut().poll(cx);
                        let e = crate::time::uptime_us().max(1);
                        spent.set(spent.get() + (e - s));
                        last.set(e);
                        // Уступка — не ожидание: поток, который ждёт замка на
                        // `sched_yield`, иначе всегда шёл бы раньше того, кто
                        // этот замок держит и считает.
                        if r.is_pending() && !YIELDED.load(Ordering::Relaxed) {
                            waited.set(true);
                        } else if r.is_pending() && !waited.get() {
                            give_way(computing + spent.get());
                        }
                        r
                    });
                    embassy_futures::select::select(timed, signal::interrupt(&sig, &proc)).await
                };
                t.pinned.clear();
                t.deadline = None;
                t.sig.shield(false);
                let shared = proc.space.lock().take_wrote_shared();
                let admitted = shared.is_some();
                if let Some(owner) = shared {
                    let _wait = pressure::Wait::new(&proc.cpu.pressure.disk);
                    crate::volume::admit(&owner).await;
                }
                let written = core::mem::take(&mut t.written);
                *t.durable.get_mut() = false;
                charge_cpu(&mut t, spent.get(), Some(cpu::Source::Syscall));
                computing = match waited.get() {
                    true => 0,
                    false => computing + spent.get(),
                };
                now = match admitted {
                    // Ожидание диска — не время процессора.
                    true => crate::time::uptime_us(),
                    false => last.get().max(now),
                };
                sig.calling(None, now);
                if main {
                    let total = now - call_start;
                    note(MT_CALL, spent.get());
                    note(MT_CALL_WAIT, total.saturating_sub(spent.get()));
                    // Номер выбирает программа: без предела число записей
                    // заняло бы кучу ядра (аудит 2026-12-28, K-2).
                    if nr < 512 {
                        let mut calls = proc.main_calls.lock();
                        let e = calls.entry(nr).or_insert((0, 0));
                        e.0 += 1;
                        e.1 += total;
                    }
                }
                if let embassy_futures::select::Either::Second(()) = interrupted {
                    // Начатое соединение идёт дальше и без вызова, отправленное
                    // не вернуть — и когда процесс завершается.
                    changes::connected(&t, nr, 0);
                    if proc.exiting() {
                        // Ответ уже некому читать.
                    } else if written != 0 {
                        t.ctx.gprs.rax = written;
                        proc.io.done(nr, written as i64);
                    } else {
                        t.ctx.gprs.rax = (-syscall::EINTR) as u64;
                        t.interrupted = Some(nr);
                    }
                }
                if t.exited {
                    break;
                }
            }
            Ran::Reclaimed => local = true,
            Ran::Preempted => {
                metrics::USER_PREEMPTIONS.inc();
                // С другого ядра задача и так ждала: CPU 0 был свободен.
                if !on_ap {
                    let s = crate::time::uptime_us();
                    give_way(computing);
                    YieldNow(false).await;
                    note(MT_YIELD, crate::time::uptime_us() - s);
                }
                now = crate::time::uptime_us();
                slice_start = now;
                continue;
            }
            Ran::Fault { vector, error, cr2 } => {
                // Page fault внутри области с подходящими правами — страница по
                // обращению; иначе сигнал (SIGSEGV и др.) обработчику программы,
                // а без обработчика — завершение процесса. Памяти нет —
                // завершение сразу, как OOM в Linux.
                let mut past_eof = false;
                if vector == 14 {
                    // Запись в отображённый файл `/data` — по порциям, как `write`.
                    let owner = match error & 2 != 0 {
                        true => proc.space.lock().write_owner(cr2),
                        false => None,
                    };
                    if let Some(owner) = &owner {
                        let _wait = pressure::Wait::new(&proc.cpu.pressure.disk);
                        crate::volume::admit(owner).await;
                        now = crate::time::uptime_us();
                    }
                    let mut s = now;
                    let fault = || {
                        proc.space
                            .lock()
                            .handle_fault(cr2, error & 2 != 0, error & 16 != 0)
                    };
                    let mut handled = fault();
                    // Машине не хватило памяти, а не процессу — предела:
                    // сначала отдают кэши.
                    if handled == Err(Refused::NoMemory)
                        && crate::memory::is_tight()
                        && crate::reclaim::caches() > 0
                    {
                        handled = fault();
                    }
                    // Дыре файла не хватило места: его могла вернуть фиксация.
                    if let (Some(owner), Err(Refused::Access | Refused::NoMemory)) =
                        (&owner, &handled)
                    {
                        now = crate::time::uptime_us();
                        charge_cpu(&mut t, now - s, Some(cpu::Source::Fault));
                        let more = {
                            let _wait = pressure::Wait::new(&proc.cpu.pressure.disk);
                            crate::volume::make_room(owner).await
                        };
                        s = crate::time::uptime_us();
                        if more {
                            handled = fault();
                        }
                    }
                    now = crate::time::uptime_us();
                    charge_cpu(&mut t, now - s, Some(cpu::Source::Fault));
                    note(MT_FAULT, now - s);
                    match handled {
                        Ok(()) => continue,
                        Err(Refused::Access) => {}
                        Err(Refused::PastEnd) => past_eof = true,
                        Err(Refused::NoMemory) => {
                            out_of_memory(&t, error, cr2);
                            break;
                        }
                    }
                }
                let (sig, code, addr) = match vector {
                    14 if past_eof => (signal::SIGBUS, signal::BUS_ADRERR, cr2),
                    14 => (
                        signal::SIGSEGV,
                        if error & 1 != 0 {
                            signal::SEGV_ACCERR
                        } else {
                            signal::SEGV_MAPERR
                        },
                        cr2,
                    ),
                    0 => (signal::SIGFPE, signal::FPE_INTDIV, t.ctx.rip),
                    16 | 19 => (signal::SIGFPE, 0, t.ctx.rip),
                    6 => (signal::SIGILL, signal::ILL_ILLOPN, t.ctx.rip),
                    3 | 1 => (signal::SIGTRAP, signal::SI_KERNEL, t.ctx.rip),
                    11 | 12 | 17 => (signal::SIGBUS, signal::SI_KERNEL, t.ctx.rip),
                    _ => (signal::SIGSEGV, signal::SI_KERNEL, 0),
                };
                let info = signal::Info {
                    code,
                    pid: 0,
                    addr,
                    value: 0,
                };
                let fault = Fault {
                    vector,
                    error,
                    cr2,
                    rip: t.ctx.rip,
                    rsp: t.ctx.rsp,
                    rbp: t.ctx.gprs.rbp,
                    sig,
                };
                if signal::fault(&mut t, sig, info, u64::from(vector), error, cr2) {
                    t.last_fault = Some(fault);
                    unpaid = Some(now);
                    continue;
                }
                let cause = alloc::format!("killed: {}", fault_report(&proc, &fault));
                crash::thread(&t, &cause, true, Some(&fault));
                metrics::USER_FAULTS.inc();
                proc.exit_group(-1);
                break;
            }
        }
    }
    // Мьютексы завершившегося потока: ждущим и в его списке (`pi`).
    {
        let mut space = proc.space.lock();
        pi::inherit(&mut *space, proc.pid, t.tid);
        if t.robust_list != 0 {
            pi::bury(&mut *space, t.robust_list, t.tid, |addr| {
                futex::wake(proc.pid, addr, 1, u32::MAX);
            });
        }
    }
    // Выход потока: CLONE_CHILD_CLEARTID — 0 и пробуждение ждущих (join).
    if t.clear_child_tid != 0 {
        let _ = proc
            .space
            .lock()
            .write(t.clear_child_tid, &0u32.to_le_bytes());
        futex::wake(proc.pid, t.clear_child_tid, 1, u32::MAX);
    }
    proc.threads.lock().retain(|th| th.tid != t.tid);
    let last = {
        let mut st = proc.state.lock();
        st.threads -= 1;
        st.threads == 0
    };
    if t.tid != proc.pid {
        metrics::USER_THREADS.sub(1);
    }
    // Ждавший вызова поток подписан на конец процесса ([`signal::interrupt`]);
    // иначе в процессе, который живёт месяцами, подписки ушедших копились бы.
    core::future::poll_fn(|cx| {
        proc.exit_waiters.forget(cx.waker());
        core::task::Poll::Ready(())
    })
    .await;
    drop(t);
    if last {
        let code = {
            let mut st = proc.state.lock();
            for stream in [Stream::Out, Stream::Err] {
                let line = core::mem::take(&mut st.out_line[stream as usize]);
                if !line.is_empty() {
                    proc.output_line(&mut st, stream, &line);
                }
            }
            st.exit_code.unwrap_or(st.last_code)
        };
        // Процессы SSH — по одному на соединение анонима: итоги в лог не идут
        // (причину сбоя пишет сама программа).
        let (heap, peak) = proc.heap.usage();
        usage::note_exit(&proc);
        crash::exited(&proc, code);
        if !proc.policy.is_ssh() {
            crate::audit::process(&proc, Some(code));
            metrics::USER_PROCESSES.sub(1);
        }
        if !proc.policy.is_ssh() {
            log!(
                "user",
                "{}[{}]: exited with code {code}",
                proc.name,
                proc.pid
            );
            log!(
                "user",
                "{}[{}]: most frequent syscalls: {}",
                proc.name,
                proc.pid,
                proc.syscalls.summary(12)
            );
            log!(
                "user",
                "{}[{}]: of them on CPU 0: {}",
                proc.name,
                proc.pid,
                proc.syscalls_bsp.top(12)
            );
            // Полный набор вызовов — материал для профиля в манифесте (этап 7).
            log!(
                "user",
                "{}[{}]: syscalls used: {}",
                proc.name,
                proc.pid,
                proc.syscalls.used()
            );
            log!(
                "user",
                "{}[{}]: kernel heap: {} KiB held at exit, peak {} KiB",
                proc.name,
                proc.pid,
                heap / 1024,
                peak / 1024
            );
        }
        // Управляющий процесс завершился: параметры — к статическим (этап 8).
        if proc.policy.control.is_some() {
            crate::tuning::control_exited();
        }
        // Память — порциями: разом её отдал бы `Drop`, не уступая процессор.
        let mut rest = uaddr::Pages::new(0, vm::USER_END);
        while let Some(p) = rest {
            {
                let mut space = proc.space.lock();
                let (now, left) = space.piece(p);
                space.vacate(now);
                rest = left;
            }
            yield_now().await;
        }
        // Программа `keep` теста выходит, но не кончается.
        #[cfg(feature = "migrate-fault-test")]
        while proc.name == "keep" && crate::migrate::faulty("fault-exit").await {
            crate::timer::sleep_ms(200).await;
        }
        // Дескрипторы закрываются с последним потоком, как в Linux: ссылка на
        // процесс у задачи ядра не держит порт занятым для замены.
        let files = proc.files.lock().take();
        drop(files);
        proc.state.lock().finished = Some(code);
        proc.exit_waiters.wake_all();
    }
}

/// Обрабатывает прерывание, пришедшее в программе (прерывания выключены).
/// `true` — это исключение программы: процесс нужно завершить.
fn handle_trap(vector: u8, pid: u32, rip: u64) -> bool {
    if crate::interrupts::handle_apic_irq(vector, crate::interrupts::IrqContext::BspUser) {
        return false;
    }
    // NMI — не исключение программы: продолжить её (на время профиля это выборка).
    if vector == 2 {
        // Упавшее ядро останавливает и CPU 0, занятый программой.
        crate::smp::halt_if_asked();
        if crate::crash::nmi_on_bsp() {
            return false;
        }
        crate::profile::sample_user(0, pid, rip);
        return false;
    }
    true
}
