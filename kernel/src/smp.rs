//! Несколько ядер процессора (этап 11): ядро ОС — на CPU 0, программы — на всех.
//!
//! Модель асимметричная. Весь код ядра (исполнитель, сеть, системные вызовы,
//! страницы по обращению) по-прежнему выполняется только на CPU 0, поэтому
//! его данные не нужно защищать от других ядер и большая блокировка ядра не
//! нужна. Остальные ядра выполняют только код программ в кольце 3: задача
//! потока (`user::run_thread`) отдаёт контекст потока свободному ядру
//! ([`post`]) и ждёт ([`ApRun`]), пока оно не вернёт поток — на системном
//! вызове, исключении или по истечении кванта. Так JavaScript, сборщик мусора
//! и JIT потоков Bun, экземпляры программ идут параллельно, а ядро на CPU 0
//! тем временем обслуживает сеть.
//!
//! Куда идёт поток: на другое ядро — если с последнего системного вызова он
//! пробыл в программе не меньше [`AP_MIN_RUN_US`] (считает; прерывания
//! дробят это время на заходы, но не обнуляют); короткие заходы между системными
//! вызовами (ввод-вывод) остаются на CPU 0, как раньше: переход между ядрами
//! стоит микросекунды.
//!
//! Общие с другими ядрами данные — только [`Cpu`] (атомарные состояния и
//! поля задания, которые по очереди пишет то одна, то другая сторона),
//! контекст и область FPU потока на время задания. Другие ядра не берут
//! `IrqMutex`, не выделяют память и не пишут в лог.
//!
//! Таблицы страниц меняет только CPU 0. Перед тем как снять или ограничить
//! отображение (`munmap`, `mprotect`, `madvise`), он выводит из программы
//! ядра, где идёт этот же процесс ([`evict`]), и ждёт их: при следующем
//! заходе ядро заново загружает CR3, и устаревших записей TLB у него нет.
//! После задания ядро переключается на таблицу ядра, так что таблица
//! процесса после выхода из него нигде не загружена.
//!
//! Старт: INIT и два SIPI каждому ядру из ACPI MADT (`acpi.rs`; на железе
//! широковещательный SIPI будит и ядра, выключенные в прошивке), без MADT —
//! всем, кроме себя. Код старта в реальном режиме — в страницах ниже
//! 1 МиБ ([`memory::low_frames`]); из реального режима сразу в длинный с
//! временной таблицей страниц (тождественное отображение первых 2 МиБ и
//! верхняя половина ядра), затем — в [`ap_entry`] на своём стеке.

mod queue;

use crate::memprof::{Op, Timer};
use crate::user::speculation;
use crate::user::trap::{self, Exit, PerCpu, UserContext};
use crate::{apic, gdt, memory, metrics, time};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use wsos_clock::stall::Patience;
use x86_64::registers::control::{Cr0, Cr3, Cr3Flags, Cr4};
use x86_64::registers::model_specific::{FsBase, Msr};

/// Процессоров не больше; лишние не запускаются. `WSOS_MAX_CPUS=N` при
/// сборке — `N` (замеры).
pub const MAX_CPUS: usize = match option_env!("WSOS_MAX_CPUS") {
    Some(s) => parse_u64(s) as usize,
    None => 32,
};
const MAX_APS: usize = MAX_CPUS - 1;

/// Поток уходит на другое ядро, если с последнего вызова пробыл в программе
/// дольше (мкс). `WSOS_AP_MIN_RUN_US=N` при сборке — `N` (замеры этапа 11а).
pub const AP_MIN_RUN_US: u64 = match option_env!("WSOS_AP_MIN_RUN_US") {
    Some(s) => parse_u64(s),
    None => 200,
};

/// Число из переменной сборки (только цифры).
pub(crate) const fn parse_u64(s: &str) -> u64 {
    let b = s.as_bytes();
    let mut i = 0;
    let mut v = 0u64;
    while i < b.len() {
        assert!(
            b[i].is_ascii_digit(),
            "build variable WSOS_AP_*: not a number"
        );
        v = v * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    v
}
/// Квант на другом ядре, мкс: по его концу поток возвращается в задачу CPU 0,
/// если ядро нужно другому потоку (недавно не нашлось свободного,
/// [`AP_WANTED_AT`]). Иначе считает дальше, но не дольше [`AP_SLICE_MAX_US`]
/// (учёт времени, `CLOCK_*_CPUTIME_ID`). Сигнал потоку и выход процесса
/// возвращают его на ближайшем тике.
///
/// Раньше поток возвращался каждые 10 мс и без нужды: переход стоит пары
/// прерываний между ядрами, а в эмуляции QEMU — миллисекунд, и два счётчика
/// в `test-smp` теряли на переходах 30–50% времени.
pub const AP_SLICE_US: u64 = 10_000;
/// `WSOS_AP_SLICE_MAX_US=N` при сборке — `N` (10000 — как раньше, замеры).
pub const AP_SLICE_MAX_US: u64 = match option_env!("WSOS_AP_SLICE_MAX_US") {
    Some(s) => parse_u64(s),
    None => 100_000,
};
/// Когда CPU 0 в последний раз не нашёл свободного ядра для потока (мкс от
/// старта): в течение кванта после этого потоки по его концу уступают ядро.
static AP_WANTED_AT: AtomicU64 = AtomicU64::new(0);
/// Сон простаивающего ядра в `hlt` — не дольше (страховка от пропавшего IPI), мс.
const HALT_TIMEOUT_MS: u64 = 10;
/// Сколько ядро ждёт следующего задания активно, прежде чем уснуть в `hlt`, мкс,
/// — не больше; при редких потоках меньше (`wsos_runq::Spin`).
/// Спящее ядро будит IPI — в виртуальной машине это выход в гипервизор на
/// CPU 0 и задержка до входа потока, поэтому совсем без ожидания нельзя: на
/// Hetzner 1000 вместо 50 дали +73% запросов на одном соединении. Но 1000
/// стоили и простоя: при 1000 запросов в секунду ядро крутилось почти всё
/// время. На своём железе с KVM 100, 200 и 1000 дали одну пропускную
/// способность, а занято ядро было на 34, 41 и 96%. На Hetzner (4 ядра,
/// четыре прогона против пяти) 500 вместо 100 дали +14% запросов на одном
/// соединении и +16% на четырёх, по HTTP и HTTPS; занято ядер при 200 и 1000
/// запросах в секунду — 3,7 и 15% вместо 2,5 и 10%.
/// `WSOS_AP_SPIN_US=N` при сборке — `N` (замеры).
const SPIN_US: u64 = match option_env!("WSOS_AP_SPIN_US") {
    Some(s) => parse_u64(s),
    None => 500,
};
/// Ожидание ядра, выводимого из программы: дольше `EVICT_WARN_US` — его
/// состояние в лог и NMI ему (обработчик пишет rip), дольше `EVICT_LIMIT_US`
/// — паника (оно зависло). Порог с запасом: в QEMU без KVM TSC идёт по часам
/// хоста, и остановка самого QEMU на секунды выглядит как ожидание.
const EVICT_WARN_US: u64 = 1_000_000;
const EVICT_LIMIT_US: u64 = 20_000_000;

// Стеки ядра (`memory::map_stack`, каждый под своей защитной страницей,
// кадры — откуда угодно): стек, стек входа из кольца 3, стеки double fault,
// NMI, #DB и #MC.
// На стеке ядра идут и системные вызовы программ (`user::fast`): с запасом
// на отладочную сборку, где кадры функций в разы больше.
const STACK_PAGES: u64 = 32;
const TRAP_PAGES: u64 = 4;
const IST_PAGES: u64 = 4;
/// Размеры стеков в порядке [`Cpu::stacks`].
const AP_STACKS: [u64; 6] = [
    STACK_PAGES,
    TRAP_PAGES,
    IST_PAGES,
    IST_PAGES,
    IST_PAGES,
    IST_PAGES,
];
const ST_KERNEL: usize = 0;
const ST_TRAP: usize = 1;
const ST_DOUBLE_FAULT: usize = 2;
const ST_NMI: usize = 3;
const ST_DEBUG: usize = 4;
const ST_MACHINE_CHECK: usize = 5;
const PAGE: u64 = 4096;

// Старт ядра.
const BOOT_WAIT: u8 = 0;
const BOOT_ONLINE: u8 = 1;
/// Пришло после подсчёта: стоит в `hlt` и заданий не получает.
const BOOT_LATE: u8 = 2;

// Задание.
const IDLE: u8 = 0;
const POSTED: u8 = 1;
const RUNNING: u8 = 2;
const DONE: u8 = 3;

// Чем занят CPU 0 — нужно ли будить его прерыванием по готовности задания.
const BSP_KERNEL: u8 = 0;
const BSP_HALTED: u8 = 1;
const BSP_USER: u8 = 2;
static BSP_MODE: AtomicU8 = AtomicU8::new(BSP_KERNEL);
static BSP_APIC: AtomicU32 = AtomicU32::new(0);
static ONLINE: AtomicUsize = AtomicUsize::new(0);

/// Чем закончился заход в программу.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    Syscall,
    /// Квант кончился, таймер или другое ядро вывели из программы.
    Preempted,
    /// Исключение программы: вектор, код ошибки, CR2 (для #PF).
    Fault {
        vector: u8,
        error: u64,
        cr2: u64,
    },
    /// CPU 0 забрал поток из очереди ([`reclaim`]), чтобы выполнить сам.
    Reclaimed,
}

#[derive(Clone, Copy)]
struct Job {
    ctx: *mut UserContext,
    fpu: *mut u8,
    pml4: u64,
    /// Для системных вызовов на этом ядре (`user::fast`): процесс и сигналы
    /// потока; живут, пока задача ждёт задание. Пустые — только CPU 0.
    owner: crate::user::fast::Owner,
}

impl Job {
    const EMPTY: Job = Job {
        ctx: core::ptr::null_mut(),
        fpu: core::ptr::null_mut(),
        pml4: 0,
        owner: crate::user::fast::Owner::NONE,
    };
}

#[derive(Clone, Copy)]
struct JobResult {
    ran: Ran,
    /// Время потока без простоя ядра (`user::cpu::stolen`), как у очередей.
    user_us: u64,
    /// Сколько системных вызовов выполнено здесь, без CPU 0.
    fast: u32,
}

/// Системные вызовы на других ядрах (`user::fast`); `WSOS_AP_FAST=0` при
/// сборке — все вызовы на CPU 0, как раньше (замеры этапа 11а).
pub const AP_FAST: bool = match option_env!("WSOS_AP_FAST") {
    Some(s) => parse_u64(s) != 0,
    None => true,
};

/// Другие ядра запущены: с этого момента `IrqMutex` берут не только на CPU 0.
static STARTED: AtomicBool = AtomicBool::new(false);
/// Другое ядро разбудило задачу CPU 0 (очередь исполнителя); сбрасывает исполнитель.
static REMOTE_WAKE: AtomicBool = AtomicBool::new(false);

struct Cpu {
    percpu: UnsafeCell<PerCpu>,
    tables: UnsafeCell<gdt::CpuTables>,
    /// Верх стеков ядра ([`AP_STACKS`]); 0 — не выделен.
    stacks: [AtomicU64; AP_STACKS.len()],
    boot: AtomicU8,
    apic_id: AtomicU32,
    state: AtomicU8,
    /// Вывести из программы и вернуть задание (CPU 0 → ядро).
    kick: AtomicBool,
    /// Ядро спит в `hlt`: заданию нужно прерывание.
    halted: AtomicBool,
    /// Пишет CPU 0 до `POSTED`, читает ядро после.
    job: UnsafeCell<Job>,
    /// Пишет ядро до `DONE`, читает CPU 0 после.
    result: UnsafeCell<JobResult>,
    /// Только CPU 0.
    waker: UnsafeCell<Option<Waker>>,
    /// Диагностика зависания: где в задании ядро, последний вектор, число
    /// заходов в программу за задание.
    phase: AtomicU8,
    last_vector: AtomicU64,
    entries: AtomicU64,
    /// Ядро получило KICK с тех пор, как легло в `hlt`.
    woke_kick: AtomicBool,
    /// Ядро разбудило задачу CPU 0 (`notify_bsp`): IPI — из `run_job`, когда
    /// локов ядро уже не держит.
    bsp_ipi: AtomicBool,
    /// Сколько ядро проспало в `hlt` и сколько ждало поток активно, мкс. Пишет
    /// только само ядро.
    sleep_us: AtomicU64,
    spin_us: AtomicU64,
    /// Когда CPU 0 выставил задание (мкс от старта).
    posted_at: AtomicU64,
    /// Что увидело ядро по NMI от CPU 0: rip, ISR и IRR векторов 0x20–0x3f, TPR.
    nmi_done: AtomicBool,
    nmi_rip: AtomicU64,
    nmi_isr: AtomicU32,
    nmi_irr: AtomicU32,
    nmi_tpr: AtomicU32,
    nmi_rflags: AtomicU64,
    /// Адреса возврата по цепочке `rbp` в момент NMI (код ядра).
    nmi_stack: [AtomicU64; NMI_STACK],
}

const NMI_STACK: usize = 10;

// SAFETY: поля в UnsafeCell передаются между ядрами по протоколу `state`
// (Release при записи состояния, Acquire при чтении), `waker` — только CPU 0,
// `percpu` и `tables` — только своё ядро.
unsafe impl Sync for Cpu {}

impl Cpu {
    fn stack_top(&self, i: usize) -> u64 {
        self.stacks[i].load(Ordering::Relaxed)
    }

    fn stack_bottom(&self, i: usize) -> u64 {
        self.stack_top(i) - AP_STACKS[i] * PAGE
    }

    /// Выделяет все стеки ядра; `false` — не хватило памяти (выделенное возвращено).
    fn map_stacks(&self) -> bool {
        for (i, pages) in AP_STACKS.into_iter().enumerate() {
            let Some(top) = memory::map_stack(pages) else {
                self.unmap_stacks();
                return false;
            };
            self.stacks[i].store(top, Ordering::Relaxed);
        }
        true
    }

    fn unmap_stacks(&self) {
        for (i, pages) in AP_STACKS.into_iter().enumerate() {
            let top = self.stacks[i].swap(0, Ordering::Relaxed);
            if top != 0 {
                memory::unmap_stack(top, pages);
            }
        }
    }

    const fn new() -> Self {
        Self {
            percpu: UnsafeCell::new(PerCpu::new()),
            tables: UnsafeCell::new(gdt::CpuTables::new()),
            stacks: [const { AtomicU64::new(0) }; AP_STACKS.len()],
            boot: AtomicU8::new(BOOT_WAIT),
            apic_id: AtomicU32::new(0),
            state: AtomicU8::new(IDLE),
            kick: AtomicBool::new(false),
            halted: AtomicBool::new(false),
            job: UnsafeCell::new(Job::EMPTY),
            result: UnsafeCell::new(JobResult {
                ran: Ran::Preempted,
                user_us: 0,
                fast: 0,
            }),
            waker: UnsafeCell::new(None),
            phase: AtomicU8::new(0),
            last_vector: AtomicU64::new(0),
            entries: AtomicU64::new(0),
            woke_kick: AtomicBool::new(false),
            bsp_ipi: AtomicBool::new(false),
            sleep_us: AtomicU64::new(0),
            spin_us: AtomicU64::new(0),
            posted_at: AtomicU64::new(0),
            nmi_done: AtomicBool::new(false),
            nmi_rip: AtomicU64::new(0),
            nmi_isr: AtomicU32::new(0),
            nmi_irr: AtomicU32::new(0),
            nmi_tpr: AtomicU32::new(0),
            nmi_rflags: AtomicU64::new(0),
            nmi_stack: [const { AtomicU64::new(0) }; NMI_STACK],
        }
    }

    fn online(&self) -> bool {
        self.boot.load(Ordering::Acquire) == BOOT_ONLINE
    }
}

static CPUS: [Cpu; MAX_APS] = [const { Cpu::new() }; MAX_APS];

/// Сон в `hlt` и активное ожидание всех ядер, кроме CPU 0, с запуска, мкс.
pub fn idle_us() -> (u64, u64) {
    CPUS.iter().fold((0, 0), |(sleep, spin), cpu| {
        (
            sleep + cpu.sleep_us.load(Ordering::Relaxed),
            spin + cpu.spin_us.load(Ordering::Relaxed),
        )
    })
}

/// Прибавляет `us` к счётчику, который пишет только своё ядро: без `lock`.
fn add_own(counter: &AtomicU64, us: u64) {
    counter.store(counter.load(Ordering::Relaxed) + us, Ordering::Relaxed);
}

/// Регистры управления CPU 0, которые копируют остальные ядра.
struct Regs {
    cr0: AtomicU64,
    cr4: AtomicU64,
    efer: AtomicU64,
    xcr0: AtomicU64,
    star: AtomicU64,
    lstar: AtomicU64,
    sfmask: AtomicU64,
    pat: AtomicU64,
}

static REGS: Regs = Regs {
    cr0: AtomicU64::new(0),
    cr4: AtomicU64::new(0),
    efer: AtomicU64::new(0),
    xcr0: AtomicU64::new(0),
    star: AtomicU64::new(0),
    lstar: AtomicU64::new(0),
    sfmask: AtomicU64::new(0),
    pat: AtomicU64::new(0),
};

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_SFMASK: u32 = 0xC000_0084;
const MSR_PAT: u32 = 0x277;
const CR4_OSXSAVE: u64 = 1 << 18;

pub(crate) fn rdmsr(n: u32) -> u64 {
    // SAFETY: только архитектурные MSR, которые есть на любом x86-64, и
    // объявленные гипервизором (`time.rs`).
    unsafe { Msr::new(n).read() }
}

fn xgetbv0() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: вызывается только при CR4.OSXSAVE.
    unsafe { asm!("xgetbv", in("ecx") 0, out("eax") lo, out("edx") hi, options(nostack, nomem)) };
    u64::from(lo) | (u64::from(hi) << 32)
}

/// Ядро-сборщик профиля (`profile`): последнее из запущенных.
pub fn sampler_index() -> Option<usize> {
    CPUS.iter().rposition(Cpu::online)
}

fn sampler_cpu() -> &'static Cpu {
    &CPUS[sampler_index().unwrap_or(0)]
}

/// Будит ядро `index` из `hlt` (сборщик профиля начинает работу).
pub fn wake(index: usize) {
    let cpu = &CPUS[index];
    if cpu.halted.load(Ordering::SeqCst) {
        apic::send_ipi(cpu.apic_id.load(Ordering::Relaxed), apic::KICK_VECTOR);
    }
}

/// Число ядер, на которых идут программы (CPU 0 и запущенные).
pub fn count() -> usize {
    1 + ONLINE.load(Ordering::Relaxed)
}

/// Есть ли другие ядра.
pub fn available() -> bool {
    ONLINE.load(Ordering::Relaxed) > 0
}

#[cfg(feature = "gve-ap")]
pub fn first_ap_msi_address() -> Option<u32> {
    CPUS.iter()
        .find(|cpu| cpu.online())
        .and_then(|cpu| apic::msi_address_for(cpu.apic_id.load(Ordering::Relaxed)))
}

/// Код выполняется не на CPU 0 (системный вызов программы на своём ядре).
#[inline]
pub fn on_ap() -> bool {
    STARTED.load(Ordering::Relaxed) && trap::cpu_index() != 0
}

/// Другое ядро поставило задачу CPU 0 в очередь: разбудить его, если он
/// спит или выполняет программу (тогда поток уступит, см. [`bsp_wanted`]).
///
/// Только флаги: вызывающий может держать лок (сокета, канала), которого ждёт
/// CPU 0 с выключенными прерываниями, а `send_ipi` ждёт, пока прерывание
/// примут. Само прерывание шлёт [`flush_bsp_ipi`] из `run_job`.
pub fn notify_bsp() {
    REMOTE_WAKE.store(true, Ordering::SeqCst);
    // `cpu_index` у ядер — номер в `CPUS` плюс 1 (0 — CPU 0).
    if let Some(cpu) = (trap::cpu_index() as usize)
        .checked_sub(1)
        .and_then(|i| CPUS.get(i))
    {
        cpu.bsp_ipi.store(true, Ordering::Relaxed);
    }
}

/// IPI CPU 0 после `notify_bsp` этого ядра (без локов), если он спит или в
/// программе.
fn flush_bsp_ipi(cpu: &Cpu) {
    if cpu.bsp_ipi.swap(false, Ordering::Relaxed) && BSP_MODE.load(Ordering::SeqCst) != BSP_KERNEL {
        apic::send_ipi(BSP_APIC.load(Ordering::Relaxed), apic::KICK_VECTOR);
    }
}

/// Другое ядро разбудило CPU 0 после начала круга.
pub fn remote_wake() -> bool {
    REMOTE_WAKE.load(Ordering::Acquire)
}

/// Потоки ждут занятых ядер, а CPU 0 спит: пусть заберёт один ([`reclaim`]).
/// Зовёт ядро, после которого так стало; прерывание — как у [`notify_bsp`].
fn call_idle_bsp() {
    if BSP_MODE.load(Ordering::SeqCst) == BSP_HALTED {
        notify_bsp();
    }
}

/// Исполнитель CPU 0 начинает круг: пробуждения с других ядер до этого
/// момента он увидит в очереди.
pub fn clear_remote_wake() {
    REMOTE_WAKE.store(false, Ordering::SeqCst);
}

// ---- Старт ---------------------------------------------------------------

unsafe extern "C" {
    static wsos_ap_tramp_start: u8;
    static wsos_ap_tramp_end: u8;
    static wsos_ap_tr_long: u8;
    static wsos_ap_tr_gdt: u8;
    static wsos_ap_tr_gdtr: u8;
    static wsos_ap_tr_far: u8;
    static wsos_ap_tr_cr3: u8;
    static wsos_ap_tr_entry: u8;
    static wsos_ap_tr_count: u8;
    static wsos_ap_tr_max: u8;
    static wsos_ap_tr_again: u8;
    static wsos_ap_tr_stacks: u8;
}

// Реальный режим: CS = страница << 8, IP = 0. Сразу в длинный режим (PAE,
// временная PML4 ниже 4 ГиБ, LME и NXE, затем PE и PG), дальний переход в
// 64-битный сегмент временной GDT. Там — номер ядра (lock xadd), его стек из
// таблицы и вызов ap_entry(номер). Поля данных заполняет `start` в копии.
global_asm!(
    r#"
.global wsos_ap_tramp_start
.global wsos_ap_tramp_end
.global wsos_ap_tr_long
.global wsos_ap_tr_again
.global wsos_ap_tr_gdt
.global wsos_ap_tr_gdtr
.global wsos_ap_tr_far
.global wsos_ap_tr_cr3
.global wsos_ap_tr_entry
.global wsos_ap_tr_count
.global wsos_ap_tr_max
.global wsos_ap_tr_stacks
.balign 16
.code16
wsos_ap_tramp_start:
    cli
    cld
    mov ax, cs
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    // mov eax, [cr3 - start] (16-битный адрес; разность меток — только в .short)
    .byte 0x66, 0xa1
    .short wsos_ap_tr_cr3 - wsos_ap_tramp_start
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x901
    wrmsr
    // lgdt [gdtr - start]
    .byte 0x0f, 0x01, 0x16
    .short wsos_ap_tr_gdtr - wsos_ap_tramp_start
    mov eax, cr0
    or eax, 0x80000001
    mov cr0, eax
    // jmp far dword [far - start]: в 64-битный сегмент 0x08
    .byte 0x66, 0xff, 0x2e
    .short wsos_ap_tr_far - wsos_ap_tramp_start
.code64
wsos_ap_tr_long:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, 1
    lock xadd dword ptr [rip + wsos_ap_tr_count], eax
    cmp eax, dword ptr [rip + wsos_ap_tr_max]
    jae 3f
    lea rbx, [rip + wsos_ap_tr_stacks]
    mov rsp, qword ptr [rbx + rax * 8]
    mov edi, eax
    mov rax, qword ptr [rip + wsos_ap_tr_entry]
    call rax
3:
    cli
    hlt
    jmp 3b
// Ядро, которое остановило прежнее ядро системы (`chain.rs`): уже в 64-битном
// режиме. Прерывания запрещены, NMI закрыты до первого `iretq`.
wsos_ap_tr_again:
    mov rax, qword ptr [rip + wsos_ap_tr_cr3]
    mov cr3, rax
    lgdt [rip + wsos_ap_tr_gdtr]
    // FS, GS и теневой GS — нули, как после INIT.
    xor eax, eax
    xor edx, edx
    mov ecx, 0xC0000100
    wrmsr
    inc ecx
    wrmsr
    inc ecx
    wrmsr
    jmp wsos_ap_tr_long
.balign 8
wsos_ap_tr_gdt:
    .quad 0
    .quad 0x00AF9A000000FFFF
    .quad 0x00CF92000000FFFF
wsos_ap_tr_gdtr:
    .short 23
    .quad 0
wsos_ap_tr_far:
    .long 0
    .short 0x08
.balign 8
wsos_ap_tr_cr3:
    .quad 0
wsos_ap_tr_entry:
    .quad 0
wsos_ap_tr_count:
    .long 0
wsos_ap_tr_max:
    .long 0
wsos_ap_tr_stacks:
    .fill {max_aps}, 8, 0
wsos_ap_tramp_end:
"#,
    max_aps = const MAX_APS,
);

fn sym(s: &u8) -> usize {
    s as *const u8 as usize
}

/// Где остановленные ядра ждут, когда память достанется другому ядру системы:
/// таблица страниц, код (`chain.rs`) и физический адрес его страницы. В её конце —
/// [`Mailbox`].
pub struct Park {
    pub root: u64,
    pub code: u64,
    pub page: u64,
}

/// Как новое ядро системы забирает остановленные ядра.
#[repr(C)]
struct Mailbox {
    /// Физический адрес, с которого продолжать, ниже 1 МиБ; 0 — ждать.
    entry: AtomicU64,
    /// Ответили все ядра, которые работали: запускать их INIT не нужно.
    all: AtomicU64,
}

pub const MAILBOX: u64 = PAGE - size_of::<Mailbox>() as u64;

fn mailbox(page: u64) -> &'static Mailbox {
    // SAFETY: страница кода ожидания навсегда занята (`chain.rs`), отображена по
    // смещению, её конец обнулён и выровнен.
    unsafe { &*((memory::phys_to_virt(page) + MAILBOX) as *const Mailbox) }
}

/// Останавливает остальные ядра навсегда: управление получает другое ядро
/// системы (`chain.rs`), оно заберёт их через [`Mailbox`]. `false` — ответили не
/// все.
///
/// INIT для этого не годится: на Hyper-V с процессором Intel (Azure) работавшее
/// ядро шло после него дальше по коду и таблицам прежнего ядра системы, а их
/// память была уже занята. Поэтому ядра останавливаются сами, из обработчика
/// NMI. INIT получают только те, кто не работал или не ответил.
pub fn stop_others(park: &Park) -> bool {
    let mut asked = 0;
    if STARTED.load(Ordering::Relaxed) {
        PARK_ROOT.store(park.root, Ordering::Relaxed);
        PARK_CODE.store(park.code, Ordering::Relaxed);
        asked = ask_to_halt();
        let until = time::uptime_us() + 1_000_000;
        while HALTED.load(Ordering::Acquire) < asked && time::uptime_us() < until {
            core::hint::spin_loop();
        }
    }
    let all = HALTED.load(Ordering::Acquire) >= asked;
    let online = |id: u32| CPUS.iter().any(|c| c.online() && c.apic_id.load(Ordering::Relaxed) == id);
    let me = apic::id();
    match crate::acpi::cpus() {
        Some(ids) => {
            let rest: alloc::vec::Vec<u32> =
                ids.into_iter().filter(|&id| id != me && !(all && online(id))).collect();
            if !rest.is_empty() {
                apic::stop_others(Some(&rest));
            }
        }
        None if !all => apic::stop_others(None),
        None => {}
    }
    mailbox(park.page).all.store((all && asked > 0).into(), Ordering::Release);
    all
}

/// То же при сбое ядра: без кучи и замков, ответа не ждёт.
///
/// INIT — только прикладным ядрам. Загрузочное (CPU 0) после INIT не ждёт
/// SIPI, а выполняет прошивку: она остановила бы упавшее ядро до его сброса,
/// и машина загрузилась бы без аппаратного сброса, с работающими
/// устройствами. Его останавливает только NMI ([`halt_if_asked`]).
pub fn halt_others() {
    if !STARTED.load(Ordering::Relaxed) {
        return;
    }
    ask_to_halt();
    if cpu_now() == 0 {
        apic::stop_others(None);
        return;
    }
    let (me, bsp) = (apic::id(), BSP_APIC.load(Ordering::Relaxed));
    for cpu in &CPUS {
        let id = cpu.apic_id.load(Ordering::Relaxed);
        if cpu.online() && id != me && id != bsp {
            apic::stop_others(Some(&[id]));
        }
    }
}

/// Ядро, которое останавливает остальные, плюс один; 0 — работают все.
static HALTER: AtomicU32 = AtomicU32::new(0);
/// Сколько ядер остановилось.
static HALTED: AtomicU32 = AtomicU32::new(0);
static PARK_ROOT: AtomicU64 = AtomicU64::new(0);
static PARK_CODE: AtomicU64 = AtomicU64::new(0);

/// Просит остальные ядра остановиться; возврат — скольких.
fn ask_to_halt() -> u32 {
    HALTER.store(u32::from(cpu_now()) + 1, Ordering::Release);
    let (me, bsp) = (apic::id(), BSP_APIC.load(Ordering::Relaxed));
    let mut asked = 0;
    let mut ask = |id: u32| {
        if id != me {
            apic::send_nmi(id);
            asked += 1;
        }
    };
    ask(bsp);
    for cpu in CPUS.iter().filter(|cpu| cpu.online()) {
        ask(cpu.apic_id.load(Ordering::Relaxed));
    }
    asked
}

/// Из обработчика NMI: если другое ядро просило остановиться, не возвращается.
pub fn halt_if_asked() {
    let halter = HALTER.load(Ordering::Acquire);
    if halter == 0 || halter == u32::from(cpu_now()) + 1 {
        return;
    }
    x86_64::instructions::interrupts::disable();
    apic::timer_stop();
    apic::eoi_all();
    let (root, code) = (PARK_ROOT.load(Ordering::Relaxed), PARK_CODE.load(Ordering::Relaxed));
    HALTED.fetch_add(1, Ordering::Release);
    if code != 0 {
        // SAFETY: код отображён сам на себя и в действующей таблице, и в `root`
        // (`chain.rs`); стека и памяти ему не нужно.
        unsafe { core::arch::asm!("jmp {}", in(reg) code, in("rax") root, options(noreturn)) };
    }
    loop {
        x86_64::instructions::hlt();
    }
}

/// Запускает остальные ядра и ждёт, пока они отметятся. После `apic::init`
/// и `user::init` (их регистры копируются), до первой программы.
pub fn start() {
    BSP_APIC.store(apic::id(), Ordering::Relaxed);
    REGS.cr0.store(Cr0::read_raw(), Ordering::Relaxed);
    REGS.cr4.store(Cr4::read_raw(), Ordering::Relaxed);
    REGS.efer.store(rdmsr(MSR_EFER), Ordering::Relaxed);
    if REGS.cr4.load(Ordering::Relaxed) & CR4_OSXSAVE != 0 {
        REGS.xcr0.store(xgetbv0(), Ordering::Relaxed);
    }
    REGS.star.store(rdmsr(MSR_STAR), Ordering::Relaxed);
    REGS.lstar.store(rdmsr(MSR_LSTAR), Ordering::Relaxed);
    REGS.sfmask.store(rdmsr(MSR_SFMASK), Ordering::Relaxed);
    REGS.pat.store(rdmsr(MSR_PAT), Ordering::Relaxed);

    metrics::CPUS.set(1);
    if cfg!(feature = "single-cpu") {
        log!("smp", "built with single-cpu: other CPUs are not started");
        return;
    }
    let Some(low) = memory::low_frames() else {
        log!(
            "smp",
            "no free pages below 1 MiB: other CPUs are not started"
        );
        return;
    };
    STARTED.store(true, Ordering::SeqCst);
    // Стеки на все возможные ядра; лишние вернутся после подсчёта.
    let mut stacks = [0u64; MAX_APS];
    let mut prepared = 0;
    for (i, cpu) in CPUS.iter().enumerate() {
        if !cpu.map_stacks() {
            break;
        }
        stacks[i] = cpu.stack_top(ST_KERNEL);
        prepared += 1;
    }

    // SAFETY: символы трамплина — метки в одном разделе кода.
    let (start, end, off) = unsafe {
        let start = sym(&wsos_ap_tramp_start);
        let off = |s: &u8| sym(s) - start;
        (
            start,
            sym(&wsos_ap_tramp_end),
            [
                off(&wsos_ap_tr_long),
                off(&wsos_ap_tr_gdt),
                off(&wsos_ap_tr_gdtr),
                off(&wsos_ap_tr_far),
                off(&wsos_ap_tr_cr3),
                off(&wsos_ap_tr_entry),
                off(&wsos_ap_tr_count),
                off(&wsos_ap_tr_max),
                off(&wsos_ap_tr_stacks),
                off(&wsos_ap_tr_again),
            ],
        )
    };
    let [
        o_long,
        o_gdt,
        o_gdtr,
        o_far,
        o_cr3,
        o_entry,
        o_count,
        o_max,
        o_stacks,
        o_again,
    ] = off;
    let len = end - start;
    assert!(len as u64 <= PAGE, "AP trampoline is larger than a page");
    let code = memory::phys_to_virt(low);
    let (pml4, pdpt, pd) = (low + PAGE, low + 2 * PAGE, low + 3 * PAGE);
    // SAFETY: страницы ниже 1 МиБ отложены для старта (memory::low_frames) и
    // доступны через отображение физической памяти; пишем только в копию.
    unsafe {
        core::ptr::copy_nonoverlapping(start as *const u8, code as *mut u8, len);
        let put32 = |o: usize, v: u32| ((code + o as u64) as *mut u32).write_unaligned(v);
        let put64 = |o: usize, v: u64| ((code + o as u64) as *mut u64).write_unaligned(v);
        put32(o_gdtr + 2, (low + o_gdt as u64) as u32);
        put32(o_far, (low + o_long as u64) as u32);
        put64(o_cr3, pml4);
        put64(o_entry, ap_entry as *const () as u64);
        put32(o_count, 0);
        put32(o_max, prepared as u32);
        for (i, s) in stacks.iter().enumerate() {
            put64(o_stacks + i * 8, *s);
        }
        // Временная таблица: первые 2 МиБ тождественно (код старта), верхняя
        // половина — как у ядра.
        for t in [pml4, pdpt, pd] {
            core::ptr::write_bytes(memory::phys_to_virt(t) as *mut u8, 0, PAGE as usize);
        }
        let kernel =
            memory::phys_to_virt(memory::kernel_pml4().start_address().as_u64()) as *const u64;
        let l4 = memory::phys_to_virt(pml4) as *mut u64;
        for i in 256..512 {
            l4.add(i).write(kernel.add(i).read());
        }
        l4.write(pdpt | 0x3);
        (memory::phys_to_virt(pdpt) as *mut u64).write(pd | 0x3);
        (memory::phys_to_virt(pd) as *mut u64).write(0x83);
    }
    // SAFETY: поля трамплина выровнены по 4; ядра пишут их атомарно (lock xadd).
    let started = unsafe { &*((code + o_count as u64) as *const AtomicU32) };
    let max = unsafe { &*((code + o_max as u64) as *const AtomicU32) };

    let t0 = time::uptime_us();
    // Ядра из MADT, кроме себя; не больше, чем приготовлено стеков.
    let me = apic::id();
    let targets: Option<alloc::vec::Vec<u32>> = crate::acpi::cpus().map(|ids| {
        let (ids, far): (alloc::vec::Vec<u32>, _) = ids.into_iter().partition(|&id| apic::reachable(id));
        if !far.is_empty() {
            log!(
                "smp",
                "WARNING: {} CPUs have APIC IDs that need x2APIC, which this CPU lacks: not used",
                far.len()
            );
        }
        let mut others: alloc::vec::Vec<u32> = ids.into_iter().filter(|&id| id != me).collect();
        if others.len() > prepared {
            log!(
                "smp",
                "WARNING: {} CPUs of {} are not used: at most {} can run",
                others.len() - prepared,
                1 + others.len(),
                1 + prepared
            );
            others.truncate(prepared);
        }
        others
    });
    if let Some(t) = &targets {
        log!("smp", "starting {} CPUs listed in ACPI MADT", t.len());
    }
    match crate::chain::parked().map(mailbox).filter(|m| m.all.load(Ordering::Acquire) != 0) {
        // Ядра ждут там, где их оставило прежнее ядро системы ([`stop_others`]).
        Some(mailbox) => mailbox.entry.store(low + o_again as u64, Ordering::Release),
        None => apic::start_others((low >> 12) as u8, targets.as_deref()),
    }
    // Ждём, пока все пришедшие отметятся и 50 мс никто новый не придёт; не дольше секунды.
    let (mut seen, mut changed) = (0, time::uptime_us());
    loop {
        let now = time::uptime_us();
        let c = (started.load(Ordering::Acquire) as usize).min(prepared);
        if c != seen {
            seen = c;
            changed = now;
        }
        let ready = CPUS[..c].iter().all(Cpu::online);
        if now - t0 >= 1_000_000 || (ready && now - changed >= 50_000) {
            break;
        }
        time::spin_us(1_000);
    }
    // Опоздавшие встанут в трамплине (номер не меньше max) или в ap_entry
    // (BOOT_LATE). Стеки тех, кто номера не получил, — обратно.
    max.store(0, Ordering::SeqCst);
    core::sync::atomic::fence(Ordering::SeqCst);
    let claimed = (started.load(Ordering::SeqCst) as usize).min(prepared);
    let mut online = 0;
    let mut late = 0;
    for cpu in &CPUS[..claimed] {
        if cpu
            .boot
            .compare_exchange(BOOT_WAIT, BOOT_LATE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            late += 1;
        } else {
            online += 1;
        }
    }
    for cpu in &CPUS[claimed..prepared] {
        cpu.unmap_stacks();
    }
    for cpu in &CPUS[..claimed] {
        let stack = |i: usize| (cpu.stack_top(i), AP_STACKS[i]);
        // SAFETY: ядро ждёт первого задания и в программы ещё не входило.
        unsafe {
            speculation::attach(
                cpu.percpu.get(),
                cpu.tables.get(),
                &[ST_TRAP, ST_DOUBLE_FAULT, ST_NMI, ST_DEBUG, ST_MACHINE_CHECK].map(stack),
            );
        }
    }
    if queue::ENABLED {
        queue::find_shared_cores(me);
    }
    ONLINE.store(online, Ordering::Release);
    metrics::CPUS.set(1 + online as u64);
    log!(
        "smp",
        "{} CPUs: {online} more started in {} ms{}",
        1 + online,
        (time::uptime_us() - t0) / 1000,
        if late > 0 {
            alloc::format!(", {late} late (parked)")
        } else {
            alloc::string::String::new()
        }
    );
}

/// Вход ядра после трамплина: на своём стеке, на временной таблице страниц.
extern "C" fn ap_entry(index: u32) -> ! {
    let cpu = &CPUS[index as usize];
    let base = cpu.stack_bottom(ST_KERNEL);
    // Канарейка на дне стека (Я6). Под стеком теперь защитная страница, и
    // переполнение — double fault; канарейка ловит запись прямо у дна.
    // SAFETY: дно своего стека, до него ещё далеко.
    unsafe {
        for i in 0..CANARY_WORDS {
            ((base + i * 8) as *mut u64).write_volatile(CANARY);
        }
    }
    // SAFETY: регистры — как у CPU 0 (он их настроил и не меняет); таблица
    // ядра содержит всю верхнюю половину, где мы исполняемся.
    unsafe {
        Cr3::write(memory::kernel_pml4(), Cr3Flags::empty());
        Cr0::write_raw(REGS.cr0.load(Ordering::Relaxed));
        Cr4::write_raw(REGS.cr4.load(Ordering::Relaxed));
        Msr::new(MSR_EFER).write(REGS.efer.load(Ordering::Relaxed));
        let xcr0 = REGS.xcr0.load(Ordering::Relaxed);
        if xcr0 != 0 {
            asm!("xsetbv", in("ecx") 0, in("eax") xcr0 as u32, in("edx") (xcr0 >> 32) as u32, options(nostack, nomem));
        }
        Msr::new(MSR_PAT).write(REGS.pat.load(Ordering::Relaxed));
        Msr::new(MSR_STAR).write(REGS.star.load(Ordering::Relaxed));
        Msr::new(MSR_LSTAR).write(REGS.lstar.load(Ordering::Relaxed));
        Msr::new(MSR_SFMASK).write(REGS.sfmask.load(Ordering::Relaxed));
        gdt::load(
            &mut *cpu.tables.get(),
            gdt::Stacks {
                trap: cpu.stack_top(ST_TRAP),
                double_fault: cpu.stack_top(ST_DOUBLE_FAULT),
                nmi: cpu.stack_top(ST_NMI),
                debug: cpu.stack_top(ST_DEBUG),
                machine_check: cpu.stack_top(ST_MACHINE_CHECK),
            },
        );
        crate::interrupts::load();
        trap::set_percpu(cpu.percpu.get(), u64::from(index) + 1);
    }
    speculation::init_cpu();
    apic::init_ap();
    crate::steal::init_cpu();
    cpu.apic_id.store(apic::id(), Ordering::Relaxed);
    if cpu
        .boot
        .compare_exchange(BOOT_WAIT, BOOT_ONLINE, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        park();
    }
    if queue::ENABLED {
        queue::ap_loop(cpu, index as usize)
    }
    ap_loop(cpu)
}

fn park() -> ! {
    loop {
        x86_64::instructions::interrupts::disable();
        x86_64::instructions::hlt();
    }
}

// ---- Другое ядро: цикл заданий -------------------------------------------

/// Слова канарейки на дне стека AP и их значение.
const CANARY_WORDS: u64 = 8;
const CANARY: u64 = 0x5753_4f53_5354_4b21;

fn ap_loop(cpu: &'static Cpu) -> ! {
    let mut ticking = false;
    loop {
        wait_job(cpu, &mut ticking);
        run_job(cpu, &mut ticking);
        check_canary(cpu);
    }
}

/// Стек AP дошёл до дна (FAILURES Я6). Ниже — защитная страница, но запись
/// у самого дна без перехода через неё видна только так: сообщение и
/// перезагрузка.
fn check_canary(cpu: &Cpu) {
    let base = cpu.stack_bottom(ST_KERNEL);
    // SAFETY: дно своего стека (записано в `ap_entry`).
    let ok = (0..CANARY_WORDS)
        .all(|i| unsafe { ((base + i * 8) as *const u64).read_volatile() } == CANARY);
    if !ok {
        log_raw!(
            "smp",
            "EXCEPTION kernel stack overflow on an AP: canary at {base:#x} overwritten"
        );
        crate::interrupts::fatal(false)
    }
}

/// Ждёт задание: сначала активно ([`SPIN_US`]), потом в `hlt` с остановленным таймером.
fn wait_job(cpu: &Cpu, ticking: &mut bool) {
    let mut since = time::uptime_us();
    loop {
        if cpu.state.load(Ordering::Acquire) == POSTED {
            return;
        }
        if crate::profile::active() && this_ap().is_some_and(|c| core::ptr::eq(c, sampler_cpu())) {
            crate::profile::sampler_loop();
            since = time::uptime_us();
            continue;
        }
        if time::uptime_us() - since < SPIN_US {
            core::hint::spin_loop();
            continue;
        }
        if *ticking {
            apic::timer_stop();
            *ticking = false;
        }
        cpu.woke_kick.store(false, Ordering::Relaxed);
        cpu.halted.store(true, Ordering::SeqCst);
        if cpu.state.load(Ordering::SeqCst) == POSTED {
            cpu.halted.store(false, Ordering::Relaxed);
            return;
        }
        // Прерывание между проверкой и hlt остаётся ожидающим и будит hlt.
        // Таймер — страховка: если пробуждение (IPI) пропало, задание
        // подождёт до 10 мс, а не вечно.
        apic::timer_once(HALT_TIMEOUT_MS);
        x86_64::instructions::interrupts::enable_and_hlt();
        x86_64::instructions::interrupts::disable();
        cpu.halted.store(false, Ordering::Relaxed);
        #[cfg(feature = "gve-ap")]
        flush_bsp_ipi(cpu);

        since = time::uptime_us();
    }
}

fn run_job(cpu: &Cpu, ticking: &mut bool) {
    ap_panic_test();
    cpu.state.store(RUNNING, Ordering::Release);
    // Задание ждало ядро дольше 1 мс — пробуждение пропало, ядро разбудил
    // таймер-страховка.
    let waited = time::uptime_us().saturating_sub(cpu.posted_at.load(Ordering::Relaxed));
    metrics::AP_PICKUP_US_MAX.max(waited);
    if waited > 1_000 && !cpu.woke_kick.load(Ordering::Relaxed) {
        metrics::AP_LOST_WAKEUPS.inc();
    }
    cpu.phase.store(1, Ordering::Relaxed);
    cpu.entries.store(0, Ordering::Relaxed);
    // SAFETY: задание записано CPU 0 до POSTED (прочитано с Acquire); контекст
    // и область FPU принадлежат ядру до DONE (ApRun не отпускает поток).
    let job = unsafe { *cpu.job.get() };
    let ctx = unsafe { &mut *job.ctx };
    let start = time::uptime_us();
    let mut ran = Ran::Preempted;
    let mut fast = 0u32;
    // Сколько времени задания уже записано на бюджет программы, мкс.
    let mut charged = 0u64;
    // Время заходов в программу сверх `USER_SPAN_MAX_US` (ядро стояло): на
    // счёт не идёт.
    let mut stolen = 0u64;
    if !cpu.kick.swap(false, Ordering::AcqRel) {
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
        // SAFETY: процесс потока жив до DONE.
        speculation::run(unsafe { crate::user::fast::program(job.owner) });
        FsBase::write(x86_64::VirtAddr::new(ctx.fs_base));
        // SAFETY: область потока, им сейчас никто не пользуется.
        unsafe { crate::user::fpu::restore_area(job.fpu) };
        if !*ticking {
            apic::timer_start();
            *ticking = true;
        }
        loop {
            cpu.phase.store(2, Ordering::Relaxed);
            cpu.entries.fetch_add(1, Ordering::Relaxed);
            // SAFETY: пространство процесса активно, контекст жив до DONE.
            let entered = time::uptime_us();
            let steal_entered = crate::steal::now_us();
            #[cfg(feature = "nvme-irq-test")]
            crate::interrupts::test_queue_nvme_on_user_entry(crate::interrupts::IrqContext::ApUser);
            let exit = unsafe { trap::enter(ctx) };
            stolen += crate::user::cpu::stolen(time::uptime_us() - entered, steal_entered);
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
                    // SAFETY: процесс и сигналы потока живы до DONE (их держит
                    // задача, ждущая задание); таблица процесса загружена.
                    match AP_FAST
                        .then(|| unsafe {
                            crate::user::fast::syscall(ctx, job.owner, job.pml4, None)
                        })
                        .and_then(crate::user::fast::Outcome::done)
                    {
                        Some(ret) => {
                            ctx.gprs.rax = ret as u64;
                            fast += 1;
                        }
                        None => {
                            ran = Ran::Syscall;
                            break;
                        }
                    }
                }
                Exit::Trap { vector, error } => match vector {
                    v if v == apic::TIMER_VECTOR => {
                        crate::interrupts::handle_apic_irq(
                            vector,
                            crate::interrupts::IrqContext::ApUser,
                        );
                        let now = time::uptime_us();
                        let ran = now - start;
                        // Бюджет процессора программы — на каждом тике: поток,
                        // исчерпавший его, возвращается, не досчитав квант.
                        let used = ran.saturating_sub(stolen);
                        // SAFETY: процесс потока жив до DONE.
                        let exhausted = unsafe {
                            crate::user::fast::charge(job.owner, used.saturating_sub(charged))
                        };
                        charged = charged.max(used);
                        if exhausted {
                            break;
                        }
                        // SAFETY: процесс и сигналы потока живы до DONE.
                        if (ran >= AP_SLICE_US
                            && (ran >= AP_SLICE_MAX_US
                                || now.saturating_sub(AP_WANTED_AT.load(Ordering::Relaxed))
                                    < AP_SLICE_US))
                            || unsafe { crate::user::fast::needs_cpu0(job.owner) }
                        {
                            break;
                        }
                    }
                    v if crate::interrupts::handle_apic_irq(
                        v,
                        crate::interrupts::IrqContext::ApUser,
                    ) || v == 2 => {}
                    _ => {
                        let cr2 = x86_64::registers::control::Cr2::read_raw();
                        // SAFETY: как у системного вызова выше.
                        // Обработанный здесь отказ — дальше к проверке `kick`
                        // (CPU 0 может ждать вытеснения).
                        let handled = vector == 14
                            && AP_FAST
                            && unsafe { crate::user::fast::page_fault(job.owner, cr2, error) };
                        if !handled {
                            ran = Ran::Fault { vector, error, cr2 };
                            break;
                        }
                    }
                },
            }
            flush_bsp_ipi(cpu);
            if cpu.kick.swap(false, Ordering::AcqRel) {
                break;
            }
        }
        cpu.phase.store(4, Ordering::Relaxed);
        // SAFETY: как restore выше.
        unsafe { crate::user::fpu::save_area(job.fpu) };
        // SAFETY: таблица ядра действительна всегда; таблицу процесса больше не держим.
        unsafe { Cr3::write(memory::kernel_pml4(), Cr3Flags::empty()) };
    }
    let user_us = (time::uptime_us() - start).saturating_sub(stolen);
    // SAFETY: процесс потока жив до DONE.
    unsafe {
        crate::user::fast::stolen(job.owner, stolen);
        crate::user::fast::charge(job.owner, user_us.saturating_sub(charged));
    };
    // SAFETY: результат читает CPU 0 только после DONE.
    unsafe { *cpu.result.get() = JobResult { ran, user_us, fast } };
    cpu.phase.store(5, Ordering::Relaxed);
    cpu.state.store(DONE, Ordering::SeqCst);
    notify_remote(cpu);
}

/// Поток вернулся (отметка уже сделана): прерывание CPU 0, если он спит или
/// в программе, — и за отложенное [`notify_bsp`].
fn notify_remote(cpu: &Cpu) {
    cpu.bsp_ipi.store(false, Ordering::Relaxed);
    if BSP_MODE.load(Ordering::SeqCst) != BSP_KERNEL {
        apic::send_ipi(BSP_APIC.load(Ordering::Relaxed), apic::KICK_VECTOR);
    }
}

// ---- CPU 0 ---------------------------------------------------------------

/// Отдаёт поток свободному ядру. `None` — свободных нет (выполнять на CPU 0).
/// `fpu` — область потока, уже не в регистрах CPU 0 (`FpuState::release`).
/// `hint` — ядро, где поток был в прошлый раз: если оно свободно — туда
/// (его кэши и TLB помнят поток).
pub fn post(
    ctx: &mut UserContext,
    fpu: *mut u8,
    pml4: u64,
    owner: crate::user::fast::Owner,
    hint: Option<usize>,
    burst_us: u64,
) -> Option<ApRun> {
    debug_assert_eq!(trap::cpu_index(), 0);
    if queue::ENABLED {
        return queue::post(ctx, fpu, pml4, owner, hint, burst_us).map(ApRun::Queued);
    }
    let free = |i: usize, c: &Cpu| {
        c.online() && c.state.load(Ordering::Acquire) == IDLE && !crate::profile::is_sampler(i)
    };
    let found = hint
        .filter(|&h| h < MAX_APS && free(h, &CPUS[h]))
        .map(|h| (h, &CPUS[h]))
        .or_else(|| CPUS.iter().enumerate().find(|&(i, c)| free(i, c)));
    let Some((i, cpu)) = found else {
        AP_WANTED_AT.store(time::uptime_us(), Ordering::Relaxed);
        return None;
    };
    // SAFETY: ядро в IDLE задание не читает.
    unsafe {
        *cpu.job.get() = Job {
            ctx,
            fpu,
            pml4,
            owner,
        }
    };
    cpu.kick.store(false, Ordering::Relaxed);
    cpu.posted_at.store(time::uptime_us(), Ordering::Relaxed);
    cpu.state.store(POSTED, Ordering::SeqCst);
    if cpu.halted.load(Ordering::SeqCst) {
        apic::send_ipi(cpu.apic_id.load(Ordering::Relaxed), apic::KICK_VECTOR);
    }
    metrics::AP_RUNS.inc();
    Some(ApRun::Single(Single { cpu: i }))
}

/// Поток на другом ядре; готов, когда ядро вернуло его. Сброс футуры (отмена
/// задачи) выводит поток из программы и ждёт: контекст не освобождается,
/// пока ядро им пользуется.
pub enum ApRun {
    /// Без очередей: ядро занято этим потоком.
    Single(Single),
    /// С очередями ([`queue`]).
    Queued(queue::Job),
}

pub use queue::{ENABLED as QUEUES, Returned};
/// Поток, который столько считал и не ждал, уступает проснувшимся.
/// `WSOS_BURST_US=N` при сборке — `N` (замеры).
pub const BURST_US: u64 = match option_env!("WSOS_BURST_US") {
    Some(s) => parse_u64(s),
    None => 2_000,
};

impl ApRun {
    /// Номер ядра (подсказка для следующего `post`).
    pub fn cpu(&self) -> usize {
        match self {
            ApRun::Single(s) => s.cpu,
            ApRun::Queued(j) => j.cpu(),
        }
    }
}

impl Future for ApRun {
    type Output = Returned;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Returned> {
        match &mut *self {
            ApRun::Single(s) => Pin::new(s).poll(cx),
            ApRun::Queued(j) => Pin::new(j).poll(cx),
        }
    }
}

pub struct Single {
    cpu: usize,
}

impl Single {
    fn take(&self) -> JobResult {
        let cpu = &CPUS[self.cpu];
        // SAFETY: состояние DONE прочитано с Acquire: результат записан.
        let r = unsafe { *cpu.result.get() };
        // SAFETY: waker — только CPU 0.
        unsafe { *cpu.waker.get() = None };
        cpu.state.store(IDLE, Ordering::Release);
        metrics::AP_USER_US.add(r.user_us);
        r
    }
}

impl Future for Single {
    type Output = Returned;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Returned> {
        let cpu = &CPUS[self.cpu];
        if cpu.state.load(Ordering::Acquire) == DONE {
            let r = self.take();
            return Poll::Ready(Returned {
                ran: r.ran,
                user_us: r.user_us,
                fast: r.fast,
                parked_us: 0,
                wait: None,
                burst_us: r.user_us,
            });
        }
        // SAFETY: waker — только CPU 0 (здесь и в `poll`).
        unsafe { *cpu.waker.get() = Some(cx.waker().clone()) };
        Poll::Pending
    }
}

impl Drop for Single {
    fn drop(&mut self) {
        let cpu = &CPUS[self.cpu];
        if cpu.state.load(Ordering::Acquire) != IDLE {
            kick_wait(cpu);
            self.take();
        }
    }
}

/// Выводит ядро из программы и ждёт, пока оно вернёт задание (`DONE`).
fn kick_wait(cpu: &Cpu) {
    kick_until(cpu, || cpu.state.load(Ordering::Acquire) == DONE);
}

/// Просит ядро выйти из программы и ждёт `left`.
fn kick_until(cpu: &Cpu, left: impl Fn() -> bool) {
    cpu.kick.store(true, Ordering::SeqCst);
    apic::send_ipi(cpu.apic_id.load(Ordering::Relaxed), apic::KICK_VECTOR);
    // Машину могли остановить посреди ожидания (снимок, миграция): ядро за это
    // время из программы выйти не могло, и скачок часов в срок не идёт.
    let mut patience = Patience::new(time::uptime_us(), crate::sync::PAUSE_MS * 1000);
    let mut warned = false;
    while !left() {
        for _ in 0..16 {
            core::hint::spin_loop();
        }
        let waited = patience.waited(time::uptime_us());
        if waited > EVICT_WARN_US && !warned {
            warned = true;
            let (rip, rflags) = if queue::ENABLED {
                (0, 0)
            } else {
                // SAFETY: только чтение для диагностики (контекст может меняться).
                unsafe {
                    let job = *cpu.job.get();
                    ((*job.ctx).rip, (*job.ctx).rflags)
                }
            };
            log_raw!(
                "smp",
                "CPU {} stuck: state {} phase {} kick {} halted {} last vector {:#x} entries {} user rip {rip:#x} rflags {rflags:#x}; NMI to it",
                cpu.apic_id.load(Ordering::Relaxed),
                cpu.state.load(Ordering::Relaxed),
                cpu.phase.load(Ordering::Relaxed),
                cpu.kick.load(Ordering::Relaxed),
                cpu.halted.load(Ordering::Relaxed),
                cpu.last_vector.load(Ordering::Relaxed),
                cpu.entries.load(Ordering::Relaxed)
            );
            cpu.nmi_done.store(false, Ordering::SeqCst);
            apic::send_nmi(cpu.apic_id.load(Ordering::Relaxed));
        }
        if warned {
            report_nmi(cpu, false);
        }
        if waited > EVICT_LIMIT_US {
            log_raw!(
                "smp",
                "still stuck: state {} phase {} last vector {:#x} entries {}",
                cpu.state.load(Ordering::Relaxed),
                cpu.phase.load(Ordering::Relaxed),
                cpu.last_vector.load(Ordering::Relaxed),
                cpu.entries.load(Ordering::Relaxed)
            );
            panic!(
                "smp: CPU with APIC id {} does not return the thread",
                cpu.apic_id.load(Ordering::Relaxed)
            );
        }
    }
    if warned {
        report_nmi(cpu, true);
    }
}

/// Текст в буфере на стеке; не вошедшее отбрасывается.
struct StackText<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl StackText<'_> {
    fn as_str(&self) -> &str {
        // Пишется только целыми строками `str` (см. `write_str`).
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for StackText<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.buf.len() - self.len;
        if s.len() > room {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

/// Что ядро увидело по NMI (`nmi_seen`); после возврата потока — подождать
/// ответа до 100 мс.
fn report_nmi(cpu: &Cpu, wait: bool) {
    let t0 = time::uptime_us();
    while wait && !cpu.nmi_done.load(Ordering::Acquire) && time::uptime_us() - t0 < 100_000 {
        core::hint::spin_loop();
    }
    if cpu.nmi_done.swap(false, Ordering::AcqRel) {
        log_raw!(
            "smp",
            "CPU {} at NMI: rip {:#x} rflags {:#x}, ISR 0x20-0x3f {:#010x}, IRR {:#010x}, TPR {:#x}, halted {}",
            cpu.apic_id.load(Ordering::Relaxed),
            cpu.nmi_rip.load(Ordering::Relaxed),
            cpu.nmi_rflags.load(Ordering::Relaxed),
            cpu.nmi_isr.load(Ordering::Relaxed),
            cpu.nmi_irr.load(Ordering::Relaxed),
            cpu.nmi_tpr.load(Ordering::Relaxed),
            cpu.halted.load(Ordering::Relaxed)
        );
        // Без кучи: зависший лок может быть локом самой кучи, а на AP куча
        // недоступна (аудит 2026-12-17, P2-M8). Адрес — до 19 знаков с
        // пробелом, глубина цепочки мала: буфера хватает.
        let mut buf = [0u8; 320];
        let mut s = StackText {
            buf: &mut buf,
            len: 0,
        };
        for a in &cpu.nmi_stack {
            let a = a.load(Ordering::Relaxed);
            if a == 0 {
                break;
            }
            let _ = core::fmt::Write::write_fmt(&mut s, format_args!(" {a:#x}"));
        }
        log_raw!(
            "smp",
            "CPU {} stack:{}",
            cpu.apic_id.load(Ordering::Relaxed),
            s.as_str()
        );
    }
}

/// Сборка `ap-panic-test`: следующее задание на другом ядре паникует.
static AP_PANIC_ARMED: AtomicBool = AtomicBool::new(false);
/// `ap-panic-log-test`: другое ядро готово к панике и ждёт, пока CPU 0
/// возьмёт лок лога.
static AP_PANIC_HIT: AtomicBool = AtomicBool::new(false);
static AP_PANIC_LOG_HELD: AtomicBool = AtomicBool::new(false);

/// Проверка отчёта о сбое другого ядра (`tools/test-volume.sh`): через 5 с
/// после запуска сервера — когда программа уже работает и том подключён —
/// первое же задание на другом ядре паникует.
pub fn spawn_panic_test() {
    if !cfg!(feature = "ap-panic-test") {
        return;
    }
    crate::executor::spawn(async {
        crate::timer::sleep_ms(5000).await;
        log!("test", "ap-panic-test: the next job on another CPU panics");
        AP_PANIC_ARMED.store(true, Ordering::Release);
        if cfg!(feature = "ap-panic-log-test") {
            while !AP_PANIC_HIT.load(Ordering::Acquire) {
                crate::timer::sleep_ms(1).await;
            }
            crate::serial::busy_test(&AP_PANIC_LOG_HELD);
        }
        if cfg!(feature = "ap-panic-pair-test") {
            while !AP_PANIC_HIT.load(Ordering::Acquire) {
                crate::timer::sleep_ms(1).await;
            }
            lock_pair(&PAIR.1, &PAIR.0);
        }
    });
}

/// Замки проверки `ap-panic-pair-test`: CPU 0 берёт их в обратном порядке.
static PAIR: (crate::sync::IrqMutex<()>, crate::sync::IrqMutex<()>) = (
    crate::sync::IrqMutex::new("test pair first", ()),
    crate::sync::IrqMutex::new("test pair second", ()),
);

/// Берёт `own`, ждёт, пока другое ядро возьмёт `other`, и встаёт на нём.
fn lock_pair(own: &crate::sync::IrqMutex<()>, other: &crate::sync::IrqMutex<()>) {
    let _own = own.lock();
    AP_PANIC_HIT.store(true, Ordering::Release);
    while !other.is_locked() {
        core::hint::spin_loop();
    }
    drop(other.lock());
}

/// Сборка `ap-panic-test`, взведена: паника на этом (другом) ядре. Зовут
/// оба пути заданий — `run_job` и очередь потоков (`queue::run`).
fn ap_panic_test() {
    if cfg!(feature = "ap-panic-test") && AP_PANIC_ARMED.load(Ordering::Acquire) {
        if cfg!(feature = "ap-panic-log-test") {
            AP_PANIC_HIT.store(true, Ordering::Release);
            let start = time::uptime_us();
            while !AP_PANIC_LOG_HELD.load(Ordering::Acquire)
                && time::uptime_us() - start < 1_000_000
            {
                core::hint::spin_loop();
            }
        }
        if cfg!(feature = "ap-panic-pair-test") {
            lock_pair(&PAIR.0, &PAIR.1);
        }
        panic!(
            "ap-panic-test: deliberate kernel panic on CPU {}",
            trap::cpu_index()
        );
    }
}

/// NMI ядру CPU 0 (отчёт о сбое другого ядра, `crash::save`).
pub fn nmi_bsp() {
    apic::send_nmi(BSP_APIC.load(Ordering::Relaxed));
}

/// Номер этого ядра (0 — CPU 0 или до запуска остальных).
pub fn cpu_now() -> u8 {
    if STARTED.load(Ordering::Relaxed) {
        trap::cpu_index() as u8
    } else {
        0
    }
}

/// Диагностика: где сейчас ядро `index` (NMI, rip и цепочка возвратов в лог).
/// Для CPU 0 и этого же ядра ничего не делает.
pub fn dump_cpu(index: u8) {
    let index = usize::from(index);
    if index == 0 || index == usize::from(cpu_now()) || index > CPUS.len() {
        return;
    }
    let cpu = &CPUS[index - 1];
    // Контекст программы (`job.ctx`) не читается: ядро могло уже отдать его,
    // и память под ним — чужая. Адрес покажет ответ на NMI.
    log_raw!(
        "smp",
        "CPU {index}: state {} phase {} last vector {:#x} entries {}; NMI to it",
        cpu.state.load(Ordering::Relaxed),
        cpu.phase.load(Ordering::Relaxed),
        cpu.last_vector.load(Ordering::Relaxed),
        cpu.entries.load(Ordering::Relaxed)
    );
    cpu.nmi_done.store(false, Ordering::SeqCst);
    apic::send_nmi(cpu.apic_id.load(Ordering::Relaxed));
    let t0 = time::uptime_us();
    while !cpu.nmi_done.load(Ordering::Acquire) && time::uptime_us() - t0 < 100_000 {
        core::hint::spin_loop();
    }
    if cpu.nmi_done.load(Ordering::Acquire) {
        report_nmi(cpu, false);
    } else {
        log_raw!(
            "smp",
            "CPU {index}: no answer to NMI, phase {}",
            cpu.phase.load(Ordering::Relaxed)
        );
    }
}

/// Ядро этого кода получило KICK (в обработчике база GS — ядра).
pub fn kicked() {
    // Номер в `CPUS` плюс 1; у CPU 0 — 0, и ему отметка не нужна. Номер APIC
    // для этого не годится: его чтение под гипервизором — выход из машины.
    let cpu = (trap::cpu_index() as usize).checked_sub(1);
    if let Some(cpu) = cpu.and_then(|i| CPUS.get(i)) {
        cpu.woke_kick.store(true, Ordering::Relaxed);
    }
}

/// NMI на ядре (не CPU 0): запомнить, где оно и что ждёт в локальном APIC.
/// Без блокировок и лога — выводит CPU 0 (`kick_wait`).
/// `false` — это CPU 0.
pub fn nmi_seen(rip: u64, rflags: u64, rbp: u64) -> bool {
    let Some(cpu) = this_ap() else { return false };
    // Только кадры на стеке ядра этого ядра (обычном или входа из кольца 3):
    // NMI в окне входа в ядро застаёт rbp программы, а она может выставить
    // любой адрес верхней половины, в том числе неотображённый (FAILURES Я2).
    let ranges = [ST_KERNEL, ST_TRAP].map(|i| (cpu.stack_bottom(i), cpu.stack_top(i)));
    if crate::profile::active() {
        crate::profile::sample_kernel(rip, rbp, index_of(cpu), ranges);
    }
    let mut fp = rbp;
    for slot in &cpu.nmi_stack {
        // `high - fp`, а не `fp + 16`: rbp программы у самого конца адресного
        // пространства переполнил бы сумму и прошёл бы проверку.
        let inside = ranges
            .iter()
            .any(|&(low, high)| fp >= low && fp < high && high - fp >= 16);
        let ret = if inside && fp % 8 == 0 {
            // SAFETY: код ядра собран с указателями кадров; fp и fp + 8 —
            // внутри стеков этого ядра (проверено выше).
            let (next, ret) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
            fp = next;
            ret
        } else {
            0
        };
        slot.store(ret, Ordering::Relaxed);
    }
    let (isr, irr, tpr) = apic::pending_state();
    cpu.nmi_rip.store(rip, Ordering::Relaxed);
    cpu.nmi_rflags.store(rflags, Ordering::Relaxed);
    cpu.nmi_isr.store(isr, Ordering::Relaxed);
    cpu.nmi_irr.store(irr, Ordering::Relaxed);
    cpu.nmi_tpr.store(tpr, Ordering::Relaxed);
    cpu.nmi_done.store(true, Ordering::Release);
    true
}

/// Номер ядра: CPU 0 — 0, дальше — по таблице.
fn index_of(cpu: &'static Cpu) -> u64 {
    CPUS.iter().position(|c| core::ptr::eq(c, cpu)).map_or(0, |i| i as u64 + 1)
}

/// NMI профиля всем ядрам, кроме CPU 0 и сборщика; сколько их.
pub fn sample_others() -> u64 {
    let sampler = sampler_index();
    let others = CPUS.iter().enumerate();
    let mut sent = 0;
    for (_, cpu) in others.filter(|(i, c)| c.online() && Some(*i) != sampler) {
        apic::send_nmi(cpu.apic_id.load(Ordering::Relaxed));
        sent += 1;
    }
    sent
}

/// Своя запись `CPUS` (у CPU 0 — нет). По номеру локального APIC, не через
/// GS: NMI может прийти на границе `swapgs`, когда база GS — программы.
/// Адрес в защитной странице под стеком ядра первого из запущенных ядер
/// (`guard-test`); `None` — других ядер нет.
#[cfg(feature = "guard-test")]
pub fn guard_probe() -> Option<u64> {
    (ONLINE.load(Ordering::Acquire) > 0).then(|| CPUS[0].stack_bottom(ST_KERNEL) - 8)
}

fn this_ap() -> Option<&'static Cpu> {
    let id = apic::id();
    CPUS.iter()
        .find(|c| c.online() && c.apic_id.load(Ordering::Relaxed) == id)
}

/// Перед тем как снять или ограничить отображения процесса с таблицей
/// `pml4`: его потоки на других ядрах выводятся из программы (и ждутся). При
/// следующем заходе ядро загрузит CR3 заново — без устаревших записей TLB.
/// Сторож держат, пока отображения меняются: с очередями ядра берут потоки
/// сами, и до его сброса потоки этого процесса им не выдаются.
pub fn evict(pml4: u64) -> Evicted {
    crate::sync::note_eviction();
    let held = Timer::start(Op::Hold);
    let wait = Timer::start(Op::Evict);
    if queue::ENABLED {
        queue::hold(pml4);
    } else {
        evict_where(Some(pml4));
    }
    wait.stop();
    Evicted(Some(held))
}

#[must_use = "threads of the process may return as soon as this is dropped"]
pub struct Evicted(Option<Timer>);

impl Drop for Evicted {
    fn drop(&mut self) {
        // Изменения сделаны, потоки ещё не вернулись: до начала изменений ядро
        // могло зайти в программу и набрать прежних записей TLB.
        speculation::tables_changed();
        if queue::ENABLED {
            queue::release();
        }
        if let Some(held) = self.0.take() {
            held.stop();
        }
    }
}

/// `membarrier`: потоки процесса с таблицей `pml4` на
/// других ядрах выводятся из программы и ждутся. Прерывание в кольце 3 и
/// возврат в ядро — сериализующие операции: после возврата все записи этих
/// потоков видны, как после барьера на каждом из них.
pub fn barrier(pml4: u64) {
    crate::sync::note_eviction();
    if queue::ENABLED {
        return queue::barrier(pml4);
    }
    evict_where(Some(pml4));
}

fn evict_where(pml4: Option<u64>) {
    for cpu in CPUS.iter().filter(|c| c.online()) {
        let st = cpu.state.load(Ordering::Acquire);
        // SAFETY: задание записано CPU 0 (это мы), ядро его не меняет.
        if (st == POSTED || st == RUNNING)
            && pml4.is_none_or(|p| unsafe { (*cpu.job.get()).pml4 } == p)
        {
            metrics::AP_EVICTIONS.inc();
            kick_wait(cpu);
        }
    }
}

/// Исполнитель: будит задачи, чьи потоки вернулись с других ядер.
pub fn poll() {
    if queue::ENABLED {
        return queue::poll();
    }
    for cpu in CPUS.iter() {
        if cpu.state.load(Ordering::Acquire) == DONE {
            // SAFETY: waker — только CPU 0.
            if let Some(w) = unsafe { (*cpu.waker.get()).take() } {
                w.wake();
            }
        }
    }
}

/// Есть вернувшиеся потоки, чьи задачи ещё не разбужены.
/// Другое ядро вернуло поток, и его задача ждёт (для активного ожидания CPU 0).
pub fn has_done_work() -> bool {
    has_done()
}

/// CPU 0 нечего делать, а потоки ждут занятых ядер: забирает один себе.
/// `true` — его задача готова.
pub fn reclaim() -> bool {
    queue::ENABLED && queue::reclaim()
}

/// Потоки ждут занятых ядер (для активного ожидания CPU 0).
pub fn overloaded() -> bool {
    queue::ENABLED && queue::overloaded()
}

fn has_done() -> bool {
    if queue::ENABLED {
        return queue::has_done();
    }
    // SAFETY: waker — только CPU 0.
    CPUS.iter()
        .any(|c| c.state.load(Ordering::Acquire) == DONE && unsafe { (*c.waker.get()).is_some() })
}

/// CPU 0 собирается спать в `hlt`: `false` — нельзя, есть что будить. После
/// `true` другие ядра будят его прерыванием; после `hlt` — [`bsp_awake`].
/// Прерывания запрещены.
pub fn bsp_may_halt() -> bool {
    BSP_MODE.store(BSP_HALTED, Ordering::SeqCst);
    if has_done() || overloaded() || REMOTE_WAKE.swap(false, Ordering::SeqCst) {
        BSP_MODE.store(BSP_KERNEL, Ordering::SeqCst);
        return false;
    }
    true
}

pub fn bsp_awake() {
    BSP_MODE.store(BSP_KERNEL, Ordering::SeqCst);
}

/// CPU 0 входит в программу сам (`true`) или вернулся (`false`): пока он в
/// программе, вернувшееся с другого ядра задание будит его прерыванием.
pub fn bsp_in_user(user: bool) {
    BSP_MODE.store(if user { BSP_USER } else { BSP_KERNEL }, Ordering::SeqCst);
}
