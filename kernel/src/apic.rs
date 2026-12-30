//! Прерывания: локальный APIC с периодическим таймером и векторы для MSI.
//!
//! Режим x2APIC (регистры — MSR, ICR одной записью, 32-битные номера ядер)
//! включается, если его уже включила прошивка (обязательно: обратно в xAPIC
//! без выключения APIC не перейти; так бывает на машинах с номерами ядер
//! больше 254), или по `WSOS_X2APIC=1` при сборке, если процессор его
//! поддерживает. По умолчанию — xAPIC: x2APIC проверен только там, где его
//! включает прошивка (TCG в QEMU его не эмулирует).
//!
//! Устаревший PIC переназначается на свободные векторы и маскируется целиком.
//! Обработчики только считают события и подтверждают прерывание (EOI): их
//! задача — разбудить CPU из `hlt` в исполнителе. Вне `hlt` прерывания
//! запрещены, поэтому обработчики не пересекаются с кодом ядра.

use crate::arch::outb;
use crate::{memory, time};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use x86_64::registers::model_specific::Msr;

pub const TIMER_VECTOR: u8 = 0x20;
/// MSI контроллера AHCI.
pub const DISK_VECTOR: u8 = 0x21;
pub const SPURIOUS_VECTOR: u8 = 0xFF;
/// Межпроцессорное прерывание: разбудить ядро из `hlt` или вывести его из
/// программы (`smp`). Обработчик в кольце 0 только подтверждает.
pub const KICK_VECTOR: u8 = 0x22;
/// Прерывания очередей ввода-вывода NVMe на BSP.
pub const NVME_VECTOR: u8 = 0x23;
/// RX и TX gVNIC на BSP.
pub const GVE_VECTOR: u8 = 0x24;
/// Кадр у спящего CPU 0 (`net::arm_wakeup`).
pub const NET_VECTOR: u8 = 0x25;
/// Векторы, на которые переназначен PIC (все его линии замаскированы).
const PIC_BASE: u8 = 0xE0;

/// Частота таймера: верхняя граница задержки пробуждения задач, которые ждут
/// время или устройство без своего прерывания (карты без `Nic::wakes`).
pub const TICK_HZ: u64 = 1000;

const IA32_APIC_BASE: u32 = 0x1B;
const APIC_BASE_ENABLE: u64 = 1 << 11;
/// IA32_APIC_BASE: режим x2APIC.
const APIC_BASE_EXTD: u64 = 1 << 10;
/// MSR регистров x2APIC: 0x800 + смещение xAPIC / 16.
const X2APIC_MSR: u32 = 0x800;
const X2APIC_ICR: u32 = 0x830;

/// Режим x2APIC на всех ядрах (решает CPU 0 в [`init`]).
static X2APIC: AtomicBool = AtomicBool::new(false);

pub fn x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

mod reg {
    pub const ID: usize = 0x20;
    pub const TPR: usize = 0x80;
    pub const EOI: usize = 0xB0;
    pub const SVR: usize = 0xF0;
    pub const LVT_TIMER: usize = 0x320;
    pub const ICR_LOW: usize = 0x300;
    pub const ICR_HIGH: usize = 0x310;
    pub const TIMER_INITIAL: usize = 0x380;
    pub const TIMER_CURRENT: usize = 0x390;
    pub const TIMER_DIVIDE: usize = 0x3E0;
    /// ISR: восемь 32-битных слов через 0x10.
    pub const ISR0: usize = 0x100;
    /// Векторы 0x20–0x3f в регистрах ISR и IRR (второе 32-битное слово).
    pub const ISR1: usize = 0x110;
    pub const IRR1: usize = 0x210;
}

const SVR_ENABLE: u32 = 1 << 8;
const LVT_MASKED: u32 = 1 << 16;
const LVT_PERIODIC: u32 = 1 << 17;
/// Делитель частоты таймера 16.
const DIVIDE_BY_16: u32 = 0b0011;
const CALIBRATION_US: u64 = 10_000;

static LAPIC: AtomicU64 = AtomicU64::new(0);
/// Начальное значение счётчика таймера для `TICK_HZ` (калибровка на CPU 0).
static TIMER_COUNT: AtomicU64 = AtomicU64::new(0);
/// ICR: доставка ещё идёт.
const ICR_PENDING: u32 = 1 << 12;
/// ICR: уровень assert (для фиксированных, INIT и SIPI).
const ICR_ASSERT: u32 = 1 << 14;
/// ICR: всем, кроме себя.
const ICR_ALL_BUT_SELF: u32 = 0b11 << 18;
const ICR_INIT: u32 = 0b101 << 8;
const ICR_STARTUP: u32 = 0b110 << 8;

fn read(offset: usize) -> u32 {
    if x2apic() {
        // SAFETY: регистр x2APIC, соответствующий смещению xAPIC.
        return unsafe { Msr::new(X2APIC_MSR + (offset >> 4) as u32).read() } as u32;
    }
    let base = LAPIC.load(Ordering::Relaxed);
    // SAFETY: base — некешируемое отображение регистров локального APIC.
    unsafe { ((base + offset as u64) as *const u32).read_volatile() }
}

fn write(offset: usize, value: u32) {
    if x2apic() {
        // SAFETY: см. read.
        unsafe { Msr::new(X2APIC_MSR + (offset >> 4) as u32).write(u64::from(value)) };
        return;
    }
    let base = LAPIC.load(Ordering::Relaxed);
    // SAFETY: см. read.
    unsafe { ((base + offset as u64) as *mut u32).write_volatile(value) }
}

/// Отключает PIC, включает локальный APIC и запускает таймер `TICK_HZ`.
/// Прерывания CPU остаются запрещёнными: их разрешает исполнитель на время `hlt`.
pub fn init() {
    disable_pic();

    let mut msr = Msr::new(IA32_APIC_BASE);
    // SAFETY: MSR IA32_APIC_BASE есть на любом x86-64 с APIC.
    let base_msr = unsafe { msr.read() };
    if base_msr & APIC_BASE_ENABLE == 0 {
        // SAFETY: включаем APIC, адрес не меняем.
        unsafe { msr.write(base_msr | APIC_BASE_ENABLE) };
    }
    let phys = base_msr & 0x000F_FFFF_FFFF_F000;
    let supported = core::arch::x86_64::__cpuid(1).ecx & (1 << 21) != 0;
    let wanted = matches!(option_env!("WSOS_X2APIC"), Some("1"));
    if base_msr & APIC_BASE_EXTD != 0 || (supported && wanted) {
        // SAFETY: x2APIC поддерживается (CPUID.1:ECX[21]); переход из
        // включённого xAPIC в x2APIC разрешён.
        unsafe { msr.write(base_msr | APIC_BASE_ENABLE | APIC_BASE_EXTD) };
        X2APIC.store(true, Ordering::Relaxed);
    } else {
        LAPIC.store(memory::map_mmio(phys, 4096), Ordering::Relaxed);
    }

    write(reg::TPR, 0);
    write(reg::SVR, SVR_ENABLE | u32::from(SPURIOUS_VECTOR));

    // Калибровка по TSC: сколько тиков таймера APIC проходит за 10 мс.
    write(reg::TIMER_DIVIDE, DIVIDE_BY_16);
    write(reg::LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
    let start = time::uptime_us();
    write(reg::TIMER_INITIAL, u32::MAX);
    time::spin_us(CALIBRATION_US);
    // Не меньше 1: деление ниже (аудит 2026-12-17, P2-L4).
    let elapsed_us = (time::uptime_us() - start).max(1);
    let counted = u64::from(u32::MAX - read(reg::TIMER_CURRENT));
    let per_second = counted * 1_000_000 / elapsed_us;
    let initial = (per_second / TICK_HZ).max(1);
    TIMER_COUNT.store(initial, Ordering::Relaxed);

    write(reg::LVT_TIMER, LVT_PERIODIC | u32::from(TIMER_VECTOR));
    write(reg::TIMER_INITIAL, initial as u32);
    log!(
        "apic",
        "local APIC {} ({}), timer {} kHz (bus/16), tick {} Hz",
        id(),
        if x2apic() {
            alloc::string::String::from("x2APIC")
        } else {
            alloc::format!("xAPIC at {phys:#x}")
        },
        per_second / 1000,
        TICK_HZ
    );
}

/// Переназначает PIC с векторов исключений CPU и маскирует все его линии.
fn disable_pic() {
    // SAFETY: стандартная последовательность инициализации 8259A.
    unsafe {
        outb(0x20, 0x11);
        outb(0xA0, 0x11);
        outb(0x21, PIC_BASE);
        outb(0xA1, PIC_BASE + 8);
        outb(0x21, 4);
        outb(0xA1, 2);
        outb(0x21, 1);
        outb(0xA1, 1);
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}

pub fn id() -> u32 {
    if x2apic() {
        read(reg::ID)
    } else {
        read(reg::ID) >> 24
    }
}

/// Адрес сообщения MSI для доставки на этот CPU (фиксированный режим, физический адрес).
///
/// Номер CPU 0 больше 255 (x2APIC без переназначения прерываний, которого
/// у ядра нет): MSI до него не дойдёт, и адрес с таким номером указал бы
/// мимо `0xFEE0_0000` — запись устройства в чужую память. Тогда паника при
/// настройке устройства, а не порча памяти (аудит 2026-12-17, P2-M7).
pub fn msi_address() -> u32 {
    let id = id();
    msi_address_for(id)
        .unwrap_or_else(|| panic!("APIC ID {id} of CPU 0 does not fit an MSI address (no interrupt remapping)"))
}

/// Адрес MSI для ядра с номером `apic_id`; `None` — номер больше 254: поле
/// назначения в адресе MSI — 8 бит (биты 19..12), а 255 в нём — все ядра.
pub fn msi_address_for(apic_id: u32) -> Option<u32> {
    (apic_id < BROADCAST).then_some(0xFEE0_0000 | ((apic_id & 0xFF) << 12))
}

/// Локальный APIC второстепенного ядра: включён, таймер остановлен (его
/// запускает [`timer_start`] на время программ).
pub fn init_ap() {
    if x2apic() {
        // После INIT ядро в xAPIC: перевести и его.
        let mut msr = Msr::new(IA32_APIC_BASE);
        // SAFETY: x2APIC поддерживается (так решил CPU 0 по тому же CPUID).
        unsafe {
            let base = msr.read();
            msr.write(base | APIC_BASE_ENABLE | APIC_BASE_EXTD);
        }
    }
    write(reg::TPR, 0);
    write(reg::SVR, SVR_ENABLE | u32::from(SPURIOUS_VECTOR));
    write(reg::TIMER_DIVIDE, DIVIDE_BY_16);
    timer_stop();
}

/// Периодический таймер `TICK_HZ` на этом ядре (вытеснение программы).
pub fn timer_start() {
    write(reg::LVT_TIMER, LVT_PERIODIC | u32::from(TIMER_VECTOR));
    write(
        reg::TIMER_INITIAL,
        TIMER_COUNT.load(Ordering::Relaxed) as u32,
    );
}

/// Следующий тик CPU 0 — через `us` мкс, а не через период. Счётчик
/// перезаряжается тем же числом, поэтому потом нужен [`tick_again`].
pub fn tick_after(us: u64) {
    let count = TIMER_COUNT.load(Ordering::Relaxed).saturating_mul(us) / (1_000_000 / TICK_HZ);
    write(reg::TIMER_INITIAL, count.clamp(1, u64::from(u32::MAX)) as u32);
}

/// Снова тик `TICK_HZ` после [`tick_after`].
pub fn tick_again() {
    write(reg::TIMER_INITIAL, TIMER_COUNT.load(Ordering::Relaxed) as u32);
}

/// Однократное прерывание таймера через `ms` миллисекунд: страховка сна в
/// `hlt` на других ядрах (пропавшее пробуждение стоит задержки, а не потока).
pub fn timer_once(ms: u64) {
    write(reg::LVT_TIMER, u32::from(TIMER_VECTOR));
    let count = TIMER_COUNT
        .load(Ordering::Relaxed)
        .saturating_mul(ms)
        .min(u64::from(u32::MAX));
    write(reg::TIMER_INITIAL, count as u32);
}

/// Прерывание `vector` (0x20–0x3f) пришло и ждёт, пока их разрешат.
pub fn pending(vector: u8) -> bool {
    read(reg::IRR1) & 1 << (vector - 0x20) != 0
}

/// Для диагностики зависшего ядра: биты ISR и IRR векторов 0x20–0x3f и TPR.
pub fn pending_state() -> (u32, u32, u32) {
    (read(reg::ISR1), read(reg::IRR1), read(reg::TPR))
}

/// Таймер этого ядра остановлен: простаивающее ядро спит в `hlt`, пока его
/// не разбудят ([`KICK_VECTOR`]).
pub fn timer_stop() {
    write(reg::LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
    write(reg::TIMER_INITIAL, 0);
}

/// INIT остальным ядрам: они останавливаются и ждут запуска ([`start_others`]).
/// Hyper-V на Intel (Azure) для уже работавшего ядра его не исполняет, как и
/// SIPI; Linux там тоже не возвращает выключенное ядро. Работающие ядра
/// останавливает `smp::stop_others`.
pub fn stop_others(targets: Option<&[u32]>) {
    let low = ICR_ASSERT | ICR_INIT;
    match targets {
        Some(ids) => ids.iter().for_each(|&id| icr(id, low)),
        None => icr(0, ICR_ALL_BUT_SELF | low),
    }
    icr_wait();
    time::spin_us(10_000);
}

/// Номер «все ядра» в 8-битном поле назначения. Номера от него и выше в
/// режиме xAPIC недостижимы: от 256 поле взяло бы младшие 8 бит — чужое ядро.
const BROADCAST: u32 = 0xFF;

/// Достижимо ли прерыванием ядро с номером APIC `id`.
pub fn reachable(id: u32) -> bool {
    x2apic() || id < BROADCAST
}

fn icr_wait() {
    // У x2APIC нет бита доставки: запись в ICR не ждёт.
    if x2apic() {
        return;
    }
    // Доставка занимает микросекунды. Без предела неисправный APIC держал бы
    // здесь ядро с выключенными прерываниями.
    for _ in 0..1_000_000 {
        if read(reg::ICR_LOW) & ICR_PENDING == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Запись ICR: назначение и младшее слово (вектор, тип, сокращение).
fn icr(dest: u32, low: u32) {
    if x2apic() {
        // Запись MSR x2APIC не ждёт прежних записей в память: ядро, которому
        // идёт прерывание, могло бы их не увидеть (Intel SDM, том 3A,
        // «MSR Access in x2APIC Mode»; так же `weak_wrmsr_fence` в Linux).
        // SAFETY: барьеры; ICR x2APIC — одна 64-битная запись, назначение в
        // старшем слове.
        unsafe { core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags)) };
        // SAFETY: см. выше.
        unsafe { Msr::new(X2APIC_ICR).write((u64::from(dest) << 32) | u64::from(low)) };
    } else if dest < BROADCAST {
        // Прерывание между двумя записями могло бы отправить своё и оставить
        // в старшем слове чужое назначение.
        x86_64::instructions::interrupts::without_interrupts(|| {
            icr_wait();
            write(reg::ICR_HIGH, dest << 24);
            write(reg::ICR_LOW, low);
        });
    }
}

/// Прерывание `vector` ядру с локальным APIC `apic_id`.
pub fn send_ipi(apic_id: u32, vector: u8) {
    icr(apic_id, ICR_ASSERT | u32::from(vector));
}

/// NMI ядру `apic_id` (диагностика зависшего ядра: обработчик пишет rip).
pub fn send_nmi(apic_id: u32) {
    icr(apic_id, ICR_ASSERT | (0b100 << 8));
}

/// INIT, затем два SIPI на страницу `page` (адрес `page << 12`, ниже 1 МиБ)
/// — по последовательности Intel MP. `targets` — номера APIC ядер из ACPI
/// MADT (каждому — своё); `None` — всем, кроме себя (без MADT).
pub fn start_others(page: u8, targets: Option<&[u32]>) {
    let send = |low: u32| match targets {
        Some(ids) => ids.iter().for_each(|&id| icr(id, low)),
        None => icr(0, ICR_ALL_BUT_SELF | low),
    };
    stop_others(targets);
    for _ in 0..2 {
        send(ICR_ASSERT | ICR_STARTUP | u32::from(page));
        icr_wait();
        time::spin_us(200);
    }
}

/// Завершает все прерывания, обработка которых прервана: иначе они не пускали
/// бы новые и после смены ядра системы.
pub fn eoi_all() {
    for _ in 0..256 {
        if (0..8).all(|i| read(reg::ISR0 + i * 0x10) == 0) {
            return;
        }
        eoi();
    }
}

/// Конец обработки прерывания.
pub fn eoi() {
    write(reg::EOI, 0);
}
