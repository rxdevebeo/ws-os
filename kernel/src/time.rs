//! Монотонное время на основе TSC.
//!
//! Частота TSC берётся из CPUID, если её сообщает гипервизор (лист 0x40000010)
//! или процессор (лист 0x15), под KVM — из его часов (pvclock), как в Linux.
//! Иначе она калибруется по каналу 2 PIT (пять замеров по 200 мс, медиана)
//! или по таймерам ACPI, а без них её спрашивают у Hyper-V.
//! Частота из CPUID сверяется с таймером, итог — в логе.

use crate::arch::{inb, outb};
use core::arch::x86_64::{__cpuid, _rdtsc};
use core::sync::atomic::{AtomicU64, Ordering};

const PIT_HZ: u64 = 1_193_182;
/// Длина одного замера. Счётчик PIT 16-битный (55 мс до переполнения),
/// переполнения учитываются, поэтому окно может быть длиннее.
const CALIBRATION_MS: u64 = 200;
const CALIBRATION_PIT_TICKS: u64 = PIT_HZ * CALIBRATION_MS / 1000;
/// Чтение счётчика годится как граница замера, если длится не дольше
/// FAST_READ_FACTOR самых быстрых чтений.
const FAST_READ_FACTOR: u64 = 3;
const CALIBRATION_RUNS: usize = 5;
/// Дольше замер не идёт: таймер отвечает, но не считает (PIT на Compute
/// Engine). Частота ещё неизвестна, поэтому предел — в тактах: 2 с на 4 ГГц.
const MEASURE_LIMIT_TICKS: u64 = 1 << 33;
/// Разброс замеров PIT выше этого порога (в миллионных долях) считается нестабильным.
const MAX_SPREAD_PPM: u64 = 1000;
/// Расхождение частоты из CPUID и по PIT выше этого порога даёт предупреждение.
/// Порог грубый: в ВМ замеры по PIT могут расходиться на проценты.
const MAX_SOURCE_MISMATCH_PPM: u64 = 50_000;

static TSC_HZ: AtomicU64 = AtomicU64::new(0);
/// Микросекунд на такт TSC, с фиксированной точкой 2^-32: перевод — умножение
/// и сдвиг, без деления 128-битных чисел (2% CPU 0 под нагрузкой: время
/// берут на каждом шаге сети и исполнителя).
static US_PER_TICK_FP32: AtomicU64 = AtomicU64::new(0);
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);

pub fn rdtsc() -> u64 {
    // SAFETY: rdtsc доступна на любом x86-64.
    unsafe { _rdtsc() }
}

/// Частота TSC, Гц; до калибровки — 0.
pub fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

/// Такты TSC в микросекунды; до калибровки — 0.
pub fn ticks_to_us(ticks: u64) -> u64 {
    match tsc_hz() {
        0 => 0,
        _ => ticks_to_us_fast(ticks),
    }
}

fn ticks_to_us_fast(ticks: u64) -> u64 {
    ((ticks as u128 * US_PER_TICK_FP32.load(Ordering::Relaxed) as u128) >> 32) as u64
}

/// Параметры часов для vDSO (`user::vdso`): такт TSC при старте и
/// микросекунды на такт с фиксированной точкой 2^-32 (0 — не откалиброван).
pub fn vdso_params() -> (u64, u64) {
    if TSC_HZ.load(Ordering::Relaxed) == 0 {
        return (0, 0);
    }
    (
        BOOT_TSC.load(Ordering::Relaxed),
        US_PER_TICK_FP32.load(Ordering::Relaxed),
    )
}

/// Микросекунды с момента калибровки. До калибровки возвращает 0.
pub fn uptime_us() -> u64 {
    let hz = TSC_HZ.load(Ordering::Relaxed);
    if hz == 0 {
        return 0;
    }
    // Счётчик, ушедший назад (снимок, миграция), — ноль, а не 2^64: сторож
    // видит отметку из будущего и перезагружает машину.
    let ticks = rdtsc().saturating_sub(BOOT_TSC.load(Ordering::Relaxed));
    #[cfg(feature = "tsc-jump-test")]
    let ticks = ticks.saturating_add_signed(JUMPED.load(Ordering::Relaxed));
    ticks_to_us_fast(ticks)
}

/// На сколько тактов сдвинут счётчик ([`jump`]).
#[cfg(feature = "tsc-jump-test")]
static JUMPED: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

/// Счётчик прыгает на `seconds` сразу у всех ядер.
#[cfg(feature = "tsc-jump-test")]
pub fn jump(seconds: i64) {
    let hz = TSC_HZ.load(Ordering::Relaxed) as i64;
    JUMPED.fetch_add(seconds * hz, Ordering::Relaxed);
}

/// Активное ожидание `us` микросекунд по TSC, без обращений к устройствам.
/// До калибровки TSC не ждёт.
pub fn spin_us(us: u64) {
    if TSC_HZ.load(Ordering::Relaxed) == 0 {
        return;
    }
    let deadline = uptime_us() + us;
    while uptime_us() < deadline {
        core::hint::spin_loop();
    }
}

pub fn init() {
    BOOT_TSC.store(rdtsc(), Ordering::Relaxed);

    if let Some(vendor) = hypervisor_vendor() {
        // VirtualBox с интерфейсом Minimal оставляет сигнатуру пустой.
        let name = core::str::from_utf8(&vendor).unwrap_or("?").trim();
        log!(
            "time",
            "hypervisor {}",
            if name.is_empty() {
                "(no signature)"
            } else {
                name
            }
        );
    }

    // `WSOS_TSC_CALIBRATION=pm` или `hpet` при сборке — выбрать таймер ACPI
    // и при живом PIT (проверка).
    let forced = option_env!("WSOS_TSC_CALIBRATION");
    let reported = reported_tsc_hz();
    if forced.is_none()
        && reported.is_none()
        && let Some(hz) = kvm_tsc_hz()
    {
        let hz = set_rate(hz);
        log!("time", "TSC {}.{:03} MHz from KVM pvclock", hz / 1_000_000, hz / 1_000 % 1_000);
        return;
    }

    // Источник калибровки: PIT, если он считает; иначе таймеры ACPI (на
    // части современных платформ 8254 выключен).
    let hpet = crate::acpi::hpet().and_then(Hpet::open);
    let by_pit = || {
        let samples = pit_alive().then(|| measure_runs(&measure_tsc_hz));
        samples.and_then(|s| counted(s, "PIT"))
    };
    let by_pm = || crate::acpi::pm_timer().and_then(|pm| counted(measure_runs(&|| measure_pm(pm)), "ACPI PM timer"));
    let by_hpet = || hpet.as_ref().and_then(|h| counted(measure_runs(&|| measure_hpet(h)), "HPET"));
    let measured = match forced {
        Some("pm") => by_pm().or_else(by_pit).or_else(by_hpet),
        Some("hpet") => by_hpet().or_else(by_pit).or_else(by_pm),
        _ => by_pit().or_else(by_pm).or_else(by_hpet),
    };
    let Some((samples, calibration)) = measured else {
        // Мерить нечем: у машин Hyper-V второго поколения нет ни PIT, ни HPET,
        // а PM timer прошивка объявлять не обязана.
        let (hz, source) = reported.or_else(hyperv_tsc_hz).expect(
            "no timer to calibrate the TSC: PIT does not count, no ACPI PM timer or HPET, and the hypervisor does not tell the frequency",
        );
        let hz = set_rate(hz);
        log!("time", "TSC {}.{:03} MHz from {source}, no timer to check it", hz / 1_000_000, hz / 1_000 % 1_000);
        return;
    };
    let max_read_cycles = samples.iter().map(|s| s.max_read_cycles).max().unwrap_or(0);
    let max_edge_cycles = samples
        .iter()
        .map(|s| s.edge_read_cycles)
        .max()
        .unwrap_or(0);
    let mut hz = samples.map(|s| s.hz);
    hz.sort_unstable();
    let pit_median = hz[CALIBRATION_RUNS / 2];
    let spread_ppm = (hz[CALIBRATION_RUNS - 1] - hz[0]) * 1_000_000 / pit_median;

    let (tsc_hz, source) = reported.unwrap_or((pit_median, calibration));
    let tsc_hz = set_rate(tsc_hz);

    log!(
        "time",
        "{calibration} runs (kHz): {} {} {} {} {}, spread {spread_ppm} ppm, \
         slowest read {} us, slowest edge read {} us",
        hz[0] / 1000,
        hz[1] / 1000,
        hz[2] / 1000,
        hz[3] / 1000,
        hz[4] / 1000,
        max_read_cycles * 1_000_000 / tsc_hz,
        max_edge_cycles * 1_000_000 / tsc_hz
    );
    log!(
        "time",
        "TSC {}.{:03} MHz from {source}, invariant TSC: {}",
        tsc_hz / 1_000_000,
        tsc_hz / 1_000 % 1_000,
        if has_invariant_tsc() { "yes" } else { "no" }
    );

    if reported.is_some() {
        let mismatch_ppm = tsc_hz.abs_diff(pit_median) * 1_000_000 / tsc_hz;
        log!(
            "time",
            "{calibration} median differs from {source} by {mismatch_ppm} ppm"
        );
        if mismatch_ppm > MAX_SOURCE_MISMATCH_PPM {
            log!(
                "time",
                "WARNING: {source} and {calibration} disagree, check the hypervisor TSC setup"
            );
        }
    } else if spread_ppm > MAX_SPREAD_PPM {
        log!(
            "time",
            "WARNING: TSC calibration unstable, consider ACPI PM timer"
        );
    }
}

/// Запоминает частоту TSC и возвращает её.
fn set_rate(hz: u64) -> u64 {
    // Ошибка частоты, как от неточной калибровки или миграции
    // (tools/test-clock.sh).
    let hz = match option_env!("WSOS_TSC_SKEW_PPM") {
        Some(ppm) => hz - hz / 1_000_000 * crate::smp::parse_u64(ppm),
        None => hz,
    };
    US_PER_TICK_FP32.store(((1_000_000u128 << 32) / u128::from(hz)) as u64, Ordering::Relaxed);
    TSC_HZ.store(hz, Ordering::Relaxed);
    hz
}

/// Замеры с именем таймера; о таймере, который ответил и встал, — в лог.
fn counted(
    samples: Option<[PitSample; CALIBRATION_RUNS]>,
    name: &'static str,
) -> Option<([PitSample; CALIBRATION_RUNS], &'static str)> {
    if samples.is_none() {
        log!("time", "{name} does not count: trying another timer");
    }
    samples.map(|s| (s, name))
}

/// Все замеры одним таймером. `None` — он не считает.
fn measure_runs(measure: &dyn Fn() -> Option<PitSample>) -> Option<[PitSample; CALIBRATION_RUNS]> {
    let mut samples = [PitSample::default(); CALIBRATION_RUNS];
    for sample in &mut samples {
        *sample = measure()?;
    }
    Some(samples)
}

/// Частота TSC, которую сообщает гипервизор или процессор, и её источник.
fn reported_tsc_hz() -> Option<(u64, &'static str)> {
    // Правдоподобный диапазон частот: защищает от мусора в листах CPUID.
    let plausible = |hz: u64| (100_000_000..=10_000_000_000).contains(&hz);

    if hypervisor_vendor().is_some() {
        // Лист 0x40000010 (принят VMware, его поддерживают VirtualBox с паравиртуальным
        // интерфейсом Minimal и KVM с vmware-cpuid-freq): EAX — частота TSC в кГц.
        if cpuid(0x4000_0000).eax >= 0x4000_0010 {
            let hz = u64::from(cpuid(0x4000_0010).eax) * 1000;
            if plausible(hz) {
                return Some((hz, "hypervisor CPUID 0x40000010"));
            }
        }
        // Под гипервизором лист 0x15 может быть передан с реального процессора и не
        // соответствовать виртуальному TSC, поэтому дальше в ВМ не смотрим.
        return None;
    }

    // Лист 0x15: TSC = частота кварца * EBX / EAX.
    if cpuid(0).eax >= 0x15 {
        let leaf = cpuid(0x15);
        if leaf.eax != 0 && leaf.ebx != 0 && leaf.ecx != 0 {
            let hz = u64::from(leaf.ecx) * u64::from(leaf.ebx) / u64::from(leaf.eax);
            if plausible(hz) {
                return Some((hz, "CPUID 0x15"));
            }
        }
    }
    None
}

/// Частота TSC из регистра Hyper-V (TLFS, `HV_X64_MSR_TSC_FREQUENCY`), если он
/// объявлен: другой гипервизор на чтение ответил бы #GP.
fn hyperv_tsc_hz() -> Option<(u64, &'static str)> {
    const TSC_FREQUENCY: u32 = 0x4000_0022;
    hypervisor_vendor().filter(|v| v == b"Microsoft Hv")?;
    if cpuid(0x4000_0000).eax < 0x4000_0003 {
        return None;
    }
    let features = cpuid(0x4000_0003);
    if features.eax & (1 << 11) == 0 || features.edx & (1 << 8) == 0 {
        return None;
    }
    let hz = crate::smp::rdmsr(TSC_FREQUENCY);
    (100_000_000..=10_000_000_000)
        .contains(&hz)
        .then_some((hz, "Hyper-V TSC frequency register"))
}

/// Частота TSC из часов KVM: гипервизор пишет её множителем в страницу
/// памяти. Страница нужна только на время чтения. Памяти без отображения
/// физической памяти нет: звать после `memory::init`.
fn kvm_tsc_hz() -> Option<u64> {
    use core::sync::atomic::fence;
    use x86_64::registers::model_specific::Msr;

    hypervisor_vendor().filter(|vendor| &vendor[..9] == b"KVMKVMKVM")?;
    let flags = cpuid(0x4000_0001).eax;
    let register = if flags & (1 << 3) != 0 {
        0x4b56_4d01
    } else if flags & 1 != 0 {
        0x12
    } else {
        return None;
    };
    let frame = crate::memory::alloc_frame()?;
    let page = crate::memory::phys_to_virt(frame) as *mut u8;
    let mut msr = Msr::new(register);
    // SAFETY: CPUID advertises this MSR, and the page is owned until it is cleared.
    unsafe {
        page.write_bytes(0, 32);
        fence(Ordering::Release);
        msr.write(frame | 1);
    }
    let mut scale = None;
    for _ in 0..10_000 {
        // SAFETY: all fields are within the allocated page and use the pvclock layout.
        let before = unsafe { page.cast::<u32>().read_volatile() };
        if before != 0 && before & 1 == 0 {
            fence(Ordering::Acquire);
            let multiplier = unsafe { page.add(24).cast::<u32>().read_volatile() };
            let shift = unsafe { page.add(28).cast::<i8>().read_volatile() };
            fence(Ordering::Acquire);
            let after = unsafe { page.cast::<u32>().read_volatile() };
            if before == after && multiplier != 0 {
                scale = Some((multiplier, shift));
                break;
            }
        }
        core::hint::spin_loop();
    }
    // SAFETY: disable writes to this page on the BSP before returning it.
    unsafe { msr.write(0) };
    crate::memory::free_frame(frame);
    let (multiplier, shift) = scale?;
    let mut numerator = 1_000_000_000u128 << 32;
    let mut denominator = u128::from(multiplier);
    if shift >= 0 {
        denominator = denominator.checked_mul(1u128.checked_shl(u32::from(shift as u8))?)?;
    } else {
        numerator = numerator.checked_mul(1u128.checked_shl(u32::from(shift.unsigned_abs()))?)?;
    }
    let hz = u64::try_from(numerator / denominator).ok()?;
    (100_000_000..=10_000_000_000).contains(&hz).then_some(hz)
}

/// Сигнатура гипервизора из листа 0x40000000, если CPUID сообщает о его наличии.
fn hypervisor_vendor() -> Option<[u8; 12]> {
    if cpuid(1).ecx & (1 << 31) == 0 {
        return None;
    }
    let leaf = cpuid(0x4000_0000);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&leaf.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&leaf.ecx.to_le_bytes());
    vendor[8..12].copy_from_slice(&leaf.edx.to_le_bytes());
    Some(vendor.map(|b| if b.is_ascii_graphic() { b } else { b' ' }))
}

fn cpuid(leaf: u32) -> core::arch::x86_64::CpuidResult {
    #[allow(unused_unsafe)]
    // SAFETY: инструкция cpuid доступна на любом x86-64.
    unsafe {
        __cpuid(leaf)
    }
}

#[derive(Clone, Copy, Default)]
struct PitSample {
    hz: u64,
    /// Самое долгое чтение счётчика PIT в тиках TSC: в ВМ каждое обращение
    /// к порту — выход в гипервизор, и его длительность сильно колеблется.
    max_read_cycles: u64,
    /// Самое долгое из двух чтений на границах замера: оно и ограничивает погрешность.
    edge_read_cycles: u64,
}

#[derive(Clone, Copy)]
struct PitRead {
    /// Момент чтения по TSC: середина между rdtsc до и после обращения к портам.
    tsc: u64,
    count: u16,
    /// Длительность чтения в тиках TSC.
    cycles: u64,
}

#[derive(Default)]
struct ReadStats {
    min_cycles: u64,
    max_cycles: u64,
}

impl ReadStats {
    fn read(&mut self) -> PitRead {
        let read = read_pit();
        if self.min_cycles == 0 || read.cycles < self.min_cycles {
            self.min_cycles = read.cycles;
        }
        self.max_cycles = self.max_cycles.max(read.cycles);
        read
    }

    fn is_fast(&self, read: &PitRead) -> bool {
        read.cycles <= self.min_cycles * FAST_READ_FACTOR
    }
}

/// Один замер частоты TSC по каналу 2 PIT.
///
/// Ждать срабатывания таймера (бит OUT2) в ВМ неточно: эмулятор замечает
/// окончание счёта с точностью до таймера хоста. Поэтому текущее значение
/// счётчика читается в начале и в конце замера: эмулятор вычисляет его из
/// часов хоста в момент чтения.
///
/// Погрешность ограничена длительностью чтений на границах. В ВМ отдельные
/// обращения к порту длятся сотни микросекунд, поэтому границами берутся
/// только быстрые чтения, а окно длится CALIBRATION_MS.
fn measure_tsc_hz() -> Option<PitSample> {
    // SAFETY: канал 2 PIT и порт 0x61 управляют только динамиком; динамик выключен.
    unsafe {
        // Вход GATE2 включён, динамик отключён.
        outb(0x61, (inb(0x61) & !0x02) | 0x01);
        // Канал 2, младший и старший байты, режим 0, двоичный счёт, начальное значение 0xFFFF.
        // В режиме 0 счётчик после нуля продолжает считать с 0xFFFF.
        outb(0x43, 0b1011_0000);
        outb(0x42, 0xFF);
        outb(0x42, 0xFF);
    }

    let mut stats = ReadStats::default();
    // Первые чтения могут застать счётчик до загрузки начального значения;
    // заодно набирается оценка самого быстрого чтения.
    let mut read = stats.read();
    for i in 0..1000 {
        if read.count < 0xFFFF && i >= 16 {
            break;
        }
        read = stats.read();
    }

    let mut start = read;
    for _ in 0..1000 {
        if stats.is_fast(&start) {
            break;
        }
        start = stats.read();
    }

    let mut prev = start.count;
    let mut elapsed = 0u64;
    loop {
        let end = stats.read();
        // Между чтениями проходит намного меньше 55 мс, поэтому разность по модулю
        // 2^16 учитывает переполнение счётчика.
        elapsed += u64::from(prev.wrapping_sub(end.count));
        prev = end.count;
        let fast_enough = stats.is_fast(&end) || elapsed >= 2 * CALIBRATION_PIT_TICKS;
        if elapsed >= CALIBRATION_PIT_TICKS && fast_enough {
            let tsc_ticks = end.tsc - start.tsc;
            let hz = (tsc_ticks as u128 * PIT_HZ as u128 / elapsed as u128) as u64;
            return Some(PitSample {
                hz,
                max_read_cycles: stats.max_cycles,
                edge_read_cycles: start.cycles.max(end.cycles),
            });
        }
        if end.tsc.wrapping_sub(start.tsc) > MEASURE_LIMIT_TICKS {
            return None;
        }
    }
}

/// PIT считает: счётчик канала 2 меняется за 2000 чтений. Без 8254 порты
/// читаются как 0xFF, и замер по нему шёл бы до предела итераций.
fn pit_alive() -> bool {
    // SAFETY: как в `measure_tsc_hz`: канал 2 и динамик.
    unsafe {
        outb(0x61, (inb(0x61) & !0x02) | 0x01);
        outb(0x43, 0b1011_0000);
        outb(0x42, 0xFF);
        outb(0x42, 0xFF);
    }
    let first = read_pit().count;
    (0..2000).any(|_| read_pit().count != first)
}

/// Замер частоты TSC по свободно идущему счётчику `read` частоты `hz`
/// разрядности `mask` (PM timer, HPET): границы — быстрые чтения, как у PIT.
fn measure_counter(read: &dyn Fn() -> u64, hz: u64, mask: u64, ms: u64) -> Option<PitSample> {
    let sample = || {
        let before = rdtsc();
        let v = read();
        let after = rdtsc();
        (before + (after - before) / 2, v, after - before)
    };
    let (mut min, mut max) = (u64::MAX, 0u64);
    let mut take = || {
        let s = sample();
        min = min.min(s.2);
        max = max.max(s.2);
        (s, min)
    };
    // Оценка самого быстрого чтения, затем быстрое начало.
    let mut start = take().0;
    for _ in 0..64 {
        let (s, m) = take();
        start = s;
        if s.2 <= m * FAST_READ_FACTOR {
            break;
        }
    }
    let target = hz * ms / 1000;
    let (end, elapsed) = loop {
        let (end, m) = take();
        let elapsed = end.1.wrapping_sub(start.1) & mask;
        if elapsed >= target && (end.2 <= m * FAST_READ_FACTOR || elapsed >= 2 * target) {
            break (end, elapsed);
        }
        if end.0.wrapping_sub(start.0) > MEASURE_LIMIT_TICKS {
            return None;
        }
    };
    Some(PitSample {
        hz: ((end.0 - start.0) as u128 * hz as u128 / elapsed as u128) as u64,
        max_read_cycles: max,
        edge_read_cycles: start.2.max(end.2),
    })
}

/// Замер по таймеру ACPI PM (порт, разрядность).
fn measure_pm((port, bits): (u16, u8)) -> Option<PitSample> {
    let mask = (1u64 << bits) - 1;
    measure_counter(
        &|| u64::from(crate::acpi::pm_timer_read(port)) & mask,
        crate::acpi::PM_TIMER_HZ,
        mask,
        CALIBRATION_MS,
    )
}

/// Главный счётчик HPET: отображение, частота, разрядность.
struct Hpet {
    base: u64,
    hz: u64,
    mask: u64,
}

impl Hpet {
    fn open(phys: u64) -> Option<Hpet> {
        let base = crate::memory::map_mmio(phys, 0x400);
        // SAFETY: регистры HPET по адресу из таблицы ACPI.
        let cap = unsafe { (base as *const u64).read_volatile() };
        let period_fs = cap >> 32;
        // Период — не больше 100 нс (спецификация HPET 1.0a).
        if period_fs == 0 || period_fs > 100_000_000 {
            return None;
        }
        let mask = if cap & (1 << 13) != 0 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        // SAFETY: бит ENABLE_CNF конфигурации запускает главный счётчик.
        unsafe {
            let config = (base + 0x10) as *mut u64;
            config.write_volatile(config.read_volatile() | 1);
        }
        Some(Hpet {
            base,
            hz: 1_000_000_000_000_000 / period_fs,
            mask,
        })
    }

    fn read(&self) -> u64 {
        // SAFETY: главный счётчик HPET.
        unsafe { ((self.base + 0xF0) as *const u64).read_volatile() & self.mask }
    }
}

fn measure_hpet(h: &Hpet) -> Option<PitSample> {
    measure_counter(&|| h.read(), h.hz, h.mask, CALIBRATION_MS)
}

/// Читает счётчик канала 2 PIT командой фиксации (latch).
fn read_pit() -> PitRead {
    let before = rdtsc();
    // SAFETY: команда фиксации и чтение счётчика канала 2 не меняют его режим.
    let count = unsafe {
        outb(0x43, 0b1000_0000);
        let lo = inb(0x42);
        let hi = inb(0x42);
        u16::from_le_bytes([lo, hi])
    };
    let after = rdtsc();
    PitRead {
        tsc: before + (after - before) / 2,
        count,
        cycles: after - before,
    }
}

fn has_invariant_tsc() -> bool {
    cpuid(0x8000_0000).eax >= 0x8000_0007 && cpuid(0x8000_0007).edx & (1 << 8) != 0
}
