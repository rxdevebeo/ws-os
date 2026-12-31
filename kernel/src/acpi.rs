//! ACPI: статические таблицы без интерпретатора AML.
//!
//! Что берётся:
//! - **MADT** (`APIC`) — локальные APIC включённых ядер (записи 0 и 9). По
//!   нему `smp` будит ядра поимённо, а не широковещательным SIPI: на железе
//!   тот будит и ядра, выключенные в прошивке;
//! - **FADT** (`FACP`) — регистр сброса (штатная перезагрузка, `arch::reset`)
//!   и порт таймера управления питанием (PM timer, 3,579545 МГц) — калибровка
//!   TSC, если PIT нет (`time.rs`); блоки PM1 — кнопка питания и выключение;
//! - **DSDT** и **SSDT** — пакет `\_S5` (значение SLP_TYP для выключения): его
//!   ищут по имени в байт-коде AML, без интерпретатора (`aml.rs`).
//!
//! Кнопка питания. «Shutdown» и «Stop» у провайдера (Hetzner, AWS, GCP,
//! `virsh shutdown`, `system_powerdown` в QEMU) — нажатие кнопки ACPI. Её
//! флаг PWRBTN_STS в регистре состояния PM1 держится до сброса, поэтому
//! прерывание SCI не нужно (IOAPIC ядро не настраивает): задача
//! [`spawn_power_button`] опрашивает регистр каждые [`POWER_POLL_MS`] мс и
//! запускает штатную остановку `boot::power_off_clean` — программы мягко,
//! фиксация тома, отметка `clean`, затем S5. Кнопка-устройство AML
//! (`PWR_BUTTON` в флагах FADT) и платформы «HW-reduced ACPI» (кнопка через
//! GED) без интерпретатора не поддерживаются: об этом — предупреждение.
//! - **SSDT** — ещё и устройство поколения ВМ (`vmgenid.rs`);
//! - **HPET** — адрес таймера HPET: та же калибровка без PIT и PM timer
//!   (платформы «HW-reduced ACPI»);
//! - **TPM2** — где регистры TPM 2.0 (`tpm.rs`);
//! - **MCFG** — окна ECAM (полное конфигурационное пространство PCIe). Пока
//!   только сообщаются в лог: доступ к PCI — через порты, `pci.rs`.
//!
//! Таблицы проверяются по контрольным суммам; испорченная пропускается.
//! Адрес RSDP даёт загрузчик (`BootInfo::rsdp_addr`).

use crate::memory;
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use virtio_drivers::transport::pci::bus::DeviceFunction;

/// Частота таймера ACPI PM, Гц.
pub const PM_TIMER_HZ: u64 = 3_579_545;
/// Предел длины таблицы: защита от мусора в заголовке.
const MAX_TABLE: usize = 1 << 20;

/// Generic Address Structure (ACPI 6.5, 5.2.3.2).
#[derive(Clone, Copy, Debug)]
pub struct Gas {
    pub space: u8,
    pub address: u64,
}

const SPACE_MEMORY: u8 = 0;
const SPACE_IO: u8 = 1;
const SPACE_PCI: u8 = 2;

impl Gas {
    /// Регистр существует: порт — 16 бит, физический адрес — до 52. Таблицу
    /// с другим адресом писала неисправная прошивка: обращение по его части
    /// попало бы в чужой регистр, отображение остановило бы загрузку.
    fn exists(&self) -> bool {
        match self.space {
            SPACE_MEMORY => self.address != 0 && self.address < memory::PHYS_END,
            SPACE_IO => self.address != 0 && self.address <= 0xffff,
            SPACE_PCI => self.address != 0,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Mcfg {
    pub base: u64,
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
}

#[derive(Clone, Default)]
pub struct Info {
    /// Номера локальных APIC включённых ядер, загрузочное среди них.
    pub cpus: Vec<u32>,
    /// Ядра, выключенные в прошивке, но доступные для включения позже.
    pub cpus_hotplug: usize,
    /// Порт PM timer и разрядность счётчика (24 или 32).
    pub pm_timer: Option<(u16, u8)>,
    /// Регистр и значение сброса.
    pub reset: Option<(Gas, u8)>,
    /// Физический адрес HPET.
    pub hpet: Option<u64>,
    pub mcfg: Vec<Mcfg>,
    /// TPM 2.0: способ запуска команд и адрес области управления (`TPM2`).
    pub tpm2: Option<(u32, u64)>,
    /// Блоки PM1: порты событий (a, b), длина блока событий, порты
    /// управления (a, b).
    pub pm1: Option<Pm1>,
    /// Кнопка питания — фиксированная (PWRBTN_STS в PM1), а не устройство AML.
    pub fixed_power_button: bool,
    /// Порт SMI_CMD и значение ACPI_ENABLE: перевод прошивки в режим ACPI.
    pub acpi_enable: Option<(u16, u8)>,
    /// SLP_TYP для PM1a и PM1b из `\_S5` (выключение).
    pub s5: Option<(u8, u8)>,
    /// Регистр управления сном машины без PM1 (HW-reduced ACPI: Hyper-V
    /// второго поколения): выключение записью SLP_TYP из `\_S5`.
    pub sleep_control: Option<Gas>,
    /// Свободные адреса выше 4 ГиБ (Hyper-V второго поколения): начало и длина.
    #[cfg(feature = "drv-netvsc")]
    pub free_memory: Option<(u64, u64)>,
    /// Часов CMOS у машины нет (Hyper-V второго поколения).
    pub no_cmos_clock: bool,
}

/// Регистры PM1 из FADT (порты ввода-вывода).
#[derive(Clone, Copy, Debug)]
pub struct Pm1 {
    pub evt_a: u16,
    pub evt_b: u16,
    pub evt_len: u8,
    pub cnt_a: u16,
    pub cnt_b: u16,
}

/// Как часто проверять кнопку питания, мс: провайдеры ждут выключения
/// минуту и дольше.
pub const POWER_POLL_MS: u64 = 250;
/// PWRBTN_STS и PWRBTN_EN (бит 8 регистров состояния и разрешения PM1).
const PWRBTN: u16 = 1 << 8;
/// SCI_EN, SLP_EN и сдвиг SLP_TYP в регистре управления PM1.
const SCI_EN: u16 = 1;
const SLP_EN: u16 = 1 << 13;
const SLP_TYP_SHIFT: u16 = 10;

static INFO: IrqMutex<Option<Info>> = IrqMutex::new("acpi", None);

/// Разбирает таблицы. Без RSDP (загрузчик его не нашёл) — ничего: ядро
/// работает, как раньше, без ACPI.
pub fn init(rsdp: Option<u64>) {
    let Some(rsdp) = rsdp else {
        log!(
            "acpi",
            "no RSDP from the bootloader: ACPI tables are not used"
        );
        return;
    };
    let info = match parse(rsdp) {
        Ok(info) => info,
        Err(e) => {
            log!("acpi", "WARNING: {e}: ACPI tables are not used");
            return;
        }
    };
    log!(
        "acpi",
        "MADT: {} CPUs (APIC IDs {:?}){}; PM timer: {}; HPET: {}; reset: {}; MCFG: {}",
        info.cpus.len(),
        info.cpus,
        if info.cpus_hotplug > 0 {
            alloc::format!(", {} hot-pluggable", info.cpus_hotplug)
        } else {
            alloc::string::String::new()
        },
        match info.pm_timer {
            Some((port, bits)) => alloc::format!("port {port:#x}, {bits} bit"),
            None => "no".into(),
        },
        match info.hpet {
            Some(a) => alloc::format!("{a:#x}"),
            None => "no".into(),
        },
        match info.reset {
            Some((g, v)) => alloc::format!("{} {:#x} <- {v:#x}", space_name(g.space), g.address),
            None => "no".into(),
        },
        if info.mcfg.is_empty() {
            "no".into()
        } else {
            info.mcfg
                .iter()
                .map(|m| {
                    alloc::format!(
                        "segment {} buses {}-{} at {:#x}",
                        m.segment,
                        m.bus_start,
                        m.bus_end,
                        m.base
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        },
    );
    match (info.pm1, info.fixed_power_button) {
        (Some(pm1), true) => {
            log!(
                "acpi",
                "power button: PM1 event port {:#x}, polled every {POWER_POLL_MS} ms; power off: {}",
                pm1.evt_a,
                match info.s5 {
                    Some((a, b)) => alloc::format!("S5 (SLP_TYP {a}, {b})"),
                    None => "no \\_S5 in DSDT and SSDT".into(),
                }
            );
        }
        (Some(_), false) => log!(
            "acpi",
            "WARNING: power button is an AML device: provider shutdown is a hard power off"
        ),
        (None, _) => match (info.sleep_control, info.s5) {
            (Some(gas), Some(_)) => log!(
                "acpi",
                "HW-reduced ACPI: power off by the sleep control register {:#x} (space {})",
                gas.address,
                gas.space
            ),
            _ => log!(
                "acpi",
                "WARNING: no PM1 registers (HW-reduced ACPI?): provider shutdown is a hard power off"
            ),
        },
    }
    *INFO.lock() = Some(info);
}

/// Вторая часть [`init`] — после `time::init`: ожидание SCI_EN идёт по часам,
/// а сами часы калибруются по таблицам из первой.
pub fn start() {
    let guard = INFO.lock();
    let Some(info) = guard.as_ref() else { return };
    let power = info.pm1.filter(|_| info.fixed_power_button);
    let (acpi_enable, reset, sleep) = (info.acpi_enable, info.reset, info.sleep_control);
    drop(guard);
    if let Some((gas, _)) = reset
        && gas.space == SPACE_MEMORY
    {
        RESET_MMIO.store(memory::map_mmio(gas.address, 1), Ordering::Release);
    }
    if let Some(gas) = sleep
        && gas.space == SPACE_MEMORY
    {
        SLEEP_MMIO.store(memory::map_mmio(gas.address, 1), Ordering::Release);
    }
    if let Some(pm1) = power {
        enable_power_button(pm1, acpi_enable);
    }
}

/// Регистр разрешения событий PM1 — вторая половина блока событий; `None` —
/// блок из FADT выходит за пространство портов (аудит 2026-12-17, P2-L1).
fn pm1_enable_port(evt: u16, len: u8) -> Option<u16> {
    evt.checked_add(u16::from(len / 2))
}

/// Режим ACPI (SCI_EN; иначе события получает SMM прошивки), сброс
/// старых событий и разрешение кнопки питания.
fn enable_power_button(pm1: Pm1, acpi_enable: Option<(u16, u8)>) {
    // SAFETY: порты PM1 и SMI_CMD из FADT; запись в них — по ACPI 6.5, 4.8.
    unsafe {
        if crate::arch::inw(pm1.cnt_a) & SCI_EN == 0
            && let Some((smi_cmd, value)) = acpi_enable
        {
            crate::arch::outb(smi_cmd, value);
            for _ in 0..300 {
                if crate::arch::inw(pm1.cnt_a) & SCI_EN != 0 {
                    break;
                }
                crate::time::spin_us(10_000);
            }
        }
        for evt in [pm1.evt_a, pm1.evt_b].into_iter().filter(|&p| p != 0) {
            // Флаги состояния сбрасываются записью единицы.
            crate::arch::outw(evt, PWRBTN);
            if let Some(en) = pm1_enable_port(evt, pm1.evt_len) {
                crate::arch::outw(en, crate::arch::inw(en) | PWRBTN);
            }
        }
    }
}

/// Нажата ли кнопка питания с прошлой проверки (флаг сбрасывается).
fn power_button_pressed(pm1: Pm1) -> bool {
    let mut pressed = false;
    for evt in [pm1.evt_a, pm1.evt_b].into_iter().filter(|&p| p != 0) {
        // SAFETY: регистр состояния PM1 из FADT: чтение и сброс флага записью единицы.
        unsafe {
            if crate::arch::inw(evt) & PWRBTN != 0 {
                crate::arch::outw(evt, PWRBTN);
                pressed = true;
            }
        }
    }
    pressed
}

/// Задача опроса кнопки питания: нажатие — штатное выключение
/// (`boot::power_off_clean`). Без регистров PM1 — ничего.
pub fn spawn_power_button() {
    let Some(pm1) = INFO
        .lock()
        .as_ref()
        .filter(|i| i.fixed_power_button)
        .and_then(|i| i.pm1)
    else {
        return;
    };
    crate::executor::spawn(async move {
        loop {
            crate::timer::sleep_ms(POWER_POLL_MS).await;
            if power_button_pressed(pm1) {
                crate::serial::record(
                    Some(wsos_logrec::Level::Warning),
                    "acpi",
                    format_args!("power button pressed: stopping programs and powering off"),
                    &[],
                );
                crate::audit::record("power", "ACPI power button: shutting down");
                crate::boot::power_off_clean().await;
            }
        }
    });
}

/// Выключение (S5): SLP_TYP из `\_S5` и SLP_EN в регистры управления PM1,
/// а без них — в регистр управления сном. Возвращается, если машина не
/// выключилась.
pub fn power_off() {
    let Some((pm1, sleep, (a, b))) =
        INFO.lock().as_ref().and_then(|i| Some((i.pm1, i.sleep_control, i.s5?)))
    else {
        return;
    };
    let Some(pm1) = pm1 else {
        if let Some(gas) = sleep {
            // SLP_TYPx (биты 2–4) и SLP_EN (бит 5), ACPI 6.5, 4.8.3.7.
            let value = (a & 7) << 2 | 1 << 5;
            match gas.space {
                // SAFETY: регистр управления сном из FADT; запись выключает машину.
                SPACE_IO => unsafe { crate::arch::outb(gas.address as u16, value) },
                SPACE_MEMORY => {
                    let virt = SLEEP_MMIO.load(Ordering::Acquire);
                    if virt != 0 {
                        // SAFETY: см. выше; регистр отображён в [`start`].
                        unsafe { (virt as *mut u8).write_volatile(value) };
                    }
                }
                _ => {}
            }
            crate::time::spin_us(1_000_000);
        }
        return;
    };
    // SAFETY: регистры управления PM1 из FADT; запись SLP_EN выключает машину.
    unsafe {
        for (cnt, typ) in [(pm1.cnt_a, a), (pm1.cnt_b, b)] {
            if cnt != 0 {
                let v = crate::arch::inw(cnt) & !(7 << SLP_TYP_SHIFT);
                crate::arch::outw(cnt, v | (u16::from(typ) << SLP_TYP_SHIFT) | SLP_EN);
            }
        }
    }
    crate::time::spin_us(1_000_000);
}

fn space_name(space: u8) -> &'static str {
    match space {
        SPACE_MEMORY => "memory",
        SPACE_IO => "I/O",
        SPACE_PCI => "PCI",
        _ => "?",
    }
}

/// Номера APIC включённых ядер по MADT (с загрузочным) или `None` без MADT.
pub fn cpus() -> Option<Vec<u32>> {
    INFO.lock()
        .as_ref()
        .map(|i| i.cpus.clone())
        .filter(|c| !c.is_empty())
}

/// TPM 2.0: способ запуска команд и адрес области управления.
pub fn tpm2() -> Option<(u32, u64)> {
    INFO.lock().as_ref()?.tpm2
}

/// Адреса выше 4 ГиБ, которые прошивка оставила устройствам: начало и длина.
#[cfg(feature = "drv-netvsc")]
pub fn free_memory() -> Option<(u64, u64)> {
    INFO.lock().as_ref()?.free_memory
}

pub fn pm_timer() -> Option<(u16, u8)> {
    INFO.lock().as_ref().and_then(|i| i.pm_timer)
}

/// Прошивка говорит, что часов CMOS нет.
pub fn no_cmos_clock() -> bool {
    INFO.lock().as_ref().is_some_and(|i| i.no_cmos_clock)
}

pub fn hpet() -> Option<u64> {
    INFO.lock().as_ref().and_then(|i| i.hpet)
}

/// Значение счётчика PM timer.
pub fn pm_timer_read(port: u16) -> u32 {
    // SAFETY: порт PM timer из FADT только читается.
    unsafe { crate::arch::inl(port) }
}

/// Регистр сброса в памяти, отображённый заранее ([`start`]): сбрасывает и
/// паника, а она могла прервать владельца таблиц страниц. 0 — нет.
static RESET_MMIO: AtomicU64 = AtomicU64::new(0);
static SLEEP_MMIO: AtomicU64 = AtomicU64::new(0);

/// Сброс через регистр FADT (если он объявлен). Возвращается, если сброс не
/// произошёл: дальше — запасные способы `arch::reset`.
pub fn reset() {
    // try_lock: сброс идёт и из паники, а паника могла случиться, пока замок
    // ACPI держали (разбор таблиц при загрузке); занят — запасные способы
    // `arch::reset` (аудит 2026-12-17, P2-L1).
    let Some((gas, value)) = INFO.try_lock().and_then(|i| i.as_ref().and_then(|i| i.reset)) else {
        return;
    };
    match gas.space {
        // SAFETY: регистр сброса из FADT; запись в него только перезагружает машину.
        SPACE_IO => unsafe { crate::arch::outb(gas.address as u16, value) },
        SPACE_MEMORY => {
            let virt = RESET_MMIO.load(Ordering::Acquire);
            if virt == 0 {
                return;
            }
            // SAFETY: см. выше; регистр отображён в [`start`].
            unsafe { (virt as *mut u8).write_volatile(value) };
        }
        SPACE_PCI => {
            // Адрес: устройство (биты 32–47), функция (16–31), смещение (0–15) на шине 0.
            let df = DeviceFunction {
                bus: 0,
                device: (gas.address >> 32) as u8 & 0x1F,
                function: (gas.address >> 16) as u8 & 0x7,
            };
            crate::pci::write_byte(df, gas.address as u8, value);
        }
        _ => return,
    }
    crate::time::spin_us(100_000);
}

// --- Разбор ------------------------------------------------------------------

/// Память таблиц; `None` — адрес из прошивки не отображён (испорченная таблица
/// не должна ронять загрузку).
fn bytes(phys: u64, len: usize) -> Option<&'static [u8]> {
    if !memory::phys_mapped(phys, len) {
        return None;
    }
    // SAFETY: участок отображён (проверено выше); таблицы ACPI лежат в своих
    // регионах карты памяти, ядро в них не пишет.
    Some(unsafe { core::slice::from_raw_parts(memory::phys_to_virt(phys) as *const u8, len) })
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

/// Таблица по физическому адресу: подпись, длина, контрольная сумма.
fn table(phys: u64) -> Option<(&'static [u8; 4], &'static [u8])> {
    if phys == 0 {
        return None;
    }
    let Some(head) = bytes(phys, 36) else {
        log!("acpi", "WARNING: table at {phys:#x} is outside mapped memory, skipped");
        return None;
    };
    let len = u32_at(head, 4) as usize;
    if !(36..=MAX_TABLE).contains(&len) {
        return None;
    }
    let Some(t) = bytes(phys, len) else {
        log!("acpi", "WARNING: table at {phys:#x}: {len} bytes run outside mapped memory, skipped");
        return None;
    };
    let sig: &[u8; 4] = t[..4].try_into().unwrap();
    if !checksum_ok(t) {
        log!(
            "acpi",
            "WARNING: table {} at {phys:#x}: bad checksum, skipped",
            core::str::from_utf8(sig).unwrap_or("?")
        );
        return None;
    }
    Some((sig, t))
}

fn parse(rsdp: u64) -> Result<Info, &'static str> {
    let r = bytes(rsdp, 20).ok_or("RSDP is outside mapped memory")?;
    if &r[..8] != b"RSD PTR " || !checksum_ok(r) {
        return Err("bad RSDP");
    }
    let revision = r[15];
    let (root, wide) = if revision >= 2 {
        let r2 = bytes(rsdp, 36).ok_or("RSDP is outside mapped memory")?;
        if !checksum_ok(r2) {
            return Err("bad extended RSDP checksum");
        }
        (u64_at(r2, 24), true)
    } else {
        (u64::from(u32_at(r, 16)), false)
    };
    let (sig, root_table) = table(root).ok_or("bad RSDT/XSDT")?;
    if sig != if wide { b"XSDT" } else { b"RSDT" } {
        return Err("RSDP points to a table that is not RSDT/XSDT");
    }
    let mut info = Info::default();
    let mut dsdt = None;
    let width = if wide { 8 } else { 4 };
    for entry in root_table[36..].chunks_exact(width) {
        let phys = if wide {
            u64_at(entry, 0)
        } else {
            u64::from(u32_at(entry, 0))
        };
        let Some((sig, t)) = table(phys) else {
            continue;
        };
        match sig {
            b"APIC" => madt(t, &mut info),
            b"SSDT" => {
                crate::vmgenid::ssdt(t);
                info.s5 = info.s5.or_else(|| crate::aml::s5(t));
            }
            b"FACP" => dsdt = fadt(t, &mut info),
            b"HPET" if t.len() >= 56 => {
                let base = u64_at(t, 44);
                if t[40] == SPACE_MEMORY && base != 0 {
                    info.hpet = Some(base).filter(|&b| b < memory::PHYS_END - 0x400);
                }
            }
            b"TPM2" if t.len() >= 52 => info.tpm2 = Some((u32_at(t, 48), u64_at(t, 40))),
            b"MCFG" => {
                for e in t.get(44..).unwrap_or(&[]).as_chunks::<16>().0 {
                    info.mcfg.push(Mcfg {
                        base: u64_at(e, 0),
                        segment: u16_at(e, 8),
                        bus_start: e[10],
                        bus_end: e[11],
                    });
                }
            }
            _ => {}
        }
    }
    if let Some((b"DSDT", t)) = dsdt.and_then(table) {
        info.s5 = crate::aml::s5(t).or(info.s5);
        let mut generation = vmware_generation(t);
        #[cfg(feature = "vmbus")]
        {
            let block = crate::aml::hyperv_block(t)
                .and_then(|phys| bytes(phys, crate::aml::BLOCK)?.try_into().ok());
            generation = generation.or(block.and_then(crate::aml::generation));
            #[cfg(feature = "drv-netvsc")]
            {
                info.free_memory = block.and_then(|block| crate::aml::gaps(block)[1]);
            }
        }
        crate::vmgenid::dsdt(t, generation);
    }
    Ok(info)
}

/// Физический адрес поколения машины VMware.
fn vmware_generation(dsdt: &[u8]) -> Option<u64> {
    let at = crate::aml::vmware(dsdt)?;
    let start = u64::from(u32_at(bytes(at.base, 4)?, 0)) + at.register;
    if start % 8 != 0 || start < 1 << 20 {
        return None;
    }
    let registers = memory::map_mmio(start, 8) as *const u32;
    // SAFETY: регистры названы прошивкой, отображены только что и выровнены;
    // чтение их не меняет.
    let [low, high] = [0, 1].map(|n| unsafe { registers.add(n).read_volatile() });
    crate::aml::vmware_generation(low, high)
}

fn madt(t: &[u8], info: &mut Info) {
    const ENABLED: u32 = 1;
    const ONLINE_CAPABLE: u32 = 2;
    let mut o = 44;
    while o + 2 <= t.len() {
        let (kind, len) = (t[o], t[o + 1] as usize);
        if len < 2 || o + len > t.len() {
            break;
        }
        let e = &t[o..o + len];
        let entry = match (kind, len) {
            // Локальный APIC: номер процессора ACPI, номер APIC, флаги.
            (0, 8..) => Some((u32::from(e[3]), u32_at(e, 4))),
            // Локальный x2APIC: номер x2APIC, флаги.
            (9, 16..) => Some((u32_at(e, 4), u32_at(e, 8))),
            _ => None,
        };
        if let Some((id, flags)) = entry {
            if flags & ENABLED != 0 {
                if !info.cpus.contains(&id) {
                    info.cpus.push(id);
                }
            } else if flags & ONLINE_CAPABLE != 0 {
                info.cpus_hotplug += 1;
            }
        }
        o += len;
    }
}

/// Разбирает FADT; возвращает физический адрес DSDT.
fn fadt(t: &[u8], info: &mut Info) -> Option<u64> {
    const PWR_BUTTON: u32 = 1 << 4;
    const TMR_VAL_EXT: u32 = 1 << 8;
    const RESET_REG_SUP: u32 = 1 << 10;
    const HW_REDUCED: u32 = 1 << 20;
    if t.len() < 116 {
        return None;
    }
    // IAPC_BOOT_ARCH (ACPI 2.0+), «CMOS RTC Not Present».
    info.no_cmos_clock = t[109] & (1 << 5) != 0;
    let flags = u32_at(t, 112);
    let bits = if flags & TMR_VAL_EXT != 0 { 32 } else { 24 };
    if flags & HW_REDUCED == 0 {
        // X_PM_TMR_BLK (ACPI 2.0+), иначе PM_TMR_BLK.
        let mut port = u32_at(t, 76) as u64;
        if t.len() >= 220 && t[208] == SPACE_IO && u64_at(t, 212) != 0 {
            port = u64_at(t, 212);
        }
        if port != 0 && port <= 0xFFFF && t[91] == 4 {
            info.pm_timer = Some((port as u16, bits));
        }
        // PM1a_EVT_BLK, PM1b_EVT_BLK, PM1a_CNT_BLK, PM1b_CNT_BLK, PM1_EVT_LEN;
        // без старого поля — X_ (ACPI 2.0+, порт ввода-вывода): у машины
        // Hyper-V в OpenVMM есть только они.
        let port = |o: usize| u16::try_from(u32_at(t, o)).unwrap_or(0);
        let pm1 = |o: usize| {
            let x = 148 + (o - 56) * 3;
            match port(o) {
                0 if t.len() >= x + 12 && t[x] == SPACE_IO => {
                    u16::try_from(u64_at(t, x + 4)).unwrap_or(0)
                }
                port => port,
            }
        };
        if pm1(56) != 0 && pm1(64) != 0 && t[88] >= 4 {
            info.pm1 = Some(Pm1 {
                evt_a: pm1(56),
                evt_b: pm1(60),
                evt_len: t[88],
                cnt_a: pm1(64),
                cnt_b: pm1(68),
            });
        }
        info.fixed_power_button = flags & PWR_BUTTON == 0;
        if port(48) != 0 && t[52] != 0 {
            info.acpi_enable = Some((port(48), t[52]));
        }
    }
    if flags & RESET_REG_SUP != 0 && t.len() >= 129 {
        let gas = Gas {
            space: t[116],
            address: u64_at(t, 120),
        };
        if gas.exists() {
            info.reset = Some((gas, t[128]));
        }
    }
    // SLEEP_CONTROL_REG (ACPI 5.0+): только у машин без PM1.
    if flags & HW_REDUCED != 0 && t.len() >= 256 {
        let gas = Gas { space: t[244], address: u64_at(t, 248) };
        if gas.space != SPACE_PCI && gas.exists() {
            info.sleep_control = Some(gas);
        }
    }
    // X_DSDT (ACPI 2.0+), иначе DSDT.
    match u64_at(t.get(140..148).unwrap_or(&[0; 8]), 0) {
        0 => Some(u64::from(u32_at(t, 40))).filter(|&a| a != 0),
        x => Some(x),
    }
}
