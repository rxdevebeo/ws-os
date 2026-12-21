//! Аппаратный сторож iTCO чипсетов Intel ICH9/ICH10 (фича `drv-itco`):
//! машина q35 в QEMU и Proxmox, серверы на ICH9/ICH10. Закрывает то, чего не
//! видит сторож исполнителя (`watchdog.rs`): на одном ядре зависание с
//! выключенными прерываниями, а на любом числе ядер — зависание всех.
//!
//! Таймер TCO считает тиками 0,6 с; первое истечение ставит TIMEOUT (и SMI
//! прошивке, если она его просила), второе — сбрасывает машину. Исполнитель
//! перезаряжает таймер на каждом круге ([`feed`], не чаще раза в секунду),
//! поэтому сброс — через [`TIMEOUT_S`]·2 без кругов исполнителя. Это дольше
//! предела сторожа исполнителя (`watchdog::LIMIT_US`): если ядро живо, сброс
//! делает он, с отчётом о сбое на томе.
//!
//! Взводится с первым кругом исполнителя: загрузка (монтирование тома,
//! чтение выпуска) им не ограничена. Регистры — по Intel I/O Controller Hub 9
//! datasheet, 13.9 (TCO) и 10.1.76 (GCS).
//!
//! Новые PCH (серия 100 и позже: TCO в устройстве SMBus, NO_REBOOT в PMC) и
//! AMD (SP5100 TCO) сюда не входят.

use crate::arch::{inw, outw};
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction};

/// Тиков 0,6 с до первого истечения; сброс — после второго.
const TIMEOUT_S: u64 = if cfg!(feature = "itco-test") { 3 } else { 30 };
const TICKS: u16 = ((TIMEOUT_S * 10).div_ceil(6)) as u16;

/// LPC ICH9 (QEMU q35) и ICH10: идентификаторы мостов LPC.
pub fn is_ich9_lpc(vendor: u16, device: u16) -> bool {
    vendor == 0x8086 && matches!(device, 0x2910..=0x2918 | 0x3A14 | 0x3A16 | 0x3A18 | 0x3A1A)
}

// Конфигурация моста LPC.
const PMBASE: u8 = 0x40;
const ACPI_CNTL: u8 = 0x44;
const ACPI_EN: u32 = 1 << 7;
const RCBA: u8 = 0xF0;
// Регистры TCO от TCOBASE = PMBASE + 0x60.
const TCO_OFFSET: u16 = 0x60;
const TCO_RLD: u16 = 0x00;
const TCO1_STS: u16 = 0x04;
const TCO2_STS: u16 = 0x06;
const TCO1_CNT: u16 = 0x08;
const TCO_TMR: u16 = 0x12;
const TCO1_TIMEOUT: u16 = 1 << 3;
const TCO2_SECOND_TO: u16 = 1 << 1;
const TCO_TMR_HLT: u16 = 1 << 11;
/// GCS в RCBA: бит NO_REBOOT (сброс по второму истечению запрещён).
const GCS: u64 = 0x3410;
const GCS_NO_REBOOT: u32 = 1 << 5;

/// TCOBASE взведённого сторожа; 0 — нет.
static BASE: AtomicU16 = AtomicU16::new(0);
/// TCOBASE найденного, ещё не взведённого.
static FOUND: AtomicU16 = AtomicU16::new(0);
/// Последняя перезарядка, мкс.
static FED_US: AtomicU64 = AtomicU64::new(0);

/// Находит сторож и готовит его (таймер стоит до [`feed`]).
pub fn init() {
    let found = crate::pci::devices()
        .into_iter()
        .find(|(_, info)| is_ich9_lpc(info.vendor_id, info.device_id));
    let Some((df, _)) = found else { return };
    let cam = crate::pci::PortCam;
    if cam.read_word(df, ACPI_CNTL) & ACPI_EN == 0 {
        log!(
            "itco",
            "ACPI I/O decode is off in the LPC bridge: watchdog not used"
        );
        return;
    }
    let pmbase = (cam.read_word(df, PMBASE) & 0xFF80) as u16;
    if pmbase == 0 {
        log!("itco", "PMBASE is not assigned: watchdog not used");
        return;
    }
    if !allow_reboot(df) {
        log!("itco", "NO_REBOOT is locked by firmware: watchdog not used");
        return;
    }
    let base = pmbase + TCO_OFFSET;
    // SAFETY: порты TCO моста LPC.
    unsafe {
        outw(base + TCO1_CNT, inw(base + TCO1_CNT) | TCO_TMR_HLT);
        outw(base + TCO1_STS, TCO1_TIMEOUT);
        outw(base + TCO2_STS, TCO2_SECOND_TO);
        outw(base + TCO_TMR, (inw(base + TCO_TMR) & !0x3FF) | TICKS);
    }
    FOUND.store(base, Ordering::Relaxed);
    log!(
        "itco",
        "ICH9 TCO watchdog at I/O {base:#x}: armed with the executor, reset after {} s without it",
        TIMEOUT_S * 2
    );
}

/// Снимает NO_REBOOT в GCS; `false`, если бит не снимается.
fn allow_reboot(df: DeviceFunction) -> bool {
    let rcba = crate::pci::PortCam.read_word(df, RCBA);
    if rcba & 1 == 0 {
        return false;
    }
    let gcs = crate::memory::map_mmio(u64::from(rcba & 0xFFFF_C000) + GCS, 4) as *mut u32;
    // SAFETY: регистр GCS в отображённой области RCBA.
    unsafe {
        let v = gcs.read_volatile();
        if v & GCS_NO_REBOOT != 0 {
            gcs.write_volatile(v & !GCS_NO_REBOOT);
        }
        gcs.read_volatile() & GCS_NO_REBOOT == 0
    }
}

/// Останавливает таймер: `feed` больше не позовут.
pub fn stop() {
    let base = BASE.load(Ordering::Relaxed);
    if base != 0 {
        // SAFETY: порты TCO.
        unsafe { outw(base + TCO1_CNT, inw(base + TCO1_CNT) | TCO_TMR_HLT) };
    }
}

/// Перезаряжает таймер (с первого вызова — взводит). Зовёт исполнитель CPU 0
/// на каждом круге; порт трогается не чаще раза в секунду.
pub fn feed(now_us: u64) {
    if now_us.saturating_sub(FED_US.load(Ordering::Relaxed)) < 1_000_000 {
        return;
    }
    FED_US.store(now_us, Ordering::Relaxed);
    let mut base = BASE.load(Ordering::Relaxed);
    if base == 0 {
        base = FOUND.swap(0, Ordering::Relaxed);
        if base == 0 {
            return;
        }
        BASE.store(base, Ordering::Relaxed);
        // SAFETY: порты TCO.
        unsafe {
            outw(base + TCO_RLD, 1);
            outw(base + TCO1_CNT, inw(base + TCO1_CNT) & !TCO_TMR_HLT);
        }
        return;
    }
    // SAFETY: порты TCO. Сброс TIMEOUT после первого истечения: иначе второе
    // истечение сбросило бы машину и при живом исполнителе.
    unsafe {
        outw(base + TCO_RLD, 1);
        outw(base + TCO1_STS, TCO1_TIMEOUT);
    }
}

/// Проверка: исполнитель зависает с выключенными прерываниями (на одном
/// ядре сторож исполнителя этого не видит) — машину сбрасывает iTCO.
pub fn spawn_test() {
    if !cfg!(feature = "itco-test") {
        return;
    }
    crate::executor::spawn(async {
        // Сначала 20 с работы — больше двух истечений таймера (2·3 с): сторож
        // кормится и машину не сбрасывает.
        crate::timer::sleep_ms(20_000).await;
        log!("test", "itco-test: executor hangs with interrupts off");
        crate::serial::flush();
        x86_64::instructions::interrupts::disable();
        loop {
            core::hint::spin_loop();
        }
    });
}
