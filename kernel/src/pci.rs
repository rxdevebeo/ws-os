//! Доступ к конфигурационному пространству PCI через порты 0xCF8/0xCFC.

use crate::arch::{inl, outb, outl};
use crate::sync::IrqMutex;
use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction};

const CONFIG_ADDRESS: u16 = 0xCF8;
const CONFIG_DATA: u16 = 0xCFC;

/// Механизм доступа №1 из спецификации PCI. Состояния нет: адрес задаётся при каждом обращении.
pub struct PortCam;

/// Адрес и данные — два обращения к портам: между ними другое ядро или
/// прерывание не должны задать свой адрес.
static PORTS: IrqMutex<()> = IrqMutex::new("pci ports", ());

/// `f` — один на всю машину. Сбой ядра мог прервать владельца замка, а сброс
/// машины и запись отчёта тоже идут через PCI: обращение занимает
/// микросекунды, и того, кто держит его дольше, уже не ждут.
fn exclusive<R>(f: impl FnOnce() -> R) -> R {
    let guard = (0..100_000).find_map(|_| {
        let guard = PORTS.try_lock_fatal();
        if guard.is_none() {
            core::hint::spin_loop();
        }
        guard
    });
    let out = f();
    drop(guard);
    out
}

/// Пишет байт `value` в регистр `offset` функции `df`.
pub fn write_byte(df: DeviceFunction, offset: u8, value: u8) {
    // SAFETY: порты 0xCF8/0xCFC принадлежат хост-мосту PCI.
    exclusive(|| unsafe {
        outl(CONFIG_ADDRESS, PortCam::address(df, offset));
        outb(CONFIG_DATA + u16::from(offset & 3), value);
    });
}

impl PortCam {
    fn address(df: DeviceFunction, offset: u8) -> u32 {
        0x8000_0000
            | u32::from(df.bus) << 16
            | u32::from(df.device) << 11
            | u32::from(df.function) << 8
            | u32::from(offset & 0xFC)
    }
}

impl ConfigurationAccess for PortCam {
    fn read_word(&self, df: DeviceFunction, offset: u8) -> u32 {
        // SAFETY: порты 0xCF8/0xCFC принадлежат хост-мосту PCI.
        exclusive(|| unsafe {
            outl(CONFIG_ADDRESS, Self::address(df, offset));
            inl(CONFIG_DATA)
        })
    }

    fn write_word(&mut self, df: DeviceFunction, offset: u8, data: u32) {
        // SAFETY: см. read_word.
        exclusive(|| unsafe {
            outl(CONFIG_ADDRESS, Self::address(df, offset));
            outl(CONFIG_DATA, data);
        });
    }

    unsafe fn unsafe_clone(&self) -> Self {
        PortCam
    }
}

use alloc::vec::Vec;
use virtio_drivers::transport::pci::bus::{DeviceFunctionInfo, PciRoot};

const CLASS_BRIDGE: u8 = 0x06;
const SUBCLASS_PCI_TO_PCI: u8 = 0x04;
/// Регистр с номерами шин моста: первичная, вторичная, подчинённая.
const BRIDGE_BUSES: u8 = 0x18;

/// Все функции PCI: шина 0 и всё за мостами PCI-to-PCI (корневые порты PCIe).
/// У облачных серверов на машине q35 устройства стоят за корневыми портами:
/// у Hetzner сетевая карта — 01:00.0, контроллер virtio-scsi — 06:00.0.
/// Номера шин мостов назначает прошивка; каждая шина обходится один раз.
/// Шины, не достижимые от шины 0, тоже обходятся: у машины может быть
/// несколько корневых мостов (на EC2 у m7i-flex ENA не на шине 0 и не за
/// мостом с неё), а их номера знает только ACPI, которого ядро не читает.
///
/// Обход — один за загрузку: номера и классы функций не меняются, а каждый
/// идёт через порты десятки миллисекунд (у машины Hyper-V второго поколения,
/// где шины PCI нет вовсе, — около секунды). Устройство, вставленное на ходу,
/// ядро не подключает.
pub fn devices() -> Vec<(DeviceFunction, DeviceFunctionInfo)> {
    static FOUND: IrqMutex<Option<Vec<(DeviceFunction, DeviceFunctionInfo)>>> =
        IrqMutex::new("pci devices", None);
    // try_lock: список нужен и коду после сбоя ([`stop_dma`]).
    if let Some(found) = FOUND.try_lock().and_then(|f| f.clone()) {
        return found;
    }
    let found = scan();
    if let Some(mut f) = FOUND.try_lock() {
        *f = Some(found.clone());
    }
    found
}

fn scan() -> Vec<(DeviceFunction, DeviceFunctionInfo)> {
    let root = PciRoot::new(PortCam);
    let mut out = Vec::new();
    // Обход в глубину от шины 0, затем все остальные шины по порядку.
    let mut pending: Vec<u8> = (1..=255).rev().chain([0]).collect();
    let mut seen = [false; 256];
    while let Some(bus) = pending.pop() {
        if core::mem::replace(&mut seen[usize::from(bus)], true) {
            continue;
        }
        for (df, info) in root.enumerate_bus(bus) {
            if info.class == CLASS_BRIDGE && info.subclass == SUBCLASS_PCI_TO_PCI {
                let secondary = (PortCam.read_word(df, BRIDGE_BUSES) >> 8) as u8;
                if secondary != 0 {
                    pending.push(secondary);
                }
            }
            out.push((df, info));
        }
    }
    out.sort_by_key(|(df, _)| (df.bus, df.device, df.function));
    out
}

/// Запрещает всем устройствам доступ к памяти и прерывания MSI (бит Bus
/// Master). Мосты остаются как есть: их драйвера, который включил бы бит
/// обратно, в ядре нет.
pub fn stop_dma() {
    let mut root = PciRoot::new(PortCam);
    for (df, info) in devices() {
        if info.class != CLASS_BRIDGE {
            let (_, command) = root.get_status_command(df);
            root.set_command(
                df,
                command & !virtio_drivers::transport::pci::bus::Command::BUS_MASTER,
            );
        }
    }
}

/// Окно памяти моста PCI-to-PCI: `[base, limit]` включительно.
fn bridge_window(bridge: DeviceFunction, prefetchable: bool) -> Option<(u64, u64)> {
    let word = PortCam.read_word(bridge, if prefetchable { 0x24 } else { 0x20 });
    let mut base = u64::from(word & 0xfff0) << 16;
    let mut limit = (u64::from(word >> 16 & 0xfff0) << 16) | 0xf_ffff;
    if prefetchable && word & 0xf == 1 {
        base |= u64::from(PortCam.read_word(bridge, 0x28)) << 32;
        limit |= u64::from(PortCam.read_word(bridge, 0x2c)) << 32;
    }
    (base != 0 && base < limit).then_some((base, limit))
}

/// Размещает BAR памяти функции `df`, которые прошивка оставила нулевыми,
/// в окнах моста над её шиной: так поступает Linux. Нужно на EC2 (m7i-flex):
/// прошивка открывает окна мостам к ENA, но BAR самой карты не заполняет.
/// Занятые адреса других функций той же шины обходятся. Возвращает число
/// размещённых BAR.
pub fn assign_bars(df: DeviceFunction) -> usize {
    use virtio_drivers::transport::pci::bus::{BarInfo, HeaderType, MemoryBarType};
    let all = devices();
    let Some((bridge, _)) = all.iter().find(|(b, info)| {
        info.class == CLASS_BRIDGE
            && info.subclass == SUBCLASS_PCI_TO_PCI
            && (PortCam.read_word(*b, BRIDGE_BUSES) >> 8) as u8 == df.bus
    }) else {
        return 0;
    };
    let mut root = PciRoot::new(PortCam);
    // Размер BAR узнают записью в него. У моста их только два: дальше — номера
    // шин и окна, запись в них оборвала бы связь со всем, что за мостом.
    let bars = |root: &mut PciRoot<PortCam>, f: DeviceFunction, header: HeaderType| {
        let count = match header {
            HeaderType::Standard => 6,
            HeaderType::PciPciBridge => 2,
            _ => 0,
        };
        let mut out = Vec::new();
        let mut i = 0;
        while i < count {
            let info = root.bar_info(f, i).ok().flatten();
            let wide = matches!(
                info,
                Some(BarInfo::Memory {
                    address_type: MemoryBarType::Width64,
                    ..
                })
            );
            out.push((i, info));
            i += if wide { 2 } else { 1 };
        }
        out
    };
    // Занятое на шине: BAR, которые уже где-то стоят.
    let mut used: Vec<(u64, u64)> = Vec::new();
    for (f, found) in all.iter().filter(|(f, _)| f.bus == df.bus) {
        for (_, info) in bars(&mut root, *f, found.header_type) {
            if let Some(BarInfo::Memory { address, size, .. }) = info
                && address != 0
                && size != 0
            {
                used.push((address, address.saturating_add(size)));
            }
        }
    }
    let mut placed = 0;
    for (index, info) in bars(&mut root, df, HeaderType::Standard) {
        let Some(BarInfo::Memory {
            address_type,
            prefetchable,
            address: 0,
            size,
        }) = info
        else {
            continue;
        };
        if size == 0 || !size.is_power_of_two() || address_type == MemoryBarType::Below1MiB {
            continue;
        }
        let wide = address_type == MemoryBarType::Width64;
        // 64-битный prefetchable — в окно prefetchable, остальное — в окно памяти (ниже 4 ГиБ).
        let window = if prefetchable && wide {
            bridge_window(*bridge, true).or_else(|| bridge_window(*bridge, false))
        } else {
            bridge_window(*bridge, false)
        };
        let Some((base, limit)) = window else {
            continue;
        };
        // Размеры и окна — от устройства и моста: без переполнения
        // (`next_multiple_of` паникует и в выпуске; аудит 2026-12-17, P2-L2).
        let mut at = base.checked_next_multiple_of(size);
        while let Some(a) = at
            && let Some(&(_, end)) = used.iter().find(|&&(s, e)| a < e && s < a.saturating_add(size))
        {
            at = end.checked_next_multiple_of(size);
        }
        let end = at.and_then(|a| a.checked_add(size));
        let (Some(at), Some(end)) = (at, end) else {
            log!(
                "pci",
                "{:02x}:{:02x}.{} BAR{index}: {size:#x} bytes do not fit the address space",
                df.bus,
                df.device,
                df.function
            );
            continue;
        };
        if end - 1 > limit || (!wide && end > 1 << 32) {
            log!(
                "pci",
                "{:02x}:{:02x}.{} BAR{index}: {size:#x} bytes do not fit bridge window",
                df.bus,
                df.device,
                df.function
            );
            continue;
        }
        if wide {
            root.set_bar_64(df, index, at);
        } else {
            root.set_bar_32(df, index, at as u32);
        }
        used.push((at, end));
        placed += 1;
        log!(
            "pci",
            "{:02x}:{:02x}.{} BAR{index} placed at {at:#x} (+{size:#x})",
            df.bus,
            df.device,
            df.function
        );
    }
    placed
}

/// Настраивает MSI устройства: одно сообщение `vector` по `address`
/// (`apic::msi_address`). `false`, если MSI у устройства нет.
pub fn enable_msi(root: &PciRoot<PortCam>, df: DeviceFunction, address: u32, vector: u8) -> bool {
    const CAPABILITY: u8 = 0x05;
    const ENABLE: u32 = 1 << 16;
    const ADDRESS_64: u32 = 1 << 23;
    // Не больше 48 возможностей (столько помещается в конфигурацию): список
    // с петлёй от устройства не повесит загрузку (проход 3, M3).
    let Some(cap) = root.capabilities(df).take(48).find(|cap| cap.id == CAPABILITY) else {
        return false;
    };
    let mut access = PortCam;
    let offset = cap.offset;
    // Первое двойное слово: ID, указатель на следующую возможность и Message Control.
    let control = access.read_word(df, offset);
    access.write_word(df, offset + 4, address);
    let data_offset = if control & ADDRESS_64 != 0 {
        access.write_word(df, offset + 8, 0);
        offset + 12
    } else {
        offset + 8
    };
    access.write_word(df, data_offset, u32::from(vector));
    // Одно сообщение (Multiple Message Enable = 0) и включение MSI.
    access.write_word(df, offset, (control & !(0b111 << 20)) | ENABLE);
    true
}
