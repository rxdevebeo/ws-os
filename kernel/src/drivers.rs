//! Реестр драйверов: какие собраны в это ядро и по каким устройствам PCI
//! каждый узнаётся.
//!
//! Драйвер — фича `drv-*` в `kernel/Cargo.toml`. Без неё кода драйвера в
//! ядре нет: драйвер, который подсистемы вызывают напрямую, заменяет
//! заглушка `src/off/<имя>.rs` с тем же интерфейсом и типами без значений;
//! драйвер под общим адаптером (сетевая карта) выпадает вместе со своим
//! вариантом адаптера и строкой поиска устройства. Таблица ниже — для
//! людей: при загрузке ядро пишет, какие драйверы собраны, и предупреждает
//! об устройстве, для которого драйвер есть, но не собран (образ не той
//! платформы). Новый драйвер добавляет сюда строку.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use virtio_drivers::transport::DeviceType;
use virtio_drivers::transport::pci::bus::DeviceFunctionInfo;
use virtio_drivers::transport::pci::virtio_device_type;

pub struct Driver {
    /// Имя в логе и в `version`.
    pub name: &'static str,
    /// Фича `kernel/Cargo.toml`.
    pub feature: &'static str,
    /// Собран ли драйвер в это ядро.
    pub built: bool,
    /// Устройство PCI этого драйвера (у драйвера не на PCI — всегда `false`).
    pub matches: fn(&DeviceFunctionInfo) -> bool,
}

fn virtio(info: &DeviceFunctionInfo, kinds: &[DeviceType]) -> bool {
    virtio_device_type(info).is_some_and(|kind| kinds.contains(&kind))
}

fn class(info: &DeviceFunctionInfo, class: u8, subclass: u8, prog_if: u8) -> bool {
    (info.class, info.subclass, info.prog_if) == (class, subclass, prog_if)
}

pub static DRIVERS: &[Driver] = &[
    Driver {
        name: "virtio-net",
        feature: "drv-virtio-net",
        built: cfg!(feature = "drv-virtio-net"),
        matches: |info| virtio(info, &[DeviceType::Network]),
    },
    Driver {
        name: "ena",
        feature: "drv-ena",
        built: cfg!(feature = "drv-ena"),
        matches: |info| wsos_ena::regs::is_ena(info.vendor_id, info.device_id),
    },
    Driver {
        name: "gVNIC",
        feature: "drv-gve",
        built: cfg!(feature = "drv-gve"),
        matches: |info| (info.vendor_id, info.device_id) == (0x1ae0, 0x0042),
    },
    Driver {
        name: "e1000",
        feature: "drv-e1000",
        built: cfg!(feature = "drv-e1000"),
        matches: |info| crate::net::intel_ids::is_supported(info.vendor_id, info.device_id),
    },
    Driver {
        name: "netvsc",
        feature: "drv-netvsc",
        built: cfg!(feature = "drv-netvsc"),
        matches: |_| false,
    },
    Driver {
        // За netvsc, на своей шине VMBus: в списке PCI её нет.
        name: "mana",
        feature: "drv-netvsc",
        built: cfg!(feature = "drv-netvsc"),
        matches: |_| false,
    },
    Driver {
        name: "virtio-disk",
        feature: "drv-virtio-disk",
        built: cfg!(feature = "drv-virtio-disk"),
        matches: |info| virtio(info, &[DeviceType::Block, DeviceType::ScsiHost]),
    },
    Driver {
        name: "nvme",
        feature: "drv-nvme",
        built: cfg!(feature = "drv-nvme"),
        matches: |info| class(info, 0x01, 0x08, 0x02),
    },
    Driver {
        name: "ahci",
        feature: "drv-ahci",
        built: cfg!(feature = "drv-ahci"),
        matches: |info| class(info, 0x01, 0x06, 0x01),
    },
    Driver {
        name: "storvsc",
        feature: "drv-storvsc",
        built: cfg!(feature = "drv-storvsc"),
        matches: |_| false,
    },
    Driver {
        name: "fbcon",
        feature: "drv-fbcon",
        built: cfg!(feature = "drv-fbcon"),
        matches: |_| false,
    },
    Driver {
        name: "itco",
        feature: "drv-itco",
        built: cfg!(feature = "drv-itco"),
        matches: |info| crate::itco::is_ich9_lpc(info.vendor_id, info.device_id),
    },
];

/// Загрузчик дал фреймбуфер, а консоль на экране не собрана (`off/fbcon.rs`).
pub static FRAMEBUFFER_UNUSED: AtomicBool = AtomicBool::new(false);

/// Собранные драйверы через запятую.
pub fn built() -> String {
    let names: Vec<&str> = DRIVERS.iter().filter(|d| d.built).map(|d| d.name).collect();
    names.join(", ")
}

/// Строка о собранных драйверах и предупреждения об устройствах без них.
pub fn report() {
    log!("drivers", "built: {}", built());
    for (df, info) in crate::pci::devices() {
        for driver in DRIVERS.iter().filter(|d| !d.built && (d.matches)(&info)) {
            log!(
                "drivers",
                "WARNING: {:02x}:{:02x}.{} {:04x}:{:04x} needs {}, not built into this kernel ({})",
                df.bus,
                df.device,
                df.function,
                info.vendor_id,
                info.device_id,
                driver.name,
                driver.feature
            );
        }
    }
    if FRAMEBUFFER_UNUSED.load(Ordering::Relaxed) {
        log!(
            "drivers",
            "framebuffer present, fbcon not built (drv-fbcon): log on COM1 only"
        );
    }
}
