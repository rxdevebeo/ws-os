//! Модели сетевых карт Intel, которые знает драйвер `net/intel.rs`. Таблица
//! собирается и без фичи `drv-e1000`: по ней отчёт о драйверах
//! (`drivers.rs`) называет карту, для которой драйвер не собран.

pub const VENDOR: u16 = 0x8086;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    /// 8254x: регистры очереди 0x2800/0x3800, EERD: адрес с бита 8.
    E1000,
    /// 82574 (e1000e): те же очереди, EERD: адрес с бита 2.
    E1000e,
    /// 82576, I210, I211, I350: свои регистры очередей.
    Igb,
}

/// Модель по идентификатору устройства.
pub fn family(device: u16) -> Option<(Family, &'static str)> {
    Some(match device {
        0x100E => (Family::E1000, "82540EM"),
        0x100F => (Family::E1000, "82545EM"),
        0x1004 => (Family::E1000, "82543GC"),
        0x10D3 => (Family::E1000e, "82574L"),
        0x10C9 | 0x10E6 | 0x10E7 | 0x10E8 => (Family::Igb, "82576"),
        0x1533 | 0x1536 | 0x1537 | 0x1538 | 0x157B | 0x157C => (Family::Igb, "I210"),
        0x1539 => (Family::Igb, "I211"),
        0x1521..=0x1524 => (Family::Igb, "I350"),
        _ => return None,
    })
}

/// Карта поддерживается этим драйвером.
pub fn is_supported(vendor: u16, device: u16) -> bool {
    vendor == VENDOR && family(device).is_some()
}
