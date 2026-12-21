//! Заглушка сторожа iTCO: ядро собрано без фичи `drv-itco`. Мост LPC
//! узнаётся, чтобы `drivers::report` предупредил о несобранном драйвере.

pub fn is_ich9_lpc(vendor: u16, device: u16) -> bool {
    vendor == 0x8086 && matches!(device, 0x2910..=0x2918 | 0x3A14 | 0x3A16 | 0x3A18 | 0x3A1A)
}

pub fn init() {}

pub fn feed(_now_us: u64) {}

pub fn stop() {}

pub fn spawn_test() {}
