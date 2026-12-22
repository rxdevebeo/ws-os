//! Настройка записей MSI-X в таблице PCI.

use crate::{memory, pci::PortCam};
use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction, PciRoot};

const CAPABILITY: u8 = 0x11;
const ENABLE: u32 = 1 << 31;
const FUNCTION_MASK: u32 = 1 << 30;
const ENTRY_BYTES: u64 = 16;

pub struct Msix {
    df: DeviceFunction,
    offset: u8,
    /// Отображённая таблица и число записей в ней.
    table: u64,
    entries: u64,
}

impl Msix {
    /// Настроить адрес каждой записи и общий вектор при отключённом bus mastering. BAR0 передаётся
    /// уже измеренным вместе с концом диапазона регистров устройства.
    pub fn configure(
        root: &mut PciRoot<PortCam>,
        df: DeviceFunction,
        bar0: (u64, u64),
        bar0_registers_end: u64,
        active_entries: &[(u16, u32)],
        vector: u8,
    ) -> Option<Self> {
        let cap = root
            .capabilities(df)
            .take(48)
            .find(|cap| cap.id == CAPABILITY)?;
        // Заголовок, дескриптор таблицы и дескриптор PBA занимают 12 байт.
        if !(0x40..=0xf4).contains(&cap.offset) || cap.offset % 4 != 0 {
            return None;
        }
        let entries = u64::from(cap.private_header & 0x7ff) + 1;
        if active_entries.is_empty()
            || active_entries
                .iter()
                .any(|&(entry, _)| u64::from(entry) >= entries)
        {
            return None;
        }
        let cam = PortCam;
        let table = cam.read_word(df, cap.offset + 4);
        let bir = (table & 7) as u8;
        // BIR должен указывать на младший регистр BAR, а не на его
        // старшую половину у 64-битного BAR.
        let mut bar = 0;
        while bar < bir && bar < 6 {
            let low = cam.read_word(df, 0x10 + 4 * bar);
            bar += if low & 7 == 4 { 2 } else { 1 };
        }
        if bar != bir || bir >= 6 {
            return None;
        }
        let (phys, size) = if bir == 0 {
            bar0
        } else {
            root.bar_info(df, bir)
                .ok()
                .flatten()?
                .memory_address_size()?
        };
        let offset = u64::from(table & !7);
        let length = entries * ENTRY_BYTES;
        let end = offset.checked_add(length)?;
        if phys == 0 || end > size || (bir == 0 && offset < bar0_registers_end) {
            return None;
        }
        let pba = cam.read_word(df, cap.offset + 8);
        if pba & 7 == u32::from(bir) {
            let pba_start = u64::from(pba & !7);
            let pba_end = pba_start.checked_add(entries.div_ceil(64) * 8)?;
            if pba_end > size || (offset < pba_end && pba_start < end) {
                return None;
            }
        }
        let base = phys.checked_add(offset)?;
        base.checked_add(length)?;

        let msix = Self {
            df,
            offset: cap.offset,
            table: memory::map_mmio(base, length),
            entries,
        };
        msix.program(active_entries, vector);
        Some(msix)
    }

    /// Записать таблицу заново (после сброса устройства) и включить доставку. Записи вне таблицы
    /// пропускаются.
    pub fn program(&self, active_entries: &[(u16, u32)], vector: u8) {
        let mut cam = PortCam;
        let control = cam.read_word(self.df, self.offset);
        cam.write_word(self.df, self.offset, control | ENABLE | FUNCTION_MASK);
        for index in 0..self.entries {
            let registers = (self.table + index * ENTRY_BYTES) as *mut u32;
            // SAFETY: вся таблица внутри BAR. Функция замаскирована,
            // пока адрес, данные и маска каждой записи не настроены.
            unsafe {
                registers.add(3).write_volatile(1);
                if let Some(&(_, address)) = active_entries
                    .iter()
                    .find(|&&(entry, _)| u64::from(entry) == index)
                {
                    registers.write_volatile(address);
                    registers.add(1).write_volatile(0);
                    registers.add(2).write_volatile(u32::from(vector));
                    registers.add(3).write_volatile(0);
                }
                // Чтение после записи завершает MMIO до снятия маски.
                let _ = registers.add(3).read_volatile();
            }
        }
        cam.write_word(self.df, self.offset, (control | ENABLE) & !FUNCTION_MASK);
    }

    pub fn disable(&self) {
        let mut cam = PortCam;
        let control = cam.read_word(self.df, self.offset);
        cam.write_word(self.df, self.offset, (control | FUNCTION_MASK) & !ENABLE);
    }

    pub fn mask(&self, masked: bool) {
        let mut cam = PortCam;
        let control = cam.read_word(self.df, self.offset);
        let control = if masked {
            control | FUNCTION_MASK
        } else {
            control & !FUNCTION_MASK
        };
        cam.write_word(self.df, self.offset, control);
    }
}
