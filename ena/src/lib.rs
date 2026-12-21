//! Протокол Amazon Elastic Network Adapter (ENA) для драйвера WS-OS
//! (`kernel/src/net/ena.rs`).
//!
//! Ввода-вывода здесь нет. Регистры BAR0 читает и пишет ядро; кольца лежат в
//! памяти, которую ядро даёт через [`Dma`] (страницы DMA или окно LLQ в BAR2).
//! Крейт кодирует команды и дескрипторы, ведёт счётчики колец с битом фазы и
//! проверяет всё, что пишет устройство: номер ответа админ-команды, `req_id`
//! и длину в завершениях. Устройство не доверенное: нарушение — [`Fault`], а
//! драйвер отвечает сбросом устройства с причиной [`Fault::reset_reason`].
//!
//! Раскладка взята из описания протокола в драйверах Linux
//! (`drivers/net/ethernet/amazon/ena`) и iPXE (`src/drivers/net/ena.c`);
//! код из них не копировался.

#![no_std]

extern crate alloc;

pub mod admin;
#[cfg(feature = "check")]
pub mod check;
pub mod io;
pub mod regs;

/// Память кольца, общая с устройством. Смещения — в пределах кольца,
/// которое драйвер выделил под заданную глубину.
pub trait Dma {
    /// Читает `buf.len()` байт со смещения `offset`.
    fn read(&self, offset: usize, buf: &mut [u8]);
    /// Пишет `data` по смещению `offset`. Для окна LLQ — 64-битными записями:
    /// смещение и длина кратны 8.
    fn write(&mut self, offset: usize, data: &[u8]);
    /// Барьер чтения: чтения после него не выполняются раньше чтений до него
    /// (тело записи читается после её бита фазы).
    fn acquire(&self) {}
}

impl Dma for [u8] {
    fn read(&self, offset: usize, buf: &mut [u8]) {
        buf.copy_from_slice(&self[offset..offset + buf.len()]);
    }

    fn write(&mut self, offset: usize, data: &[u8]) {
        self[offset..offset + data.len()].copy_from_slice(data);
    }
}

/// Нарушение протокола устройством (или драйвером — [`Fault::Busy`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Ответ админ-команды с чужим номером.
    AdminId { expected: u16, got: u16 },
    /// Новая админ-команда, пока предыдущая без ответа.
    Busy,
    /// Завершение отправки с `req_id` вне кольца или не в полёте.
    TxReqId(u16),
    /// Завершение приёма с `req_id` вне кольца или не в полёте.
    RxReqId(u16),
    /// Кадр приёма в нескольких дескрипторах: WS-OS выкладывает буферы под
    /// целый кадр (MTU задан), такого быть не должно.
    RxSplit,
    /// Длина принятого кадра больше буфера.
    RxLength { len: u16, capacity: u16 },
}

impl Fault {
    /// Причина сброса для `DEV_CTL` ([`regs::reset`]).
    pub fn reset_reason(self) -> regs::ResetReason {
        use regs::ResetReason as R;
        match self {
            Fault::AdminId { .. } | Fault::Busy => R::DriverInvalidState,
            Fault::TxReqId(_) => R::InvalidTxReqId,
            Fault::RxReqId(_) => R::InvalidRxReqId,
            Fault::RxSplit => R::TooManyRxDescs,
            Fault::RxLength { .. } => R::Generic,
        }
    }
}

/// Позиция в кольце и бит фазы.
///
/// У записи кольца есть бит фазы. Производитель пишет текущую фазу, и она
/// меняется при каждом проходе кольца; потребитель считает запись готовой,
/// если её бит равен ожидаемому. Счётчик — 16 бит с переполнением, глубина —
/// степень двойки, поэтому номер слота не сбивается на переполнении.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    mask: u16,
    count: u16,
    phase: u8,
}

impl Cursor {
    /// Начало кольца глубины `depth` (степень двойки от 2 до 32768); фаза 1.
    pub fn new(depth: u16) -> Self {
        Self::starting_at(depth, 0)
    }

    /// Кольцо, где счётчик начинается с `count` (AENQ: с глубины). Фаза 1.
    pub fn starting_at(depth: u16, count: u16) -> Self {
        assert!(
            depth >= 2 && depth.is_power_of_two() && depth <= 1 << 15,
            "ring depth must be a power of two"
        );
        Self {
            mask: depth - 1,
            count,
            phase: 1,
        }
    }

    pub fn depth(&self) -> u16 {
        self.mask + 1
    }

    /// Номер слота в кольце.
    pub fn slot(&self) -> usize {
        usize::from(self.count & self.mask)
    }

    /// Счётчик (значение для дверного звонка).
    pub fn count(&self) -> u16 {
        self.count
    }

    /// Фаза текущего прохода (0 или 1).
    pub fn phase(&self) -> u8 {
        self.phase
    }

    /// Следующий слот; на границе кольца фаза меняется.
    pub fn advance(&mut self) {
        self.count = self.count.wrapping_add(1);
        if self.count & self.mask == 0 {
            self.phase ^= 1;
        }
    }
}

pub(crate) fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub(crate) fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(crate) fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Адрес DMA в формате ENA: младшие 32 бита, затем старшие 16 и 16 бит резерва.
pub(crate) fn put_addr(b: &mut [u8], at: usize, addr: u64) {
    put32(b, at, addr as u32);
    put16(b, at + 4, (addr >> 32) as u16);
    put16(b, at + 6, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_toggles_phase_on_wrap() {
        let mut c = Cursor::new(4);
        let mut seen = alloc::vec::Vec::new();
        for _ in 0..9 {
            seen.push((c.slot(), c.phase()));
            c.advance();
        }
        assert_eq!(
            seen,
            [
                (0, 1),
                (1, 1),
                (2, 1),
                (3, 1),
                (0, 0),
                (1, 0),
                (2, 0),
                (3, 0),
                (0, 1)
            ]
        );
    }

    #[test]
    fn cursor_survives_counter_overflow() {
        let mut c = Cursor::starting_at(8, u16::MAX - 2);
        let phase = c.phase();
        let slots: alloc::vec::Vec<_> = (0..6)
            .map(|_| {
                let s = c.slot();
                c.advance();
                s
            })
            .collect();
        assert_eq!(slots, [5, 6, 7, 0, 1, 2]);
        // Проход через 0 (переполнение) — одна смена фазы.
        assert_eq!(c.phase(), phase ^ 1);
    }

    #[test]
    #[should_panic]
    fn cursor_rejects_odd_depth() {
        Cursor::new(6);
    }
}
