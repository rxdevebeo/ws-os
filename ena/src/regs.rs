//! Регистры BAR0 и идентификаторы PCI.

/// Вендор PCI Amazon.
pub const VENDOR: u16 = 0x1d0f;
/// Устройства ENA: PF, PF с LLQ, VF, VF с LLQ (EC2 выдаёт VF).
pub const DEVICES: [u16; 4] = [0x0ec2, 0x1ec2, 0xec20, 0xec21];

/// Устройство PCI — ENA.
pub fn is_ena(vendor: u16, device: u16) -> bool {
    vendor == VENDOR && DEVICES.contains(&device)
}

/// BAR регистров.
pub const REGS_BAR: u8 = 0;
/// Наименьший BAR регистров: все регистры управления лежат ниже. Сам BAR
/// бывает разным (16 КиБ на t3, 8 КиБ на m7i-flex); звонки очередей — по
/// смещениям, которые сообщает устройство, внутри всего BAR.
pub const REGS_MIN: u64 = 0x100;
/// BAR памяти устройства (очереди LLQ).
pub const MEM_BAR: u8 = 2;

pub const VERSION: usize = 0x00;
pub const CONTROLLER_VERSION: usize = 0x04;
pub const CAPS: usize = 0x08;
pub const AQ_BASE_LO: usize = 0x10;
pub const AQ_BASE_HI: usize = 0x14;
pub const AQ_CAPS: usize = 0x18;
pub const ACQ_BASE_LO: usize = 0x20;
pub const ACQ_BASE_HI: usize = 0x24;
pub const ACQ_CAPS: usize = 0x28;
pub const AQ_DB: usize = 0x2c;
pub const AENQ_CAPS: usize = 0x34;
pub const AENQ_BASE_LO: usize = 0x38;
pub const AENQ_BASE_HI: usize = 0x3c;
pub const AENQ_HEAD_DB: usize = 0x40;
pub const DEV_CTL: usize = 0x54;
pub const DEV_STS: usize = 0x58;
/// Регистры управления — до этого смещения (последний, `RSS_IND_ENTRY_UPDATE`,
/// — 0xe0); звонки очередей — дальше.
pub const END: usize = 0x100;

/// Значение `*_CAPS` очереди: глубина и размер записи в байтах.
pub fn queue_caps(depth: u16, entry_size: u16) -> u32 {
    u32::from(depth) | u32::from(entry_size) << 16
}

/// Регистр `CAPS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Очереди только в физически непрерывной памяти.
    pub contiguous_queue_required: bool,
    /// Предел ожидания сброса, мкс; `None` — устройство его не сообщило.
    pub reset_timeout_us: Option<u64>,
    /// Ширина адреса DMA, бит.
    pub dma_width: u8,
    /// Предел ожидания ответа админ-команды, мкс; `None` — по умолчанию.
    pub admin_timeout_us: Option<u64>,
}

/// Предел ожидания админ-команды, если `CAPS` его не задаёт (как у Linux).
pub const DEFAULT_ADMIN_TIMEOUT_US: u64 = 3_000_000;

impl Caps {
    pub fn parse(v: u32) -> Self {
        // Таймауты — в единицах 100 мс.
        let units = |x: u32| (x != 0).then_some(u64::from(x) * 100_000);
        Self {
            contiguous_queue_required: v & 1 != 0,
            reset_timeout_us: units((v >> 1) & 0x1f),
            dma_width: (v >> 8) as u8,
            admin_timeout_us: units((v >> 16) & 0xf),
        }
    }
}

/// Регистр `DEV_STS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u32);

impl Status {
    pub fn ready(self) -> bool {
        self.0 & 1 != 0
    }

    pub fn reset_in_progress(self) -> bool {
        self.0 & 1 << 3 != 0
    }

    pub fn fatal(self) -> bool {
        self.0 & 1 << 5 != 0
    }
}

/// Причина сброса в `DEV_CTL` (4 бита; устройство показывает её AWS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ResetReason {
    Normal = 0,
    KeepAliveTimeout = 1,
    AdminTimeout = 2,
    MissingTxCompletion = 3,
    InvalidRxReqId = 4,
    InvalidTxReqId = 5,
    TooManyRxDescs = 6,
    InitError = 7,
    DriverInvalidState = 8,
    Generic = 13,
}

/// Значение `DEV_CTL`, запускающее сброс.
pub fn reset(reason: ResetReason) -> u32 {
    1 | (reason as u32) << 28
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_fields() {
        // Сброс 5 × 100 мс, DMA 48 бит, админ 2 × 100 мс, непрерывные очереди.
        let caps = Caps::parse(1 | 5 << 1 | 48 << 8 | 2 << 16);
        assert_eq!(
            caps,
            Caps {
                contiguous_queue_required: true,
                reset_timeout_us: Some(500_000),
                dma_width: 48,
                admin_timeout_us: Some(200_000),
            }
        );
        let caps = Caps::parse(48 << 8);
        assert_eq!(caps.reset_timeout_us, None);
        assert_eq!(caps.admin_timeout_us, None);
    }

    #[test]
    fn reset_value() {
        assert_eq!(reset(ResetReason::Normal), 1);
        assert_eq!(reset(ResetReason::KeepAliveTimeout), 0x1000_0001);
        assert_eq!(reset(ResetReason::Generic), 0xd000_0001);
    }

    #[test]
    fn pci_ids() {
        assert!(is_ena(0x1d0f, 0xec20));
        assert!(!is_ena(0x1af4, 0x1000));
        assert!(!is_ena(0x1d0f, 0x1234));
    }
}
