//! Очередь админ-команд (AQ и ACQ) и асинхронных событий (AENQ).
//!
//! Запись AQ, ACQ и AENQ — 64 байта. Команда идёт одна: следующая — после
//! ответа на предыдущую (как в iPXE и `nvme.rs`). Ответ проверяется по
//! номеру команды; чужой номер — [`Fault::AdminId`].

use crate::{Cursor, Dma, Fault, le16, le32, put_addr, put16, put32};

/// Размер записи AQ, ACQ и AENQ.
pub const ENTRY: usize = 64;

pub const CREATE_SQ: u8 = 1;
pub const DESTROY_SQ: u8 = 2;
pub const CREATE_CQ: u8 = 3;
pub const DESTROY_CQ: u8 = 4;
pub const GET_FEATURE: u8 = 8;
pub const SET_FEATURE: u8 = 9;
pub const GET_STATS: u8 = 11;

/// Виды `GET_STATS`: ответ — в самой записи ACQ.
pub mod stats {
    /// Байты, пакеты и отбросы устройства ([`super::BasicStats`]).
    pub const BASIC: u8 = 0;
    /// Превышения пределов сети машины ([`super::EniStats`]).
    pub const ENI: u8 = 2;
    /// Область: весь трафик устройства (не одна очередь).
    pub const SCOPE_ETH_TRAFFIC: u8 = 1;
    /// Номер устройства «это устройство».
    pub const DEVICE_SELF: u16 = 0xFFFF;
}

/// Возможности устройства ([`DeviceAttributes::capabilities`]).
pub mod caps {
    /// Счётчики превышения пределов сети машины (`GET_STATS` вида ENI).
    pub const ENI_STATS: u32 = 1 << 0;
}

/// Функции для `GET_FEATURE` и `SET_FEATURE`; номер — и бит в
/// [`DeviceAttributes::supported_features`].
pub mod feature {
    pub const DEVICE_ATTRIBUTES: u8 = 1;
    pub const LLQ: u8 = 4;
    pub const STATELESS_OFFLOAD: u8 = 11;
    pub const MTU: u8 = 14;
    pub const AENQ_CONFIG: u8 = 26;
    pub const HOST_ATTRIBUTES: u8 = 28;
}

/// Статусы ответа.
pub mod status {
    pub const SUCCESS: u8 = 0;
    pub const UNSUPPORTED_OPCODE: u8 = 3;
    pub const ILLEGAL_PARAMETER: u8 = 5;
}

/// Направление очереди ввода-вывода.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Tx = 1,
    Rx = 2,
}

/// Где лежит очередь отправки: в памяти хоста или в памяти устройства (LLQ).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Host = 1,
    Device = 3,
}

/// Группы событий AENQ (биты для [`Command::set_aenq`]).
pub mod group {
    pub const LINK_CHANGE: u32 = 1 << 0;
    pub const FATAL_ERROR: u32 = 1 << 1;
    pub const WARNING: u32 = 1 << 2;
    pub const NOTIFICATION: u32 = 1 << 3;
    pub const KEEP_ALIVE: u32 = 1 << 4;
}

/// Команда AQ. Номер и фазу ставит [`Admin::submit`].
#[derive(Clone)]
pub struct Command(pub [u8; ENTRY]);

impl Command {
    fn new(opcode: u8) -> Self {
        let mut b = [0u8; ENTRY];
        b[2] = opcode;
        Self(b)
    }

    pub fn opcode(&self) -> u8 {
        self.0[2]
    }

    fn feature(opcode: u8, id: u8) -> Self {
        let mut c = Self::new(opcode);
        // Буфер управления (байты 4..16) пуст: данные функции — в самой записи.
        c.0[17] = id;
        c
    }

    pub fn get_feature(id: u8) -> Self {
        Self::feature(GET_FEATURE, id)
    }

    /// Счётчики устройства вида `kind` ([`stats`]) за весь его трафик.
    pub fn get_stats(kind: u8) -> Self {
        let mut c = Self::new(GET_STATS);
        // Буфер управления (байты 4..16) пуст: ответ — в записи ACQ.
        c.0[16] = kind;
        c.0[17] = stats::SCOPE_ETH_TRAFFIC;
        put16(&mut c.0, 20, 0);
        put16(&mut c.0, 22, stats::DEVICE_SELF);
        c
    }

    /// Включённые группы событий AENQ.
    pub fn set_aenq(groups: u32) -> Self {
        let mut c = Self::feature(SET_FEATURE, feature::AENQ_CONFIG);
        put32(&mut c.0, 24, groups);
        c
    }

    pub fn set_mtu(mtu: u32) -> Self {
        let mut c = Self::feature(SET_FEATURE, feature::MTU);
        put32(&mut c.0, 20, mtu);
        c
    }

    /// Адрес страницы сведений о хосте ([`host_info`]).
    pub fn set_host_attributes(info: u64) -> Self {
        let mut c = Self::feature(SET_FEATURE, feature::HOST_ATTRIBUTES);
        put_addr(&mut c.0, 20, info);
        c
    }

    /// Включает LLQ с раскладкой `llq` (по одному биту в каждом поле).
    pub fn set_llq(llq: &LlqChoice) -> Self {
        let mut c = Self::feature(SET_FEATURE, feature::LLQ);
        put16(&mut c.0, 20 + 10, llq.header_location);
        put16(&mut c.0, 20 + 14, llq.entry_size);
        put16(&mut c.0, 20 + 18, llq.descs_before_header);
        put16(&mut c.0, 20 + 22, llq.stride);
        put16(&mut c.0, 20 + 28, llq.accel);
        c
    }

    /// Очередь завершений без прерываний: записи по `entry_words` слов 32 бита.
    pub fn create_cq(depth: u16, entry_words: u8, addr: u64) -> Self {
        let mut c = Self::new(CREATE_CQ);
        // Бит 5 байта 4 (режим прерываний) снят; вектор MSI-X «нет» — часть
        // прошивок требует заполненное поле и без прерываний (iPXE).
        c.0[5] = entry_words & 0x1f;
        put16(&mut c.0, 6, depth);
        put32(&mut c.0, 8, u32::MAX);
        put_addr(&mut c.0, 12, addr);
        c
    }

    /// Очередь отправки или приёма. `addr` — кольцо в памяти хоста; для
    /// [`Placement::Device`] не используется. Завершение — на каждый
    /// дескриптор с запросом завершения; память непрерывна.
    pub fn create_sq(
        direction: Direction,
        placement: Placement,
        cq: u16,
        depth: u16,
        addr: u64,
    ) -> Self {
        let mut c = Self::new(CREATE_SQ);
        c.0[4] = (direction as u8) << 5;
        c.0[6] = placement as u8;
        c.0[7] = 1;
        put16(&mut c.0, 8, cq);
        put16(&mut c.0, 10, depth);
        if placement == Placement::Host {
            put_addr(&mut c.0, 12, addr);
        }
        c
    }

    pub fn destroy_sq(direction: Direction, sq: u16) -> Self {
        let mut c = Self::new(DESTROY_SQ);
        put16(&mut c.0, 4, sq);
        c.0[6] = (direction as u8) << 5;
        c
    }

    pub fn destroy_cq(cq: u16) -> Self {
        let mut c = Self::new(DESTROY_CQ);
        put16(&mut c.0, 4, cq);
        c
    }
}

/// Ответ ACQ.
#[derive(Clone)]
pub struct Response(pub [u8; ENTRY]);

impl Response {
    pub fn command_id(&self) -> u16 {
        le16(&self.0, 0) & 0xfff
    }

    pub fn status(&self) -> u8 {
        self.0[2]
    }

    pub fn extended_status(&self) -> u16 {
        le16(&self.0, 4)
    }

    pub fn ok(&self) -> bool {
        self.status() == status::SUCCESS
    }

    /// Данные ответа (после общего заголовка в 8 байт).
    fn data(&self) -> &[u8] {
        &self.0[8..]
    }

    pub fn device_attributes(&self) -> DeviceAttributes {
        let d = self.data();
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&d[24..30]);
        DeviceAttributes {
            implementation: le32(d, 0),
            device_version: le32(d, 4),
            supported_features: le32(d, 8),
            capabilities: le32(d, 12),
            phys_addr_width: le32(d, 16),
            mac,
            max_mtu: le32(d, 32),
        }
    }

    pub fn llq(&self) -> Llq {
        let d = self.data();
        Llq {
            max_queues: le32(d, 0),
            max_depth: le32(d, 4),
            header_location: le16(d, 8),
            entry_size: le16(d, 12),
            descs_before_header: le16(d, 16),
            stride: le16(d, 20),
            accel_supported: le16(d, 28),
            max_tx_burst: le16(d, 30),
        }
    }

    pub fn offload(&self) -> Offload {
        let d = self.data();
        Offload {
            tx: le32(d, 0),
            rx_supported: le32(d, 4),
        }
    }

    pub fn created_cq(&self) -> CreatedCq {
        let d = self.data();
        CreatedCq {
            index: le16(d, 0),
            depth: le16(d, 2),
            head_doorbell: le32(d, 8),
        }
    }

    /// Ответ `GET_STATS` вида [`stats::BASIC`]: 64-битные счётчики двумя
    /// половинами (младшая первой).
    pub fn basic_stats(&self) -> BasicStats {
        let d = self.data();
        let wide = |at: usize| u64::from(le32(d, at)) | u64::from(le32(d, at + 4)) << 32;
        BasicStats {
            tx_bytes: wide(0),
            tx_packets: wide(8),
            rx_bytes: wide(16),
            rx_packets: wide(24),
            rx_drops: wide(32),
            tx_drops: wide(40),
            rx_overruns: wide(48),
        }
    }

    /// Ответ `GET_STATS` вида [`stats::ENI`].
    pub fn eni_stats(&self) -> EniStats {
        let d = self.data();
        let wide = |at: usize| u64::from(le32(d, at)) | u64::from(le32(d, at + 4)) << 32;
        EniStats {
            bw_in_allowance_exceeded: wide(0),
            bw_out_allowance_exceeded: wide(8),
            pps_allowance_exceeded: wide(16),
            conntrack_allowance_exceeded: wide(24),
            linklocal_allowance_exceeded: wide(32),
        }
    }

    pub fn created_sq(&self) -> CreatedSq {
        let d = self.data();
        CreatedSq {
            index: le16(d, 0),
            doorbell: le32(d, 4),
            llq_descriptors: le32(d, 8),
        }
    }
}

/// `GET_FEATURE` атрибутов устройства.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceAttributes {
    pub implementation: u32,
    pub device_version: u32,
    /// Бит на функцию ([`feature`]).
    pub supported_features: u32,
    /// Возможности сверх функций ([`caps`]).
    pub capabilities: u32,
    pub phys_addr_width: u32,
    pub mac: [u8; 6],
    /// Наибольший MTU (без заголовка Ethernet).
    pub max_mtu: u32,
}

impl DeviceAttributes {
    pub fn supports(&self, feature: u8) -> bool {
        feature < 32 && self.supported_features & 1 << feature != 0
    }

    pub fn has(&self, cap: u32) -> bool {
        self.capabilities & cap != 0
    }
}

/// Счётчики устройства (`GET_STATS` вида BASIC) с его запуска.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BasicStats {
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    /// Принятые и отброшенные устройством (нет буфера приёма и др.).
    pub rx_drops: u64,
    pub tx_drops: u64,
    /// Переполнения очереди приёма.
    pub rx_overruns: u64,
}

/// Превышения пределов сети машины (`GET_STATS` вида ENI): сколько пакетов
/// отброшено или задержано сетью EC2 сверх полосы, пакетов в секунду,
/// отслеживаемых соединений и обращений к локальным службам.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EniStats {
    pub bw_in_allowance_exceeded: u64,
    pub bw_out_allowance_exceeded: u64,
    pub pps_allowance_exceeded: u64,
    pub conntrack_allowance_exceeded: u64,
    pub linklocal_allowance_exceeded: u64,
}

/// Возможности LLQ: в каждом поле — маска поддерживаемых значений.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Llq {
    pub max_queues: u32,
    pub max_depth: u32,
    pub header_location: u16,
    pub entry_size: u16,
    pub descs_before_header: u16,
    pub stride: u16,
    pub accel_supported: u16,
    /// Предел пачки между двумя звонками, в байтах записей LLQ.
    pub max_tx_burst: u16,
}

/// Выбранная раскладка LLQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlqChoice {
    pub header_location: u16,
    pub entry_size: u16,
    pub descs_before_header: u16,
    pub stride: u16,
    /// Включённые режимы ускорения (как поддерживаемые).
    pub accel: u16,
    /// Звонить не реже, чем раз в столько записей (0 — без предела):
    /// предел устройства в байтах, делённый на размер записи.
    pub max_tx_burst: u16,
}

/// Режим ускорения LLQ «предел пачки отправки»: после стольких байт записей
/// звонок обязателен.
const ACCEL_LIMIT_TX_BURST: u16 = 1 << 1;
/// Размер записи LLQ раскладки WS-OS (`ENTRY_128`), байт.
const ENTRY_128_BYTES: u16 = 128;

impl Llq {
    /// Раскладка WS-OS: заголовок в записи, запись 128 байт, два дескриптора
    /// перед заголовком (мета-дескриптор и дескриптор данных), затем до 96
    /// байт кадра. `None` — устройство такую не поддерживает.
    pub fn choose(&self) -> Option<LlqChoice> {
        const INLINE_HEADER: u16 = 1;
        const ENTRY_128: u16 = 1;
        const DESCS_2: u16 = 2;
        if self.max_queues == 0
            || self.header_location & INLINE_HEADER == 0
            || self.entry_size & ENTRY_128 == 0
            || self.descs_before_header & DESCS_2 == 0
        {
            return None;
        }
        // Шаг дескрипторов: первый поддерживаемый (при двух дескрипторах на
        // запись оба варианта дают ту же раскладку).
        let stride = self.stride & self.stride.wrapping_neg();
        let burst = self.accel_supported & ACCEL_LIMIT_TX_BURST != 0;
        // Устройство даёт предел в байтах; запись — 128 байт. Меньше одной
        // записи — всё равно одна: звонок после каждого кадра.
        let burst_entries = (self.max_tx_burst / ENTRY_128_BYTES).max(1);
        Some(LlqChoice {
            header_location: INLINE_HEADER,
            entry_size: ENTRY_128,
            descs_before_header: DESCS_2,
            stride,
            accel: self.accel_supported,
            max_tx_burst: if burst { burst_entries } else { 0 },
        })
    }
}

/// `GET_FEATURE` разгрузки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offload {
    pub tx: u32,
    pub rx_supported: u32,
}

impl Offload {
    /// Контрольная сумма заголовка IPv4.
    pub fn tx_l3_csum_ipv4(&self) -> bool {
        self.tx & 1 != 0
    }

    /// Досчёт контрольной суммы TCP/UDP по псевдозаголовку (IPv4).
    pub fn tx_l4_partial_ipv4(&self) -> bool {
        self.tx & 1 << 1 != 0
    }

    /// То же для IPv6.
    pub fn tx_l4_partial_ipv6(&self) -> bool {
        self.tx & 1 << 3 != 0
    }

    /// Проверка контрольной суммы TCP/UDP при приёме (IPv4 или IPv6).
    pub fn rx_l4_csum(&self) -> bool {
        self.rx_supported & (1 << 1 | 1 << 2) != 0
    }

    pub fn tso_ipv4(&self) -> bool {
        self.tx & 1 << 5 != 0
    }

    /// Разрезание TCP по IPv6.
    pub fn tso_ipv6(&self) -> bool {
        self.tx & 1 << 6 != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatedCq {
    pub index: u16,
    /// Фактическая глубина (может отличаться от запрошенной).
    pub depth: u16,
    /// Смещение звонка головы в BAR0 (0 — не нужен).
    pub head_doorbell: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatedSq {
    pub index: u16,
    /// Смещение звонка в BAR0.
    pub doorbell: u32,
    /// Смещение очереди в BAR2 (LLQ).
    pub llq_descriptors: u32,
}

/// Очередь админ-команд и её очередь завершений.
pub struct Admin {
    sq: Cursor,
    cq: Cursor,
    next_id: u16,
    pending: Option<u16>,
}

impl Admin {
    /// AQ и ACQ одной глубины `depth`.
    pub fn new(depth: u16) -> Self {
        Self {
            sq: Cursor::new(depth),
            cq: Cursor::new(depth),
            next_id: 0,
            pending: None,
        }
    }

    /// Пишет команду в AQ. Возвращает значение для звонка `AQ_DB`.
    pub fn submit<M: Dma + ?Sized>(&mut self, aq: &mut M, mut cmd: Command) -> Result<u32, Fault> {
        if self.pending.is_some() {
            return Err(Fault::Busy);
        }
        let id = self.next_id & 0xfff;
        self.next_id = self.next_id.wrapping_add(1);
        put16(&mut cmd.0, 0, id);
        cmd.0[3] = (cmd.0[3] & !1) | self.sq.phase();
        aq.write(self.sq.slot() * ENTRY, &cmd.0);
        self.sq.advance();
        self.pending = Some(id);
        Ok(u32::from(self.sq.count()))
    }

    /// Ответ на команду, если устройство его уже записало.
    pub fn poll<M: Dma + ?Sized>(&mut self, acq: &M) -> Result<Option<Response>, Fault> {
        let at = self.cq.slot() * ENTRY;
        let mut head = [0u8; 4];
        acq.read(at, &mut head);
        if head[3] & 1 != self.cq.phase() {
            return Ok(None);
        }
        acq.acquire();
        let mut r = Response([0u8; ENTRY]);
        acq.read(at, &mut r.0);
        self.cq.advance();
        let got = r.command_id();
        match self.pending.take() {
            Some(expected) if expected == got => Ok(Some(r)),
            Some(expected) => Err(Fault::AdminId { expected, got }),
            None => Err(Fault::AdminId {
                expected: u16::MAX,
                got,
            }),
        }
    }

    /// Сколько команд записано в AQ (счётчик звонка).
    pub fn submitted(&self) -> u16 {
        self.sq.count()
    }

    /// Команда без ответа: устройство будет сброшено, очередь — заново.
    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }
}

/// Событие AENQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    LinkChange {
        up: bool,
    },
    FatalError,
    Warning {
        syndrome: u16,
    },
    Notification {
        syndrome: u16,
    },
    /// Раз в секунду; счётчики отброшенных устройством кадров.
    KeepAlive {
        rx_drops: u64,
        tx_drops: u64,
    },
    Unknown {
        group: u16,
    },
}

/// Очередь асинхронных событий.
pub struct Aenq {
    cq: Cursor,
}

impl Aenq {
    /// Все `depth` записей сразу отданы устройству: счётчик головы равен глубине.
    pub fn new(depth: u16) -> Self {
        Self {
            cq: Cursor::starting_at(depth, depth),
        }
    }

    /// Значение для `AENQ_HEAD_DB` (при включении и после разбора событий).
    pub fn head(&self) -> u32 {
        u32::from(self.cq.count())
    }

    pub fn poll<M: Dma + ?Sized>(&mut self, aenq: &M) -> Option<Event> {
        let at = self.cq.slot() * ENTRY;
        let mut head = [0u8; 8];
        aenq.read(at, &mut head);
        if head[4] & 1 != self.cq.phase() {
            return None;
        }
        aenq.acquire();
        let mut e = [0u8; ENTRY];
        aenq.read(at, &mut e);
        self.cq.advance();
        let group = le16(&e, 0);
        let syndrome = le16(&e, 2);
        let u64_at = |at: usize| u64::from(le32(&e, at)) | u64::from(le32(&e, at + 4)) << 32;
        Some(match group {
            0 => Event::LinkChange {
                up: le32(&e, 16) & 1 != 0,
            },
            1 => Event::FatalError,
            2 => Event::Warning { syndrome },
            3 => Event::Notification { syndrome },
            4 => Event::KeepAlive {
                rx_drops: u64_at(16),
                tx_drops: u64_at(24),
            },
            group => Event::Unknown { group },
        })
    }
}

/// Размер страницы сведений о хосте.
pub const HOST_INFO_LEN: usize = 196;
/// Тип ОС в сведениях о хосте: свободного значения «другая» нет, только
/// известные AWS (Linux 1, Windows 2, DPDK 3, FreeBSD 4, iPXE 5, ESXi 6, macOS 7).
pub type OsType = u32;
/// Версия спецификации ENA, которой следует драйвер: 2.0.
pub const SPEC_VERSION: u16 = 0x0200;

/// Сведения о хосте для [`Command::set_host_attributes`].
pub fn host_info(
    os: OsType,
    dist: &str,
    kernel: &str,
    driver_version: u32,
    bdf: u16,
    cpus: u16,
) -> [u8; HOST_INFO_LEN] {
    let mut b = [0u8; HOST_INFO_LEN];
    put32(&mut b, 0, os);
    // Строки с завершающим нулём.
    let n = dist.len().min(127);
    b[4..4 + n].copy_from_slice(&dist.as_bytes()[..n]);
    let n = kernel.len().min(31);
    b[136..136 + n].copy_from_slice(&kernel.as_bytes()[..n]);
    put32(&mut b, 172, driver_version);
    put16(&mut b, 184, SPEC_VERSION);
    put16(&mut b, 186, bdf);
    put16(&mut b, 188, cpus);
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Устройство отвечает на команду в слоте `slot` ACQ с фазой `phase`.
    fn respond(acq: &mut [u8], slot: usize, id: u16, status: u8, phase: u8, data: &[u8]) {
        let r = &mut acq[slot * ENTRY..(slot + 1) * ENTRY];
        r.fill(0);
        put16(r, 0, id);
        r[2] = status;
        r[3] = phase;
        r[8..8 + data.len()].copy_from_slice(data);
    }

    #[test]
    fn get_stats_command_and_responses() {
        let c = Command::get_stats(stats::ENI);
        assert_eq!(c.opcode(), GET_STATS);
        assert_eq!((c.0[16], c.0[17]), (2, 1));
        assert_eq!((le16(&c.0, 20), le16(&c.0, 22)), (0, 0xFFFF));
        assert!(c.0[4..16].iter().all(|&b| b == 0));

        let mut r = Response([0u8; ENTRY]);
        for (i, v) in [5u64, 1 << 40 | 7, 9, 0, 3].iter().enumerate() {
            r.0[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        let e = r.eni_stats();
        assert_eq!(e.bw_in_allowance_exceeded, 5);
        assert_eq!(e.bw_out_allowance_exceeded, 1 << 40 | 7);
        assert_eq!(e.pps_allowance_exceeded, 9);
        assert_eq!(e.linklocal_allowance_exceeded, 3);

        let mut r = Response([0u8; ENTRY]);
        // Половины: младшая, старшая — по 32 бита.
        let halves: [u32; 14] = [1, 0, 2, 0, 3, 1, 4, 0, 5, 0, 6, 0, 7, 2];
        for (i, h) in halves.iter().enumerate() {
            put32(&mut r.0, 8 + i * 4, *h);
        }
        let b = r.basic_stats();
        assert_eq!((b.tx_bytes, b.tx_packets, b.rx_bytes), (1, 2, 1 << 32 | 3));
        assert_eq!((b.rx_drops, b.tx_drops, b.rx_overruns), (5, 6, 2 << 32 | 7));

        let mut attrs = Response([0u8; ENTRY]);
        put32(&mut attrs.0, 8 + 12, caps::ENI_STATS);
        assert!(attrs.device_attributes().has(caps::ENI_STATS));
    }

    #[test]
    fn queue_and_offload_responses() {
        let mut response = Response([0; ENTRY]);
        for (offset, value) in [(0, 32), (4, 1024)] {
            put32(&mut response.0, 8 + offset, value);
        }
        for (offset, value) in [(8, 1), (12, 2), (16, 4), (20, 8), (28, 16), (30, 64)] {
            put16(&mut response.0, 8 + offset, value);
        }
        let llq = response.llq();
        assert_eq!((llq.max_queues, llq.max_depth), (32, 1024));
        assert_eq!(
            (
                llq.header_location,
                llq.entry_size,
                llq.descs_before_header,
                llq.stride
            ),
            (1, 2, 4, 8)
        );
        assert_eq!((llq.accel_supported, llq.max_tx_burst), (16, 64));
        let offload = response.offload();
        assert_eq!((offload.tx, offload.rx_supported), (32, 1024));

        let mut response = Response([0; ENTRY]);
        put16(&mut response.0, 8, 9);
        put16(&mut response.0, 10, 256);
        put32(&mut response.0, 16, 0x3120);
        let cq = response.created_cq();
        assert_eq!((cq.index, cq.depth, cq.head_doorbell), (9, 256, 0x3120));
    }

    #[test]
    fn admin_round_trip_and_wrap() {
        let mut aq = [0u8; 2 * ENTRY];
        let mut acq = vec![0u8; 2 * ENTRY];
        let mut admin = Admin::new(2);
        for round in 0..5u16 {
            let db = admin
                .submit(
                    &mut aq[..],
                    Command::get_feature(feature::DEVICE_ATTRIBUTES),
                )
                .unwrap();
            assert_eq!(db, u32::from(round + 1));
            let slot = usize::from(round % 2);
            let phase = if (round / 2) % 2 == 0 { 1 } else { 0 };
            let cmd = aq[slot * ENTRY..(slot + 1) * ENTRY].to_vec();
            assert_eq!(cmd[2], GET_FEATURE);
            assert_eq!(cmd[3] & 1, phase, "phase of AQ entry {round}");
            assert_eq!(cmd[17], feature::DEVICE_ATTRIBUTES);
            // Второй команды до ответа нет.
            assert_eq!(
                admin.submit(&mut aq[..], Command::get_feature(1)).err(),
                Some(Fault::Busy)
            );
            assert!(admin.poll(&acq[..]).unwrap().is_none());
            let mut attrs = [0u8; 36];
            attrs[24..30].copy_from_slice(&[2, 0, 0, 0, 0, round as u8]);
            put32(&mut attrs, 32, 9216);
            put32(&mut attrs, 8, 1 << feature::LLQ);
            respond(&mut acq, slot, le16(&cmd, 0), 0, phase, &attrs);
            let r = admin.poll(&acq[..]).unwrap().unwrap();
            assert!(r.ok());
            let a = r.device_attributes();
            assert_eq!(a.mac, [2, 0, 0, 0, 0, round as u8]);
            assert_eq!(a.max_mtu, 9216);
            assert!(a.supports(feature::LLQ));
            assert!(!a.supports(feature::MTU));
        }
    }

    #[test]
    fn admin_rejects_foreign_id() {
        let mut aq = vec![0u8; 4 * ENTRY];
        let mut acq = vec![0u8; 4 * ENTRY];
        let mut admin = Admin::new(4);
        admin.submit(&mut aq[..], Command::set_mtu(1500)).unwrap();
        assert_eq!(le32(&aq, 20), 1500);
        respond(&mut acq, 0, 77, 0, 1, &[]);
        assert_eq!(
            admin.poll(&acq[..]).err(),
            Some(Fault::AdminId {
                expected: 0,
                got: 77
            })
        );
        // Ответ без команды.
        respond(&mut acq, 1, 0, 0, 1, &[]);
        assert!(matches!(admin.poll(&acq[..]), Err(Fault::AdminId { .. })));
    }

    #[test]
    fn create_commands_layout() {
        let c = Command::create_cq(256, 2, 0x1234_5678_9000);
        assert_eq!(c.opcode(), CREATE_CQ);
        assert_eq!(c.0[4] & 1 << 5, 0, "interrupts off");
        assert_eq!(c.0[5], 2);
        assert_eq!(le16(&c.0, 6), 256);
        assert_eq!(le32(&c.0, 8), u32::MAX);
        assert_eq!(le32(&c.0, 12), 0x5678_9000);
        assert_eq!(le16(&c.0, 16), 0x1234);

        let s = Command::create_sq(Direction::Tx, Placement::Device, 3, 512, 0xdead_0000);
        assert_eq!(s.0[4], 0x20);
        assert_eq!(s.0[6], 3);
        assert_eq!(s.0[7], 1);
        assert_eq!(le16(&s.0, 8), 3);
        assert_eq!(le16(&s.0, 10), 512);
        assert_eq!(le32(&s.0, 12), 0, "LLQ queue has no host address");
        let s = Command::create_sq(Direction::Rx, Placement::Host, 1, 256, 0xbeef_0000);
        assert_eq!(s.0[4], 0x40);
        assert_eq!(s.0[6], 1);
        assert_eq!(le32(&s.0, 12), 0xbeef_0000);
    }

    #[test]
    fn llq_choice() {
        let caps = Llq {
            max_queues: 8,
            max_depth: 1024,
            header_location: 1 | 2,
            entry_size: 1 | 2 | 4,
            descs_before_header: 1 | 2 | 4,
            stride: 1 | 2,
            accel_supported: 1 | 2,
            max_tx_burst: 2048,
        };
        let c = caps.choose().unwrap();
        assert_eq!(
            (
                c.header_location,
                c.entry_size,
                c.descs_before_header,
                c.stride
            ),
            (1, 1, 2, 1)
        );
        // Предел в байтах: 2048 / 128 = 16 записей; меньше записи — одна.
        assert_eq!(c.max_tx_burst, 16);
        assert_eq!(
            Llq {
                max_tx_burst: 64,
                ..caps
            }
            .choose()
            .unwrap()
            .max_tx_burst,
            1
        );
        let cmd = Command::set_llq(&c);
        assert_eq!(le16(&cmd.0, 30), 1);
        assert_eq!(le16(&cmd.0, 38), 2);
        assert_eq!(le16(&cmd.0, 48), 3);
        assert_eq!(
            Llq {
                max_queues: 0,
                ..caps
            }
            .choose(),
            None
        );
        assert_eq!(
            Llq {
                entry_size: 4,
                ..caps
            }
            .choose(),
            None
        );
        assert_eq!(
            Llq {
                accel_supported: 1,
                ..caps
            }
            .choose()
            .unwrap()
            .max_tx_burst,
            0
        );
    }

    #[test]
    fn aenq_events() {
        let mut mem = vec![0u8; 2 * ENTRY];
        let mut q = Aenq::new(2);
        assert_eq!(q.head(), 2);
        assert_eq!(q.poll(&mem[..]), None);
        let put = |mem: &mut [u8], slot: usize, group: u16, phase: u8, data: &[u8]| {
            let e = &mut mem[slot * ENTRY..(slot + 1) * ENTRY];
            put16(e, 0, group);
            e[4] = phase;
            e[16..16 + data.len()].copy_from_slice(data);
        };
        let mut ka = [0u8; 16];
        put32(&mut ka, 0, 5);
        put32(&mut ka, 12, 1);
        put(&mut mem, 0, 4, 1, &ka);
        put(&mut mem, 1, 0, 1, &[1]);
        assert_eq!(
            q.poll(&mem[..]),
            Some(Event::KeepAlive {
                rx_drops: 5,
                tx_drops: 1 << 32
            })
        );
        assert_eq!(q.poll(&mem[..]), Some(Event::LinkChange { up: true }));
        // Записи прошлого прохода (фаза 1) теперь не новые.
        assert_eq!(q.poll(&mem[..]), None);
        assert_eq!(q.head(), 4);
        put(&mut mem, 0, 9, 0, &[]);
        assert_eq!(q.poll(&mem[..]), Some(Event::Unknown { group: 9 }));
    }

    #[test]
    fn host_info_layout() {
        let b = host_info(1, "WSOS", "0.1.0", 2, 0x0018, 4);
        assert_eq!(le32(&b, 0), 1);
        assert_eq!(&b[4..8], b"WSOS");
        assert_eq!(b[8], 0);
        assert_eq!(&b[136..141], b"0.1.0");
        assert_eq!(le32(&b, 172), 2);
        assert_eq!(le16(&b, 184), SPEC_VERSION);
        assert_eq!(le16(&b, 186), 0x18);
        assert_eq!(le16(&b, 188), 4);
    }
}
