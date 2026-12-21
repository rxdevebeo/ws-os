//! Очереди ввода-вывода: отправка (в памяти хоста или LLQ) и приём.
//!
//! Номер запроса (`req_id`) — индекс буфера драйвера; очередь помнит, какие
//! номера сейчас у устройства, и не принимает от него завершение с чужим
//! номером ([`Fault::TxReqId`], [`Fault::RxReqId`]).

use crate::admin::LlqChoice;
use crate::{Cursor, Dma, Fault, le16, le32, put16, put32};
use alloc::vec;
use alloc::vec::Vec;

/// Дескриптор отправки и мета-дескриптор.
pub const TX_DESC: usize = 16;
/// Завершение отправки.
pub const TX_CDESC: usize = 8;
/// Дескриптор приёма.
pub const RX_DESC: usize = 16;
/// Завершение приёма.
pub const RX_CDESC: usize = 16;
/// Запись LLQ: мета-дескриптор, дескриптор данных, начало кадра.
pub const LLQ_ENTRY: usize = 128;
/// Сколько байт кадра помещается в запись LLQ.
pub const LLQ_HEADER: usize = LLQ_ENTRY - 2 * TX_DESC;

const PHASE_SHIFT: u32 = 24;
const FIRST: u32 = 1 << 26;
const LAST: u32 = 1 << 27;
const COMP_REQ: u32 = 1 << 28;
const META_DESC: u32 = 1 << 23;

const L3_IPV4: u32 = 8;
const L3_IPV6: u32 = 11;
const L4_TCP: u32 = 12;

/// Разгрузка кадра TCP: в поле контрольной суммы TCP уже сумма
/// псевдозаголовка, устройство досчитывает; с `mss` — режет на сегменты.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offload {
    /// Смещение заголовка IP (14 — Ethernet без VLAN).
    pub l3_offset: u8,
    /// Длина заголовка IP.
    pub l3_len: u8,
    /// Длина заголовка TCP в словах по 4 байта.
    pub l4_len_words: u8,
    pub mss: Option<u16>,
    /// Кадр IPv6, а не IPv4.
    pub v6: bool,
}

impl Offload {
    /// Длина заголовков Ethernet, IP и TCP.
    pub fn headers(&self) -> usize {
        usize::from(self.l3_offset) + usize::from(self.l3_len) + usize::from(self.l4_len_words) * 4
    }
}

/// Кадр на отправку.
#[derive(Clone, Copy)]
pub struct TxFrame<'a> {
    /// Индекс буфера драйвера.
    pub req_id: u16,
    /// Адрес DMA начала кадра.
    pub addr: u64,
    /// Кадр (для LLQ: начало копируется в запись).
    pub frame: &'a [u8],
    pub offload: Option<Offload>,
}

/// Мета-дескриптор: смещения заголовков и MSS (как у Linux — каждый раз,
/// с сохранением в устройстве).
fn meta_desc(phase: u8, offload: Option<Offload>) -> [u8; TX_DESC] {
    let o = offload.unwrap_or(Offload {
        l3_offset: 0,
        l3_len: 0,
        l4_len_words: 0,
        mss: None,
        v6: false,
    });
    let mss = u32::from(o.mss.unwrap_or(0));
    const EXT_VALID: u32 = 1 << 14;
    const ETH_META_TYPE: u32 = 1 << 20;
    const META_STORE: u32 = 1 << 21;
    let len_ctrl = META_DESC
        | EXT_VALID
        | ETH_META_TYPE
        | META_STORE
        | FIRST
        | u32::from(phase) << PHASE_SHIFT
        | (mss >> 10 & 0xf) << 16;
    let word2 = u32::from(o.l3_len)
        | u32::from(o.l3_offset) << 8
        | u32::from(o.l4_len_words & 0x3f) << 16
        | (mss & 0x3ff) << 22;
    let mut d = [0u8; TX_DESC];
    put32(&mut d, 0, len_ctrl);
    put32(&mut d, 8, word2);
    d
}

/// Дескриптор данных (последний в кадре, с запросом завершения).
fn data_desc(
    phase: u8,
    req_id: u16,
    len: u16,
    addr: u64,
    header_len: u8,
    offload: Option<Offload>,
) -> [u8; TX_DESC] {
    let req = u32::from(req_id);
    let len_ctrl = u32::from(len)
        | (req >> 10 & 0x3f) << 16
        | u32::from(phase) << PHASE_SHIFT
        | LAST
        | COMP_REQ;
    let mut meta_ctrl = (req & 0x3ff) << 22;
    if let Some(o) = offload {
        const TSO_EN: u32 = 1 << 7;
        const L4_CSUM_EN: u32 = 1 << 14;
        const L3_CSUM_EN: u32 = 1 << 13;
        const L4_CSUM_PARTIAL: u32 = 1 << 17;
        let l3 = if o.v6 { L3_IPV6 } else { L3_IPV4 };
        meta_ctrl |= l3 | L4_TCP << 8 | L4_CSUM_EN;
        if o.mss.is_some() {
            // При разрезании длина IP у каждого сегмента своя: устройство
            // пересчитывает и контрольную сумму IP, и псевдозаголовок TCP.
            // Частичная сумма из кадра тут не годится: в неё вошла бы длина
            // всего кадра, а устройство ждёт сумму без длины
            // (`ena_eth_io_defs.h`; Linux при TSO бит тоже не ставит).
            // У IPv6 контрольной суммы заголовка нет (`ena_tx_csum` в Linux).
            meta_ctrl |= TSO_EN;
            if !o.v6 {
                meta_ctrl |= L3_CSUM_EN;
            }
        } else {
            meta_ctrl |= L4_CSUM_PARTIAL;
        }
    }
    let mut d = [0u8; TX_DESC];
    put32(&mut d, 0, len_ctrl);
    put32(&mut d, 4, meta_ctrl);
    put32(&mut d, 8, addr as u32);
    put32(
        &mut d,
        12,
        (addr >> 32) as u32 & 0xffff | u32::from(header_len) << 24,
    );
    d
}

/// Очередь отправки и её очередь завершений.
pub struct TxQueue {
    /// Дескрипторы (память хоста) или записи (LLQ).
    sq: Cursor,
    cq: Cursor,
    llq: bool,
    /// Звонить не реже, чем через столько записей LLQ (0 — без предела).
    burst: u16,
    since_doorbell: u16,
    /// Слотов SQ у кадра с этим `req_id`; 0 — номер свободен.
    inflight: Vec<u8>,
    used_slots: u16,
    used_frames: u16,
}

impl TxQueue {
    /// `ids` — номеров запросов (буферов драйвера); `cq_depth` — фактическая
    /// глубина из ответа `CREATE_CQ`; `llq` — раскладка LLQ или очередь в
    /// памяти хоста.
    pub fn new(ids: u16, sq_depth: u16, cq_depth: u16, llq: Option<&LlqChoice>) -> Self {
        Self {
            sq: Cursor::new(sq_depth),
            cq: Cursor::new(cq_depth),
            llq: llq.is_some(),
            burst: llq.map_or(0, |l| l.max_tx_burst),
            since_doorbell: 0,
            inflight: vec![0; usize::from(ids)],
            used_slots: 0,
            used_frames: 0,
        }
    }

    /// Слотов SQ на кадр: запись LLQ или мета-дескриптор и дескриптор данных.
    fn slots(&self) -> u16 {
        if self.llq { 1 } else { 2 }
    }

    /// Есть место ещё на один кадр (и в SQ, и под его завершение в CQ).
    pub fn space(&self) -> bool {
        self.used_slots + self.slots() <= self.sq.depth() && self.used_frames < self.cq.depth()
    }

    /// Пачка достигла предела устройства: позвонить до следующего кадра.
    pub fn must_ring(&self) -> bool {
        self.burst != 0 && self.since_doorbell >= self.burst
    }

    /// Ставит кадр. `false` — нет места, номер занят или вне диапазона, кадр
    /// длиннее 64 КиБ, заголовки кадра на разрезание не помещаются в запись
    /// LLQ или длиннее кадра: кадр не поставлен.
    pub fn post<M: Dma + ?Sized>(&mut self, sq: &mut M, f: TxFrame) -> bool {
        let id = usize::from(f.req_id);
        if !self.space()
            || self.must_ring()
            || id >= self.inflight.len()
            || self.inflight[id] != 0
            || f.frame.len() > usize::from(u16::MAX)
        {
            return false;
        }
        let headers = f.offload.filter(|o| o.mss.is_some()).map(|o| o.headers());
        if headers.is_some_and(|h| h > f.frame.len() || (self.llq && h > LLQ_HEADER)) {
            return false;
        }
        if self.llq {
            // В записи — начало кадра; при разрезании ровно заголовки:
            // устройство повторяет их в каждом сегменте.
            let inline = headers.unwrap_or(f.frame.len().min(LLQ_HEADER));
            let rest = (f.frame.len() - inline) as u16;
            let phase = self.sq.phase();
            let mut entry = [0u8; LLQ_ENTRY];
            entry[..TX_DESC].copy_from_slice(&meta_desc(phase, f.offload));
            entry[TX_DESC..2 * TX_DESC].copy_from_slice(&data_desc(
                phase,
                f.req_id,
                rest,
                f.addr + inline as u64,
                inline as u8,
                f.offload,
            ));
            entry[2 * TX_DESC..2 * TX_DESC + inline].copy_from_slice(&f.frame[..inline]);
            sq.write(self.sq.slot() * LLQ_ENTRY, &entry);
            self.sq.advance();
        } else {
            sq.write(
                self.sq.slot() * TX_DESC,
                &meta_desc(self.sq.phase(), f.offload),
            );
            self.sq.advance();
            let d = data_desc(
                self.sq.phase(),
                f.req_id,
                f.frame.len() as u16,
                f.addr,
                0,
                f.offload,
            );
            sq.write(self.sq.slot() * TX_DESC, &d);
            self.sq.advance();
        }
        self.inflight[id] = self.slots() as u8;
        self.used_slots += self.slots();
        self.used_frames += 1;
        self.since_doorbell += 1;
        true
    }

    /// Значение звонка SQ, если с прошлого звонка кадры ставились.
    pub fn doorbell(&mut self) -> Option<u32> {
        if self.since_doorbell == 0 {
            return None;
        }
        self.since_doorbell = 0;
        Some(u32::from(self.sq.count()))
    }

    /// Счётчик головы CQ (для звонка головы, если устройство его дало).
    pub fn cq_head(&self) -> u32 {
        u32::from(self.cq.count())
    }

    /// Кадров у устройства.
    pub fn in_flight(&self) -> u16 {
        self.used_frames
    }

    /// Устройство записало завершение (без разбора).
    pub fn ready<M: Dma + ?Sized>(&self, cq: &M) -> bool {
        let mut c = [0u8; TX_CDESC];
        cq.read(self.cq.slot() * TX_CDESC, &mut c);
        c[3] & 1 == self.cq.phase()
    }

    /// Номер завершённого кадра, если устройство записало завершение.
    pub fn poll<M: Dma + ?Sized>(&mut self, cq: &M) -> Result<Option<u16>, Fault> {
        let at = self.cq.slot() * TX_CDESC;
        let mut c = [0u8; TX_CDESC];
        cq.read(at, &mut c);
        if c[3] & 1 != self.cq.phase() {
            return Ok(None);
        }
        cq.acquire();
        cq.read(at, &mut c);
        let req_id = le16(&c, 0);
        let id = usize::from(req_id);
        if id >= self.inflight.len() || self.inflight[id] == 0 {
            return Err(Fault::TxReqId(req_id));
        }
        self.cq.advance();
        self.used_slots -= u16::from(self.inflight[id]);
        self.used_frames -= 1;
        self.inflight[id] = 0;
        Ok(Some(req_id))
    }
}

/// Принятый кадр.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxFrame {
    pub req_id: u16,
    pub len: u16,
    /// Устройство проверило контрольную сумму TCP, и она верна. `false` —
    /// не TCP, фрагмент, не проверяло или нашло ошибку: решает стек.
    pub tcp_csum_ok: bool,
}

/// Вывод устройства о контрольной сумме TCP в слове состояния завершения.
fn tcp_csum_ok(status: u32) -> bool {
    const L3_CSUM_ERR: u32 = 1 << 13;
    const L4_CSUM_ERR: u32 = 1 << 14;
    const IPV4_FRAG: u32 = 1 << 15;
    const L4_CSUM_CHECKED: u32 = 1 << 16;
    let l3 = status & 0x1f;
    (l3 == L3_IPV4 || l3 == L3_IPV6)
        && status >> 8 & 0x1f == L4_TCP
        && status & (L3_CSUM_ERR | L4_CSUM_ERR | IPV4_FRAG | L4_CSUM_CHECKED) == L4_CSUM_CHECKED
}

/// Очередь приёма и её очередь завершений.
pub struct RxQueue {
    sq: Cursor,
    cq: Cursor,
    since_doorbell: u16,
    /// Размер буфера с этим `req_id`; 0 — номер свободен.
    inflight: Vec<u16>,
    posted: u16,
}

impl RxQueue {
    pub fn new(ids: u16, sq_depth: u16, cq_depth: u16) -> Self {
        Self {
            sq: Cursor::new(sq_depth),
            cq: Cursor::new(cq_depth),
            since_doorbell: 0,
            inflight: vec![0; usize::from(ids)],
            posted: 0,
        }
    }

    pub fn space(&self) -> bool {
        self.posted < self.sq.depth() && self.posted < self.cq.depth()
    }

    /// Выкладывает буфер `req_id` по адресу `addr` размером `capacity`.
    /// `false` — нет места, номер занят или вне диапазона.
    pub fn post<M: Dma + ?Sized>(
        &mut self,
        sq: &mut M,
        req_id: u16,
        addr: u64,
        capacity: u16,
    ) -> bool {
        let id = usize::from(req_id);
        if !self.space() || id >= self.inflight.len() || self.inflight[id] != 0 || capacity == 0 {
            return false;
        }
        let mut d = [0u8; RX_DESC];
        put16(&mut d, 0, capacity);
        d[3] = self.sq.phase() | 1 << 2 | 1 << 3 | 1 << 4; // фаза, первый, последний, завершение
        put16(&mut d, 4, req_id);
        put32(&mut d, 8, addr as u32);
        put16(&mut d, 12, (addr >> 32) as u16);
        sq.write(self.sq.slot() * RX_DESC, &d);
        self.sq.advance();
        self.inflight[id] = capacity;
        self.posted += 1;
        self.since_doorbell += 1;
        true
    }

    pub fn doorbell(&mut self) -> Option<u32> {
        if self.since_doorbell == 0 {
            return None;
        }
        self.since_doorbell = 0;
        Some(u32::from(self.sq.count()))
    }

    pub fn cq_head(&self) -> u32 {
        u32::from(self.cq.count())
    }

    /// Устройство записало завершение (без разбора).
    pub fn ready<M: Dma + ?Sized>(&self, cq: &M) -> bool {
        let mut s = [0u8; 4];
        cq.read(self.cq.slot() * RX_CDESC, &mut s);
        (le32(&s, 0) >> PHASE_SHIFT) as u8 & 1 == self.cq.phase()
    }

    /// Принятый кадр, если устройство записало завершение.
    pub fn poll<M: Dma + ?Sized>(&mut self, cq: &M) -> Result<Option<RxFrame>, Fault> {
        if !self.ready(cq) {
            return Ok(None);
        }
        cq.acquire();
        let mut c = [0u8; RX_CDESC];
        cq.read(self.cq.slot() * RX_CDESC, &mut c);
        let status = le32(&c, 0);
        let len = le16(&c, 4);
        let req_id = le16(&c, 6);
        let id = usize::from(req_id);
        if id >= self.inflight.len() || self.inflight[id] == 0 {
            return Err(Fault::RxReqId(req_id));
        }
        if status & FIRST == 0 || status & LAST == 0 {
            return Err(Fault::RxSplit);
        }
        let capacity = self.inflight[id];
        if len > capacity {
            return Err(Fault::RxLength { len, capacity });
        }
        self.cq.advance();
        self.inflight[id] = 0;
        self.posted -= 1;
        Ok(Some(RxFrame {
            req_id,
            len,
            tcp_csum_ok: tcp_csum_ok(status),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHASE: u32 = 1 << PHASE_SHIFT;

    #[test]
    fn data_desc_fields() {
        let o = Offload {
            l3_offset: 14,
            l3_len: 20,
            l4_len_words: 8,
            mss: Some(1448),
            v6: false,
        };
        let d = data_desc(1, 0x0abc, 1500, 0x0000_1234_5678_9abc, 96, Some(o));
        let len_ctrl = le32(&d, 0);
        assert_eq!(len_ctrl & 0xffff, 1500);
        assert_eq!(len_ctrl >> 16 & 0x3f, 0x0abc >> 10);
        assert_ne!(len_ctrl & PHASE, 0);
        assert_eq!(len_ctrl & FIRST, 0);
        assert_ne!(len_ctrl & LAST, 0);
        assert_ne!(len_ctrl & COMP_REQ, 0);
        let meta_ctrl = le32(&d, 4);
        assert_eq!(meta_ctrl >> 22, 0x0abc & 0x3ff);
        assert_eq!(meta_ctrl & 0xf, L3_IPV4);
        assert_eq!(meta_ctrl >> 8 & 0x1f, L4_TCP);
        assert_ne!(meta_ctrl & 1 << 7, 0, "TSO");
        assert_ne!(meta_ctrl & 1 << 14, 0, "TCP checksum");
        assert_eq!(meta_ctrl & 1 << 17, 0, "full pseudo-header per segment");
        assert_eq!(le32(&d, 8), 0x5678_9abc);
        assert_eq!(le32(&d, 12) & 0xffff, 0x1234);
        assert_eq!(d[15], 96);

        let m = meta_desc(0, Some(o));
        let len_ctrl = le32(&m, 0);
        assert_ne!(len_ctrl & META_DESC, 0);
        assert_ne!(len_ctrl & FIRST, 0);
        assert_eq!(len_ctrl & PHASE, 0);
        assert_eq!(len_ctrl >> 16 & 0xf, 1448 >> 10);
        let word2 = le32(&m, 8);
        assert_eq!(word2 & 0xff, 20);
        assert_eq!(word2 >> 8 & 0xff, 14);
        assert_eq!(word2 >> 16 & 0x3f, 8);
        assert_eq!(word2 >> 22, 1448 & 0x3ff);
    }

    #[test]
    fn llq_entry_inlines_header() {
        let llq = LlqChoice {
            header_location: 1,
            entry_size: 1,
            descs_before_header: 2,
            stride: 1,
            accel: 0,
            max_tx_burst: 0,
        };
        let mut q = TxQueue::new(4, 4, 4, Some(&llq));
        let mut bar = vec![0u8; 4 * LLQ_ENTRY];
        let frame: Vec<u8> = (0..200u8).collect();
        assert!(q.post(
            &mut bar[..],
            TxFrame {
                req_id: 2,
                addr: 0x1000,
                frame: &frame,
                offload: None
            }
        ));
        let data = &bar[TX_DESC..2 * TX_DESC];
        assert_eq!(le32(data, 0) & 0xffff, 200 - LLQ_HEADER as u32);
        assert_eq!(le32(data, 8), 0x1000 + LLQ_HEADER as u32);
        assert_eq!(data[15] as usize, LLQ_HEADER);
        assert_eq!(&bar[2 * TX_DESC..LLQ_ENTRY], &frame[..LLQ_HEADER]);
        // Короткий кадр целиком в записи: данных по DMA нет.
        assert!(q.post(
            &mut bar[..],
            TxFrame {
                req_id: 3,
                addr: 0x2000,
                frame: &frame[..60],
                offload: None
            }
        ));
        let data = &bar[LLQ_ENTRY + TX_DESC..LLQ_ENTRY + 2 * TX_DESC];
        assert_eq!(le32(data, 0) & 0xffff, 0);
        assert_eq!(data[15], 60);
        assert_eq!(q.doorbell(), Some(2));
        assert_eq!(q.doorbell(), None);
        // Занятый номер не ставится.
        assert!(!q.post(
            &mut bar[..],
            TxFrame {
                req_id: 3,
                addr: 0,
                frame: &frame,
                offload: None
            }
        ));
        assert!(!q.post(
            &mut bar[..],
            TxFrame {
                req_id: 9,
                addr: 0,
                frame: &frame,
                offload: None
            }
        ));
    }

    #[test]
    fn llq_tso_inlines_exactly_headers() {
        let llq = LlqChoice {
            header_location: 1,
            entry_size: 1,
            descs_before_header: 2,
            stride: 1,
            accel: 0,
            max_tx_burst: 0,
        };
        let mut q = TxQueue::new(4, 4, 4, Some(&llq));
        let mut bar = vec![0u8; 4 * LLQ_ENTRY];
        let frame: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
        let o = Offload {
            l3_offset: 14,
            l3_len: 20,
            l4_len_words: 8,
            mss: Some(1448),
            v6: false,
        };
        assert!(q.post(
            &mut bar[..],
            TxFrame {
                req_id: 1,
                addr: 0x1000,
                frame: &frame,
                offload: Some(o)
            }
        ));
        let data = &bar[TX_DESC..2 * TX_DESC];
        assert_eq!(data[15], 66, "header length");
        assert_eq!(le32(data, 0) & 0xffff, 4000 - 66);
        assert_eq!(le32(data, 8), 0x1000 + 66);
        assert_eq!(&bar[2 * TX_DESC..2 * TX_DESC + 66], &frame[..66]);
        let meta_ctrl = le32(data, 4);
        assert_ne!(meta_ctrl & 1 << 13, 0, "IP checksum per segment");
        // Без разрезания — первые 96 байт, контрольная сумма IP не трогается.
        let csum = Offload { mss: None, ..o };
        assert!(q.post(
            &mut bar[..],
            TxFrame {
                req_id: 2,
                addr: 0x1000,
                frame: &frame,
                offload: Some(csum)
            }
        ));
        let data = &bar[LLQ_ENTRY + TX_DESC..LLQ_ENTRY + 2 * TX_DESC];
        assert_eq!(data[15] as usize, LLQ_HEADER);
        assert_eq!(le32(data, 4) & 1 << 13, 0);
        // Заголовки длиннее записи или кадра — не ставится.
        let long = Offload {
            l3_len: 60,
            l4_len_words: 15,
            ..o
        };
        assert!(!q.post(
            &mut bar[..],
            TxFrame {
                req_id: 3,
                addr: 0,
                frame: &frame,
                offload: Some(long)
            }
        ));
        assert!(!q.post(
            &mut bar[..],
            TxFrame {
                req_id: 3,
                addr: 0,
                frame: &frame[..40],
                offload: Some(o)
            }
        ));
    }

    #[test]
    fn checksum_descriptor_names_ip_version() {
        let o = Offload {
            l3_offset: 14,
            l3_len: 40,
            l4_len_words: 8,
            mss: None,
            v6: true,
        };
        assert_eq!(le32(&meta_desc(1, Some(o)), 8), 40 | 14 << 8 | 8 << 16);
        let meta_ctrl = |o| le32(&data_desc(1, 1, 1500, 0, 96, Some(o)), 4);
        let v6 = meta_ctrl(o);
        assert_eq!(v6 & 0xf, L3_IPV6);
        assert_eq!(v6 >> 8 & 0x1f, L4_TCP);
        assert_eq!(v6 & (1 << 14 | 1 << 17), 1 << 14 | 1 << 17, "partial TCP");
        assert_eq!(v6 & (1 << 7 | 1 << 13), 0, "no TSO, no IP checksum");
        assert_eq!(
            meta_ctrl(Offload { v6: false, ..o }) ^ v6,
            L3_IPV4 ^ L3_IPV6
        );
    }

    #[test]
    fn ipv6_segmentation_leaves_ip_checksum_off() {
        let o = Offload {
            l3_offset: 14,
            l3_len: 40,
            l4_len_words: 8,
            mss: Some(1428),
            v6: true,
        };
        let meta = meta_desc(1, Some(o));
        let mss = u32::from(o.mss.unwrap());
        assert_eq!(le32(&meta, 0) >> 16 & 0xf, mss >> 10);
        assert_eq!(le32(&meta, 8), 40 | 14 << 8 | 8 << 16 | (mss & 0x3ff) << 22);
        let ctrl = le32(&data_desc(1, 1, 1500, 0, 74, Some(o)), 4);
        assert_eq!(ctrl & 0xf, L3_IPV6);
        assert_ne!(ctrl & 1 << 7, 0, "TSO");
        assert_ne!(ctrl & 1 << 14, 0, "TCP checksum");
        assert_eq!(
            ctrl & (1 << 13 | 1 << 17),
            0,
            "no IP checksum, full pseudo-header"
        );
        let v4 = le32(
            &data_desc(
                1,
                1,
                1500,
                0,
                54,
                Some(Offload {
                    v6: false,
                    l3_len: 20,
                    ..o
                }),
            ),
            4,
        );
        assert_ne!(v4 & 1 << 13, 0, "IPv4 keeps the IP checksum");
    }

    #[test]
    fn rx_checksum_needs_explicit_verdict() {
        let checked = 1 << 16;
        let tcp4 = L3_IPV4 | L4_TCP << 8 | FIRST | LAST;
        let tcp6 = L3_IPV6 | L4_TCP << 8 | FIRST | LAST;
        assert!(tcp_csum_ok(tcp4 | checked));
        assert!(tcp_csum_ok(tcp6 | checked));
        assert!(!tcp_csum_ok(tcp4), "not checked");
        assert!(!tcp_csum_ok(tcp4 | checked | 1 << 14), "bad TCP checksum");
        assert!(!tcp_csum_ok(tcp4 | checked | 1 << 13), "bad IP checksum");
        assert!(!tcp_csum_ok(tcp4 | checked | 1 << 15), "fragment");
        assert!(!tcp_csum_ok(L3_IPV4 | 13 << 8 | checked), "UDP");
        assert!(!tcp_csum_ok(L4_TCP << 8 | checked), "unknown IP version");
        assert!(!tcp_csum_ok(0));
    }

    #[test]
    fn tx_burst_limit() {
        let llq = LlqChoice {
            header_location: 1,
            entry_size: 1,
            descs_before_header: 2,
            stride: 1,
            accel: 2,
            max_tx_burst: 2,
        };
        let mut q = TxQueue::new(8, 8, 8, Some(&llq));
        let mut bar = vec![0u8; 8 * LLQ_ENTRY];
        let f = |id| TxFrame {
            req_id: id,
            addr: 0,
            frame: &[0u8; 64],
            offload: None,
        };
        assert!(q.post(&mut bar[..], f(0)));
        assert!(q.post(&mut bar[..], f(1)));
        assert!(q.must_ring());
        assert!(!q.post(&mut bar[..], f(2)));
        assert_eq!(q.doorbell(), Some(2));
        assert!(q.post(&mut bar[..], f(2)));
    }

    #[test]
    fn rx_rejects_bad_completions() {
        let mut q = RxQueue::new(4, 4, 4);
        let mut sq = vec![0u8; 4 * RX_DESC];
        let mut cq = vec![0u8; 4 * RX_CDESC];
        assert!(q.post(&mut sq[..], 1, 0x8000, 2048));
        assert_eq!(le16(&sq, 0), 2048);
        assert_eq!(sq[3], 1 | 4 | 8 | 16);
        assert_eq!(le16(&sq, 4), 1);
        assert_eq!(q.poll(&cq[..]), Ok(None));
        let complete = |cq: &mut [u8], status: u32, len: u16, id: u16| {
            put32(cq, 0, status);
            put16(cq, 4, len);
            put16(cq, 6, id);
        };
        complete(&mut cq, PHASE | FIRST | LAST, 60, 2);
        assert_eq!(q.poll(&cq[..]), Err(Fault::RxReqId(2)));
        complete(&mut cq, PHASE | FIRST, 60, 1);
        assert_eq!(q.poll(&cq[..]), Err(Fault::RxSplit));
        complete(&mut cq, PHASE | FIRST | LAST, 4000, 1);
        assert_eq!(
            q.poll(&cq[..]),
            Err(Fault::RxLength {
                len: 4000,
                capacity: 2048
            })
        );
        complete(&mut cq, PHASE | FIRST | LAST, 60, 1);
        assert_eq!(
            q.poll(&cq[..]),
            Ok(Some(RxFrame {
                req_id: 1,
                len: 60,
                tcp_csum_ok: false
            }))
        );
        // Повтор того же завершения на следующем слоте — номер уже не в полёте.
        cq.copy_within(0..RX_CDESC, RX_CDESC);
        assert_eq!(q.poll(&cq[..]), Err(Fault::RxReqId(1)));
    }
}
