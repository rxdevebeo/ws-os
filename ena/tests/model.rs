//! Модель устройства ENA против очередей крейта: устройство читает
//! дескрипторы так, как их читает настоящее (по звонку, с проверкой фазы,
//! первого и последнего), отвечает завершениями в случайном порядке и иногда
//! ошибается. Инварианты: каждый кадр доходит до устройства целым и ровно
//! один раз, каждое завершение возвращает номер, который был в полёте, а
//! ошибка устройства превращается в `Fault`, а не в чужой буфер.

use wsos_ena::Fault;
use wsos_ena::admin::LlqChoice;
use wsos_ena::io::{
    LLQ_ENTRY, LLQ_HEADER, RX_CDESC, RX_DESC, RxFrame, RxQueue, TX_CDESC, TX_DESC, TxFrame, TxQueue,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Сторона устройства для очереди отправки.
struct TxDevice {
    depth: usize,
    llq: bool,
    /// Сколько дескрипторов или записей устройство уже прочло, и ожидаемая фаза.
    head: u32,
    /// Кадры, принятые устройством и ждущие завершения: (req_id, байты).
    pending: Vec<(u16, Vec<u8>)>,
    cq_depth: usize,
    cq_tail: u32,
}

impl TxDevice {
    fn phase_at(&self, n: u32, depth: usize) -> u8 {
        (1 ^ (n / depth as u32) & 1) as u8
    }

    /// Звонок с счётчиком `db`: читает новые кадры из SQ, собирая их байты
    /// из «памяти хоста» `host` (адрес = смещение).
    fn doorbell(&mut self, sq: &[u8], db: u16, host: &[u8]) {
        while self.head as u16 != db {
            if self.llq {
                let slot = self.head as usize % self.depth;
                let e = &sq[slot * LLQ_ENTRY..(slot + 1) * LLQ_ENTRY];
                let phase = self.phase_at(self.head, self.depth);
                let meta = le32(e, 0);
                assert_eq!((meta >> 24) as u8 & 1, phase, "LLQ meta phase");
                assert_ne!(meta & 1 << 23, 0, "first descriptor is meta");
                let (req_id, bytes) = Self::data(
                    &e[TX_DESC..2 * TX_DESC],
                    phase,
                    Some(&e[2 * TX_DESC..]),
                    host,
                );
                self.pending.push((req_id, bytes));
                self.head += 1;
            } else {
                let slot = self.head as usize % self.depth;
                let phase = self.phase_at(self.head, self.depth);
                let meta = le32(&sq[slot * TX_DESC..], 0);
                assert_eq!((meta >> 24) as u8 & 1, phase, "host meta phase");
                assert_ne!(meta & 1 << 26, 0, "meta is first");
                self.head += 1;
                let slot = self.head as usize % self.depth;
                let phase = self.phase_at(self.head, self.depth);
                let (req_id, bytes) =
                    Self::data(&sq[slot * TX_DESC..(slot + 1) * TX_DESC], phase, None, host);
                self.pending.push((req_id, bytes));
                self.head += 1;
            }
        }
    }

    fn data(d: &[u8], phase: u8, inline: Option<&[u8]>, host: &[u8]) -> (u16, Vec<u8>) {
        let len_ctrl = le32(d, 0);
        let meta_ctrl = le32(d, 4);
        assert_eq!((len_ctrl >> 24) as u8 & 1, phase, "data phase");
        assert_ne!(len_ctrl & 1 << 27, 0, "last");
        assert_ne!(len_ctrl & 1 << 28, 0, "completion requested");
        let req_id = ((len_ctrl >> 16 & 0x3f) << 10 | meta_ctrl >> 22) as u16;
        let len = (len_ctrl & 0xffff) as usize;
        let addr = le32(d, 8) as usize | ((le32(d, 12) & 0xffff) as usize) << 32;
        let header = d[15] as usize;
        let mut bytes = Vec::new();
        if let Some(inline) = inline {
            assert!(header <= LLQ_HEADER);
            bytes.extend_from_slice(&inline[..header]);
        } else {
            assert_eq!(header, 0, "no inline header outside LLQ");
        }
        bytes.extend_from_slice(&host[addr..addr + len]);
        (req_id, bytes)
    }

    /// Завершает случайный из ожидающих кадров; `bad` — с испорченным номером.
    fn complete(
        &mut self,
        cq: &mut [u8],
        rng: &mut Rng,
        bad: Option<u16>,
    ) -> Option<(u16, Vec<u8>)> {
        if self.pending.is_empty() {
            return None;
        }
        let (req_id, bytes) = self
            .pending
            .swap_remove(rng.below(self.pending.len() as u64) as usize);
        let slot = self.cq_tail as usize % self.cq_depth;
        let e = &mut cq[slot * TX_CDESC..(slot + 1) * TX_CDESC];
        e.fill(0);
        e[0..2].copy_from_slice(&bad.unwrap_or(req_id).to_le_bytes());
        e[3] = (1 ^ (self.cq_tail / self.cq_depth as u32) & 1) as u8;
        self.cq_tail += 1;
        Some((req_id, bytes))
    }
}

fn run_tx(seed: u64, llq: bool) {
    let mut rng = Rng(seed | 1);
    const IDS: u16 = 16;
    const BUF: usize = 2048;
    let depth = [4usize, 8, 16, 32][rng.below(4) as usize];
    let cq_depth = [4usize, 8, 16][rng.below(3) as usize];
    let choice = LlqChoice {
        header_location: 1,
        entry_size: 1,
        descs_before_header: 2,
        stride: 1,
        accel: 0,
        max_tx_burst: 0,
    };
    let mut q = TxQueue::new(IDS, depth as u16, cq_depth as u16, llq.then_some(&choice));
    let mut sq = vec![0u8; depth * if llq { LLQ_ENTRY } else { TX_DESC }];
    let mut cq = vec![0u8; cq_depth * TX_CDESC];
    let mut host = vec![0u8; usize::from(IDS) * BUF];
    let mut dev = TxDevice {
        depth,
        llq,
        head: 0,
        pending: Vec::new(),
        cq_depth,
        cq_tail: 0,
    };
    let mut sent: Vec<Option<Vec<u8>>> = vec![None; usize::from(IDS)];
    let mut free: Vec<u16> = (0..IDS).collect();
    let mut done = 0;
    for step in 0..2000 {
        match rng.below(4) {
            0 | 1 => {
                // Кадр: случайная длина, байты — номер шага.
                if let Some(pos) = (!free.is_empty()).then(|| rng.below(free.len() as u64) as usize)
                {
                    let id = free[pos];
                    let len = 14 + rng.below(BUF as u64 - 14) as usize;
                    let at = usize::from(id) * BUF;
                    for (i, b) in host[at..at + len].iter_mut().enumerate() {
                        *b = (step as usize + i) as u8;
                    }
                    let frame = host[at..at + len].to_vec();
                    let ok = q.post(
                        &mut sq[..],
                        TxFrame {
                            req_id: id,
                            addr: at as u64,
                            frame: &frame,
                            offload: None,
                        },
                    );
                    assert!(
                        usize::from(q.in_flight()) <= cq_depth,
                        "frames in flight fit the CQ"
                    );
                    if ok {
                        free.swap_remove(pos);
                        sent[usize::from(id)] = Some(frame);
                    }
                }
            }
            2 => {
                if let Some(db) = q.doorbell() {
                    dev.doorbell(&sq, db as u16, &host);
                }
            }
            _ => {
                if let Some((id, bytes)) = dev.complete(&mut cq, &mut rng, None) {
                    assert_eq!(
                        Some(bytes),
                        sent[usize::from(id)].take(),
                        "frame bytes on the device"
                    );
                    assert_eq!(q.poll(&cq[..]), Ok(Some(id)));
                    free.push(id);
                    done += 1;
                }
                assert_eq!(q.poll(&cq[..]), Ok(None));
            }
        }
    }
    assert!(done > 0);

    // Устройство ошибается: номер не в полёте.
    if let Some(db) = q.doorbell() {
        dev.doorbell(&sq, db as u16, &host);
    }
    let bad = *free.first().unwrap_or(&IDS);
    if dev.complete(&mut cq, &mut rng, Some(bad)).is_some() {
        assert_eq!(q.poll(&cq[..]), Err(Fault::TxReqId(bad)));
    }
}

#[test]
fn tx_host_queue_against_device_model() {
    for seed in 1..200 {
        run_tx(seed * 0x9e37_79b9, false);
    }
}

#[test]
fn tx_llq_against_device_model() {
    for seed in 1..200 {
        run_tx(seed * 0x85eb_ca6b, true);
    }
}

#[test]
fn rx_against_device_model() {
    for seed in 1..200u64 {
        let mut rng = Rng((seed * 0xc2b2_ae35) | 1);
        const IDS: u16 = 8;
        const CAP: u16 = 1536;
        let depth = [2usize, 4, 8][rng.below(3) as usize];
        let mut q = RxQueue::new(IDS, depth as u16, depth as u16);
        let mut sq = vec![0u8; depth * RX_DESC];
        let mut cq = vec![0u8; depth * RX_CDESC];
        // Устройство: выложенные буферы (req_id, ёмкость) в порядке SQ.
        let mut head = 0u32;
        let mut posted: Vec<(u16, u16)> = Vec::new();
        let mut cq_tail = 0u32;
        let mut free: Vec<u16> = (0..IDS).collect();
        let mut in_flight = 0;
        for _ in 0..1000 {
            match rng.below(3) {
                0 => {
                    while let Some(id) = free.pop() {
                        if !q.post(&mut sq[..], id, u64::from(id) * 4096, CAP) {
                            free.push(id);
                            break;
                        }
                        in_flight += 1;
                    }
                    assert!(in_flight <= depth);
                    if let Some(db) = q.doorbell() {
                        while head as u16 != db as u16 {
                            let slot = head as usize % depth;
                            let d = &sq[slot * RX_DESC..(slot + 1) * RX_DESC];
                            assert_eq!(
                                d[3] & 1,
                                (1 ^ (head / depth as u32) & 1) as u8,
                                "RX SQ phase"
                            );
                            assert_eq!(d[3] & 0b11100, 0b11100);
                            posted.push((le16(d, 4), le16(d, 0)));
                            head += 1;
                        }
                    }
                }
                _ => {
                    if posted.is_empty() {
                        assert_eq!(q.poll(&cq[..]), Ok(None));
                        continue;
                    }
                    // Приём идёт по порядку выложенных буферов.
                    let (id, cap) = posted.remove(0);
                    let len = 60 + rng.below(u64::from(cap) - 59) as u16;
                    let slot = cq_tail as usize % depth;
                    let e = &mut cq[slot * RX_CDESC..(slot + 1) * RX_CDESC];
                    e.fill(0);
                    let phase = 1 ^ (cq_tail / depth as u32) & 1;
                    e[0..4].copy_from_slice(&(phase << 24 | 1 << 26 | 1 << 27).to_le_bytes());
                    e[4..6].copy_from_slice(&len.to_le_bytes());
                    e[6..8].copy_from_slice(&id.to_le_bytes());
                    cq_tail += 1;
                    assert!(q.ready(&cq[..]));
                    assert_eq!(
                        q.poll(&cq[..]),
                        Ok(Some(RxFrame {
                            req_id: id,
                            len,
                            tcp_csum_ok: false
                        }))
                    );
                    free.push(id);
                    in_flight -= 1;
                }
            }
        }
    }
}

/// Случайные сценарии `check::run`: устройство пишет произвольные байты.
#[test]
fn arbitrary_device_writes() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for _ in 0..20_000 {
        let len = rng.below(400) as usize;
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        wsos_ena::check::run(&data);
    }
}
