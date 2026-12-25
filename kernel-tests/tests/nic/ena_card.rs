//! Модель ENA: регистры BAR0, очереди команд, событий и ввода-вывода (в том
//! числе LLQ в BAR2) со стороны карты.

use crate::kernel::{self, Bar, dma_read, dma_write, mmio_read, mmio_write};
use crate::rig::{Card, Rng};
use std::collections::{BTreeSet, VecDeque};
use wsos_ena::admin::{self, feature, group};
use wsos_ena::io::{LLQ_ENTRY, RX_CDESC, RX_DESC, TX_CDESC, TX_DESC};
use wsos_ena::regs;

const REGISTERS: u64 = 0xE000_0000;
const REGISTER_BYTES: u64 = 0x4000;
const DEVICE_MEMORY: u64 = 0x20_0000_0000;
const DEVICE_MEMORY_BYTES: u64 = 0x10_0000;

const READY: u32 = 1;
const IN_RESET: u32 = 1 << 3;
const FATAL: u32 = 1 << 5;

const PHASE: u32 = 1 << 24;
const FIRST: u32 = 1 << 26;
const LAST: u32 = 1 << 27;

pub const MAC: [u8; 6] = [0x06, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E];

/// Чем карта отвечает на команду администратора.
#[derive(Clone, Copy, Debug)]
pub enum Answer {
    Status(u8),
    Silence,
    /// Ответ с чужим номером.
    WrongId,
    /// Вместо ответа — фатальная ошибка в регистре состояния.
    Fatal,
}

struct Job {
    id: u16,
    header: Vec<u8>,
    address: u64,
    len: usize,
    bytes: Vec<u8>,
}

impl Job {
    fn read(&self) -> Vec<u8> {
        let mut bytes = self.header.clone();
        if self.len > 0 {
            bytes.extend(dma_read(self.address, self.len));
        }
        bytes
    }
}

/// Кольцо, в которое пишет карта: место и фаза — по счётчику записей.
struct Written {
    ring: u64,
    entry: usize,
    depth: usize,
    count: usize,
}

impl Written {
    fn phase(&self) -> bool {
        (self.count / self.depth).is_multiple_of(2)
    }

    fn write(&mut self, bytes: &[u8]) {
        assert_eq!(bytes.len(), self.entry);
        let at = self.count % self.depth * self.entry;
        dma_write(self.ring + at as u64, bytes);
        self.count += 1;
    }
}

struct Tx {
    cq: Written,
    ring: u64,
    llq: bool,
    depth: usize,
    head: usize,
    jobs: VecDeque<Job>,
}

struct Rx {
    cq: Written,
    ring: u64,
    depth: usize,
    head: usize,
    /// Номер, адрес, размер.
    buffers: Vec<(u16, u64, usize)>,
}

pub struct EnaCard {
    pub llq: bool,
    pub max_mtu: u32,
    pub dma_bits: u32,
    /// Функции из [`feature`], которых у карты нет.
    pub without: u32,
    pub mac: [u8; 6],
    pub offload: u32,
    /// Глубина очередей завершений.
    pub cq_depth: u16,
    /// Звонки: отправка, приём, головы их завершений.
    pub doorbells: [u32; 4],
    pub llq_offset: u32,
    /// Команда с этим номером от начала (после сброса — с нуля) получит
    /// такой ответ, один раз.
    pub fault: Option<(usize, Answer)>,
    pub resets_work: bool,
    pub keep_alive: bool,
    pub transmits: bool,
    pub completes: bool,
    pub lose: usize,
    pub liar: Option<Rng>,
    /// Команды с последнего сброса.
    pub commands: Vec<u8>,
    /// Причины сбросов.
    pub reasons: Vec<u32>,
    /// Кадры на разрезание: MSS.
    pub cuts: Vec<u16>,
    pub longest_burst: usize,
    /// Счётчик превышения полосы в ответе на вопрос о счётчиках.
    pub exceeded: u32,
    rng: Rng,
    in_reset: bool,
    /// Включённые драйвером события.
    groups: u32,
    aq_head: u16,
    acq: Option<Written>,
    aenq: Option<Written>,
    next_keep_alive: u64,
    pending_cq: Vec<(u64, usize)>,
    tx: Option<Tx>,
    rx: Option<Rx>,
    held: BTreeSet<u16>,
    filled: BTreeSet<usize>,
    completed: BTreeSet<usize>,
    arriving: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    resets: u64,
}

fn register(offset: usize) -> u32 {
    mmio_read(REGISTERS, offset)
}

fn set_register(offset: usize, value: u32) {
    mmio_write(REGISTERS, offset, value);
}

fn address(lo: usize) -> u64 {
    u64::from(register(lo)) | u64::from(register(lo + 4)) << 32
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Адрес DMA: 48 бит.
fn dma_address(bytes: &[u8], at: usize) -> u64 {
    u64::from(le32(bytes, at)) | u64::from(le16(bytes, at + 4)) << 32
}

impl EnaCard {
    pub fn plug(llq: bool) -> Self {
        let bars = [
            Bar(0, REGISTERS, REGISTER_BYTES, false),
            Bar(2, DEVICE_MEMORY, DEVICE_MEMORY_BYTES, true),
        ];
        kernel::plug(&bars, 9, 0);
        let card = Self {
            llq,
            max_mtu: 9216,
            dma_bits: 48,
            without: 0,
            mac: MAC,
            offload: 0b110_1011,
            cq_depth: 1024,
            doorbells: [0x1000, 0x1004, 0x1008, 0x100C],
            llq_offset: 0x8000,
            fault: None,
            resets_work: true,
            keep_alive: true,
            transmits: true,
            completes: true,
            lose: 0,
            liar: None,
            commands: Vec::new(),
            reasons: Vec::new(),
            cuts: Vec::new(),
            longest_burst: 0,
            exceeded: 77,
            rng: Rng::new(u64::from(llq)),
            in_reset: false,
            groups: 0,
            aq_head: 0,
            acq: None,
            aenq: None,
            next_keep_alive: 0,
            pending_cq: Vec::new(),
            tx: None,
            rx: None,
            held: BTreeSet::new(),
            filled: BTreeSet::new(),
            completed: BTreeSet::new(),
            arriving: VecDeque::new(),
            sent: Vec::new(),
            resets: 0,
        };
        set_register(regs::VERSION, 0x0002_0000);
        set_register(regs::DEV_STS, READY);
        card
    }

    /// Регистр возможностей: сброс до 500 мс, команда до 200 мс.
    pub fn write_caps(&self) {
        set_register(regs::CAPS, 5 << 1 | self.dma_bits << 8 | 2 << 16);
    }

    pub fn is_reset(&self) -> bool {
        self.in_reset
    }

    pub fn stop_traffic(&mut self) {
        self.arriving.clear();
    }

    pub fn raise_fatal(&mut self) {
        set_register(regs::DEV_STS, READY | FATAL);
    }

    /// Все регистры читаются единицами: карту вынули.
    pub fn vanish(&mut self) {
        set_register(regs::DEV_STS, u32::MAX);
    }

    /// Событие группы `group`; `data` — слово по смещению 16.
    pub fn event(&mut self, group: u16, data: u32) {
        let aenq = self.aenq.as_mut().unwrap();
        // Голова в звонке — на глубину впереди прочитанного драйвером.
        let told = register(regs::AENQ_HEAD_DB) as u16;
        if aenq.count as u16 == told {
            return;
        }
        let mut entry = [0; admin::ENTRY];
        entry[..2].copy_from_slice(&group.to_le_bytes());
        entry[4] = u8::from(aenq.phase());
        entry[16..20].copy_from_slice(&data.to_le_bytes());
        aenq.write(&entry);
    }

    fn follow_reset(&mut self) -> bool {
        let control = register(regs::DEV_CTL);
        if control & 1 != 0 && !self.in_reset && self.resets_work {
            self.in_reset = true;
            self.reasons.push(control >> 28);
            set_register(regs::DEV_STS, IN_RESET);
        } else if control & 1 == 0 && self.in_reset && self.resets_work {
            // До этого момента карта могла писать в память.
            self.scribble();
            self.in_reset = false;
            self.finish_reset();
        }
        self.in_reset
    }

    /// Последние записи карты перед концом сброса — с любой фазой.
    fn scribble(&mut self) {
        if !kernel::bus_master() {
            return;
        }
        let rings = [
            self.tx.as_mut().map(|q| &mut q.cq),
            self.rx.as_mut().map(|q| &mut q.cq),
            self.acq.as_mut(),
            self.aenq.as_mut(),
        ];
        for ring in rings.into_iter().flatten() {
            for _ in 0..ring.depth {
                ring.write(&vec![0xFF; ring.entry]);
            }
        }
    }

    fn finish_reset(&mut self) {
        self.resets += 1;
        self.groups = 0;
        self.aq_head = 0;
        self.acq = None;
        self.aenq = None;
        self.pending_cq.clear();
        self.tx = None;
        self.rx = None;
        self.held.clear();
        self.filled.clear();
        self.completed.clear();
        self.arriving.clear();
        self.commands.clear();
        set_register(regs::AQ_DB, 0);
        set_register(regs::AENQ_HEAD_DB, 0);
        for offset in self.doorbells {
            if offset != 0 && u64::from(offset) < REGISTER_BYTES && offset % 4 == 0 {
                set_register(offset as usize, 0);
            }
        }
        set_register(regs::DEV_STS, READY);
    }

    fn follow_admin(&mut self) {
        if self.aq_head == register(regs::AQ_DB) as u16 {
            return;
        }
        let caps = register(regs::AQ_CAPS);
        assert_eq!(caps >> 16, admin::ENTRY as u32);
        let depth = (caps & 0xFFFF) as usize;
        let slot = usize::from(self.aq_head) % depth;
        let at = address(regs::AQ_BASE_LO) + (slot * admin::ENTRY) as u64;
        let command = dma_read(at, admin::ENTRY);
        let phase = (usize::from(self.aq_head) / depth).is_multiple_of(2);
        assert_eq!(command[3] & 1 != 0, phase, "admin command phase");
        let fault = self.fault.take_if(|f| f.0 == self.commands.len());
        let (status, wrong) = match fault.map(|f| f.1) {
            Some(Answer::Silence) => {
                self.fault = fault;
                return;
            }
            Some(Answer::Fatal) => {
                self.raise_fatal();
                self.fault = Some((usize::MAX, Answer::Fatal));
                return;
            }
            Some(Answer::Status(status)) => (status, false),
            Some(Answer::WrongId) => (0, true),
            None if self.fault.is_some_and(|f| f.0 == usize::MAX) => return,
            None => (0, false),
        };
        self.commands.push(command[2]);
        self.aq_head = self.aq_head.wrapping_add(1);
        let mut answer = vec![0; admin::ENTRY];
        if status == 0 {
            self.execute(&command, &mut answer[8..]);
        }
        let acq = self.acq.get_or_insert_with(|| Written {
            ring: address(regs::ACQ_BASE_LO),
            entry: admin::ENTRY,
            depth,
            count: 0,
        });
        let id = le16(&command, 0) ^ u16::from(wrong);
        answer[..2].copy_from_slice(&id.to_le_bytes());
        answer[2] = status;
        answer[3] = u8::from(acq.phase());
        acq.write(&answer);
    }

    fn execute(&mut self, c: &[u8], out: &mut [u8]) {
        let mut put = |at: usize, value: u32| {
            out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        match c[2] {
            admin::GET_FEATURE => match c[17] {
                feature::DEVICE_ATTRIBUTES => {
                    let all = [
                        feature::LLQ,
                        feature::STATELESS_OFFLOAD,
                        feature::MTU,
                        feature::AENQ_CONFIG,
                    ];
                    let all = all.iter().fold(0, |bits, id| bits | 1 << id);
                    put(8, all & !self.without);
                    put(12, admin::caps::ENI_STATS);
                    put(32, self.max_mtu);
                    out[24..30].copy_from_slice(&self.mac);
                }
                feature::AENQ_CONFIG => put(0, u32::MAX),
                feature::STATELESS_OFFLOAD => {
                    put(0, self.offload);
                    put(4, 0b110);
                }
                feature::LLQ => {
                    put(0, u32::from(self.llq));
                    put(4, 1024);
                    // Места заголовка, размеры записи, дескрипторы, шаг.
                    for at in [8, 12, 20] {
                        put(at, 1);
                    }
                    put(16, 2);
                    // Предел пачки — 1 КиБ, 8 записей.
                    put(28, 1 << 1 | 1024 << 16);
                }
                other => panic!("GET_FEATURE {other}"),
            },
            admin::SET_FEATURE => match c[17] {
                feature::HOST_ATTRIBUTES => {
                    dma_read(dma_address(c, 20), admin::HOST_INFO_LEN);
                }
                feature::AENQ_CONFIG => {
                    let known = group::LINK_CHANGE | group::FATAL_ERROR | group::KEEP_ALIVE;
                    self.groups = le32(c, 24);
                    assert_eq!(self.groups & !known, 0);
                }
                feature::MTU => assert!(le32(c, 20) <= self.max_mtu),
                feature::LLQ => assert!(self.llq),
                other => panic!("SET_FEATURE {other}"),
            },
            admin::CREATE_CQ => {
                let index = self.pending_cq.len();
                let entry = usize::from(c[5]) * 4;
                assert_eq!(le16(c, 6), 1024);
                self.pending_cq.push((dma_address(c, 12), entry));
                put(0, index as u32 | u32::from(self.cq_depth) << 16);
                put(8, self.doorbells[2 + index]);
            }
            admin::CREATE_SQ => {
                let index = usize::from(le16(c, 8));
                let (ring, entry) = self.pending_cq[index];
                let cq = Written {
                    ring,
                    entry,
                    depth: usize::from(self.cq_depth),
                    count: 0,
                };
                let (ring, depth) = (dma_address(c, 12), usize::from(le16(c, 10)));
                let llq = c[6] == admin::Placement::Device as u8;
                if c[4] >> 5 == admin::Direction::Tx as u8 {
                    assert_eq!((index, entry), (0, TX_CDESC));
                    put(8, self.llq_offset);
                    self.tx = Some(Tx {
                        cq,
                        ring,
                        llq,
                        depth,
                        head: 0,
                        jobs: VecDeque::new(),
                    });
                } else {
                    assert_eq!((index, entry, llq), (1, RX_CDESC, false));
                    self.rx = Some(Rx {
                        cq,
                        ring,
                        depth,
                        head: 0,
                        buffers: Vec::new(),
                    });
                }
                put(0, index as u32);
                put(4, self.doorbells[index]);
            }
            admin::GET_STATS => {
                put(0, self.exceeded);
                put(32, 5);
            }
            other => panic!("admin opcode {other}"),
        }
    }

    /// Карта прочитала звонок `index`; счётчик — 16 бит.
    fn doorbell(&self, index: usize) -> u16 {
        let offset = self.doorbells[index];
        if u64::from(offset) >= REGISTER_BYTES {
            return 0;
        }
        register(offset as usize) as u16
    }

    /// Снимает с очереди отправки всё, о чём позвонил драйвер.
    fn fetch_tx(&mut self) {
        let doorbell = self.doorbell(0);
        let q = self.tx.as_mut().unwrap();
        let fresh = usize::from(doorbell.wrapping_sub(q.head as u16));
        assert!(fresh <= q.depth, "transmit doorbell {doorbell}");
        if q.llq {
            self.longest_burst = self.longest_burst.max(fresh);
        }
        let end = q.head + fresh;
        while q.head != end {
            let (slot, phase) = (q.head % q.depth, (q.head / q.depth).is_multiple_of(2));
            let (meta, data, inline) = if q.llq {
                let at = u64::from(self.llq_offset) as usize + slot * LLQ_ENTRY;
                let words = (0..LLQ_ENTRY).step_by(4);
                let entry = words.flat_map(|i| mmio_read(DEVICE_MEMORY, at + i).to_le_bytes());
                let entry: Vec<u8> = entry.collect();
                q.head += 1;
                let (descriptors, inline) = entry.split_at(2 * TX_DESC);
                let (meta, data) = descriptors.split_at(TX_DESC);
                (meta.to_vec(), data.to_vec(), inline.to_vec())
            } else {
                assert!(slot + 1 < q.depth && q.head + 1 < end, "half of a frame");
                let pair = dma_read(q.ring + (slot * TX_DESC) as u64, 2 * TX_DESC);
                q.head += 2;
                let (meta, data) = pair.split_at(TX_DESC);
                (meta.to_vec(), data.to_vec(), Vec::new())
            };
            for descriptor in [&meta, &data] {
                let fresh = le32(descriptor, 0) & PHASE != 0;
                assert_eq!(fresh, phase, "phase of transmit descriptor {slot}");
            }
            let (meta_flags, flags, options) = (le32(&meta, 0), le32(&data, 0), le32(&data, 4));
            assert!(meta_flags & 1 << 23 != 0 && meta_flags & FIRST != 0);
            assert!(flags & 1 << 23 == 0 && flags & LAST != 0);
            if options & 1 << 7 != 0 {
                let mss = le32(&meta, 8) >> 22 | (meta_flags >> 16 & 0xF) << 10;
                self.cuts.push(mss as u16);
            }
            q.jobs.push_back(Job {
                id: (options >> 22 | (flags >> 16 & 0x3F) << 10) as u16,
                header: inline[..usize::from(data[15])].to_vec(),
                address: dma_address(&data, 8),
                len: (flags & 0xFFFF) as usize,
                bytes: Vec::new(),
            });
        }
    }

    fn follow_tx(&mut self) {
        if self.transmits {
            self.fetch_tx();
        }
        let head = self.doorbell(2);
        let q = self.tx.as_mut().unwrap();
        for job in &mut q.jobs {
            if job.bytes.is_empty() {
                job.bytes = job.read();
                self.sent.push(job.bytes.clone());
            }
        }
        for _ in 0..16 {
            if q.jobs.is_empty() || !self.completes {
                break;
            }
            // Непрочитанные драйвером завершения карта не затирает.
            let unread = usize::from((q.cq.count as u16).wrapping_sub(head));
            assert!(self.doorbells[2] == 0 || unread < q.cq.depth);
            let at = self.rng.below(q.jobs.len().min(8));
            let job = q.jobs.remove(at).unwrap();
            assert!(job.bytes == job.read(), "a frame changed under the card");
            if self.lose > 0 {
                self.lose -= 1;
                continue;
            }
            let mut entry = [0; TX_CDESC];
            entry[..2].copy_from_slice(&job.id.to_le_bytes());
            entry[3] = u8::from(q.cq.phase());
            q.cq.write(&entry);
            self.completed.insert(usize::from(job.id));
        }
    }

    fn follow_rx(&mut self) {
        let doorbell = self.doorbell(1);
        let q = self.rx.as_mut().unwrap();
        while q.head as u16 != doorbell {
            let slot = q.head % q.depth;
            let d = dma_read(q.ring + (slot * RX_DESC) as u64, RX_DESC);
            let phase = (q.head / q.depth).is_multiple_of(2);
            assert_eq!(d[3] & 1 != 0, phase, "phase of receive descriptor {slot}");
            q.head += 1;
            let id = le16(&d, 4);
            assert!(
                self.held.insert(id) || self.liar.is_some(),
                "buffer {id} twice"
            );
            q.buffers.push((id, dma_address(&d, 8), le16(&d, 0).into()));
            assert!(q.buffers.len() <= q.cq.depth, "no room for completions");
        }
        for _ in 0..16 {
            if q.buffers.is_empty() || self.arriving.is_empty() {
                break;
            }
            let frame = self.arriving.pop_front().unwrap();
            let (id, address, size) = q.buffers.swap_remove(self.rng.below(q.buffers.len()));
            assert!(frame.len() <= size);
            dma_write(address, &frame);
            self.held.remove(&id);
            self.filled.insert(usize::from(id));
            // TCP по IPv4, сумма проверена.
            let status = FIRST | LAST | 1 << 16 | 12 << 8 | 8;
            Self::write_rx(q, status, frame.len() as u16, id);
        }
    }

    fn write_rx(q: &mut Rx, status: u32, len: u16, id: u16) {
        let status = status & !PHASE | if q.cq.phase() { PHASE } else { 0 };
        let mut entry = [0; RX_CDESC];
        entry[..4].copy_from_slice(&status.to_le_bytes());
        entry[4..6].copy_from_slice(&len.to_le_bytes());
        entry[6..8].copy_from_slice(&id.to_le_bytes());
        q.cq.write(&entry);
    }

    fn lie(&mut self, rng: &mut Rng) {
        let any = rng.next() as u16;
        let id = rng.pick(&[0, 255, 256, 1023, 1024, u16::MAX, any % 256, any % 256, any]);
        match rng.below(8) {
            0..3 => {
                let cq = &mut self.tx.as_mut().unwrap().cq;
                let mut entry = rng.next().to_le_bytes();
                entry[..2].copy_from_slice(&id.to_le_bytes());
                entry[3] = entry[3] & !1 | u8::from(cq.phase());
                cq.write(&entry);
            }
            3..6 => {
                let sizes = [0, 1, 13, 9015, 9016, u16::MAX, any % 9016, any % 9016];
                let status = rng.pick(&[FIRST | LAST, FIRST | LAST, FIRST, LAST, u32::MAX]);
                let len = rng.pick(&sizes);
                Self::write_rx(self.rx.as_mut().unwrap(), status, len, id);
            }
            6 => {
                let group = rng.pick(&[0, 1, 2, 3, 4, 4, 4, any]);
                self.event(group, rng.next() as u32);
            }
            _ => {
                // Ответ на команду, которой не было, или чужой.
                let Some(acq) = self.acq.as_mut() else { return };
                let mut entry = [0; admin::ENTRY];
                entry.fill_with(|| rng.next() as u8);
                entry[3] = entry[3] & !1 | u8::from(acq.phase());
                acq.write(&entry);
            }
        }
    }
}

impl Card for EnaCard {
    fn step(&mut self, now: u64) {
        if self.follow_reset() || register(regs::DEV_STS) != READY || !kernel::bus_master() {
            return;
        }
        self.follow_admin();
        if self.aenq.is_none() && register(regs::AENQ_HEAD_DB) != 0 {
            self.aenq = Some(Written {
                ring: address(regs::AENQ_BASE_LO),
                entry: admin::ENTRY,
                depth: (register(regs::AENQ_CAPS) & 0xFFFF) as usize,
                count: 0,
            });
        }
        let queues = regs::END as u32..REGISTER_BYTES as u32;
        let unusable = self.doorbells[..2].iter().any(|d| !queues.contains(d));
        if self.tx.is_none() || self.rx.is_none() || unusable {
            return;
        }
        if self.keep_alive && now >= self.next_keep_alive && self.groups & group::KEEP_ALIVE != 0 {
            self.next_keep_alive = now + 1_000_000;
            self.event(4, 0);
        }
        self.follow_tx();
        self.follow_rx();
        if let Some(mut rng) = self.liar.take() {
            for _ in 0..rng.below(4) {
                self.lie(&mut rng);
            }
            self.liar = Some(rng);
        }
    }

    fn resets(&self) -> u64 {
        self.resets
    }

    fn took_tx(&mut self, id: usize) -> bool {
        self.completed.remove(&id)
    }

    fn filled(&mut self, id: usize) -> bool {
        self.filled.remove(&id)
    }

    fn arrive(&mut self, frame: Vec<u8>) {
        self.arriving.push_back(frame);
    }

    fn sent(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.sent)
    }
}
