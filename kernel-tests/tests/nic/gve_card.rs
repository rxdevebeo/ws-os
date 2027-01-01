//! Модель gVNIC: регистры, Admin Queue и кольца DQO/RDA со стороны карты.

use crate::kernel::{self, Bar, dma_read, dma_write, mmio_read, mmio_write};
use crate::rig::{Card, Rng};
use std::collections::{BTreeSet, VecDeque};
use wsos_gve::dqo as wire;

const REGISTERS: u64 = 0xE000_0000;
const TABLE: u64 = 0xE001_0000;
const DOORBELLS: u64 = 0x20_0000_0000;
const DOORBELL_BYTES: u64 = 0x1_0000;

const DEVICE_STATUS: usize = 0;
const DRIVER_STATUS: usize = 4;
const ADMIN_PFN: usize = 16;
const ADMIN_DOORBELL: usize = 20;
const ADMIN_EVENT: usize = 24;
const ADMIN_ADDR_HI: usize = 32;
const ADMIN_ADDR_LO: usize = 36;
const ADMIN_LENGTH: usize = 40;
const RUN: u32 = 1;
const RESET: u32 = 2;
const IS_RESET: u32 = 1 << 4;
const WANTS_RESET: u32 = 1 << 1;

pub const DESCRIBE: u32 = 1;
pub const RESOURCES: u32 = 2;
pub const CREATE_TX: u32 = 5;
pub const CREATE_RX: u32 = 6;
pub const RSS: u32 = 10;
pub const VERIFY: u32 = 15;

const PASSED: u32 = 1;
pub const MAC: [u8; 6] = [0x42, 1, 10, 128, 0, 7];

#[derive(Clone, Copy, Debug)]
pub enum Answer {
    Status(u32),
    Silence,
}

/// Что не так с принятым кадром.
#[derive(Clone, Copy, PartialEq)]
pub enum Flaw {
    None,
    Error,
    /// Кадр в двух буферах.
    Split,
}

/// Кадр, снятый картой с кольца отправки.
struct Job {
    tag: u16,
    parts: Vec<(u64, usize)>,
    /// Содержимое, ушедшее в сеть; пусто — ещё не ушло.
    bytes: Vec<u8>,
    missed: bool,
}

impl Job {
    fn read(&self) -> Vec<u8> {
        let parts = self.parts.iter();
        parts.flat_map(|&(at, len)| dma_read(at, len)).collect()
    }
}

struct Tx {
    ring: u64,
    completions: u64,
    mask: usize,
    doorbell: usize,
    head: usize,
    tail: usize,
    jobs: VecDeque<Job>,
}

struct Rx {
    ring: u64,
    completions: u64,
    mask: usize,
    doorbell: usize,
    head: usize,
    tail: usize,
    buffers: Vec<(u16, u64)>,
}

/// Блок уведомлений: прерывание включено, есть о чём сообщить.
#[derive(Clone, Copy, Default)]
struct Notify {
    armed: bool,
    event: bool,
}

/// Кадр на разрезание: длина данных, MSS, длина заголовков.
pub type Cut = (usize, u16, u8);

pub struct GveCard {
    pub revision: u8,
    vectors: u16,
    pub mtu: u16,
    pub tx_entries: u16,
    pub rx_entries: u16,
    /// Кольцо приёма, которое драйвер выбрал сам; иначе — `rx_entries`.
    pub rx_chosen: Option<u16>,
    pub counters: u16,
    /// Описание карты вместо обычного.
    pub descriptor: Option<Vec<u8>>,
    /// Один ответ не по правилам на команду с этим кодом.
    pub faults: Vec<(u32, Answer)>,
    /// Карта выполняет сброс.
    pub resets_work: bool,
    /// Карта читает кольца отправки.
    pub transmits: bool,
    /// Карта пишет завершения отправки.
    pub completes: bool,
    /// Столько завершений отправки пропадёт.
    pub lose: usize,
    /// Номера звонков: отправка и приём каждой пары.
    pub queue_doorbells: [u32; 4],
    /// Номер звонка блока уведомлений — это и номер блока.
    pub first_irq_doorbell: u32,
    /// Карта пишет в кольца завершений что попало.
    pub liar: Option<Rng>,
    pub cuts: Vec<Cut>,
    pub commands: Vec<u32>,
    pub interrupts: u32,
    rng: Rng,
    running: bool,
    admin: u64,
    done: u32,
    resources: Option<u64>,
    notify: Vec<Notify>,
    tx: Vec<Tx>,
    rx: Vec<Rx>,
    held: BTreeSet<u16>,
    filled: BTreeSet<usize>,
    completed: BTreeSet<usize>,
    arriving: VecDeque<(Vec<u8>, Flaw)>,
    sent: Vec<Vec<u8>>,
    resets: u64,
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn register(offset: usize) -> u32 {
    u32::from_be(mmio_read(REGISTERS, offset))
}

fn set_register(offset: usize, value: u32) {
    mmio_write(REGISTERS, offset, value.to_be());
}

/// Возможность карты: номер, обязательные функции, данные.
pub fn option(id: u16, required: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(required.to_be_bytes());
    out.extend(payload);
    out
}

impl GveCard {
    /// Вставляет карту с `vectors` векторами MSI-X.
    pub fn plug(revision: u8, vectors: u16) -> Self {
        let bars = [
            Bar(0, REGISTERS, 0x1000, false),
            Bar(1, TABLE, 0x1000, false),
            Bar(2, DOORBELLS, DOORBELL_BYTES, true),
        ];
        kernel::plug(&bars, vectors, 1);
        for queues in [8, 12] {
            set_register(queues, 2);
        }
        Self {
            revision,
            vectors,
            mtu: 1460,
            tx_entries: 1024,
            rx_entries: 1024,
            rx_chosen: None,
            counters: 8,
            descriptor: None,
            faults: Vec::new(),
            resets_work: true,
            transmits: true,
            completes: true,
            lose: 0,
            queue_doorbells: [100, 101, 102, 103],
            first_irq_doorbell: 200,
            liar: None,
            cuts: Vec::new(),
            commands: Vec::new(),
            interrupts: 0,
            rng: Rng::new(u64::from(revision)),
            running: false,
            admin: 0,
            done: 0,
            resources: None,
            notify: Vec::new(),
            tx: Vec::new(),
            rx: Vec::new(),
            held: BTreeSet::new(),
            filled: BTreeSet::new(),
            completed: BTreeSet::new(),
            arriving: VecDeque::new(),
            sent: Vec::new(),
            resets: 0,
        }
    }

    pub fn is_reset(&self) -> bool {
        !self.running
    }

    pub fn arrive_flawed(&mut self, frame: Vec<u8>, flaw: Flaw) {
        self.arriving.push_back((frame, flaw));
    }

    /// Карта просит драйвер о сбросе.
    pub fn ask_for_reset(&mut self) {
        set_register(DEVICE_STATUS, WANTS_RESET);
    }

    /// Из сети больше ничего не идёт.
    pub fn stop_traffic(&mut self) {
        self.arriving.clear();
    }

    /// Драйвер звонил только в выданные ему звонки.
    pub fn check_doorbells(&self) {
        let blocks = usize::from(self.vectors);
        for index in 0..DOORBELL_BYTES as usize / 4 {
            let own = self.queue_doorbells.contains(&(index as u32))
                || (self.first_irq_doorbell as usize..)
                    .take(blocks)
                    .any(|i| i == index);
            let value = mmio_read(DOORBELLS, index * 4);
            assert!(own || value == 0, "write to doorbell {index}");
        }
    }

    /// Описание карты с возможностями `options`.
    pub fn describe(&self, options: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0; 40];
        let fields = [
            (10, self.tx_entries),
            (12, self.rx_entries),
            (14, 1),
            (16, self.mtu),
            (18, self.counters),
            (30, options.len() as u16),
        ];
        for (at, value) in fields {
            out[at..at + 2].copy_from_slice(&value.to_be_bytes());
        }
        out[24..30].copy_from_slice(&MAC);
        out.extend(options.concat());
        let total = out.len() as u16;
        out[32..34].copy_from_slice(&total.to_be_bytes());
        out
    }

    fn reset(&mut self) {
        self.resets += 1;
        self.running = false;
        self.done = 0;
        self.resources = None;
        self.notify.clear();
        self.tx.clear();
        self.rx.clear();
        self.held.clear();
        self.filled.clear();
        self.completed.clear();
        self.arriving.clear();
        set_register(ADMIN_DOORBELL, 0);
        set_register(ADMIN_EVENT, 0);
        for doorbell in self.queue_doorbells {
            if u64::from(doorbell) * 4 < DOORBELL_BYTES {
                mmio_write(DOORBELLS, doorbell as usize * 4, 0);
            }
        }
        set_register(DEVICE_STATUS, IS_RESET);
    }

    fn start(&mut self, admin: u64) {
        self.running = true;
        self.admin = admin;
        set_register(DEVICE_STATUS, 0);
    }

    fn follow_status(&mut self) {
        if self.revision == 0 {
            let page = u64::from(register(ADMIN_PFN)) * 4096;
            if page != self.admin && self.resets_work {
                if self.admin != 0 {
                    self.reset();
                }
                self.admin = page;
                if page != 0 {
                    self.start(page);
                }
            }
            return;
        }
        match register(DRIVER_STATUS) {
            RESET if self.resets_work => {
                if register(DEVICE_STATUS) & IS_RESET == 0 {
                    self.reset();
                }
            }
            RUN if !self.running => {
                assert_eq!(register(ADMIN_LENGTH) >> 16, 4096, "Admin Queue length");
                let high = u64::from(register(ADMIN_ADDR_HI)) << 32;
                self.start(high | u64::from(register(ADMIN_ADDR_LO)));
            }
            _ => {}
        }
    }

    fn follow_admin(&mut self) {
        if self.done == register(ADMIN_DOORBELL) {
            return;
        }
        let at = self.admin + u64::from(self.done % 64) * 64;
        let command = dma_read(at, 64);
        let opcode = be32(&command, 0);
        let fault = self.faults.iter().position(|f| f.0 == opcode);
        let status = match fault.map(|i| self.faults[i].1) {
            Some(Answer::Silence) => return,
            Some(Answer::Status(status)) => {
                self.faults.remove(fault.unwrap());
                status
            }
            None => self.execute(opcode, &command),
        };
        self.commands.push(opcode);
        dma_write(at + 4, &status.to_be_bytes());
        self.done += 1;
        set_register(ADMIN_EVENT, self.done);
    }

    fn execute(&mut self, opcode: u32, c: &[u8]) -> u32 {
        match opcode {
            DESCRIBE => {
                assert_eq!(be32(c, 20), 4096);
                let rda = option(4, 0, &[0; 8]);
                let usual = self.describe(&[option(1, 0, &[]), rda]);
                dma_write(be64(c, 8), self.descriptor.as_ref().unwrap_or(&usual));
            }
            VERIFY => {
                let info = dma_read(be64(c, 16), be64(c, 8) as usize);
                assert_ne!(be64(&info, 16) & wire::CAPABILITY, 0);
            }
            RESOURCES => {
                assert_eq!((be32(c, 32), c[40]), (wire::IRQ_STRIDE as u32, 3));
                let (counters, blocks) = (be64(c, 8), be64(c, 16));
                dma_write(counters, &vec![0; be32(c, 24) as usize * 4]);
                let count = be32(c, 28);
                assert!(count < u32::from(self.vectors));
                for block in 0..count {
                    let doorbell = self.first_irq_doorbell + block;
                    let at = blocks + u64::from(block) * wire::IRQ_STRIDE as u64;
                    dma_write(at, &doorbell.to_be_bytes());
                }
                self.notify = vec![Notify::default(); count as usize];
                self.resources = Some(blocks);
            }
            RSS => {
                let entries = usize::from(be16(c, 14));
                dma_read(be64(c, 16), usize::from(be16(c, 12)));
                let table = dma_read(be64(c, 24), entries * 4);
                assert!((0..entries).all(|i| be32(&table, i * 4) < 2));
            }
            CREATE_TX => {
                assert!(self.resources.is_some());
                let queue = self.tx.len();
                assert_eq!([be32(c, 8), be32(c, 36)], [queue as u32; 2]);
                let entries = usize::from(be16(c, 48));
                assert_eq!(entries, usize::from(self.tx_entries));
                let doorbell = self.queue_doorbells[2 * queue];
                dma_write(be64(c, 16), &doorbell.to_be_bytes());
                self.tx.push(Tx {
                    ring: be64(c, 24),
                    completions: be64(c, 40),
                    mask: entries - 1,
                    doorbell: doorbell as usize * 4,
                    head: 0,
                    tail: 0,
                    jobs: VecDeque::new(),
                });
            }
            CREATE_RX => {
                let queue = self.rx.len();
                let notify = queue + self.notify.len() / 2;
                assert_eq!([be32(c, 8), be32(c, 20)], [queue as u32, notify as u32]);
                let entries = usize::from(be16(c, 52));
                assert_eq!(entries, usize::from(self.rx_chosen.unwrap_or(self.rx_entries)));
                assert_eq!(usize::from(be16(c, 54)), wire::BUFFER);
                let doorbell = self.queue_doorbells[2 * queue + 1];
                dma_write(be64(c, 24), &doorbell.to_be_bytes());
                self.rx.push(Rx {
                    ring: be64(c, 40),
                    completions: be64(c, 32),
                    mask: entries - 1,
                    doorbell: doorbell as usize * 4,
                    head: 0,
                    tail: 0,
                    buffers: Vec::new(),
                });
            }
            other => panic!("unknown Admin Queue opcode {other}"),
        }
        PASSED
    }

    fn write_tx(&mut self, queue: usize, mut entry: [u8; wire::TX_COMPLETION]) {
        let q = &mut self.tx[queue];
        let generation = q.tail & (q.mask + 1) == 0;
        entry[1] = entry[1] & 0x7F | u8::from(generation) << 7;
        let at = (q.tail & q.mask) * wire::TX_COMPLETION;
        dma_write(q.completions + at as u64, &entry);
        q.tail += 1;
        self.notify[queue].event = true;
    }

    fn complete_tx(&mut self, queue: usize, kind: u16, tag: u16) {
        let mut entry = [0; wire::TX_COMPLETION];
        entry[..2].copy_from_slice(&(queue as u16 | kind << 11).to_le_bytes());
        entry[2..4].copy_from_slice(&tag.to_le_bytes());
        self.write_tx(queue, entry);
    }

    fn write_rx(&mut self, queue: usize, mut entry: [u8; wire::RX_COMPLETION]) {
        let blocks = self.notify.len() / 2;
        let q = &mut self.rx[queue];
        let generation = q.tail & (q.mask + 1) == 0;
        entry[5] = entry[5] & !0x40 | u8::from(generation) << 6;
        let at = (q.tail & q.mask) * wire::RX_COMPLETION;
        dma_write(q.completions + at as u64, &entry);
        q.tail += 1;
        self.notify[blocks + queue].event = true;
    }

    /// Пишет данные в один из буферов очереди и завершает приём.
    fn fill(&mut self, queue: usize, data: &[u8], error: bool, last: bool) -> usize {
        let q = &mut self.rx[queue];
        let (id, address) = q.buffers.swap_remove(self.rng.below(q.buffers.len()));
        self.held.remove(&id);
        dma_write(address, data);
        let mut entry = [0; wire::RX_COMPLETION];
        entry[0] = 2;
        entry[1] = u8::from(error) << 2;
        entry[4..6].copy_from_slice(&(data.len() as u16).to_le_bytes());
        entry[8] = 8 | u8::from(last) << 1;
        entry[12..14].copy_from_slice(&id.to_le_bytes());
        self.write_rx(queue, entry);
        usize::from(id)
    }

    fn follow_tx(&mut self, queue: usize) {
        while self.transmits {
            let q = &self.tx[queue];
            let doorbell = mmio_read(DOORBELLS, q.doorbell) as usize;
            assert!(doorbell <= q.mask);
            if q.head & q.mask == doorbell {
                break;
            }
            self.fetch_tx(queue);
        }
        // Кадры уходят по порядку, завершаются — в любом.
        for job in &mut self.tx[queue].jobs {
            if job.bytes.is_empty() {
                job.bytes = job.read();
                self.sent.push(job.bytes.clone());
            }
        }
        for _ in 0..16 {
            let count = self.tx[queue].jobs.len();
            if count == 0 || !self.completes {
                break;
            }
            let at = self.rng.below(count.min(8));
            let job = &mut self.tx[queue].jobs[at];
            assert!(job.bytes == job.read(), "a frame changed under the card");
            let tag = job.tag;
            if !job.missed && self.rng.below(16) == 0 {
                job.missed = true;
                // Пропуск бывает и вторым видом: 2 со старшим битом тега.
                match self.rng.below(2) {
                    0 => self.complete_tx(queue, 1, tag),
                    _ => self.complete_tx(queue, 2, tag | 1 << 15),
                }
                continue;
            }
            let kind = if job.missed { 3 } else { 2 };
            self.tx[queue].jobs.remove(at);
            if self.lose > 0 {
                self.lose -= 1;
                continue;
            }
            self.complete_tx(queue, kind, tag);
            self.completed.insert(usize::from(tag));
            if self.rng.below(16) == 0 {
                let head = self.tx[queue].head as u16;
                self.complete_tx(queue, 4, head);
            }
        }
    }

    /// Снимает с кольца один кадр.
    fn fetch_tx(&mut self, queue: usize) {
        let q = &mut self.tx[queue];
        let mut job = Job {
            tag: 0,
            parts: Vec::new(),
            bytes: Vec::new(),
            missed: false,
        };
        let mut cut = None;
        loop {
            let at = (q.head & q.mask) * wire::TX;
            let d = dma_read(q.ring + at as u64, wire::TX);
            q.head += 1;
            match d[8] & 0x1F {
                0x05 => {
                    assert!(cut.is_none() && job.parts.is_empty() && d[8] & 0x20 != 0);
                    let payload =
                        usize::from(d[0]) | usize::from(d[1]) << 8 | usize::from(d[2]) << 16;
                    cut = Some((payload, le16(&d, 4), d[6]));
                }
                0x0C => {
                    let address = u64::from_le_bytes(d[..8].try_into().unwrap());
                    let (tag, len) = (le16(&d, 12), usize::from(le16(&d, 14)));
                    assert!(
                        job.parts.is_empty() || job.tag == tag,
                        "a frame with two tags"
                    );
                    assert!((1..1 << 14).contains(&len));
                    job.tag = tag;
                    job.parts.push((address, len));
                    if d[8] & 0x20 != 0 {
                        break;
                    }
                }
                other => panic!("descriptor type {other:#x}"),
            }
            assert!(q.head & q.mask != mmio_read(DOORBELLS, q.doorbell) as usize);
        }
        self.cuts.extend(cut);
        q.jobs.push_back(job);
    }

    fn follow_rx(&mut self) {
        for queue in 0..self.rx.len() {
            let q = &mut self.rx[queue];
            let doorbell = mmio_read(DOORBELLS, q.doorbell) as usize;
            assert!(doorbell <= q.mask && doorbell % 8 == 0);
            while q.head & q.mask != doorbell {
                let at = (q.head & q.mask) * wire::RX;
                let d = dma_read(q.ring + at as u64, wire::RX);
                q.head += 1;
                let id = le16(&d, 0);
                let address = u64::from_le_bytes(d[8..16].try_into().unwrap());
                let new = self.held.insert(id);
                assert!(new || self.liar.is_some(), "buffer {id} was given twice");
                q.buffers.push((id, address));
            }
        }
        for _ in 0..16 {
            let Some((frame, flaw)) = self.arriving.front() else {
                break;
            };
            let queue = usize::from(frame[35]) % self.rx.len();
            // Без буфера настоящая карта кадр отбросит; здесь он ждёт.
            if self.rx[queue].buffers.len() < 2 {
                break;
            }
            let (frame, flaw) = (frame.clone(), *flaw);
            self.arriving.pop_front();
            if flaw == Flaw::Split {
                self.fill(queue, &frame, false, false);
            }
            let id = self.fill(queue, &frame, flaw == Flaw::Error, true);
            // Негодный кадр драйвер возвращает карте сам.
            if flaw == Flaw::None {
                self.filled.insert(id);
            }
        }
    }

    fn lie(&mut self, rng: &mut Rng) {
        let queue = rng.below(self.tx.len());
        let other = if rng.below(8) == 0 { 1 } else { 0 };
        if rng.below(2) == 0 {
            let id = rng.next() as u16;
            let tag = rng.pick(&[0, 1, 255, 256, 1023, 1024, u16::MAX, id % 256, id]);
            let kind = rng.pick(&[2, 2, 2, 3, 1, 4, 0, 7]);
            let mut entry = [0; 8];
            let flags = (queue as u16 ^ other) | kind << 11;
            entry[..2].copy_from_slice(&flags.to_le_bytes());
            entry[2..4].copy_from_slice(&tag.to_le_bytes());
            self.write_tx(queue, entry);
            return;
        }
        let mut entry = [0; wire::RX_COMPLETION];
        if rng.below(4) == 0 {
            entry.fill_with(|| rng.next() as u8);
        }
        let id = rng.next() as u16;
        let index = rng.pick(&[0, 1, 959, 960, 1024, u16::MAX, id % 960, id % 960, id]);
        let mtu = self.mtu;
        let sizes = [0, 13, 14, mtu + 14, mtu + 15, 2048, 2049, 0x3FFF, id % 2048];
        entry[0] = rng.pick(&[1, 2, 2, 2, 0, 0xF]);
        entry[4..6].copy_from_slice(&rng.pick(&sizes).to_le_bytes());
        entry[8] = rng.pick(&[2, 2, 0x0A, 0, 6, 0xFF]);
        entry[12..14].copy_from_slice(&index.to_le_bytes());
        self.write_rx(queue, entry);
    }

    fn follow_notify(&mut self) {
        for block in 0..self.notify.len() {
            let at = (self.first_irq_doorbell as usize + block) * 4;
            if at as u64 >= DOORBELL_BYTES {
                return;
            }
            // Прочитанная запись стирается: одинаковые звонки видны порознь.
            let written = mmio_read(DOORBELLS, at);
            mmio_write(DOORBELLS, at, 0);
            let notify = &mut self.notify[block];
            notify.armed |= written & 1 != 0;
            if notify.armed && notify.event {
                *notify = Notify::default();
                self.interrupts += 1;
            }
        }
    }
}

impl Card for GveCard {
    fn step(&mut self, _now: u64) {
        self.follow_status();
        if !self.running || !kernel::bus_master() {
            return;
        }
        self.follow_admin();
        let outside = |&d: &u32| u64::from(d) * 4 >= DOORBELL_BYTES;
        let unusable = self.queue_doorbells.iter().any(outside);
        if self.tx.is_empty() || self.tx.len() != self.rx.len() || unusable {
            return;
        }
        for queue in 0..self.tx.len() {
            self.follow_tx(queue);
        }
        self.follow_rx();
        if let Some(mut rng) = self.liar.take() {
            for _ in 0..rng.below(4) {
                self.lie(&mut rng);
            }
            self.liar = Some(rng);
        }
        self.follow_notify();
    }

    fn deliver(&mut self) {
        if self.interrupts > 0 && kernel::interrupts() == (false, true) {
            self.interrupts = 0;
            crate::gve::interrupt();
            #[cfg(feature = "gve-ap")]
            crate::gve::interrupt_on_ap();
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
        self.arrive_flawed(frame, Flaw::None);
    }

    fn sent(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.sent)
    }
}
