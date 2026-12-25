//! Место адаптера сети (`net/device.rs`): владеет буферами, отдаёт их карте и
//! следит, что каждый возвращается один раз и не раньше срока.

use crate::kernel::{self, memory, time};
use crate::net::QUEUE_SIZE;
use crate::net::nic::{Nic, TxOffload};
use std::cell::{RefCell, RefMut};
use std::collections::VecDeque;
use std::rc::Rc;

/// Буферы отправки: кадр на разрезание вместе с заголовками.
pub const TX_CELL: usize = 48 * 1024;
const ETHERNET: usize = 14;
/// Кадров за опрос.
const RX_BUDGET: usize = 64;
/// Часов на вызов драйвера: сеть под замком с выключенными прерываниями, и
/// ждать карту на месте нельзя.
const MAX_READS: u64 = 64;

/// Что модель карты рассказывает о своей стороне обмена.
pub trait Card {
    fn step(&mut self, now: u64);
    /// Доставляет прерывания: ядро их разрешает между опросами.
    fn deliver(&mut self) {}
    /// Законченных сбросов: до сброса память у карты.
    fn resets(&self) -> u64;
    /// Карта написала завершение отправки `id`; спрашивают один раз.
    fn took_tx(&mut self, id: usize) -> bool;
    /// Карта написала завершение приёма в буфер `id`; спрашивают один раз.
    fn filled(&mut self, id: usize) -> bool;
    /// Кадр пришёл из сети.
    fn arrive(&mut self, frame: Vec<u8>);
    /// Кадры, ушедшие в сеть с прошлого вопроса.
    fn sent(&mut self) -> Vec<Vec<u8>>;
}

/// Буфер у самого края своего блока: запись за край портит чужую страницу.
struct Buffer {
    phys: u64,
    len: usize,
}

impl Buffer {
    fn new(len: usize) -> Self {
        let pages = len.div_ceil(4096) as u64;
        let start = memory::alloc_frames(pages).expect("test memory");
        let phys = start + pages * 4096 - len as u64;
        Self { phys, len }
    }

    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: блок принадлежит буферу и живёт до следующей машины.
        unsafe {
            std::slice::from_raw_parts_mut(memory::phys_to_virt(self.phys) as *mut u8, self.len)
        }
    }
}

pub struct Rig<C: Card> {
    pub nic: Nic,
    card: Rc<RefCell<C>>,
    rx: Vec<Buffer>,
    rx_lent: Vec<bool>,
    /// Принятые, но ещё не возвращённые карте буферы.
    kept: VecDeque<usize>,
    /// Сколько их держать.
    pub keep: usize,
    tx: Vec<Buffer>,
    /// Сбросов карты к моменту отправки; `None` — буфер свободен.
    tx_lent: Vec<Option<u64>>,
    /// Принятые кадры.
    pub got: Vec<Vec<u8>>,
    /// Карта пишет только правду: буфер без её завершения вернуться не может.
    pub honest: bool,
}

/// Включает модель и открывает карту.
pub fn open<C: Card + 'static>(
    card: C,
    open: impl FnOnce() -> Result<Nic, &'static str>,
) -> (Rc<RefCell<C>>, Result<Nic, &'static str>) {
    let card = Rc::new(RefCell::new(card));
    let device = card.clone();
    kernel::attach(Box::new(move |now| device.borrow_mut().step(now)));
    kernel::begin_call();
    (card, open())
}

impl<C: Card> Rig<C> {
    pub fn new(card: Rc<RefCell<C>>, nic: Nic) -> Self {
        let buffers = |count, len| (0..count).map(|_| Buffer::new(len)).collect::<Vec<_>>();
        let count = nic.rx_count();
        let mut rig = Self {
            card,
            rx: buffers(count, nic.mtu() + ETHERNET),
            rx_lent: vec![false; count],
            kept: VecDeque::new(),
            keep: 0,
            tx: buffers(QUEUE_SIZE, TX_CELL),
            tx_lent: vec![None; QUEUE_SIZE],
            got: Vec::new(),
            honest: true,
            nic,
        };
        for index in 0..count {
            rig.post_rx(index);
        }
        rig.call(Nic::flush);
        rig
    }

    pub fn card(&self) -> RefMut<'_, C> {
        self.card.borrow_mut()
    }

    fn call<R>(&mut self, f: impl FnOnce(&mut Nic) -> R) -> R {
        kernel::begin_call();
        let result = f(&mut self.nic);
        let reads = kernel::reads();
        assert!(reads <= MAX_READS, "the driver waited in place: {reads}");
        result
    }

    fn post_rx(&mut self, index: usize) {
        assert!(!std::mem::replace(&mut self.rx_lent[index], true));
        let buffer = self.rx[index].bytes().as_mut_ptr();
        let len = self.rx[index].len;
        // SAFETY: буфер не используется, пока карта его не вернёт.
        self.call(|n| unsafe { n.rx_post(index, std::slice::from_raw_parts_mut(buffer, len)) });
    }

    fn receive(&mut self) -> bool {
        let Some(index) = self.call(Nic::rx_next) else {
            return false;
        };
        assert!(
            std::mem::take(&mut self.rx_lent[index]),
            "receive buffer {index} came back twice"
        );
        assert!(
            !self.honest || self.card().filled(index),
            "receive buffer {index} came back without a frame"
        );
        let buffer = self.rx[index].bytes().as_mut_ptr();
        let len = self.rx[index].len;
        // SAFETY: буфер вернулся от карты.
        let bytes = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
        // SAFETY: тот же буфер, что был в `post_rx`.
        let (start, len) = self.call(|n| unsafe { n.rx_finish(index, bytes) });
        // Адаптер режет буфер по этим границам.
        let frame = &bytes[start..start + len];
        if len > 0 {
            self.got.push(frame.to_vec());
        }
        self.kept.push_back(index);
        true
    }

    fn reap(&mut self) {
        while let Some(index) = self.call(Nic::tx_next) {
            let posted = self.tx_lent[index]
                .take()
                .unwrap_or_else(|| panic!("transmit buffer {index} came back twice"));
            if self.honest {
                let mut card = self.card();
                let returned = card.took_tx(index) || card.resets() > posted;
                assert!(returned, "transmit buffer {index} came back too early");
            }
            let buffer = self.tx[index].bytes();
            // SAFETY: тот же буфер, что был в `send`.
            unsafe { self.nic.tx_finish(index, buffer) };
            // Карта, которая ещё читает буфер, отправит мусор.
            self.tx[index].bytes()[..64].fill(0xEE);
        }
    }

    /// Один опрос сети; за ним проходит `us`.
    pub fn poll(&mut self, us: u64) {
        for _ in 0..RX_BUDGET {
            if !self.receive() {
                break;
            }
            while self.kept.len() > self.keep {
                let index = self.kept.pop_front().unwrap();
                self.post_rx(index);
            }
        }
        self.reap();
        self.call(Nic::flush);
        time::advance(us);
        self.card().deliver();
    }

    /// Опросы раз в `every` мкс, пока не пройдёт `us`.
    pub fn run(&mut self, us: u64, every: u64) {
        let end = time::now() + us;
        while time::now() < end {
            self.poll(every);
        }
    }

    /// Опросы раз в миллисекунду, пока не выполнится условие, но не дольше `us`.
    #[track_caller]
    pub fn wait(&mut self, us: u64, what: &str, mut ready: impl FnMut(&mut Self) -> bool) {
        let end = time::now() + us;
        while !ready(self) {
            assert!(time::now() < end, "timed out: {what}");
            self.poll(1_000);
        }
    }

    /// Ставит кадр. `false` — места нет.
    pub fn send(&mut self, frame: &[u8], offload: Option<TxOffload>) -> bool {
        self.reap();
        let free = self.tx_lent.iter().position(Option::is_none);
        let Some(index) = free.filter(|_| self.nic.can_send()) else {
            return false;
        };
        let epoch = self.card().resets();
        let buffer = &mut self.tx[index].bytes()[..frame.len()];
        buffer.copy_from_slice(frame);
        let (at, len) = (buffer.as_mut_ptr(), buffer.len());
        // SAFETY: буфер не используется, пока карта его не вернёт.
        let posted = self.call(|n| unsafe {
            n.tx_post(index, std::slice::from_raw_parts_mut(at, len), offload)
        });
        if posted {
            self.tx_lent[index] = Some(epoch);
        }
        // Карта могла увидеть звонок сразу, не дожидаясь конца опроса.
        time::advance(0);
        posted
    }

    pub fn tx_in_flight(&self) -> usize {
        self.tx_lent.iter().flatten().count()
    }

    /// Карта и драйвер меняются кадрами в обе стороны без потерь.
    #[track_caller]
    pub fn check_exchange(&mut self, rng: &mut Rng, frames: usize) {
        let mtu = self.nic.mtu();
        self.got.clear();
        self.card().sent();
        let (mut out, mut sent, mut input) = (Vec::new(), Vec::new(), Vec::new());
        for turn in 0.. {
            assert!(
                turn < 100 * frames + 1_000,
                "frames are stuck: {} of {frames} sent, {} received, {} in flight",
                sent.len(),
                self.got.len(),
                self.tx_in_flight()
            );
            for _ in 0..rng.below(24) {
                if input.len() < frames {
                    let frame = random_frame(rng, input.len(), mtu);
                    self.card().arrive(frame.clone());
                    input.push(frame);
                }
                if out.len() < frames {
                    let frame = random_frame(rng, out.len(), mtu);
                    if self.send(&frame, None) {
                        out.push(frame);
                    }
                }
            }
            let us = 1 + rng.below(60) as u64;
            self.poll(us);
            sent.extend(self.card().sent());
            if [sent.len(), self.got.len()] == [frames; 2] && self.tx_in_flight() == 0 {
                break;
            }
        }
        same_frames(&out, &sent);
        same_frames(&input, &self.got);
    }
}

/// Порядок хранится внутри потока: потоки могли разойтись по очередям.
#[track_caller]
fn same_frames(want: &[Vec<u8>], got: &[Vec<u8>]) {
    let flow = |frames: &[Vec<u8>], flow| {
        let of = |f: &&Vec<u8>| f[PORT] == flow;
        frames.iter().filter(of).cloned().collect::<Vec<_>>()
    };
    assert_eq!(want.len(), got.len());
    for id in 0..FLOWS as u8 {
        let (want, got) = (flow(want, id), flow(got, id));
        assert_eq!(want.len(), got.len(), "frames of flow {id}");
        for (n, (want, got)) in want.iter().zip(&got).enumerate() {
            assert!(want == got, "frame {n} of flow {id} is damaged");
        }
    }
}

const FLOWS: usize = 8;
const PORT: usize = 35;
/// Заголовки Ethernet, IPv4 и TCP.
pub const HEADERS: usize = 54;

/// Кадр TCP по IPv4 длиной `len` с номером `number`; поток — по номеру.
pub fn frame(rng: &mut Rng, number: usize, len: usize) -> Vec<u8> {
    let words = (0..len.div_ceil(4)).flat_map(|_| (rng.next() as u32).to_le_bytes());
    let mut frame: Vec<u8> = words.collect();
    frame.truncate(len);
    frame[..12].copy_from_slice(b"\x02card\x00\x02peer\x00");
    frame[12..15].copy_from_slice(&[8, 0, 0x45]);
    (frame[20], frame[21], frame[23]) = (0, 0, 6);
    frame[26..34].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    frame[34..38].copy_from_slice(&[1, (number % FLOWS) as u8, 0, 80]);
    frame[38..42].copy_from_slice(&(number as u32).to_be_bytes());
    frame[46] = 5 << 4;
    frame
}

/// Кадр случайной длины, чаще — крайней.
fn random_frame(rng: &mut Rng, number: usize, mtu: usize) -> Vec<u8> {
    let len = match rng.below(4) {
        0 => HEADERS,
        1 => mtu + ETHERNET,
        _ => HEADERS + rng.below(mtu + ETHERNET - HEADERS),
    };
    frame(rng, number, len)
}

/// Повторяемый генератор (xorshift64*).
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }

    pub fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }

    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// Прогон на каждом зерне, каждый — на новой машине. Одно зерно —
/// `WSOS_NIC_SEED=N`.
pub fn seeds(count: u64, run: impl Fn(&mut Rng)) {
    struct Seed(u64);
    impl Drop for Seed {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("failed with WSOS_NIC_SEED={}", self.0);
            }
        }
    }
    let only = std::env::var("WSOS_NIC_SEED").ok();
    let only = only.map(|s| s.parse::<u64>().expect("WSOS_NIC_SEED is a number"));
    let all = only.map_or(0..count, |seed| seed..seed + 1);
    for seed in all {
        let seed = Seed(seed);
        kernel::boot();
        run(&mut Rng::new(seed.0));
        kernel::check_memory();
    }
}
