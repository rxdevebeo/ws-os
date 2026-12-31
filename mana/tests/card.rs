//! The driver against a model of the card: the model reads the queues from
//! memory by the layout of the hardware, not through the code of the driver.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use wsos_mana::control::{Control, News};
use wsos_mana::port::{FRAMES, Offload, Queue};
use wsos_mana::queue::{Cut, Piece};
use wsos_mana::{Card, Memory, PAGE};

const DOORBELLS: u64 = 0x10_0000;
const SHARED: u64 = 0x8_0000;
const SIZE: u64 = 0x20_0000;
const KEY: u32 = 0x77;
const MAC: [u8; 6] = [2, 0, 0, 1, 2, 3];
const PORT: u64 = 0xabcd_0001;

type Ram = Rc<RefCell<Vec<u64>>>;

struct Pages {
    ram: Ram,
    at: usize,
    size: usize,
}

impl Memory for Pages {
    fn phys(&self) -> u64 {
        self.at as u64
    }
    fn size(&self) -> usize {
        self.size
    }
    fn load(&self, index: usize) -> u64 {
        assert!(index * 8 < self.size);
        self.ram.borrow()[self.at / 8 + index]
    }
    fn store(&self, index: usize, value: u64) {
        assert!(index * 8 < self.size);
        self.ram.borrow_mut()[self.at / 8 + index] = value;
    }
}

/// Where a queue lies: its pages and what the card has done with it.
#[derive(Clone, Default, Debug)]
struct Ring {
    pages: Vec<u64>,
    /// Entries written, or bytes read.
    done: u64,
    /// Last value of the doorbell without the number.
    bell: u64,
    armed: bool,
    /// Queue that gets what comes out of this one.
    next: u32,
}

/// Frame, the first word of its parameters, headers and segment for cutting.
type Sent = (Vec<u8>, u64, Option<(u8, u16)>);

#[derive(Default)]
struct State {
    shared: [u32; 8],
    rings: HashMap<(char, u32), Ring>,
    regions: HashMap<u64, Vec<u64>>,
    receiving: Option<u32>,
    interrupts: Vec<u32>,
    sent: Vec<Sent>,
    numbers: u32,
    up: bool,
    now: u64,
    /// The status of an answer to this kind of command.
    refuse: Option<(u32, u32)>,
    /// The card does not answer commands.
    silent: bool,
    offset: u16,
    /// Completion of the next frame.
    verdict: u8,
}

#[derive(Clone)]
struct Model {
    ram: Ram,
    free: Rc<Cell<usize>>,
    state: Rc<RefCell<State>>,
}

impl Model {
    fn new() -> Self {
        let state = State { numbers: 24, offset: 5, verdict: 32, ..State::default() };
        Self {
            ram: Rc::new(RefCell::new(vec![0; 256 * PAGE / 8])),
            free: Rc::new(Cell::new(PAGE)),
            state: Rc::new(RefCell::new(state)),
        }
    }

    fn bytes(&self, at: u64, len: usize) -> Vec<u8> {
        let ram = self.ram.borrow();
        (at as usize..at as usize + len).map(|i| ram[i / 8].to_le_bytes()[i % 8]).collect()
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        let mut ram = self.ram.borrow_mut();
        for (i, byte) in bytes.iter().enumerate() {
            let i = at as usize + i;
            let mut word = ram[i / 8].to_le_bytes();
            word[i % 8] = *byte;
            ram[i / 8] = u64::from_le_bytes(word);
        }
    }

    fn ring_bytes(&self, ring: &Ring, at: u64, len: usize) -> Vec<u8> {
        let size = (ring.pages.len() * PAGE) as u64;
        (0..len as u64)
            .flat_map(|i| {
                let at = (at + i) % size;
                self.bytes(ring.pages[at as usize / PAGE] + at % PAGE as u64, 1)
            })
            .collect()
    }

    /// Writes an entry of `N` bytes with the bits of the round.
    fn write(&self, state: &mut State, key: (char, u32), mut entry: Vec<u8>) {
        let ring = state.rings.get_mut(&key).unwrap();
        let size = ring.pages.len() * PAGE;
        let count = (size / entry.len()) as u64;
        let limit = count * 8;
        // The driver has told how far it is: the queue is not overrun.
        let used = (ring.done + count + limit - ring.bell) % limit;
        assert!(used < count, "{key:?} is overrun: {ring:?}");
        let last = entry.len() - 1;
        entry[last] = entry[last] & 0x1f | (((ring.done / count + 1) % 8) as u8) << 5;
        let at = (ring.done % count) as usize * entry.len();
        let phys = ring.pages[at / PAGE] + (at % PAGE) as u64;
        ring.done += 1;
        let (armed, next) = (std::mem::take(&mut ring.armed), ring.next);
        self.put(phys, &entry);
        if armed && key.0 == 'c' {
            self.event(state, next, 3, key.1);
        } else if armed && key.0 == 'e' {
            state.interrupts.push(next);
        }
    }

    fn event(&self, state: &mut State, queue: u32, kind: u8, data: u32) {
        let mut entry = vec![0; 16];
        entry[..4].copy_from_slice(&data.to_le_bytes());
        entry[12] = kind;
        self.write(state, ('e', queue), entry);
    }

    fn complete(&self, state: &mut State, queue: (char, u32), head: &[u8]) {
        let to = state.rings[&queue].next;
        let mut entry = vec![0; 64];
        entry[..head.len()].copy_from_slice(head);
        let end = queue.1 | u32::from(queue.0 == 's') << 24;
        entry[60..].copy_from_slice(&end.to_le_bytes());
        self.write(state, ('c', to), entry);
    }

    /// Takes the next entry of a work queue: parameters and pieces of memory.
    #[allow(clippy::type_complexity)]
    fn work(
        &self,
        state: &mut State,
        key: (char, u32),
    ) -> Option<(Vec<u64>, Vec<(u64, u32)>, u64)> {
        let ring = &state.rings[&key];
        if ring.done == ring.bell {
            return None;
        }
        let head = self.ring_bytes(ring, ring.done, 8);
        let head = u64::from_le_bytes(head.try_into().unwrap());
        let pieces = (head >> 32 & 0xff) as usize;
        let parameters = match head >> 40 & 7 {
            2 => 1,
            6 => 3,
            _ => panic!("bad entry {head:#x}"),
        };
        let first = (8 + parameters * 8usize).next_multiple_of(16);
        let len = (first + pieces * 16).next_multiple_of(32);
        let entry = self.ring_bytes(ring, ring.done, len);
        let word = |i: usize| u64::from_le_bytes(entry[i * 8..][..8].try_into().unwrap());
        let parameters = (1..=parameters).map(word).collect();
        let pieces = (0..pieces)
            .map(|i| {
                let what = word(first / 8 + 2 * i + 1);
                assert_eq!(what as u32, KEY);
                (word(first / 8 + 2 * i), (what >> 32) as u32)
            })
            .collect();
        state.rings.get_mut(&key).unwrap().done += len as u64;
        Some((parameters, pieces, head))
    }

    fn establish(&self, state: &mut State) {
        let bytes: Vec<u8> = state.shared.iter().flat_map(|w| w.to_le_bytes()).collect();
        let page = |i: usize| {
            let mut number = [0; 8];
            number[..6].copy_from_slice(&bytes[6 * i..6 * i + 6]);
            vec![u64::from_le_bytes(number) * PAGE as u64]
        };
        let ring = |i, next, bell| Ring { pages: page(i), next, bell, ..Ring::default() };
        state.rings.insert(('e', 7), Ring { armed: true, ..ring(0, 0, 256) });
        state.rings.insert(('c', 8), ring(1, 7, 64));
        state.rings.insert(('r', 9), ring(2, 8, 0));
        state.rings.insert(('s', 10), ring(3, 8, 0));
        state.up = true;
        self.event(state, 7, 129, 7 | 3 << 16);
        for (kind, value) in [(1, 8), (2, 9), (3, 10), (4, 1), (8, 0x55), (9, KEY)] {
            self.event(state, 7, 130, kind << 24 | value);
        }
        self.event(state, 7, 131, 0);
    }

    /// Body of the answer, or a status.
    fn command(&self, state: &mut State, message: &[u8]) -> Result<Vec<u8>, u32> {
        let word = |at: usize| u32::from_le_bytes(message[at..at + 4].try_into().unwrap());
        let wide = |at: usize| u64::from_le_bytes(message[at..at + 8].try_into().unwrap());
        let kind = word(4);
        assert_eq!(word(12) as usize, message.len());
        assert_eq!(word(20), kind);
        if let Some((refused, status)) = state.refuse
            && refused == kind
        {
            return Err(status);
        }
        let unit = word(32);
        assert_eq!(unit, if kind <= 3 { 1 } else { 2 | 3 << 16 });
        let words = |w: &[u32]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>();
        let mut number = || {
            state.numbers += 1;
            state.numbers
        };
        Ok(match kind {
            1 => {
                assert_eq!((message.len(), wide(40), wide(48)), (640, 1, 1));
                if word(96) != 0x30 {
                    return Err(0xc000_00bb);
                }
                assert_eq!(&message[128..133], b"WS-OS");
                words(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            }
            3 => words(&[2, 0, 1, 2 | 3 << 16]),
            4 => words(&[0x55, KEY, 6]),
            5 => Vec::new(),
            25 => {
                let pages = word(56) as usize;
                assert_eq!((wide(40), pages), ((pages * PAGE) as u64, word(60) as usize));
                let list: Vec<u64> = (0..pages).map(|i| wide(64 + 8 * i)).collect();
                let region = u64::from(number()) | 1 << 40;
                state.regions.insert(region, list);
                region.to_le_bytes().to_vec()
            }
            12 => {
                assert_eq!((word(40), word(48), word(52)), (4, 0x55, 6));
                let pages = state.regions.remove(&wide(56)).unwrap();
                assert_eq!(word(68) as usize, pages.len() * PAGE);
                let (bell, next) = (u64::from(word(68)) / 16, word(76));
                let id = number();
                state.rings.insert(('e', id), Ring { pages, next, bell, ..Ring::default() });
                words(&[id])
            }
            13 => {
                state.rings.remove(&('e', word(44))).unwrap();
                Vec::new()
            }
            0x2_0001 => {
                assert_eq!(message[24], 4);
                words(&[0, 0, 0, 0, 0, 0, 0, 0, 2, 64, 1514, 1000])
            }
            0x2_0008 => {
                let mac = [if word(40) == 1 { 2 } else { 4 }, 0, 0, 1, 2, 3, 0, 0];
                let mut answer = words(&[16, 16, 64, 0]);
                answer.extend(mac);
                answer.extend((PORT - 1 + u64::from(word(40))).to_le_bytes());
                answer
            }
            0x2_0003 => {
                assert_eq!((wide(40), word(48), word(52)), (PORT, 0x55, 6));
                words(&[state.offset.into()])
            }
            0x2_0004 => {
                let direction = if word(48) == 1 { 's' } else { 'r' };
                assert_eq!(wide(40), PORT);
                let (id, to) = (number(), number());
                let pages = state.regions.remove(&wide(56)).unwrap();
                assert_eq!(word(72) as usize, pages.len() * PAGE);
                state.rings.insert((direction, id), Ring { pages, next: to, ..Ring::default() });
                let pages = state.regions.remove(&wide(64)).unwrap();
                assert_eq!(word(76) as usize, pages.len() * PAGE);
                let (bell, next) = (u64::from(word(76)) / 64, word(84));
                state.rings.insert(('c', to), Ring { pages, next, bell, ..Ring::default() });
                words(&[id, to, id, 9])
            }
            0x2_0005 => {
                let direction = if word(40) == 1 { 's' } else { 'r' };
                let ring = state.rings.remove(&(direction, word(48))).unwrap();
                state.rings.remove(&('c', ring.next)).unwrap();
                Vec::new()
            }
            0x2_0007 => {
                assert_eq!(wide(40), PORT);
                if word(52) == 0 {
                    state.receiving = None;
                } else {
                    let queue = wide(64);
                    assert_eq!((message[48], message[50], message.len()), (64, 112, 112 + 512));
                    assert!((0..64).all(|i| wide(112 + 8 * i) == queue));
                    assert_eq!(&message[60..64], [1, 0, 1, 0]);
                    state.receiving = Some(queue as u32);
                }
                Vec::new()
            }
            other => panic!("unknown command {other:#x}"),
        })
    }

    /// Does everything the driver has rung for.
    fn run(&self) {
        let state = &mut *self.state.borrow_mut();
        state.now += 1;
        if !state.up {
            return;
        }
        while !state.silent
            && let Some((parameters, pieces, _)) = self.work(state, ('s', 10))
        {
            assert_eq!(parameters, [0, 0, 8 | 10 << 32]);
            let [(at, len)] = pieces[..] else { panic!() };
            let message = self.bytes(at, len as usize);
            let answer = self.command(state, &message);
            self.complete(state, ('s', 10), &[]);
            let (_, page, _) = self.work(state, ('r', 9)).expect("no page for the answer");
            let mut bytes = vec![0; 8];
            bytes.extend(&message[24..28]);
            bytes.extend([0; 4]);
            bytes[4..8].copy_from_slice(&message[4..8]);
            bytes.extend(&message[32..40]);
            bytes.extend(answer.as_ref().err().copied().unwrap_or(0).to_le_bytes());
            bytes.extend([0; 4]);
            bytes.extend(answer.unwrap_or_default());
            self.put(page[0].0, &bytes);
            self.complete(state, ('r', 9), &[]);
        }
        let queues: Vec<u32> =
            state.rings.keys().filter(|k| k.0 == 's' && k.1 != 10).map(|k| k.1).collect();
        for queue in queues {
            while let Some((parameters, pieces, head)) = self.work(state, ('s', queue)) {
                let frame = pieces.iter().flat_map(|p| self.bytes(p.0, p.1 as usize)).collect();
                let cut = (head >> 43 & 1 != 0)
                    .then_some(((head >> 24) as u8, (head >> 48 & 0x3fff) as u16));
                if let Some((headers, _)) = cut {
                    assert_eq!(pieces[0].1, headers.into());
                }
                let short = parameters[0];
                assert_eq!(short >> 8 & 0xff_ffff, state.rings[&('s', queue)].next.into());
                let offset = match short & 3 {
                    0 => short >> 56,
                    _ => parameters[1] >> 48 & 0xfff,
                };
                assert_eq!(offset, state.offset.into());
                state.sent.push((frame, short, cut));
                let verdict = state.verdict;
                self.complete(state, ('s', queue), &[verdict]);
            }
        }
    }

    /// A frame from the network. `false` — no buffer for it.
    fn arrive(&self, frame: &[u8], flags: u32, kind: u8) -> bool {
        let state = &mut *self.state.borrow_mut();
        let queue = ('r', state.receiving.expect("receiving is off"));
        let Some((_, pieces, _)) = self.work(state, queue) else {
            return false;
        };
        self.put(pieces[0].0, &frame[..frame.len().min(pieces[0].1 as usize)]);
        let mut head = vec![kind, 0, 0, 0];
        head.extend(flags.to_le_bytes());
        head.extend((frame.len() as u16).to_le_bytes());
        self.complete(state, queue, &head);
        true
    }
}

impl Card for Model {
    type Memory = Pages;

    fn memory(&self, pages: usize) -> Option<Pages> {
        let at = self.free.replace(self.free.get() + pages * PAGE);
        assert!(self.free.get() <= 256 * PAGE);
        Some(Pages { ram: self.ram.clone(), at, size: pages * PAGE })
    }

    fn size(&self) -> u64 {
        SIZE
    }

    fn read(&self, at: u64) -> u32 {
        match at {
            0 => 1 << 24,
            8 => DOORBELLS as u32,
            16 => PAGE as u32,
            24 => SHARED as u32,
            32 => 32,
            SHARED.. if at < SHARED + 32 => self.state.borrow().shared[(at - SHARED) as usize / 4],
            _ => 0,
        }
    }

    fn write(&self, at: u64, value: u32) {
        let state = &mut *self.state.borrow_mut();
        state.shared[(at - SHARED) as usize / 4] = value;
        if at == SHARED + 28 {
            match value & 7 {
                1 => self.establish(state),
                2 => state.up = false,
                _ => panic!(),
            }
            state.shared[7] = value | 1 << 7;
        }
    }

    fn ring(&self, at: u64, value: u64) {
        let state = &mut *self.state.borrow_mut();
        let page = (at - DOORBELLS) / PAGE as u64;
        let kind = match at % PAGE as u64 {
            0 => 's',
            0x400 => 'r',
            0x800 => 'c',
            0xff8 => 'e',
            _ => panic!(),
        };
        let number = value as u32 & 0xff_ffff;
        assert_eq!(page, if number < 24 { 3 } else { 6 });
        let ring = state.rings.get_mut(&(kind, number)).expect("doorbell of no queue");
        if kind == 's' || kind == 'r' {
            // The counter of the model is wider.
            ring.bell += u64::from(((value >> 32) as u32).wrapping_sub(ring.bell as u32));
            return;
        }
        ring.bell = value >> 32 & 0x7fff_ffff;
        ring.armed = value >> 63 != 0;
        let size = if kind == 'c' { 64 } else { 16 };
        let count = (ring.pages.len() * PAGE / size) as u64;
        let behind = (ring.done + count) % (count * 8) != ring.bell;
        if ring.armed && behind {
            ring.armed = false;
            let next = ring.next;
            match kind {
                'c' => self.event(state, next, 3, number),
                _ => state.interrupts.push(next),
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.state.borrow().now
    }

    fn pause(&self) -> impl Future<Output = ()> + Send {
        self.run();
        std::future::ready(())
    }
}

fn wait<T>(work: impl Future<Output = T>) -> T {
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(done) => done,
        Poll::Pending => panic!("the model never makes anyone wait"),
    }
}

fn open(model: &Model) -> (Control<Model>, Queue<Model>) {
    let mut control = wait(Control::start(model.clone())).unwrap();
    let queue = wait(Queue::open(&mut control, "WS-OS", MAC, 1)).unwrap();
    (control, queue)
}

fn piece(phys: usize, len: usize) -> Piece {
    Piece { phys: phys as u64, len: len as u32 }
}

/// Memory for buffers behind everything the driver took.
const BUFFERS: usize = 128 * PAGE;

#[test]
fn comes_up_and_goes_away() {
    let model = Model::new();
    let (mut control, queue) = open(&model);
    assert_eq!((queue.port.mac, queue.port.handle, queue.port.table), (MAC, PORT, 64));
    wait(queue.close(&mut control)).unwrap();
    {
        let state = model.state.borrow();
        assert!(state.receiving.is_none() && state.regions.is_empty());
        assert_eq!(state.rings.len(), 4, "only the command queues are left");
    }
    wait(control.stop()).unwrap();
    assert!(!model.state.borrow().up);
}

#[test]
fn frames_go_both_ways_many_rounds() {
    for offset in [5, 0x123] {
        let model = Model::new();
        model.state.borrow_mut().offset = offset;
        let (control, mut queue) = open(&model);
        let mut waiting = VecDeque::new();
        let mut next = 0u32;
        for round in 0..200usize {
            while queue.post(piece(BUFFERS + 2048 * (next as usize % 64), 2048)) {
                waiting.push_back(next % 64);
                next += 1;
                if waiting.len() == 64 {
                    break;
                }
            }
            queue.flush(&control.card);
            let count = 1 + round * 7 % 60;
            for i in 0..count {
                let frame = [round as u8, i as u8].repeat(100 + i);
                assert!(model.arrive(&frame, 1 << 27, 1));
            }
            for i in 0..count {
                assert!(queue.has_input());
                let arrived = queue.receive().unwrap().unwrap();
                assert_eq!((arrived.len, arrived.tcp_ok), (2 * (100 + i), true));
                let at = BUFFERS + 2048 * waiting.pop_front().unwrap() as usize;
                assert_eq!(model.bytes(at as u64, 2), [round as u8, i as u8]);
                let from = piece(at, arrived.len);
                assert!(queue.send(from, None));
            }
            assert!(!queue.has_input() && queue.receive().unwrap().is_none());
            queue.flush(&control.card);
            model.run();
            for _ in 0..count {
                assert_eq!(queue.sent().unwrap(), Some(true));
            }
            assert_eq!((queue.sent().unwrap(), queue.sending()), (None, 0));
            let sent = std::mem::take(&mut model.state.borrow_mut().sent);
            assert_eq!(sent.len(), count);
            assert!(sent.iter().enumerate().all(|(i, f)| f.0.len() == 2 * (100 + i)));
        }
    }
}

#[test]
fn a_full_queue_refuses_and_goes_on() {
    let model = Model::new();
    let (control, mut queue) = open(&model);
    let frame = piece(BUFFERS, 100);
    for _ in 0..5 {
        for _ in 0..FRAMES {
            assert!(queue.can_send() && queue.send(frame, None));
        }
        assert!(!queue.can_send() && !queue.send(frame, None));
        queue.flush(&control.card);
        model.run();
        while queue.sent().unwrap().is_some() {}
    }
    let posted = (0..).take_while(|_| queue.post(piece(BUFFERS, 2048))).count();
    assert_eq!(posted, FRAMES);
}

#[test]
fn work_for_the_card_is_named() {
    let model = Model::new();
    let (control, mut queue) = open(&model);
    model.put(BUFFERS as u64, &(0..200).collect::<Vec<u8>>());
    let cut = Some(Cut { headers: 54, segment: 1460 });
    assert!(queue.send(piece(BUFFERS, 200), Some(Offload { tcp: 34, v6: false, cut })));
    assert!(queue.send(piece(BUFFERS, 90), Some(Offload { tcp: 54, v6: true, cut: None })));
    assert!(queue.send(piece(BUFFERS, 60), None));
    queue.flush(&control.card);
    model.run();
    let sent = &model.state.borrow().sent;
    assert_eq!(sent[0].0, (0..200).collect::<Vec<u8>>());
    assert_eq!(sent[0].2, Some((54, 1460)));
    // IPv4, IPv6, sums of IPv4 and TCP; where TCP starts.
    let flags = |short: u64| (short >> 2 & 0xf, short >> 32 & 0x3ff);
    assert_eq!(flags(sent[0].1), (0b1101, 34));
    assert_eq!((flags(sent[1].1), sent[1].2), ((0b1010, 54), None));
    assert_eq!(flags(sent[2].1), (0, 0));
}

#[test]
fn bad_frames_cost_only_themselves() {
    let model = Model::new();
    let (control, mut queue) = open(&model);
    for _ in 0..8 {
        assert!(queue.post(piece(BUFFERS, 128)));
    }
    queue.flush(&control.card);
    let mut next = |flags, kind, len: usize| {
        assert!(model.arrive(&vec![1; len], flags, kind));
        queue.receive().map(|a| a.unwrap())
    };
    assert_eq!(next(0, 1, 100).unwrap().len, 100);
    assert!(!next(1 << 28, 1, 100).unwrap().tcp_ok);
    assert_eq!(next(0, 1, 129).unwrap().len, 0, "longer than the buffer");
    assert_eq!(next(0, 4, 100).unwrap().len, 0, "cut off");
    assert_eq!(next(1 << 12, 1, 100).unwrap().len, 0, "with a tag");
    assert!(next(0, 0, 100).is_err());

    assert!(queue.send(piece(BUFFERS, 60), None));
    queue.flush(&control.card);
    model.state.borrow_mut().verdict = 35;
    model.run();
    assert_eq!(queue.sent().unwrap(), Some(false));
    assert!(queue.send(piece(BUFFERS, 60), None));
    queue.flush(&control.card);
    model.state.borrow_mut().verdict = 42;
    model.run();
    assert!(queue.sent().is_err());
}

#[test]
fn an_armed_queue_wakes_once() {
    let model = Model::new();
    let (control, mut queue) = open(&model);
    let interrupts = || std::mem::take(&mut model.state.borrow_mut().interrupts).len();
    for _ in 0..32 {
        queue.post(piece(BUFFERS, 128));
    }
    queue.flush(&control.card);
    interrupts();
    for _ in 0..5 {
        assert!(model.arrive(&[1; 64], 0, 1));
        assert_eq!(interrupts(), 0, "nobody sleeps");
        queue.receive().unwrap().unwrap();
        queue.arm(&control.card, false).unwrap();
        assert_eq!(interrupts(), 0, "everything is read");
        assert!(model.arrive(&[1; 64], 0, 1));
        assert!(model.arrive(&[1; 64], 0, 1));
        assert_eq!(interrupts(), 1);
        // Fell asleep without reading: it is woken at once.
        queue.arm(&control.card, false).unwrap();
        assert_eq!(interrupts(), 1);
        while queue.receive().unwrap().is_some() {}
        queue.arm(&control.card, true).unwrap();
        interrupts();
        queue.send(piece(BUFFERS, 60), None);
        queue.flush(&control.card);
        model.run();
        assert_eq!(interrupts(), 1);
        assert_eq!(queue.sent().unwrap(), Some(true));
    }
}

#[test]
fn refusal_and_silence() {
    // Creating a region is refused with a status; the queues live on.
    let model = Model::new();
    let mut control = wait(Control::start(model.clone())).unwrap();
    model.state.borrow_mut().refuse = Some((25, 0x10d));
    assert!(wait(Queue::open(&mut control, "WS-OS", MAC, 1)).is_err());
    model.state.borrow_mut().refuse = None;
    wait(Queue::open(&mut control, "WS-OS", MAC, 1)).unwrap();
    assert!(wait(Queue::open(&mut control, "WS-OS", [9; 6], 1)).is_err(), "no such address");

    // After silence no command is sent any more.
    model.state.borrow_mut().silent = true;
    assert!(wait(Queue::open(&mut control, "WS-OS", MAC, 1)).is_err());
    model.state.borrow_mut().silent = false;
    assert!(wait(Queue::open(&mut control, "WS-OS", MAC, 1)).is_err());
    wait(control.stop()).unwrap();
}

#[test]
fn the_card_speaks_by_itself() {
    let model = Model::new();
    let (mut control, _queue) = open(&model);
    assert_eq!(control.news().unwrap(), None);
    let say = |kind, data| model.event(&mut model.state.borrow_mut(), 7, kind, data);
    say(133, 3 << 24 | 1);
    say(200, 0);
    say(133, 2 << 24 | 1);
    say(135, 0);
    assert_eq!(control.news().unwrap(), Some(News::Link { port: 1, up: false }));
    assert_eq!(control.news().unwrap(), Some(News::Link { port: 1, up: true }));
    assert_eq!(control.news().unwrap(), Some(News::Reset));
    assert_eq!(control.news().unwrap(), None);
}

/// Whatever the card writes into the memory of its queues, the driver neither panics nor
/// counts more buffers than it gave, nor names more bytes than a buffer has.
#[test]
fn garbage_in_the_queues() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let (mut taken, mut failed) = (0, 0);
    for round in 0..2000 {
        let model = Model::new();
        let (mut control, mut queue) = open(&model);
        let (mut posted, mut sending) = (0, 0);
        // Once: the model cannot read its own garbage either.
        {
            while posted < 64 && queue.post(piece(BUFFERS + 2048 * posted, 2048)) {
                posted += 1;
            }
            queue.flush(&control.card);
            for i in 0..40usize {
                model.arrive(&vec![1; 60 + i], 1 << 27, 1);
                sending += usize::from(queue.send(piece(BUFFERS, 60), None));
            }
            queue.flush(&control.card);
            model.run();
            {
                let mut ram = model.ram.borrow_mut();
                let used = model.free.get() / 8;
                for at in PAGE / 8..used {
                    match round % 4 {
                        0 => ram[at] = random(),
                        1 if random() % 64 == 0 => ram[at] = random(),
                        2 if random() % 16 == 0 => ram[at] ^= 1 << (random() % 64),
                        3 if ram[at] != 0 => ram[at] ^= 1 << (random() % 64),
                        _ => {}
                    }
                }
            }
            for _ in 0..200 {
                match queue.receive() {
                    Ok(Some(arrived)) => {
                        assert!(arrived.len <= 2048 && posted > 0, "{arrived:?}");
                        posted -= 1;
                        taken += 1;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        failed += 1;
                        break;
                    }
                }
            }
            for _ in 0..200 {
                match queue.sent() {
                    Ok(Some(_)) => {
                        assert!(sending > 0);
                        sending -= 1;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        failed += 1;
                        break;
                    }
                }
            }
            let _ = queue.arm(&control.card, true);
            for _ in 0..4 {
                let _ = control.news();
            }
        }
    }
    assert!(taken > 100 && failed > 100, "taken {taken}, failed {failed}");
}
