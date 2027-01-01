//! Очереди потоков: произвольные переходы состояний на четырёх ядрах и восьми
//! местах. `RunQueue::check` после каждого шага ловит потерянный поток, цикл в
//! очереди, чужой `running` и расхождение счётчиков; поток не выдаётся ядру,
//! пока CPU 0 меняет отображения его процесса.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_runq::{RunQueue, State, Withdrawn, Yielded};

const CORES: usize = 4;
const SLOTS: usize = 8;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn u8(&mut self) -> u8 {
        let b = self.bytes.get(self.at).copied().unwrap_or(0);
        self.at = self.at.saturating_add(1).min(self.bytes.len());
        b
    }

    fn u64(&mut self) -> u64 {
        let mut b = [0; 8];
        for x in &mut b {
            *x = self.u8();
        }
        u64::from_le_bytes(b)
    }

    fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }
}

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    let mut q = RunQueue::<CORES, SLOTS>::new();
    let mut held = false;

    for _ in 0..256 {
        if r.done() {
            break;
        }
        let op = r.u8() % 16;
        let slot = usize::from(r.u8()) % SLOTS;
        let cpu = usize::from(r.u8()) % CORES;
        match op {
            0 => {
                let space = 1 + u64::from(r.u8() % 4);
                let hint = (r.u8() & 1 == 0).then_some(cpu);
                let program = r.u8() % 3;
                if let Some((s, c)) = q.post(space, program, hint) {
                    assert!(s < SLOTS && c < CORES);
                    assert_eq!(q.state(s), State::Queued);
                } else if let Some(s) = q.evict(program, |s| s as u64) {
                    assert_eq!(q.state(s), State::Done);
                }
            }
            1 => {
                if q.running_in(None) & (1 << cpu) == 0 {
                    if let Some(s) = q.next(cpu, Some(r.u8() % 4)) {
                        assert!(s < SLOTS);
                        assert_eq!(q.state(s), State::Running);
                    }
                }
            }
            2 => {
                if q.state(slot) == State::Running {
                    let parked = q.park(slot);
                    assert_eq!(parked, q.state(slot) == State::Waiting);
                }
            }
            3 => {
                let before = q.state(slot);
                if let Some(c) = q.wake(slot) {
                    assert!(c < CORES);
                    assert_eq!(before, State::Waiting);
                    assert_eq!(q.state(slot), State::Queued);
                }
            }
            4 => {
                if q.state(slot) == State::Running {
                    match q.requeue(slot) {
                        Yielded::Queued => assert_eq!(q.state(slot), State::Queued),
                        Yielded::Done => assert_eq!(q.state(slot), State::Done),
                    }
                }
            }
            5 => {
                if q.state(slot) == State::Running {
                    q.finish(slot);
                    assert_eq!(q.state(slot), State::Done);
                }
            }
            6 => {
                if q.state(slot) == State::Done {
                    q.take(slot);
                    assert_eq!(q.state(slot), State::Free);
                }
            }
            7 => {
                if q.state(slot) != State::Free {
                    let before = q.state(slot);
                    match q.withdraw(slot) {
                        Withdrawn::Running(c) => {
                            assert_eq!(before, State::Running);
                            assert!(c < CORES);
                            assert_eq!(q.state(slot), State::Running);
                        }
                        Withdrawn::Returned => assert_eq!(q.state(slot), State::Done),
                    }
                }
            }
            8 => q.set_usable(cpu, r.u8() & 1 == 0),
            9 => q.set_asleep(r.u64()),
            10 => {
                if let Some(s) = q.reclaim(Some(r.u8() % 4)) {
                    assert_eq!(q.state(s), State::Done);
                }
            }
            11 => {
                if !held {
                    let space = 1 + u64::from(r.u8() % 4);
                    let mask = q.hold(space);
                    assert_eq!(mask & !q.running_in(None), 0);
                    held = true;
                }
            }
            12 => {
                if held {
                    let _ = q.release();
                    held = false;
                }
            }
            13 => {
                let load = q.load();
                let _ = load.worth(cpu);
            }
            14 => {
                let _ = q.has_work(cpu);
                // Подсказка: маска любая, в том числе с несуществующими ядрами.
                q.set_avoid(r.u64());
            }
            _ => {
                let _ = q.running_in(Some(1 + u64::from(r.u8() % 4)));
            }
        }
        q.check().unwrap();
        assert_eq!(
            q.queued(),
            (0..SLOTS).filter(|&s| q.state(s) == State::Queued).count()
        );
        assert_eq!(
            usize::try_from(q.running_in(None).count_ones()).unwrap(),
            (0..SLOTS).filter(|&s| q.state(s) == State::Running).count()
        );
    }
    q.check().unwrap();
});
