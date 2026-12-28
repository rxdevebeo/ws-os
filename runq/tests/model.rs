//! Перебор всех чередований (шаг 1, «Главные риски»).
//!
//! Модель повторяет порядок действий ядра ОС (`kernel/src/smp.rs`) шагами,
//! между которыми может вклиниться любое другое ядро:
//!
//! - ядро: взять поток; условие готово — потребить; иначе зарегистрировать
//!   ожидание, проверить снова, уйти в ожидание; нечего делать — отметиться
//!   спящим, проверить очередь ещё раз, уснуть;
//! - источник событий: сделать условие истинным, забрать регистрацию,
//!   разбудить, послать прерывание, если ядро спит;
//! - CPU 0: забрать вернувшийся поток и отдать снова; менять отображения
//!   процесса (запрет, вывод ядер, ожидание, снятие запрета); забрать
//!   поток себе — из очереди или ждущий; снять задачу потока; занять ядро профилем.
//!
//! Проверяется: поток не идёт на двух ядрах; при запрете ни одно ядро не
//! выполняет этот процесс; состояний без продолжения, кроме завершённых, нет
//! (потерянное пробуждение было бы таким). Страховочных таймеров в модели
//! нет нарочно: с ними потеря пробуждения осталась бы незамеченной.

use std::hash::{DefaultHasher, Hash, Hasher};

use rustc_hash::FxHashSet;
use wsos_runq::{RunQueue, State, Withdrawn};

const THREADS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Core {
    Idle,
    /// Отметилось спящим, очередь ещё не перепроверена.
    Sleepy,
    Halted,
    Check(usize),
    Register(usize),
    Recheck(usize),
    Park(usize),
    /// Вывод из программы: таблица процесса ещё загружена.
    Leave(usize, Why),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Why {
    Requeue,
    Finish,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Source {
    Ready,
    /// Условие истинно, регистрация не забрана.
    Set,
    /// Регистрация забрана: осталось разбудить место.
    Wake(usize),
    /// Осталось прерывание ядру.
    Ipi(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Task {
    /// Задача на CPU 0 решает: отдать поток ядрам или закончить.
    Local,
    Posted(usize),
    /// Задачу снимают: ядро выводится, ждём `Done`.
    Dropping(usize),
    Gone,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct World<const C: usize> {
    q: RunQueue<C, THREADS>,
    core: [Core; C],
    kick: [bool; C],
    source: [Source; THREADS],
    cond: [bool; THREADS],
    waiter: [Option<usize>; THREADS],
    /// Сколько событий ещё будет и сколько осталось получить.
    produce: [u8; THREADS],
    consume: [u8; THREADS],
    task: [Task; THREADS],
    /// Процесс потока.
    space: [u64; THREADS],
    /// Сколько ещё раз CPU 0 меняет отображения процесса 1; идёт ли сейчас.
    holds: u8,
    holding: bool,
    /// Запрет выдан и ядра вышли: таблицы меняются.
    changing: bool,
    drops: u8,
    reclaims: u8,
    usable_changes: u8,
}

#[derive(Clone, Copy)]
struct Setup {
    events: u8,
    holds: u8,
    drops: u8,
    reclaims: u8,
    usable_changes: u8,
    threads: usize,
}

impl<const C: usize> World<C> {
    fn new(s: Setup) -> Self {
        let mut q = RunQueue::new();
        for c in 0..C {
            q.set_usable(c, true);
        }
        let per = |v: u8| core::array::from_fn(|t| if t < s.threads { v } else { 0 });
        World {
            q,
            core: [Core::Idle; C],
            kick: [false; C],
            source: [Source::Ready; THREADS],
            cond: [false; THREADS],
            waiter: [None; THREADS],
            produce: per(s.events),
            consume: per(s.events),
            task: core::array::from_fn(|t| {
                if t < s.threads {
                    Task::Local
                } else {
                    Task::Gone
                }
            }),
            space: core::array::from_fn(|t| if t < 2 { 1 } else { 2 }),
            holds: s.holds,
            holding: false,
            changing: false,
            drops: s.drops,
            reclaims: s.reclaims,
            usable_changes: s.usable_changes,
        }
    }

    fn thread(&self, slot: usize) -> usize {
        self.task
            .iter()
            .position(|t| matches!(t, Task::Posted(s) | Task::Dropping(s) if *s == slot))
            .expect("slot belongs to a thread")
    }

    /// Прерывание спящему ядру; пришедшее до `hlt` остаётся ожидающим и
    /// будит его сразу.
    fn ipi(&mut self, c: usize) {
        if matches!(self.core[c], Core::Sleepy | Core::Halted) {
            self.core[c] = Core::Idle;
        }
    }

    /// Все состояния, в которые мир может перейти за один шаг.
    fn steps(&self, out: &mut Vec<World<C>>) {
        let mut go = |f: &dyn Fn(&mut World<C>)| {
            let mut w = self.clone();
            f(&mut w);
            out.push(w);
        };
        for c in 0..C {
            match self.core[c] {
                Core::Idle => {
                    for (prefer, hungry) in [(None, false), (Some(1), false), (None, true)] {
                        go(&|w| {
                            w.core[c] = match w.q.next_fair(c, prefer, hungry) {
                                Some(s) => Core::Check(s),
                                None => Core::Sleepy,
                            };
                        });
                    }
                }
                Core::Sleepy => go(&|w| {
                    w.core[c] = if w.q.has_work(c) {
                        Core::Idle
                    } else {
                        Core::Halted
                    };
                }),
                Core::Halted => {}
                Core::Leave(s, why) => go(&|w| {
                    match why {
                        Why::Requeue => {
                            // Потоки процесса 1 считают весь квант.
                            if w.space[w.thread(s)] == 1 {
                                w.q.spend(s);
                            }
                            w.q.requeue(s);
                        }
                        Why::Finish => w.q.finish(s),
                    }
                    w.core[c] = Core::Idle;
                }),
                // Просьба CPU 0 видна только между шагами программы.
                Core::Check(s) if self.kick[c] => go(&|w| {
                    w.kick[c] = false;
                    w.core[c] = Core::Leave(s, Why::Requeue);
                }),
                Core::Check(s) => go(&|w| {
                    let t = w.thread(s);
                    w.core[c] = if w.consume[t] == 0 {
                        Core::Leave(s, Why::Finish)
                    } else if w.cond[t] {
                        w.cond[t] = false;
                        w.consume[t] -= 1;
                        Core::Check(s)
                    } else {
                        Core::Register(s)
                    };
                }),
                Core::Register(s) => go(&|w| {
                    let t = w.thread(s);
                    w.waiter[t] = Some(s);
                    w.core[c] = Core::Recheck(s);
                }),
                Core::Recheck(s) => go(&|w| {
                    let t = w.thread(s);
                    w.core[c] = if w.cond[t] {
                        Core::Check(s)
                    } else {
                        Core::Park(s)
                    };
                }),
                // Контекст уже сохранён, таблица процесса снята.
                Core::Park(s) => go(&|w| {
                    w.core[c] = if w.q.park(s) {
                        Core::Idle
                    } else {
                        Core::Check(s)
                    };
                }),
            }
        }
        for t in 0..THREADS {
            match self.source[t] {
                Source::Ready if self.produce[t] > 0 && !self.cond[t] => go(&|w| {
                    w.produce[t] -= 1;
                    w.cond[t] = true;
                    w.source[t] = Source::Set;
                }),
                Source::Ready => {}
                Source::Set => go(&|w| {
                    w.source[t] = match w.waiter[t].take() {
                        Some(s) => Source::Wake(s),
                        None => Source::Ready,
                    };
                }),
                Source::Wake(s) => go(&|w| {
                    w.source[t] = match w.q.wake(s) {
                        Some(c) => Source::Ipi(c),
                        None => Source::Ready,
                    };
                }),
                Source::Ipi(c) => go(&|w| {
                    w.ipi(c);
                    w.source[t] = Source::Ready;
                }),
            }
        }
        // CPU 0 один: пока он меняет отображения, остального не делает.
        if self.holding {
            go(&|w| {
                if w.changing {
                    w.changing = false;
                    w.holding = false;
                    if w.q.release() {
                        for c in 0..C {
                            w.ipi(c);
                        }
                    }
                } else if w.q.running_in(Some(1)) == 0 {
                    w.changing = true;
                }
            });
            return;
        }
        if let Some((t, s)) = self.task.iter().enumerate().find_map(|(t, k)| match k {
            Task::Dropping(s) => Some((t, *s)),
            _ => None,
        }) {
            if self.q.state(s) == State::Done {
                go(&|w| {
                    w.q.take(s);
                    w.task[t] = Task::Gone;
                });
            }
            return;
        }
        if self.holds > 0 {
            go(&|w| {
                w.holds -= 1;
                w.holding = true;
                let mask = w.q.hold(1);
                for (c, kick) in w.kick.iter_mut().enumerate() {
                    *kick |= mask & (1 << c) != 0;
                }
            });
        }
        if self.reclaims > 0 && self.q.queued() > 0 {
            for prefer in [None, Some(1)] {
                go(&|w| {
                    w.reclaims -= 1;
                    w.q.reclaim(prefer);
                });
            }
        }
        if self.reclaims > 0 {
            go(&|w| {
                w.reclaims -= 1;
                w.q.evict(1, |s| s as u64);
            });
        }
        if self.usable_changes > 0 {
            // Ядро 0 заняли профилем, потом вернули. Очередь занятого
            // разбирают другие: их надо разбудить.
            go(&|w| {
                w.usable_changes -= 1;
                w.q.set_usable(0, w.usable_changes.is_multiple_of(2));
                for c in 0..C {
                    w.ipi(c);
                }
            });
        }
        for t in 0..THREADS {
            match self.task[t] {
                Task::Local if self.consume[t] == 0 => go(&|w| w.task[t] = Task::Gone),
                Task::Local => go(&|w| {
                    let program = w.space[t] as u8;
                    if let Some((s, c)) = w.q.post(w.space[t], program, None) {
                        w.task[t] = Task::Posted(s);
                        w.ipi(c);
                    } else {
                        w.q.evict(program, |_| 0);
                    }
                }),
                Task::Posted(s) => {
                    if self.q.state(s) == State::Done {
                        go(&|w| {
                            w.q.take(s);
                            w.task[t] = Task::Local;
                        });
                    }
                    if self.drops > 0 {
                        go(&|w| {
                            w.drops -= 1;
                            w.task[t] = Task::Dropping(s);
                            if let Withdrawn::Running(c) = w.q.withdraw(s) {
                                w.kick[c] = true;
                            }
                        });
                    }
                }
                Task::Dropping(_) | Task::Gone => {}
            }
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        self.q.check()?;
        // Процесс, чья таблица загружена на ядре. `Park` — уже нет, но
        // запрет всё равно ждёт, пока поток не уйдёт с ядра.
        let loaded = |c: &Core| match c {
            Core::Check(s)
            | Core::Register(s)
            | Core::Recheck(s)
            | Core::Park(s)
            | Core::Leave(s, _) => Some(self.space[self.thread(*s)]),
            _ => None,
        };
        if self.changing && self.core.iter().any(|c| loaded(c) == Some(1)) {
            return Err("a core runs the process while its page tables change");
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.task.iter().all(|t| *t == Task::Gone)
    }
}

/// Отпечаток состояния. Само состояние — 344 байта, и десятки миллионов их
/// не помещались в память машины CI (23 ГиБ на одну таблицу). Два разных
/// состояния с одним отпечатком в 128 бит скрыли бы одно из них: при 10^8
/// состояний вероятность этого — порядка 10^-23.
fn fingerprint(w: &impl Hash) -> u128 {
    let half = |salt: u64| {
        let mut h = DefaultHasher::new();
        h.write_u64(salt);
        w.hash(&mut h);
        h.finish()
    };
    u128::from(half(0)) << 64 | u128::from(half(1))
}

fn explore<const C: usize>(setup: Setup) -> usize {
    let start = World::<C>::new(setup);
    // Отпечатки уже перемешаны, поэтому таблице нужна скорость, а не стойкий хешер.
    let mut seen = FxHashSet::default();
    seen.insert(fingerprint(&start));
    let mut todo = vec![start];
    let mut next = Vec::new();
    while let Some(w) = todo.pop() {
        if let Err(e) = w.check() {
            panic!("{e}: {w:#?}");
        }
        next.clear();
        w.steps(&mut next);
        // Шаг на месте (CPU 0 ждёт) — не продолжение.
        next.retain(|n| *n != w);
        assert!(!next.is_empty() || w.finished(), "no way on: {w:#?}");
        for n in next.drain(..) {
            if seen.insert(fingerprint(&n)) {
                todo.push(n);
            }
        }
    }
    seen.len()
}

const BASE: Setup = Setup {
    events: 1,
    holds: 0,
    drops: 0,
    reclaims: 0,
    usable_changes: 0,
    threads: 2,
};

#[test]
fn wakeups_are_not_lost() {
    let n = explore::<1>(Setup { events: 2, ..BASE });
    let m = explore::<2>(Setup { events: 2, ..BASE });
    println!("states: {n} {m}");
    assert!(n > 500 && m > n);
}

// Десятки миллионов состояний: cargo test --release -- --ignored (минуты).
#[test]
#[ignore]
fn three_threads_on_two_cores() {
    println!("states: {}", explore::<2>(Setup { threads: 3, ..BASE }));
}

#[test]
fn page_tables_change_without_threads() {
    explore::<1>(Setup { holds: 2, ..BASE });
    println!("states: {}", explore::<2>(Setup { holds: 2, ..BASE }));
}

#[test]
fn tasks_can_be_dropped_anywhere() {
    let s = Setup {
        drops: 2,
        reclaims: 1,
        ..BASE
    };
    explore::<1>(s);
    println!("states: {}", explore::<2>(s));
}

// Десятки миллионов состояний: cargo test --release -- --ignored (минуты).
#[test]
#[ignore]
fn everything_at_once() {
    let s = Setup {
        holds: 1,
        drops: 1,
        reclaims: 1,
        usable_changes: 2,
        ..BASE
    };
    println!("states: {}", explore::<2>(s));
}
