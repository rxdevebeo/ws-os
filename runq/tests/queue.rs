//! Порядок выдачи и размещение потоков.
use wsos_runq::{RunQueue, State, Streak, Withdrawn, Yielded};

fn queue<const C: usize>() -> RunQueue<C, 8> {
    let mut q = RunQueue::new();
    for c in 0..C {
        q.set_usable(c, true);
    }
    q
}

#[test]
fn places_on_the_previous_then_idle_then_shortest() {
    let mut q = queue::<2>();
    let (a, cpu) = q.post(1, 0, Some(1)).unwrap();
    assert_eq!(cpu, 1);
    assert_eq!(q.next(1, None), Some(a));
    // Прежнее ядро занято, другое свободно.
    let (b, cpu) = q.post(1, 0, Some(1)).unwrap();
    assert_eq!(cpu, 0);
    assert_eq!(q.next(0, None), Some(b));
    // Заняты оба: прежнее, затем с короткой очередью.
    assert_eq!(q.post(1, 0, Some(1)).unwrap().1, 1);
    assert_eq!(q.post(1, 0, Some(1)).unwrap().1, 0);
    // Половина мест — у программы: остальное — другим.
    assert!(q.post(1, 0, None).is_none());
    assert!(q.post(2, 1, None).is_some());
    q.check().unwrap();
}

#[test]
fn requeued_thread_goes_last() {
    let mut q = queue::<1>();
    let (a, _) = q.post(1, 0, None).unwrap();
    let (b, _) = q.post(1, 0, None).unwrap();
    assert_eq!(q.next(0, None), Some(a));
    assert_eq!(q.requeue(a), Yielded::Queued);
    assert_eq!(q.next(0, None), Some(b));
    q.finish(b);
    assert_eq!(q.next(0, None), Some(a));
}

#[test]
fn idle_core_takes_from_another_queue() {
    let mut q = queue::<2>();
    q.set_usable(1, false);
    let (b, _) = q.post(1, 0, None).unwrap();
    let (a, _) = q.post(1, 0, None).unwrap();
    q.set_usable(1, true);
    assert!(!q.overloaded());
    // Ядро 0 свободно и разбужено: его потоки — ему.
    assert!(!q.has_work(1) && !q.load().worth(1) && q.load().worth(0));
    assert_eq!(q.next(0, None), Some(b));
    assert!(q.has_work(1) && q.load().worth(1));
    assert_eq!(q.next(1, None), Some(a));
    // Ждавший поток возвращается туда, где шёл.
    assert!(q.park(a));
    assert_eq!(q.wake(a), Some(1));
}

#[test]
fn switched_off_core_gives_its_queue_away() {
    let mut q = queue::<2>();
    let ids = [0; 4].map(|_| q.post(1, 0, None).unwrap().0);
    q.set_usable(0, false);
    q.check().unwrap();
    assert_eq!(q.next(0, None), None);
    let mut got = [0; 4].map(|_| {
        let i = q.next(1, None).unwrap();
        q.finish(i);
        i
    });
    got.sort_unstable();
    assert_eq!(got, ids);
}

#[test]
fn cpu0_helps_only_when_every_core_is_busy() {
    let mut q = queue::<1>();
    let (a, _) = q.post(1, 0, None).unwrap();
    assert_eq!(q.reclaim(None), None, "the core is idle");
    q.next(0, None);
    let (b, _) = q.post(1, 0, None).unwrap();
    assert_eq!(q.reclaim(None), Some(b));
    assert_eq!(q.state(b), State::Done);
    assert_eq!(q.state(a), State::Running);
}

#[test]
fn early_wakeup_prevents_waiting_once() {
    let mut q = queue::<1>();
    let (a, _) = q.post(1, 0, None).unwrap();
    q.next(0, None);
    assert_eq!(q.wake(a), None);
    assert!(!q.park(a));
    assert!(q.park(a));
    assert_eq!(q.wake(a), Some(0));
    assert_eq!(q.wake(a), None, "already queued");
}

#[test]
fn held_process_is_skipped() {
    let mut q = queue::<1>();
    let (a, _) = q.post(7, 0, None).unwrap();
    let (b, _) = q.post(8, 0, None).unwrap();
    assert_eq!(q.hold(7), 0);
    assert_eq!(q.next(0, None), Some(b));
    q.finish(b);
    assert!(!q.has_work(0));
    assert_eq!(q.reclaim(None), None);
    assert!(q.release());
    assert_eq!(q.next(0, None), Some(a));
    assert_eq!(q.hold(7), 1);
}

#[test]
fn withdraw_from_every_state() {
    let mut q = queue::<1>();
    let (a, _) = q.post(1, 0, None).unwrap();
    assert_eq!(q.withdraw(a), Withdrawn::Returned);
    q.take(a);
    let (a, _) = q.post(1, 0, None).unwrap();
    q.next(0, None);
    assert!(q.park(a));
    assert_eq!(q.withdraw(a), Withdrawn::Returned);
    q.take(a);
    let (a, _) = q.post(1, 0, None).unwrap();
    q.next(0, None);
    assert_eq!(q.withdraw(a), Withdrawn::Running(0));
    assert!(!q.park(a), "recalled thread does not wait");
    assert_eq!(q.requeue(a), Yielded::Done);
    assert_eq!(q.state(a), State::Done);
    q.take(a);
    q.check().unwrap();
}

#[test]
fn awake_core_is_preferred_to_a_sleeping_one() {
    let mut q = queue::<2>();
    q.set_asleep(0b01);
    // Прежнее ядро спит, соседнее бодрствует.
    let (a, cpu) = q.post(1, 0, Some(0)).unwrap();
    assert_eq!(cpu, 1);
    assert_eq!(q.next(1, None), Some(a));
    // Бодрствующих свободных нет: лучше разбудить, чем ждать занятое.
    assert_eq!(q.post(1, 0, Some(1)).unwrap().1, 0);
}

/// Программы по порядку выдачи ядру 0; поток после захода встаёт в очередь.
/// Входная точка и приложение по очереди будят друг друга: каждому — своё
/// ядро, иначе ядро меняет программу на каждом запросе.
#[test]
fn free_cores_keep_their_programs() {
    let mut q = queue::<2>();
    let run = |q: &mut RunQueue<2, 8>, cpu| q.next(cpu, None).unwrap();
    let (gate, at) = q.post(1, 1, Some(0)).unwrap();
    assert_eq!(at, 0);
    assert_eq!(run(&mut q, 0), gate);
    let (app, at) = q.post(2, 2, Some(1)).unwrap();
    assert_eq!(at, 1);
    assert_eq!(run(&mut q, 1), app);
    assert!(q.park(app));
    // Второй поток приложения, который раньше шёл на ядре входной точки.
    assert!(q.park(gate));
    let (other, at) = q.post(2, 2, Some(0)).unwrap();
    assert_eq!(at, 1);
    assert_eq!(run(&mut q, 1), other);
    // Своё ядро занято: свободное чужое лучше очереди.
    assert_eq!(q.wake(app), Some(0));
    assert_eq!(run(&mut q, 0), app);
    q.finish(app);
    q.finish(other);
    // На обоих шло приложение: входной точке — прежнее место.
    assert_eq!(q.wake(gate), Some(0));
    q.check().unwrap();
}

/// С ядра рядом с занятым CPU 0 программа уходит на свободное, но в очереди
/// ради этого не стоит и на новом месте остаётся.
#[test]
fn a_thread_leaves_a_worse_core_when_another_is_free() {
    let mut q = queue::<2>();
    let (a, at) = q.post(1, 0, Some(0)).unwrap();
    assert_eq!((at, q.next(0, None)), (0, Some(a)));
    let (b, at) = q.post(2, 1, None).unwrap();
    assert_eq!((at, q.next(1, None)), (1, Some(b)));
    q.set_avoid(0b01);
    assert!(q.park(a));
    assert_eq!(q.wake(a), Some(0));
    assert_eq!(q.next(0, None), Some(a));
    assert!(q.park(a) && q.park(b));
    assert_eq!(q.wake(a), Some(1));
    assert_eq!(q.next(1, None), Some(a));
    q.set_avoid(0);
    assert!(q.park(a));
    assert_eq!(q.wake(a), Some(1));
    q.check().unwrap();
}

/// Разбудить ядро дешевле, чем сменить на нём программу.
#[test]
fn a_sleeping_core_with_the_same_program_is_preferred() {
    let mut q = queue::<2>();
    let (a, _) = q.post(1, 1, Some(1)).unwrap();
    assert_eq!(q.next(1, None), Some(a));
    assert!(q.park(a));
    q.set_asleep(0b10);
    assert_eq!(q.wake(a), Some(1));
    assert_eq!(q.post(2, 2, Some(1)).unwrap().1, 0);
    q.check().unwrap();
}

fn order(q: &mut RunQueue<1, 64>, program: &[u8; 64], n: usize) -> Vec<u8> {
    (0..n)
        .map(|_| {
            let s = q.next(0, None).unwrap();
            q.requeue(s);
            q.check().unwrap();
            program[s]
        })
        .collect()
}

#[test]
fn programs_take_turns_however_many_threads_they_have() {
    let mut q = RunQueue::<1, 64>::new();
    q.set_usable(0, true);
    let mut program = [0; 64];
    let mut post = |q: &mut RunQueue<1, 64>, p: u8| {
        let (s, _) = q.post(u64::from(p), p, None).unwrap();
        program[s] = p;
    };
    for _ in 0..20 {
        post(&mut q, 1);
    }
    post(&mut q, 2);
    post(&mut q, 3);
    post(&mut q, 3);
    let got = order(&mut q, &program, 12);
    for p in 1..=3 {
        assert_eq!(got.iter().filter(|g| **g == p).count(), 4, "{got:?}");
    }
    // Проснувшийся поток идёт сразу за тем, что на ядре.
    let s = (0..20).find_map(|_| {
        let s = q.next(0, None).unwrap();
        if program[s] == 2 {
            return Some(s);
        }
        q.requeue(s);
        None
    });
    let s = s.unwrap();
    assert!(q.park(s));
    while program[q.next(0, None).unwrap()] != 1 {
        let r = (0..64).find(|&i| q.state(i) == State::Running).unwrap();
        q.requeue(r);
    }
    q.wake(s);
    let r = (0..64).find(|&i| q.state(i) == State::Running).unwrap();
    q.requeue(r);
    let next: Vec<_> = order(&mut q, &program, 2);
    assert!(next.contains(&2), "{next:?}");
}

#[test]
fn a_program_out_of_places_gives_its_longest_waiter() {
    let mut q = queue::<1>();
    let ids = [0; 4].map(|_| q.post(1, 1, None).unwrap().0);
    assert!(q.post(1, 1, None).is_none());
    assert_eq!(q.evict(1, |_| 0), None, "никто не ждёт");
    for _ in 0..3 {
        let s = q.next(0, None).unwrap();
        assert!(q.park(s));
    }
    // Мест другой программе — половина остатка.
    assert!(q.post(2, 2, None).is_some());
    assert!(q.post(2, 2, None).is_some());
    assert!(q.post(2, 2, None).is_none());
    let since = |s: usize| if s == ids[1] { 1 } else { 2 };
    assert_eq!(q.evict(1, since), Some(ids[1]));
    assert_eq!(q.state(ids[1]), State::Done);
    q.take(ids[1]);
    q.check().unwrap();
}

#[test]
fn the_same_program_is_taken_out_of_turn() {
    let mut q = queue::<2>();
    q.set_usable(1, false);
    let [a, b, c, d] = [1, 2, 1, 2].map(|p| q.post(u64::from(p), p, None).unwrap().0);
    // Порядок очереди чередует программы, предпочтение — нет.
    assert_eq!(q.next(0, None), Some(a));
    assert_eq!(q.reclaim(Some(2)), Some(b));
    q.finish(a);
    assert_eq!(q.next(0, Some(2)), Some(d));
    // Потоков программы нет — первый в очереди.
    q.finish(d);
    assert_eq!(q.next(0, Some(3)), Some(c));
    q.check().unwrap();
}

#[test]
fn a_held_process_is_not_taken_out_of_turn() {
    let mut q = queue::<1>();
    let (a, _) = q.post(1, 1, None).unwrap();
    let (b, _) = q.post(2, 2, None).unwrap();
    q.hold(2);
    assert_eq!(q.next(0, Some(2)), Some(a));
    q.finish(a);
    assert_eq!(q.next(0, Some(2)), None);
    q.release();
    assert_eq!(q.next(0, Some(2)), Some(b));
}

/// У соседа, которого предпочтение обходит, есть предел ожидания.
#[test]
fn a_streak_ends_while_others_wait() {
    let mut q = queue::<1>();
    let mut streak = Streak::new(500);
    assert_eq!(streak.prefer(0), None);
    for p in [1, 1, 2] {
        q.post(u64::from(p), p, None).unwrap();
    }
    // Каждый заход — 100 мкс, потоки снова встают в очередь.
    let mut now = 1_000;
    let mut got = Vec::new();
    for _ in 0..20 {
        let s = q.next(0, streak.prefer(now)).unwrap();
        streak.took(q.program(s), now);
        got.push(q.program(s));
        now += 100;
        q.requeue(s);
    }
    let first = got.iter().position(|&p| p == 2).unwrap();
    assert!((5..=6).contains(&first), "{got:?}");
    assert!(got.iter().filter(|&&p| p == 2).count() >= 7, "{got:?}");
    let switches = got.windows(2).filter(|w| w[0] != w[1]).count();
    assert!(switches <= 4, "{got:?}");
    // Простой: никто не ждал, срок заново.
    streak.idle(now + 10_000);
    assert!(streak.prefer(now + 10_000).is_some());
}

#[test]
fn a_queue_without_cores_says_so() {
    let mut q = queue::<1>();
    assert!(q.has_core());
    q.set_usable(0, false);
    assert!(!q.has_core());
    // Места есть, отдать поток некому: отказ не повод отбирать чужое место.
    assert!(q.post(1, 1, None).is_none());
    q.set_usable(0, true);
    assert!(q.has_core() && q.post(1, 1, None).is_some());
}

/// Три программы считают, четвёртая отвечает на запросы: проснувшись, она идёт
/// первой, а не за всеми. Голодное ядро берёт того, кто считает.
#[test]
fn a_thread_that_woke_up_goes_before_those_that_compute() {
    let mut q: RunQueue<1, 16> = RunQueue::new();
    q.set_usable(0, true);
    let hogs = [1, 2, 3].map(|p| q.post(p, p as u8, None).unwrap().0);
    let (site, _) = q.post(4, 4, None).unwrap();
    for h in hogs {
        assert_eq!(q.next(0, None), Some(h));
        q.spend(h);
        q.requeue(h);
        q.check().unwrap();
    }
    assert_eq!(q.next(0, None), Some(site));
    assert!(q.park(site));
    assert_eq!(q.next(0, None), Some(hogs[0]));
    q.wake(site);
    q.check().unwrap();
    assert_eq!(q.load().fresh, 1);
    // Уступивший до конца кванта остаётся среди считающих.
    q.requeue(hogs[0]);
    assert_eq!(q.next(0, Some(2)), Some(site), "a preferred program does not overtake it");
    q.requeue(site);
    assert!(q.spent_waits(0));
    assert_eq!(q.next_fair(0, None, true), Some(hogs[1]));
    q.requeue(hogs[1]);
    assert_eq!(q.reclaim(None), None, "the core is idle");
    assert_eq!(q.next(0, None), Some(site));
    // Дождавшийся снова среди первых.
    q.wake(site);
    q.spend(site);
    assert!(!q.park(site) && q.park(site));
    assert!(!q.is_spent(site));
    q.check().unwrap();
}

/// Проснувшемуся лучше ядро, где считают, чем то, где уже ждут такие же.
#[test]
fn a_thread_that_woke_up_takes_the_core_of_one_that_computes() {
    let mut q: RunQueue<2, 16> = RunQueue::new();
    q.set_usable(0, true);
    q.set_usable(1, true);
    let (hog, at) = q.post_as(1, 1, Some(0), true).unwrap();
    assert_eq!((at, q.next(0, None)), (0, Some(hog)));
    let (site, at) = q.post(2, 2, None).unwrap();
    assert_eq!((at, q.next(1, None)), (1, Some(site)));
    assert_eq!(q.post_as(1, 1, Some(0), true).unwrap().1, 0);
    assert_eq!(q.post(3, 3, None).unwrap().1, 0);
    // Ядро 1 освободилось: сначала проснувшийся у соседа.
    q.finish(site);
    let got = q.next(1, None).unwrap();
    assert_eq!(q.program(got), 3);
    q.check().unwrap();
}
