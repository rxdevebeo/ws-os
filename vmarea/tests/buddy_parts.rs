//! Поиск непрерывного куска частями (`Buddy::take_run_from`) в памяти больше
//! одной части: находит то же, что поиск целиком, и не стоит на месте.

use wsos_vmarea::buddy::{Buddy, FREE, Frames, MAX_ORDER, Run};

const FRAMES: u64 = 400_000;
const BLOCK: u64 = 1 << MAX_ORDER;

struct Ram {
    links: Vec<(u64, u64)>,
    marks: Vec<u8>,
}

impl Frames for Ram {
    fn links(&self, frame: u64) -> (u64, u64) {
        self.links[frame as usize]
    }
    fn set_links(&mut self, frame: u64, links: (u64, u64)) {
        self.links[frame as usize] = links;
    }
    fn mark(&self, frame: u64) -> u8 {
        self.marks[frame as usize]
    }
    fn set_mark(&mut self, frame: u64, mark: u8) {
        self.marks[frame as usize] = mark;
    }
    fn known(&self) -> u64 {
        FRAMES
    }
}

/// Свободен каждый второй наибольший блок, а от `run` — ещё и `count` подряд.
fn machine(run: Option<(u64, u64)>) -> (Buddy, Ram) {
    let mut ram = Ram {
        links: vec![(0, 0); FRAMES as usize],
        marks: vec![0; FRAMES as usize],
    };
    let mut buddy = Buddy::new();
    let inside = |at: u64| run.is_some_and(|(start, count)| (start..start + count).contains(&at));
    for at in (BLOCK..FRAMES - BLOCK).step_by(BLOCK as usize) {
        if inside(at) || (at / BLOCK).is_multiple_of(2) {
            assert_eq!(buddy.free_range(&mut ram, at, at + BLOCK), at + BLOCK);
        }
    }
    (buddy, ram)
}

/// Все части до ответа; сколько их было.
fn parts(buddy: &mut Buddy, ram: &mut Ram, count: u64) -> (Option<u64>, usize) {
    let (mut from, mut n) = (0, 1);
    loop {
        match buddy.take_run_from(ram, count, from) {
            Run::Taken(at) => return (Some(at), n),
            Run::None => return (None, n),
            Run::More(next) => {
                assert!(next > from, "the search stands still at {from}");
                (from, n) = (next, n + 1);
            }
        }
    }
}

#[test]
fn a_run_far_away_is_found_in_parts() {
    // Начало — занятый до того блок: свободный сосед перед ним входит в кусок.
    let start = 301 * BLOCK;
    let count = 5 * BLOCK;
    let (mut buddy, mut ram) = machine(Some((start, count)));
    let (at, n) = parts(&mut buddy, &mut ram, count);
    let at = at.expect("the run is there");
    assert!(at >= start - BLOCK && at + count <= start + count + BLOCK, "{at}");
    assert!(n > 1, "the search was not split");
    assert!(ram.marks[at as usize..(at + count) as usize].iter().all(|m| m & FREE == 0));

    let (mut buddy, mut ram) = machine(Some((start, count)));
    assert_eq!(buddy.take_run(&mut ram, count), Some(at));
}

#[test]
fn no_run_ends_the_search() {
    let (mut buddy, mut ram) = machine(None);
    let (at, n) = parts(&mut buddy, &mut ram, 5 * BLOCK);
    assert_eq!(at, None);
    assert!(n > 1);
}
