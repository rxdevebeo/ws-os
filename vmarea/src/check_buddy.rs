//! Модельная проверка [`Buddy`] для фаззера и тестов: случайные выдачи и
//! возвраты против простой карты «кадр занят».

use crate::buddy::{Buddy, FREE, Frames, MAX_ORDER};
use alloc::vec;
use alloc::vec::Vec;

/// Кадров в машине; байт есть не у всех.
const FRAMES: u64 = 5000;
const KNOWN: u64 = 4700;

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
        KNOWN
    }
}

/// Операции из `data`; паника при расхождении.
pub fn run(data: &[u8]) {
    let mut ram = Ram {
        links: vec![(0, 0); FRAMES as usize],
        marks: vec![0; KNOWN as usize],
    };
    let mut buddy = Buddy::new();
    // Свободен ли кадр (по мнению модели) и что выдано.
    let mut free = vec![false; FRAMES as usize];
    let mut held: Vec<(u64, u64)> = Vec::new();
    // Дыра посередине — память устройств.
    for (start, end) in [(1, 2100), (2300, FRAMES)] {
        let rest = buddy.free_range(&mut ram, start, end);
        assert_eq!(rest, end.min(KNOWN));
        free[start as usize..rest as usize].fill(true);
    }
    for op in data.as_chunks::<4>().0 {
        let n = u64::from(op[1]) | u64::from(op[2]) << 8;
        match op[0] % 4 {
            0 => {
                let order = u32::from(op[1]) % (MAX_ORDER + 1);
                let most = u32::from(op[2]) % (MAX_ORDER + 1);
                let got = buddy.take(&mut ram, order, most);
                if let Some(at) = got {
                    assert!(at.is_multiple_of(1 << order), "block {at} of order {order}");
                    give(&mut free, &mut held, at, 1 << order);
                } else if most == MAX_ORDER {
                    assert!(
                        !has_block(&free, order),
                        "a block of order {order} was missed"
                    );
                }
            }
            1 => {
                let count = n % 3000;
                match buddy.take_run(&mut ram, count) {
                    Some(at) => give(&mut free, &mut held, at, count),
                    None => assert!(
                        count == 0 || !has_run(&free, count),
                        "a run of {count} was missed"
                    ),
                }
            }
            _ if !held.is_empty() => {
                let (at, count) = held.swap_remove(n as usize % held.len());
                assert_eq!(buddy.free_range(&mut ram, at, at + count), at + count);
                free[at as usize..(at + count) as usize].fill(true);
            }
            _ => {}
        }
        verify(&buddy, &ram, &free);
    }
    for (at, count) in held {
        assert_eq!(buddy.free_range(&mut ram, at, at + count), at + count);
        free[at as usize..(at + count) as usize].fill(true);
    }
    verify(&buddy, &ram, &free);
    assert!(
        !buddy.free(&mut ram, KNOWN + 1, 0),
        "a frame without a mark"
    );
}

fn give(free: &mut [bool], held: &mut Vec<(u64, u64)>, at: u64, count: u64) {
    let cells = &mut free[at as usize..(at + count) as usize];
    assert!(cells.iter().all(|f| *f), "{at}+{count} is given out twice");
    cells.fill(false);
    held.push((at, count));
}

fn has_block(free: &[bool], order: u32) -> bool {
    free.chunks_exact(1 << order).any(|c| c.iter().all(|f| *f))
}

fn has_run(free: &[bool], count: u64) -> bool {
    let mut run = 0;
    free.iter().any(|f| {
        run = if *f { run + 1 } else { 0 };
        run >= count
    })
}

/// Блоки покрывают ровно свободные кадры и слиты до конца.
fn verify(buddy: &Buddy, ram: &Ram, free: &[bool]) {
    for (at, mark) in ram.marks.iter().enumerate() {
        assert_eq!(mark & FREE != 0, free[at], "the free bit of frame {at}");
    }
    let mut at = 0;
    while at < KNOWN {
        match ram.mark(at) & !FREE {
            0 => {
                assert!(!free[at as usize], "free frame {at} is lost");
                at += 1;
            }
            mark => {
                let order = u32::from(mark) - 1;
                assert!(at.is_multiple_of(1 << order), "block {at} of order {order}");
                let cells = at as usize..(at + (1 << order)) as usize;
                assert!(
                    free[cells].iter().all(|f| *f),
                    "block {at} holds a used frame"
                );
                let half = at ^ (1 << order);
                assert!(
                    order == MAX_ORDER || half >= KNOWN || ram.mark(half) & !FREE != mark,
                    "halves {at} and {half} are not merged"
                );
                at += 1 << order;
            }
        }
    }
    assert_eq!(
        buddy.len(),
        free.iter().filter(|f| **f).count() as u64,
        "free count"
    );
}
