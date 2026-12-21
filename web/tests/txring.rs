//! Ячейки кадров отправки против полного перебора.

use wsos_web::txring::TxRing;

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_frames_never_overlap() {
    for seed in 0..400u64 {
        let mut s = seed;
        let len = 1 + (splitmix(&mut s) % 40) as usize;
        let mut ring = TxRing::new(len);
        let mut owner = vec![None; len];
        let mut live: Vec<(usize, usize)> = Vec::new();
        for id in 0..600u32 {
            let r = splitmix(&mut s);
            if r % 5 < 3 {
                let n = 1 + (r >> 8) as usize % 5;
                let possible =
                    n <= len && (0..=len - n).any(|at| owner[at..at + n].iter().all(Option::is_none));
                assert_eq!(ring.fits(n), possible, "{n} of {owner:?}");
                let got = ring.take(n);
                assert_eq!(got.is_some(), possible);
                if let Some(at) = got {
                    for cell in &mut owner[at..at + n] {
                        assert!(cell.replace(id).is_none(), "cells are shared");
                    }
                    live.push((at, n));
                }
            } else if !live.is_empty() {
                // Чаще — самый старый, как у карты.
                let i = if r & 256 == 0 { 0 } else { (r >> 16) as usize % live.len() };
                let (at, n) = live.remove(i);
                assert!(n == 1 || !ring.give(at + 1), "a frame starts at its first cell only");
                assert!(ring.give(at));
                assert!(!ring.give(at), "returned twice");
                owner[at..at + n].fill(None);
            }
        }
    }
}

#[test]
fn frames_in_order_fill_the_whole_ring() {
    let mut ring = TxRing::new(256);
    let frames: Vec<usize> = std::iter::from_fn(|| ring.take(4)).collect();
    assert_eq!(frames.len(), 64);
    assert!(!ring.fits(1));
    for at in frames {
        assert!(ring.give(at));
        assert_eq!(ring.take(4), Some(at));
    }
}

#[test]
fn bad_numbers_are_refused() {
    let mut ring = TxRing::new(4);
    assert!(!ring.give(0) && !ring.give(4) && !ring.give(usize::MAX));
    assert_eq!(ring.take(0), None);
    assert_eq!(ring.take(5), None);
    assert_eq!(ring.take(3), Some(0));
    assert_eq!(ring.take(2), None);
    assert_eq!(ring.take(1), Some(3));
}
