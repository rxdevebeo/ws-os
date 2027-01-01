//! Драйвер gVNIC (`kernel/src/gve.rs`, `kernel/src/gve/dqo.rs`) против модели
//! карты: в QEMU такой карты нет. С двумя парами очередей:
//! `cargo test -p wsos-kernel-tests --test gve --features gve-ap`.

#![allow(dead_code, unexpected_cfgs)]

extern crate alloc;

#[macro_use]
#[path = "nic/kernel.rs"]
mod kernel;
#[path = "nic/gve_card.rs"]
mod gve_card;
#[path = "nic/net.rs"]
mod net;
#[path = "../../kernel/src/pci_msix.rs"]
mod pci_msix;
#[path = "nic/rig.rs"]
mod rig;
/// Вложенный модуль, чтобы `mod dqo;` драйвера нашёл свой файл.
#[path = "../../kernel/src"]
mod source {
    pub mod gve;
}

use gve_card::*;
#[cfg(feature = "gve-ap")]
use kernel::sync;
use kernel::{about, apic, memory, metrics, pci, rng, smp, time};
use net::nic::{Nic, TxOffload};
use rig::{Card, HEADERS, Rig, Rng, frame, seeds};
use source::gve;
use std::cell::RefCell;
use std::rc::Rc;

type Edit = fn(&mut GveCard);
type Opened = (Rc<RefCell<GveCard>>, Result<Nic, &'static str>);

const PAIRS: usize = if cfg!(feature = "gve-rss") { 2 } else { 1 };
const BUFFERS: usize = 960;
const VECTORS: u16 = 5;
const SECOND: u64 = 1_000_000;

fn open(card: GveCard) -> Opened {
    let revision = card.revision;
    gve::enable_runtime_irqs();
    rig::open(card, || {
        gve::GveNic::open(pci::SLOT, revision, 0).map(Nic::Gve)
    })
}

fn rig(card: GveCard) -> Rig<GveCard> {
    let (card, nic) = open(card);
    Rig::new(card, nic.expect("the card opens"))
}

/// Новая машина с картой, как в GCE.
fn usual() -> GveCard {
    kernel::boot();
    GveCard::plug(1, VECTORS)
}

/// Отказ при открытии: память цела и возвращена, карта в сбросе и без DMA.
#[track_caller]
fn refused((card, nic): Opened, what: &str) {
    let error = nic.err().unwrap_or_else(|| panic!("{what}: opened"));
    println!("{what}: {error}");
    assert_eq!(kernel::live_frames(), 0, "{what}: frames are lost");
    assert!(!kernel::bus_master(), "{what}: DMA is still on");
    assert!(card.borrow().is_reset(), "{what}: the card still runs");
    kernel::check_memory();
}

fn is_down(r: &Rig<GveCard>) -> bool {
    r.nic.down_since().is_some()
}

#[track_caller]
fn recovers(r: &mut Rig<GveCard>, rng: &mut Rng) {
    r.wait(10 * SECOND, "recovery", |r| !is_down(r));
    r.check_exchange(rng, 600);
    r.card().check_doorbells();
    kernel::check_memory();
}

#[test]
fn a_card_opens_with_its_address_and_mtu() {
    let _one = kernel::exclusive();
    for revision in [0, 1] {
        for (network, used) in [(1460, 1460), (8896, 2034)] {
            kernel::boot();
            let mut card = GveCard::plug(revision, VECTORS);
            card.mtu = network;
            let (card, nic) = open(card);
            let nic = nic.unwrap();
            assert_eq!((nic.mac(), nic.mtu()), (MAC, used));
            assert_eq!(nic.rx_count(), BUFFERS);
            assert_eq!(kernel::interrupts(), (false, true));
            let created = |op| card.borrow().commands.iter().filter(|&&c| c == op).count();
            assert_eq!([created(CREATE_TX), created(CREATE_RX)], [PAIRS; 2]);
            drop(nic);
            assert_eq!(kernel::live_frames(), 0);
            assert!(card.borrow().is_reset());
            kernel::check_memory();
        }
    }
}

#[test]
fn a_command_that_fails_fails_the_open() {
    let _one = kernel::exclusive();
    let failed = Answer::Status(0xFFFF_FFF7);
    for opcode in [VERIFY, DESCRIBE, RESOURCES, CREATE_TX, CREATE_RX] {
        for answer in [failed, Answer::Status(0), Answer::Silence] {
            for revision in [0, 1] {
                kernel::boot();
                let mut card = GveCard::plug(revision, VECTORS);
                card.faults = vec![(opcode, answer)];
                let start = time::now();
                refused(open(card), &format!("opcode {opcode}, {answer:?}"));
                assert!(time::now() - start < 3 * SECOND);
            }
        }
    }
    // Прошивка без проверки совместимости годится.
    let mut card = usual();
    card.faults = vec![(VERIFY, Answer::Status(wsos_gve::UNIMPLEMENTED))];
    rig(card).check_exchange(&mut Rng::new(1), 100);
}

/// Без ответа о сбросе карта может ещё писать: память не возвращается.
#[test]
fn a_card_that_never_resets_keeps_its_frames() {
    let _one = kernel::exclusive();
    let mut card = usual();
    card.resets_work = false;
    let (_, nic) = open(card);
    assert_eq!(nic.err(), Some("initial reset timed out"));
    assert_eq!(kernel::live_frames(), 0);

    for opcode in [VERIFY, DESCRIBE, RESOURCES, CREATE_TX, CREATE_RX] {
        let mut card = usual();
        card.faults = vec![(opcode, Answer::Silence)];
        let card = Rc::new(RefCell::new(card));
        let device = card.clone();
        // Первый сброс удаётся, следующие — нет.
        kernel::attach(Box::new(move |now| {
            let mut card = device.borrow_mut();
            card.resets_work = card.is_reset();
            card.step(now);
        }));
        kernel::begin_call();
        assert!(gve::GveNic::open(pci::SLOT, 1, 0).is_err());
        assert!(!card.borrow().is_reset());
        assert!(kernel::live_frames() > 0, "opcode {opcode}");
        assert!(!kernel::bus_master());
        kernel::check_memory();
    }
}

#[test]
fn an_unusable_description_is_refused() {
    let _one = kernel::exclusive();
    let edits: [(&str, Edit); 12] = [
        ("odd transmit ring", |c| c.tx_entries = 1000),
        ("odd receive ring", |c| c.rx_entries = 1000),
        ("no transmit ring", |c| c.tx_entries = 0),
        ("no receive ring", |c| c.rx_entries = 0),
        ("short transmit ring", |c| c.tx_entries = 512),
        ("short receive ring", |c| c.rx_entries = 256),
        ("long transmit ring", |c| c.tx_entries = 8192),
        ("long receive ring", |c| c.rx_entries = 8192),
        ("small MTU", |c| c.mtu = 575),
        ("no counters", |c| c.counters = 0),
        ("no DQO", |c| {
            c.descriptor = Some(c.describe(&[option(2, 0, &[0; 4])]))
        }),
        ("unknown DQO features", |c| {
            c.descriptor = Some(c.describe(&[option(4, 1, &[0; 8])]))
        }),
    ];
    for (what, edit) in edits {
        let mut card = usual();
        edit(&mut card);
        refused(open(card), what);
    }
    for vectors in [0, 1, 2] {
        kernel::boot();
        let (_, nic) = open(GveCard::plug(1, vectors));
        assert!(nic.is_err());
        assert_eq!(kernel::live_frames(), 0);
    }
    for (what, doorbells) in [
        ("one doorbell for both queues", [100, 100, 102, 103]),
        ("doorbell outside the BAR", [100, 0x4000, 102, 103]),
        ("doorbell far outside", [u32::MAX, 101, 102, 103]),
    ] {
        let mut card = usual();
        card.queue_doorbells = doorbells;
        refused(open(card), what);
    }
}

/// Описание карты — что угодно: драйвер либо открывает её, либо отказывает.
#[test]
fn any_description_leaves_the_driver_whole() {
    let _one = kernel::exclusive();
    seeds(300, |rng| {
        let mut card = GveCard::plug(1, VECTORS);
        let mut bytes = card.describe(&[
            option(4, 0, &[0, 0, 0, 0x80, 0, 0, 0, 0]),
            option(14, 0, &[0, 0, 0, 0, 0, 40, 0, 128]),
        ]);
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(bytes.len());
            let any = rng.next() as u8;
            bytes[at] = rng.pick(&[0, 1, 0x80, 0xFF, any]);
        }
        card.tx_entries = u16::from_be_bytes([bytes[10], bytes[11]]);
        card.rx_entries = u16::from_be_bytes([bytes[12], bytes[13]]);
        card.descriptor = Some(bytes);
        let (card, nic) = open(card);
        drop(nic);
        assert_eq!(kernel::live_frames(), 0);
        assert!(card.borrow().is_reset());
    });
}

#[test]
fn a_machine_out_of_memory_refuses_the_card() {
    let _one = kernel::exclusive();
    for count in 0.. {
        let card = usual();
        kernel::allow_allocations(count);
        let opened = open(card);
        // Без памяти на вторую пару карта работает одной.
        if opened.1.is_ok() {
            assert_eq!(count, 10, "allocations of an open card");
            break;
        }
        refused(opened, &format!("{count} allocations"));
    }
}

#[test]
fn frames_cross_the_ends_of_the_rings_intact() {
    let _one = kernel::exclusive();
    seeds(6, |rng| {
        let mut card = GveCard::plug(rng.below(2) as u8, VECTORS);
        card.tx_entries = rng.pick(&[1024, 2048]);
        card.rx_entries = rng.pick(&[512, 1024, 2048]);
        let mut r = rig(card);
        r.keep = rng.below(100);
        let resets = r.card().resets();
        r.check_exchange(rng, 5_000 * PAIRS);
        assert_eq!(r.card().resets(), resets, "the card was reset on the way");
        r.card().check_doorbells();
        let Rig { nic, .. } = r;
        drop(nic);
    });
}

/// Карта вообще не читает кольцо: дескрипторы целы, пока она не дойдёт до них.
/// Буферов приёма — по памяти машины, а длину кольца меняет только карта,
/// которая это разрешила.
#[test]
fn a_big_machine_takes_the_longest_receive_ring() {
    let _one = kernel::exclusive();
    let lengths = [0, 0, 0, 0, 16, 0, 16, 0, 2, 0, 1, 0];
    for (feature, gib, ring, buffers) in [
        (1, 16, 4096, 4032),
        (1, 2, 4096, 2048),
        (1, 1, 2048, 1024),
        (1, 0, 1024, BUFFERS),
        (0, 16, 1024, BUFFERS),
    ] {
        let mut card = usual();
        memory::CLAIMED.store(gib << 30, std::sync::atomic::Ordering::Relaxed);
        card.rx_chosen = Some(ring);
        card.descriptor = Some(card.describe(&[
            option(4, 0, &[0, 0, 0, 0x80 | feature, 0, 0, 0, 0]),
            option(6, 0, &lengths),
            option(14, 0, &[0, 0, 0, 0, 0, 40, 0, 128]),
        ]));
        let mut r = rig(card);
        memory::CLAIMED.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(r.nic.rx_count(), buffers, "{gib} GiB");
        r.check_exchange(&mut Rng::new(7), 9_000 * PAIRS);
        r.card().check_doorbells();
        drop(r);
        kernel::check_memory();
    }
}

#[test]
fn a_full_ring_makes_the_sender_wait() {
    let _one = kernel::exclusive();
    seeds(2, |rng| {
        let mut r = rig(GveCard::plug(1, VECTORS));
        for _ in 0..3 {
            r.card().transmits = false;
            let mut out = Vec::new();
            let offload = TxOffload {
                l4: 34,
                payload: HEADERS,
                mss: Some(1400),
                v6: false,
            };
            loop {
                let len = 40_000 + rng.below(8_000);
                // Один поток: все кадры — в одно кольцо.
                let frame = frame(rng, 8 * out.len(), len);
                if !r.send(&frame, Some(offload)) {
                    break;
                }
                out.push(frame);
                r.poll(1);
            }
            // По 4 дескриптора на кадр: кольцо кончилось раньше буферов.
            assert!((250..256).contains(&out.len()), "{}", out.len());
            assert!(!r.nic.can_send());
            r.card().transmits = true;
            r.wait(SECOND, "transmission", |r| r.tx_in_flight() == 0);
            let sent = r.card().sent();
            assert_eq!(sent.len(), out.len());
            for (want, got) in out.iter().zip(&sent) {
                assert!(want[..50] == got[..50] && want[52..] == got[52..]);
                // Из суммы псевдозаголовка вычтена длина TCP.
                let sum = |f: &[u8]| u32::from(u16::from_be_bytes([f[50], f[51]]));
                let back = sum(got) + (want.len() - 34) as u32;
                assert_eq!(back % 0xFFFF, sum(want) % 0xFFFF);
            }
            let cuts = std::mem::take(&mut r.card().cuts);
            let wanted = out.iter().map(|f| (f.len() - HEADERS, 1400, HEADERS as u8));
            assert!(cuts.into_iter().eq(wanted));
        }
        assert_eq!(r.card().resets(), 1);
        r.check_exchange(rng, 500);
    });
}

#[test]
fn a_flawed_frame_is_dropped_and_its_buffer_reused() {
    let _one = kernel::exclusive();
    let mut r = rig(usual());
    let mut rng = Rng::new(3);
    let mut good = Vec::new();
    for n in 0..3_000 {
        let whole = frame(&mut rng, 8 * n, 200);
        r.card().arrive_flawed(whole.clone(), Flaw::Error);
        r.card().arrive_flawed(whole.clone(), Flaw::Split);
        r.card().arrive_flawed(vec![1; 2_000], Flaw::Error);
        r.card().arrive(whole.clone());
        good.push(whole);
        r.poll(20);
    }
    r.wait(SECOND, "reception", |r| r.got.len() == good.len());
    assert!(r.got == good);
    assert_eq!(r.card().resets(), 1);
}

#[test]
fn a_silent_card_is_reset_and_works_again() {
    let _one = kernel::exclusive();
    seeds(4, |rng| {
        let mut r = rig(GveCard::plug(1, VECTORS));
        r.keep = rng.below(60);
        for _ in 0..3 {
            r.check_exchange(rng, 700);
            let resets = r.card().resets();
            // Пропали все: карта молчит.
            r.card().lose = 20;
            for n in 0..20 {
                assert!(r.send(&frame(rng, n, 300), None));
            }
            r.run(SECOND * 19 / 10, 1_000);
            assert!(!is_down(&r), "reset before the deadline");
            r.run(SECOND * 2 / 10, 1_000);
            assert!(is_down(&r), "a silent card was not noticed");
            recovers(&mut r, rng);
            assert_eq!(r.card().resets(), resets + 1);
        }
    });
}

#[test]
fn a_few_lost_completions_do_not_reset_the_card() {
    let _one = kernel::exclusive();
    seeds(4, |rng| {
        let mut r = rig(GveCard::plug(1, VECTORS));
        r.check_exchange(rng, 700);
        let resets = r.card().resets();
        let lose = |r: &mut Rig<GveCard>, rng: &mut Rng, lost: usize| {
            r.card().lose = lost;
            for n in 0..40 {
                if n == 20 {
                    // Пропавшие уже сняты картой, эти она завершит.
                    r.wait(SECOND, "the losses", |r| r.card().lose == 0);
                }
                assert!(r.send(&frame(rng, n, 300), None));
            }
            r.run(SECOND * 3, 1_000);
        };
        lose(&mut r, rng, 4);
        assert_eq!((is_down(&r), r.tx_in_flight()), (false, 4));
        // Кольцо обходит пропавших не один раз.
        for turn in 0..30 {
            for n in 0..100 {
                assert!(r.send(&frame(rng, turn * 100 + n, 300), None), "the ring is full");
            }
            r.wait(SECOND, "completions", |r| r.tx_in_flight() == 4);
        }
        lose(&mut r, rng, 4);
        assert_eq!((is_down(&r), r.tx_in_flight()), (false, 8));
        assert_eq!(r.card().resets(), resets);
        // Больше предела хотя бы в одной из двух очередей.
        lose(&mut r, rng, 17);
        r.wait(10 * SECOND, "recovery", |r| !is_down(r) && r.tx_in_flight() == 0);
        assert_eq!(r.card().resets(), resets + 1);
        r.check_exchange(rng, 600);
        kernel::check_memory();
    });
}

#[test]
fn a_reset_that_never_ends_does_not_hold_the_kernel() {
    let _one = kernel::exclusive();
    let mut r = rig(usual());
    let mut rng = Rng::new(5);
    r.card().completes = false;
    r.card().resets_work = false;
    for n in 0..100 {
        assert!(r.send(&frame(&mut rng, n, 300), None));
    }
    // Каждый вызов драйвера проверен на ожидание в `Rig::call`.
    r.run(30 * SECOND, 1_000);
    assert!(is_down(&r) && !r.nic.can_send());
    assert_eq!(
        r.tx_in_flight(),
        100,
        "the card may still read these buffers"
    );
    r.card().completes = true;
    r.card().resets_work = true;
    recovers(&mut r, &mut rng);
}

#[test]
fn a_command_that_fails_during_recovery_is_repeated() {
    let _one = kernel::exclusive();
    for opcode in [VERIFY, RESOURCES, CREATE_TX, CREATE_RX] {
        for answer in [Answer::Status(0xFFFF_FFF7), Answer::Silence] {
            let mut r = rig(usual());
            let mut rng = Rng::new(opcode.into());
            r.check_exchange(&mut rng, 100);
            r.card().faults = vec![(opcode, answer)];
            r.card().ask_for_reset();
            r.run(4 * SECOND, 1_000);
            r.card().faults.clear();
            recovers(&mut r, &mut rng);
            assert!(r.card().resets() >= 3, "opcode {opcode}, {answer:?}");
        }
    }
}

#[test]
fn a_card_that_asks_for_a_reset_gets_it() {
    let _one = kernel::exclusive();
    let mut r = rig(usual());
    let mut rng = Rng::new(9);
    let frames = kernel::live_frames();
    for resets in 2..12 {
        r.card().ask_for_reset();
        r.run(20_000, 1_000);
        assert!(is_down(&r));
        recovers(&mut r, &mut rng);
        assert_eq!(r.card().resets(), resets);
    }
    assert_eq!(kernel::live_frames(), frames, "resets take memory");
}

/// Машину остановили вместе с картой: её молчание — не зависание.
#[test]
fn a_paused_machine_is_not_a_stuck_card() {
    let _one = kernel::exclusive();
    for completes in [true, false] {
        let mut r = rig(usual());
        let mut rng = Rng::new(11);
        r.card().completes = completes;
        for n in 0..50 {
            assert!(r.send(&frame(&mut rng, n, 300), None));
        }
        r.poll(100);
        time::pause(60 * SECOND);
        r.poll(100);
        r.card().completes = true;
        r.wait(SECOND, "completions", |r| r.tx_in_flight() == 0);
        r.check_exchange(&mut rng, 100);
        assert_eq!(r.card().resets(), 1, "the pause was taken for a stuck card");
    }
}

#[test]
fn an_interrupt_comes_for_every_batch() {
    let _one = kernel::exclusive();
    let mut r = rig(usual());
    let mut rng = Rng::new(13);
    r.run(1_000, 100);
    for n in 0..100 {
        assert!(!gve::irq_pending());
        r.card().arrive(frame(&mut rng, n, 100));
        time::advance(10);
        r.card().deliver();
        assert!(gve::irq_pending(), "no interrupt for frame {n}");
        // Первый опрос разбирает кольцо, следующие снова включают прерывание.
        r.run(1_000, 100);
        assert_eq!(r.got.len(), n + 1);
    }
}

/// Негодные звонки прерываний: карта работает опросом и лишнего не пишет.
#[test]
fn bad_interrupt_doorbells_leave_the_card_polling() {
    let _one = kernel::exclusive();
    for first in [100, 0x4000, u32::MAX - 8] {
        let mut card = usual();
        card.first_irq_doorbell = first;
        let mut r = rig(card);
        assert!(!kernel::interrupts().1);
        // Блоки модели на тех же звонках стирали бы их.
        if first != 100 {
            r.check_exchange(&mut Rng::new(14), 300);
        }
    }
}

#[test]
fn a_lying_card_does_not_break_the_driver() {
    let _one = kernel::exclusive();
    seeds(60, |rng| {
        let mut r = rig(GveCard::plug(1, VECTORS));
        r.keep = rng.below(60);
        for _ in 0..3 {
            let count = 50 + rng.below(100);
            r.check_exchange(rng, count);
            r.honest = false;
            r.card().liar = Some(rng.clone());
            for n in 0..200 {
                let len = 60 + rng.below(1_300);
                r.card().arrive(frame(rng, n, len));
                r.send(&frame(rng, n, len), None);
                let us = rng.below(20_000) as u64;
                r.poll(us);
            }
            r.card().liar = None;
            r.card().stop_traffic();
            // Сброс убирает следы неправды: дальше карта снова честная.
            r.wait(10 * SECOND, "recovery", |r| !is_down(r));
            r.card().ask_for_reset();
            r.wait(SECOND, "the requested reset", |r| is_down(r));
            r.wait(10 * SECOND, "recovery", |r| {
                !is_down(r) && r.tx_in_flight() == 0
            });
            r.honest = true;
        }
    });
}
