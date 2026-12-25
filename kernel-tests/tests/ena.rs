//! Драйвер ENA (`kernel/src/net/ena.rs`) против модели карты: в QEMU такой
//! карты нет.

#![allow(dead_code, unexpected_cfgs)]

extern crate alloc;

#[macro_use]
#[path = "nic/kernel.rs"]
mod kernel;
#[path = "nic/ena_card.rs"]
mod ena_card;
#[path = "nic/net.rs"]
mod net;
#[path = "../../kernel/src/pci_msix.rs"]
mod pci_msix;
#[path = "nic/rig.rs"]
mod rig;
/// Перечень карт (`nic.rs`) знает и gVNIC.
#[allow(unused_imports)]
#[path = "../../kernel/src"]
mod source {
    pub mod gve;
}

use ena_card::*;
#[cfg(feature = "gve-ap")]
use kernel::sync;
use kernel::{about, apic, memory, metrics, pci, rng, smp, time};
use net::nic::{Nic, TxOffload};
use rig::{Card, HEADERS, Rig, Rng, frame, seeds};
use source::gve;
use std::cell::RefCell;
use std::rc::Rc;
use wsos_ena::admin::feature;
use wsos_ena::regs::ResetReason;

type Edit = fn(&mut EnaCard);
type Opened = (Rc<RefCell<EnaCard>>, Result<Nic, &'static str>);

const SECOND: u64 = 1_000_000;
/// Кадров под все кольца карты: у открытой драйвер их не возвращает.
const RINGS: u64 = 18;

fn open(card: EnaCard) -> Opened {
    card.write_caps();
    rig::open(card, || net::ena::EnaNic::open(pci::SLOT).map(Nic::Ena))
}

fn rig(card: EnaCard) -> Rig<EnaCard> {
    let (card, nic) = open(card);
    Rig::new(card, nic.expect("the card opens"))
}

fn usual() -> EnaCard {
    kernel::boot();
    EnaCard::plug(true)
}

/// Отказ при открытии: карта получила сброс и DMA у неё нет.
#[track_caller]
fn refused((card, nic): Opened, what: &str) {
    let error = nic.err().unwrap_or_else(|| panic!("{what}: opened"));
    println!("{what}: {error}");
    assert!(!kernel::bus_master(), "{what}: DMA is still on");
    time::advance(1);
    assert!(card.borrow().is_reset(), "{what}: the card still runs");
    // Кольца возвращаются: карта их адресов не получила или сбросилась.
    assert_eq!(kernel::live_frames(), 0, "{what}: the rings are lost");
    kernel::check_memory();
}

fn resets(r: &Rig<EnaCard>) -> u64 {
    r.card().resets()
}

/// Карта сброшена по причине `reason`, поднялась и работает.
#[track_caller]
fn recovers(r: &mut Rig<EnaCard>, rng: &mut Rng, before: u64, reason: ResetReason) {
    r.wait(10 * SECOND, "recovery", |r| {
        resets(r) > before && r.nic.can_send()
    });
    assert_eq!(r.card().reasons[before as usize], reason as u32);
    r.wait(SECOND, "lost buffers", |r| r.tx_in_flight() == 0);
    r.check_exchange(rng, 400);
    kernel::check_memory();
}

#[test]
fn a_card_opens_with_its_address_and_mtu() {
    let no_mtu = 1 << feature::MTU;
    for llq in [false, true] {
        for (max, without, mtu) in [
            (9216, 0, 9001),
            (4000, 0, 4000),
            (1500, 0, 1500),
            (9216, no_mtu, 1500),
        ] {
            kernel::boot();
            let mut card = EnaCard::plug(llq);
            (card.max_mtu, card.without) = (max, without);
            let (_, nic) = open(card);
            let nic = nic.unwrap();
            assert_eq!((nic.mac(), nic.mtu()), (MAC, mtu));
            assert_eq!(
                (nic.offload(), nic.offload6(), nic.segments_v6()),
                ((true, true), true, true)
            );
            assert_eq!(
                kernel::interrupts(),
                (false, false),
                "interrupts of the firmware"
            );
            assert_eq!(kernel::live_frames(), RINGS);
        }
    }
    let mut card = usual();
    card.dma_bits = 36;
    let (_, nic) = open(card);
    assert_eq!(
        nic.err(),
        Some("ENA DMA address width is below the top of memory")
    );
    assert_eq!(kernel::live_frames(), 0);
}

/// Каждая команда по очереди получает негодный ответ. Необязательные (кадры
/// больше 1500 байт, LLQ, события) открытию не мешают.
#[test]
fn a_command_that_fails_fails_the_open_or_is_not_needed() {
    for llq in [false, true] {
        for answer in [
            Answer::Status(1),
            Answer::Silence,
            Answer::WrongId,
            Answer::Fatal,
        ] {
            let mut opened = Vec::new();
            for step in 0.. {
                kernel::boot();
                let mut card = EnaCard::plug(llq);
                card.fault = Some((step, answer));
                let start = time::now();
                let (card, nic) = open(card);
                let commands = card.borrow().commands.clone();
                assert!(time::now() - start < SECOND);
                if commands.len() <= step && nic.is_ok() {
                    break;
                }
                let what = format!("LLQ {llq}, command {step}, {answer:?}");
                match nic {
                    Err(_) => refused((card, nic), &what),
                    Ok(nic) => {
                        opened.push(step);
                        let mut r = Rig::new(card, nic);
                        r.check_exchange(&mut Rng::new(step as u64), 100);
                        assert_eq!(resets(&r), 1, "{what}");
                    }
                }
            }
            // Возможности событий, MTU, возможности и включение LLQ. Чужой номер
            // ответа на них драйвер считает отказом, сброса не делает.
            let optional: &[usize] = if llq { &[2, 5, 6, 7] } else { &[2, 5, 6] };
            let refusal = matches!(answer, Answer::Status(_) | Answer::WrongId);
            println!("LLQ {llq}, {answer:?}: opened after {opened:?}");
            assert_eq!(opened, if refusal { optional } else { &[] });
        }
    }
}

#[test]
fn a_card_that_never_resets_is_refused() {
    let mut card = usual();
    card.resets_work = false;
    let start = time::now();
    let (_, nic) = open(card);
    assert_eq!(nic.err(), Some("ENA reset timeout"));
    assert!(time::now() - start < SECOND && !kernel::bus_master());
}

#[test]
fn unusable_queues_are_refused() {
    let edits: [(&str, Edit); 11] = [
        ("odd completion queue", |c| c.cq_depth = 1000),
        ("no completion queue", |c| c.cq_depth = 0),
        ("one completion", |c| c.cq_depth = 1),
        ("completion queue beyond its memory", |c| c.cq_depth = 2048),
        ("no transmit doorbell", |c| c.doorbells[0] = 0),
        ("doorbell among the registers", |c| c.doorbells[1] = 0x54),
        ("doorbell outside the BAR", |c| c.doorbells[0] = 0x4000),
        ("doorbell far outside", |c| c.doorbells[3] = u32::MAX),
        ("one doorbell twice", |c| c.doorbells[1] = c.doorbells[0]),
        ("LLQ outside the BAR", |c| c.llq_offset = 0x10_0000 - 128),
        ("odd LLQ", |c| c.llq_offset = 4),
    ];
    for (what, edit) in edits {
        let mut card = usual();
        edit(&mut card);
        refused(open(card), what);
    }
}

#[test]
fn a_machine_out_of_memory_refuses_the_card() {
    for count in 0..8 {
        let card = usual();
        kernel::allow_allocations(count);
        let (_, nic) = open(card);
        assert_eq!(nic.err(), Some("no DMA memory for ENA ring"));
        // Карта об этой памяти не узнала: она возвращается.
        assert_eq!(kernel::live_frames(), 0);
    }
}

#[test]
fn frames_cross_the_ends_of_the_rings_intact() {
    seeds(5, |rng| {
        let mut card = EnaCard::plug(rng.below(2) == 0);
        card.cq_depth = rng.pick(&[64, 256, 1024]);
        if rng.below(2) == 0 {
            // Новые карты звонка головы завершений не дают.
            card.doorbells[2..].fill(0);
        }
        let mut r = rig(card);
        r.keep = rng.below(60);
        r.check_exchange(rng, 3_000);
        assert_eq!(resets(&r), 1, "the card was reset on the way");
        assert!(r.card().longest_burst <= 8, "the limit of an LLQ burst");
    });
}

/// Счётчики колец — 16 бит: переполнение не сбивает ни место, ни фазу.
#[test]
fn ring_counters_overflow_unnoticed() {
    let mut r = rig(usual());
    let mut rng = Rng::new(21);
    let small = frame(&mut rng, 0, 60);
    for turn in 0..2_200 {
        for _ in 0..32 {
            r.card().arrive(small.clone());
            assert!(r.send(&small, None));
        }
        r.poll(100);
        r.poll(100);
        let sent = r.card().sent();
        assert_eq!([sent.len(), r.got.len()], [32; 2], "turn {turn}");
        assert!(sent.iter().chain(&r.got).all(|f| *f == small));
        r.got.clear();
    }
    assert_eq!(resets(&r), 1);
}

/// Карта вообще не читает кольцо: дескрипторы целы, пока она не дойдёт до них.
#[test]
fn a_full_ring_makes_the_sender_wait() {
    seeds(4, |rng| {
        let mut card = EnaCard::plug(rng.below(2) == 0);
        card.cq_depth = 128;
        let mut r = rig(card);
        for _ in 0..10 {
            r.card().transmits = false;
            let mut out = Vec::new();
            let offload = TxOffload {
                l4: 34,
                payload: HEADERS,
                mss: Some(8949),
                v6: false,
            };
            loop {
                let len = 10_000 + rng.below(30_000);
                let frame = frame(rng, out.len(), len);
                if !r.send(&frame, Some(offload)) {
                    break;
                }
                out.push(frame);
                r.poll(1);
            }
            assert_eq!(out.len(), 128, "one completion for each frame");
            assert!(!r.nic.can_send());
            r.card().transmits = true;
            r.wait(SECOND, "transmission", |r| r.tx_in_flight() == 0);
            assert!(r.card().sent() == out);
            assert_eq!(std::mem::take(&mut r.card().cuts), [8949; 128]);
        }
        assert_eq!(resets(&r), 1);
        r.check_exchange(rng, 300);
    });
}

#[test]
fn a_stuck_transmission_resets_the_card_and_it_works_again() {
    seeds(4, |rng| {
        let mut r = rig(EnaCard::plug(rng.below(2) == 0));
        r.keep = rng.below(60);
        for _ in 0..3 {
            r.check_exchange(rng, 700);
            let before = resets(&r);
            r.card().lose = 1 + rng.below(5);
            for n in 0..20 {
                assert!(r.send(&frame(rng, n, 300), None));
            }
            r.run(SECOND * 49 / 10, 1_000);
            assert!(r.nic.can_send(), "reset before the deadline");
            r.run(SECOND * 2 / 10, 1_000);
            assert!(!r.nic.can_send(), "a stuck transmission was not noticed");
            recovers(&mut r, rng, before, ResetReason::MissingTxCompletion);
        }
    });
}

#[test]
fn a_silent_or_failed_card_is_reset_with_the_reason() {
    let mut r = rig(usual());
    let mut rng = Rng::new(31);
    let frames = kernel::live_frames();
    for _ in 0..3 {
        r.run(20 * SECOND, 1_000);
        let before = resets(&r);
        r.card().keep_alive = false;
        r.run(SECOND * 49 / 10, 1_000);
        assert!(r.nic.can_send());
        r.wait(3 * SECOND, "the missing keep-alive", |r| !r.nic.can_send());
        r.card().keep_alive = true;
        recovers(&mut r, &mut rng, before, ResetReason::KeepAliveTimeout);

        let before = resets(&r);
        r.card().raise_fatal();
        r.wait(10_000, "the fatal status", |r| !r.nic.can_send());
        recovers(&mut r, &mut rng, before, ResetReason::Generic);

        let before = resets(&r);
        r.card().event(1, 0);
        r.wait(10_000, "the fatal event", |r| !r.nic.can_send());
        recovers(&mut r, &mut rng, before, ResetReason::Generic);
    }
    assert_eq!(kernel::live_frames(), frames, "resets take memory");
}

#[test]
fn a_reset_that_never_ends_does_not_hold_the_kernel() {
    let mut r = rig(usual());
    let mut rng = Rng::new(33);
    r.card().completes = false;
    for n in 0..100 {
        assert!(r.send(&frame(&mut rng, n, 300), None));
    }
    r.poll(100);
    r.card().resets_work = false;
    // Каждый вызов драйвера проверен на ожидание в `Rig::call`.
    r.run(100 * SECOND, 1_000);
    assert!(r.nic.down_since().is_some() && !r.nic.can_send());
    assert_eq!(
        r.tx_in_flight(),
        100,
        "the card may still read these buffers"
    );
    // Карту вынули и вернули.
    r.card().vanish();
    r.run(100 * SECOND, 1_000);
    assert_eq!(r.tx_in_flight(), 100);
    r.card().completes = true;
    r.card().resets_work = true;
    r.wait(130 * SECOND, "recovery", |r| r.nic.can_send());
    assert!(r.nic.down_since().is_none());
    r.wait(SECOND, "lost buffers", |r| r.tx_in_flight() == 0);
    r.check_exchange(&mut rng, 500);
}

#[test]
fn a_command_that_fails_during_recovery_is_repeated() {
    for answer in [
        Answer::Status(1),
        Answer::Silence,
        Answer::WrongId,
        Answer::Fatal,
    ] {
        let mut r = rig(usual());
        let mut rng = Rng::new(35);
        let steps = r.card().commands.len();
        for step in 0..steps {
            for n in 0..10 {
                assert!(r.send(&frame(&mut rng, n, 300), None));
            }
            r.card().fault = Some((step, answer));
            r.card().raise_fatal();
            r.run(SECOND, 1_000);
            r.card().fault = None;
            r.wait(10 * SECOND, "recovery", |r| r.nic.can_send());
            r.wait(SECOND, "lost buffers", |r| r.tx_in_flight() == 0);
            r.check_exchange(&mut rng, 50);
        }
        assert!(resets(&r) > steps as u64 + 1, "{answer:?}");
    }
}

/// После сброса карта не та, под которую сделан адаптер: работать с ней нельзя.
#[test]
fn a_card_that_changed_across_a_reset_stays_down() {
    let edits: [(Edit, Edit); 3] = [
        (|c| c.mac[5] ^= 1, |c| c.mac = MAC),
        (|c| c.offload = 0, |c| c.offload = 0b110_1011),
        (|c| c.without = 1 << feature::MTU, |c| c.without = 0),
    ];
    for (change, back) in edits {
        let mut r = rig(usual());
        change(&mut r.card());
        r.card().raise_fatal();
        r.run(5 * SECOND, 1_000);
        assert!(r.nic.down_since().is_some() && !r.nic.can_send());
        back(&mut r.card());
        r.wait(20 * SECOND, "recovery", |r| r.nic.can_send());
        r.check_exchange(&mut Rng::new(36), 100);
    }
}

/// Счётчики идут через очередь команд, keep-alive — через очередь событий;
/// обе много раз проходят край.
#[test]
fn a_quiet_hour_does_not_wear_the_card_out() {
    let mut r = rig(usual());
    let start = r.card().commands.len();
    r.card().exceeded = 78;
    r.run(3_600 * SECOND, 100_000);
    let asked = r.card().commands.len() - start;
    assert!((1_400..1_450).contains(&asked), "{asked} questions");
    assert_eq!(resets(&r), 1);
    assert_eq!(metrics::ENA_BW_IN_EXCEEDED.get(), 78);
    for up in [false, true] {
        r.card().event(0, up.into());
        r.run(10_000, 1_000);
        assert_eq!(r.nic.link_up(), up);
    }
    r.check_exchange(&mut Rng::new(37), 300);
}

/// Карта не отвечает на вопрос о счётчиках: обмен идёт дальше.
#[test]
fn unanswered_statistics_do_not_stop_the_traffic() {
    for answer in [Answer::Status(1), Answer::Silence, Answer::WrongId] {
        let mut r = rig(usual());
        let next = r.card().commands.len();
        r.card().fault = Some((next, answer));
        r.run(20 * SECOND, 1_000);
        r.check_exchange(&mut Rng::new(38), 300);
        assert_eq!(resets(&r), 1);
    }
}

/// Машину остановили вместе с картой: её молчание — не зависание.
#[test]
fn a_paused_machine_is_not_a_stuck_card() {
    for completes in [true, false] {
        let mut r = rig(usual());
        let mut rng = Rng::new(39);
        r.run(SECOND, 1_000);
        r.card().completes = completes;
        for n in 0..10 {
            assert!(r.send(&frame(&mut rng, n, 300), None));
        }
        r.poll(100);
        time::pause(60 * SECOND);
        r.poll(100);
        r.card().completes = true;
        r.wait(SECOND, "completions", |r| r.tx_in_flight() == 0);
        r.check_exchange(&mut rng, 100);
        assert_eq!(resets(&r), 1, "the pause was taken for a stuck card");
    }
}

#[test]
fn a_lying_card_does_not_break_the_driver() {
    seeds(60, |rng| {
        let mut r = rig(EnaCard::plug(rng.below(2) == 0));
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
            r.wait(100 * SECOND, "recovery", |r| r.nic.can_send());
            let before = resets(&r);
            r.card().raise_fatal();
            r.wait(10 * SECOND, "the reset", |r| {
                resets(r) > before && r.nic.can_send()
            });
            r.wait(SECOND, "lost buffers", |r| r.tx_in_flight() == 0);
            r.honest = true;
        }
    });
}
