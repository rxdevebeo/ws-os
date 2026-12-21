//! Проверка драйвера в OpenVMM (фича `storvsc-test`, `tools/test-openvmm.sh`
//! с `STORVSC=1`). Диск на 64 МиБ готовит скрипт: блоки [`GIVEN`] заполнены
//! узором 1. Ядро их читает, пишет узор 2 и читает его назад; записанное
//! скрипт проверяет ещё и в файле диска.

use super::{Op, StorvscDisk};
use crate::blk::{Device, Frame};
use crate::{apic, executor, metrics, time};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;
use core::task::{Context, Waker};
use wsos_store::{BLOCK, BlockBuf, Error};

const BLOCKS: u64 = (64 << 20) / BLOCK as u64;
const GIVEN: Range<u64> = 256..1280;
const WRITTEN: Range<u64> = 4096..6144;
/// Каждый третий блок: соседних нет, по блоку на команду.
const SPARSE: Range<u64> = 8192..8592;

fn word(seed: u64, block: u64, i: usize) -> u64 {
    (block * 512 + i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ seed
}

fn fill(seed: u64, block: u64, data: &mut [u8; BLOCK]) {
    for (i, out) in data.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *out = word(seed, block, i).to_le_bytes();
    }
}

fn check<B: BlockBuf>(seed: u64, items: &mut [(u64, B)]) -> Result<(), &'static str> {
    for (block, buf) in items {
        let words = buf.bytes().as_chunks::<8>().0;
        if words.iter().enumerate().any(|(i, w)| *w != word(seed, *block, i).to_le_bytes()) {
            log!("test", "storvsc: wrong data in block {block}");
            return Err("wrong data");
        }
    }
    Ok(())
}

fn frames(blocks: impl Iterator<Item = u64>) -> Vec<(u64, Frame)> {
    blocks.map(|block| (block, Frame::new().expect("no frames"))).collect()
}

/// Пропускная способность шага для лога.
fn timed<T>(what: &str, blocks: usize, run: impl FnOnce() -> T) -> T {
    let since = time::uptime_us();
    let out = run();
    let us = time::uptime_us() - since;
    log!("test", "storvsc: {what}: {blocks} blocks in {us} us");
    out
}

fn io(disk: &mut StorvscDisk) -> Result<(), &'static str> {
    let mut given = frames(GIVEN);
    timed("read", given.len(), || disk.sync_batch(Op::Read, &mut given)).map_err(|_| "read")?;
    check(1, &mut given)?;

    for (what, range, step) in [("write", WRITTEN, 1), ("sparse write", SPARSE, 3)] {
        let mut items = frames(range.step_by(step));
        for (block, buf) in &mut items {
            fill(2, *block, buf.bytes());
        }
        let count = items.len();
        let run = || executor::block_on(disk.run(Op::Write, &mut items, 0));
        timed(what, count, run).map_err(|_| "write")?;
        for (_, buf) in &mut items {
            buf.bytes().fill(0);
        }
        let run = || executor::block_on(disk.run(Op::Read, &mut items, 100));
        timed("read back", count, run).map_err(|_| "read back")?;
        check(2, &mut items)?;
    }

    // Буфер из кучи, не по границе страницы, и последний блок диска.
    let mut data = Box::new([0; BLOCK]);
    fill(2, BLOCKS - 1, &mut data);
    disk.write(BLOCKS - 1, &data).map_err(|_| "single write")?;
    disk.flush().map_err(|_| "flush")?;
    data.fill(0);
    disk.read(BLOCKS - 1, &mut data).map_err(|_| "single read")?;
    check(2, &mut [(BLOCKS - 1, data)])?;

    for block in [BLOCKS, u64::MAX] {
        let refused = disk.sync_batch(Op::Read, &mut frames([block].into_iter()));
        if !matches!(refused, Err(Error::Invalid(_))) {
            return Err("a block beyond the disk is not refused");
        }
    }
    executor::block_on(disk.rescan()).map_err(|_| "rescan")?;
    if disk.blocks() != BLOCKS { Err("the size has changed") } else { Ok(()) }
}

/// Ответ приходит прерыванием: таймер стоит, и разбудить `hlt` больше некому.
/// Без прерывания машина замрёт, и скрипт это заметит.
fn interrupt(disk: &StorvscDisk) -> Result<(), &'static str> {
    const READS: u64 = 100;
    apic::timer_stop();
    let (ticks, since) = (metrics::TIMER_TICKS.get(), time::uptime_us());
    let mut halts = 0;
    for block in GIVEN.take(READS as usize) {
        let mut items = frames([block].into_iter());
        let mut read = Box::pin(disk.run(Op::Read, &mut items, 0));
        let mut cx = Context::from_waker(Waker::noop());
        while read.as_mut().poll(&mut cx).map_err(|_| "read by interrupt")?.is_pending() {
            // `yield_now` тоже возвращает `Pending`: сон — только без ответа.
            crate::vmbus::poll();
            super::poll();
            if super::with(disk.controller, |c| c.slots.iter().any(|s| s.state == super::State::InFlight)) {
                halts += 1;
                x86_64::instructions::interrupts::enable_and_hlt();
                x86_64::instructions::interrupts::disable();
            }
        }
        drop(read);
        check(1, &mut items)?;
    }
    let us = time::uptime_us() - since;
    let ticks = metrics::TIMER_TICKS.get() - ticks;
    apic::timer_start();
    log!("test", "storvsc: {READS} reads by interrupt: {us} us, {halts} halts, {ticks} timer ticks");
    if ticks > 1 || halts == 0 { Err("the interrupt is not tested") } else { Ok(()) }
}

pub fn run() {
    let found = crate::blk::disks();
    log!("test", "storvsc: {} disks", found.len());
    let disk = found.iter().find_map(|f| match &f.disk {
        Device::Storvsc(disk) if disk.blocks() == BLOCKS => Some(disk.clone()),
        _ => None,
    });
    let result = match disk {
        Some(mut disk) => io(&mut disk).and_then(|()| interrupt(&disk)),
        None => Err("no test disk"),
    };
    match result {
        Ok(()) => log!("test", "storvsc-test passed"),
        Err(e) => log!("test", "FAIL storvsc-test: {e}"),
    }
    crate::blk::give_back(found);
    // Диски не нужны: проверка отключения, как перед запуском ядра выпуска.
    crate::vmbus::stop();
    log!("test", "storvsc-test: the bus is stopped");
}
