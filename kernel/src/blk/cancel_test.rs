//! Брошенные запросы к диску (фича `disk-cancel-test`,
//! `tools/test-disk-cancel.sh`). Скрипт по строкам лога останавливает диск
//! virtio в QEMU и отпускает его. Блоки диска [`KEPT`] и дальше портятся.

use super::{Device, Frame, Op};
use crate::ahci::AhciDisk;
use crate::{apic, metrics, time};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use wsos_fat::BlockDevice;
use wsos_store::{BLOCK, BlockBuf};
use x86_64::instructions::interrupts;

/// Больше, чем вмещает любая очередь virtio; соседних блоков нет, поэтому
/// запрос на каждый.
const REQUESTS: u64 = 400;
const KEPT: u64 = 4096;

type Check = Result<(), &'static str>;

/// Опрашивает `future` не дольше `us`; `None` — не завершилась.
fn poll_for<F: Future + ?Sized>(mut future: Pin<&mut F>, us: u64) -> Option<F::Output> {
    let until = time::uptime_us() + us;
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        crate::ahci::poll();
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return Some(output);
        }
        if time::uptime_us() >= until {
            return None;
        }
        time::spin_us(20);
    }
}

fn frames(blocks: impl Iterator<Item = u64>) -> Vec<(u64, Frame)> {
    blocks
        .map(|block| (block, Frame::new().expect("no frames")))
        .collect()
}

/// Один блок: `None` — запрос не завершился за `us`.
fn one(dev: &mut Device, op: Op, item: &mut [(u64, Frame)], us: u64) -> Option<bool> {
    let mut run = pin!(super::run_on(dev, op, item));
    poll_for(run.as_mut(), us).map(|r| r.is_ok())
}

/// Пачка отменена, а диск молчит: таймер идёт и во время ожидания, а после
/// срока полная очередь даёт ошибку и затем оживает.
fn silent_disk(mut dev: Device) -> Check {
    super::activate(dev.clone());
    let mut items = frames((0..REQUESTS).map(|i| i * 2));
    log!("test", "disk-cancel: ready to stall");
    time::spin_us(3_000_000);
    let mut read = Box::pin(super::run(Op::Read, &mut items));
    // Первые запросы диск ещё выполняет: очередь должна заполниться снова.
    if poll_for(read.as_mut(), 1_000_000).is_some() {
        return Err("the disk is not stalled");
    }
    // До исполнителя таймер стоит, а прерывания выключены.
    apic::timer_start();
    interrupts::enable();
    let (ticks, since) = (metrics::TIMER_TICKS.get(), time::uptime_us());
    drop(read);
    let (ticks, us) = (
        metrics::TIMER_TICKS.get() - ticks,
        time::uptime_us() - since,
    );
    interrupts::disable();
    apic::timer_stop();
    log!(
        "test",
        "disk-cancel: the batch waited {us} us, {ticks} timer ticks"
    );
    if us < 10_000_000 {
        return Err("the cancelled batch did not wait for the disk");
    }
    let timer = if ticks < us / 10_000 {
        Err("the timer stood still while the batch waited")
    } else {
        Ok(())
    };

    let mut item = frames(core::iter::once(KEPT));
    match one(&mut dev, Op::Read, &mut item, 1_000_000) {
        Some(false) => {}
        Some(true) => return Err("a disk that is off has answered"),
        None => return Err("a request to the full queue hangs"),
    }
    item[0].1.bytes().fill(0x5a);
    let until = time::uptime_us() + 60_000_000;
    while one(&mut dev, Op::Write, &mut item, 40_000_000) != Some(true) {
        if time::uptime_us() >= until {
            return Err("the disk has not come back");
        }
        time::spin_us(500_000);
    }
    item[0].1.bytes().fill(0);
    if one(&mut dev, Op::Read, &mut item, 40_000_000) != Some(true)
        || item[0].1.bytes() != &[0x5a; BLOCK]
    {
        return Err("wrong data after the recovery");
    }
    timer
}

/// Команда завершилась, и только потом ушёл тот, кто её ждал.
fn finished_command(disk: &AhciDisk) -> Check {
    let mut buf = [0; BLOCK];
    for _ in 0..100 {
        let mut read = Box::pin(disk.read_blocks(0, &mut buf));
        if poll_for(read.as_mut(), 0).is_some() {
            continue;
        }
        let until = time::uptime_us() + 5_000_000;
        while disk.command_running() {
            if time::uptime_us() >= until {
                return Err("the command did not finish");
            }
            crate::ahci::poll();
        }
        drop(read);
        let mut read = pin!(disk.read_blocks(0, &mut buf));
        return match poll_for(read.as_mut(), 5_000_000) {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) => Err("read after the cancelled one"),
            None => Err("the port stays busy after a cancelled read"),
        };
    }
    Err("every command finished at once")
}

/// Сбой линии SATA: команда отвечает ошибкой, порт сбрасывает линию, и диск
/// читается снова — теми же данными.
fn broken_link(disk: &AhciDisk) -> Check {
    let read = |buf: &mut [u8; BLOCK]| {
        let mut read = pin!(disk.read_blocks(0, buf));
        poll_for(read.as_mut(), 20_000_000)
    };
    let (mut before, mut after) = ([0; BLOCK], [0xff; BLOCK]);
    if !matches!(read(&mut before), Some(Ok(()))) {
        return Err("read before the failure");
    }
    disk.break_next();
    match read(&mut after) {
        Some(Err(_)) => {}
        Some(Ok(())) => return Err("a broken command reported success"),
        None => return Err("a broken command never finished"),
    }
    match read(&mut after) {
        Some(Ok(())) if after == before => Ok(()),
        Some(Ok(())) => Err("other data after the link reset"),
        Some(Err(_)) => Err("read after the link reset"),
        None => Err("the port stays busy after the link reset"),
    }
}

/// После сброса линии ответил другой диск: порт к нему не обращается, пока не
/// вернётся прежний.
fn swapped_disk(disk: &AhciDisk) -> Check {
    let read = || {
        let mut buf = [0; BLOCK];
        let mut read = pin!(disk.read_blocks(0, &mut buf));
        poll_for(read.as_mut(), 20_000_000).map(|r| r.is_ok())
    };
    disk.break_next();
    disk.swap_next();
    if (read(), read()) != (Some(false), Some(false)) {
        return Err("another disk is used");
    }
    if !disk.revive() {
        return Err("the port is not off");
    }
    match read() {
        Some(true) => Ok(()),
        _ => Err("the disk did not come back"),
    }
}

/// Чтение, которое ничего не передало: ошибка, а следующее удаётся.
fn short_ahci(disk: &AhciDisk) -> Check {
    let read = || {
        let mut buf = [0; BLOCK];
        let mut read = pin!(disk.read_blocks(0, &mut buf));
        poll_for(read.as_mut(), 5_000_000).map(|r| r.is_ok())
    };
    if read() != Some(true) {
        return Err("read before the short one");
    }
    disk.shorten_next();
    match (read(), read()) {
        (Some(false), Some(true)) => Ok(()),
        (Some(true), _) => Err("a short read reported success"),
        _ => Err("read after the short one"),
    }
}

/// Короткий ответ о том, кто на линии: диск не признан, но и не назван чужим;
/// следующая попытка его возвращает.
fn short_identify(disk: &AhciDisk) -> Check {
    let read = || {
        let mut buf = [0; BLOCK];
        let mut read = pin!(disk.read_blocks(0, &mut buf));
        poll_for(read.as_mut(), 20_000_000).map(|r| r.is_ok())
    };
    disk.break_next();
    disk.shorten_next();
    if (read(), read()) != (Some(false), Some(false)) {
        return Err("a short answer about the disk is taken");
    }
    if !disk.revive() {
        return Err("the port is not off");
    }
    match read() {
        Some(true) => Ok(()),
        _ => Err("the disk did not come back"),
    }
}

/// То же для virtio-blk.
fn short_virtio(mut dev: Device) -> Check {
    let Device::Virtio(disk) = &dev else {
        return Err("no disk");
    };
    let disk = disk.clone();
    let mut item = frames(core::iter::once(KEPT));
    if one(&mut dev, Op::Read, &mut item, 5_000_000) != Some(true) {
        return Err("read before the short one");
    }
    let before = metrics::VIRTIO_BLK_SHORT.get();
    disk.shorten_next();
    let short = one(&mut dev, Op::Read, &mut item, 5_000_000);
    // У SCSI длину называет сам ответ: проверка его не портит.
    let counted = metrics::VIRTIO_BLK_SHORT.get() != before;
    if short != Some(!counted) {
        return Err("a short read reported success");
    }
    if one(&mut dev, Op::Read, &mut item, 5_000_000) != Some(true) {
        return Err("read after the short one");
    }
    log!("test", "disk-cancel: short virtio-blk read refused: {counted}");
    Ok(())
}

fn report(what: &str, result: Check) {
    match result {
        Ok(()) => log!("test", "disk-cancel: {what} passed"),
        Err(e) => log!("test", "FAIL disk-cancel: {what}: {e}"),
    }
}

pub fn run() {
    let found = super::disks();
    let ahci = found.iter().find_map(|f| match &f.disk {
        Device::Ahci(disk) => Some(disk.clone()),
        _ => None,
    });
    let virtio = found
        .iter()
        .find(|f| matches!(f.disk, Device::Virtio(_)))
        .map(|f| f.disk.clone());
    super::give_back(found);
    report(
        "AHCI",
        ahci.as_ref().map_or(Err("no disk"), finished_command),
    );
    report("AHCI link reset", ahci.as_ref().map_or(Err("no disk"), broken_link));
    report("AHCI other disk", ahci.as_ref().map_or(Err("no disk"), swapped_disk));
    report("AHCI short read", ahci.as_ref().map_or(Err("no disk"), short_ahci));
    report("AHCI short identify", ahci.as_ref().map_or(Err("no disk"), short_identify));
    report("virtio short read", virtio.clone().map_or(Err("no disk"), short_virtio));
    report("virtio", virtio.map_or(Err("no disk"), silent_disk));
    log!("test", "disk-cancel: done");
}
