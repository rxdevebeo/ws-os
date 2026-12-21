//! Повторная инициализация NVMe после ошибки контроллера.

use super::{
    ACQ, AQA, ASQ, CC, CC_ENABLED, CompletionError, Controller, INTMS, IrqMutex, Namespace, PAGE,
    Queue, Registers, Result, SETTLE_US, SLOTS, Slot, Sqe, identify_command, queue_count_command,
};
use alloc::sync::Arc;
use core::task::Poll;
use virtio_drivers::transport::pci::bus::{Command, PciRoot};

const RETRY_MS: u64 = 5_000;
/// Сколько ждать сброса и готовности контроллера ради отчёта о сбое.
const SEIZE_TIMEOUT_US: u64 = 3_000_000;

pub(super) fn start(shared: &Arc<IrqMutex<Controller>>, ctrl: &mut Controller) {
    if ctrl.offline {
        return;
    }
    ctrl.offline = true;
    ctrl.generation = ctrl.generation.wrapping_add(1);
    ctrl.begin_reset();
    ctrl.settling = Some(crate::time::uptime_us() + SETTLE_US);
    crate::metrics::BLK_RESETS.inc();
    if ctrl.namespaces.iter().any(Option::is_some) {
        let shared = Arc::clone(shared);
        crate::executor::spawn(async move { restore(shared).await });
    }
}

/// Первая попытка — сразу: сброс уже начат, и ждать нечего, кроме него
/// самого ([`wait_ready`]); пауза — между неудачами.
async fn restore(shared: Arc<IrqMutex<Controller>>) {
    loop {
        if Arc::strong_count(&shared) == 1 {
            return;
        }
        match revive(&shared).await {
            Ok(()) => {
                let mut ctrl = shared.lock();
                if let Some(msix) = &ctrl.msix {
                    msix.mask(false);
                }
                ctrl.offline = false;
                log!(
                    "nvme",
                    "{:02x}:{:02x}.{}: controller reinitialized",
                    ctrl.df.bus,
                    ctrl.df.device,
                    ctrl.df.function
                );
                return;
            }
            Err(e) => {
                let ctrl = shared.lock();
                ctrl.begin_reset();
                log!(
                    "nvme",
                    "{:02x}:{:02x}.{}: recovery failed ({e}); retry in {RETRY_MS} ms",
                    ctrl.df.bus,
                    ctrl.df.device,
                    ctrl.df.function
                );
            }
        }
        crate::timer::sleep_ms(RETRY_MS).await;
    }
}

async fn revive(shared: &IrqMutex<Controller>) -> Result<()> {
    let (regs, timeout) = {
        let ctrl = shared.lock();
        (ctrl.regs, ctrl.reset_timeout)
    };
    wait_ready(regs, false, timeout).await?;
    // Дальше готовность вернётся, и по ней остановку уже не увидеть.
    while !shared.lock().quiet() {
        crate::timer::sleep_ms(1).await;
    }
    let (serial, namespaces, queues, msix) = {
        let mut ctrl = shared.lock();
        let msix = ctrl.msix.is_some();
        let dma = ctrl.dma.as_mut().unwrap();
        // CSTS.RDY = 0 и bus mastering выключен. Команды предыдущего
        // поколения больше не могут обращаться к кольцам.
        reset_queue(&mut dma.admin);
        for io in dma.io.iter_mut().flatten() {
            reset_queue(&mut io.queue);
            io.slots = [Slot::FREE; SLOTS];
            io.starved = false;
        }
        let entries = u32::from(dma.admin.depth - 1);
        regs.write(AQA, entries | (entries << 16));
        regs.address(ASQ, dma.admin.sq.0);
        regs.address(ACQ, dma.admin.cq.0);
        if !msix {
            regs.write(INTMS, u32::MAX);
        }
        PciRoot::new(crate::pci::PortCam)
            .set_command(ctrl.df, ctrl.pci_command | Command::BUS_MASTER);
        regs.write(CC, CC_ENABLED);
        let queues = ctrl
            .dma
            .as_ref()
            .unwrap()
            .io
            .each_ref()
            .map(Option::is_some);
        (ctrl.serial, ctrl.namespaces, queues, msix)
    };
    wait_ready(regs, true, timeout).await?;

    if identify(shared, 0, 1).await?[4..24] != serial {
        return Err("controller serial changed");
    }
    // Роли могут делить очередь (контроллер выделил меньше пар): заново
    // создаются очереди, а не роли.
    let pairs = queues.iter().rposition(|&q| q).ok_or("no I/O queue")? + 1;
    for (nsid, expected) in namespaces.into_iter().flatten() {
        // Диск могли увеличить, пока контроллер не отвечал.
        if !Namespace::parse(&identify(shared, nsid, 0).await?)
            .is_some_and(|now| now.continues(&expected))
        {
            return Err("namespace identity or geometry changed");
        }
    }
    admin(shared, queue_count_command(pairs)).await?;
    for (index, _) in queues.into_iter().enumerate().filter(|&(_, q)| q) {
        let [cq, sq] = {
            let ctrl = shared.lock();
            ctrl.dma.as_ref().unwrap().io[index]
                .as_ref()
                .unwrap()
                .create_commands(msix)
        };
        admin(shared, cq).await?;
        admin(shared, sq).await?;
    }
    Ok(())
}

/// Контроллер после сбоя ядра (`Disk::seize`): всё опросом, без исполнителя
/// и новой памяти. Очередь — только `index`, без прерываний.
pub(super) fn seize(ctrl: &mut Controller, index: usize) -> Result<()> {
    ctrl.begin_reset();
    let regs = ctrl.regs;
    let timeout = ctrl.reset_timeout.min(SEIZE_TIMEOUT_US);
    regs.wait_ready(false, timeout)?;
    let pairs = ctrl.granted.max(index + 1);
    let dma = ctrl.dma.as_mut().ok_or("controller stopped")?;
    let io = dma.io[index].as_mut().ok_or("no I/O queue")?;
    reset_queue(&mut dma.admin);
    reset_queue(&mut io.queue);
    let entries = u32::from(dma.admin.depth - 1);
    regs.write(AQA, entries | (entries << 16));
    regs.address(ASQ, dma.admin.sq.0);
    regs.address(ACQ, dma.admin.cq.0);
    PciRoot::new(crate::pci::PortCam).set_command(ctrl.df, ctrl.pci_command | Command::BUS_MASTER);
    regs.write(CC, CC_ENABLED);
    regs.wait_ready(true, timeout)?;
    dma.admin.execute(regs, queue_count_command(pairs))?;
    for cmd in io.create_commands(false) {
        dma.admin.execute(regs, cmd)?;
    }
    Ok(())
}

fn reset_queue(queue: &mut Queue) {
    // SAFETY: вызывается только после CSTS.RDY = 0 при выключенном BME.
    unsafe {
        queue.sq.ptr::<u8>().write_bytes(0, PAGE);
        queue.cq.ptr::<u8>().write_bytes(0, PAGE);
    }
    queue.tail = 0;
    queue.head = 0;
    queue.phase = true;
    queue.cid = 0;
}

async fn wait_ready(regs: Registers, ready: bool, timeout: u64) -> Result<()> {
    let deadline = crate::time::uptime_us() + timeout;
    while !regs.ready_is(ready)? {
        if crate::time::uptime_us() >= deadline {
            return Err("controller ready timeout");
        }
        crate::timer::sleep_ms(1).await;
    }
    Ok(())
}

async fn identify(shared: &IrqMutex<Controller>, nsid: u32, cns: u32) -> Result<[u8; PAGE]> {
    let cmd = {
        let ctrl = shared.lock();
        let data = &ctrl.dma.as_ref().unwrap().data;
        // SAFETY: предыдущая административная команда завершилась.
        unsafe { data.ptr::<u8>().write_bytes(0, PAGE) };
        identify_command(nsid, cns, data.0)
    };
    admin(shared, cmd).await?;
    Ok(shared.lock().dma.as_ref().unwrap().data.snapshot())
}

async fn admin(shared: &IrqMutex<Controller>, mut cmd: Sqe) -> Result<()> {
    let (regs, request) = {
        let mut ctrl = shared.lock();
        let regs = ctrl.regs;
        (
            regs,
            ctrl.dma.as_mut().unwrap().admin.submit(regs, &mut cmd),
        )
    };
    loop {
        let status = shared
            .lock()
            .dma
            .as_mut()
            .unwrap()
            .admin
            .complete(regs, &request);
        if let Poll::Ready(result) = status {
            return result.map_err(|e| match e {
                CompletionError::Status => "administrative command failed",
                CompletionError::Fault(e) => e,
            });
        }
        crate::timer::sleep_ms(1).await;
    }
}
