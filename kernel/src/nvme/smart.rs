//! NVMe SMART / Health Information Log, один опрос на контроллер.

use super::{CompletionError, Controller, IrqMutex, command};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::{fmt::Write, task::Poll};
use virtio_drivers::transport::pci::bus::DeviceFunction;

const INTERVAL_MS: u64 = 60_000;
const LOG_BYTES: usize = 512;

#[derive(Clone, Copy)]
struct Health {
    critical_warning: u8,
    temperature_kelvin: u16,
    available_spare: u8,
    available_spare_threshold: u8,
    percentage_used: u8,
    power_on_hours: u128,
    unsafe_shutdowns: u128,
    media_errors: u128,
    error_log_entries: u128,
}

impl Health {
    fn parse(log: &[u8; LOG_BYTES]) -> Self {
        let counter = |offset| u128::from_le_bytes(log[offset..offset + 16].try_into().unwrap());
        Self {
            critical_warning: log[0],
            temperature_kelvin: u16::from_le_bytes([log[1], log[2]]),
            available_spare: log[3],
            available_spare_threshold: log[4],
            percentage_used: log[5],
            power_on_hours: counter(128),
            unsafe_shutdowns: counter(144),
            media_errors: counter(160),
            error_log_entries: counter(176),
        }
    }
}

struct Sample {
    df: DeviceFunction,
    sampled_at: Option<u64>,
    health: Option<Health>,
    ok: bool,
}

static SAMPLES: IrqMutex<Vec<Sample>> = IrqMutex::new("nvme SMART", Vec::new());

pub(super) fn monitor(shared: &Arc<IrqMutex<Controller>>, df: DeviceFunction) {
    let index = {
        let mut samples = SAMPLES.lock();
        let index = samples.len();
        samples.push(Sample {
            df,
            sampled_at: None,
            health: None,
            ok: false,
        });
        index
    };
    let weak = Arc::downgrade(shared);
    crate::executor::spawn(async move {
        loop {
            let Some(shared) = weak.upgrade() else { return };
            let result = sample(&shared).await;
            drop(shared);
            {
                let mut samples = SAMPLES.lock();
                let entry = &mut samples[index];
                entry.ok = result.is_some();
                if let Some(health) = result {
                    entry.health = Some(health);
                    entry.sampled_at = Some(crate::time::uptime_us());
                }
            }
            crate::timer::sleep_ms(INTERVAL_MS).await;
        }
    });
}

async fn sample(shared: &IrqMutex<Controller>) -> Option<Health> {
    let (generation, request) = {
        let mut ctrl = shared.lock();
        if ctrl.offline {
            return None;
        }
        let generation = ctrl.generation;
        let regs = ctrl.regs;
        let dma = ctrl.dma.as_mut().unwrap();
        // Очередь занята вопросом о размере диска (`Disk::rescan`) или
        // командой, на которую контроллер так и не ответил.
        if !dma.admin_free(regs) {
            return None;
        }
        let mut cmd = command(0x02, u32::MAX, dma.data.0);
        // Log ID 02h, retain asynchronous events, zero-based number of dwords.
        cmd[10] = (((LOG_BYTES / 4 - 1) as u32) << 16) | (1 << 15) | 0x02;
        (generation, dma.admin_submit(regs, cmd))
    };
    loop {
        {
            let mut ctrl = shared.lock();
            if ctrl.offline || ctrl.generation != generation {
                return None;
            }
            let regs = ctrl.regs;
            let dma = ctrl.dma.as_mut().unwrap();
            match dma.admin.complete(regs, &request) {
                Poll::Ready(Ok(())) => {
                    // SAFETY: завершение Admin CQ подтверждает запись всего журнала.
                    return Some(Health::parse(unsafe {
                        &*dma.data.ptr::<[u8; LOG_BYTES]>()
                    }));
                }
                Poll::Ready(Err(CompletionError::Status)) => return None,
                Poll::Ready(Err(CompletionError::Fault(error))) => {
                    // Команда ещё может владеть DMA. Следующая выборка — когда
                    // контроллер ответит на неё (`admin_free`) или после сброса.
                    log!("nvme", "SMART polling paused: {error}");
                    return None;
                }
                Poll::Pending => {}
            }
        }
        crate::timer::sleep_ms(1).await;
    }
}

pub(crate) fn render(out: &mut String) {
    for sample in SAMPLES.lock().iter() {
        let df = sample.df;
        let mut metric = |name, value| {
            let _ = writeln!(
                out,
                "nvme_smart_{name}{{pci=\"{:02x}:{:02x}.{}\"}} {value}",
                df.bus, df.device, df.function
            );
        };
        metric("ok", u128::from(sample.ok));
        if let (Some(health), Some(at)) = (sample.health, sample.sampled_at) {
            metric(
                "sample_age_seconds",
                u128::from(crate::time::uptime_us().saturating_sub(at) / 1_000_000),
            );
            metric("critical_warning", u128::from(health.critical_warning));
            if health.temperature_kelvin != 0 {
                metric("temperature_kelvin", u128::from(health.temperature_kelvin));
            }
            metric(
                "available_spare_percent",
                u128::from(health.available_spare),
            );
            metric(
                "available_spare_threshold_percent",
                u128::from(health.available_spare_threshold),
            );
            metric("percentage_used", u128::from(health.percentage_used));
            metric("power_on_hours", health.power_on_hours);
            metric("unsafe_shutdowns_total", health.unsafe_shutdowns);
            metric("media_errors_total", health.media_errors);
            metric("error_log_entries_total", health.error_log_entries);
        }
    }
}
