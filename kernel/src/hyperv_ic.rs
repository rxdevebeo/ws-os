//! Службы интеграции Hyper-V (`wsos_hyperv::ic`): выключение и перезагрузка
//! по команде хоста — как кнопка питания ACPI, которой у машины второго
//! поколения нет, — и пульс: по нему хост (портал Azure) видит, что гость
//! жив. Каналы опрашиваются задачей раз в [`POLL_MS`]: хост не ждёт ответа
//! быстрее, а прерывания шины только будят исполнитель.

use crate::vmbus::{self, Channel};
use alloc::vec;
use wsos_hyperv::class;
use wsos_hyperv::ic::{self, Event, Service};
use wsos_hyperv::ring::{Kind, ReceiveError, Received};

/// Страниц в кольце канала: сообщение выключения — около 2 КиБ.
const RING_FRAMES: u64 = 4;
const POLL_MS: u64 = 200;

/// Открывает каналы служб, которые предложил хост, и запускает их задачи.
/// При загрузке: каналы открываются опросом хоста.
pub fn spawn() {
    for (interface, service) in
        [(class::SHUTDOWN, Service::Shutdown), (class::HEARTBEAT, Service::Heartbeat)]
    {
        for offer in vmbus::take(interface) {
            match vmbus::open(&offer, RING_FRAMES) {
                Ok(channel) => crate::executor::spawn(serve(channel, service)),
                Err(e) => log!("hyperv", "{}: ERROR: {e}", name(service)),
            }
        }
    }
}

fn name(service: Service) -> &'static str {
    match service {
        Service::Shutdown => "shutdown",
        Service::Heartbeat => "heartbeat",
    }
}

async fn serve(mut channel: Channel, service: Service) {
    let name = name(service);
    let mut buffer = vec![0; ic::MAX_MESSAGE + 64];
    let mut out = [0; 64];
    loop {
        if channel.gone() {
            log!("hyperv", "{name}: the channel is gone");
            return;
        }
        loop {
            let packet = match channel.receive(&mut buffer) {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                // Пакет остался в кольце: с большим буфером он заберётся.
                Err(ReceiveError::Buffer(len)) => {
                    log!("hyperv", "{name}: a packet of {len} bytes");
                    buffer.resize(len, 0);
                    continue;
                }
                Err(e) => {
                    log!("hyperv", "{name}: ERROR: incoming ring: {e:?}");
                    return;
                }
            };
            let Received::InBand { transaction } = packet.kind else {
                log!("hyperv", "{name}: skipped packet {:?}", packet.kind);
                continue;
            };
            let (len, event) = match ic::answer(service, packet.payload, &mut out) {
                Ok(answer) => answer,
                Err(e) => {
                    log!("hyperv", "{name}: broken message from the host: {e:?}");
                    continue;
                }
            };
            if len > 0
                && let Err(e) = channel.send(Kind::InBand, transaction.unwrap_or(0), &out[..len])
            {
                log!("hyperv", "{name}: ERROR: answer not sent: {e:?}");
            }
            act(name, event).await;
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
}

async fn act(name: &str, event: Event) {
    match event {
        Event::Negotiated(Some([(fa, fb), (va, vb)])) => {
            log!("hyperv", "{name}: version {va}.{vb} (framework {fa}.{fb})");
        }
        Event::Negotiated(None) => {
            log!("hyperv", "WARNING: {name}: no version in common with the host");
        }
        Event::Shutdown { restart, force } => {
            let what = if restart { "rebooting" } else { "powering off" };
            crate::serial::record(
                Some(wsos_logrec::Level::Warning),
                "hyperv",
                format_args!(
                    "the host asks to stop{}: stopping programs and {what}",
                    if force { " (forced)" } else { "" }
                ),
                &[],
            );
            crate::audit::record("power", &alloc::format!("Hyper-V shutdown: {what}"));
            if restart {
                crate::boot::reboot_clean().await
            } else {
                crate::boot::power_off_clean().await
            }
        }
        Event::Hibernate => log!("hyperv", "{name}: hibernation refused"),
        Event::Heartbeat | Event::Other(_) => {}
    }
}
