//! VMBus: хост присылает любые сообщения и пишет что угодно в управляющие
//! страницы и данные колец, в том числе между нашими действиями. Паники нет,
//! пакет не длиннее кольца, номера каналов — в пределах флагов событий.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use wsos_hyperv::message::{CHANNELS, Incoming, SLOT, Slot, slot};
use wsos_hyperv::ring::{Control, Kind, Range, Received, Receiver, Sender};
use wsos_hyperv::{ic, net, scsi};

fuzz_target!(|data: &[u8]| {
    let mut copy = [0; SLOT];
    let len = data.len().min(SLOT);
    copy[..len].copy_from_slice(&data[..len]);
    let message = match slot(&copy) {
        Slot::Channel(payload) => payload,
        _ => data,
    };
    match Incoming::parse(message) {
        Ok(Incoming::Offer(offer)) => assert!((1..CHANNELS).contains(&offer.channel)),
        Ok(
            Incoming::Opened { channel, .. }
            | Incoming::GpadlCreated { channel, .. }
            | Incoming::Rescind { channel },
        ) => assert!((1..CHANNELS).contains(&channel)),
        _ => {}
    }

    // Ответы контроллера SCSI.
    let read = scsi::Command::read(0, 8, 4096);
    if let Some((_, payload)) = scsi::completion(data)
        && let Some(scsi::Outcome::Done(moved)) = scsi::outcome(&read, payload)
    {
        assert!(moved <= read.bytes);
    }
    let _ = (scsi::max_transfer(data), scsi::is_rescan(data));
    assert!(scsi::luns(data).count() <= data.len() / 8);
    if let Some(answer) = data.first_chunk() {
        let _ = scsi::disk_name(answer);
    }
    if let Some(disk) = data.first_chunk().and_then(scsi::Capacity::parse) {
        assert!(disk.blocks.checked_mul(4096).is_some());
    }

    // Сообщения сетевой карты: кадр — внутри сообщения, из которого скопировано
    // только начало.
    if let Some((len, head)) = data.split_first_chunk() {
        let len = usize::from(u16::from_le_bytes(*len));
        if let Some(frame) = net::frame(head, len) {
            assert!(frame.len > 0 && frame.start + frame.len <= len && frame.vlan < 4096);
        }
        let offload = net::Offload { tcp: len, v6: head.len() % 2 == 0, mss: Some(1460) };
        let (_, used) = net::header(&mut head.to_vec(), Some(offload));
        assert!(used <= net::HEADER);
    }
    if let Some(reply) = net::Reply::parse(data) {
        assert!(reply.data.len() <= data.len());
    }
    let _ = (net::sent(data), net::link_change(data), net::Capabilities::parse(data));

    // Службы Hyper-V: ответ помещается в буфер, длина — по заголовку канала.
    let mut out = [0; 64];
    for service in [ic::Service::Shutdown, ic::Service::Heartbeat] {
        if let Ok((len, _)) = ic::answer(service, data, &mut out) {
            assert!(len <= out.len());
            if len > 0 {
                assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize + 8, len);
            }
        }
    }
    let _ = net::Setup::Version(net::VERSIONS[0]).accepted(data);

    // Шаги по 10 байт: действие, место и слово, которое записал хост.
    let control: Control = [const { AtomicU32::new(0) }; 1024];
    let ring: Vec<AtomicU64> = (0..512).map(|_| AtomicU64::new(0)).collect();
    let mut tx = Sender::new(&control, &ring).unwrap();
    let mut rx = Receiver::new(&control, &ring).unwrap();
    let mut buffer = [0; 4096];
    for step in data.chunks_exact(10) {
        let at = usize::from(step[1]);
        let word = u64::from_le_bytes(step[2..].try_into().unwrap());
        match step[0] % 8 {
            0 => control[at % 20].store(word as u32, SeqCst),
            // Смещение, похожее на верное.
            1 => control[at % 4].store(word as u32 % 512 * 8, SeqCst),
            2 | 3 => ring[at * 2 + usize::from(step[0] / 8 % 2)].store(word, SeqCst),
            4 => {
                let frames = [word; 4];
                let range =
                    Range { bytes: word as u32, offset: at as u32, frames: &frames[..at % 5] };
                let _ = tx.send(Kind::Direct(&[range]), word, &step[2..]);
                let _ = tx.commit();
            }
            5 => {
                let _ = tx.send(Kind::Request, word, &data[..data.len().min(at)]);
                let _ = tx.commit();
                let _ = tx.want(at * 8);
                assert!(tx.room().unwrap_or(0) <= 4096 - 8);
            }
            _ => {
                if let Ok(Some(packet)) = rx.receive(&mut buffer) {
                    assert!(packet.payload.len() <= 4096 - 32);
                    if let Received::TransferPages { ranges, .. } = packet.kind {
                        assert!(ranges.count() <= 512);
                    }
                }
                let _ = rx.commit();
                let _ = rx.unmask();
            }
        }
    }
});
