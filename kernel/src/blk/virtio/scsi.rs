//! virtio-scsi (virtio 1.2, раздел 5.6): у Hetzner Cloud диск сервера и тома
//! подключены через этот контроллер. Своего драйвера в `virtio-drivers` нет —
//! здесь минимальный: очередь запросов 0 (`requestq`, индекс 2), команды
//! SCSI — INQUIRY, READ CAPACITY (16), READ (16), WRITE (16),
//! SYNCHRONIZE CACHE (10). Опрос целей 0..16, LUN 0..8. Очередь и путь
//! запросов (синхронный при загрузке, асинхронный для фиксаций) — общие с
//! virtio-blk (`blk.rs`); здесь — формат запроса и ответа и поиск дисков.

use super::{Found, Queue};
use crate::virtio::pci::VirtioPci;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::bus::DeviceFunction;
use wsos_store::BLOCK;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Features: u64 {
        const INDIRECT = 1 << 28;
        const VERSION_1 = 1 << 32;
    }
}

const REQUEST_QUEUE: u16 = 2;
/// Поля конфигурации (virtio_scsi_config).
const CFG_SEG_MAX: usize = 4;
const CFG_MAX_SECTORS: usize = 8;
const CFG_SENSE_SIZE: usize = 20;
const CFG_CDB_SIZE: usize = 24;
const CFG_MAX_TARGET: usize = 30;
const CFG_MAX_LUN: usize = 32;

/// Заголовок запроса (virtio_scsi_req_cmd): LUN, тег, атрибуты, CDB.
pub(super) fn request(lun: [u8; 8], cdb: &[u8], cdb_size: usize) -> Vec<u8> {
    let mut req = vec![0u8; 19 + cdb_size];
    req[..8].copy_from_slice(&lun);
    req[19..19 + cdb.len()].copy_from_slice(cdb);
    req
}

/// Тег команды: у команд в полёте он разный. Две с одним тегом диск Compute
/// Engine считает наложенными и отменяет (ABORTED COMMAND, 4Eh).
pub(super) fn set_tag(req: &mut [u8], tag: u64) {
    req[8..16].copy_from_slice(&tag.to_le_bytes());
}

/// Место под ответ (virtio_scsi_resp_cmd). Нули в status и response значат
/// успех, поэтому там — значение, которого устройство не пишет: завершение
/// без записанного ответа удачным не считается (аудит 2026-12-21, Д-3).
pub(super) fn response(sense_size: usize) -> Vec<u8> {
    let mut resp = vec![0u8; 12 + sense_size];
    clear(&mut resp);
    resp
}

pub(super) fn clear(resp: &mut [u8]) {
    resp.fill(0);
    resp[10..12].fill(0xFF);
}

/// Сколько байт данных не передано.
pub(super) fn residual(resp: &[u8]) -> u32 {
    resp.get(4..8)
        .and_then(|b| b.try_into().ok())
        .map_or(u32::MAX, u32::from_le_bytes)
}

/// Ответ (virtio_scsi_resp_cmd): response = VIRTIO_SCSI_S_OK и status GOOD.
pub(super) fn response_ok(resp: &[u8]) -> bool {
    resp.len() >= 12 && resp[10] == 0 && resp[11] == 0
}

/// Команда не выполнена, потому что устройство сообщает о событии (CHECK
/// CONDITION, UNIT ATTENTION): провайдер изменил размер диска, шину
/// сбросили. Повтор той же команды выполняется.
pub(super) fn unit_attention(resp: &[u8]) -> bool {
    let key = match resp.get(12).map(|code| code & 0x7F) {
        Some(0x70 | 0x71) => resp.get(14), // формат с фиксированными полями
        Some(0x72 | 0x73) => resp.get(13), // с дескрипторами
        _ => None,
    };
    resp.len() >= 12 && resp[10] == 2 && resp[11] == 0 && key.is_some_and(|key| key & 0x0F == 6)
}

/// Диск команду не взял и просит прислать её позже: BUSY и TASK SET FULL,
/// а от самого контроллера — VIRTIO_SCSI_S_BUSY.
pub(super) fn busy(resp: &[u8]) -> bool {
    const BUSY: u8 = 0x08;
    const TASK_SET_FULL: u8 = 0x28;
    const VIRTIO_BUSY: u8 = 5;
    resp.len() >= 12
        && (resp[11] == VIRTIO_BUSY || resp[11] == 0 && matches!(resp[10], BUSY | TASK_SET_FULL))
}

/// Ответ словами для лога: коды virtio и SCSI, остаток, ключ и код причины.
pub(super) fn describe(resp: &[u8]) -> String {
    let at = |i: usize| resp.get(i).copied().unwrap_or(0xFF);
    // Причина: у формата с дескрипторами байты 1..=3, у обычного — 2, 12, 13.
    let sense = match at(12) & 0x7F {
        0x72 | 0x73 => [at(13), at(14), at(15)],
        _ => [at(14), at(24), at(25)],
    };
    format!(
        "response {}, status {:#04x}, residual {}, sense {:02x?}",
        at(11),
        at(10),
        residual(resp),
        sense
    )
}

/// READ CAPACITY (16): команда и ответ — размер сектора и блоков тома.
pub(super) const CAPACITY_CDB: [u8; 16] = [0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0];

pub(super) fn capacity(cap: &[u8; 32]) -> Result<(u32, u64), String> {
    let last = u64::from_be_bytes(cap[..8].try_into().unwrap());
    let sector = u32::from_be_bytes(cap[8..12].try_into().unwrap());
    if !(512..=4096).contains(&sector) || !(BLOCK as u32).is_multiple_of(sector) {
        return Err(format!("block size {sector}"));
    }
    // В u128: `last` и размер сектора — от устройства, и их произведение
    // переполняло бы u64 (аудит 2026-12-16, L3). Байты тома тоже должны
    // помещаться в u64.
    let blocks = (u128::from(last) + 1) * u128::from(sector) / BLOCK as u128;
    u64::try_from(blocks)
        .ok()
        .filter(|&b| b <= u64::MAX / BLOCK as u64)
        .map(|blocks| (sector, blocks))
        .ok_or_else(|| String::from("capacity out of range"))
}

/// Сколько байт страницы сведений о диске читать.
const VPD: usize = 64;

/// INQUIRY страницы сведений о диске (EVPD): заголовок 4 байта, затем поля.
const fn vpd_cdb(page: u8) -> [u8; 6] {
    [0x12, 1, page, 0, VPD as u8, 0]
}

/// Пределы UNMAP: страница B2h (Logical Block Provisioning) говорит, что
/// команда есть, B0h (Block Limits) — сколько блоков и участков в ней можно.
fn unmap_limits(
    sector: u32,
    mut page: impl FnMut(u8) -> Option<[u8; VPD]>,
) -> Option<super::DiscardLimits> {
    let length = |p: &[u8; VPD]| usize::from(u16::from_be_bytes([p[2], p[3]]));
    let provisioning = page(0xB2)?;
    if provisioning[1] != 0xB2 || length(&provisioning) < 4 || provisioning[5] & 0x80 == 0 {
        return None;
    }
    let limits = page(0xB0)?;
    if limits[1] != 0xB0 || length(&limits) < 0x3C {
        return None;
    }
    let field = |at: usize| u32::from_be_bytes(limits[at..at + 4].try_into().unwrap());
    super::DiscardLimits::new(
        u64::from(field(20)) * u64::from(sector) / BLOCK as u64,
        field(24),
    )
}

/// Список участков команды UNMAP; возврат — его длина.
pub(super) fn unmap_list(data: &mut [u8; BLOCK], ranges: &[(u64, u64)], sector: u32) -> usize {
    let per = BLOCK as u64 / u64::from(sector);
    let len = 8 + ranges.len() * 16;
    data[..8].fill(0);
    data[..2].copy_from_slice(&(len as u16 - 2).to_be_bytes());
    data[2..4].copy_from_slice(&(len as u16 - 8).to_be_bytes());
    for (out, (start, n)) in data[8..].as_chunks_mut::<16>().0.iter_mut().zip(ranges) {
        out[..8].copy_from_slice(&(start * per).to_be_bytes());
        out[8..12].copy_from_slice(&((n * per) as u32).to_be_bytes());
        out[12..].fill(0);
    }
    len
}

pub(super) fn unmap_cdb(len: usize) -> [u8; 10] {
    let [hi, lo] = (len as u16).to_be_bytes();
    [0x42, 0, 0, 0, 0, 0, 0, hi, lo, 0]
}

/// LUN в формате virtio-scsi: 1, цель, LUN с флагом плоской адресации.
fn lun_addr(target: u16, lun: u16) -> [u8; 8] {
    [
        1,
        target as u8,
        0x40 | (lun >> 8) as u8,
        lun as u8,
        0,
        0,
        0,
        0,
    ]
}

/// Инициализирует контроллер и находит диски (тип устройства 0) на нём.
pub fn probe(mut transport: VirtioPci, df: DeviceFunction, at: &str) -> Vec<Found> {
    let mut out = Vec::new();
    let asked = Features::VERSION_1 | Features::INDIRECT;
    let features = match transport.begin_init(asked) {
        Ok(features) => features,
        Err(e) => {
            log!("blk", "virtio-scsi at {at}: {e}");
            return out;
        }
    };
    let cfg = |t: &VirtioPci, off: usize| t.read_config_space::<u32>(off).unwrap_or(0);
    let sense_size = (cfg(&transport, CFG_SENSE_SIZE) as usize).clamp(18, 96);
    let cdb_size = (cfg(&transport, CFG_CDB_SIZE) as usize).clamp(16, 32);
    let max_target = transport
        .read_config_space::<u16>(CFG_MAX_TARGET)
        .unwrap_or(0)
        .min(15);
    let max_lun = cfg(&transport, CFG_MAX_LUN).min(7) as u16;
    // Буферов данных и секторов по 512 байт в одной команде.
    let segments = cfg(&transport, CFG_SEG_MAX)
        .min(cfg(&transport, CFG_MAX_SECTORS) / (BLOCK as u32 / 512)) as usize;
    let indirect = features.contains(Features::INDIRECT);
    let mut queue = match Queue::new(transport, df, REQUEST_QUEUE, asked.bits(), indirect) {
        Ok(q) => q,
        Err(e) => {
            log!("blk", "{at}: virtio-scsi request queue: {e:?}");
            return out;
        }
    };
    queue.finish_init();
    let queue = Rc::new(RefCell::new(queue));
    log!(
        "blk",
        "{at}: virtio-scsi, targets 0..={max_target}, LUN 0..={max_lun}"
    );
    let command = |addr, cdb: &[u8], data: &mut [u8]| {
        super::scsi_command(&queue, addr, cdb, cdb_size, sense_size, data)
            .is_ok_and(|r| response_ok(&r))
    };
    for target in 0..=max_target {
        for lun in 0..=max_lun {
            let addr = lun_addr(target, lun);
            let mut inquiry = [0u8; 36];
            if !command(addr, &[0x12, 0, 0, 0, 36, 0], &mut inquiry) {
                if lun == 0 {
                    break; // цели нет — и её LUN
                }
                continue;
            }
            // Периферия есть и это диск (тип 0).
            if inquiry[0] & 0xE0 != 0 || inquiry[0] & 0x1F != 0 {
                continue;
            }
            let mut cap = [0u8; 32];
            // Первая команда после подключения может вернуть UNIT ATTENTION.
            if !(0..3).any(|_| command(addr, &CAPACITY_CDB, &mut cap)) {
                log!(
                    "blk",
                    "{at}: target {target} LUN {lun}: READ CAPACITY failed"
                );
                continue;
            }
            let (sector, blocks) = match capacity(&cap) {
                Ok(found) => found,
                Err(why) => {
                    log!("blk", "{at}: target {target} LUN {lun}: {why}: skipped");
                    continue;
                }
            };
            let discard = unmap_limits(sector, |page| {
                let mut data = [0u8; VPD];
                command(addr, &vpd_cdb(page), &mut data).then_some(data)
            });
            let vendor = core::str::from_utf8(&inquiry[8..32]).unwrap_or("?").trim();
            log!(
                "blk",
                "{at}: target {target} LUN {lun}: {vendor}, {} MiB",
                (blocks * BLOCK as u64) >> 20
            );
            out.push(Found {
                name: alloc::format!("virtio-scsi {at} {target}:{lun} {vendor}"),
                disk: super::Device::Virtio(super::scsi_device(
                    queue.clone(),
                    addr,
                    sector,
                    cdb_size,
                    sense_size,
                    blocks,
                    super::Limits { segments, discard },
                )),
            });
        }
    }
    out
}
