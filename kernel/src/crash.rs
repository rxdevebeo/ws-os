//! Отчёт о сбое ядра на диске тома (этап 16, FAILURES В4).
//!
//! Паника, исключение в ядре и сторож CPU 0 кончаются перезагрузкой
//! (`crate::reboot`), и причину было видно, только если в этот момент кто-то
//! смотрел на экран или COM1 (у облачного сервера его не видно). Перед
//! сбросом ядро пишет хвост лога (история консоли, 16 КиБ: там и сообщение
//! паники с RIP, CR2 и стеком) в область из [`BLOCKS`] блоков в первом
//! мегабайте диска тома: хранилище его не занимает (`wsos_store::SPARE`).
//! После загрузки отчёт виден в `boot` (последние
//! строки) и `boot crash` (весь), `boot clear` его гасит.
//!
//! Запись — синхронная, опросом, только на CPU 0, и без кучи ядра: память —
//! из отложенного запаса (`memory::crash_mode`). Если очередь диска занята
//! прерванным кодом (сбой посреди фиксации тома) или запись не удалась,
//! virtio и NVMe сбрасываются и заводят очередь заново в той же памяти
//! (`Device::seize`); AHCI так не умеет — отчёта не будет. Вложенная паника
//! — просто сброс без отчёта. Сбой на другом ядре (паника, исключение, канарейка
//! стека) просит CPU 0 через NMI: тот пишет отчёт в обработчике NMI,
//! упавшее ядро ждёт до [`AP_WAIT_US`] и сбрасывает машину.
//!
//! Ранний этап загрузки — до подключения тома (разбор образа, выпуск,
//! манифест, сеть, файлы, сам том). Сбой здесь счётчик `boot.rs` не видит:
//! он живёт на томе. Поэтому заголовок области носит метку «ранний этап
//! начат» и число таких сбоев подряд: [`early_begin`] (сразу после памяти,
//! APIC и остальных ядер) находит область сырым чтением — на диске тома, по его суперблоку, — считает
//! незакрытую метку прошлой загрузки сбоем и ставит свою; [`early_done`]
//! (после подключения тома) её снимает. Отчёт о сбое на раннем этапе
//! пишется так же — область известна с [`early_begin`]. Сбой раньше
//! [`early_begin`] (память, APIC, ядра) виден только на экране и COM1.
//! Пауза перед сбросом на раннем этапе — [`reboot_delay_us`]: детерминированный
//! сбой образа не крутит перезагрузки каждые несколько секунд, а сообщение
//! успевают увидеть в веб-консоли.

use crate::blk::{self, Device};
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::string::String;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use wsos_store::{BLOCK, BlockBuf, Disk, Probe, SPARE, Store};

/// Блоков области: заголовок и текст.
pub const BLOCKS: u64 = 5;
const TEXT: usize = (BLOCKS as usize - 1) * BLOCK;
const MAGIC: &[u8; 8] = b"WSOSCRSH";
/// Первый блок области.
const START: u64 = 8;
const _: () = assert!(START >= SPARE.start && START + BLOCKS <= SPARE.end);

/// Диск тома (клон устройства).
static DEV: AtomicPtr<Device> = AtomicPtr::new(core::ptr::null_mut());
static SAVING: AtomicBool = AtomicBool::new(false);
/// Другое ядро упало и ждёт отчёта от CPU 0 ([`nmi_on_bsp`]).
static AP_FAILED: AtomicBool = AtomicBool::new(false);
/// CPU 0 закончил запись по просьбе другого ядра.
static AP_SAVED: AtomicBool = AtomicBool::new(false);
/// Больше не ждать, пока освободится лок лога: писать отчёт как есть.
static AP_LAST_CALL: AtomicBool = AtomicBool::new(false);
/// Сколько ждать лок лога и как часто повторять NMI, мкс.
const AP_LOG_US: u64 = 200_000;
const AP_RETRY_US: u64 = 1000;
/// Сколько упавшее ядро ждёт CPU 0: запись — 5 блоков опросом, миллисекунды.
const AP_WAIT_US: u64 = 2_000_000;
/// CPU 0 закончил запись отчёта (свою или по просьбе AP).
static SAVED: AtomicBool = AtomicBool::new(false);
/// Если CPU 0 уже писал свой отчёт, когда упало ещё и AP, — ждать дольше:
/// прерванная NMI запись продолжится, и сброс посреди неё оставил бы
/// заголовок без текста (аудит 2026-12-17, P2-M2).
const AP_WAIT_SAVING_US: u64 = 5 * AP_WAIT_US;

/// Байт заголовка: ранний этап этой загрузки начат и не закончен.
const OPEN: usize = 33;
/// Байт заголовка: отчёт уже показан загрузкой, которая подключила том.
/// Следующие не выдают старый сбой за сбой прошлой загрузки.
const SHOWN: usize = 34;
/// Байты заголовка: сбоев раннего этапа подряд до этой загрузки.
const EARLY_COUNT: core::ops::Range<usize> = 48..52;

/// Идёт ранний этап (до [`early_done`]).
static EARLY: AtomicBool = AtomicBool::new(true);
/// Сбоев раннего этапа подряд до этой загрузки.
static EARLY_FAILURES: AtomicU32 = AtomicU32::new(0);
/// Отчёт прошлой загрузки уже прочитан ([`early_begin`]).
static REPORT_READ: AtomicBool = AtomicBool::new(false);

/// Отчёт прошлой загрузки.
struct Report {
    uptime_ms: u64,
    unix: u64,
    /// Его уже показала одна из прошлых загрузок.
    old: bool,
    text: String,
}

/// Когда был сбой: часы могли быть ещё не выставлены.
fn when(unix: u64) -> String {
    if unix == 0 {
        String::from("unknown time")
    } else {
        alloc::format!("{} UTC", crate::clock::format(unix.saturating_mul(1_000_000)))
    }
}

static PREVIOUS: IrqMutex<Option<Report>> = IrqMutex::new("crash report", None);

/// Буфер текста для записи при сбое: без 16 КиБ на стеке паники.
struct Buf(UnsafeCell<[u8; TEXT]>);
// SAFETY: пишет только тот, кто первым поднял `SAVING`.
unsafe impl Sync for Buf {}
static BUF: Buf = Buf(UnsafeCell::new([0; TEXT]));

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

fn header(len: usize, uptime_ms: u64, unix: u64, text: &[u8], cleared: bool) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    h[..8].copy_from_slice(MAGIC);
    h[8..12].copy_from_slice(&1u32.to_le_bytes());
    h[12..16].copy_from_slice(&(len as u32).to_le_bytes());
    h[16..24].copy_from_slice(&uptime_ms.to_le_bytes());
    h[24..32].copy_from_slice(&unix.to_le_bytes());
    h[32] = u8::from(cleared);
    // Метка раннего этапа переживает запись отчёта: сбой на нём следующая
    // загрузка посчитает.
    h[OPEN] = u8::from(EARLY.load(Ordering::Acquire));
    h[EARLY_COUNT].copy_from_slice(&EARLY_FAILURES.load(Ordering::Acquire).to_le_bytes());
    h[40..48].copy_from_slice(&fnv(text).to_le_bytes());
    h
}

/// Идёт ли ранний этап загрузки (до подключения тома).
pub fn early() -> bool {
    EARLY.load(Ordering::Acquire)
}

/// Пауза перед сбросом после сбоя: 3 с; на раннем этапе — 30 с, вдвое
/// дольше за каждый прошлый ранний сбой подряд, не больше 30 минут.
pub fn reboot_delay_us() -> u64 {
    if !early() {
        return 3_000_000;
    }
    let n = EARLY_FAILURES.load(Ordering::Acquire).min(6);
    (30_000_000u64 << n).min(1_800_000_000)
}

/// Сбоев раннего этапа подряд до этой загрузки.
pub fn early_failures() -> u32 {
    EARLY_FAILURES.load(Ordering::Acquire)
}

/// Начало раннего этапа: найти область отчёта на диске тома, посчитать
/// незакрытую метку прошлой загрузки сбоем и поставить свою. Без тома (или
/// до первого подключения, когда заголовка ещё нет) — ничего: сбой виден
/// только на экране, пауза — 30 с.
pub fn early_begin(nvme: &crate::nvme::Selection, mirror: &crate::nvme::Selection) {
    let mut b = Box::new([0u8; BLOCK]);
    // Поколение тома и его пара, если на диске том.
    let volume = |disk: &Device| match Store::probe(&mut disk.clone()) {
        Ok(Probe::Store {
            role,
            generation,
            mirror,
            ..
        }) if role == crate::storage::DATA => Some((generation, mirror.map(|m| m.id))),
        _ => None,
    };
    let mut locate = |mut disk: Device| {
        volume(&disk)?;
        let found = disk.read(START, &mut b).is_ok() && &b[..8] == MAGIC;
        found.then_some(disk)
    };
    let found = match nvme {
        Some(primary) => {
            let primary = primary
                .as_ref()
                .ok()
                .map(|(disk, _)| Device::Nvme(disk.clone()));
            let peer = mirror
                .as_ref()
                .and_then(|disk| disk.as_ref().ok())
                .map(|(disk, _)| Device::Nvme(disk.clone()));
            let use_peer = match (
                primary.as_ref().and_then(volume),
                peer.as_ref().and_then(volume),
            ) {
                (Some((own, id)), Some((other, peer_id))) => {
                    id.is_some() && id == peer_id && other > own
                }
                (None, Some(_)) => true,
                _ => false,
            };
            (if use_peer { peer } else { primary }).and_then(locate)
        }
        None => {
            let disks = blk::disks();
            let found = disks.iter().find_map(|found| locate(found.disk.clone()));
            blk::give_back(disks);
            found
        }
    };
    let Some(mut disk) = found else {
        return;
    };
    // Ядро выпуска: метку этой загрузки уже поставило ядро образа.
    let same_boot = crate::chain::handoff().is_some();
    let failures = if b[OPEN] == 1 && same_boot {
        u32::from_le_bytes(b[EARLY_COUNT].try_into().unwrap_or_default())
    } else if b[OPEN] == 1 {
        u32::from_le_bytes(b[EARLY_COUNT].try_into().unwrap_or_default()).saturating_add(1)
    } else {
        0
    };
    EARLY_FAILURES.store(failures, Ordering::Release);
    crate::metrics::BOOT_EARLY_FAILURES.set(u64::from(failures));
    if failures > 0 {
        log!(
            "boot",
            "WARNING: {failures} boot(s) in a row failed before the data volume was mounted (image, release, manifest, network or volume): see the report below; next failure waits {} s before rebooting",
            reboot_delay_us() / 1_000_000
        );
    }
    read_report(&mut disk);
    REPORT_READ.store(true, Ordering::Release);
    // Своя метка: снимет `early_done`, иначе следующая загрузка посчитает сбой.
    b[OPEN] = 1;
    b[EARLY_COUNT].copy_from_slice(&failures.to_le_bytes());
    if disk.write(START, &b).is_err() || disk.flush().is_err() {
        log!(
            "boot",
            "crash report area: write error, early failures are not counted"
        );
        return;
    }
    crate::memory::crash_reserve();
    DEV.store(Box::into_raw(Box::new(disk)), Ordering::Release);
}

/// Конец раннего этапа (том подключён или его нет): снять метку и счётчик.
/// Зовётся до исполнителя — запись синхронная.
pub fn early_done() {
    if !EARLY.swap(false, Ordering::AcqRel) {
        return;
    }
    let failures = EARLY_FAILURES.swap(0, Ordering::AcqRel);
    if failures > 0 {
        crate::audit::record(
            "boot",
            &alloc::format!(
                "{failures} boot(s) in a row failed before the data volume was mounted"
            ),
        );
    }
    let p = DEV.load(Ordering::Acquire);
    if p.is_null() {
        return;
    }
    // SAFETY: устройство утекло в `early_begin`/`attach`; исполнитель ещё не
    // запущен, очередь проверена ниже.
    let dev = unsafe { &mut *p };
    let mut b = Box::new([0u8; BLOCK]);
    if !dev.idle() || dev.read(START, &mut b).is_err() || &b[..8] != MAGIC {
        return;
    }
    if b[OPEN] == 0 && b[EARLY_COUNT] == [0; 4] && b[SHOWN] == 1 {
        return;
    }
    b[OPEN] = 0;
    b[SHOWN] = 1;
    b[EARLY_COUNT].copy_from_slice(&[0; 4]);
    if dev.write(START, &b).is_err() || dev.flush().is_err() {
        log!(
            "boot",
            "crash report area: write error, early stage mark not cleared"
        );
    }
}

/// При монтировании тома: запомнить диск и
/// прочитать отчёт прошлой загрузки.
pub fn attach(disk: &mut Device) {
    if !REPORT_READ.load(Ordering::Acquire) {
        read_report(disk);
    }
    // Заголовка ещё нет (том только что размечен или старше ранних меток):
    // пустой — по нему следующая загрузка найдёт область на раннем этапе.
    let mut b = Box::new([0u8; BLOCK]);
    if disk.read(START, &mut b).is_ok() && &b[..8] != MAGIC {
        let h = header(0, 0, 0, &[], true);
        if disk.write(START, &h).is_err() || disk.flush().is_err() {
            log!("volume", "crash report area: write error");
        }
    }
    crate::memory::crash_reserve();
    DEV.store(Box::into_raw(Box::new(disk.clone())), Ordering::Release);
}

/// Прочитать отчёт прошлой загрузки из области, если он есть и не погашен.
fn read_report(disk: &mut Device) {
    let mut b = Box::new([0u8; BLOCK]);
    if disk.read(START, &mut b).is_ok() && &b[..8] == MAGIC && b[32] == 0 {
        let len = (u32::from_le_bytes(b[12..16].try_into().unwrap_or_default()) as usize).min(TEXT);
        let uptime_ms = u64::from_le_bytes(b[16..24].try_into().unwrap_or_default());
        let unix = u64::from_le_bytes(b[24..32].try_into().unwrap_or_default());
        let sum = u64::from_le_bytes(b[40..48].try_into().unwrap_or_default());
        let old = b[SHOWN] == 1;
        let mut text = alloc::vec::Vec::with_capacity(len);
        let mut block = Box::new([0u8; BLOCK]);
        let mut ok = true;
        for i in 0..len.div_ceil(BLOCK) {
            if disk.read(START + 1 + i as u64, &mut block).is_err() {
                ok = false;
                break;
            }
            let n = (len - i * BLOCK).min(BLOCK);
            text.extend_from_slice(&block[..n]);
        }
        if ok && fnv(&text) == sum {
            let text = String::from_utf8_lossy(&text).into_owned();
            // Причина, а не последняя строка («rebooting in 3 s»): последняя
            // строка сообщения паники, исключения или сторожа. С двоеточием:
            // строка о взводе сторожа чипсета (`itco`) — не причина.
            let cause = |l: &&str| {
                l.contains("panicked at") || l.contains("EXCEPTION") || l.contains("watchdog: ")
            };
            let lines: alloc::vec::Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let at = lines.iter().rposition(cause).or(lines.len().checked_sub(1));
            // `panicked at файл:строка:` — сообщение паники на следующей строке.
            let last = match at {
                Some(i) if lines[i].ends_with(':') && i + 1 < lines.len() => {
                    alloc::format!("{} {}", lines[i], lines[i + 1])
                }
                Some(i) => String::from(lines[i]),
                None => String::new(),
            };
            if old {
                log!(
                    "boot",
                    "WARNING: the report of a kernel failure at {} is still kept, the previous boot did not add one (ssh HOST boot crash; boot clear hides it)",
                    when(unix)
                );
            } else {
                log!(
                    "boot",
                    "WARNING: the previous boot ended with a kernel failure after {} s: {last} (ssh HOST boot crash; boot clear hides it)",
                    uptime_ms / 1000
                );
                crate::audit::record(
                    "boot",
                    &alloc::format!("previous boot failed after {} s: {last}", uptime_ms / 1000),
                );
            }
            crate::metrics::BOOT_KERNEL_FAILED.set(1);
            *PREVIOUS.lock() = Some(Report {
                uptime_ms,
                unix,
                old,
                text,
            });
        } else {
            log!("boot", "crash report area: unreadable report ignored");
        }
    }
}

/// Область отчёта подключена: сбой с этой минуты оставит отчёт.
pub fn armed() -> bool {
    !DEV.load(Ordering::Acquire).is_null()
}

/// Перед сбросом из-за сбоя (`crate::reboot`): хвост лога — на диск. На
/// другом ядре — просьба к CPU 0 ([`save_from_ap`]).
pub fn save() {
    if crate::smp::cpu_now() != 0 {
        save_from_ap();
        return;
    }
    save_on_bsp();
}

/// Запись на CPU 0: из паники, исключения или NMI по просьбе AP. `true` —
/// диск забран у прерванного кода: продолжать его нельзя.
fn save_on_bsp() -> bool {
    if SAVING.swap(true, Ordering::AcqRel) {
        return false;
    }
    crate::memory::crash_mode(true);
    let seized = save_once();
    crate::memory::crash_mode(false);
    SAVED.store(true, Ordering::Release);
    seized
}

fn save_once() -> bool {
    let p = DEV.load(Ordering::Acquire);
    if p.is_null() {
        return false;
    }
    // SAFETY: устройство утекло в `attach` и живёт до сброса; исполнитель
    // стоит, а занята ли очередь прерванным кодом, видно по `idle`.
    let dev = unsafe { &mut *p };
    // SAFETY: единственный писатель — первый, кто поднял `SAVING`.
    let buf = unsafe { &mut *BUF.0.get() };
    let n = crate::serial::history_snapshot(buf);
    let text = &buf[..n];
    // Прерван может быть кто угодно, и сам исполнитель: AHCI — опросом, а не
    // через `block_on` (P2-M2).
    let ok = dev.idle()
        && store(text, |request| {
            match request {
                Some((block, data)) => dev.write_nmi(block, data),
                None => dev.flush_nmi(),
            }
            .is_ok()
        });
    if ok {
        crate::serial::write_unlocked(b"crash report saved on the data volume\n");
        return false;
    }
    // Очередь занята прерванным кодом (паника посреди фиксации) или диск не
    // ответил: устройство сбрасывается, очередь заводится заново.
    crate::serial::write_unlocked(b"crash report: disk queue busy, resetting the disk\n");
    // SAFETY: прерванный код не продолжится: паника кончается сбросом, а
    // после NMI его делает `nmi_on_bsp`.
    let ok = unsafe { dev.seize() && store(text, |request| dev.request_seized(request)) };
    crate::serial::write_unlocked(if ok {
        b"crash report saved on the data volume\n"
    } else {
        b"crash report: disk write failed\n"
    });
    true
}

/// Текст и заголовок отчёта — в область; `io` пишет блок или (`None`)
/// сбрасывает кэш диска. Заголовок — после текста.
fn store(text: &[u8], mut io: impl FnMut(Option<(u64, &[u8; BLOCK])>) -> bool) -> bool {
    for (i, chunk) in text.chunks(BLOCK).enumerate() {
        let mut block = [0u8; BLOCK];
        block[..chunk.len()].copy_from_slice(chunk);
        if !io(Some((START + 1 + i as u64, &block))) {
            return false;
        }
    }
    let h = header(
        text.len(),
        crate::time::uptime_us() / 1000,
        crate::clock::now_unix_us() / 1_000_000,
        text,
        false,
    );
    io(None) && io(Some((START, &h))) && io(None)
}

/// Сборка `disk-panic-test` (`tools/test-crash-busy.sh`): сбой внутри
/// драйвера сразу после записи, отданной устройству, — очередь занята
/// прерванным кодом. С `disk-panic-nmi-test` сбой — другого ядра: CPU 0
/// узнаёт о нём по NMI, тоже посреди драйвера.
pub fn busy_disk_test() {
    static WRITES: AtomicU32 = AtomicU32::new(0);
    if !cfg!(feature = "disk-panic-test")
        || early()
        || !armed()
        || SAVING.load(Ordering::Acquire)
        || WRITES.fetch_add(1, Ordering::Relaxed) != 200
    {
        return;
    }
    if cfg!(feature = "disk-panic-nmi-test") {
        log_raw!("panic", "watchdog: disk-panic-nmi-test: deliberate failure");
        AP_LAST_CALL.store(true, Ordering::Release);
        AP_FAILED.store(true, Ordering::Release);
        crate::smp::nmi_bsp();
        loop {
            core::hint::spin_loop();
        }
    }
    panic!("disk-panic-test: deliberate kernel panic inside the disk driver");
}

/// Сбой на другом ядре: диск и его клон обслуживает CPU 0, поэтому пишет он
/// — из обработчика NMI ([`nmi_on_bsp`]), прервав что угодно; если
/// прервана работа с диском, к ней CPU 0 уже не возвращается. Сообщение
/// сбоя уже в истории лога (`log_raw` ждёт его лок). Вызывающий сбрасывает
/// машину после возврата.
fn save_from_ap() {
    if !armed() || AP_FAILED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::smp::nmi_bsp();
    let t0 = crate::time::uptime_us();
    let mut asked = t0;
    while !AP_SAVED.load(Ordering::Acquire) && !SAVED.load(Ordering::Acquire) {
        let limit = if SAVING.load(Ordering::Acquire) {
            AP_WAIT_SAVING_US
        } else {
            AP_WAIT_US
        };
        if crate::time::uptime_us() - t0 > limit {
            crate::serial::write_unlocked(b"crash report: CPU 0 did not answer, not saved\n");
            return;
        }
        // NMI застал лок лога занятым ([`nmi_on_bsp`]): CPU 0 вернулся к
        // прерванному коду, чтобы тот его отпустил. Повторить.
        let now = crate::time::uptime_us();
        if now - asked > AP_RETRY_US && !SAVING.load(Ordering::Acquire) {
            if now - t0 > AP_LOG_US {
                AP_LAST_CALL.store(true, Ordering::Release);
            }
            asked = now;
            crate::smp::nmi_bsp();
        }
        core::hint::spin_loop();
    }
}

/// Из обработчика NMI на CPU 0: `true` — NMI от упавшего ядра. Отчёт
/// пишется, и CPU 0 возвращается к прерванному коду до сброса упавшим
/// ядром (кроме забранного диска — тогда сбрасывает сам): вставший навсегда CPU 0 мог бы держать лок лога, и упавшее ядро
/// повисло бы на `serial::flush` вместо сброса. Если CPU 0 сам уже пишет
/// отчёт (сбой на обоих ядрах), прерванная запись продолжается.
pub fn nmi_on_bsp() -> bool {
    if !AP_FAILED.load(Ordering::Acquire) || crate::smp::cpu_now() != 0 {
        return false;
    }
    if !SAVING.load(Ordering::Acquire) {
        // Прерван владелец лока лога: снимок истории был бы пуст. Упавшее
        // ядро повторит NMI, а по сроку попросит писать как есть.
        if crate::serial::busy() && !AP_LAST_CALL.load(Ordering::Acquire) {
            return true;
        }
        let seized = save_on_bsp();
        AP_SAVED.store(true, Ordering::Release);
        if seized {
            // Диск сброшен под прерванным кодом: продолжать его нельзя.
            // Машину сбрасывает то ядро, которое успеет первым.
            crate::time::spin_us(reboot_delay_us());
            crate::arch::reset();
        }
    }
    true
}

/// Строки для `boot`: последние `lines` строк отчёта (0 — весь).
pub fn text(lines: usize) -> String {
    let g = PREVIOUS.lock();
    let Some(r) = g.as_ref() else {
        return String::from(if DEV.load(Ordering::Acquire).is_null() {
            "kernel failure report: no area (no data volume)\n"
        } else {
            "kernel failure report: none\n"
        });
    };
    let mut t = String::new();
    let _ = writeln!(
        t,
        "KERNEL FAILURE in {} boot: after {} s, at {} (boot clear hides it)",
        if r.old { "an earlier" } else { "the previous" },
        r.uptime_ms / 1000,
        when(r.unix)
    );
    let all: alloc::vec::Vec<&str> = r.text.lines().collect();
    let from = if lines == 0 {
        0
    } else {
        all.len().saturating_sub(lines)
    };
    for l in &all[from..] {
        let _ = writeln!(t, "  {l}");
    }
    t
}

/// Есть ли непогашенный отчёт.
pub fn reported() -> bool {
    PREVIOUS.lock().is_some()
}

/// `boot clear`: отчёт прочитан — погасить и на диске.
pub async fn clear() -> Result<(), &'static str> {
    if PREVIOUS.lock().take().is_none() {
        return Ok(());
    }
    crate::metrics::BOOT_KERNEL_FAILED.set(0);
    let p = DEV.load(Ordering::Acquire);
    if p.is_null() {
        return Ok(());
    }
    // SAFETY: см. `save`; здесь — задача исполнителя на CPU 0, запросы клона
    // ждут по своим номерам в общей очереди.
    let mut dev = unsafe { (*p).clone() };
    let mut frame = blk::Frame::new().ok_or("no memory")?;
    *frame.bytes() = header(0, 0, 0, &[], true);
    let mut items = [(START, frame)];
    blk::run_on(&mut dev, blk::Op::Write, &mut items)
        .await
        .map_err(|_| "crash report: write error")?;
    blk::flush_on(&mut dev)
        .await
        .map_err(|_| "crash report: write error")?;
    Ok(())
}
