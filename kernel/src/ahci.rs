//! Драйвер AHCI: чтение (READ DMA EXT), запись (WRITE DMA EXT) и сброс кэша
//! (FLUSH CACHE EXT) на дисках SATA с логическим сектором 512 байт.
//!
//! Контроллер открывается один раз ([`controller`]), порты — по запросу:
//! диск контента ([`init`], порт `config::CONTENT_PORT`) и диски для тома
//! и выпусков ([`disks`], все порты с дисками ATA). Открытый порт общий:
//! повторное открытие даёт ещё одну ручку того же порта.
//!
//! Команда занимает слот 0 порта, данные идут через промежуточный DMA-буфер
//! порта. Команда асинхронная: футура запускает её и возвращает `Pending`,
//! пока устройство её выполняет, а исполнитель тем временем обслуживает
//! другие задачи. Завершение будит CPU через MSI (вектор
//! `apic::DISK_VECTOR`); без MSI — на следующем тике таймера. Слот у порта
//! один, поэтому задачи берут порт по очереди.
//!
//! Регистры и структуры — по спецификации AHCI 1.3.1, команды — ATA/ATAPI-8.

use crate::blk::lengths::{Lengths, Moved};
use crate::sync::IrqMutex;
use crate::{apic, memory, time};
use alloc::collections::VecDeque;
use core::fmt;
use core::future::poll_fn;
use core::task::{Poll, Waker};
use virtio_drivers::transport::pci::bus::{Command, PciRoot};
use wsos_fat::{BLOCK_SIZE, BlockDevice};

const CLASS_MASS_STORAGE: u8 = 0x01;
const SUBCLASS_SATA: u8 = 0x06;
const PROG_IF_AHCI: u8 = 0x01;
/// ABAR — регистры HBA в BAR 5.
const ABAR_INDEX: u8 = 5;

/// Регистры HBA.
mod hba {
    pub const CAP: usize = 0x00;
    pub const GHC: usize = 0x04;
    pub const IS: usize = 0x08;
    pub const PI: usize = 0x0C;
    pub const VS: usize = 0x10;
    pub const GHC_HR: u32 = 1 << 0;
    pub const GHC_IE: u32 = 1 << 1;
    pub const GHC_AE: u32 = 1 << 31;
    pub const PORTS: usize = 0x100;
    pub const PORT_SIZE: usize = 0x80;
}

/// Регистры порта, смещения от его начала.
mod port {
    pub const CLB: usize = 0x00;
    pub const CLBU: usize = 0x04;
    pub const FB: usize = 0x08;
    pub const FBU: usize = 0x0C;
    pub const IS: usize = 0x10;
    pub const IE: usize = 0x14;
    pub const CMD: usize = 0x18;
    pub const TFD: usize = 0x20;
    pub const SIG: usize = 0x24;
    pub const SSTS: usize = 0x28;
    pub const SCTL: usize = 0x2C;
    pub const SERR: usize = 0x30;
    pub const CI: usize = 0x38;

    pub const CMD_ST: u32 = 1 << 0;
    pub const CMD_SUD: u32 = 1 << 1;
    pub const CMD_POD: u32 = 1 << 2;
    pub const CMD_FRE: u32 = 1 << 4;
    pub const CMD_FR: u32 = 1 << 14;
    pub const CMD_CR: u32 = 1 << 15;
    /// Ошибка из регистра состояния устройства (Task File Error Status).
    pub const IS_TFES: u32 = 1 << 30;
    /// Сбой линии SATA (IFS) и обращения контроллера к памяти (HBDS, HBFS).
    /// Команды после них стоят, а в TFD ошибки нет.
    pub const IS_BROKEN: u32 = 1 << 27 | 1 << 28 | 1 << 29;
    pub const IS_FAILED: u32 = IS_TFES | IS_BROKEN;
    /// SCTL.DET: 1 — сброс линии (COMRESET), 0 — установка связи.
    pub const SCTL_DET: u32 = 0xF;
    pub const SCTL_COMRESET: u32 = 1;
    /// Пришёл FIS Device-to-Host Register: команда без PIO завершена.
    pub const IS_DHRS: u32 = 1 << 0;
    pub const TFD_ERR: u32 = 1 << 0;
    pub const TFD_DRQ: u32 = 1 << 3;
    pub const TFD_BSY: u32 = 1 << 7;
    /// SSTS.DET: устройство есть, связь установлена.
    pub const DET_PRESENT: u32 = 3;
    pub const SIG_ATA: u32 = 0x0000_0101;
}

const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_FLUSH_CACHE_EXT: u8 = 0xEA;
/// Заголовок команды: длина FIS 5 двойных слов, бит W — данные к устройству.
const HEADER_CFL: u32 = 5;
const HEADER_WRITE: u32 = 1 << 6;
const ATA_IDENTIFY: u8 = 0xEC;
const FIS_TYPE_H2D: u8 = 0x27;
/// Бит C в FIS: передаётся команда, а не управление.
const FIS_COMMAND: u8 = 0x80;
/// Регистр Device: адресация LBA.
const DEVICE_LBA: u8 = 0x40;

/// Промежуточный буфер: до 128 блоков (64 КиБ) за команду.
const BOUNCE_BLOCKS: usize = 128;
const BOUNCE_BYTES: usize = BOUNCE_BLOCKS * BLOCK_SIZE;

/// Раскладка служебного кадра: список команд (32 заголовка по 32 байта),
/// область приёма FIS (256 байт) и таблица команды слота 0.
const CMD_LIST_OFFSET: u64 = 0;
const FIS_OFFSET: u64 = 1024;
const CMD_TABLE_OFFSET: u64 = 2048;
const PRDT_OFFSET: u64 = 0x80;

const RESET_TIMEOUT_US: u64 = 1_000_000;
const LINK_TIMEOUT_US: u64 = 1_000_000;
/// Порт после ошибки обычно останавливается сразу: столько его ждут на месте.
const STOP_SPIN_US: u64 = 1_000;
/// Сколько держать сброс линии (по спецификации — не меньше 1 мс).
const COMRESET_US: u64 = 2_000;
/// Сколько ждать диск после сброса линии: он может раскручиваться.
const REVIVE_TIMEOUT_US: u64 = 10_000_000;
/// Как часто пробовать ещё раз, если диск не вернулся.
const REVIVE_EVERY_US: u64 = 30_000_000;
/// Сколько ждать, пока порт с объявленным в PI устройством покажет хоть
/// какой-то DET. Пустой порт остаётся на 0 (так делает VMware: в PI у него
/// все 30 портов, а у пустых SSTS = 0), и полный LINK_TIMEOUT_US на каждом
/// стоил бы 28 секунд на старте. Живое устройство переходит в DET = 1
/// (инициализация) за единицы миллисекунд.
const ABSENT_TIMEOUT_US: u64 = 100_000;
/// Сколько ждать команду, прежде чем считать её зависшей и перезапускать
/// порт: 30 с, как у Linux (libata): диски SATA — свои, а не сетевые.
/// 5 с не хватало на медленном хосте (QEMU без KVM под нагрузкой): живое
/// чтение объявлялось зависшим, порт останавливался посреди DMA, и QEMU 8.2,
/// закончив это чтение, падал на NULL (`ahci_commit_buf`, `cur_cmd`).
const COMMAND_TIMEOUT_US: u64 = 30_000_000;
/// Сколько ждать одну команду записи отчёта о сбое из обработчика NMI:
/// упавшее ядро ждёт отчёт ограниченно (`crash::AP_WAIT_SAVING_US`).
const POLLED_TIMEOUT_US: u64 = 2_000_000;
/// Пауза между опросами регистров. Каждое чтение регистра — выход в гипервизор;
/// в QEMU оно ещё и берёт глобальную блокировку, и непрерывный опрос не даёт
/// потоку ввода-вывода завершить команду. Пауза растёт до максимума.
const POLL_MIN_US: u64 = 2;
const POLL_MAX_US: u64 = 50;

#[derive(Debug, Clone, Copy)]
pub enum AhciError {
    Timeout(&'static str),
    /// Команда не завершилась: состояние регистров порта.
    CommandTimeout {
        ci: u32,
        is: u32,
        tfd: u32,
        serr: u32,
    },
    /// Устройство сообщило об ошибке: значения TFD и SERR.
    Device {
        tfd: u32,
        serr: u32,
    },
    /// Передано меньше байт, чем просили.
    Short { moved: usize, expected: usize },
    OutOfRange,
    /// Порт не остановился после ошибки: буферы могут быть ещё у устройства.
    NotStopped,
    /// Контроллер без 64-битного DMA, а буферы достались выше 4 ГиБ.
    Dma32,
}

impl fmt::Display for AhciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AhciError::Timeout(what) => write!(f, "timeout: {what}"),
            AhciError::CommandTimeout { ci, is, tfd, serr } => write!(
                f,
                "command timeout, CI {ci:#x}, IS {is:#x}, TFD {tfd:#x}, SERR {serr:#x}"
            ),
            AhciError::Device { tfd, serr } => {
                write!(f, "device error, TFD {tfd:#x}, SERR {serr:#x}")
            }
            AhciError::Short { moved, expected } => {
                write!(f, "{moved} bytes transferred instead of {expected}")
            }
            AhciError::OutOfRange => write!(f, "block out of range"),
            AhciError::NotStopped => write!(
                f,
                "port did not stop after an error, its buffers may still be in use"
            ),
            AhciError::Dma32 => {
                write!(f, "controller has 32-bit DMA only, buffers are above 4 GiB")
            }
        }
    }
}

/// Регистры по виртуальному адресу некешируемого отображения.
#[derive(Clone, Copy)]
struct Mmio(u64);

impl Mmio {
    fn read(self, offset: usize) -> u32 {
        // SAFETY: адрес внутри отображённого региона ABAR.
        unsafe { ((self.0 + offset as u64) as *const u32).read_volatile() }
    }

    fn write(self, offset: usize, value: u32) {
        // SAFETY: см. read.
        unsafe { ((self.0 + offset as u64) as *mut u32).write_volatile(value) }
    }

    fn wait(
        self,
        offset: usize,
        mask: u32,
        want: u32,
        timeout_us: u64,
        what: &'static str,
    ) -> Result<(), AhciError> {
        let deadline = time::uptime_us() + timeout_us;
        let mut pause = POLL_MIN_US;
        while self.read(offset) & mask != want {
            if time::uptime_us() > deadline {
                return Err(AhciError::Timeout(what));
            }
            time::spin_us(pause);
            pause = (pause * 2).min(POLL_MAX_US);
        }
        Ok(())
    }
}

/// DMA-память: физический и виртуальный адреса, размер.
#[derive(Clone, Copy)]
struct Dma {
    phys: u64,
    virt: u64,
    len: usize,
}

impl Dma {
    fn alloc(bytes: usize) -> Dma {
        let frames = (bytes as u64).div_ceil(4096);
        let phys = memory::alloc_frames(frames).expect("no memory for AHCI DMA buffers");
        let virt = memory::phys_to_virt(phys);
        // SAFETY: кадры только что выделены и принадлежат драйверу.
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, (frames * 4096) as usize) };
        Dma { phys, virt, len: bytes }
    }

    /// Возвращает кадры буфера из [`Self::alloc`] (целого, не части [`Self::at`]).
    fn free(self) {
        memory::free_frames(self.phys, (self.len as u64).div_ceil(4096));
    }

    /// Часть буфера со смещения `offset` до конца.
    fn at(self, offset: u64) -> Dma {
        assert!(offset <= self.len as u64);
        Dma {
            phys: self.phys + offset,
            virt: self.virt + offset,
            len: self.len - offset as usize,
        }
    }

    fn read32(self, offset: u64) -> u32 {
        assert!(offset.checked_add(4).is_some_and(|end| end <= self.len as u64));
        // SAFETY: смещение внутри выделенного буфера, проверено выше.
        unsafe { ((self.virt + offset) as *const u32).read_volatile() }
    }

    fn write32(self, offset: u64, value: u32) {
        assert!(offset.checked_add(4).is_some_and(|end| end <= self.len as u64));
        // SAFETY: смещение внутри выделенного буфера, проверено выше.
        unsafe { ((self.virt + offset) as *mut u32).write_volatile(value) }
    }

    fn bytes(self, len: usize) -> &'static mut [u8] {
        assert!(len <= self.len);
        // SAFETY: длина внутри буфера, проверено выше; буфер принадлежит
        // драйверу; устройство пишет в него только во время команды.
        unsafe { core::slice::from_raw_parts_mut(self.virt as *mut u8, len) }
    }
}

/// Открытый контроллер.
#[derive(Clone, Copy)]
struct Hba {
    mmio: Mmio,
    msi: bool,
    implemented: u32,
    /// Адреса DMA — 64 бита (`CAP.S64A`); иначе только первые 4 ГиБ.
    dma64: bool,
}

/// Восстановление порта, по шагу за вызов: ждать на месте нельзя, это CPU 0.
#[derive(Clone, Copy)]
enum Repair {
    /// Список команд останавливается; `reset` — затем сбросить линию.
    Stopping { deadline: u64, reset: bool },
    /// Линия в сбросе до `until`.
    Resetting { until: u64 },
    /// Диск устанавливает связь и сообщает о готовности.
    Linking { deadline: u64 },
    /// Связь есть; IDENTIFY отвечает, тот ли это диск.
    Identifying { deadline: u64 },
    /// Не вернулся; следующая попытка — в `next`.
    Off { next: u64 },
}

/// Чем один диск отличается от другого: ответ IDENTIFY.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    /// Слова 10–19 и 27–46 как есть, байты в словах переставлены.
    serial: [u8; 20],
    model: [u8; 40],
    blocks: u64,
}

impl Identity {
    fn of(identify: &[u8]) -> Self {
        let (mut serial, mut model, mut blocks) = ([0; 20], [0; 40], [0; 8]);
        serial.copy_from_slice(&identify[20..40]);
        model.copy_from_slice(&identify[54..94]);
        blocks.copy_from_slice(&identify[200..208]);
        Self {
            serial,
            model,
            blocks: u64::from_le_bytes(blocks),
        }
    }
}

struct Port {
    hba: Mmio,
    port_no: usize,
    blocks: u64,
    /// Диск, с которым порт открыт: после сброса линии на ней может быть
    /// другой, и писать на него нельзя.
    disk: Option<Identity>,
    regs: Mmio,
    control: Dma,
    bounce: Dma,
    /// Порт занят читателем (или брошенной командой, см. `abandoned`).
    busy: bool,
    /// Команда запущена и ещё не замечена завершённой.
    running: bool,
    /// Читатель ушёл (соединение оборвано), а его команда ещё выполняется:
    /// промежуточный буфер нельзя отдавать, пока она не завершится.
    abandoned: bool,
    /// Порт приводят в порядок после ошибки ([`Port::mend`]). Команда может
    /// ещё читать или писать общие буферы: до конца — ни новых команд, ни
    /// обращений к буферам ([`Port::usable`]).
    repair: Option<Repair>,
    /// Проверка восстановления: следующая команда — как со сбоем линии.
    #[cfg(feature = "disk-cancel-test")]
    break_next: bool,
    /// Проверка: столько ответов IDENTIFY после сброса — будто чужого диска.
    #[cfg(feature = "disk-cancel-test")]
    swapped: u32,
    /// Результат завершённой команды для читателя.
    result: Option<Result<(), AhciError>>,
    /// Читатель, ждущий завершения команды.
    completion: Option<Waker>,
    /// Когда запущена текущая команда, мкс.
    started_us: u64,
    /// Байт в запущенной команде.
    expected: usize,
    /// Запущенная команда читает.
    reading: bool,
    lengths: Lengths,
    /// Проверка: следующая команда — будто данных не передано.
    #[cfg(feature = "disk-cancel-test")]
    shorten_next: bool,
    /// Очередь читателей к порту: порт достаётся в порядке обращения, иначе
    /// задача, которую исполнитель опрашивает первой, забирала бы его всегда.
    waiters: VecDeque<(u64, Option<Waker>)>,
    next_ticket: u64,
}

const MAX_PORTS: usize = 32;

/// Порты, где диска нет: второй раз связь не ждём (до секунды на порт).
static ABSENT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Контроллер: `None` — ещё не искали, `Some(None)` — нет или не открылся.
static HBA: IrqMutex<Option<Option<Hba>>> = IrqMutex::new("ahci hba", None);
/// Открытые порты. Статические: исполнитель проверяет завершение команд
/// через `poll`, не зная о задачах.
static PORTS: IrqMutex<[Option<Port>; MAX_PORTS]> =
    IrqMutex::new("ahci ports", [const { None }; MAX_PORTS]);

fn with_port<R>(port_no: usize, f: impl FnOnce(&mut Port) -> R) -> R {
    PORTS.with(|ports| f(ports[port_no].as_mut().expect("AHCI port is not open")))
}

/// Замечает завершение запущенных команд и будит тех, кто их ждёт.
/// Вызывается исполнителем на каждой итерации (после MSI или тика таймера).
pub fn poll() {
    PORTS.with(|ports| {
        for port in ports.iter_mut().flatten() {
            port.finish();
        }
    });
}

/// Команда выполняется: ответ заметит только [`poll`].
pub fn waiting() -> bool {
    PORTS.with(|ports| ports.iter().flatten().any(|port| port.running))
}

/// Место в очереди к порту; удаляется из очереди, если задача ушла.
struct Ticket {
    port_no: usize,
    id: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        with_port(self.port_no, |port| {
            if let Some(index) = port.waiters.iter().position(|(id, _)| *id == self.id) {
                port.waiters.remove(index);
                port.wake_next();
            }
        });
    }
}

/// Занятый читателем порт. При удалении посреди команды порт остаётся занятым,
/// пока брошенная команда не завершится. Если она уже завершилась, а читатель
/// ответа не забрал, освободить порт больше некому: [`Port::finish`] видит
/// только запущенные команды.
struct PortGuard {
    port_no: usize,
    in_flight: bool,
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        with_port(self.port_no, |port| {
            port.completion = None;
            if self.in_flight && port.running {
                port.abandoned = true;
            } else {
                port.result = None;
                port.busy = false;
                port.wake_next();
            }
        });
    }
}

/// Диск SATA на порту AHCI (сам порт — в `PORTS`).
#[derive(Clone)]
pub struct AhciDisk {
    port_no: usize,
    blocks: u64,
}

/// Открывает диск на порту `port_no` (контроллер — при первом обращении).
/// `Ok(None)` — контроллера или диска на порту нет.
pub fn init(port_no: usize) -> Result<Option<AhciDisk>, AhciError> {
    let Some(hba) = controller()? else {
        return Ok(None);
    };
    if port_no >= MAX_PORTS {
        return Ok(None);
    }
    if let Some(blocks) = PORTS.with(|ports| ports[port_no].as_ref().map(|p| p.blocks)) {
        return Ok(Some(AhciDisk { port_no, blocks }));
    }
    if ABSENT.load(core::sync::atomic::Ordering::Relaxed) & (1 << port_no) != 0 {
        return Ok(None);
    }
    let opened = open_port(hba, port_no);
    if let Ok(None) = opened {
        ABSENT.fetch_or(1 << port_no, core::sync::atomic::Ordering::Relaxed);
    }
    opened
}

/// Диски на всех портах контроллера (для тома и выпусков): имя и ручка.
/// Порт без диска или с ошибкой пропускается.
pub fn disks() -> alloc::vec::Vec<(alloc::string::String, AhciDisk)> {
    let implemented = match controller() {
        Ok(Some(hba)) => hba.implemented,
        _ => return alloc::vec::Vec::new(),
    };
    (0..MAX_PORTS)
        .filter(|no| implemented & (1 << no) != 0)
        .filter_map(|no| match init(no) {
            Ok(Some(disk)) => Some((alloc::format!("SATA port {no}"), disk)),
            Ok(None) => None,
            Err(err) => {
                log!("ahci", "port {no}: {err}");
                None
            }
        })
        .collect()
}

/// Находит контроллер AHCI (на любой шине PCI), сбрасывает его и включает
/// MSI. Один раз: повторный сброс оборвал бы открытые порты.
fn controller() -> Result<Option<Hba>, AhciError> {
    if let Some(hba) = *HBA.lock() {
        return Ok(hba);
    }
    let result = find_controller();
    *HBA.lock() = Some(result.unwrap_or(None));
    result
}

fn find_controller() -> Result<Option<Hba>, AhciError> {
    let mut root = PciRoot::new(crate::pci::PortCam);
    let found = crate::pci::devices().into_iter().find(|(_, info)| {
        info.class == CLASS_MASS_STORAGE
            && info.subclass == SUBCLASS_SATA
            && info.prog_if == PROG_IF_AHCI
    });
    let Some((df, info)) = found else {
        log!("ahci", "no AHCI controller on PCI");
        return Ok(None);
    };
    let Some((abar_phys, abar_size)) = root
        .bar_info(df, ABAR_INDEX)
        .ok()
        .flatten()
        .and_then(|bar| bar.memory_address_size())
    else {
        log!(
            "ahci",
            "controller {:04x}:{:04x} has no memory BAR 5",
            info.vendor_id,
            info.device_id
        );
        return Ok(None);
    };
    // BAR из конфигурации устройства: без адреса или меньше регистров HBA и
    // одного порта — не контроллер, который можно отобразить (проход 3, M3).
    if abar_phys == 0 || abar_size < (hba::PORTS + hba::PORT_SIZE) as u64 {
        log!(
            "ahci",
            "controller {:04x}:{:04x}: BAR 5 at {abar_phys:#x} ({abar_size} bytes) is not usable",
            info.vendor_id,
            info.device_id
        );
        return Ok(None);
    }
    // Линию INTx выключаем: прерывания приходят только через MSI.
    root.set_command(
        df,
        Command::MEMORY_SPACE | Command::BUS_MASTER | Command::INTERRUPT_DISABLE,
    );
    let msi = crate::pci::enable_msi(&root, df, apic::msi_address(), apic::DISK_VECTOR);
    let hba = Mmio(memory::map_mmio(abar_phys, abar_size));

    let cap = hba.read(hba::CAP);
    let version = hba.read(hba::VS);
    log!(
        "ahci",
        "{:04x}:{:04x} at {:02x}:{:02x}.{}, ABAR {abar_phys:#x} ({abar_size} bytes), \
         AHCI {}.{}, {} ports, 64-bit DMA: {}",
        info.vendor_id,
        info.device_id,
        df.bus,
        df.device,
        df.function,
        version >> 16,
        (version >> 8) & 0xFF,
        (cap & 0x1F) + 1,
        if cap & (1 << 31) != 0 { "yes" } else { "no" }
    );

    // Сброс HBA убирает состояние, оставленное прошивкой UEFI.
    hba.write(hba::GHC, hba::GHC_AE);
    hba.write(hba::GHC, hba::GHC_AE | hba::GHC_HR);
    hba.wait(hba::GHC, hba::GHC_HR, 0, RESET_TIMEOUT_US, "HBA reset")?;
    hba.write(hba::GHC, hba::GHC_AE);
    if msi {
        hba.write(hba::GHC, hba::GHC_AE | hba::GHC_IE);
    }
    log!(
        "ahci",
        "completion {}",
        if msi {
            "by MSI"
        } else {
            "by polling on timer ticks (no MSI capability)"
        }
    );
    // Порты за концом отображённого BAR не трогать.
    let fit = ((abar_size as usize - hba::PORTS) / hba::PORT_SIZE).min(32);
    let fit_mask = if fit == 32 { u32::MAX } else { (1u32 << fit) - 1 };
    Ok(Some(Hba {
        mmio: hba,
        msi,
        implemented: hba.read(hba::PI) & fit_mask,
        dma64: cap & (1 << 31) != 0,
    }))
}

/// Открывает порт `port_no`: адреса списка команд и приёма FIS, связь,
/// IDENTIFY.
fn open_port(hba: Hba, port_no: usize) -> Result<Option<AhciDisk>, AhciError> {
    let Hba {
        mmio: hba,
        msi,
        implemented,
        dma64,
    } = hba;
    if implemented & (1 << port_no) == 0 {
        log!(
            "ahci",
            "port {port_no} not implemented (PI {implemented:#x})"
        );
        return Ok(None);
    }
    let regs = Mmio(hba.0 + (hba::PORTS + port_no * hba::PORT_SIZE) as u64);

    // Порт должен стоять, пока задаются адреса списка команд и приёма FIS.
    regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_ST);
    regs.wait(
        port::CMD,
        port::CMD_CR,
        0,
        RESET_TIMEOUT_US,
        "command list stop",
    )?;
    regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_FRE);
    regs.wait(
        port::CMD,
        port::CMD_FR,
        0,
        RESET_TIMEOUT_US,
        "FIS receive stop",
    )?;

    let control = Dma::alloc(4096);
    let bounce = Dma::alloc(BOUNCE_BYTES);
    let result = attach(hba, port_no, regs, msi, dma64, control, bounce);
    if !matches!(result, Ok(Some(_))) {
        release(regs, control, bounce);
    }
    result
}

/// Порт не подключён (нет диска, не ATA, ошибка): остановить приём FIS и
/// список команд и вернуть кадры. Не остановился — кадры остаются за ним:
/// контроллер ещё может писать в них (проход 3, M3: на машине с 30 пустыми
/// портами утекало по 68 КиБ на порт).
fn release(regs: Mmio, control: Dma, bounce: Dma) {
    regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_ST);
    let list = regs.wait(port::CMD, port::CMD_CR, 0, RESET_TIMEOUT_US, "command list stop");
    regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_FRE);
    let fis = regs.wait(port::CMD, port::CMD_FR, 0, RESET_TIMEOUT_US, "FIS receive stop");
    if list.is_ok() && fis.is_ok() {
        control.free();
        bounce.free();
    }
}

/// Подключение порта с выделенными буферами: связь, сигнатура, IDENTIFY.
fn attach(
    hba: Mmio,
    port_no: usize,
    regs: Mmio,
    msi: bool,
    dma64: bool,
    control: Dma,
    bounce: Dma,
) -> Result<Option<AhciDisk>, AhciError> {
    // Старшая половина адреса такому контроллеру не нужна: он писал бы по
    // младшей — в чужую память.
    let low = |dma: Dma| dma.phys + dma.len as u64 <= 1 << 32;
    if !dma64 && !(low(control) && low(bounce)) {
        return Err(AhciError::Dma32);
    }
    // 64-битные адреса пишутся 32-битными половинами (как и для virtio в VirtualBox).
    let cmd_list = control.at(CMD_LIST_OFFSET).phys;
    let fis = control.at(FIS_OFFSET).phys;
    regs.write(port::CLB, cmd_list as u32);
    regs.write(port::CLBU, (cmd_list >> 32) as u32);
    regs.write(port::FB, fis as u32);
    regs.write(port::FBU, (fis >> 32) as u32);
    regs.write(port::IE, 0);
    regs.write(port::SERR, u32::MAX);
    regs.write(port::IS, u32::MAX);
    regs.write(
        port::CMD,
        regs.read(port::CMD) | port::CMD_FRE | port::CMD_SUD | port::CMD_POD,
    );

    // Порт без устройства отсеивается коротким ожиданием: см. ABSENT_TIMEOUT_US.
    let absent_deadline = time::uptime_us() + ABSENT_TIMEOUT_US;
    let mut pause = POLL_MIN_US;
    while regs.read(port::SSTS) & 0xF == 0 {
        if time::uptime_us() > absent_deadline {
            log!(
                "ahci",
                "port {port_no}: no device (SSTS {:#x})",
                regs.read(port::SSTS)
            );
            return Ok(None);
        }
        time::spin_us(pause);
        pause = (pause * 2).min(POLL_MAX_US);
    }

    if regs
        .wait(port::SSTS, 0xF, port::DET_PRESENT, LINK_TIMEOUT_US, "link")
        .is_err()
    {
        log!(
            "ahci",
            "port {port_no}: no device (SSTS {:#x})",
            regs.read(port::SSTS)
        );
        return Ok(None);
    }
    regs.wait(
        port::TFD,
        port::TFD_BSY | port::TFD_DRQ,
        0,
        LINK_TIMEOUT_US,
        "device ready",
    )?;
    let signature = regs.read(port::SIG);
    if signature != port::SIG_ATA {
        log!(
            "ahci",
            "port {port_no}: not an ATA disk (signature {signature:#x})"
        );
        return Ok(None);
    }
    regs.write(port::SERR, u32::MAX);
    regs.write(port::CMD, regs.read(port::CMD) | port::CMD_ST);
    if msi {
        regs.write(port::IE, port::IS_DHRS | port::IS_FAILED);
    }

    let mut port = Port {
        hba,
        port_no,
        blocks: 0,
        disk: None,
        regs,
        control,
        bounce,
        busy: false,
        running: false,
        abandoned: false,
        repair: None,
        #[cfg(feature = "disk-cancel-test")]
        break_next: false,
        #[cfg(feature = "disk-cancel-test")]
        swapped: 0,
        result: None,
        completion: None,
        started_us: 0,
        expected: 0,
        reading: false,
        lengths: Lengths::default(),
        #[cfg(feature = "disk-cancel-test")]
        shorten_next: false,
        waiters: VecDeque::new(),
        next_ticket: 0,
    };
    port.issue(ATA_IDENTIFY, 0, 0, BLOCK_SIZE)?;
    // Логический сектор больше 512 байт (слово 106: биты 14..12 = 0b101):
    // драйвер считает блоками по 512, такой диск не берём.
    let w106 = {
        let identify = port.bounce.bytes(BLOCK_SIZE);
        u16::from_le_bytes([identify[212], identify[213]])
    };
    if w106 & 0xD000 == 0x5000 {
        log!(
            "ahci",
            "port {port_no}: logical sector larger than 512 bytes, not supported"
        );
        regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_ST);
        return Ok(None);
    }
    let identify = port.bounce.bytes(BLOCK_SIZE);
    let word = |i: usize| u16::from_le_bytes([identify[2 * i], identify[2 * i + 1]]);
    let disk = Identity::of(identify);
    let blocks = disk.blocks;
    // Строка модели: слова 27–46, в каждом слове байты переставлены.
    let mut model = [0u8; 40];
    for i in 0..20 {
        let [hi, lo] = word(27 + i).to_be_bytes();
        model[2 * i] = hi;
        model[2 * i + 1] = lo;
    }
    let model = core::str::from_utf8(&model).unwrap_or("?").trim();
    log!(
        "ahci",
        "port {port_no}: {model}, {blocks} blocks ({} MiB)",
        blocks * BLOCK_SIZE as u64 / (1024 * 1024)
    );

    port.blocks = blocks;
    port.disk = Some(disk);
    PORTS.with(|ports| ports[port_no] = Some(port));
    Ok(Some(AhciDisk { port_no, blocks }))
}

impl Port {
    /// Можно ли трогать общие буферы и запускать команду.
    fn usable(&mut self) -> Result<(), AhciError> {
        self.mend();
        match self.repair {
            None => Ok(()),
            Some(_) => Err(AhciError::NotStopped),
        }
    }

    /// Стоит ли ждать: порт восстанавливается или устройство занято.
    fn pending(&mut self) -> bool {
        self.mend();
        match self.repair {
            None => self.device_busy(),
            Some(Repair::Off { .. }) => false,
            Some(_) => true,
        }
    }

    /// Шаг восстановления, если оно идёт.
    fn mend(&mut self) {
        let Some(step) = self.repair else { return };
        let regs = self.regs;
        let now = time::uptime_us();
        let running = regs.read(port::CMD) & port::CMD_CR != 0;
        self.repair = match step {
            Repair::Stopping { reset, .. } if !running => {
                if reset || self.device_busy() {
                    self.reset_link(now)
                } else {
                    self.restart();
                    return;
                }
            }
            Repair::Stopping { deadline, .. } if now < deadline => return,
            Repair::Stopping { .. } => self.reset_link(now),
            Repair::Resetting { until } if now < until => return,
            Repair::Resetting { .. } => {
                regs.write(port::SCTL, regs.read(port::SCTL) & !port::SCTL_DET);
                Some(Repair::Linking {
                    deadline: now + REVIVE_TIMEOUT_US,
                })
            }
            Repair::Linking { deadline } => {
                let linked = regs.read(port::SSTS) & 0xF == port::DET_PRESENT;
                if linked {
                    // Пока записана смена связи, TFD и SIG не обновляются.
                    regs.write(port::SERR, u32::MAX);
                }
                if linked
                    && !running
                    && !self.device_busy()
                    && regs.read(port::SIG) == port::SIG_ATA
                {
                    self.repair = self.identify(now);
                    return;
                }
                if now < deadline {
                    return;
                }
                log!(
                    "ahci",
                    "ERROR: port {}: the disk did not come back after a link reset (SSTS {:#x}, TFD {:#x}, CMD {:#x})",
                    self.port_no,
                    regs.read(port::SSTS),
                    regs.read(port::TFD),
                    regs.read(port::CMD)
                );
                Some(Repair::Off {
                    next: now + REVIVE_EVERY_US,
                })
            }
            Repair::Identifying { deadline } => {
                let failed = regs.read(port::IS) & port::IS_FAILED != 0;
                if !failed && regs.read(port::CI) & 1 != 0 && now < deadline {
                    return;
                }
                if !failed && regs.read(port::CI) & 1 == 0 && self.same_disk() {
                    self.clear_interrupt();
                    self.repair = None;
                    log!("ahci", "port {} restarted after error", self.port_no);
                    return;
                }
                self.give_up(now)
            }
            Repair::Off { next } if now < next => return,
            Repair::Off { .. } => self.reset_link(now),
        };
    }

    /// Сброс линии: снимает и зависшее устройство, и порт, который не
    /// останавливается.
    fn reset_link(&mut self, now: u64) -> Option<Repair> {
        let regs = self.regs;
        log!("ahci", "port {}: resetting the link", self.port_no);
        let sctl = regs.read(port::SCTL) & !port::SCTL_DET;
        regs.write(port::SCTL, sctl | port::SCTL_COMRESET);
        Some(Repair::Resetting {
            until: now + COMRESET_US,
        })
    }

    /// Запускает порт после сброса линии и спрашивает диск, кто он.
    fn identify(&mut self, now: u64) -> Option<Repair> {
        let regs = self.regs;
        regs.write(port::SERR, u32::MAX);
        self.clear_interrupt();
        regs.write(port::CMD, regs.read(port::CMD) | port::CMD_ST);
        let asked = self.launch(ATA_IDENTIFY, 0, 0, BLOCK_SIZE, 0, false);
        // Ответа ждёт восстановление, а не читатель.
        self.running = false;
        match asked {
            Ok(()) => Some(Repair::Identifying {
                deadline: now + REVIVE_TIMEOUT_US,
            }),
            Err(_) => self.give_up(now),
        }
    }

    /// Тот ли диск ответил на IDENTIFY.
    fn same_disk(&mut self) -> bool {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        if self.regs.read(port::TFD) & port::TFD_ERR != 0 {
            return false;
        }
        // В буфере короткого ответа — прежние байты: судить не по чему.
        if let Some(moved) = self.short() {
            log!(
                "ahci",
                "ERROR: port {}: the disk answered {moved} of {} bytes to IDENTIFY after a link reset: trying again later",
                self.port_no,
                self.expected
            );
            return false;
        }
        let found = Identity::of(self.bounce.bytes(BLOCK_SIZE));
        #[cfg(feature = "disk-cancel-test")]
        let found = match self.swapped.checked_sub(1) {
            Some(left) => {
                self.swapped = left;
                Identity { serial: [b'x'; 20], ..found }
            }
            None => found,
        };
        let same = self.disk == Some(found);
        if !same {
            log!(
                "ahci",
                "ERROR: port {}: another disk answers after a link reset: it is not used",
                self.port_no
            );
        }
        same
    }

    /// Диск не ответил или он чужой: порт стоит до следующей попытки.
    fn give_up(&mut self, now: u64) -> Option<Repair> {
        let regs = self.regs;
        regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_ST);
        self.clear_interrupt();
        log!("ahci", "ERROR: port {}: the disk is not back after a link reset", self.port_no);
        Some(Repair::Off {
            next: now + REVIVE_EVERY_US,
        })
    }

    /// Запускает остановленный порт.
    fn restart(&mut self) {
        let regs = self.regs;
        regs.write(port::SERR, u32::MAX);
        self.clear_interrupt();
        regs.write(port::CMD, regs.read(port::CMD) | port::CMD_ST);
        self.repair = None;
        log!("ahci", "port {} restarted after error", self.port_no);
    }

    /// Устройство занято (BSY или DRQ): новую команду давать рано.
    fn device_busy(&self) -> bool {
        self.regs.read(port::TFD) & (port::TFD_BSY | port::TFD_DRQ) != 0
    }

    /// Запускает команду ATA с передачей `bytes` байт через промежуточный
    /// буфер (`write` — к устройству; 0 байт — без данных).
    /// `busy_us` — сколько ждать занятое устройство на месте (кручением):
    /// при инициализации — до таймаута, в работе — 0, асинхронное ожидание
    /// до вызова (FAILURES Х7).
    fn start(
        &mut self,
        command: u8,
        lba: u64,
        count: u16,
        bytes: usize,
        busy_us: u64,
        write: bool,
    ) -> Result<(), AhciError> {
        self.usable()?;
        self.launch(command, lba, count, bytes, busy_us, write)
    }

    /// [`Port::start`] без проверки, что порт исправен.
    fn launch(
        &mut self,
        command: u8,
        lba: u64,
        count: u16,
        bytes: usize,
        busy_us: u64,
        write: bool,
    ) -> Result<(), AhciError> {
        let header = self.control.at(CMD_LIST_OFFSET);
        let table = self.control.at(CMD_TABLE_OFFSET);

        // Заголовок слота 0: длина FIS, направление, записей PRDT (0 или 1).
        let prdtl = u32::from(bytes != 0);
        header.write32(
            0,
            HEADER_CFL | if write { HEADER_WRITE } else { 0 } | (prdtl << 16),
        );
        header.write32(4, 0);
        header.write32(8, table.phys as u32);
        header.write32(12, (table.phys >> 32) as u32);

        let [l0, l1, l2, l3, l4, l5, ..] = lba.to_le_bytes();
        let [c0, c1] = count.to_le_bytes();
        let fis = table.bytes(64);
        fis.fill(0);
        fis[..14].copy_from_slice(&[
            FIS_TYPE_H2D,
            FIS_COMMAND,
            command,
            0,
            l0,
            l1,
            l2,
            DEVICE_LBA,
            l3,
            l4,
            l5,
            0,
            c0,
            c1,
        ]);

        let prdt = table.at(PRDT_OFFSET);
        prdt.write32(0, self.bounce.phys as u32);
        prdt.write32(4, (self.bounce.phys >> 32) as u32);
        prdt.write32(8, 0);
        prdt.write32(12, bytes.saturating_sub(1) as u32);

        let regs = self.regs;
        self.clear_interrupt();
        // Команды идут по одной, устройство к этому моменту свободно; ожидание —
        // только страховка.
        regs.wait(
            port::TFD,
            port::TFD_BSY | port::TFD_DRQ,
            0,
            busy_us,
            "device busy before command",
        )?;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.started_us = time::uptime_us();
        self.expected = bytes;
        self.reading = !write;
        self.running = true;
        regs.write(port::CI, 1);
        Ok(())
    }

    /// Состояние запущенной команды: `None` — ещё выполняется. После таймаута
    /// или ошибки порт перезапускается.
    fn check(&mut self) -> Option<Result<(), AhciError>> {
        let regs = self.regs;
        let is = regs.read(port::IS);
        let broken = is & port::IS_BROKEN != 0 || self.told_to_break();
        let failed = broken || is & port::IS_TFES != 0;
        if !failed && regs.read(port::CI) & 1 != 0 {
            if time::uptime_us() - self.started_us <= COMMAND_TIMEOUT_US {
                return None;
            }
            let err = AhciError::CommandTimeout {
                ci: regs.read(port::CI),
                is: regs.read(port::IS),
                tfd: regs.read(port::TFD),
                serr: regs.read(port::SERR),
            };
            self.recover(true);
            return Some(Err(err));
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let tfd = regs.read(port::TFD);
        if failed || tfd & port::TFD_ERR != 0 {
            let err = AhciError::Device {
                tfd,
                serr: regs.read(port::SERR),
            };
            self.recover(broken);
            return Some(Err(err));
        }
        self.clear_interrupt();
        if let Some(moved) = self.short() {
            return Some(Err(AhciError::Short {
                moved,
                expected: self.expected,
            }));
        }
        Some(Ok(()))
    }

    /// Сколько байт передала законченная команда, если меньше, чем просили.
    /// Ноль — ошибка только при чтении и только у контроллера, который длину
    /// считает ([`Lengths`]).
    fn short(&mut self) -> Option<usize> {
        let moved = self.control.at(CMD_LIST_OFFSET).read32(4) as usize;
        #[cfg(feature = "disk-cancel-test")]
        let moved = if core::mem::take(&mut self.shorten_next) { 0 } else { moved };
        let short = self.reading && self.lengths.read(moved, self.expected) == Moved::Short;
        (short || moved != 0 && moved < self.expected).then_some(moved)
    }

    /// Просила ли проверка счесть законченную команду сбоем линии.
    #[cfg(feature = "disk-cancel-test")]
    fn told_to_break(&mut self) -> bool {
        self.regs.read(port::CI) & 1 == 0 && core::mem::take(&mut self.break_next)
    }

    #[cfg(not(feature = "disk-cancel-test"))]
    fn told_to_break(&mut self) -> bool {
        false
    }

    /// Сбрасывает флаги прерывания порта и HBA, чтобы следующее завершение
    /// снова отправило MSI.
    fn clear_interrupt(&mut self) {
        self.regs.write(port::IS, u32::MAX);
        self.hba.write(hba::IS, 1 << self.port_no);
    }

    /// Если запущенная команда завершилась: брошенная освобождает порт для
    /// следующего в очереди, иначе результат достаётся ждущему читателю.
    fn finish(&mut self) {
        if !self.running {
            return;
        }
        let Some(result) = self.check() else { return };
        self.running = false;
        if self.abandoned {
            self.abandoned = false;
            self.busy = false;
            self.wake_next();
        } else {
            self.result = Some(result);
            if let Some(waker) = self.completion.take() {
                waker.wake();
            }
        }
    }

    /// Будит первого в очереди, если порт свободен.
    fn wake_next(&mut self) {
        if !self.busy
            && let Some((_, Some(waker))) = self.waiters.front()
        {
            waker.wake_by_ref();
        }
    }

    /// Синхронная команда для инициализации: запуск и опрос с паузами.
    fn issue(&mut self, command: u8, lba: u64, count: u16, bytes: usize) -> Result<(), AhciError> {
        self.start(command, lba, count, bytes, COMMAND_TIMEOUT_US, false)?;
        let mut pause = POLL_MIN_US;
        loop {
            if let Some(result) = self.check() {
                self.running = false;
                return result;
            }
            time::spin_us(pause);
            pause = (pause * 2).min(POLL_MAX_US);
        }
    }

    /// Перезапускает порт после ошибки или зависшей команды: остановка ST
    /// сбрасывает CI, затем очищаются ошибки и порт запускается снова.
    /// `reset` — перезапуска мало, нужен ещё сброс линии. Не хватило
    /// [`STOP_SPIN_US`] — остальное сделает [`Port::mend`] перед следующей
    /// командой.
    fn recover(&mut self, reset: bool) {
        let regs = self.regs;
        regs.write(port::CMD, regs.read(port::CMD) & !port::CMD_ST);
        let _ = regs.wait(port::CMD, port::CMD_CR, 0, STOP_SPIN_US, "command list stop");
        self.repair = Some(Repair::Stopping {
            deadline: time::uptime_us() + RESET_TIMEOUT_US,
            reset,
        });
        self.mend();
        self.clear_interrupt();
    }
}

impl AhciDisk {
    /// Ждёт своей очереди к порту. Брошенная команда сначала дорабатывает.
    async fn acquire(&self) -> PortGuard {
        let no = self.port_no;
        let ticket = with_port(no, |port| {
            let id = port.next_ticket;
            port.next_ticket += 1;
            port.waiters.push_back((id, None));
            Ticket { port_no: no, id }
        });
        poll_fn(|cx| {
            with_port(no, |port| {
                port.finish();
                let first = port.waiters.front().is_some_and(|(id, _)| *id == ticket.id);
                if port.busy || !first {
                    if let Some((_, waker)) =
                        port.waiters.iter_mut().find(|(id, _)| *id == ticket.id)
                    {
                        *waker = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
                port.waiters.pop_front();
                port.busy = true;
                Poll::Ready(())
            })
        })
        .await;
        core::mem::forget(ticket);
        PortGuard {
            port_no: no,
            in_flight: false,
        }
    }

    /// Одна команда: куски `write` подряд копируются в промежуточный буфер
    /// до запуска, куски `read` подряд заполняются из него после завершения.
    async fn command(
        &self,
        command: u8,
        lba: u64,
        write: &[&[u8]],
        read: &mut [&mut [u8]],
    ) -> Result<(), AhciError> {
        let no = self.port_no;
        let bytes = write
            .iter()
            .map(|w| w.len())
            .chain(read.iter().map(|r| r.len()))
            .try_fold(0usize, usize::checked_add)
            .ok_or(AhciError::OutOfRange)?;
        // Публичные `write_gather`/`read_scatter`: размер — от вызывающего, а
        // буфер DMA — `BOUNCE_BYTES` (`debug_assert` в выпуске не действует;
        // проход 3, M3).
        if bytes > BOUNCE_BYTES {
            return Err(AhciError::OutOfRange);
        }
        let mut guard = self.acquire().await;
        // Занятое устройство ждём сном, не кручением на CPU 0 (до COMMAND_TIMEOUT_US).
        let deadline = time::uptime_us() + COMMAND_TIMEOUT_US;
        while with_port(no, Port::pending) && time::uptime_us() < deadline {
            crate::timer::sleep_ms(1).await;
        }
        with_port(no, |port| {
            port.usable()?;
            let bounce = port.bounce.bytes(bytes);
            let mut at = 0;
            for src in write {
                bounce[at..at + src.len()].copy_from_slice(src);
                at += src.len();
            }
            port.start(
                command,
                lba,
                (bytes / BLOCK_SIZE) as u16,
                bytes,
                0,
                !write.is_empty(),
            )
        })?;
        guard.in_flight = true;
        let result = poll_fn(|cx| {
            with_port(no, |port| {
                port.finish();
                match port.result.take() {
                    Some(result) => Poll::Ready(result),
                    None => {
                        port.completion = Some(cx.waker().clone());
                        Poll::Pending
                    }
                }
            })
        })
        .await;
        // Команда завершена и с ошибкой: результат забран, `finish` уже
        // не придёт — порт освобождает `Drop` сторожа (раньше `?` выходил
        // с `in_flight`, и порт оставался занятым навсегда).
        guard.in_flight = false;
        result?;
        if !read.is_empty() {
            with_port(no, |port| {
                let bounce = port.bounce.bytes(bytes);
                let mut at = 0;
                for dst in read.iter_mut() {
                    dst.copy_from_slice(&bounce[at..at + dst.len()]);
                    at += dst.len();
                }
            });
        }
        Ok(())
    }

    /// `len` — целое число секторов на диске. Остаток отбросило бы деление, а
    /// передача короче сектора ушла бы со счётом 0: в ATA это 65536 секторов.
    fn check_range(&self, lba: u64, len: usize) -> Result<(), AhciError> {
        if !len.is_multiple_of(BLOCK_SIZE) {
            return Err(AhciError::OutOfRange);
        }
        let count = (len / BLOCK_SIZE) as u64;
        if lba.checked_add(count).is_none_or(|end| end > self.blocks) {
            return Err(AhciError::OutOfRange);
        }
        Ok(())
    }

    /// Пишет `buf` (кратно 512 байтам) с сектора `lba`.
    pub async fn write_blocks(&self, lba: u64, buf: &[u8]) -> Result<(), AhciError> {
        self.check_range(lba, buf.len())?;
        for (i, chunk) in buf.chunks(BOUNCE_BYTES).enumerate() {
            self.command(
                ATA_WRITE_DMA_EXT,
                lba + (i * BOUNCE_BLOCKS) as u64,
                &[chunk],
                &mut [],
            )
            .await?;
        }
        Ok(())
    }

    /// Наибольшая передача одной командой, байт.
    pub const MAX_TRANSFER: usize = BOUNCE_BYTES;

    /// Пишет куски `bufs` подряд с сектора `lba` одной командой (вместе не
    /// больше [`Self::MAX_TRANSFER`]).
    pub async fn write_gather(&self, lba: u64, bufs: &[&[u8]]) -> Result<(), AhciError> {
        let len = bufs.iter().map(|b| b.len()).sum();
        self.check_range(lba, len)?;
        // Счёт 0 в ATA — 65536 секторов.
        if len == 0 {
            return Ok(());
        }
        self.command(ATA_WRITE_DMA_EXT, lba, bufs, &mut []).await
    }

    /// Читает с сектора `lba` подряд в куски `bufs` одной командой.
    pub async fn read_scatter(&self, lba: u64, bufs: &mut [&mut [u8]]) -> Result<(), AhciError> {
        let len = bufs.iter().map(|b| b.len()).sum();
        self.check_range(lba, len)?;
        if len == 0 {
            return Ok(());
        }
        self.command(ATA_READ_DMA_EXT, lba, &[], bufs).await
    }

    /// Сбрасывает кэш записи диска на носитель.
    pub async fn flush(&self) -> Result<(), AhciError> {
        self.command(ATA_FLUSH_CACHE_EXT, 0, &[], &mut []).await
    }

    /// Пишет `buf` (кратно 512 байтам) с сектора `lba` без исполнителя и
    /// без ожидания замков — для отчёта о сбое из обработчика NMI (аудит
    /// 2026-12-17, P2-M2: `block_on` там нельзя, прерван мог быть сам
    /// исполнитель). Только на свободном порте; команда опрашивается на
    /// месте, без перезапуска порта и без лога: машину затем сбросят.
    pub fn write_polled(&self, lba: u64, buf: &[u8]) -> Result<(), AhciError> {
        self.check_range(lba, buf.len())?;
        for (i, chunk) in buf.chunks(BOUNCE_BYTES).enumerate() {
            self.polled(ATA_WRITE_DMA_EXT, lba + (i * BOUNCE_BLOCKS) as u64, chunk)?;
        }
        Ok(())
    }

    /// Как [`Self::flush`], для обработчика NMI: см. [`Self::write_polled`].
    pub fn flush_polled(&self) -> Result<(), AhciError> {
        self.polled(ATA_FLUSH_CACHE_EXT, 0, &[])
    }

    fn polled(&self, command: u8, lba: u64, data: &[u8]) -> Result<(), AhciError> {
        let mut ports = PORTS.try_lock().ok_or(AhciError::Timeout("AHCI port table locked"))?;
        let p = ports[self.port_no]
            .as_mut()
            .ok_or(AhciError::Timeout("AHCI port not open"))?;
        if p.busy || p.running || !p.waiters.is_empty() {
            return Err(AhciError::Timeout("AHCI port busy"));
        }
        p.bounce.bytes(data.len()).copy_from_slice(data);
        p.start(
            command,
            lba,
            (data.len() / BLOCK_SIZE) as u16,
            data.len(),
            POLLED_TIMEOUT_US,
            !data.is_empty(),
        )?;
        let regs = p.regs;
        let t0 = time::uptime_us();
        let result = loop {
            if regs.read(port::IS) & port::IS_FAILED != 0 {
                break Err(AhciError::Device {
                    tfd: regs.read(port::TFD),
                    serr: regs.read(port::SERR),
                });
            }
            if regs.read(port::CI) & 1 == 0 {
                let tfd = regs.read(port::TFD);
                break if tfd & port::TFD_ERR != 0 {
                    Err(AhciError::Device {
                        tfd,
                        serr: regs.read(port::SERR),
                    })
                } else {
                    Ok(())
                };
            }
            if time::uptime_us() - t0 > POLLED_TIMEOUT_US {
                break Err(AhciError::CommandTimeout {
                    ci: regs.read(port::CI),
                    is: regs.read(port::IS),
                    tfd: regs.read(port::TFD),
                    serr: regs.read(port::SERR),
                });
            }
            time::spin_us(POLL_MIN_US);
        };
        // Завершённая или брошенная — порт больше не ждёт эту команду.
        p.running = false;
        p.clear_interrupt();
        result
    }

    #[cfg(feature = "disk-cancel-test")]
    pub fn command_running(&self) -> bool {
        with_port(self.port_no, |port| port.running)
    }

    /// Следующая команда закончится как со сбоем линии SATA.
    #[cfg(feature = "disk-cancel-test")]
    pub fn break_next(&self) {
        with_port(self.port_no, |port| port.break_next = true);
    }

    /// После следующего сброса линии на ней будто бы другой диск.
    #[cfg(feature = "disk-cancel-test")]
    pub fn swap_next(&self) {
        with_port(self.port_no, |port| port.swapped = 1);
    }

    /// Не ждать [`REVIVE_EVERY_US`]; `false` — порт не выключен.
    #[cfg(feature = "disk-cancel-test")]
    pub fn revive(&self) -> bool {
        with_port(self.port_no, |port| {
            let off = matches!(port.repair, Some(Repair::Off { .. }));
            if off {
                port.repair = Some(Repair::Off { next: 0 });
            }
            off
        })
    }

    /// О следующей команде контроллер скажет, что данных не передано.
    #[cfg(feature = "disk-cancel-test")]
    pub fn shorten_next(&self) {
        with_port(self.port_no, |port| port.shorten_next = true);
    }

    /// Порт свободен: ни команды, ни очереди. Без ожидания замка: отчёт о
    /// сбое (`crash::save`) спрашивает и тогда, когда замок держит упавший код.
    pub fn idle(&self) -> bool {
        PORTS.try_lock().is_some_and(|ports| {
            ports[self.port_no]
                .as_ref()
                .is_some_and(|port| !port.busy && !port.running && port.waiters.is_empty())
        })
    }
}

impl BlockDevice for AhciDisk {
    type Error = AhciError;

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), AhciError> {
        self.check_range(lba, buf.len())?;
        for (i, chunk) in buf.chunks_mut(BOUNCE_BYTES).enumerate() {
            self.command(
                ATA_READ_DMA_EXT,
                lba + (i * BOUNCE_BLOCKS) as u64,
                &[],
                &mut [chunk],
            )
            .await?;
        }
        Ok(())
    }

    fn num_blocks(&self) -> u64 {
        self.blocks
    }
}
