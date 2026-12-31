//! Диски для тома данных (этап 10): SATA за AHCI (`ahci.rs`; запросы по
//! одному, синхронный путь — `executor::block_on`), virtio-blk (QEMU, `-device
//! virtio-blk-pci`) и virtio-scsi (Hetzner Cloud: и диск сервера, и тома —
//! за контроллером virtio-scsi, `blk/virtio/scsi.rs`; драйвер обоих — `blk/virtio.rs`),
//! storvsc (Hyper-V и Azure, `blk/storvsc.rs`). Оба virtio — поверх одной очереди
//! virtio (`VirtQueue`), запросы кодирует протокол устройства.
//!
//! Два пути:
//! - синхронный ([`Disk`]): запрос в очередь и опрос до ответа. Только при
//!   загрузке — разметка, монтирование, чтение тома в память;
//! - синхронная пачка ([`Device::sync_batch`]): до загрузки программ —
//!   чтение выпуска из слота (`release.rs`), в очереди сразу столько
//!   запросов, сколько она вмещает;
//! - асинхронный ([`run`]): фиксация тома. Запросы ставятся в очередь
//!   пачкой (сколько вмещает очередь), задача засыпает; исполнитель на
//!   каждой итерации проверяет очередь ([`poll`]) и будит её. [`run_on`] — то
//!   же для другого диска. Пока диск пишет, ядро обслуживает сеть и программы. Прерывания устройства выключены: ответ виден не позже
//!   следующего тика (MSI-X для virtio — если замеры покажут, что
//!   миллисекунда на шаг фиксации заметна). Первые 100 мкс ответа ждём на
//!   месте: быстрый диск успевает, и шаг не ждёт тика.
//!
//! Буферы запросов живут до ответа устройства: брошенная пачка ([`Batch`])
//! дожидается своих запросов опросом в `Drop`.
//!
//! Очередь контроллера SCSI общая для его LUN (на Hetzner Cloud том данных
//! и диск выпусков — LUN одного контроллера): запросы в полёте и готовые
//! ответы хранит [`Queue`], любой ожидающий забирает из кольца все ответы и
//! ждёт свой по номеру. Иначе синхронный запрос к одному LUN ждал бы вечно,
//! если первым в кольце лежит ответ асинхронной фиксации другого. Номер —
//! свой у каждого запроса, не токен virtio: токен (головной дескриптор)
//! переиспользуется, и незабранный ответ старого запроса приняли бы за ответ
//! нового с тем же токеном — его буфер освобождался бы, пока устройство
//! его ещё читает (на сервере так испортились первые 8 байт блоков выпуска:
//! там список свободных кадров хранит указатель).

use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use wsos_store::{BLOCK, BlockBuf, Disk, Error};

#[cfg(any(feature = "drv-virtio-disk", feature = "drv-ahci"))]
pub mod lengths;

// Драйвер virtio-blk и virtio-scsi. Без фичи — заглушка с тем же
// интерфейсом: `VirtioDevice` без значений, поиск дисков пуст.
#[cfg_attr(not(feature = "drv-virtio-disk"), path = "off/virtio_disk.rs")]
mod virtio;
pub use virtio::VirtioDevice;

// Диски Hyper-V и Azure на шине VMBus; без фичи — заглушка.
#[cfg_attr(not(feature = "drv-storvsc"), path = "off/storvsc.rs")]
pub mod storvsc;

#[cfg(feature = "disk-cancel-test")]
pub mod cancel_test;

/// Сколько ждать ответа на месте, прежде чем отдать процессор, мкс.
pub(crate) const SPIN_US: u64 = 100;

/// Ответа нет столько — предупреждение, мкс; ожидание продолжается.
pub(crate) const SLOW_US: u64 = 30_000_000;
/// Срок ответа для задачи, мкс; дальше устройство сбрасывается. Облачный диск
/// подвисает и на минуты, а ошибка `fsync` останавливает базу данных
/// (PostgreSQL, InnoDB): дождаться дешевле.
/// `WSOS_DISK_PATIENCE_S=N` при сборке — `N` секунд (`tools/test-volume.sh`).
pub(crate) const PATIENCE_US: u64 = match option_env!("WSOS_DISK_PATIENCE_S") {
    Some(s) => crate::smp::parse_u64(s) * 1_000_000,
    None => 300_000_000,
};
/// То же, когда ответа ждёт всё ядро, а не задача: меньше срока сторожа
/// (`watchdog.rs`).
pub(crate) const ON_THE_SPOT_US: u64 = 30_000_000;

/// Повторов команды, которую занятый диск SCSI отложил, не больше: столько же
/// времени, сколько ждут молчащий диск ([`PATIENCE_US`]).
#[cfg(any(feature = "drv-virtio-disk", feature = "drv-storvsc"))]
const BUSY_RETRIES: u32 = 10 + (PATIENCE_US / busy_pause(u32::MAX)) as u32;

/// Пауза перед повтором номер `n`, мкс: от 1 мс, вдвое дольше каждый раз, до
/// секунды.
#[cfg(any(feature = "drv-virtio-disk", feature = "drv-storvsc"))]
const fn busy_pause(n: u32) -> u64 {
    1000 << if n < 10 { n } else { 10 }
}

/// Срок ответа без остановок машины (пауза, снимок, живая миграция): диск в это
/// время тоже стоял. Признак — запросов не проверяли дольше [`PAUSE_US`], а
/// пока они есть, их проверяют много раз в секунду.
#[derive(Default)]
pub(crate) struct Pauses {
    seen: u64,
    resumed: u64,
}

const PAUSE_US: u64 = 5_000_000;

impl Pauses {
    /// Запросы проверяют сейчас, в `now`.
    pub fn look(&mut self, now: u64) {
        if now.saturating_sub(self.seen) > PAUSE_US {
            self.resumed = now;
        }
        self.seen = now;
    }

    /// Сколько к `now` ждёт запрос, поставленный в `since`: после остановки
    /// счёт начинается заново.
    pub fn waited(&self, now: u64, since: u64) -> u64 {
        now.saturating_sub(since.max(self.resumed))
    }
}

/// Запрос ждёт ответа дольше [`SLOW_US`].
pub(crate) fn report_slow(name: core::fmt::Arguments<'_>, waited_us: u64) {
    crate::metrics::BLK_SLOW.inc();
    log!(
        "blk",
        "WARNING: {name}: no answer for {} s, still waiting (metric blk_slow)",
        waited_us / 1_000_000
    );
}

/// Найденный диск.
pub struct Found {
    pub name: alloc::string::String,
    pub disk: Device,
}

#[derive(Clone)]
pub enum Device {
    Virtio(VirtioDevice),
    Nvme(crate::nvme::Disk),
    ReleasePair(crate::nvme::Disk, Arc<IrqMutex<Option<crate::nvme::Disk>>>),
    Ahci(crate::ahci::AhciDisk),
    Storvsc(storvsc::StorvscDisk),
}

/// Секторов AHCI (512 байт) в блоке тома.
const AHCI_SECTORS: u64 = (BLOCK / 512) as u64;

/// Первый сектор участка из `count` блоков; за концом диска — ошибка.
/// Номер блока приходит из метаданных на диске: умножение без проверки
/// превратило бы огромный номер в сектор в начале диска.
fn ahci_lba(dev: &crate::ahci::AhciDisk, block: u64, count: u64) -> Result<u64, Error> {
    let blocks = wsos_fat::BlockDevice::num_blocks(dev) / AHCI_SECTORS;
    if block.checked_add(count).is_none_or(|end| end > blocks) {
        return Err(Error::Invalid("block beyond the disk"));
    }
    Ok(block * AHCI_SECTORS)
}

/// Счётчики метрик `vol_reads`, `vol_writes`, `vol_flushes` у всех драйверов —
/// о выполненном: отказы считает `vol_errors`.
pub fn count(op: Op, blocks: u64) {
    match op {
        Op::Read => crate::metrics::VOL_READS.add(blocks),
        Op::Write => crate::metrics::VOL_WRITES.add(blocks),
        Op::Flush => crate::metrics::VOL_FLUSHES.inc(),
        Op::Discard => {}
    }
}

fn ahci_io(op: Op, blocks: usize, result: Result<(), crate::ahci::AhciError>) -> Result<(), Error> {
    result.map(|()| count(op, blocks as u64)).map_err(|err| {
        log!("blk", "ERROR: SATA: {err}");
        crate::metrics::VOL_ERRORS.inc();
        Error::Io
    })
}

/// Запросы `items` к диску SATA: подряд идущие блоки — одной командой (до
/// 64 КиБ), иначе фиксация тома в 120 МиБ шла бы 30 тысячами команд.
async fn run_ahci<B: BlockBuf>(
    dev: &crate::ahci::AhciDisk,
    op: Op,
    items: &mut [(u64, B)],
) -> Result<(), Error> {
    if op == Op::Flush {
        return ahci_io(op, 0, dev.flush().await);
    }
    if op == Op::Discard {
        return Err(Error::Invalid("discard on SATA"));
    }
    // Меньше блока за команду не бывает: `run` начинается с 1.
    let per_command = crate::ahci::AhciDisk::MAX_TRANSFER / BLOCK;
    let mut rest = items;
    while !rest.is_empty() {
        let mut run = 1;
        while run < rest.len()
            && run < per_command
            && rest[0].0.checked_add(run as u64) == Some(rest[run].0)
        {
            run += 1;
        }
        let (head, tail) = rest.split_at_mut(run);
        let lba = ahci_lba(dev, head[0].0, run as u64)?;
        let mut bufs: Vec<&mut [u8]> = head.iter_mut().map(|(_, b)| &mut b.bytes()[..]).collect();
        let done = match op {
            Op::Read => dev.read_scatter(lba, &mut bufs).await,
            _ => {
                let bufs: Vec<&[u8]> = bufs.iter().map(|b| &b[..]).collect();
                dev.write_gather(lba, &bufs).await
            }
        };
        ahci_io(op, run, done)?;
        rest = tail;
    }
    Ok(())
}

impl Device {
    /// Запись блока из обработчика NMI (отчёт о сбое): AHCI — опросом, без
    /// исполнителя (`ahci::AhciDisk::write_polled`); остальные и так пишут
    /// опросом.
    pub fn write_nmi(&mut self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        match self {
            Self::Ahci(dev) => ahci_io(Op::Write, 1, dev.write_polled(ahci_lba(dev, block, 1)?, buf)),
            _ => self.write(block, buf),
        }
    }

    /// Сброс кэша из обработчика NMI: см. [`Self::write_nmi`].
    pub fn flush_nmi(&mut self) -> Result<(), Error> {
        match self {
            Self::Ahci(dev) => ahci_io(Op::Flush, 0, dev.flush_polled()),
            _ => self.flush(),
        }
    }

    /// Забрать диск у кода, прерванного сбоем ядра: сброс устройства и пустая
    /// очередь. `false` — не вышло или драйвер не умеет (AHCI, storvsc).
    ///
    /// # Safety
    /// Прерванный код не продолжится, дальше — только
    /// [`Self::request_seized`] и сброс машины.
    pub unsafe fn seize(&mut self) -> bool {
        // SAFETY: см. контракт.
        unsafe {
            match self {
                Self::Virtio(dev) => dev.seize(),
                Self::Nvme(dev) => dev.seize(),
                Self::ReleasePair(..) | Self::Ahci(_) | Self::Storvsc(_) => false,
            }
        }
    }

    /// Запись блока (`Some`) или сброс кэша (`None`) на забранном диске.
    ///
    /// # Safety
    /// После удачного [`Self::seize`].
    pub unsafe fn request_seized(&mut self, write: Option<(u64, &[u8; BLOCK])>) -> bool {
        // SAFETY: см. контракт.
        unsafe {
            match self {
                Self::Virtio(dev) => dev.request_seized(write),
                Self::Nvme(dev) => dev.request_seized(write),
                Self::ReleasePair(..) | Self::Ahci(_) | Self::Storvsc(_) => false,
            }
        }
    }

    /// Спрашивает устройство о размере: провайдер мог увеличить диск на
    /// ходу. У SATA размер не меняется.
    pub async fn rescan(&mut self) -> Result<(), Error> {
        match self {
            Self::Virtio(dev) => dev.rescan().await,
            Self::Nvme(dev) => dev.rescan().await,
            Self::Storvsc(dev) => dev.rescan().await,
            Self::ReleasePair(..) | Self::Ahci(_) => Ok(()),
        }
    }

    /// Принимает ли диск сообщения о ненужных блоках. У SATA и storvsc не
    /// сделано.
    pub fn can_discard(&self) -> bool {
        match self {
            Self::Virtio(dev) => dev.can_discard(),
            Self::Nvme(dev) => dev.can_discard(),
            Self::ReleasePair(..) | Self::Ahci(_) | Self::Storvsc(_) => false,
        }
    }

    /// Сообщает диску, что блоки участков (начало, число) не нужны; возврат —
    /// когда команды завершены. После ошибки неизвестно, какие из них
    /// выполнены. Кадры команд живут до ответа, поэтому ожидание не бросать:
    /// вызывает только задача фиксаций.
    pub async fn discard(&mut self, ranges: &[(u64, u64)]) -> Result<(), Error> {
        let blocks = self.blocks();
        if ranges
            .iter()
            .any(|&(start, n)| n == 0 || start.checked_add(n).is_none_or(|end| end > blocks))
        {
            return Err(Error::Invalid("block beyond the disk"));
        }
        match self {
            Self::Virtio(dev) => dev.discard(ranges).await,
            Self::Nvme(dev) => dev.discard(ranges).await,
            Self::ReleasePair(..) | Self::Ahci(_) | Self::Storvsc(_) => {
                Err(Error::Invalid("no discard"))
            }
        }
    }

    pub fn idle(&self) -> bool {
        match self {
            Self::Virtio(dev) => dev.idle(),
            Self::Nvme(dev) => dev.idle(),
            Self::ReleasePair(primary, peer) => {
                primary.idle() && peer.lock().as_ref().is_none_or(crate::nvme::Disk::idle)
            }
            Self::Ahci(dev) => dev.idle(),
            Self::Storvsc(dev) => dev.idle(),
        }
    }

    pub fn sync_batch<B: BlockBuf>(&mut self, op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
        match self {
            Self::Virtio(dev) => dev.sync_batch(op, items),
            Self::Nvme(dev) => dev.sync_batch(op, items),
            Self::Ahci(dev) => crate::executor::block_on(run_ahci(dev, op, items)),
            Self::Storvsc(dev) => dev.sync_batch(op, items),
            Self::ReleasePair(primary, _)
                if op == Op::Read && primary.sync_batch(op, items).is_ok() =>
            {
                Ok(())
            }
            // Чтение с ошибкой — по блоку: каждый с того диска, где он цел.
            Self::ReleasePair(_, _) => {
                for (block, buf) in items {
                    match op {
                        Op::Read => self.read(*block, buf.bytes())?,
                        Op::Write => self.write(*block, buf.bytes())?,
                        Op::Flush => self.flush()?,
                        Op::Discard => return Err(Error::Invalid("discard is asynchronous")),
                    }
                }
                Ok(())
            }
        }
    }
}

impl Disk for Device {
    fn blocks(&self) -> u64 {
        match self {
            Self::Virtio(dev) => dev.blocks(),
            Self::Nvme(dev) => dev.blocks(),
            Self::ReleasePair(dev, _) => dev.blocks(),
            Self::Ahci(dev) => wsos_fat::BlockDevice::num_blocks(dev) / AHCI_SECTORS,
            Self::Storvsc(dev) => dev.blocks(),
        }
    }

    fn read(&mut self, block: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        match self {
            Self::Virtio(dev) => dev.read(block, buf),
            Self::Nvme(dev) => dev.sync(Op::Read, block, None, Some(buf)),
            Self::Storvsc(dev) => dev.read(block, buf),
            Self::Ahci(dev) => {
                let lba = ahci_lba(dev, block, 1)?;
                let read = wsos_fat::BlockDevice::read_blocks(dev, lba, buf);
                ahci_io(Op::Read, 1, crate::executor::block_on(read))
            }
            Self::ReleasePair(primary, peer) => primary
                .sync(Op::Read, block, None, Some(buf))
                .or_else(|error| {
                    let other = peer.lock().clone().ok_or(error)?;
                    other.sync(Op::Read, block, None, Some(buf))
                }),
        }
    }

    fn read_many(&mut self, items: &mut [(u64, Box<[u8; BLOCK]>)]) -> Result<(), Error> {
        self.sync_batch(Op::Read, items)
    }

    fn write(&mut self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        match self {
            Self::Virtio(dev) => dev.write(block, buf),
            Self::Nvme(dev) => dev.sync(Op::Write, block, Some(buf), None),
            Self::Storvsc(dev) => dev.write(block, buf),
            Self::Ahci(dev) => {
                let write = dev.write_blocks(ahci_lba(dev, block, 1)?, buf);
                ahci_io(Op::Write, 1, crate::executor::block_on(write))
            }
            Self::ReleasePair(primary, peer) => {
                primary.sync(Op::Write, block, Some(buf), None)?;
                release_peer(peer, |other| other.sync(Op::Write, block, Some(buf), None));
                Ok(())
            }
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Virtio(dev) => dev.flush(),
            Self::Nvme(dev) => dev.sync(Op::Flush, 0, None, None),
            Self::Storvsc(dev) => dev.flush(),
            Self::Ahci(dev) => ahci_io(Op::Flush, 0, crate::executor::block_on(dev.flush())),
            Self::ReleasePair(primary, peer) => {
                primary.sync(Op::Flush, 0, None, None)?;
                release_peer(peer, |other| other.sync(Op::Flush, 0, None, None));
                Ok(())
            }
        }
    }
}

fn release_peer(
    peer: &IrqMutex<Option<crate::nvme::Disk>>,
    run: impl FnOnce(crate::nvme::Disk) -> Result<(), Error>,
) {
    let other = peer.lock().clone();
    if let Some(other) = other
        && run(other).is_err()
    {
        *peer.lock() = None;
        log!(
            "release",
            "WARNING: releases mirror degraded after I/O error"
        );
    }
}

/// Что сделать с блоком.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read,
    Write,
    Flush,
    /// Блоки больше не нужны; данные — список участков ([`Device::discard`]).
    Discard,
}

/// Выполняет `op` над блоками `items`: в очереди сразу столько запросов,
/// сколько она вмещает; пока диск отвечает, задача спит (будит её [`poll`]).
/// Порядок выполнения не задан; возврат — когда завершились все, первая ошибка
/// останавливает постановку новых. Брошенная пачка дожидается своих запросов
/// в `Drop`.
pub async fn run_on<B: BlockBuf>(
    dev: &mut Device,
    op: Op,
    items: &mut [(u64, B)],
) -> Result<(), Error> {
    match dev {
        Device::Nvme(dev) => dev.run(op, items, SPIN_US).await,
        Device::ReleasePair(primary, peer) => {
            let result = primary.run(op, items, SPIN_US).await;
            if op == Op::Read && result.is_ok() {
                return result;
            }
            let other = peer.lock().clone();
            if op == Op::Read {
                return match other {
                    Some(other) => other.run(op, items, SPIN_US).await,
                    None => result,
                };
            }
            result?;
            if let Some(other) = other
                && other.run(op, items, SPIN_US).await.is_err()
            {
                *peer.lock() = None;
                log!(
                    "release",
                    "WARNING: releases mirror degraded after I/O error"
                );
            }
            Ok(())
        }
        Device::Virtio(dev) => dev.run_on(op, items, SPIN_US).await,
        Device::Ahci(dev) => run_ahci(dev, op, items).await,
        Device::Storvsc(dev) => dev.run(op, items, SPIN_US).await,
    }
}

/// Как [`run_on`], когда запросы к диску идут сразу из многих задач: на месте
/// ответа ждёт только единственная (`alone`), иначе ожидания складывались бы.
pub async fn run_shared<B: BlockBuf>(
    dev: &mut Device,
    op: Op,
    items: &mut [(u64, B)],
    alone: bool,
) -> Result<(), Error> {
    match dev {
        Device::Virtio(dev) if !alone => dev.run_on(op, items, 0).await,
        Device::Storvsc(dev) if !alone => dev.run(op, items, 0).await,
        Device::Nvme(dev) if !alone => dev.run(op, items, 0).await,
        _ => run_on(dev, op, items).await,
    }
}

/// Буфер блока в кадре памяти: устройство читает его без копии, кучу ядра
/// (32 МиБ) снимок страниц не занимает.
pub struct Frame(u64);

// Кадр принадлежит владельцу буфера.
unsafe impl Send for Frame {}

impl Frame {
    pub fn new() -> Option<Frame> {
        crate::memory::alloc_disk_frame().map(Frame)
    }

    /// Кадр сверх запаса ядра ([`crate::memory::alloc_frame_user`]).
    pub fn for_user() -> Option<Frame> {
        crate::memory::alloc_frame_user().map(Frame)
    }

    pub fn data(&self) -> &[u8; BLOCK] {
        // SAFETY: кадр наш и отображён; пока есть эта ссылка, менять его
        // некому: запись — только через `&mut self`.
        unsafe { &*(crate::memory::phys_to_virt(self.0) as *const [u8; BLOCK]) }
    }
}

impl BlockBuf for Frame {
    fn bytes(&mut self) -> &mut [u8; BLOCK] {
        // SAFETY: кадр наш, 4096 байт, отображён в прямом отображении памяти.
        unsafe { &mut *(crate::memory::phys_to_virt(self.0) as *mut [u8; BLOCK]) }
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        crate::memory::free_disk_frame(self.0);
    }
}

// --- Асинхронный путь ----------------------------------------------------------

/// Диск тома после монтирования: только для [`run`].
static ACTIVE: IrqMutex<Option<Device>> = IrqMutex::new("disk", None);

/// Диск тома переходит на асинхронный путь.
pub fn activate(dev: Device) {
    *ACTIVE.lock() = Some(dev);
}

/// Диск тома с новым размером ([`Device::rescan`]); вызывает задача фиксаций.
pub async fn rescan_active() -> Result<Device, Error> {
    let mut dev = ACTIVE.lock().clone().ok_or(Error::Io)?;
    dev.rescan().await?;
    activate(dev.clone());
    Ok(dev)
}

/// Вызывается исполнителем на каждой итерации: будит задачи, чей ответ пришёл.
pub fn poll() {
    storvsc::poll();
    virtio::poll();
}

/// Задача ждёт диска, который не даёт прерывания: ответ заметит только
/// [`poll`], и CPU 0 нужен тик 1 мс.
pub fn waiting() -> bool {
    virtio::waiting() || storvsc::waiting()
}

/// Диск ответил ждущей задаче: исполнителю пора на новый круг.
pub fn answered() -> bool {
    virtio::answered()
}

/// CPU 0 можно остановить: ответ диска его разбудит ([`virtio::may_halt`]).
pub fn may_halt() -> bool {
    virtio::may_halt()
}

/// Выполняет `op` над блоками `items` диска тома (для `Flush` — один пустой
/// элемент), как [`run_on`].
pub async fn run<B: BlockBuf>(op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
    let dev = ACTIVE.lock().clone();
    run_on(&mut dev.ok_or(Error::Io)?, op, items).await
}

/// Сброс кэша диска (асинхронно).
pub async fn flush() -> Result<(), Error> {
    let mut none: [(u64, NoBuf); 1] = [(0, NoBuf)];
    run(Op::Flush, &mut none).await
}

/// Сброс кэша устройства `dev` (асинхронно).
pub async fn flush_on(dev: &mut Device) -> Result<(), Error> {
    let mut none: [(u64, NoBuf); 1] = [(0, NoBuf)];
    run_on(dev, Op::Flush, &mut none).await
}

/// Пустой буфер для `Flush`.
struct NoBuf;

impl BlockBuf for NoBuf {
    fn bytes(&mut self) -> &mut [u8; BLOCK] {
        unreachable!("flush has no data")
    }
}

/// Найденные, но ещё не занятые диски: поиск один раз (повторный сбросил
/// бы устройства, которые уже кто-то держит); выпуски (`release.rs`) берут
/// свой, остальное — тому (`volume.rs`).
static SPARE: IrqMutex<Option<Vec<Found>>> = IrqMutex::new("spare disks", None);

/// Незанятые диски (при первом вызове — поиск на шине). Неиспользованные —
/// вернуть [`give_back`].
pub fn disks() -> Vec<Found> {
    let cached = SPARE.lock().take();
    cached.unwrap_or_else(|| {
        let mut found = virtio::probe();
        found.extend(crate::ahci::disks().into_iter().map(|(name, disk)| Found {
            name,
            disk: Device::Ahci(disk),
        }));
        found.extend(storvsc::disks());
        found
    })
}

/// Диски, из которых хранилище `what` (`/files`, `/db`) выбирает своё, и можно
/// ли разметить пустой. Назначенный NVMe (`storage/nvme-*`) — единственный
/// кандидат, и [`give_back`] после него не зовут: общий список не тронут.
/// `None` — назначение с ошибкой: другой диск вместо него не берут.
pub fn candidates(
    subsystem: &'static str,
    what: &str,
    nvme: crate::nvme::Selection,
) -> Option<(Vec<Found>, bool)> {
    match nvme {
        None => Some((disks(), true)),
        Some(Ok((disk, format))) => Some((
            alloc::vec![Found {
                name: alloc::format!("NVMe {what}"),
                disk: Device::Nvme(disk),
            }],
            format,
        )),
        Some(Err(e)) => {
            log!(subsystem, "ERROR: NVMe {what}: {e}: {what} answers EIO");
            None
        }
    }
}

pub fn give_back(disks: Vec<Found>) {
    *SPARE.lock() = Some(disks);
}
