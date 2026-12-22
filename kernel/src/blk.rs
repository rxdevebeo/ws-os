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
//!   каждой итерации (тик таймера 1 мс, прерывания сети) проверяет очередь
//!   ([`poll`]) и будит её. [`run_on`] — то же для другого диска (запись
//!   выпуска в слот): ответа ждёт, просыпаясь на тик. Пока диск пишет, ядро обслуживает сеть и
//!   программы. Прерывания устройства выключены: ответ виден не позже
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
use core::future::poll_fn;
use core::task::{Poll, Waker};
use wsos_store::{BLOCK, BlockBuf, Disk, Error};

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

fn ahci_io(result: Result<(), crate::ahci::AhciError>) -> Result<(), Error> {
    result.map_err(|err| {
        log!("blk", "ERROR: SATA: {err}");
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
        return ahci_io(dev.flush().await);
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
        ahci_io(match op {
            Op::Read => dev.read_scatter(lba, &mut bufs).await,
            _ => {
                let bufs: Vec<&[u8]> = bufs.iter().map(|b| &b[..]).collect();
                dev.write_gather(lba, &bufs).await
            }
        })?;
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
            Self::Ahci(dev) => ahci_io(dev.write_polled(ahci_lba(dev, block, 1)?, buf)),
            _ => self.write(block, buf),
        }
    }

    /// Сброс кэша из обработчика NMI: см. [`Self::write_nmi`].
    pub fn flush_nmi(&mut self) -> Result<(), Error> {
        match self {
            Self::Ahci(dev) => ahci_io(dev.flush_polled()),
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
            Self::Nvme(dev) => {
                for (block, buf) in items {
                    match op {
                        Op::Read => dev.sync(op, *block, None, Some(buf.bytes()))?,
                        Op::Write => dev.sync(op, *block, Some(buf.bytes()), None)?,
                        Op::Flush => dev.sync(op, 0, None, None)?,
                        Op::Discard => return Err(Error::Invalid("discard is asynchronous")),
                    }
                }
                Ok(())
            }
            Self::Ahci(dev) => crate::executor::block_on(run_ahci(dev, op, items)),
            Self::Storvsc(dev) => dev.sync_batch(op, items),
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

    fn virtio(&self) -> Option<&VirtioDevice> {
        match self {
            Self::Virtio(dev) => Some(dev),
            Self::Nvme(_) | Self::ReleasePair(_, _) | Self::Ahci(_) | Self::Storvsc(_) => None,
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
            Self::Ahci(dev) => ahci_io(crate::executor::block_on(
                wsos_fat::BlockDevice::read_blocks(dev, ahci_lba(dev, block, 1)?, buf),
            )),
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
            Self::Ahci(dev) => ahci_io(crate::executor::block_on(
                dev.write_blocks(ahci_lba(dev, block, 1)?, buf),
            )),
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
            Self::Ahci(dev) => ahci_io(crate::executor::block_on(dev.flush())),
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
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Read,
    Write,
    Flush,
    /// Блоки больше не нужны; данные — список участков ([`Device::discard`]).
    Discard,
}

/// Как [`run`], для диска не тома (запись выпуска в слот): в очереди сразу
/// столько запросов, сколько она вмещает; пока диск отвечает, задача спит
/// (будит её не [`poll`], а таймер: проверка — раз в тик). Брошенная
/// пачка дожидается своих запросов в `Drop`.
pub async fn run_on<B: BlockBuf>(
    dev: &mut Device,
    op: Op,
    items: &mut [(u64, B)],
) -> Result<(), Error> {
    match dev {
        Device::Nvme(dev) => dev.run(op, items).await,
        Device::ReleasePair(primary, peer) => {
            let result = primary.run(op, items).await;
            if op == Op::Read && result.is_ok() {
                return result;
            }
            let other = peer.lock().clone();
            if op == Op::Read {
                return match other {
                    Some(other) => other.run(op, items).await,
                    None => result,
                };
            }
            result?;
            if let Some(other) = other
                && other.run(op, items).await.is_err()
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
/// Задача, ждущая устройства: её запросы и ждёт ли она места в очереди.
static WAITER: IrqMutex<Option<(Waker, Vec<u64>, bool)>> = IrqMutex::new("disk waiter", None);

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

/// Вызывается исполнителем на каждой итерации: пришёл ответ на запрос
/// ждущей задачи — будит. Забирает и чужие ответы общей очереди (их владелец
/// найдёт их в `done`) и следит за сроком ответа.
pub fn poll() {
    storvsc::poll();
    let woken = {
        let mut waiter = WAITER.lock();
        let ready = waiter.as_ref().is_some_and(|(_, ids, room)| {
            ACTIVE
                .lock()
                .as_ref()
                .and_then(Device::virtio)
                .is_some_and(|d| d.ready_for(ids) || (*room && d.has_room()))
        });
        if ready { waiter.take() } else { None }
    };
    if let Some((w, _, _)) = woken {
        w.wake();
    }
}

/// Запросы пачки в очереди; `Drop` дожидается их опросом (буферы живы).
struct Batch {
    inflight: Vec<u64>,
    error: Option<Error>,
}

impl Drop for Batch {
    fn drop(&mut self) {
        // Замок — на один шаг: он выключает прерывания, а молчащего диска
        // ждать до 30 с.
        while !self.inflight.is_empty() {
            let mut dev = ACTIVE.lock();
            let Some(Device::Virtio(dev)) = dev.as_mut() else {
                return;
            };
            dev.reap(&mut self.inflight, &mut self.error);
            core::hint::spin_loop();
        }
    }
}

/// Выполняет `op` над блоками `items` (для `Flush` — один пустой элемент)
/// асинхронно: в очереди сразу столько, сколько она вмещает. Порядок
/// выполнения не задан; возврат — когда завершились все. Первая ошибка
/// останавливает постановку новых.
pub async fn run<B: BlockBuf>(op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
    let direct = match ACTIVE.lock().as_ref() {
        Some(dev @ (Device::Nvme(_) | Device::Ahci(_) | Device::Storvsc(_))) => Some(dev.clone()),
        _ => None,
    };
    if let Some(mut dev) = direct {
        return run_on(&mut dev, op, items).await;
    }
    let mut batch = Batch {
        inflight: Vec::new(),
        error: None,
    };
    let mut next = 0;
    loop {
        {
            let mut guard = ACTIVE.lock();
            let Some(Device::Virtio(dev)) = guard.as_mut() else {
                return Err(Error::Io);
            };
            if dev.skips(op) {
                return Ok(());
            }
            // SAFETY: буферы `items` живут дольше пачки: её `Drop` ждёт ответов.
            unsafe { dev.fill(op, items, &mut next, &mut batch.inflight, &mut batch.error) };
            if batch.inflight.is_empty() && (next == items.len() || batch.error.is_some()) {
                return batch.error.take().map_or(Ok(()), Err);
            }
        }
        // Быстрый диск (локальный SSD, QEMU) отвечает за десятки микросекунд:
        // столько подождать на месте дешевле, чем тик таймера.
        let until = crate::time::uptime_us() + SPIN_US;
        // Готово: ответ на свой запрос или — если ещё есть что ставить —
        // место в очереди. Без второго пачка, у которой в полёте ничего нет,
        // а очередь занята чужими запросами (запись выпуска на том же
        // контроллере SCSI), ждала бы своих ответов вечно.
        let room = batch.error.is_none() && next < items.len();
        let ready = || {
            ACTIVE
                .lock()
                .as_ref()
                .and_then(Device::virtio)
                .is_some_and(|d| d.ready_for(&batch.inflight) || (room && d.has_room()))
        };
        while crate::time::uptime_us() < until && !ready() {
            core::hint::spin_loop();
        }
        // Ответ уже есть — уступить исполнителю один круг (как в [`run_on`]):
        // иначе фиксация большого тома шла бы без единой уступки.
        if ready() {
            crate::user::yield_now().await;
            continue;
        }
        // Ждём ответа: исполнитель будит через `poll`.
        poll_fn(|cx| {
            if ready() {
                return Poll::Ready(());
            }
            *WAITER.lock() = Some((cx.waker().clone(), batch.inflight.clone(), room));
            // Ответ мог прийти между проверкой и регистрацией.
            if ready() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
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

pub fn give_back(disks: Vec<Found>) {
    *SPARE.lock() = Some(disks);
}
