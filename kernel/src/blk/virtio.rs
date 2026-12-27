//! Драйвер virtio-blk и virtio-scsi (фича `drv-virtio-disk`): очередь
//! virtio, кодирование запросов, поиск дисков на шине. Общий слой дисков —
//! в `blk.rs`; без фичи вместо этого модуля — `off/virtio_disk.rs`.

use super::lengths::{Lengths, Moved};
use crate::virtio::KernelHal;
use crate::virtio::pci::VirtioPci;
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use core::task::{Poll, Waker};
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::pci::bus::{Command, DeviceFunction, PciRoot};
use virtio_drivers::transport::{DeviceStatus, DeviceType, Transport};
use wsos_store::{BLOCK, BlockBuf, Disk, Error};

use super::{BUSY_RETRIES, Device, Found, Frame, ON_THE_SPOT_US, Op, PATIENCE_US, SLOW_US, SPIN_US, busy_pause};
use crate::sync::IrqMutex;

pub mod scsi;

/// Пауза перед повторной инициализацией сброшенного устройства и между
/// попытками, мкс (FAILURES Х2): облачное хранилище, подвисшее на десятки
/// секунд, обычно возвращается.
const REVIVE_US: u64 = 5_000_000;

/// Срок ответа на запись отчёта о сбое после [`VirtioDevice::seize`], мкс.
const SEIZED_US: u64 = 5_000_000;

/// Размер очереди: большой, если столько принимает устройство, иначе малый.
/// Со списками дескрипторов вне кольца (indirect) — столько запросов сразу;
/// без них запрос занимает дескриптор на каждый свой буфер. Соседних блоков в
/// одном запросе — не больше кольца без двух ([`Ring::max_segments`]), поэтому
/// большое кольцо — это и запросы до 504 КиБ вместо 120.
const LARGE_QUEUE: usize = 128;
const SMALL_QUEUE: usize = 32;

/// Кольцо устройства одного из двух размеров.
enum Ring {
    Large(Box<VirtQueue<KernelHal, LARGE_QUEUE>>),
    Small(Box<VirtQueue<KernelHal, SMALL_QUEUE>>),
}

/// Один и тот же вызов для кольца любого размера.
macro_rules! ring {
    ($ring:expr, $q:ident => $call:expr) => {
        match $ring {
            Ring::Large($q) => $call,
            Ring::Small($q) => $call,
        }
    };
}

impl Ring {
    fn new(
        transport: &mut VirtioPci,
        index: u16,
        indirect: bool,
    ) -> Result<Self, virtio_drivers::Error> {
        Ok(if transport.max_queue_size(index) >= LARGE_QUEUE as u32 {
            Ring::Large(Box::new(VirtQueue::new(transport, index, indirect, false)?))
        } else {
            Ring::Small(Box::new(VirtQueue::new(transport, index, indirect, false)?))
        })
    }

    /// Соседних блоков в одном запросе, не больше: список дескрипторов не
    /// длиннее кольца, и два из них — заголовок и ответ. Облачный диск
    /// ограничивает число операций в секунду: по блоку на запрос 400 МиБ
    /// писались 40 с.
    fn max_segments(&self) -> usize {
        match self {
            Ring::Large(_) => LARGE_QUEUE - 2,
            Ring::Small(_) => SMALL_QUEUE - 2,
        }
    }

    fn available_desc(&self) -> usize {
        ring!(self, q => q.available_desc())
    }

    fn set_dev_notify(&mut self, on: bool) {
        ring!(self, q => q.set_dev_notify(on))
    }

    fn should_notify(&mut self) -> bool {
        ring!(self, q => q.should_notify())
    }

    fn peek_used(&self) -> Option<u16> {
        ring!(self, q => q.peek_used())
    }

    /// # Safety
    /// Как у [`VirtQueue::reinit`]: устройство сброшено.
    unsafe fn reinit(&mut self, transport: &mut VirtioPci) -> Result<(), virtio_drivers::Error> {
        // SAFETY: обязательство вызывающего.
        ring!(self, q => unsafe { q.reinit(transport) })
    }

    fn leak_indirect_lists(&mut self) {
        ring!(self, q => q.leak_indirect_lists())
    }

    /// # Safety
    /// Как у [`VirtQueue::add`]: буферы живут до ответа.
    unsafe fn add<'a>(
        &mut self,
        inputs: &'a [&'a [u8]],
        outputs: &'a mut [&'a mut [u8]],
    ) -> Result<u16, virtio_drivers::Error> {
        // SAFETY: обязательство вызывающего.
        ring!(self, q => unsafe { q.add(inputs, outputs) })
    }

    /// # Safety
    /// Как у [`VirtQueue::pop_used`]: те же буферы, что при [`Self::add`].
    unsafe fn pop_used<'a>(
        &mut self,
        token: u16,
        inputs: &'a [&'a [u8]],
        outputs: &'a mut [&'a mut [u8]],
    ) -> Result<u32, virtio_drivers::Error> {
        // SAFETY: обязательство вызывающего.
        ring!(self, q => unsafe { q.pop_used(token, inputs, outputs) })
    }
}

/// Прерывание MSI-X очереди диска: будит CPU 0 из `hlt`, если кто-то ждёт
/// ответа ([`may_halt`]). Ответы забирает опрос, поэтому всё остальное время
/// очередь просит не прерывать.
struct Irq {
    /// Отображённая `virtio_pci_common_cfg`.
    common_cfg: u64,
}

impl Irq {
    const QUEUE_SELECT: u64 = 0x16;
    const QUEUE_MSIX_VECTOR: u64 = 0x1A;

    /// `None` — старый интерфейс, нет таблицы MSI-X или номер CPU 0 не
    /// помещается в адрес: из сна будит тик таймера.
    fn new(transport: &VirtioPci, df: DeviceFunction) -> Option<Self> {
        /// `WSOS_DISK_IRQ=0` при сборке — без прерываний (замеры).
        const ENABLED: bool = match option_env!("WSOS_DISK_IRQ") {
            Some(s) => crate::smp::parse_u64(s) != 0,
            None => true,
        };
        if !ENABLED || !matches!(transport, VirtioPci::Modern(_)) {
            return None;
        }
        let mut root = PciRoot::new(crate::pci::PortCam);
        let phys = crate::virtio::pci::common_cfg_address(&mut root, df)?;
        let address = crate::apic::msi_address_for(crate::apic::id())?;
        let bar0 = root
            .bar_info(df, 0)
            .ok()
            .flatten()
            .and_then(|bar| bar.memory_address_size())
            .unwrap_or((0, 0));
        let vector = crate::apic::DISK_VECTOR;
        crate::pci_msix::Msix::configure(&mut root, df, bar0, 0, &[(0, address)], vector)?;
        Some(Self {
            common_cfg: crate::memory::map_mmio(phys, crate::virtio::pci::COMMON_CFG_SIZE),
        })
    }

    /// Запись 0 таблицы — очереди `index`. До её включения и заново после
    /// сброса; `false` — устройство вектор не приняло.
    fn attach(&self, index: u16) -> bool {
        let vector = (self.common_cfg + Self::QUEUE_MSIX_VECTOR) as *mut u16;
        // SAFETY: `common_cfg` — отображение `virtio_pci_common_cfg`.
        unsafe {
            ((self.common_cfg + Self::QUEUE_SELECT) as *mut u16).write_volatile(index);
            vector.write_volatile(0);
            vector.read_volatile() == 0
        }
    }
}

/// Очередь устройства (у контроллера SCSI — общая для его LUN).
pub struct Queue {
    transport: VirtioPci,
    /// Функция PCI: у не принявшего сброс устройства отбирается DMA.
    df: DeviceFunction,
    queue: Ring,
    irq: Option<Irq>,
    /// Очередь просит прерывание об ответе ([`Queue::arm`]).
    armed: bool,
    index: u16,
    /// Списки дескрипторов — вне кольца.
    indirect: bool,
    /// Запросы в полёте (их буферы нужны, чтобы забрать ответ).
    pending: Vec<Inflight>,
    /// Отложенные диском: время, мкс от старта, и запрос, который тогда
    /// отправить снова.
    later: Vec<(u64, Inflight)>,
    /// Готовые ответы, ещё не забранные владельцем.
    done: Vec<Done>,
    /// Номер следующего запроса.
    next_id: u64,
    /// Устройство не ответило в срок и сброшено: новые запросы — ошибка,
    /// пока повторная инициализация ([`Queue::revive`]) не удалась.
    dead: bool,
    /// Диск молчит дольше [`SLOW_US`], предупреждение уже было.
    slow: bool,
    lengths: Lengths,
    /// Проверка: следующий ответ — будто данных не передано.
    #[cfg(feature = "disk-cancel-test")]
    shorten_next: bool,
    /// Когда пробовать оживить устройство, мкс от старта.
    revive_at: u64,
    /// Флаги, запрошенные при инициализации (для повторной).
    features: u64,
}

/// Ответ устройства на запрос `id`.
struct Done {
    id: u64,
    op: Op,
    /// Успех транспорта.
    ok: bool,
    resp: Vec<u8>,
    /// Блоков данных в запросе.
    blocks: usize,
    /// См. [`Inflight::frame`].
    frame: Option<Frame>,
}

bitflags::bitflags! {
    /// Флаги устройства как есть (повторная инициализация любого типа).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct RawFeatures: u64 {
        const _ = !0;
    }
}

impl Queue {
    /// `features` — флаги, которые запросил `begin_init` (для повторной
    /// инициализации после сброса), `indirect` — устройство согласилось на
    /// списки дескрипторов вне кольца.
    pub fn new(
        mut transport: VirtioPci,
        df: DeviceFunction,
        index: u16,
        features: u64,
        indirect: bool,
    ) -> Result<Self, virtio_drivers::Error> {
        let irq = Irq::new(&transport, df).filter(|irq| irq.attach(index));
        let mut queue = Ring::new(&mut transport, index, indirect)?;
        // Ответы забираются опросом; прерывание — только на время сна.
        queue.set_dev_notify(false);
        Ok(Queue {
            transport,
            df,
            queue,
            irq,
            armed: false,
            index,
            indirect,
            pending: Vec::new(),
            later: Vec::new(),
            done: Vec::new(),
            next_id: 0,
            dead: false,
            slow: false,
            lengths: Lengths::default(),
            #[cfg(feature = "disk-cancel-test")]
            shorten_next: false,
            revive_at: 0,
            features,
        })
    }

    /// Пустая очередь в той же памяти.
    ///
    /// # Safety
    /// Как у [`VirtQueue::reinit`]: устройство сброшено.
    unsafe fn reinit(&mut self) -> Result<(), virtio_drivers::Error> {
        let index = self.index;
        self.irq = self.irq.take().filter(|irq| irq.attach(index));
        // SAFETY: обязательство вызывающего.
        unsafe { self.queue.reinit(&mut self.transport) }?;
        self.armed = false;
        self.queue.set_dev_notify(false);
        Ok(())
    }

    /// Просит прерывание о следующем ответе; `false` — ответ уже пришёл.
    fn arm(&mut self) -> bool {
        if self.irq.is_some() && !self.armed && !self.dead {
            self.armed = true;
            self.queue.set_dev_notify(true);
            // Просьба видна устройству раньше, чем проверка кольца здесь.
            fence(Ordering::SeqCst);
        }
        self.queue.peek_used().is_none()
    }

    /// Сброс; `true` — устройство его подтвердило (статус стал нулём) и по
    /// спецификации больше не обращается к памяти.
    fn reset(&mut self, wait_us: u64) -> bool {
        self.transport.set_status(DeviceStatus::empty());
        let until = crate::time::uptime_us() + wait_us;
        while !self.transport.get_status().is_empty() {
            if crate::time::uptime_us() >= until {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }

    /// Разрешает или запрещает устройству обращаться к памяти (бит Bus
    /// Master в PCI).
    fn bus_master(&mut self, on: bool) {
        let mut root = PciRoot::new(crate::pci::PortCam);
        let (_, mut command) = root.get_status_command(self.df);
        command.set(Command::BUS_MASTER, on);
        root.set_command(self.df, command);
        // Чтение — барьер: записи устройства, начатые раньше, дошли.
        let _ = root.get_status_command(self.df);
    }

    /// Повторная инициализация сброшенного устройства (Х2): заново флаги,
    /// очередь — пустая, в той же памяти (новых непрерывных страниц после
    /// долгой работы может не найтись) — и DRIVER_OK. Не раньше [`REVIVE_US`] после сброса или прошлой попытки.
    fn revive(&mut self) -> bool {
        let now = crate::time::uptime_us();
        if !self.dead || now < self.revive_at {
            return !self.dead;
        }
        self.revive_at = now + REVIVE_US;
        if !self.reset(10_000) {
            // Старое кольцо может быть ещё у устройства: не освобождать его и
            // не возвращать устройству DMA.
            log!(
                "blk",
                "disk queue {}: the device still does not accept a reset; next try in {} s",
                self.index,
                REVIVE_US / 1_000_000
            );
            return false;
        }
        self.bus_master(true);
        let accepted = self
            .transport
            .begin_init(RawFeatures::from_bits_retain(self.features));
        // SAFETY: сброс подтверждён выше: ни колец, ни буферов прежних
        // запросов устройство больше не трогает; `pending` пуст (`fail`).
        match accepted.and_then(|_| unsafe { self.reinit() }) {
            Ok(()) => {}
            Err(e) => {
                log!(
                    "blk",
                    "disk queue {}: reinitialization failed: {e:?}; next try in {} s",
                    self.index,
                    REVIVE_US / 1_000_000
                );
                self.transport.set_status(DeviceStatus::FAILED);
                return false;
            }
        }
        self.transport.finish_init();
        self.dead = false;
        crate::metrics::BLK_REVIVED.inc();
        log!(
            "blk",
            "disk queue {}: device reinitialized, its disks are back",
            self.index
        );
        true
    }

    /// Ставит запрос в очередь; возврат — номер запроса. Устройство узнаёт о
    /// нём от [`Queue::kick`]. SAFETY: буферы `data` живут до ответа (его
    /// забирает [`Queue::take`]).
    unsafe fn submit(
        &mut self,
        scsi: bool,
        op: Op,
        mut head: Vec<u8>,
        resp: Vec<u8>,
        data: Vec<(*mut u8, usize)>,
        frame: Option<Frame>,
    ) -> Result<u64, Error> {
        if self.dead && !self.revive() {
            return Err(Error::Io);
        }
        let id = self.next_id;
        self.next_id += 1;
        if scsi {
            scsi::set_tag(&mut head, id);
        }
        let since = crate::time::uptime_us();
        let mut inf = Inflight {
            token: 0,
            id,
            op,
            head,
            resp,
            data,
            since,
            retries: 0,
            busy: 0,
            frame,
        };
        // SAFETY: буферы живут до ответа — обязательство вызывающего.
        unsafe { self.enqueue(scsi, &mut inf) }?;
        self.pending.push(inf);
        Ok(id)
    }

    /// Звонит устройству о поставленных запросах: один раз на пачку. Каждый
    /// звонок — выход в гипервизор.
    fn kick(&mut self, op: Op) {
        if self.queue.should_notify() {
            let index = self.index;
            self.transport.notify(index);
        }
        if op == Op::Write {
            crate::crash::busy_disk_test();
        }
    }

    /// SAFETY: буферы запроса живут до ответа.
    unsafe fn enqueue(&mut self, scsi: bool, inf: &mut Inflight) -> Result<(), Error> {
        let queue = &mut self.queue;
        inf.token =
            unsafe { inf.with_slices(scsi, |i, o| queue.add(i, o)) }.map_err(|_| Error::Io)?;
        Ok(())
    }

    /// Забирает из кольца все готовые ответы (чьи бы они ни были); запрос
    /// старше [`PATIENCE_US`] — сброс устройства.
    fn collect(&mut self, scsi: bool) {
        if self.armed {
            self.armed = false;
            self.queue.set_dev_notify(false);
        }
        if self.dead {
            return;
        }
        self.resend(scsi);
        while let Some(token) = self.queue.peek_used() {
            let Some(i) = self.pending.iter().position(|f| f.token == token) else {
                // Ответ на запрос, которого мы не ставили: кольцу больше нельзя
                // верить, а без сброса оно стояло бы на этом ответе.
                self.fail("completed a request it was not given");
                return;
            };
            let mut inf = self.pending.swap_remove(i);
            let queue = &mut self.queue;
            // SAFETY: те же буферы, что при `add`.
            let r = unsafe { inf.with_slices(scsi, |i, o| queue.pop_used(token, i, o)) };
            #[cfg(feature = "disk-cancel-test")]
            let r = r.map(|len| if core::mem::take(&mut self.shorten_next) { 1 } else { len });
            let whole = r.is_ok_and(|len| inf.whole(scsi, len, &mut self.lengths));
            // Устройство не выполнило команду, а сообщило о событии (диск
            // увеличен в панели провайдера): та же команда ещё раз. Иначе
            // `fsync` программы вернул бы ошибку на исправном диске.
            if scsi
                && r.is_ok()
                && inf.retries < UNIT_ATTENTION_RETRIES
                && scsi::unit_attention(&inf.resp)
            {
                inf.retries += 1;
                scsi::clear(&mut inf.resp);
                // SAFETY: владелец буферов ждёт ответа: он ещё не в `done`.
                if unsafe { self.enqueue(scsi, &mut inf) }.is_ok() {
                    self.pending.push(inf);
                    self.kick(Op::Read);
                } else {
                    self.done.push(inf.done(false));
                }
                continue;
            }
            if scsi && r.is_ok() && inf.busy < BUSY_RETRIES && scsi::busy(&inf.resp) {
                let at = crate::time::uptime_us() + busy_pause(inf.busy);
                inf.busy += 1;
                scsi::clear(&mut inf.resp);
                self.later.push((at, inf));
                continue;
            }
            self.done.push(inf.done(whole));
        }
        let waited = self.oldest_us();
        if waited > SLOW_US && !self.slow {
            self.slow = true;
            super::report_slow(format_args!("disk queue {}", self.index), waited);
        } else if waited <= SLOW_US {
            self.slow = false;
        }
        self.expire(waited, PATIENCE_US);
    }

    /// Отправляет снова отложенное, чьё время пришло.
    fn resend(&mut self, scsi: bool) {
        let now = crate::time::uptime_us();
        while let Some(i) = self.later.iter().position(|(at, _)| now >= *at) {
            let (_, mut inf) = self.later.swap_remove(i);
            inf.since = now;
            // SAFETY: владелец буферов ждёт ответа: он ещё не в `done`.
            if unsafe { self.enqueue(scsi, &mut inf) }.is_ok() {
                self.pending.push(inf);
                self.kick(Op::Read);
            } else {
                // Кольцо полно: место освободят ответы на чужие запросы.
                self.later.push((now + 1000, inf));
            }
        }
    }

    /// Сколько ждёт самый старый запрос в полёте.
    fn oldest_us(&self) -> u64 {
        let since = self.pending.iter().map(|f| f.since).min();
        since.map_or(0, |since| crate::time::uptime_us().saturating_sub(since))
    }

    /// Сбрасывает устройство, чьего ответа ждали дольше `limit_us`: после
    /// сброса оно не трогает буферы, и их можно освободить.
    fn expire(&mut self, waited_us: u64, limit_us: u64) {
        if !self.dead && waited_us > limit_us {
            self.fail(&alloc::format!("no response in {} s", limit_us / 1_000_000));
        }
    }

    /// Устройство не ответило в срок или ответило не на то: сброс (по спецификации virtio после
    /// записи 0 в статус устройство не обращается к памяти), все запросы в
    /// полёте — ошибка, новые не принимаются. Буферы после этого свободны:
    /// у устройства, которое сброс не подтвердило, отбирается DMA.
    fn fail(&mut self, why: &str) {
        log!(
            "blk",
            "ERROR: disk queue {}: {why}, device reset; its disks are off, reinitialization in {} s",
            self.index,
            REVIVE_US / 1_000_000
        );
        crate::metrics::BLK_RESETS.inc();
        self.revive_at = crate::time::uptime_us() + REVIVE_US;
        if !self.reset(1_000_000) {
            self.bus_master(false);
            log!(
                "blk",
                "ERROR: disk queue {}: the device did not accept the reset, its DMA is disabled",
                self.index
            );
        }
        self.dead = true;
        let later = self.later.drain(..).map(|(_, inf)| inf);
        for mut inf in self.pending.drain(..).chain(later) {
            self.done.push(inf.done(false));
        }
    }

    /// Готовый ответ на запрос `id`, если он пришёл.
    fn take(&mut self, scsi: bool, id: u64) -> Option<Done> {
        self.collect(scsi);
        let i = self.done.iter().position(|d| d.id == id)?;
        Some(self.done.swap_remove(i))
    }

    /// Пришёл ли ответ хотя бы на один из запросов `ids`. Чужие ответы
    /// готовностью не считаются: их забирает владелец, а ждущий должен
    /// уступить ему процессор.
    fn ready_for(&mut self, scsi: bool, ids: &[u64]) -> bool {
        self.collect(scsi);
        self.done.iter().any(|d| ids.contains(&d.id))
    }

    /// Устройство после сбоя ядра, прервавшего работу с очередью: сброс и
    /// пустая очередь в той же памяти. Списки запросов могли быть прерваны
    /// посреди изменения: их память не освобождается. `false` — устройство
    /// сброса не приняло.
    fn seize(&mut self) -> bool {
        // SAFETY: прежние значения не читаются и не освобождаются.
        unsafe {
            core::ptr::write(&mut self.pending, Vec::new());
            core::ptr::write(&mut self.later, Vec::new());
            core::ptr::write(&mut self.done, Vec::new());
        }
        self.queue.leak_indirect_lists();
        if !self.reset(1_000_000) {
            return false;
        }
        self.bus_master(true);
        if self
            .transport
            .begin_init(RawFeatures::from_bits_retain(self.features))
            .is_err()
        {
            return false;
        }
        // SAFETY: сброс подтверждён, колец устройство больше не трогает.
        if unsafe { self.reinit() }.is_err() {
            return false;
        }
        self.transport.finish_init();
        self.dead = false;
        true
    }

    pub fn finish_init(&mut self) {
        self.transport.finish_init();
    }
}

/// Протокол запросов.
#[derive(Clone, Copy)]
enum Proto {
    Blk {
        flush: bool,
    },
    Scsi {
        lun: [u8; 8],
        sector: u32,
        cdb_size: usize,
        sense_size: usize,
    },
}

/// Диск: очередь, протокол, размер. Клон — второй дескриптор того же
/// диска поверх общей очереди (запросы ждут по своим номерам): так
/// `release set` пишет слот пачками вне блокировки состояния выпусков.
#[derive(Clone)]
pub struct VirtioDevice {
    queue: Rc<RefCell<Queue>>,
    proto: Proto,
    blocks: u64,
    limits: Limits,
}

/// Что устройство принимает в одном запросе.
#[derive(Clone, Copy)]
struct Limits {
    /// Буферов данных, не больше.
    segments: usize,
    /// `None` — сообщать о ненужных блоках нельзя.
    discard: Option<DiscardLimits>,
}

/// Пределы одной команды DISCARD (virtio-blk) или UNMAP (SCSI).
#[derive(Clone, Copy)]
struct DiscardLimits {
    blocks: u64,
    ranges: usize,
}

/// Участков в одной команде, не больше: список помещается в кадр.
const DISCARD_RANGES: u32 = 128;

impl DiscardLimits {
    /// `None` — устройство называет пределы, с которыми команда невозможна.
    fn new(blocks: u64, ranges: u32) -> Option<Self> {
        (blocks != 0 && ranges != 0).then_some(Self {
            blocks: blocks.min(1 << 18),
            ranges: ranges.min(DISCARD_RANGES) as usize,
        })
    }
}

// SAFETY: `Rc<RefCell<_>>` без блокировки держится на том, что диск трогает
// только CPU 0: загрузка, задачи исполнителя и запись отчёта о сбое
// (`crash.rs`). `IrqMutex` вокруг диска тома этого не заменяет: клоны
// ([`VirtioDevice::run_on`]) работают с той же очередью вне его.
unsafe impl Send for VirtioDevice {}

/// Запрос в очереди: заголовок (устройство читает), ответ (пишет),
/// буферы данных (для чтения — пишет, для записи — читает).
struct Inflight {
    token: u16,
    /// Номер запроса (см. [`Queue::submit`]).
    id: u64,
    op: Op,
    head: Vec<u8>,
    resp: Vec<u8>,
    data: Vec<(*mut u8, usize)>,
    /// Когда поставлен, мкс от загрузки.
    since: u64,
    /// Сколько раз повторён после UNIT ATTENTION (SCSI).
    retries: u8,
    /// Сколько раз отложен занятым диском (SCSI).
    busy: u32,
    /// Кадр с данными, если запрос им владеет: ожидание ответа можно бросить,
    /// кадр освободится после него ([`VirtioDevice::raw`]).
    frame: Option<Frame>,
}

/// Повторов команды SCSI после UNIT ATTENTION, не больше: событий о диске
/// может накопиться несколько, каждое — на свою команду.
const UNIT_ATTENTION_RETRIES: u8 = 4;

/// Отказов диска SCSI в логе, не больше: дальше их считает `vol_errors`.
const REFUSALS_LOGGED: u32 = 8;

impl Inflight {
    /// Передало ли чтение virtio-blk всё, что просили (данные и байт
    /// состояния): в буфере короткого остались прежние байты. Отказ — только
    /// устройству, которое считать умеет ([`Lengths`]); о другом —
    /// предупреждение и счётчик, порчу данных тома ловят его контрольные
    /// суммы. У SCSI — остаток в ответе ([`scsi::residual`]).
    fn whole(&self, scsi: bool, len: u32, lengths: &mut Lengths) -> bool {
        // У отказа длина и должна быть короткой.
        if scsi || self.op != Op::Read || self.resp.first() != Some(&0) {
            return true;
        }
        let expected = self.data.iter().map(|&(_, n)| n).sum::<usize>() + self.resp.len();
        let moved = lengths.read(len as usize, expected);
        if moved == Moved::Whole {
            return true;
        }
        if crate::metrics::VIRTIO_BLK_SHORT.get() == 0 {
            let what = if moved == Moved::Short {
                "the read fails"
            } else {
                "the device has never counted right, the read is accepted"
            };
            log!(
                "blk",
                "WARNING: virtio-blk reports {len} bytes for a read of {expected}: {what} (metric virtio_blk_short)"
            );
        }
        crate::metrics::VIRTIO_BLK_SHORT.inc();
        moved != Moved::Short
    }

    /// Буферы в порядке, в каком их ждёт протокол.
    /// SAFETY: буферы `data` живут до ответа устройства.
    unsafe fn with_slices<R>(
        &mut self,
        scsi: bool,
        f: impl for<'x> FnOnce(&'x [&'x [u8]], &'x mut [&'x mut [u8]]) -> R,
    ) -> R {
        // SAFETY: буферы живы и не пересекаются — обязательство вызывающего.
        let data = self
            .data
            .iter()
            .map(|&(at, len)| unsafe { core::slice::from_raw_parts_mut(at, len) });
        let mut ins = vec![&self.head[..]];
        let mut outs: Vec<&mut [u8]> = Vec::with_capacity(self.data.len() + 1);
        match self.op {
            Op::Write | Op::Discard | Op::Flush => {
                ins.extend(data.map(|part| &*part));
                outs.push(&mut self.resp[..]);
            }
            // virtio-blk: данные, затем байт состояния; SCSI: ответ, затем данные.
            Op::Read if scsi => {
                outs.push(&mut self.resp[..]);
                outs.extend(data);
            }
            Op::Read => {
                outs.extend(data);
                outs.push(&mut self.resp[..]);
            }
        }
        f(&ins, &mut outs)
    }

    fn done(&mut self, ok: bool) -> Done {
        Done {
            id: self.id,
            op: self.op,
            ok,
            resp: core::mem::take(&mut self.resp),
            blocks: self.data.len(),
            frame: self.frame.take(),
        }
    }
}

impl VirtioDevice {
    fn new(
        queue: Rc<RefCell<Queue>>,
        proto: Proto,
        blocks: u64,
        limits: Limits,
    ) -> Self {
        Self {
            queue,
            proto,
            blocks,
            limits,
        }
    }

    /// О следующем чтении virtio-blk устройство скажет, что данных не передало.
    #[cfg(feature = "disk-cancel-test")]
    pub fn shorten_next(&self) {
        self.queue.borrow_mut().shorten_next = !self.scsi();
    }

    fn scsi(&self) -> bool {
        matches!(self.proto, Proto::Scsi { .. })
    }

    /// Сброс кэша не нужен: virtio-blk без FLUSH пишет сквозь кэш.
    pub fn skips(&self, op: Op) -> bool {
        op == Op::Flush && matches!(self.proto, Proto::Blk { flush: false })
    }

    /// Забирает ответы на `ids` и ставит в очередь блоки `items` с
    /// `*next`, сколько вмещает очередь; номера запросов — в `ids`, первая
    /// ошибка — в `error` (после неё новые не ставятся).
    ///
    /// # Safety
    /// Буферы `items` живут, пока запросы из `ids` не забраны ([`Self::reap`]).
    pub unsafe fn fill<B: BlockBuf>(
        &mut self,
        op: Op,
        items: &mut [(u64, B)],
        next: &mut usize,
        ids: &mut Vec<u64>,
        error: &mut Option<Error>,
    ) {
        self.reap(ids, error);
        if self.skips(op) {
            *next = items.len();
        }
        let first = *next;
        while error.is_none() && *next < items.len() {
            match self.room() {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    *error = Some(e);
                    break;
                }
            }
            let run = match op {
                Op::Flush => 1,
                _ => self.run_length(&items[*next..]),
            };
            let items = &mut items[*next..*next + run];
            let block = items[0].0;
            if block.checked_add(run as u64).is_none_or(|end| end > self.blocks) {
                *error = Some(Error::Invalid("block beyond the disk"));
                break;
            }
            let (head, resp) = self.encode(op, block, run as u64);
            let data = match op {
                Op::Flush => Vec::new(),
                _ => items
                    .iter_mut()
                    .map(|(_, buf)| (buf.bytes().as_mut_ptr(), BLOCK))
                    .collect(),
            };
            // SAFETY: буферы живут до ответа — обязательство вызывающего.
            match unsafe { self.submit(op, head, resp, data) } {
                Ok(id) => ids.push(id),
                Err(e) => *error = Some(e),
            }
            *next += run;
        }
        if *next != first {
            self.queue.borrow_mut().kick(op);
        }
    }

    /// Сколько первых блоков `items` идут подряд и помещаются в один запрос.
    fn run_length<B>(&self, items: &[(u64, B)]) -> usize {
        let queue = self.queue.borrow();
        let room = if queue.indirect {
            queue.queue.max_segments()
        } else {
            queue.queue.available_desc() - 2
        };
        let room = room.min(self.limits.segments).max(1);
        let next_to = |pair: &[(u64, B)]| pair[0].0.checked_add(1) == Some(pair[1].0);
        1 + items.windows(2).take(room - 1).take_while(|p| next_to(p)).count()
    }

    /// Свободно ли в очереди на ещё один запрос, хотя бы из одного блока.
    /// Очередь выключенного устройства занята, но и ждать её незачем: ошибку
    /// или оживление даёт [`Self::room`].
    pub fn has_room(&self) -> bool {
        let queue = self.queue.borrow();
        queue.dead || queue.queue.available_desc() >= 3
    }

    /// Есть ли место для запроса; ошибка — устройство выключено. Кольцо
    /// выключенного устройства остаётся полным, поэтому оживлять его надо до
    /// проверки места, а не при постановке запроса.
    fn room(&mut self) -> Result<bool, Error> {
        if !self.queue.borrow_mut().revive() {
            return Err(Error::Io);
        }
        Ok(self.has_room())
    }

    pub fn ready_for(&self, ids: &[u64]) -> bool {
        let scsi = self.scsi();
        self.queue.borrow_mut().ready_for(scsi, ids)
    }

    /// Шаг ожидания, при котором стоит всё ядро с `since_us`: срок короче, чем
    /// у задачи. Считается само ожидание, а не возраст чужих запросов в той же
    /// очереди: им положен [`PATIENCE_US`].
    fn wait_on_the_spot(&self, since_us: u64) {
        let waited = crate::time::uptime_us().saturating_sub(since_us);
        self.queue.borrow_mut().expire(waited, ON_THE_SPOT_US);
        core::hint::spin_loop();
    }

    /// Дождалась ли пачка: ответа на `ids` или, если `room`, места.
    fn can_go(&self, ids: &[u64], room: bool) -> bool {
        self.ready_for(ids) || (room && self.has_room())
    }

    /// Заголовок и место под ответ запроса над `count` блоками.
    fn encode(&self, op: Op, block: u64, count: u64) -> (Vec<u8>, Vec<u8>) {
        match self.proto {
            Proto::Blk { .. } => {
                let kind: u32 = match op {
                    Op::Read => 0,
                    Op::Write => 1,
                    Op::Flush => 4,
                    Op::Discard => 11,
                };
                let sector = if matches!(op, Op::Flush | Op::Discard) {
                    0
                } else {
                    block * (BLOCK as u64 / 512)
                };
                let mut head = vec![0u8; 16];
                head[..4].copy_from_slice(&kind.to_le_bytes());
                head[8..].copy_from_slice(&sector.to_le_bytes());
                (head, vec![0xFF; 1])
            }
            Proto::Scsi {
                lun,
                sector,
                cdb_size,
                sense_size,
            } => {
                let mut cdb = [0u8; 16];
                let n = match op {
                    Op::Flush => {
                        cdb[0] = 0x35; // SYNCHRONIZE CACHE (10)
                        10
                    }
                    _ => {
                        let per = BLOCK as u64 / u64::from(sector);
                        cdb[0] = if op == Op::Write { 0x8A } else { 0x88 }; // WRITE/READ (16)
                        cdb[2..10].copy_from_slice(&(block * per).to_be_bytes());
                        cdb[10..14].copy_from_slice(&((per * count) as u32).to_be_bytes());
                        16
                    }
                };
                (
                    scsi::request(lun, &cdb[..n], cdb_size),
                    scsi::response(sense_size),
                )
            }
        }
    }

    /// Ставит запрос в общую очередь. SAFETY: буферы `data` живут до ответа.
    unsafe fn submit(
        &mut self,
        op: Op,
        head: Vec<u8>,
        resp: Vec<u8>,
        data: Vec<(*mut u8, usize)>,
    ) -> Result<u64, Error> {
        let scsi = self.scsi();
        unsafe { self.queue.borrow_mut().submit(scsi, op, head, resp, data, None) }
    }

    /// Забирает готовые ответы на запросы `tokens` (номера; уходят из
    /// списка); первая ошибка — в `error`.
    pub fn reap(&mut self, tokens: &mut Vec<u64>, error: &mut Option<Error>) {
        let scsi = self.scsi();
        let mut k = 0;
        while k < tokens.len() {
            let Some(done) = self.queue.borrow_mut().take(scsi, tokens[k]) else {
                k += 1;
                continue;
            };
            tokens.swap_remove(k);
            if !(done.ok && self.complete(done.op, &done.resp)) {
                self.log_refusal(done.op, &done.resp);
                crate::metrics::VOL_ERRORS.inc();
                error.get_or_insert(Error::Io);
            }
            match done.op {
                Op::Read => crate::metrics::VOL_READS.add(done.blocks as u64),
                Op::Write => crate::metrics::VOL_WRITES.add(done.blocks as u64),
                Op::Flush => crate::metrics::VOL_FLUSHES.inc(),
                Op::Discard => {}
            }
        }
    }

    /// Почему диск не выполнил команду: по ответу SCSI видно, отказал он,
    /// шина или контроллер. Первые [`REFUSALS_LOGGED`] отказов.
    fn log_refusal(&self, op: Op, resp: &[u8]) {
        static LOGGED: AtomicU32 = AtomicU32::new(0);
        if !self.scsi() || LOGGED.fetch_add(1, Ordering::Relaxed) >= REFUSALS_LOGGED {
            return;
        }
        log!("blk", "WARNING: {op:?} refused: {}", scsi::describe(resp));
    }

    /// Команда над блоками выполнена целиком: чтение, о котором устройство
    /// сообщило «передано меньше», оставило бы в буфере прежние байты.
    fn complete(&self, op: Op, resp: &[u8]) -> bool {
        self.status_ok(resp)
            && (!matches!((self.proto, op), (Proto::Scsi { .. }, Op::Read | Op::Write))
                || scsi::residual(resp) == 0)
    }

    fn status_ok(&self, resp: &[u8]) -> bool {
        match self.proto {
            Proto::Blk { .. } => resp[0] == 0,
            Proto::Scsi { .. } => scsi::response_ok(resp),
        }
    }

    /// Один запрос с ожиданием опросом (загрузка, разметка).
    fn sync_request(&mut self, op: Op, block: u64, data: *mut u8, len: usize) -> Result<(), Error> {
        if self.skips(op) {
            return Ok(());
        }
        let (head, resp) = self.encode(op, block, 1);
        let resp = self.sync_raw(op, head, resp, data, len)?;
        match op {
            Op::Read => crate::metrics::VOL_READS.inc(),
            Op::Write => crate::metrics::VOL_WRITES.inc(),
            Op::Flush => crate::metrics::VOL_FLUSHES.inc(),
            Op::Discard => {}
        }
        if self.complete(op, &resp) {
            Ok(())
        } else {
            self.log_refusal(op, &resp);
            crate::metrics::VOL_ERRORS.inc();
            Err(Error::Io)
        }
    }

    /// Запрос с готовым заголовком и ожиданием опросом; возврат — ответ
    /// устройства без проверки. SAFETY вызова: `data` — `len` байт.
    fn sync_raw(
        &mut self,
        op: Op,
        head: Vec<u8>,
        resp: Vec<u8>,
        data: *mut u8,
        len: usize,
    ) -> Result<Vec<u8>, Error> {
        let scsi = self.scsi();
        // Очередь может быть занята фиксацией тома на другом LUN: ждём места,
        // забирая готовые ответы (их владелец найдёт их в `done`).
        let since = crate::time::uptime_us();
        while !self.room()? {
            self.queue.borrow_mut().collect(scsi);
            self.wait_on_the_spot(since);
        }
        let data = if len == 0 { Vec::new() } else { vec![(data, len)] };
        let id = unsafe { self.submit(op, head, resp, data)? };
        self.queue.borrow_mut().kick(op);
        let since = crate::time::uptime_us();
        loop {
            if let Some(done) = self.queue.borrow_mut().take(scsi, id) {
                return if done.ok { Ok(done.resp) } else { Err(Error::Io) };
            }
            self.wait_on_the_spot(since);
        }
    }
}

impl VirtioDevice {
    /// Спрашивает устройство о размере: диск мог вырасти. Уменьшение не
    /// принимается.
    pub async fn rescan(&mut self) -> Result<(), Error> {
        let blocks = match self.proto {
            Proto::Blk { .. } => {
                let q = self.queue.borrow();
                if q.dead {
                    return Err(Error::Io);
                }
                let half = |at| {
                    q.transport
                        .read_config_space::<u32>(at)
                        .map_err(|_| Error::Io)
                };
                // Половины читаются отдельно: размер мог смениться между ними.
                let mut hi = half(4)?;
                loop {
                    let lo = half(0)?;
                    let again = half(4)?;
                    if again == hi {
                        break (u64::from(hi) << 32 | u64::from(lo)) / (BLOCK as u64 / 512);
                    }
                    hi = again;
                }
            }
            Proto::Scsi {
                lun,
                sector,
                cdb_size,
                sense_size,
            } => {
                let head = scsi::request(lun, &scsi::CAPACITY_CDB, cdb_size);
                let resp = scsi::response(sense_size);
                let frame = Frame::new().ok_or(Error::NoMemory)?;
                let mut frame = self.raw(Op::Read, head, resp, frame, 32).await?;
                let cap: &[u8; 32] = frame.bytes()[..32].try_into().unwrap();
                match scsi::capacity(cap) {
                    Ok((now, blocks)) if now == sector => blocks,
                    _ => return Err(Error::Invalid("disk geometry changed")),
                }
            }
        };
        self.blocks = self.blocks.max(blocks);
        Ok(())
    }

    /// Команда с готовым заголовком и данными в кадре; ждёт ответа, уступая
    /// процессор, и возвращает кадр. До ответа кадр принадлежит запросу: с ним
    /// работает устройство, а ожидание могут бросить.
    async fn raw(
        &mut self,
        op: Op,
        head: Vec<u8>,
        resp: Vec<u8>,
        mut frame: Frame,
        len: usize,
    ) -> Result<Frame, Error> {
        let scsi = self.scsi();
        while !self.room()? {
            self.queue.borrow_mut().collect(scsi);
            answer(self, &[], true).await;
        }
        let data = vec![(frame.bytes().as_mut_ptr(), len)];
        // SAFETY: кадр живёт до ответа: им владеет запрос.
        let id = unsafe {
            self.queue
                .borrow_mut()
                .submit(scsi, op, head, resp, data, Some(frame))?
        };
        self.queue.borrow_mut().kick(op);
        let spin = crate::time::uptime_us() + SPIN_US;
        loop {
            let done = self.queue.borrow_mut().take(scsi, id);
            if let Some(done) = done {
                crate::user::yield_now().await;
                return match done.frame {
                    Some(frame) if done.ok && self.status_ok(&done.resp) => Ok(frame),
                    _ => Err(Error::Io),
                };
            }
            if crate::time::uptime_us() < spin {
                core::hint::spin_loop();
            } else {
                answer(self, &[id], false).await;
            }
        }
    }

    pub fn can_discard(&self) -> bool {
        self.limits.discard.is_some()
    }

    /// Сообщает диску о ненужных блоках: DISCARD или UNMAP, командами не
    /// больше его пределов.
    pub async fn discard(&mut self, ranges: &[(u64, u64)]) -> Result<(), Error> {
        let limits = self.limits.discard.ok_or(Error::Invalid("no discard"))?;
        let mut frame = Frame::new().ok_or(Error::NoMemory)?;
        let mut rest = ranges.iter().copied();
        let mut left = rest.next();
        while left.is_some() {
            let mut part: Vec<(u64, u64)> = Vec::new();
            let mut room = limits.blocks;
            while let Some((start, n)) = left
                && room > 0
                && part.len() < limits.ranges
            {
                let now = n.min(room);
                part.push((start, now));
                room -= now;
                left = if now < n {
                    Some((start + now, n - now))
                } else {
                    rest.next()
                };
            }
            let data = frame.bytes();
            let (head, resp, len) = match self.proto {
                Proto::Blk { .. } => {
                    const SECTORS: u64 = BLOCK as u64 / 512;
                    for (out, (start, n)) in data.as_chunks_mut::<16>().0.iter_mut().zip(&part) {
                        out[..8].copy_from_slice(&(start * SECTORS).to_le_bytes());
                        out[8..12].copy_from_slice(&((n * SECTORS) as u32).to_le_bytes());
                        out[12..].fill(0);
                    }
                    let (head, resp) = self.encode(Op::Discard, 0, 0);
                    (head, resp, part.len() * 16)
                }
                Proto::Scsi {
                    lun,
                    sector,
                    cdb_size,
                    sense_size,
                } => {
                    let len = scsi::unmap_list(data, &part, sector);
                    (
                        scsi::request(lun, &scsi::unmap_cdb(len), cdb_size),
                        scsi::response(sense_size),
                        len,
                    )
                }
            };
            frame = self.raw(Op::Discard, head, resp, frame, len).await?;
        }
        Ok(())
    }

    /// `op` над блоками `items` с ожиданием опросом, но пачкой: в очереди
    /// сразу столько запросов, сколько она вмещает (до загрузки программ —
    /// чтение выпуска из слота). Первая ошибка останавливает постановку.
    pub fn sync_batch<B: BlockBuf>(&mut self, op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
        let mut batch = OwnedBatch {
            dev: self,
            ids: Vec::new(),
            error: None,
        };
        let mut next = 0;
        let (mut since, mut seen) = (0, None);
        loop {
            batch.step(op, items, &mut next);
            if batch.ids.is_empty() && (next == items.len() || batch.error.is_some()) {
                return batch.error.take().map_or(Ok(()), Err);
            }
            // Срок — с последнего ответа или постановки.
            if seen.replace((next, batch.ids.len())) != Some((next, batch.ids.len())) {
                since = crate::time::uptime_us();
            }
            batch.dev.wait_on_the_spot(since);
        }
    }
}

/// Пачка запросов к диску вне `ACTIVE` ([`Device::sync_batch`], [`run_on`]):
/// `Drop` дожидается ответов (буферы живут до них).
struct OwnedBatch<'a> {
    dev: &'a mut VirtioDevice,
    ids: Vec<u64>,
    error: Option<Error>,
}

impl OwnedBatch<'_> {
    /// Забрать ответы и поставить в очередь, сколько влезет.
    fn step<B: BlockBuf>(&mut self, op: Op, items: &mut [(u64, B)], next: &mut usize) {
        // SAFETY: буфер в `items` живёт дольше пачки (её `Drop` ждёт ответов).
        unsafe {
            self.dev
                .fill(op, items, next, &mut self.ids, &mut self.error)
        };
    }
}

impl Drop for OwnedBatch<'_> {
    fn drop(&mut self) {
        let since = crate::time::uptime_us();
        loop {
            self.dev.reap(&mut self.ids, &mut self.error);
            if self.ids.is_empty() {
                break;
            }
            self.dev.wait_on_the_spot(since);
        }
    }
}

impl VirtioDevice {
    /// Тело [`super::run_on`] для virtio: пачками, ожидание на месте
    /// `spin_us`, затем [`answer`].
    pub async fn run_on<B: BlockBuf>(
        &mut self,
        op: Op,
        items: &mut [(u64, B)],
        spin_us: u64,
    ) -> Result<(), Error> {
        let mut batch = OwnedBatch {
            dev: self,
            ids: Vec::new(),
            error: None,
        };
        let mut next = 0;
        loop {
            batch.step(op, items, &mut next);
            if batch.ids.is_empty() && (next == items.len() || batch.error.is_some()) {
                return batch.error.take().map_or(Ok(()), Err);
            }
            // Без места в очереди пачка, у которой в полёте ничего нет, а
            // кольцо занято чужими запросами (другой LUN того же контроллера),
            // ждала бы своих ответов вечно.
            let room = batch.error.is_none() && next < items.len();
            let until = crate::time::uptime_us() + spin_us;
            while crate::time::uptime_us() < until && !batch.dev.can_go(&batch.ids, room) {
                core::hint::spin_loop();
            }
            if batch.dev.can_go(&batch.ids, room) {
                // Быстрый диск (KVM, SSD) готов за время ожидания на месте: без
                // уступки цикл записи 100 МиБ базы держал бы исполнитель
                // секундами — сеть стоит, клиенты повторяют SYN.
                crate::user::yield_now().await;
            } else {
                answer(batch.dev, &batch.ids, room).await;
            }
        }
    }
}

/// Задача, ждущая устройства: ответа на `ids` или, если `room`, места в очереди.
struct Waiter {
    key: u64,
    dev: VirtioDevice,
    ids: Vec<u64>,
    room: bool,
    waker: Waker,
}

static WAITERS: IrqMutex<Vec<Waiter>> = IrqMutex::new("disk waiters", Vec::new());
/// Сколько их: опрос на каждом круге исполнителя не берёт замок зря.
static WAITING: AtomicUsize = AtomicUsize::new(0);
static NEXT_KEY: AtomicU64 = AtomicU64::new(0);

/// Место в [`WAITERS`]: брошенное ожидание его освобождает.
struct Place(u64);

impl Drop for Place {
    fn drop(&mut self) {
        let mut waiters = WAITERS.lock();
        if let Some(i) = waiters.iter().position(|w| w.key == self.0) {
            // Удалить после замка: последний дескриптор освобождает очередь.
            let waiter = waiters.swap_remove(i);
            WAITING.store(waiters.len(), Ordering::Release);
            drop(waiters);
            drop(waiter);
        }
    }
}

/// Ждёт ответа на один из `ids` или, если `room`, места в очереди. Готовность
/// проверяется и при каждом опросе: до исполнителя будить некому.
async fn answer(dev: &VirtioDevice, ids: &[u64], room: bool) {
    let mut place = None;
    core::future::poll_fn(|cx| {
        if dev.can_go(ids, room) {
            return Poll::Ready(());
        }
        let mut waiters = WAITERS.lock();
        match &place {
            Some(Place(key)) => {
                if let Some(w) = waiters.iter_mut().find(|w| w.key == *key) {
                    w.waker.clone_from(cx.waker());
                }
            }
            None => {
                let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
                waiters.push(Waiter {
                    key,
                    dev: dev.clone(),
                    ids: ids.to_vec(),
                    room,
                    waker: cx.waker().clone(),
                });
                WAITING.store(waiters.len(), Ordering::Release);
                place = Some(Place(key));
            }
        }
        Poll::Pending
    })
    .await;
}

/// Есть кого будить (опрос исполнителя вместо сна). Только CPU 0.
pub fn answered() -> bool {
    WAITING.load(Ordering::Acquire) != 0
        && WAITERS.lock().iter().any(|w| w.dev.can_go(&w.ids, w.room))
}

/// Будит дождавшихся. Заодно — срок ответа ([`PATIENCE_US`]).
pub fn poll() {
    if WAITING.load(Ordering::Acquire) == 0 {
        return;
    }
    for w in WAITERS.lock().iter() {
        if w.dev.can_go(&w.ids, w.room) {
            w.waker.wake_by_ref();
        }
    }
}

/// Кто-то ждёт устройства без прерывания.
pub fn waiting() -> bool {
    WAITING.load(Ordering::Acquire) != 0
        && WAITERS.lock().iter().any(|w| w.dev.queue.borrow().irq.is_none())
}

/// CPU 0 можно остановить: никто не дождался, а ответ, который придёт позже,
/// разбудит прерыванием. Вызывается с выключенными прерываниями.
pub fn may_halt() -> bool {
    if WAITING.load(Ordering::Acquire) == 0 {
        return true;
    }
    if answered() {
        return false;
    }
    WAITERS
        .lock()
        .iter()
        .all(|w| w.dev.queue.borrow_mut().arm())
}

impl VirtioDevice {
    /// Очередь не занята (никто не прерван посреди запроса к ней): для
    /// записи отчёта о сбое из паники (`crash.rs`).
    pub fn idle(&self) -> bool {
        self.queue.try_borrow_mut().is_ok()
    }

    /// Забрать устройство у прерванного кода ([`Queue::seize`]).
    ///
    /// # Safety
    /// После сбоя ядра: прерванный код не продолжится, дальше — только
    /// [`Self::request_seized`] и сброс машины.
    pub unsafe fn seize(&mut self) -> bool {
        // SAFETY: см. контракт; `RefCell` мог остаться занятым навсегда.
        unsafe { &mut *self.queue.as_ptr() }.seize()
    }

    /// Запись блока (`Some`) или сброс кэша (`None`) на забранном устройстве,
    /// опросом.
    ///
    /// # Safety
    /// После удачного [`Self::seize`].
    pub unsafe fn request_seized(&mut self, write: Option<(u64, &[u8; BLOCK])>) -> bool {
        // Диск SCSI отвечает на первую команду после сброса UNIT ATTENTION.
        // SAFETY: см. контракт.
        (0..3).any(|_| unsafe { self.try_seized(write) })
    }

    unsafe fn try_seized(&mut self, write: Option<(u64, &[u8; BLOCK])>) -> bool {
        let (op, block) = match write {
            Some((block, _)) if block >= self.blocks => return false,
            Some((block, _)) => (Op::Write, block),
            None if matches!(self.proto, Proto::Blk { flush: false }) => return true,
            None => (Op::Flush, 0),
        };
        let Some(mut frame) = Frame::new() else {
            return false;
        };
        let len = write.map_or(0, |(_, data)| {
            frame.bytes().copy_from_slice(data);
            BLOCK
        });
        let scsi = self.scsi();
        let (head, resp) = self.encode(op, block, 1);
        let data = match len {
            0 => Vec::new(),
            _ => vec![(frame.bytes().as_mut_ptr(), len)],
        };
        // SAFETY: см. контракт.
        let queue = unsafe { &mut *self.queue.as_ptr() };
        // SAFETY: кадр живёт до ответа, а без ответа — до сброса машины.
        let Ok(id) = (unsafe { queue.submit(scsi, op, head, resp, data, None) }) else {
            return false;
        };
        queue.kick(op);
        let until = crate::time::uptime_us() + SEIZED_US;
        while crate::time::uptime_us() < until {
            if let Some(done) = queue.take(scsi, id) {
                return done.ok && self.complete(op, &done.resp);
            }
            core::hint::spin_loop();
        }
        core::mem::forget(frame);
        false
    }
}

impl Disk for VirtioDevice {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        if block >= self.blocks {
            return Err(Error::Invalid("block beyond the disk"));
        }
        // Буфер вызывающего может быть на стеке: через кадр.
        let mut frame = Frame::new().ok_or(Error::NoMemory)?;
        self.sync_request(Op::Read, block, frame.bytes().as_mut_ptr(), BLOCK)?;
        buf.copy_from_slice(frame.bytes());
        Ok(())
    }

    fn write(&mut self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        if block >= self.blocks {
            return Err(Error::Invalid("block beyond the disk"));
        }
        let mut frame = Frame::new().ok_or(Error::NoMemory)?;
        frame.bytes().copy_from_slice(buf);
        self.sync_request(Op::Write, block, frame.bytes().as_mut_ptr(), BLOCK)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.sync_request(Op::Flush, 0, core::ptr::null_mut(), 0)
    }
}

// --- Поиск дисков ----------------------------------------------------------------

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct BlkFeatures: u64 {
        const SEG_MAX = 1 << 2;
        const RO = 1 << 5;
        const FLUSH = 1 << 9;
        const DISCARD = 1 << 13;
        const INDIRECT = 1 << 28;
        const VERSION_1 = 1 << 32;
    }
}

/// Диски на шине PCI: virtio-blk и LUN за контроллерами virtio-scsi.
pub fn probe() -> Vec<Found> {
    let mut out = Vec::new();
    let mut root = PciRoot::new(crate::pci::PortCam);
    for (df, info) in crate::pci::devices() {
        let kind = virtio_drivers::transport::pci::virtio_device_type(&info);
        if !matches!(kind, Some(DeviceType::Block) | Some(DeviceType::ScsiHost)) {
            continue;
        }
        let at = alloc::format!("{:02x}:{:02x}.{}", df.bus, df.device, df.function);
        root.set_command(
            df,
            Command::IO_SPACE | Command::MEMORY_SPACE | Command::BUS_MASTER,
        );
        let transport = match crate::virtio::pci::open(&mut root, df) {
            Ok(t) => t,
            Err(e) => {
                log!("blk", "{at}: no usable virtio interface: {e:?}");
                continue;
            }
        };
        if transport.device_type() == DeviceType::ScsiHost {
            out.extend(scsi::probe(transport, df, &at));
            continue;
        }
        if let Some(found) = probe_blk(transport, df, &at) {
            out.push(found);
        }
    }
    out
}

fn probe_blk(mut transport: VirtioPci, df: DeviceFunction, at: &str) -> Option<Found> {
    let asked = BlkFeatures::VERSION_1
        | BlkFeatures::INDIRECT
        | BlkFeatures::SEG_MAX
        | BlkFeatures::RO
        | BlkFeatures::FLUSH
        | BlkFeatures::DISCARD;
    let features = transport
        .begin_init(asked)
        .inspect_err(|e| log!("blk", "virtio-blk at {at}: {e}"))
        .ok()?;
    // max_discard_sectors и max_discard_seg — есть только с этим флагом.
    let discard = if features.contains(BlkFeatures::DISCARD) {
        let field = |at| transport.read_config_space::<u32>(at).unwrap_or(0);
        DiscardLimits::new(u64::from(field(36)) * 512 / BLOCK as u64, field(40))
    } else {
        None
    };
    // Без флага устройство не обещает больше одного буфера данных.
    let segments = if features.contains(BlkFeatures::SEG_MAX) {
        transport.read_config_space::<u32>(12).unwrap_or(1) as usize
    } else {
        1
    };
    let lo = transport.read_config_space::<u32>(0).unwrap_or(0);
    let hi = transport.read_config_space::<u32>(4).unwrap_or(0);
    let blocks = (u64::from(hi) << 32 | u64::from(lo)) / (BLOCK as u64 / 512);
    let indirect = features.contains(BlkFeatures::INDIRECT);
    let mut queue = match Queue::new(transport, df, 0, asked.bits(), indirect) {
        Ok(q) => q,
        Err(e) => {
            log!("blk", "{at}: virtio-blk queue: {e:?}");
            return None;
        }
    };
    queue.finish_init();
    if features.contains(BlkFeatures::RO) {
        log!(
            "blk",
            "{at}: virtio-blk, {} MiB, read-only: skipped",
            (blocks * BLOCK as u64) >> 20
        );
        return None;
    }
    let flush = features.contains(BlkFeatures::FLUSH);
    log!(
        "blk",
        "{at}: virtio-blk, {} MiB{}",
        (blocks * BLOCK as u64) >> 20,
        if flush {
            ""
        } else {
            ", write-through (no FLUSH)"
        }
    );
    Some(Found {
        name: alloc::format!("virtio-blk {at}"),
        disk: Device::Virtio(VirtioDevice::new(
            Rc::new(RefCell::new(queue)),
            Proto::Blk { flush },
            blocks,
            Limits { segments, discard },
        )),
    })
}

/// Для `scsi.rs`: диск за контроллером.
fn scsi_device(
    queue: Rc<RefCell<Queue>>,
    lun: [u8; 8],
    sector: u32,
    cdb_size: usize,
    sense_size: usize,
    blocks: u64,
    limits: Limits,
) -> VirtioDevice {
    VirtioDevice::new(
        queue,
        Proto::Scsi {
            lun,
            sector,
            cdb_size,
            sense_size,
        },
        blocks,
        limits,
    )
}

/// Для `scsi.rs`: команда без блочного протокола (INQUIRY, READ CAPACITY)
/// с ожиданием; возврат — ответ устройства (проверяет вызывающий).
fn scsi_command(
    queue: &Rc<RefCell<Queue>>,
    lun: [u8; 8],
    cdb: &[u8],
    cdb_size: usize,
    sense_size: usize,
    data: &mut [u8],
) -> Result<Vec<u8>, Error> {
    let limits = Limits {
        segments: 1,
        discard: None,
    };
    let mut dev = scsi_device(queue.clone(), lun, 512, cdb_size, sense_size, 0, limits);
    let head = scsi::request(lun, cdb, cdb_size);
    let resp = scsi::response(sense_size);
    // Буфер данных — в куче (физически непрерывна).
    let mut heap = vec![0u8; data.len()];
    let r = dev.sync_raw(Op::Read, head, resp, heap.as_mut_ptr(), heap.len());
    data.copy_from_slice(&heap);
    r
}
