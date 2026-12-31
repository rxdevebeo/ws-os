//! NVMe over PCIe.
//!
//! Обычный путь ([`Disk::run`]) держит в очереди много команд сразу: у
//! сетевых дисков облаков (EBS, Persistent Disk) ответ идёт сотни
//! микросекунд, и скорость даёт только глубина очереди. Соседние блоки идут
//! одной командой, данные — прямо из буферов вызывающего, без копии.
//! Команды пачки лежат в гнёздах очереди ([`Slot`]); завершения разбирает
//! любой, кто взял контроллер, владелец находит свои в гнёздах. Синхронный
//! запрос ([`Disk::sync`]) — через своё гнездо и свою страницу.

mod gpt;
mod recovery;
pub(crate) mod smart;

use alloc::{sync::Arc, vec::Vec};
use core::future::{Future, poll_fn};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use core::task::{Poll, Waker};
use virtio_drivers::transport::pci::bus::{Command, ConfigurationAccess, DeviceFunction, PciRoot};
use wsos_store::{BlockBuf, Error};

use crate::blk::{ON_THE_SPOT_US, Op, PATIENCE_US, Pauses, SLOW_US, SPIN_US};
use crate::sync::IrqMutex;
use crate::{memory, pci, time};

const PAGE: usize = wsos_store::BLOCK;
const ADMIN_DEPTH: u16 = 4;
/// Глубина очереди ввода-вывода: столько команд вмещает страница.
const IO_DEPTH: u16 = (PAGE / size_of::<Sqe>()) as u16;
/// Гнёзд в очереди: команд, отданных контроллеру сразу. Последнее занимает
/// только [`Disk::sync`]: он ждёт на месте, и владельцы готовых, но ещё не
/// забранных команд исполниться не могут.
const SLOTS: usize = 32;
/// Больше одна пачка не занимает: рядом идут чтения других задач.
const BATCH_SLOTS: u32 = 24;
/// Блоков в одной команде (128 КиБ), если контроллер не просит меньше.
const MAX_BLOCKS: usize = 32;
/// Список PRP гнезда: все страницы команды, кроме первой.
const LIST_BYTES: usize = MAX_BLOCKS * size_of::<u64>();
const LIST_PAGES: usize = SLOTS * LIST_BYTES / PAGE;
/// Как часто читать регистр состояния, пока ответов нет: чтение регистра
/// уходит к устройству и стоит микросекунды.
const STATUS_CHECK_US: u64 = 5_000;
const ADMIN: u16 = 0;
const IO_PAIRS: usize = 7; // /data, слоты выпусков, диск сайта, два зеркала, /files и /db
const SITE_WAITER: usize = 2;
/// С этой роли — `/files` и `/db`.
const FILES_WAITER: usize = 5;
const IO_VECTOR: u16 = 1; // запись 0 зарезервирована за Admin CQ
const CAP: usize = 0x00;
const INTMS: usize = 0x0c;
const CC: usize = 0x14;
const CSTS: usize = 0x1c;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELL: usize = 0x1000;
const MAX_DOORBELL_STRIDE: usize = 4 << 15;
const ENABLE: u32 = 1;
const READY: u32 = 1;
const FATAL: u32 = 2;
/// Срок команды, которую ждут на месте, и команд управления. Сетевой диск (EBS,
/// Persistent Disk) может молчать долго, а сброс контроллера рвёт все команды в
/// полёте: у задачи срок больше ([`PATIENCE_US`]; для EBS в AWS советуют
/// наибольший). Мёртвый контроллер виден раньше: по `CSTS.CFS` раз в
/// [`STATUS_CHECK_US`].
const COMMAND_TIMEOUT_US: u64 = ON_THE_SPOT_US;
/// Сколько ядро ждёт ответа на отменённый запрос: ждёт всё ядро, поэтому
/// меньше срока самой команды.
const CANCEL_WAIT_US: u64 = 2_000_000;
/// Сколько держать буферы прерванных команд, если контроллер не подтверждает
/// остановку. `CAP.TO` — до двух минут, а ждать может всё ядро.
const SETTLE_US: u64 = 5_000_000;
/// На столько проверка откладывает остановку контроллера.
#[cfg(feature = "nvme-timeout-test")]
const TEST_SETTLE_US: u64 = 1_000_000;
/// Команда без ответа уже была.
#[cfg(feature = "nvme-timeout-test")]
static INJECTED: AtomicBool = AtomicBool::new(false);
/// Процессор уже отнимали у ожидания этой команды ([`Batch::wait`]).
#[cfg(feature = "nvme-timeout-test")]
static STOLEN: AtomicBool = AtomicBool::new(false);
/// Участков в одной команде Dataset Management.
const DISCARD_RANGES: usize = 256;
// NVM, MPS=0 (4 КиБ), IOSQES=6 (64 Б), IOCQES=4 (16 Б).
const CC_ENABLED: u32 = ENABLE | (6 << 16) | (4 << 20);

type Result<T> = core::result::Result<T, &'static str>;
type Sqe = [u32; 16];

static IRQ_PENDING: AtomicBool = AtomicBool::new(false);
static IRQS: AtomicU64 = AtomicU64::new(0);
/// Задачи, ждущие ответа диска или гнезда, — по номеру пачки.
static WAITERS: IrqMutex<Vec<(u64, Waker)>> = IrqMutex::new("nvme waiters", Vec::new());

pub fn interrupt() {
    IRQS.fetch_add(1, Ordering::Relaxed);
    IRQ_PENDING.store(true, Ordering::Release);
}

pub fn interrupt_pending() -> bool {
    IRQ_PENDING.load(Ordering::Acquire)
}

/// Вектор общий для всех очередей. CQ проверяет сама задача.
pub fn poll_interrupt() {
    if IRQ_PENDING.swap(false, Ordering::AcqRel) {
        let waiters = core::mem::take(&mut *WAITERS.lock());
        for (_, waiter) in waiters {
            waiter.wake();
        }
    }
}

#[derive(Clone, Copy)]
struct InFlight {
    cid: u16,
    opcode: u8,
    deadline: u64,
}

enum CompletionError {
    Status,
    Fault(&'static str),
}

/// Страница очереди или данных. После передачи устройству освобождается
/// только при подтверждённом сбросе контроллера.
struct DmaPage(u64);

impl DmaPage {
    fn new() -> Result<Self> {
        let frame = memory::alloc_frame().ok_or("no DMA frame")?;
        let page = Self(frame);
        // SAFETY: выделенный кадр отображён в ядре и пока никому не передан.
        unsafe { page.ptr::<u8>().write_bytes(0, PAGE) };
        Ok(page)
    }

    fn ptr<T>(&self) -> *mut T {
        memory::phys_to_virt(self.0) as *mut T
    }

    /// Снимать копию только после успешного завершения DMA.
    fn snapshot(&self) -> [u8; PAGE] {
        // SAFETY: команда закончилась, страница принадлежит драйверу.
        unsafe { self.ptr::<[u8; PAGE]>().read() }
    }
}

impl Drop for DmaPage {
    fn drop(&mut self) {
        memory::free_frame(self.0);
    }
}

#[derive(Clone, Copy)]
struct Registers {
    base: usize,
    stride: usize,
}

impl Registers {
    fn read(self, offset: usize) -> u32 {
        // SAFETY: смещение внутри отображённого некешируемого BAR.
        unsafe { read_volatile((self.base + offset) as *const u32) }
    }

    fn write(self, offset: usize, value: u32) {
        // SAFETY: смещение внутри отображённого некешируемого BAR.
        unsafe { write_volatile((self.base + offset) as *mut u32, value) }
    }

    fn address(self, offset: usize, phys: u64) {
        self.write(offset, phys as u32);
        self.write(offset + 4, (phys >> 32) as u32);
    }

    fn wait_ready(self, ready: bool, timeout: u64) -> Result<()> {
        let deadline = time::uptime_us() + timeout;
        loop {
            if self.ready_is(ready)? {
                return Ok(());
            }
            if time::uptime_us() >= deadline {
                return Err("controller ready timeout");
            }
            core::hint::spin_loop();
        }
    }

    fn ready_is(self, ready: bool) -> Result<bool> {
        let status = self.read(CSTS);
        if status == u32::MAX || (ready && status & FATAL != 0) {
            return Err("controller unavailable or fatal");
        }
        Ok((status & READY != 0) == ready)
    }
}

struct Queue {
    sq: DmaPage,
    cq: DmaPage,
    id: u16,
    depth: u16,
    tail: u16,
    head: u16,
    phase: bool,
    cid: u16,
    /// DW0 последнего завершения (Set Features: выделенные очереди).
    dw0: u32,
}

impl Queue {
    fn new(id: u16, depth: u16) -> Result<Self> {
        Ok(Self {
            sq: DmaPage::new()?,
            cq: DmaPage::new()?,
            id,
            depth,
            tail: 0,
            head: 0,
            phase: true,
            cid: 0,
            dw0: 0,
        })
    }

    /// Одна команда, ожидание на месте (загрузка, отчёт о сбое). При ошибке
    /// вызывающий прекращает работу с очередью и сбрасывает контроллер.
    fn execute(&mut self, regs: Registers, mut cmd: Sqe) -> Result<()> {
        let request = self.submit(regs, &mut cmd);
        loop {
            if let Poll::Ready(result) = self.complete(regs, &request) {
                return result.map_err(|e| match e {
                    CompletionError::Status => "command failed",
                    CompletionError::Fault(message) => message,
                });
            }
            core::hint::spin_loop();
        }
    }

    /// Команда в полёте или прервана ошибкой (до сброса контроллера):
    /// следующую ставить нельзя.
    fn busy(&self) -> bool {
        self.head != self.tail
    }

    /// Единственная команда очереди: номер — по счётчику.
    fn submit(&mut self, regs: Registers, cmd: &mut Sqe) -> InFlight {
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1);
        cmd[0] |= u32::from(cid) << 16;
        self.push(cmd);
        self.ring(regs);
        InFlight {
            cid,
            opcode: cmd[0] as u8,
            deadline: time::uptime_us() + COMMAND_TIMEOUT_US,
        }
    }

    /// Кладёт команду в очередь; контроллер узнает о ней из [`Self::ring`].
    fn push(&mut self, cmd: &Sqe) {
        // SAFETY: место свободно: команд без ответа меньше, чем мест.
        unsafe { self.sq.ptr::<Sqe>().add(usize::from(self.tail)).write(*cmd) };
        self.tail = (self.tail + 1) % self.depth;
    }

    fn ring(&self, regs: Registers) {
        fence(Ordering::Release);
        let doorbell = DOORBELL + usize::from(self.id) * 2 * regs.stride;
        regs.write(doorbell, u32::from(self.tail));
    }

    /// Следующее завершение: номер очереди, номер команды и состояние вместе
    /// с признаками CRD, M и DNR.
    /// Место контроллеру возвращает [`Self::acknowledge`].
    fn next(&mut self) -> Option<(u16, u16, u16)> {
        // SAFETY: индекс всегда меньше depth, CQE состоит из четырёх dword.
        let cqe = unsafe { self.cq.ptr::<u32>().add(usize::from(self.head) * 4) };
        // SAFETY: контроллер публикует CQE флагом фазы в последнем dword.
        let status = unsafe { cqe.add(3).read_volatile() };
        if (status & (1 << 16) != 0) != self.phase {
            return None;
        }
        fence(Ordering::Acquire);
        // SAFETY: обнаруженная фаза подтверждает публикацию остальных полей.
        let sq = unsafe { cqe.add(2).read_volatile() };
        self.head = (self.head + 1) % self.depth;
        if self.head == 0 {
            self.phase = !self.phase;
        }
        Some((
            (sq >> 16) as u16,
            status as u16,
            (status >> 17) as u16,
        ))
    }

    fn acknowledge(&self, regs: Registers) {
        let doorbell = DOORBELL + (usize::from(self.id) * 2 + 1) * regs.stride;
        regs.write(doorbell, u32::from(self.head));
    }

    fn complete(
        &mut self,
        regs: Registers,
        request: &InFlight,
    ) -> Poll<core::result::Result<(), CompletionError>> {
        if regs.read(CSTS) & FATAL != 0 {
            return Poll::Ready(Err(CompletionError::Fault("controller fatal status")));
        }
        // SAFETY: индекс всегда меньше depth, CQE состоит из четырёх dword.
        let cqe = unsafe { self.cq.ptr::<u32>().add(usize::from(self.head) * 4) };
        // SAFETY: контроллер публикует CQE флагом фазы в последнем dword.
        let status = unsafe { cqe.add(3).read_volatile() };
        if (status & (1 << 16) != 0) != self.phase {
            return if time::uptime_us() >= request.deadline {
                Poll::Ready(Err(CompletionError::Fault("command timeout")))
            } else {
                Poll::Pending
            };
        }
        fence(Ordering::Acquire);
        // SAFETY: обнаруженная фаза подтверждает публикацию остальных полей.
        let sq = unsafe { cqe.add(2).read_volatile() };
        // SAFETY: как выше.
        self.dw0 = unsafe { cqe.read_volatile() };
        if status as u16 != request.cid || (sq >> 16) as u16 != self.id || sq as u16 != self.tail {
            return Poll::Ready(Err(CompletionError::Fault("unexpected completion")));
        }
        self.head = (self.head + 1) % self.depth;
        if self.head == 0 {
            self.phase = !self.phase;
        }
        self.acknowledge(regs);
        if (status >> 17) & 0x7ff != 0 {
            log!(
                "nvme",
                "queue {} opcode {:#04x} failed: CQE DW3={status:#010x}",
                self.id,
                request.opcode
            );
            return Poll::Ready(Err(CompletionError::Status));
        }
        Poll::Ready(Ok(()))
    }
}

fn command(op: u8, nsid: u32, prp1: u64) -> Sqe {
    let mut cmd = [0; 16];
    cmd[0] = u32::from(op);
    cmd[1] = nsid;
    cmd[6] = prp1 as u32;
    cmd[7] = (prp1 >> 32) as u32;
    cmd
}

struct Dma {
    admin: Queue,
    /// Последняя административная команда работающего контроллера.
    admin_flight: Option<InFlight>,
    data: DmaPage,
    io: [Option<IoQueue>; IO_PAIRS],
}

/// Сколько сверх срока ждать, пока просроченную административную команду
/// заметит её владелец: он опрашивает очередь каждую миллисекунду.
const ADMIN_ABANDONED_US: u64 = 1_000_000;

impl Dma {
    /// Свободна ли административная очередь. Команду, которую бросили —
    /// истёк срок или отменена задача, — забирает, как только контроллер на
    /// неё ответит: иначе один поздний ответ закрывал бы очередь (размер
    /// диска, SMART) до сброса контроллера.
    fn admin_free(&mut self, regs: Registers) -> bool {
        if self.admin.busy()
            && let Some(flight) = self.admin_flight
            && time::uptime_us() > flight.deadline + ADMIN_ABANDONED_US
            && !matches!(
                self.admin.complete(regs, &flight),
                Poll::Ready(Err(CompletionError::Fault(_)))
            )
        {
            self.admin_flight = None;
        }
        !self.admin.busy()
    }

    /// Команда свободной очереди ([`Self::admin_free`]).
    fn admin_submit(&mut self, regs: Registers, mut cmd: Sqe) -> InFlight {
        let flight = self.admin.submit(regs, &mut cmd);
        self.admin_flight = Some(flight);
        flight
    }
}

/// Команда очереди ввода-вывода.
#[derive(Clone, Copy)]
struct Slot {
    state: SlotState,
    cid: u16,
    opcode: u8,
    blocks: u8,
    submitted: u64,
    deadline: u64,
    /// Предупреждение о долгом ожидании уже было.
    slow: bool,
    /// Команда без номера и её срок: на случай повтора.
    sqe: Sqe,
    timeout: u64,
    retries: u8,
    #[cfg(feature = "nvme-timeout-test")]
    test_timeout: bool,
}

/// Повторов команды, которую контроллер не выполнил, но и не запретил
/// повторять, не больше; паузы — от 1 мс, вдвое дольше каждый раз.
const RETRIES: u8 = 6;
/// Do Not Retry в состоянии завершения.
const DO_NOT_RETRY: u16 = 1 << 14;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotState {
    Free,
    Busy,
    /// Команда не выполнена, повтор в это время, мкс от старта.
    Later(u64),
    /// Контроллер ответил; `true` — успех. Освобождает владелец.
    Done(bool),
}

impl Slot {
    const FREE: Self = Self {
        state: SlotState::Free,
        cid: 0,
        opcode: 0,
        blocks: 0,
        submitted: 0,
        deadline: 0,
        slow: false,
        sqe: [0; 16],
        timeout: 0,
        retries: 0,
        #[cfg(feature = "nvme-timeout-test")]
        test_timeout: false,
    };
}

struct IoQueue {
    queue: Queue,
    /// Страница синхронного запроса и отчёта о сбое.
    data: DmaPage,
    lists: [DmaPage; LIST_PAGES],
    slots: [Slot; SLOTS],
    /// Сколько гнёзд занимать: команд без ответа меньше глубины очереди.
    usable: usize,
    seq: u16,
    /// Когда снова прочесть регистр состояния.
    check_at: u64,
    /// За сколько микросекунд пришёл последний ответ.
    latency: u64,
    /// Кому-то не хватило гнезда: освободивший его разбудит ждущих.
    starved: bool,
    pauses: Pauses,
}

impl IoQueue {
    fn new(id: u16, depth: u16) -> Result<Self> {
        Ok(Self {
            queue: Queue::new(id, depth)?,
            data: DmaPage::new()?,
            lists: [DmaPage::new()?, DmaPage::new()?],
            slots: [Slot::FREE; SLOTS],
            usable: SLOTS.min(usize::from(depth) - 1),
            seq: 0,
            check_at: 0,
            latency: 0,
            starved: false,
            pauses: Pauses::default(),
        })
    }

    /// Гнездо пачки: последнее — не для неё.
    fn free_slot(&self) -> Option<usize> {
        self.slots[..self.usable - 1]
            .iter()
            .position(|slot| slot.state == SlotState::Free)
    }

    /// Кладёт команду гнезда в очередь; отправляет её [`Queue::ring`].
    fn push(&mut self, index: usize, sqe: Sqe, blocks: usize, timeout: u64) {
        self.send(index, sqe, blocks as u8, timeout, 0);
    }

    fn send(&mut self, index: usize, mut sqe: Sqe, blocks: u8, timeout: u64, retries: u8) {
        let plain = sqe;
        // Номер гнезда и счётчик: ответ на прежнюю команду гнезда не сойдёт
        // за ответ на новую. 0xffff у номера команды особый, его не будет.
        self.seq = (self.seq + 1) % (u16::MAX / SLOTS as u16);
        let cid = self.seq * SLOTS as u16 + index as u16;
        sqe[0] |= u32::from(cid) << 16;
        let now = time::uptime_us();
        self.slots[index] = Slot {
            state: SlotState::Busy,
            cid,
            opcode: sqe[0] as u8,
            blocks,
            submitted: now,
            deadline: now + timeout,
            slow: false,
            sqe: plain,
            timeout,
            retries,
            #[cfg(feature = "nvme-timeout-test")]
            test_timeout: false,
        };
        self.check_at = now + STATUS_CHECK_US;
        self.queue.push(&sqe);
    }

    /// Разбирает пришедшие завершения по гнёздам. Ошибка — контроллер надо
    /// сбросить.
    fn drain(&mut self, regs: Registers) -> Result<()> {
        let now = time::uptime_us();
        self.pauses.look(now);
        let mut seen = false;
        while let Some((sq, cid, status)) = self.queue.next() {
            seen = true;
            let slot = &mut self.slots[usize::from(cid) % SLOTS];
            if sq != self.queue.id || slot.state != SlotState::Busy || slot.cid != cid {
                return Err("unexpected completion");
            }
            #[cfg(feature = "nvme-timeout-test")]
            if slot.test_timeout {
                continue;
            }
            let failed = status & 0x7ff != 0;
            if failed && status & DO_NOT_RETRY == 0 && slot.retries < RETRIES {
                slot.state = SlotState::Later(now + (1000 << slot.retries));
                continue;
            }
            if failed {
                log!(
                    "nvme",
                    "queue {} opcode {:#04x} failed: status {status:#05x}",
                    self.queue.id,
                    slot.opcode
                );
            }
            slot.state = SlotState::Done(!failed);
            self.latency = now.saturating_sub(slot.submitted);
        }
        if seen {
            self.queue.acknowledge(regs);
        }
        for index in 0..SLOTS {
            let slot = self.slots[index];
            if matches!(slot.state, SlotState::Later(at) if now >= at) {
                self.send(index, slot.sqe, slot.blocks, slot.timeout, slot.retries + 1);
                self.queue.ring(regs);
            }
        }
        for slot in &mut self.slots {
            let waited = self.pauses.waited(now, slot.submitted);
            if slot.state == SlotState::Busy && !slot.slow && waited > SLOW_US {
                slot.slow = true;
                crate::blk::report_slow(format_args!("NVMe queue {}", self.queue.id), waited);
            }
            // Срок бывает и короче `timeout` (проверки): тогда он — от постановки.
            let limit = slot.deadline.saturating_sub(slot.submitted);
            if slot.state == SlotState::Busy && waited >= limit {
                #[cfg(feature = "nvme-timeout-test")]
                if slot.test_timeout {
                    return Err("command timeout (test injection)");
                }
                return Err("command timeout");
            }
        }
        if !seen && now >= self.check_at {
            self.check_at = now + STATUS_CHECK_US;
            if regs.read(CSTS) & FATAL != 0 {
                return Err("controller fatal status");
            }
        }
        Ok(())
    }

    /// Список PRP гнезда: адрес для контроллера и для нас.
    fn list(&self, index: usize) -> (u64, *mut u64) {
        const PER_PAGE: usize = PAGE / LIST_BYTES;
        let page = &self.lists[index / PER_PAGE];
        let at = index % PER_PAGE * LIST_BYTES;
        // SAFETY: список гнезда целиком внутри страницы.
        let list = unsafe { page.ptr::<u8>().add(at) };
        (page.0 + at as u64, list.cast())
    }

    fn create_commands(&self, msix: bool) -> [Sqe; 2] {
        let qid = u32::from(self.queue.id);
        let size_and_id = (u32::from(self.queue.depth - 1) << 16) | qid;
        let mut cq = command(0x05, 0, self.queue.cq.0);
        cq[10] = size_and_id;
        cq[11] = if msix {
            (u32::from(IO_VECTOR) << 16) | 3
        } else {
            1
        };
        let mut sq = command(0x01, 0, self.queue.sq.0);
        sq[10] = size_and_id;
        sq[11] = (qid << 16) | 1;
        [cq, sq]
    }
}

fn identify_command(nsid: u32, cns: u32, phys: u64) -> Sqe {
    let mut cmd = command(0x06, nsid, phys);
    cmd[10] = cns;
    cmd
}

fn queue_count_command(pairs: usize) -> Sqe {
    let size = (pairs - 1) as u32;
    let mut count = command(0x09, 0, 0);
    count[10] = 0x07;
    count[11] = (size << 16) | size;
    count
}

struct Controller {
    regs: Registers,
    df: DeviceFunction,
    pci_command: Command,
    reset_timeout: u64,
    dma: Option<Dma>,
    msix: Option<crate::pci_msix::Msix>,
    offline: bool,
    /// Контроллер сбрасывают, но он ещё не подтвердил остановку: до какого
    /// времени буферы прерванных команд держать занятыми ([`Self::quiet`]).
    settling: Option<u64>,
    generation: u64,
    serial: [u8; 20],
    /// Пространство имён каждой роли (индекс — роль, как у `WAITERS`):
    /// после сброса контроллера оно сверяется заново.
    namespaces: [Option<(u32, Namespace)>; IO_PAIRS],
    /// Пары очередей I/O, которые выделил контроллер (Set Features,
    /// Number of Queues). Том EBS на m7i-flex.large даёт две на три роли:
    /// лишние роли делят последнюю очередь.
    granted: usize,
    /// Глубина очередей ввода-вывода.
    io_depth: u16,
    /// Блоков в одной команде (Identify Controller, MDTS).
    max_blocks: usize,
    /// Есть команда Dataset Management (Identify Controller, ONCS).
    discard: bool,
}

impl Controller {
    fn open(root: &mut PciRoot<pci::PortCam>, df: DeviceFunction, pairs: usize) -> Result<Self> {
        let last_doorbell = 2 * pairs + 1;
        let bar0 = |root: &mut PciRoot<pci::PortCam>| {
            root.bar_info(df, 0)
                .ok()
                .flatten()
                .and_then(|bar| bar.memory_address_size())
        };
        // Том EBS за мостом (EC2, m7i-flex): прошивка открыла окно мосту, но
        // BAR контроллера оставила нулевым — как у ENA.
        if bar0(root).is_some_and(|(phys, _)| phys == 0) {
            pci::assign_bars(df);
        }
        let (phys, size) = bar0(root).ok_or("no memory BAR0")?;
        if phys == 0 || size < DOORBELL as u64 + 16 || phys.checked_add(size).is_none() {
            return Err("invalid BAR0");
        }
        let (_, command) = root.get_status_command(df);
        let pci_command =
            (command | Command::MEMORY_SPACE | Command::INTERRUPT_DISABLE) & !Command::BUS_MASTER;
        root.set_command(df, pci_command);
        // Отключаем доставку MSI/MSI-X, оставленную прошивкой, перед опросом.
        let mut access = pci::PortCam;
        for cap in root.capabilities(df).take(48) {
            let mask = match cap.id {
                0x05 => 1 << 16, // MSI Enable
                0x11 => 1 << 31, // MSI-X Enable
                _ => continue,
            };
            access.write_word(df, cap.offset, access.read_word(df, cap.offset) & !mask);
        }
        let mut regs = Registers {
            base: memory::map_mmio(
                phys,
                size.min((DOORBELL + last_doorbell * MAX_DOORBELL_STRIDE + 4) as u64),
            ) as usize,
            stride: 0,
        };
        let cap = u64::from(regs.read(CAP)) | (u64::from(regs.read(CAP + 4)) << 32);
        if cap == u64::MAX || cap & (1 << 37) == 0 || (cap >> 48) & 0xf != 0 {
            return Err("controller needs unsupported command set or page size");
        }
        regs.stride = 4 << ((cap >> 32) & 0xf);
        if (DOORBELL + last_doorbell * regs.stride + 4) as u64 > size {
            return Err("BAR0 does not cover I/O doorbells");
        }
        let entries = u32::from(cap as u16) + 1;
        let depth = entries.min(u32::from(ADMIN_DEPTH)) as u16;
        let io_depth = entries.min(u32::from(IO_DEPTH)) as u16;
        // Гнездо синхронного запроса и хотя бы одно для пачек.
        if io_depth < 3 {
            return Err("queue depth below three");
        }
        let reset_timeout = ((cap >> 24) & 0xff).max(1) * 500_000;
        regs.write(CC, regs.read(CC) & !ENABLE);
        regs.wait_ready(false, reset_timeout)?;
        let dma = Dma {
            admin: Queue::new(ADMIN, depth)?,
            admin_flight: None,
            data: DmaPage::new()?,
            io: [const { None }; IO_PAIRS],
        };
        let entries = u32::from(depth - 1);
        regs.write(AQA, entries | (entries << 16));
        regs.address(ASQ, dma.admin.sq.0);
        regs.address(ACQ, dma.admin.cq.0);
        let msix = crate::pci_msix::Msix::configure(
            root,
            df,
            (phys, size),
            (DOORBELL + last_doorbell * regs.stride + 4) as u64,
            &[(IO_VECTOR, crate::apic::msi_address())],
            crate::apic::NVME_VECTOR,
        );
        if msix.is_none() {
            regs.write(INTMS, u32::MAX);
        }
        log!(
            "nvme",
            "{:02x}:{:02x}.{}: {}",
            df.bus,
            df.device,
            df.function,
            if msix.is_some() {
                "I/O uses MSI-X"
            } else {
                "I/O uses polling"
            }
        );
        let ctrl = Self {
            regs,
            df,
            pci_command,
            reset_timeout,
            dma: Some(dma),
            msix,
            offline: false,
            settling: None,
            generation: 0,
            serial: [0; 20],
            namespaces: [None; IO_PAIRS],
            granted: 0,
            io_depth,
            max_blocks: 1,
            discard: false,
        };
        root.set_command(df, pci_command | Command::BUS_MASTER);
        regs.write(CC, CC_ENABLED);
        regs.wait_ready(true, reset_timeout)?;
        Ok(ctrl)
    }

    fn identify(&mut self, nsid: u32, cns: u32) -> Result<[u8; PAGE]> {
        let dma = self.dma.as_mut().unwrap();
        let cmd = identify_command(nsid, cns, dma.data.0);
        dma.admin.execute(self.regs, cmd)?;
        Ok(dma.data.snapshot())
    }

    fn io(&mut self, index: usize) -> Option<&mut IoQueue> {
        self.dma.as_mut()?.io[index].as_mut()
    }

    /// Пределы из ответа Identify Controller.
    fn learn(&mut self, identify: &[u8; PAGE]) {
        // MDTS: степень двойки страниц, 0 — без предела.
        self.max_blocks = match identify[77] {
            0 => MAX_BLOCKS,
            n => MAX_BLOCKS.min(1 << n.min(16)),
        };
        self.discard = identify[520] & (1 << 2) != 0;
    }

    fn request_io_queues(&mut self, pairs: usize) -> Result<()> {
        let dma = self.dma.as_mut().unwrap();
        dma.admin.execute(self.regs, queue_count_command(pairs))?;
        // DW0: NSQA и NCQA, на единицу меньше выделенного.
        let dw0 = dma.admin.dw0;
        let allocated = (dw0 & 0xffff).min(dw0 >> 16) as usize + 1;
        self.granted = pairs.min(allocated);
        if self.granted < pairs {
            log!(
                "nvme",
                "{:02x}:{:02x}.{}: {} I/O queues for {pairs} disk roles: roles share the last one",
                self.df.bus,
                self.df.device,
                self.df.function,
                self.granted
            );
        }
        Ok(())
    }

    fn create_io_queue(&mut self, index: usize) -> Result<()> {
        let dma = self.dma.as_mut().unwrap();
        let qid = index as u16 + 1;
        // Храним страницы до сброса даже при частично созданной паре.
        let io = dma.io[index].insert(IoQueue::new(qid, self.io_depth)?);
        let [cq, sq] = io.create_commands(self.msix.is_some());
        dma.admin.execute(self.regs, cq)?;
        dma.admin.execute(self.regs, sq)
    }

    #[cfg(feature = "nvme-test")]
    fn read(&mut self, nsid: u32, ns: Namespace, block: u64, queue: usize) -> Result<[u8; PAGE]> {
        if block >= ns.blocks {
            return Err("block beyond namespace");
        }
        let lba = block * u64::from(ns.lbas_per_block);
        let io = self.dma.as_mut().unwrap().io[queue].as_mut().unwrap();
        let mut cmd = command(0x02, nsid, io.data.0);
        cmd[10] = lba as u32;
        cmd[11] = (lba >> 32) as u32;
        cmd[12] = ns.lbas_per_block - 1;
        io.queue.execute(self.regs, cmd)?;
        Ok(io.data.snapshot())
    }

    fn stop(&mut self) -> Result<()> {
        let Some(dma) = self.dma.take() else {
            return Ok(());
        };
        if let Some(msix) = self.msix.take() {
            msix.disable();
        }
        self.regs.write(CC, self.regs.read(CC) & !ENABLE);
        let stopped = self.regs.wait_ready(false, self.reset_timeout);
        PciRoot::new(pci::PortCam).set_command(self.df, self.pci_command);
        if let Err(e) = stopped {
            log!("nvme", "reset failed ({e}); DMA pages retained");
            core::mem::forget(dma);
        }
        stopped
    }

    fn begin_reset(&self) {
        if let Some(msix) = &self.msix {
            msix.mask(true);
        }
        self.regs.write(CC, self.regs.read(CC) & !ENABLE);
        // Буферы прерванных команд — память вызывающих: без bus mastering
        // устройство к ней не обратится, а чтение регистра ждёт записей,
        // которые уже в пути. Эмулятор может дописать начатое и после этого:
        // буферы освобождает `quiet`.
        let mut root = PciRoot::new(pci::PortCam);
        root.set_command(self.df, self.pci_command);
        let _ = root.get_status_command(self.df);
    }

    /// Команды, прерванные сбросом, к памяти больше не обращаются:
    /// контроллер остановился (`CSTS.RDY = 0`) или пропал с шины. Не
    /// остановился за [`SETTLE_US`] — остаётся запрет DMA в PCI.
    fn quiet(&mut self) -> bool {
        let Some(until) = self.settling else {
            return true;
        };
        let now = time::uptime_us();
        // Настоящий контроллер останавливается не сразу, а QEMU — внутри
        // записи в CC.
        #[cfg(feature = "nvme-timeout-test")]
        if now + SETTLE_US < until + TEST_SETTLE_US {
            return false;
        }
        if self.regs.ready_is(false) == Ok(false) {
            if now < until {
                return false;
            }
            log!(
                "nvme",
                "ERROR: {:02x}:{:02x}.{}: the controller did not stop in {} s, its DMA is disabled",
                self.df.bus,
                self.df.device,
                self.df.function,
                SETTLE_US / 1_000_000
            );
        }
        #[cfg(feature = "nvme-timeout-test")]
        log!("nvme", "test: the controller has stopped, buffers released");
        self.settling = None;
        true
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if self.offline && self.regs.ready_is(false) != Ok(true) {
            // Последний потребитель ушёл во время восстановления.
            // Исполнитель не должен ждать сброса при удалении задачи.
            if let Some(msix) = self.msix.take() {
                msix.disable();
            }
            if let Some(dma) = self.dma.take() {
                core::mem::forget(dma);
            }
            return;
        }
        let _ = self.stop();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Namespace {
    lbas_per_block: u32,
    sectors: u64,
    blocks: u64,
    identifiers: [u8; 24],
}

impl Namespace {
    fn parse(data: &[u8; PAGE]) -> Option<Self> {
        let flbas = data[26];
        let format = usize::from((flbas & 0xf) | ((flbas & 0x60) >> 1));
        if format > usize::from(data[25]) || data[29] & 7 != 0 {
            return None;
        }
        let entry = 128 + 4 * format;
        if data[entry..entry + 2] != [0, 0] {
            return None;
        }
        let lbas_per_block = match data[entry + 2] {
            9 => 8,
            12 => 1,
            _ => return None,
        };
        let nsze = u64::from_le_bytes(data[..8].try_into().unwrap());
        let blocks = nsze / u64::from(lbas_per_block);
        (blocks != 0).then_some(Self {
            lbas_per_block,
            sectors: nsze,
            blocks,
            identifiers: data[104..128].try_into().unwrap(), // NGUID, EUI-64
        })
    }

    /// То же пространство имён, что `old`, и не меньше: диск у провайдера
    /// могли увеличить.
    fn continues(&self, old: &Self) -> bool {
        self.lbas_per_block == old.lbas_per_block
            && self.identifiers == old.identifiers
            && self.sectors >= old.sectors
    }
}

#[derive(Clone)]
pub struct Disk {
    ctrl: Arc<IrqMutex<Controller>>,
    nsid: u32,
    namespace: Namespace,
    range: gpt::Range,
    queue: usize,
    waiter: usize,
}

struct Target<'a> {
    /// PCI-адрес; `*` — любой: контроллер ищется по `ident` (EC2: адрес
    /// тома EBS зависит от типа машины и слота, на m7i-flex — `23:00.0`).
    bdf: &'a str,
    ident: Ident<'a>,
    nsid: u32,
    format: bool,
    /// Диск новый, но отдаёт шум вместо нулей (том EBS): перед разметкой его
    /// начало и конец обнуляются, если на них нет ничего, кроме шума.
    fresh: bool,
    guid: Option<[u8; 16]>,
}

/// Чем контроллер подтверждает, что он тот самый.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ident<'a> {
    /// Серийный номер (у тома EBS — его ID без дефиса, `vol0123…`).
    Serial(&'a str),
    /// Имя устройства EBS из настроек запуска машины (`ebs sdf`): одно
    /// назначение подходит любому тому, подключённому под этим именем, в том
    /// числе после замены машины.
    Ebs(&'a str),
}

/// Модель контроллера тома EBS в Identify Controller.
const EBS_MODEL: &str = "Amazon Elastic Block Store";
/// Имя устройства EBS — в области производителя Identify Controller
/// (байты 3072..3104, как читает `ebsnvme-id` Amazon Linux), `sdf` или `/dev/sdf`.
const EBS_DEVICE: core::ops::Range<usize> = 3072..3104;

fn identify_text(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes)
        .unwrap_or("")
        .trim_end_matches([' ', '\0'])
}

impl Ident<'_> {
    /// Совпадает ли контроллер по ответу Identify Controller.
    fn matches(&self, identify: &[u8; PAGE]) -> bool {
        match *self {
            Ident::Serial(serial) => identify_text(&identify[4..24]) == serial,
            Ident::Ebs(name) => {
                identify_text(&identify[24..64]) == EBS_MODEL
                    && identify_text(&identify[EBS_DEVICE]).trim_start_matches("/dev/") == name
            }
        }
    }
}

impl<'a> Target<'a> {
    /// BDF (или `*`), серийный номер (или `ebs ИМЯ`), NSID и режим
    /// (mount/format/new), по одному полю на строку.
    fn parse(config: &'a [u8]) -> Result<Self> {
        let mut lines = core::str::from_utf8(config)
            .map_err(|_| "invalid NVMe disk config")?
            .lines();
        let bdf = lines.next().ok_or("missing PCI address")?.trim();
        let serial = lines.next().ok_or("missing controller serial")?.trim();
        let ident = match serial.strip_prefix("ebs ") {
            Some(name) => {
                let name = name.trim().trim_start_matches("/dev/");
                if name.is_empty()
                    || name.len() > EBS_DEVICE.len()
                    || !name.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err("invalid EBS device name");
                }
                Ident::Ebs(name)
            }
            None => Ident::Serial(serial),
        };
        let nsid: u32 = lines
            .next()
            .and_then(|line| line.trim().parse().ok())
            .filter(|&n| n != 0 && n != u32::MAX)
            .ok_or("invalid NSID")?;
        let (format, fresh) = match lines.next().map(str::trim) {
            Some("mount") => (false, false),
            Some("format") => (true, false),
            Some("new") => (true, true),
            _ => return Err("expected mount, format or new"),
        };
        let guid = lines
            .next()
            .map(|line| {
                let guid = line
                    .trim()
                    .strip_prefix("gpt ")
                    .ok_or("expected gpt PARTUUID")?;
                gpt::parse_guid(guid).ok_or("invalid GPT partition GUID")
            })
            .transpose()?;
        if serial.is_empty() || serial.len() > 20 || lines.next().is_some() {
            return Err("invalid NVMe disk config");
        }
        Ok(Self {
            bdf,
            ident,
            nsid,
            format,
            fresh,
            guid,
        })
    }

    fn open(&self, shared: Option<&Disk>, pairs: usize, waiter: usize) -> Result<(Disk, bool)> {
        let (ctrl, namespace, queue) = if let Some(disk) = shared {
            let mut ctrl = disk.ctrl.lock();
            let granted = ctrl.granted;
            let io = &ctrl.dma.as_ref().unwrap().io;
            // Свободная выделенная очередь, иначе — последняя созданная:
            // запросы различаются по id, занятая очередь — повтор.
            let (queue, create) = match io[..granted].iter().position(Option::is_none) {
                Some(queue) => (queue, true),
                None => (
                    io.iter()
                        .rposition(Option::is_some)
                        .ok_or("no NVMe I/O queue")?,
                    false,
                ),
            };
            let namespace = self.configure(&mut ctrl, waiter, queue, create, None)?;
            (disk.ctrl.clone(), namespace, queue)
        } else {
            let (df, _) = pci::devices()
                .into_iter()
                .find(|(df, info)| {
                    (info.class, info.subclass, info.prog_if) == (1, 8, 2)
                        && alloc::format!("{:02x}:{:02x}.{}", df.bus, df.device, df.function)
                            == self.bdf
                })
                .ok_or("NVMe controller not found at configured PCI address")?;
            let mut ctrl = Controller::open(&mut PciRoot::new(pci::PortCam), df, pairs)?;
            let namespace = self.configure(&mut ctrl, waiter, 0, true, Some(pairs))?;
            let ctrl = Arc::new(IrqMutex::new("nvme", ctrl));
            smart::monitor(&ctrl, df);
            (ctrl, namespace, 0)
        };
        let mut disk = Disk {
            ctrl,
            nsid: self.nsid,
            namespace,
            range: gpt::Range {
                start: 0,
                blocks: namespace.blocks,
            },
            queue,
            waiter,
        };
        if let Some(guid) = self.guid {
            disk.range = gpt::find(&disk, guid)?;
            log!(
                "nvme",
                "{} ns {}: GPT partition at block {}, {} blocks",
                self.bdf,
                self.nsid,
                disk.range.start,
                disk.range.blocks
            );
        }
        if self.fresh {
            self.prepare(&disk);
        }
        Ok((disk, self.format))
    }

    /// Режим `new`. Что бы ни вышло, решает владелец роли: размечает он
    /// только пустой диск.
    fn prepare(&self, disk: &Disk) {
        use wsos_store::fresh::{Fresh, prepare};
        let name = format_args!("{} ns {}", self.bdf, self.nsid);
        match prepare(&mut crate::blk::Device::Nvme(disk.clone())) {
            Ok(Fresh::Cleared) => log!("nvme", "{name}: new disk with noise instead of zeros: cleared"),
            // Уже размечен или пуст.
            Ok(Fresh::Zero | Fresh::Used(0)) => {}
            Ok(Fresh::Used(at)) => log!(
                "nvme",
                "WARNING: {name}: not a new disk, there is data in block {at}: left alone"
            ),
            Err(e) => log!("nvme", "WARNING: {name}: cannot check whether the disk is new: {e:?}"),
        }
    }

    fn configure(
        &self,
        ctrl: &mut Controller,
        role: usize,
        queue: usize,
        create: bool,
        pairs: Option<usize>,
    ) -> Result<Namespace> {
        let identify = ctrl.identify(0, 1)?;
        if !self.ident.matches(&identify) {
            return Err(match self.ident {
                Ident::Serial(_) => "NVMe controller serial mismatch",
                Ident::Ebs(_) => "NVMe controller is not the configured EBS device",
            });
        }
        let namespace = Namespace::parse(&ctrl.identify(self.nsid, 0)?)
            .ok_or("inactive namespace or unsupported LBA format")?;
        if let Some(pairs) = pairs {
            ctrl.request_io_queues(pairs)?;
        }
        if create {
            ctrl.create_io_queue(queue)?;
        }
        ctrl.serial.copy_from_slice(&identify[4..24]);
        ctrl.learn(&identify);
        ctrl.namespaces[role] = Some((self.nsid, namespace));
        log!(
            "nvme",
            "{} ns {}: I/O queue {}{}, {} blocks",
            self.bdf,
            self.nsid,
            queue + 1,
            if create { "" } else { " (shared)" },
            namespace.blocks
        );
        Ok(namespace)
    }
}

/// Отсутствие назначения позволяет использовать прежний выбор virtio.
/// Ошибка явного назначения запрещает подстановку другого диска.
pub type Selection = Option<Result<(Disk, bool)>>;

#[cfg(feature = "nvme-hardware-irq-test")]
static USER_IRQ_DISK: IrqMutex<Option<Disk>> = IrqMutex::new("NVMe hardware IRQ test disk", None);

#[cfg(feature = "nvme-hardware-irq-test")]
pub fn set_user_irq_disk(primary: &Selection, peer: &Selection) {
    *USER_IRQ_DISK.lock() = [primary, peer].into_iter().find_map(|selection| {
        selection
            .as_ref()?
            .as_ref()
            .ok()
            .map(|(disk, _)| disk.clone())
    });
}

#[cfg(feature = "nvme-hardware-irq-test")]
pub fn queue_user_irq() {
    let Some(disk) = USER_IRQ_DISK.lock().take() else {
        return;
    };
    let generation = disk
        .start_sync(Op::Read, 0, None)
        .expect("NVMe hardware IRQ test read failed")
        .expect("NVMe hardware IRQ test queue busy");
    assert!(
        disk.ctrl.lock().msix.is_some(),
        "NVMe hardware IRQ test requires MSI-X"
    );
    let mask = 1 << (crate::apic::NVME_VECTOR - 0x20);
    let deadline = time::uptime_us() + 50_000;
    while crate::apic::pending_state().1 & mask == 0 {
        assert!(
            time::uptime_us() < deadline,
            "NVMe hardware IRQ did not enter LAPIC IRR"
        );
        core::hint::spin_loop();
    }
    while disk.poll_sync(Op::Read, generation, None).is_pending() {
        core::hint::spin_loop();
    }
}

pub fn select_boot_disks() -> [Selection; IO_PAIRS] {
    let mut targets = [
        "storage/nvme-data",
        "storage/nvme-releases",
        "storage/nvme-site",
        "storage/nvme-mirror",
        "storage/nvme-releases-mirror",
        "storage/nvme-files",
        "storage/nvme-db",
    ]
    .map(|name| crate::secrets::get(name).map(Target::parse));
    // Адрес `*` — контроллер с нужным серийным номером или именем EBS; дальше
    // назначение работает как с явным адресом (общий контроллер, конфликты).
    let mut found: alloc::vec::Vec<(Ident<'static>, &'static str)> = alloc::vec::Vec::new();
    for entry in targets.iter_mut() {
        let Some(Ok(target)) = entry else { continue };
        if target.bdf != "*" {
            continue;
        }
        let bdf = match found.iter().find(|(ident, _)| *ident == target.ident) {
            Some((_, bdf)) => Some(*bdf),
            None => find_controller(target.ident).inspect(|bdf| found.push((target.ident, bdf))),
        };
        match bdf {
            Some(bdf) => target.bdf = bdf,
            None => {
                *entry = Some(Err(
                    "no NVMe controller matches the configured serial or EBS device",
                ))
            }
        }
    }
    if let Some(Ok(target)) = &targets[SITE_WAITER]
        && target.format
    {
        targets[SITE_WAITER] = Some(Err("NVMe site requires mount mode"));
    }
    match (&targets[0], &targets[3]) {
        (None, Some(_)) => targets[3] = Some(Err("NVMe mirror requires an explicit /data disk")),
        (Some(Ok(data)), Some(Ok(mirror))) if data.bdf == mirror.bdf => {
            targets[3] = Some(Err(
                "NVMe mirror requires a different controller than /data",
            ));
        }
        _ => {}
    }
    match (&targets[1], &targets[4]) {
        (None, Some(_)) => {
            targets[4] = Some(Err(
                "NVMe release mirror requires an explicit releases disk",
            ))
        }
        (Some(Ok(first)), Some(Ok(second))) if first.bdf == second.bdf => {
            targets[4] = Some(Err("NVMe release mirror requires a different controller"));
        }
        _ => {}
    }
    let mut conflict = [None; IO_PAIRS];
    for (index, entry) in targets.iter().enumerate() {
        let Some(Ok(target)) = entry else { continue };
        for (other_index, entry) in targets.iter().enumerate().skip(index + 1) {
            let Some(Ok(other)) = entry else { continue };
            if target.bdf == other.bdf
                && target.nsid == other.nsid
                && (target.guid.is_none() || other.guid.is_none() || target.guid == other.guid)
            {
                let error = if (index, other_index) == (0, 1) {
                    "NVMe namespace assigned to both /data and releases"
                } else if other_index == SITE_WAITER {
                    "NVMe namespace assigned to both the site and a writable disk role"
                } else if other_index >= FILES_WAITER {
                    "NVMe namespace assigned to /files or /db and another disk role"
                } else {
                    "NVMe namespace assigned to the mirror and another disk role"
                };
                conflict[index] = Some(error);
                conflict[other_index] = Some(error);
            }
        }
    }

    let mut selected: [Selection; IO_PAIRS] = [const { None }; IO_PAIRS];
    for (index, entry) in targets.iter().enumerate() {
        selected[index] = entry.as_ref().map(|entry| {
            let target = entry.as_ref().map_err(|error| *error)?;
            if let Some(error) = conflict[index] {
                return Err(error);
            }
            let matching = targets.iter().enumerate().filter(|(i, candidate)| {
                conflict[*i].is_none()
                    && candidate.as_ref().is_some_and(|entry| {
                        entry.as_ref().is_ok_and(|other| target.bdf == other.bdf)
                    })
            });
            let shared = matching
                .clone()
                .find_map(|(i, _)| selected[i].as_ref()?.as_ref().ok().map(|(disk, _)| disk));
            target.open(shared, matching.count(), index)
        });
    }
    selected
}

/// PCI-адрес контроллера NVMe, который `ident` признаёт своим. Каждый
/// контроллер включается на время Identify и выключается снова.
fn find_controller(ident: Ident<'_>) -> Option<&'static str> {
    let candidates = pci::devices()
        .into_iter()
        .filter(|(_, info)| (info.class, info.subclass, info.prog_if) == (1, 8, 2));
    for (df, _) in candidates {
        let bdf = alloc::format!("{:02x}:{:02x}.{}", df.bus, df.device, df.function);
        let matched = Controller::open(&mut PciRoot::new(pci::PortCam), df, 1)
            .and_then(|mut ctrl| ctrl.identify(0, 1))
            .map(|identify| ident.matches(&identify));
        match matched {
            Ok(true) => {
                log!("nvme", "{bdf}: matches the configured disk");
                return Some(alloc::boxed::Box::leak(bdf.into_boxed_str()));
            }
            Ok(false) => {}
            Err(e) => log!("nvme", "{bdf}: skipped while searching ({e})"),
        }
    }
    None
}

impl Disk {
    pub fn blocks(&self) -> u64 {
        self.range.blocks
    }

    /// Спрашивает контроллер о размере: диск мог вырасти. Раздел GPT
    /// остаётся прежним: его границы меняет владелец диска.
    pub async fn rescan(&mut self) -> core::result::Result<(), Error> {
        let deadline = time::uptime_us() + COMMAND_TIMEOUT_US;
        let (generation, request) = loop {
            {
                let mut ctrl = self.ctrl.lock();
                if ctrl.offline {
                    return Err(Error::Io);
                }
                let (regs, generation) = (ctrl.regs, ctrl.generation);
                let dma = ctrl.dma.as_mut().ok_or(Error::Io)?;
                // Опрос SMART — той же очередью.
                if dma.admin_free(regs) {
                    let cmd = identify_command(self.nsid, 0, dma.data.0);
                    break (generation, dma.admin_submit(regs, cmd));
                }
            }
            if time::uptime_us() >= deadline {
                return Err(Error::Io);
            }
            crate::timer::sleep_ms(1).await;
        };
        let data = loop {
            {
                let mut ctrl = self.ctrl.lock();
                if ctrl.offline || ctrl.generation != generation {
                    return Err(Error::Io);
                }
                let regs = ctrl.regs;
                let dma = ctrl.dma.as_mut().ok_or(Error::Io)?;
                match dma.admin.complete(regs, &request) {
                    Poll::Ready(Ok(())) => break dma.data.snapshot(),
                    Poll::Ready(Err(CompletionError::Status)) => return Err(Error::Io),
                    Poll::Ready(Err(CompletionError::Fault(error))) => {
                        log!("nvme", "cannot read the namespace size: {error}");
                        return Err(Error::Io);
                    }
                    Poll::Pending => {}
                }
            }
            crate::timer::sleep_ms(1).await;
        };
        let now = Namespace::parse(&data)
            .filter(|now| now.continues(&self.namespace))
            .ok_or(Error::Invalid("namespace geometry changed"))?;
        if self.range.start == 0 && self.range.blocks == self.namespace.blocks {
            self.range.blocks = now.blocks;
        }
        self.namespace = now;
        Ok(())
    }

    pub fn can_discard(&self) -> bool {
        self.ctrl.lock().discard
    }

    /// Сообщает диску о ненужных блоках: Dataset Management, Deallocate.
    pub async fn discard(&self, ranges: &[(u64, u64)]) -> core::result::Result<(), Error> {
        let per = u64::from(self.namespace.lbas_per_block);
        for part in ranges.chunks(DISCARD_RANGES) {
            let mut list = crate::blk::Frame::new().ok_or(Error::NoMemory)?;
            for (out, (start, n)) in list.bytes().as_chunks_mut::<16>().0.iter_mut().zip(part) {
                let lbas = u32::try_from(n * per).map_err(|_| Error::Invalid("long range"))?;
                out[..4].fill(0);
                out[4..8].copy_from_slice(&lbas.to_le_bytes());
                out[8..].copy_from_slice(&((start + self.range.start) * per).to_le_bytes());
            }
            self.run(Op::Discard, &mut [(part.len() as u64, list)], SPIN_US)
                .await?;
        }
        Ok(())
    }

    pub fn idle(&self) -> bool {
        self.ctrl.try_lock().is_some_and(|ctrl| {
            !ctrl.offline
                && ctrl.dma.as_ref().unwrap().io[self.queue]
                    .as_ref()
                    .is_some_and(|io| io.slots.iter().all(|s| s.state == SlotState::Free))
        })
    }

    /// Забрать контроллер у кода, прерванного сбоем ядра: сброс и пустые
    /// очереди (административная и своя) в той же памяти.
    ///
    /// # Safety
    /// Прерванный код не продолжится, дальше — только
    /// [`Self::request_seized`] и сброс машины.
    pub unsafe fn seize(&self) -> bool {
        // SAFETY: см. контракт.
        let ctrl = unsafe { self.ctrl.seize() };
        recovery::seize(ctrl, self.queue).is_ok()
    }

    /// Запись блока (`Some`) или сброс кэша (`None`) на забранном контроллере,
    /// опросом.
    ///
    /// # Safety
    /// После удачного [`Self::seize`].
    pub unsafe fn request_seized(&self, write: Option<(u64, &[u8; PAGE])>) -> bool {
        // SAFETY: см. контракт.
        let ctrl = unsafe { self.ctrl.seize() };
        let regs = ctrl.regs;
        let Some(io) = ctrl
            .dma
            .as_mut()
            .and_then(|dma| dma.io[self.queue].as_mut())
        else {
            return false;
        };
        let sqe = match write {
            Some((block, _)) if block >= self.blocks() => return false,
            Some((block, data)) => {
                // SAFETY: контроллер не занят, страница принадлежит драйверу.
                unsafe { io.data.ptr::<[u8; PAGE]>().write(*data) };
                self.command(Op::Write, block, 1, [io.data.0, 0])
            }
            None => self.command(Op::Flush, 0, 1, [0, 0]),
        };
        io.queue.execute(regs, sqe).is_ok()
    }

    /// Команда над `count` блоками диска с `block`; `prp` — адреса данных. У
    /// `Discard` данные — список участков, а `block` — их число.
    fn command(&self, op: Op, block: u64, count: usize, prp: [u64; 2]) -> Sqe {
        let opcode = match op {
            Op::Flush => 0x00,
            Op::Write => 0x01,
            Op::Read => 0x02,
            Op::Discard => 0x09,
        };
        let mut sqe = command(opcode, self.nsid, prp[0]);
        sqe[8] = prp[1] as u32;
        sqe[9] = (prp[1] >> 32) as u32;
        if op == Op::Discard {
            sqe[10] = block as u32 - 1;
            sqe[11] = 1 << 2; // Deallocate
        } else if op != Op::Flush {
            let lba = (block + self.range.start) * u64::from(self.namespace.lbas_per_block);
            sqe[10] = lba as u32;
            sqe[11] = (lba >> 32) as u32;
            sqe[12] = count as u32 * self.namespace.lbas_per_block - 1;
        }
        sqe
    }

    /// Разбирает завершения своей очереди; сбой контроллера — сброс.
    fn drain(&self, ctrl: &mut Controller) -> core::result::Result<(), Error> {
        let regs = ctrl.regs;
        let io = ctrl.io(self.queue).ok_or(Error::Io)?;
        if let Err(message) = io.drain(regs) {
            log!("nvme", "ns {}: {message}; controller offline", self.nsid);
            recovery::start(&self.ctrl, ctrl);
            crate::metrics::VOL_ERRORS.inc();
            return Err(Error::Io);
        }
        Ok(())
    }

    /// Ставит синхронный запрос; `None` — его гнездо занято. Возвращает
    /// поколение контроллера для [`Self::poll_sync`].
    fn start_sync(
        &self,
        op: Op,
        block: u64,
        write: Option<&[u8; PAGE]>,
    ) -> core::result::Result<Option<u64>, Error> {
        if op != Op::Flush && block >= self.blocks() {
            return Err(Error::Invalid("block beyond the disk"));
        }
        let mut ctrl = self.ctrl.lock();
        if ctrl.offline {
            return Err(Error::Io);
        }
        self.drain(&mut ctrl)?;
        let (regs, generation) = (ctrl.regs, ctrl.generation);
        let io = ctrl.io(self.queue).ok_or(Error::Io)?;
        let slot = io.usable - 1;
        if io.slots[slot].state != SlotState::Free {
            return Ok(None);
        }
        let mut page = io.data.0;
        if let Some(src) = write {
            // SAFETY: гнездо свободно, страница принадлежит драйверу.
            unsafe { io.data.ptr::<[u8; PAGE]>().write(*src) };
        } else if op == Op::Flush {
            page = 0;
        }
        let sqe = self.command(op, block, 1, [page, 0]);
        io.push(slot, sqe, 1, COMMAND_TIMEOUT_US);
        io.queue.ring(regs);
        if op == Op::Write {
            crate::crash::busy_disk_test();
        }
        Ok(Some(generation))
    }

    fn poll_sync(
        &self,
        op: Op,
        generation: u64,
        read: Option<&mut [u8; PAGE]>,
    ) -> Poll<core::result::Result<(), Error>> {
        let mut ctrl = self.ctrl.lock();
        if ctrl.offline || ctrl.generation != generation {
            return Poll::Ready(Err(Error::Io));
        }
        if let Err(e) = self.drain(&mut ctrl) {
            return Poll::Ready(Err(e));
        }
        let io = ctrl.io(self.queue).unwrap();
        let slot = io.usable - 1;
        let SlotState::Done(ok) = io.slots[slot].state else {
            return Poll::Pending;
        };
        io.slots[slot].state = SlotState::Free;
        if !ok {
            crate::metrics::VOL_ERRORS.inc();
            return Poll::Ready(Err(Error::Io));
        }
        if let Some(out) = read {
            *out = io.data.snapshot();
        }
        self.count(op, 1);
        Poll::Ready(Ok(()))
    }

    fn count(&self, op: Op, blocks: u64) {
        if self.waiter == SITE_WAITER {
            return;
        }
        crate::blk::count(op, blocks);
    }

    /// Запрос с ожиданием на месте (загрузка, отчёт о сбое).
    pub fn sync(
        &self,
        op: Op,
        block: u64,
        write: Option<&[u8; PAGE]>,
        mut read: Option<&mut [u8; PAGE]>,
    ) -> core::result::Result<(), Error> {
        let generation = loop {
            if let Some(generation) = self.start_sync(op, block, write)? {
                break generation;
            }
            core::hint::spin_loop();
        };
        loop {
            if let Poll::Ready(result) = self.poll_sync(op, generation, read.as_deref_mut()) {
                return result;
            }
            core::hint::spin_loop();
        }
    }

    /// Выполняет `op` над всеми `items`: в очереди сразу столько команд,
    /// сколько можно, порядок не задан. Возврат — когда завершились все;
    /// первая ошибка останавливает постановку новых. Брошенная пачка
    /// дожидается своих команд в `Drop`. Быстрого диска на месте ждёт не
    /// дольше `spin_us`.
    pub async fn run<B: BlockBuf>(
        &self,
        op: Op,
        items: &mut [(u64, B)],
        spin_us: u64,
    ) -> core::result::Result<(), Error> {
        let mut batch = Batch::new(self, op);
        let mut next = 0;
        while next < items.len() || batch.slots != 0 {
            if batch.step(items, &mut next) == Step::Odd {
                self.run_odd(op, &mut items[next])?;
                next += 1;
                crate::user::yield_now().await;
                continue;
            }
            if batch.slots == 0 {
                if let Some(error) = batch.error.take() {
                    return Err(error);
                }
                if next == items.len() {
                    break;
                }
            }
            let room = batch.error.is_none() && next < items.len();
            // Быстрый диск (локальный SSD, QEMU) отвечает за десятки
            // микросекунд: подождать на месте дешевле, чем засыпать.
            let until = time::uptime_us() + spin_us;
            let mut ready = batch.ready(room);
            while !ready && batch.fast && time::uptime_us() < until {
                core::hint::spin_loop();
                ready = batch.ready(room);
            }
            if ready {
                // Уступка и здесь: иначе длинная запись держала бы исполнитель.
                crate::user::yield_now().await;
            } else {
                batch.wait(room).await;
            }
        }
        Ok(())
    }

    /// Как [`Self::run`], но с ожиданием на месте: до загрузки программ (чтение
    /// выпуска, тома). Сетевой диск отвечает за сотни микросекунд, и по одному
    /// блоку за раз 50 МиБ читались бы секунды.
    pub fn sync_batch<B: BlockBuf>(
        &self,
        op: Op,
        items: &mut [(u64, B)],
    ) -> core::result::Result<(), Error> {
        if op == Op::Discard {
            return Err(Error::Invalid("discard is asynchronous"));
        }
        let mut batch = Batch::new(self, op);
        batch.limit_us = ON_THE_SPOT_US;
        let mut next = 0;
        loop {
            let odd = batch.step(items, &mut next) == Step::Odd;
            if batch.slots == 0 {
                if let Some(error) = batch.error.take() {
                    return Err(error);
                }
                if next == items.len() {
                    return Ok(());
                }
            }
            // Гнёзда могут держать готовые команды чужих задач: пока ядро ждёт
            // здесь, их никто не заберёт. Гнездо `sync` от них не зависит.
            if odd || batch.slots == 0 {
                self.run_odd(op, &mut items[next])?;
                next += 1;
            }
            core::hint::spin_loop();
        }
    }

    /// Блок в буфере, который контроллеру не отдать (адрес не кратен четырём):
    /// через страницу драйвера.
    fn run_odd<B: BlockBuf>(
        &self,
        op: Op,
        (block, buf): &mut (u64, B),
    ) -> core::result::Result<(), Error> {
        match op {
            Op::Read => self.sync(op, *block, None, Some(buf.bytes())),
            _ => self.sync(op, *block, Some(buf.bytes()), None),
        }
    }
}

#[derive(PartialEq, Eq)]
enum Step {
    /// Поставлено всё, на что хватило места.
    Queued,
    /// Следующий блок — для [`Disk::run_odd`].
    Odd,
}

/// Команды одного [`Disk::run`]. Контроллер читает и пишет буферы вызывающего:
/// `Drop` ждёт ответов, а если их нет — сбрасывает контроллер.
struct Batch<'a> {
    disk: &'a Disk,
    op: Op,
    /// Поколение контроллера, которому отданы команды.
    generation: Option<u64>,
    /// Занятые гнёзда, по биту.
    slots: u32,
    error: Option<Error>,
    /// Прошлый ответ пришёл быстро.
    fast: bool,
    /// Срок ответа на команду: у пачки, которую ждут на месте, короче.
    limit_us: u64,
    id: u64,
    waiting: bool,
}

impl<'a> Batch<'a> {
    fn new(disk: &'a Disk, op: Op) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            disk,
            op,
            generation: None,
            slots: 0,
            error: None,
            fast: false,
            limit_us: PATIENCE_US,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            waiting: false,
        }
    }

    /// Номера гнёзд набора.
    fn indices(slots: u32) -> impl Iterator<Item = usize> {
        (0..SLOTS).filter(move |i| slots & 1 << i != 0)
    }

    /// Забирает завершённые команды. `false` — контроллер сброшен: ответов не
    /// будет, а гнёзда пачка держит, пока он не остановится.
    fn collect(&mut self, ctrl: &mut Controller) -> bool {
        let lost = ctrl.offline || self.generation.is_some_and(|g| g != ctrl.generation);
        if lost || self.disk.drain(ctrl).is_err() {
            self.error.get_or_insert(Error::Io);
            if ctrl.quiet() {
                self.slots = 0;
            }
            return false;
        }
        self.generation = Some(ctrl.generation);
        let io = ctrl.io(self.disk.queue).unwrap();
        self.fast = io.latency <= SPIN_US;
        for index in Self::indices(self.slots) {
            let slot = &mut io.slots[index];
            let SlotState::Done(ok) = slot.state else {
                continue;
            };
            slot.state = SlotState::Free;
            self.slots &= !(1 << index);
            if ok {
                self.disk.count(self.op, u64::from(slot.blocks));
            } else {
                crate::metrics::VOL_ERRORS.inc();
                self.error.get_or_insert(Error::Io);
            }
            if core::mem::take(&mut io.starved) {
                // Ждущие гнезда проснутся, как от прерывания.
                IRQ_PENDING.store(true, Ordering::Release);
            }
        }
        true
    }

    /// Забирает готовое и ставит следующие команды.
    fn step<B: BlockBuf>(&mut self, items: &mut [(u64, B)], next: &mut usize) -> Step {
        let mut ctrl = self.disk.ctrl.lock();
        if !self.collect(&mut ctrl) || self.error.is_some() {
            return Step::Queued;
        }
        let (regs, max_blocks) = (ctrl.regs, ctrl.max_blocks);
        let io = ctrl.io(self.disk.queue).unwrap();
        let mut step = Step::Queued;
        let mut queued = false;
        while *next < items.len() && self.slots.count_ones() < BATCH_SLOTS {
            let Some(slot) = io.free_slot() else {
                io.starved = true;
                break;
            };
            match self.command(io, slot, &mut items[*next..], max_blocks) {
                Ok(Some((sqe, blocks))) => {
                    io.push(slot, sqe, blocks, self.limit_us);
                    #[cfg(feature = "nvme-timeout-test")]
                    if self.injected_timeout(&mut items[*next..*next + blocks]) {
                        io.slots[slot].test_timeout = true;
                        io.slots[slot].deadline = time::uptime_us() + COMMAND_TIMEOUT_US;
                    }
                    self.slots |= 1 << slot;
                    *next += blocks;
                    queued = true;
                }
                Ok(None) => {
                    step = Step::Odd;
                    break;
                }
                Err(error) => {
                    self.error = Some(error);
                    break;
                }
            }
        }
        if queued {
            io.queue.ring(regs);
            if self.op == Op::Write {
                crate::crash::busy_disk_test();
            }
        }
        step
    }

    /// Команда для начала `items`: соседние блоки в целых страницах идут
    /// вместе. `None` — буфер контроллеру не отдать.
    fn command<B: BlockBuf>(
        &self,
        io: &IoQueue,
        slot: usize,
        items: &mut [(u64, B)],
        max_blocks: usize,
    ) -> core::result::Result<Option<(Sqe, usize)>, Error> {
        let whole = PAGE as u64;
        let phys = |virt| memory::virt_to_phys(virt).expect("disk buffer is not mapped");
        let first = items[0].0;
        if self.op == Op::Flush {
            return Ok(Some((self.disk.command(self.op, 0, 1, [0, 0]), 1)));
        }
        let virt = items[0].1.bytes().as_ptr() as u64;
        if self.op == Op::Discard {
            debug_assert!(virt.is_multiple_of(whole));
            let sqe = self.disk.command(self.op, first, 1, [phys(virt), 0]);
            return Ok(Some((sqe, 1)));
        }
        let left = self.disk.blocks().saturating_sub(first);
        if left == 0 {
            return Err(Error::Invalid("block beyond the disk"));
        }
        if !virt.is_multiple_of(4) {
            return Ok(None);
        }
        let mut prp = [phys(virt), 0];
        if !virt.is_multiple_of(whole) {
            // Блок на двух страницах: вторая — с начала.
            prp[1] = phys(virt.next_multiple_of(whole));
            return Ok(Some((self.disk.command(self.op, first, 1, prp), 1)));
        }
        let (list_phys, list) = io.list(slot);
        let limit = left.min(max_blocks as u64) as usize;
        let mut blocks = 1;
        for (block, buf) in items.iter_mut().take(limit).skip(1) {
            let virt = buf.bytes().as_ptr() as u64;
            if *block != first + blocks as u64 || !virt.is_multiple_of(whole) {
                break;
            }
            let page = phys(virt);
            prp[1] = if blocks == 1 { page } else { list_phys };
            // SAFETY: блоков не больше MAX_BLOCKS, гнездо свободно.
            unsafe { list.add(blocks - 1).write(page) };
            blocks += 1;
        }
        Ok(Some((
            self.disk.command(self.op, first, blocks, prp),
            blocks,
        )))
    }

    /// Один раз за загрузку запись с меткой теста остаётся без ответа.
    #[cfg(feature = "nvme-timeout-test")]
    fn injected_timeout<B: BlockBuf>(&self, items: &mut [(u64, B)]) -> bool {
        self.op == Op::Write
            && self.disk.waiter == 0
            && crate::secrets::get("storage/nvme-timeout-test") == Some(b"inject once\n")
            && items
                .iter_mut()
                .any(|(_, buf)| buf.bytes().starts_with(b"WS-OS NVMe fsync\n\0"))
            && !INJECTED.swap(true, Ordering::Relaxed)
    }

    /// Есть что забрать или — при `room` — куда поставить.
    fn ready(&self, room: bool) -> bool {
        let mut ctrl = self.disk.ctrl.lock();
        if ctrl.offline
            || self.generation != Some(ctrl.generation)
            || self.disk.drain(&mut ctrl).is_err()
        {
            return self.slots == 0 || ctrl.quiet();
        }
        let io = ctrl.io(self.disk.queue).unwrap();
        if Self::indices(self.slots).any(|i| matches!(io.slots[i].state, SlotState::Done(_))) {
            return true;
        }
        if !room || self.slots.count_ones() >= BATCH_SLOTS {
            return false;
        }
        let free = io.free_slot().is_some();
        io.starved |= !free;
        free
    }

    /// Ждёт [`Self::ready`]: прерывания, а без него — раз в миллисекунду.
    async fn wait(&mut self, room: bool) {
        let mut tick = core::pin::pin!(crate::timer::sleep_ms(1));
        poll_fn(|cx| {
            if self.ready(room) {
                return Poll::Ready(());
            }
            self.waiting = true;
            {
                let mut waiters = WAITERS.lock();
                match waiters.iter_mut().find(|(id, _)| *id == self.id) {
                    Some((_, waker)) if waker.will_wake(cx.waker()) => {}
                    Some((_, waker)) => *waker = cx.waker().clone(),
                    None => waiters.push((self.id, cx.waker().clone())),
                }
            }
            // IRQ между проверкой CQ и регистрацией останется в IRQ_PENDING.
            // Срок команды и сбой контроллера прерывания не дают: их видит
            // проверка по таймеру.
            // Хост мог отнять процессор на миллисекунду и дольше: новый срок
            // истёк до опроса и не взведён. Без цикла пачку никто бы не
            // разбудил, если диск молчит.
            while tick.as_mut().poll(cx).is_ready() {
                tick.set(crate::timer::sleep_ms(1));
                #[cfg(feature = "nvme-timeout-test")]
                if INJECTED.load(Ordering::Relaxed) && !STOLEN.swap(true, Ordering::Relaxed) {
                    time::spin_us(2_000);
                }
            }
            Poll::Pending
        })
        .await;
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if self.waiting {
            WAITERS.lock().retain(|(id, _)| *id != self.id);
        }
        // Срок самой команды длинный: здесь ждёт всё ядро.
        let until = time::uptime_us() + CANCEL_WAIT_US;
        while self.slots != 0 {
            let mut ctrl = self.disk.ctrl.lock();
            if self.collect(&mut ctrl) && self.slots != 0 && time::uptime_us() >= until {
                log!(
                    "nvme",
                    "cancelled request got no answer; controller offline"
                );
                recovery::start(&self.disk.ctrl, &mut ctrl);
            }
            drop(ctrl);
            core::hint::spin_loop();
        }
    }
}

/// Пачки на настоящей очереди: отмена, синхронный запрос посреди чужой
/// команды, склейка соседних блоков, глубина и буферы не по границе страницы.
#[cfg(feature = "nvme-test")]
fn probe_batches(disk: &Disk, hash: u64) -> Result<()> {
    use crate::blk::Frame;
    use alloc::boxed::Box;

    struct Shifted(Box<[u8; 2 * PAGE]>, usize);
    impl BlockBuf for Shifted {
        fn bytes(&mut self) -> &mut [u8; PAGE] {
            (&mut self.0[self.1..][..PAGE]).try_into().unwrap()
        }
    }

    /// Доводит пачку до конца; возвращает наибольшее число команд в полёте.
    fn finish<B: BlockBuf>(
        batch: &mut Batch<'_>,
        items: &mut [(u64, B)],
        mut next: usize,
    ) -> Result<u32> {
        let mut deepest = batch.slots.count_ones();
        loop {
            if batch.step(items, &mut next) == Step::Odd {
                batch
                    .disk
                    .run_odd(batch.op, &mut items[next])
                    .map_err(|_| "unaligned request failed")?;
                next += 1;
            }
            deepest = deepest.max(batch.slots.count_ones());
            if batch.error.is_some() {
                return Err("batch failed");
            }
            if batch.slots == 0 && next == items.len() {
                return Ok(deepest);
            }
            core::hint::spin_loop();
        }
    }

    let mut page = Box::new([0; PAGE]);
    {
        let mut items = [(0, Frame::new().ok_or("no memory")?)];
        let mut batch = Batch::new(disk, Op::Read);
        batch.step(&mut items, &mut 0);
        if batch.slots == 0 {
            return Err("cannot start cancelled read");
        }
    }
    disk.sync(Op::Read, 0, None, Some(&mut page))
        .map_err(|_| "read after cancellation failed")?;
    if wsos_store::hash(0, &page[..]) != hash {
        return Err("read after cancellation mismatch");
    }
    log!("nvme", "read after cancellation passed");

    let blocks = disk.blocks().min(256);
    let mut expected = Vec::new();
    for block in 0..blocks {
        disk.sync(Op::Read, block, None, Some(&mut page))
            .map_err(|_| "baseline read failed")?;
        expected.push(wsos_store::hash(0, &page[..]));
    }
    if blocks > 1 {
        let mut items = [(0, Frame::new().ok_or("no memory")?)];
        let mut batch = Batch::new(disk, Op::Read);
        let mut next = 0;
        batch.step(&mut items, &mut next);
        disk.sync(Op::Read, 1, None, Some(&mut page))
            .map_err(|_| "synchronous read on busy queue failed")?;
        if wsos_store::hash(0, &page[..]) != expected[1] {
            return Err("overlapping synchronous read mismatch");
        }
        finish(&mut batch, &mut items, next)?;
        if wsos_store::hash(0, items[0].1.data()) != hash {
            return Err("pending read lost its completion or data");
        }
        log!("nvme", "synchronous read preserved the pending read");
    }
    // Подряд — крупными командами, задом наперёд — по блоку на команду.
    for reversed in [false, true] {
        let mut items = Vec::new();
        for i in 0..blocks {
            let block = if reversed { blocks - 1 - i } else { i };
            items.push((block, Frame::new().ok_or("no memory")?));
        }
        let deepest = finish(&mut Batch::new(disk, Op::Read), &mut items, 0)?;
        if !items
            .iter()
            .all(|(block, data)| wsos_store::hash(0, data.data()) == expected[*block as usize])
        {
            return Err("batch read mismatch");
        }
        log!(
            "nvme",
            "batch of {blocks} blocks{}: up to {deepest} commands at once",
            if reversed { " in reverse" } else { "" }
        );
    }
    let mut items = Vec::new();
    for (block, shift) in (0..blocks.min(16)).zip([0, 16, 1, PAGE - 4].into_iter().cycle()) {
        items.push((block, Shifted(Box::new([0; 2 * PAGE]), shift)));
    }
    finish(&mut Batch::new(disk, Op::Read), &mut items, 0)?;
    for (block, data) in &mut items {
        if wsos_store::hash(0, data.bytes()) != expected[*block as usize] {
            return Err("unaligned read mismatch");
        }
    }
    log!("nvme", "unaligned buffers passed");
    let mut items = Vec::new();
    for block in 0..blocks {
        items.push((block, Frame::new().ok_or("no memory")?));
    }
    disk.sync_batch(Op::Read, &mut items)
        .map_err(|_| "polled batch failed")?;
    if !items
        .iter()
        .all(|(block, data)| wsos_store::hash(0, data.data()) == expected[*block as usize])
    {
        return Err("polled batch mismatch");
    }
    if disk.sync_batch(Op::Read, &mut [(disk.blocks(), Frame::new().ok_or("no memory")?)]).is_ok() {
        return Err("polled batch read beyond the disk");
    }
    log!("nvme", "polled batch passed");
    Ok(())
}

#[cfg(feature = "nvme-test")]
fn probe(mut ctrl: Controller) -> Result<usize> {
    let identify = ctrl.identify(0, 1)?;
    ctrl.learn(&identify);
    let active = ctrl.identify(0, 2)?;
    ctrl.request_io_queues(2)?;
    ctrl.create_io_queue(0)?;
    ctrl.create_io_queue(1)?;
    let expect_irq = ctrl.msix.is_some();
    let mut count = 0;
    let mut sample = None;
    let mut previous = 0;
    for entry in active.chunks_exact(4) {
        let nsid = u32::from_le_bytes(entry.try_into().unwrap());
        if nsid == 0 {
            break;
        }
        if nsid <= previous || nsid == u32::MAX {
            return Err("invalid active namespace list");
        }
        previous = nsid;
        let Some(ns) = Namespace::parse(&ctrl.identify(nsid, 0)?) else {
            log!("nvme", "ns {nsid}: unsupported LBA format");
            continue;
        };
        let lba_size = PAGE / ns.lbas_per_block as usize;
        log!(
            "nvme",
            "ns {nsid}: {lba_size}-byte LBA, {} blocks",
            ns.blocks
        );
        for block in 0..ns.blocks.min(2) {
            // Последний контрольный запрос к NSID 2 идёт через вторую
            // очередь. Первая получает достаточно команд для оборота CQ.
            let queue = usize::from(nsid == 2 && block == 1);
            let irqs_before = IRQS.load(Ordering::Relaxed);
            let bytes = ctrl.read(nsid, ns, block, queue)?;
            if expect_irq {
                check_interrupt(irqs_before, queue)?;
            }
            let hash = wsos_store::hash(0, &bytes);
            if sample.is_none() {
                sample = Some((nsid, ns, hash));
            }
            log!("nvme", "ns {nsid}: block {block}, hash {hash:016x}");
        }
        count += 1;
    }
    if let Some((nsid, namespace, hash)) = sample {
        let disk = Disk {
            ctrl: Arc::new(IrqMutex::new("nvme", ctrl)),
            nsid,
            namespace,
            range: gpt::Range {
                start: 0,
                blocks: namespace.blocks,
            },
            queue: 0,
            waiter: 0,
        };
        probe_batches(&disk, hash)?;
        disk.ctrl.lock().stop()?;
    } else {
        ctrl.stop()?;
    }
    Ok(count)
}

#[cfg(feature = "nvme-test")]
fn check_interrupt(irqs_before: u64, queue: usize) -> Result<()> {
    struct TestWake(AtomicBool);
    impl alloc::task::Wake for TestWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let wake = Arc::new(TestWake(AtomicBool::new(false)));
    WAITERS.lock().push((0, Waker::from(wake.clone())));
    // При ранней загрузке CPU маскирует IRQ. Разрешаем доставку
    // ожидающего MSI-X и передаём событие тому же коду, что и исполнитель.
    x86_64::instructions::interrupts::enable();
    let deadline = time::uptime_us() + 10_000;
    while IRQS.load(Ordering::Relaxed) == irqs_before && time::uptime_us() < deadline {
        core::hint::spin_loop();
    }
    x86_64::instructions::interrupts::disable();
    poll_interrupt();
    WAITERS.lock().clear();
    if !wake.0.load(Ordering::Relaxed) {
        return Err("MSI-X did not wake the waiter");
    }
    log!("nvme", "MSI-X woke the waiter for I/O queue {}", queue + 1);
    Ok(())
}

#[cfg(feature = "nvme-test")]
pub fn smoke_test() -> bool {
    let mut count = 0;
    let mut root = PciRoot::new(pci::PortCam);
    for (df, info) in pci::devices() {
        if (info.class, info.subclass, info.prog_if) != (1, 8, 2) {
            continue;
        }
        let result = Controller::open(&mut root, df, 2).and_then(probe);
        match result {
            Ok(namespaces) => count += namespaces,
            Err(e) => {
                log!(
                    "nvme",
                    "{:02x}:{:02x}.{}: {e}",
                    df.bus,
                    df.device,
                    df.function
                );
                return false;
            }
        }
    }
    log!("nvme", "readable namespaces: {count}");
    count != 0
}
