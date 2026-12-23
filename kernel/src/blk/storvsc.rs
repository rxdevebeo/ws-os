//! Драйвер storvsc (фича `drv-storvsc`): диски контроллеров SCSI на шине
//! VMBus — Hyper-V и Azure. Шина и канал — `vmbus.rs`, формат пакетов и
//! команд — крейт `hyperv`. Без фичи — `off/storvsc.rs`.
//!
//! У контроллера [`SLOTS`] мест для запросов, у каждого свой буфер на 256 КиБ:
//! данные копируются. Хост видит только эти буферы, а не память ядра, и ответ,
//! опоздавший или пришедший брошенной задаче, ничего не портит.
//!
//! Сбросить контроллер Hyper-V нельзя: хост обязан ответить на каждый запрос.
//! Поэтому задача ждёт ответа без срока, как в Linux. Срок есть только у того, кто
//! ждёт на месте ([`ON_THE_SPOT_US`]): ошибка владельцу, но место остаётся занятым, и новых запросов контроллер не берёт, пока хост не ответит на
//! старые: иначе опоздавшая запись легла бы поверх более новой.
//!
//! Ответы забирает исполнитель ([`poll`]) по прерыванию шины или тику; любой
//! ждущий забирает ответы для всех.

use super::{Device, Found, ON_THE_SPOT_US, Op, SLOW_US};
use crate::sync::IrqMutex;
use crate::{metrics, time, vmbus};
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Poll, Waker};
use wsos_hyperv::ring::{Kind, Range, Received};
use wsos_hyperv::scsi::{self, Address, Capacity, Command, Control, Direction, Outcome};
use wsos_hyperv::{PAGE, class};
use wsos_store::{BLOCK, BlockBuf, Error};

const SLOTS: usize = 8;
/// Страниц в буфере места: столько Hyper-V принимает в одной команде.
const SLOT_PAGES: usize = 64;
/// Страниц в кольце канала.
const RING_FRAMES: u64 = 5;
/// Срок, который называется хосту.
const HOST_TIMEOUT_S: u32 = 60;
/// Повторов команды, которую диск отложил, не больше; паузы — от 1 мс, вдвое
/// дольше каждый раз.
const RETRIES: u32 = 10;
const TARGETS: u8 = 2;

static CONTROLLERS: IrqMutex<Vec<Controller>> = IrqMutex::new("storvsc", Vec::new());
/// Есть хотя бы один контроллер: без них [`poll`] лок не берёт.
static PRESENT: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Io,
    /// Диск не знает команды.
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    /// Место занято, запрос ещё не отправлен.
    Reserved,
    InFlight,
    /// Диск отложил команду: снова отправить в этот момент, мкс.
    Later(u64),
    /// Ответ для владельца: байт передано.
    Done(Result<u32, Fault>),
    /// Владелец ушёл, не дождавшись; место освободит ответ хоста.
    Abandoned,
    /// Владелец получил ошибку, хост ещё не ответил.
    Lost,
}

struct Slot {
    memory: vmbus::Shared,
    state: State,
    /// Номер запроса у хоста: младший байт — место, выше — счётчик.
    id: u64,
    command: Command,
    to: Address,
    since: u64,
    /// Срок ответа, мкс; `None` — ждать, сколько понадобится.
    limit: Option<u64>,
    /// Предупреждение о долгом ожидании уже было.
    slow: bool,
    retries: u32,
}

struct Controller {
    channel: vmbus::Channel,
    slots: Vec<Slot>,
    next_id: u64,
    /// Канал отозван или кольцо испорчено: диски контроллера пропали.
    dead: bool,
    waiters: Vec<Waker>,
}

impl Controller {
    fn lost(&self) -> bool {
        self.slots.iter().any(|s| s.state == State::Lost)
    }

    /// Свободное место. Пока в полёте брошенная запись, мест нет: она не
    /// должна лечь на диск после более новой.
    fn free(&self) -> Option<usize> {
        let write = |s: &Slot| s.state == State::Abandoned && s.command.direction == Direction::Out;
        if self.slots.iter().any(write) {
            return None;
        }
        self.slots.iter().position(|s| s.state == State::Free)
    }

    fn add_slot(&mut self) -> bool {
        let Some(memory) = vmbus::Shared::new(SLOT_PAGES as u64) else {
            return false;
        };
        self.slots.push(Slot {
            memory,
            state: State::Free,
            id: 0,
            command: Command::flush(),
            to: Address { target: 0, lun: 0 },
            since: 0,
            limit: None,
            slow: false,
            retries: 0,
        });
        true
    }

    /// Отправляет команду места `index` (первый раз или повторно).
    fn start(&mut self, index: usize) -> Result<(), Fault> {
        let slot = &mut self.slots[index];
        slot.id = self.next_id << 8 | index as u64;
        self.next_id += 1;
        let bytes = slot.command.bytes as usize;
        assert!(bytes <= SLOT_PAGES * PAGE);
        let first = slot.memory.phys / PAGE as u64;
        let frames: [u64; SLOT_PAGES] = core::array::from_fn(|i| first + i as u64);
        let range = [Range {
            bytes: bytes as u32,
            offset: 0,
            frames: &frames[..bytes.div_ceil(PAGE)],
        }];
        let kind = match slot.command.direction {
            Direction::None => Kind::Request,
            Direction::In | Direction::Out => Kind::Direct(&range),
        };
        let packet = slot.command.packet(slot.to, HOST_TIMEOUT_S);
        match self.channel.send(kind, slot.id, &packet) {
            Ok(()) => {
                slot.state = State::InFlight;
                Ok(())
            }
            Err(e) => {
                log!("storvsc", "ERROR: cannot send a command: {e:?}");
                Err(Fault::Io)
            }
        }
    }

    /// Забирает ответы хоста, повторяет отложенное, следит за сроками.
    fn collect(&mut self) {
        if self.dead {
            return;
        }
        let mut changed = false;
        let mut buffer = [0; 512];
        loop {
            let (id, outcome) = match self.channel.receive(&mut buffer) {
                Ok(None) => break,
                Ok(Some(packet)) => match packet.kind {
                    Received::Completion { transaction } => (transaction, packet.payload),
                    _ if scsi::is_rescan(packet.payload) => {
                        log!("storvsc", "the host has changed the disks of a controller");
                        continue;
                    }
                    other => {
                        log!("storvsc", "skipped packet {other:?}");
                        continue;
                    }
                },
                Err(e) => {
                    log!("storvsc", "ERROR: incoming ring: {e:?}");
                    self.die();
                    return;
                }
            };
            changed |= self.answered(id, outcome);
        }
        if self.channel.gone() {
            log!("storvsc", "ERROR: a controller is gone");
            self.die();
            return;
        }
        let now = time::uptime_us();
        for index in 0..self.slots.len() {
            let slot = &mut self.slots[index];
            let waited = now.saturating_sub(slot.since);
            let expired = slot.limit.is_some_and(|limit| waited > limit);
            let waits = matches!(slot.state, State::InFlight | State::Abandoned);
            if waits && waited > SLOW_US && !slot.slow {
                slot.slow = true;
                super::report_slow(format_args!("storvsc"), waited);
            }
            match slot.state {
                State::InFlight | State::Abandoned if expired => {
                    log!(
                        "storvsc",
                        "ERROR: no answer in {} s; the disks of the controller are off until the host answers",
                        ON_THE_SPOT_US / 1_000_000
                    );
                    // Ошибку владелец увидит по состоянию места.
                    slot.state = State::Lost;
                    changed = true;
                }
                State::Later(at) if now >= at => {
                    if let Err(fault) = self.start(index) {
                        self.slots[index].state = State::Done(Err(fault));
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        if changed {
            self.wake();
        }
    }

    /// Ответ на запрос `id`. `true` — для ждущих что-то изменилось.
    fn answered(&mut self, id: u64, payload: &[u8]) -> bool {
        let slot = self.slots.get_mut(id as usize & 0xff).filter(|s| s.id == id);
        let sent = |s: &&mut Slot| matches!(s.state, State::InFlight | State::Abandoned | State::Lost);
        let Some(slot) = slot.filter(sent) else {
            log!("storvsc", "answer to an unknown request {id:#x}");
            return false;
        };
        if slot.state == State::Abandoned {
            slot.state = State::Free;
            return true;
        }
        if slot.state == State::Lost {
            slot.state = State::Free;
            if !self.lost() {
                log!("storvsc", "the host has answered the late requests, the disks are back");
                metrics::BLK_REVIVED.inc();
            }
            return true;
        }
        let completion = scsi::completion(payload);
        let outcome = completion.and_then(|(_, payload)| scsi::outcome(&slot.command, payload));
        // Общий статус пакета у выполненной команды должен быть нулём. Пока это
        // не видели на настоящих хостах, он не отказ, а счётчик: ложный отказ
        // отключил бы исправные диски.
        if let (Some((status, _)), Some(Outcome::Done(_))) = (completion, outcome)
            && status != 0
        {
            if metrics::STORVSC_ODD_STATUS.get() == 0 {
                log!(
                    "storvsc",
                    "WARNING: packet status {status:#x} for a command that succeeded (metric storvsc_odd_status)"
                );
            }
            metrics::STORVSC_ODD_STATUS.inc();
        }
        let delay = match outcome {
            Some(Outcome::Attention) => Some(0),
            Some(Outcome::Busy) => Some(1000 << slot.retries),
            _ => None,
        };
        if let Some(delay) = delay
            && slot.retries < RETRIES
        {
            slot.retries += 1;
            slot.state = State::Later(time::uptime_us() + delay);
            return false;
        }
        slot.state = State::Done(match outcome {
            Some(Outcome::Done(moved)) => Ok(moved),
            Some(Outcome::Unsupported) => Err(Fault::Unsupported),
            other => {
                let Address { target, lun } = slot.to;
                log!("storvsc", "ERROR: target {target} LUN {lun}: {other:?}");
                Err(Fault::Io)
            }
        });
        true
    }

    /// Дисков контроллера больше нет: все ждущие получают ошибку.
    fn die(&mut self) {
        self.dead = true;
        metrics::BLK_RESETS.inc();
        for slot in &mut self.slots {
            if matches!(slot.state, State::InFlight | State::Later(_)) {
                slot.state = State::Done(Err(Fault::Io));
            }
        }
        self.wake();
    }

    fn wake(&mut self) {
        for waker in self.waiters.drain(..) {
            waker.wake();
        }
    }
}

/// Из исполнителя, на каждой итерации.
pub fn poll() {
    if !PRESENT.load(Ordering::Acquire) {
        return;
    }
    CONTROLLERS.with(|controllers| controllers.iter_mut().for_each(Controller::collect));
}

/// Задача ждёт ответа хоста.
pub fn waiting() -> bool {
    PRESENT.load(Ordering::Acquire)
        && CONTROLLERS.with(|controllers| controllers.iter().any(|c| !c.waiters.is_empty()))
}

fn with<R>(controller: usize, f: impl FnOnce(&mut Controller) -> R) -> R {
    CONTROLLERS.with(|controllers| f(&mut controllers[controller]))
}

/// Занятое место. `Drop` ответа не ждёт (на CPU 0 это были бы секунды): место
/// остаётся за запросом до ответа хоста ([`State::Abandoned`]).
struct Request {
    controller: usize,
    slot: usize,
}

impl Request {
    /// `None` — свободных мест нет.
    fn reserve(controller: usize) -> Result<Option<Self>, Fault> {
        with(controller, |c| {
            if c.dead || c.lost() {
                return Err(Fault::Io);
            }
            let Some(slot) = c.free() else {
                return Ok(None);
            };
            c.slots[slot].state = State::Reserved;
            Ok(Some(Self { controller, slot }))
        })
    }

    /// Буфер места: писать — до [`Self::start`], читать — после
    /// [`Self::result`].
    fn data(&mut self) -> &mut [u8; SLOT_PAGES * PAGE] {
        let at = with(self.controller, |c| {
            let slot = &c.slots[self.slot];
            assert!(matches!(slot.state, State::Reserved | State::Done(_)));
            slot.memory.at::<[u8; SLOT_PAGES * PAGE]>(0).cast_mut()
        });
        // SAFETY: место наше, запроса в полёте нет: буфер больше никому не
        // виден. Хост мог бы писать в него и теперь, но он может и всё
        // остальное: байты без смысла, типы это допускают.
        unsafe { &mut *at }
    }

    fn start(&mut self, to: Address, command: Command) -> Result<(), Fault> {
        with(self.controller, |c| {
            if c.dead {
                return Err(Fault::Io);
            }
            let slot = &mut c.slots[self.slot];
            (slot.to, slot.command, slot.retries) = (to, command, 0);
            slot.since = time::uptime_us();
            (slot.limit, slot.slow) = (Some(ON_THE_SPOT_US), false);
            c.start(self.slot)
        })?;
        if command.direction == Direction::Out {
            crate::crash::busy_disk_test();
        }
        Ok(())
    }

    /// Владелец ждёт ответа задачей, а не на месте: срока нет.
    fn unhurried(&mut self) {
        with(self.controller, |c| c.slots[self.slot].limit = None);
    }

    /// Результат, если он есть: меньше байт, чем просили, — ошибка.
    fn result(&mut self) -> Option<Result<(), Fault>> {
        with(self.controller, |c| {
            c.collect();
            let slot = &c.slots[self.slot];
            match slot.state {
                State::Done(Ok(moved)) if moved == slot.command.bytes => Some(Ok(())),
                State::Done(Ok(moved)) => {
                    log!("storvsc", "ERROR: {moved} bytes instead of {}", slot.command.bytes);
                    Some(Err(Fault::Io))
                }
                State::Done(Err(fault)) => Some(Err(fault)),
                State::Lost => Some(Err(Fault::Io)),
                _ => None,
            }
        })
    }

    /// Опрос до ответа.
    fn wait(&mut self) -> Result<(), Fault> {
        loop {
            if let Some(result) = self.result() {
                return result;
            }
            core::hint::spin_loop();
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        with(self.controller, |c| {
            c.collect();
            let state = &mut c.slots[self.slot].state;
            match *state {
                State::InFlight => *state = State::Abandoned,
                // Освободится по ответу хоста.
                State::Lost | State::Abandoned => {}
                _ => *state = State::Free,
            }
            c.wake();
        });
    }
}

#[derive(Clone)]
pub struct StorvscDisk {
    controller: usize,
    to: Address,
    /// Секторов в блоке тома.
    per_block: u32,
    blocks: u64,
    /// Блоков в одной команде, не больше.
    per_command: usize,
    /// Диск знает SYNCHRONIZE CACHE.
    flushes: bool,
}

fn error(fault: Fault) -> Error {
    metrics::VOL_ERRORS.inc();
    match fault {
        Fault::Io => Error::Io,
        Fault::Unsupported => Error::Invalid("command is not supported by the disk"),
    }
}

fn count(op: Op, blocks: usize) {
    match op {
        Op::Read => metrics::VOL_READS.add(blocks as u64),
        Op::Write => metrics::VOL_WRITES.add(blocks as u64),
        Op::Flush => metrics::VOL_FLUSHES.inc(),
        Op::Discard => {}
    }
}

impl StorvscDisk {
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// Команда над `count` блоками с `block`.
    fn command(&self, op: Op, block: u64, count: usize) -> Result<Command, Error> {
        let (bytes, sectors) = ((count * BLOCK) as u32, count as u32 * self.per_block);
        let make = match op {
            Op::Flush => return Ok(Command::flush()),
            Op::Read => Command::read,
            Op::Write => Command::write,
            Op::Discard => return Err(Error::Invalid("no discard")),
        };
        if block.checked_add(count as u64).is_none_or(|end| end > self.blocks) {
            return Err(Error::Invalid("block beyond the disk"));
        }
        Ok(make(block * u64::from(self.per_block), sectors, bytes))
    }

    /// Один запрос опросом, без кучи: загрузка и отчёт о сбое. Место занято
    /// другими — ждёт их ответов.
    fn polled(&self, op: Op, block: u64, fill: impl FnOnce(&mut [u8]), take: impl FnOnce(&[u8])) -> Result<(), Error> {
        if op == Op::Flush && !self.flushes {
            return Ok(());
        }
        let command = self.command(op, block, 1)?;
        let since = time::uptime_us();
        let mut request = loop {
            match Request::reserve(self.controller).map_err(error)? {
                Some(request) => break request,
                // Все места — у задач, а они ждут без срока.
                None if time::uptime_us() - since > ON_THE_SPOT_US => return Err(error(Fault::Io)),
                None => with(self.controller, Controller::collect),
            }
        };
        fill(&mut request.data()[..BLOCK]);
        request.start(self.to, command).map_err(error)?;
        request.wait().map_err(error)?;
        take(&request.data()[..BLOCK]);
        count(op, 1);
        Ok(())
    }

    pub fn read(&self, block: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        self.polled(Op::Read, block, |_| {}, |data| buf.copy_from_slice(data))
    }

    pub fn write(&self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        self.polled(Op::Write, block, |data| data.copy_from_slice(buf), |_| {})
    }

    pub fn flush(&self) -> Result<(), Error> {
        self.polled(Op::Flush, 0, |_| {}, |_| {})
    }

    /// Никто не прерван посреди работы с контроллером: отчёт о сбое можно
    /// писать. Запросы в полёте не мешают, их ответы разберёт опрос.
    pub fn idle(&self) -> bool {
        CONTROLLERS.try_lock().is_some()
    }

    /// Спрашивает размер: диск могли увеличить. Уменьшение не принимается.
    pub async fn rescan(&mut self) -> Result<(), Error> {
        let mut request = loop {
            match Request::reserve(self.controller).map_err(error)? {
                Some(request) => break request,
                None => crate::timer::sleep_ms(1).await,
            }
        };
        request.start(self.to, Command::capacity()).map_err(error)?;
        request.unhurried();
        let result = loop {
            match request.result() {
                Some(result) => break result,
                None => crate::timer::sleep_ms(1).await,
            }
        };
        result.map_err(error)?;
        let capacity = request.data().first_chunk().and_then(Capacity::parse);
        match capacity {
            Some(c) if c.sector * self.per_block == BLOCK as u32 => {
                self.blocks = self.blocks.max(c.blocks);
                Ok(())
            }
            _ => Err(Error::Invalid("disk geometry changed")),
        }
    }

    /// Пачка с ожиданием опросом (до загрузки программ).
    pub fn sync_batch<B: BlockBuf>(&self, op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
        let mut batch = Batch::new(self, op, items, false);
        let mut since = time::uptime_us();
        while !batch.step() {
            // Срок своих запросов — у них самих, здесь — ожидание места.
            if !batch.active.is_empty() {
                since = time::uptime_us();
            } else if time::uptime_us() - since > ON_THE_SPOT_US {
                return Err(error(Fault::Io));
            }
            core::hint::spin_loop();
        }
        batch.finish()
    }

    /// Пачка: сразу столько команд, сколько есть мест. `spin_us` — сколько
    /// ждать ответа на месте, прежде чем отдать процессор.
    pub async fn run<B: BlockBuf>(
        &self,
        op: Op,
        items: &mut [(u64, B)],
        spin_us: u64,
    ) -> Result<(), Error> {
        let mut batch = Batch::new(self, op, items, true);
        while !batch.step() {
            let until = time::uptime_us() + spin_us;
            while !batch.ready() && time::uptime_us() < until {
                core::hint::spin_loop();
            }
            if batch.ready() {
                // Быстрый диск: исполнителю — хотя бы круг на шаг.
                crate::user::yield_now().await;
                continue;
            }
            poll_fn(|cx| {
                if batch.ready() {
                    return Poll::Ready(());
                }
                // Исполнитель один, и ответы забирает он же: между проверкой
                // и записью ничего не произойдёт.
                with(self.controller, |c| {
                    if !c.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                        c.waiters.push(cx.waker().clone());
                    }
                });
                Poll::Pending
            })
            .await;
        }
        batch.finish()
    }
}

struct Batch<'a, B> {
    disk: &'a StorvscDisk,
    op: Op,
    items: &'a mut [(u64, B)],
    next: usize,
    /// Запросы в полёте: первый элемент и число.
    active: Vec<(Request, usize, usize)>,
    error: Option<Error>,
    unhurried: bool,
}

impl<'a, B: BlockBuf> Batch<'a, B> {
    fn new(disk: &'a StorvscDisk, op: Op, items: &'a mut [(u64, B)], unhurried: bool) -> Self {
        let skip = op == Op::Flush && !disk.flushes;
        let next = if skip { items.len() } else { 0 };
        Self { disk, op, items, next, active: Vec::new(), error: None, unhurried }
    }

    /// Забирает ответы, ставит новые запросы; `true` — пачка закончена. После
    /// первой ошибки новых запросов нет.
    fn step(&mut self) -> bool {
        let mut at = 0;
        while at < self.active.len() {
            let Some(result) = self.active[at].0.result() else {
                at += 1;
                continue;
            };
            let (mut request, first, len) = self.active.swap_remove(at);
            match result {
                Ok(()) => {
                    count(self.op, len);
                    if self.op == Op::Read {
                        let blocks = request.data().as_chunks::<BLOCK>().0;
                        for ((_, buf), data) in self.items[first..first + len].iter_mut().zip(blocks) {
                            buf.bytes().copy_from_slice(data);
                        }
                    }
                }
                Err(fault) => {
                    self.error.get_or_insert(error(fault));
                }
            }
        }
        while self.error.is_none() && self.next < self.items.len() {
            match self.submit() {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => self.error = Some(e),
            }
        }
        self.active.is_empty() && (self.next == self.items.len() || self.error.is_some())
    }

    /// Один запрос над соседними блоками; `false` — нет места.
    fn submit(&mut self) -> Result<bool, Error> {
        let Some(mut request) = Request::reserve(self.disk.controller).map_err(error)? else {
            return Ok(false);
        };
        let rest = &mut self.items[self.next..];
        let len = match self.op {
            Op::Read | Op::Write => {
                let follows = |pair: &&[(u64, B)]| pair[0].0.checked_add(1) == Some(pair[1].0);
                1 + rest.windows(2).take(self.disk.per_command - 1).take_while(follows).count()
            }
            Op::Flush | Op::Discard => 1,
        };
        let command = self.disk.command(self.op, rest[0].0, len)?;
        if self.op == Op::Write {
            let blocks = request.data().as_chunks_mut::<BLOCK>().0;
            for ((_, buf), data) in rest[..len].iter_mut().zip(blocks) {
                data.copy_from_slice(buf.bytes());
            }
        }
        request.start(self.disk.to, command).map_err(error)?;
        if self.unhurried {
            request.unhurried();
        }
        self.active.push((request, self.next, len));
        self.next += len;
        Ok(true)
    }

    /// Есть что делать следующему [`Self::step`].
    fn ready(&mut self) -> bool {
        if self.active.iter_mut().any(|(request, ..)| request.result().is_some()) {
            return true;
        }
        self.error.is_none()
            && self.next < self.items.len()
            && with(self.disk.controller, |c| {
                c.collect();
                c.dead || c.lost() || c.free().is_some()
            })
    }

    fn finish(self) -> Result<(), Error> {
        self.error.map_or(Ok(()), Err)
    }
}

// --- Поиск дисков ------------------------------------------------------------

/// Выбор версии протокола; возврат — байт в одной команде, не больше.
fn negotiate(channel: &mut vmbus::Channel) -> Result<usize, vmbus::Failure> {
    let mut number = 0;
    let mut control = |control: Control| {
        number += 1;
        let mut buffer = [0; 128];
        let answer = channel.request(number, &control.packet(), &mut buffer)?;
        let (status, payload) = scsi::completion(answer).ok_or("malformed completion")?;
        Ok::<_, vmbus::Failure>((status, scsi::max_transfer(payload)))
    };
    if control(Control::Begin)?.0 != 0 {
        return Err("the initialization is rejected");
    }
    let mut versions = scsi::VERSIONS.iter();
    loop {
        let version = *versions.next().ok_or("no common version")?;
        match control(Control::Version(version))?.0 {
            0 => break,
            scsi::REVISION_MISMATCH => {}
            _ => return Err("the host failed to choose a version"),
        }
    }
    let (0, Some(bytes)) = control(Control::Properties)? else {
        return Err("no properties");
    };
    if control(Control::End)?.0 != 0 {
        return Err("the end of the initialization is rejected");
    }
    let bytes = (bytes as usize).min(SLOT_PAGES * PAGE);
    if bytes < BLOCK {
        return Err("commands are too short");
    }
    Ok(bytes)
}

/// Команда при поиске дисков: опросом, ответ — в `out`.
fn ask(controller: usize, to: Address, command: Command, out: &mut [u8]) -> Result<(), Fault> {
    let mut request = Request::reserve(controller)?.ok_or(Fault::Io)?;
    request.data()[..out.len()].fill(0);
    request.start(to, command)?;
    let result = loop {
        // Короткий ответ здесь — не ошибка.
        let state = with(controller, |c| {
            c.collect();
            c.slots[request.slot].state
        });
        match state {
            State::Done(result) => break result.map(drop),
            State::Lost => break Err(Fault::Io),
            _ => core::hint::spin_loop(),
        }
    };
    result?;
    out.copy_from_slice(&request.data()[..out.len()]);
    Ok(())
}

fn disk(index: usize, to: Address, bytes: usize) -> Option<Found> {
    let Address { target, lun } = to;
    let mut inquiry = [0; scsi::INQUIRY];
    ask(index, to, Command::inquiry(), &mut inquiry).ok()?;
    let name = scsi::disk_name(&inquiry)?;
    let mut answer = [0; scsi::CAPACITY];
    let capacity = ask(index, to, Command::capacity(), &mut answer)
        .ok()
        .and_then(|()| Capacity::parse(&answer));
    let Some(Capacity { sector, blocks }) = capacity else {
        log!("storvsc", "controller {index} target {target} LUN {lun}: no usable capacity: skipped");
        return None;
    };
    let flushes = match ask(index, to, Command::flush(), &mut []) {
        Ok(()) => true,
        Err(Fault::Unsupported) => false,
        Err(Fault::Io) => {
            log!("storvsc", "controller {index} target {target} LUN {lun}: flush failed: skipped");
            return None;
        }
    };
    log!(
        "storvsc",
        "controller {index} target {target} LUN {lun}: {name}, {} MiB, sector {sector}{}",
        (blocks * BLOCK as u64) >> 20,
        if flushes { "" } else { ", no write cache" }
    );
    Some(Found {
        name: alloc::format!("Hyper-V {index}:{target}:{lun} {name}"),
        disk: Device::Storvsc(StorvscDisk {
            controller: index,
            to,
            per_block: BLOCK as u32 / sector,
            blocks,
            per_command: bytes / BLOCK,
            flushes,
        }),
    })
}

/// Диски всех контроллеров шины. Второй вызов новых не найдёт: контроллеры
/// уже открыты.
pub fn disks() -> Vec<Found> {
    let mut found = Vec::new();
    for offer in vmbus::take(class::SCSI) {
        let opened = vmbus::open(&offer, RING_FRAMES)
            .and_then(|mut channel| negotiate(&mut channel).map(|bytes| (channel, bytes)));
        let (channel, bytes) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                log!("storvsc", "ERROR: controller on channel {}: {e}", offer.channel);
                continue;
            }
        };
        let mut controller =
            Controller { channel, slots: Vec::new(), next_id: 1, dead: false, waiters: Vec::new() };
        if !controller.add_slot() {
            log!("storvsc", "ERROR: no memory for a controller");
            continue;
        }
        let index = CONTROLLERS.with(|controllers| {
            controllers.push(controller);
            controllers.len() - 1
        });
        PRESENT.store(true, Ordering::Release);

        let before = found.len();
        for target in 0..TARGETS {
            let mut list = alloc::vec![0; BLOCK];
            let to = Address { target, lun: 0 };
            match ask(index, to, Command::report_luns(BLOCK as u32), &mut list) {
                Ok(()) => {
                    found.extend(
                        scsi::luns(&list).filter_map(|lun| disk(index, Address { target, lun }, bytes)),
                    );
                }
                // Без списка — все LUN, какие умеет Hyper-V, по одному.
                Err(_) if target == 0 => {
                    found.extend((0..64).filter_map(|lun| disk(index, Address { target, lun }, bytes)));
                }
                Err(_) => {}
            }
        }
        if found.len() > before {
            with(index, |c| while c.slots.len() < SLOTS && c.add_slot() {});
        }
    }
    found
}

#[cfg(feature = "storvsc-test")]
pub mod test;
