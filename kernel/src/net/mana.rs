//! Карта MANA (фича `drv-netvsc`): сетевая карта, которую Azure даёт машине на
//! своей шине PCI (`vpci.rs`) вдобавок к `netvsc`. Это та же карта с тем же
//! адресом: `netvsc.rs` просит хост вести кадры через неё, а когда хост её
//! забирает или она сломалась, кадры снова идут через хост. Формат очередей и
//! команд — крейт `mana`.
//!
//! Кадры хост не копирует: карта пишет их прямо в буферы адаптера и читает
//! оттуда же. Буферы возвращаются, когда карта закрыта.
//!
//! Подъём и закрытие карты — задачи, которые двигает опрос сети
//! ([`Fast::poll`]); ни то ни другое его не держит.

use super::nic::{TxOffload, TxWatch};
use crate::sync::IrqMutex;
use crate::{apic, memory, metrics, time, vmbus, vpci};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use core::task::{Context, Poll, Waker};
use wsos_hyperv::message::Offer;
use wsos_hyperv::{PAGE, net};
use wsos_mana::control::{Control, News};
use wsos_mana::port::{Arrived, Offload, Queue};
use wsos_mana::queue::{Cut, Piece};
use wsos_mana::{Card, Memory};

type Failure = &'static str;

/// Имя для журнала хоста.
const NAME: &str = "WS-OS";
/// Прерывание карты для завершений; нулевое карта берёт под команды, их ждут
/// опросом.
const INTERRUPT: u16 = 1;
/// Пауза перед повторным подъёмом: первая и наибольшая.
const RETRY_MIN_US: u64 = 1_000_000;
const RETRY_MAX_US: u64 = 60_000_000;
/// Как часто спрашивать, не предложил ли хост карту.
const LOOK_US: u64 = 100_000;
/// Карта проработала столько — следующий сбой снова первый.
const STEADY_US: u64 = 60_000_000;
/// Сборка с `WSOS_MANA_FAULT_TEST` (стенд Azure): карта «ломается» с таким
/// периодом, а кадры в это время идут через хост.
const FAULT_TEST: bool = option_env!("WSOS_MANA_FAULT_TEST").is_some();
const FAULT_TEST_PERIOD_US: u64 = 20_000_000;

/// Предложенные хостом карты, которыми никто не занят. Чья карта, видно только
/// по её адресу: чужая возвращается сюда.
static OFFERS: IrqMutex<Vec<Offer>> = IrqMutex::new("mana offers", Vec::new());

/// Память, которую видит карта: ядру не возвращается, но служит и после
/// повторного подъёма.
struct Block {
    memory: vmbus::Shared,
    pages: usize,
    busy: bool,
}

#[derive(Clone)]
struct Pool(Arc<IrqMutex<Vec<Block>>>);

impl Pool {
    fn new() -> Self {
        Self(Arc::new(IrqMutex::new("mana memory", Vec::new())))
    }

    fn take(&self, pages: usize) -> Option<vmbus::Shared> {
        let mut blocks = self.0.lock();
        if let Some(block) = blocks.iter_mut().find(|b| !b.busy && b.pages == pages) {
            block.busy = true;
            block.memory.clear();
            return Some(block.memory);
        }
        let memory = vmbus::Shared::new(pages as u64)?;
        blocks.push(Block { memory, pages, busy: true });
        Some(memory)
    }

    /// Карта и хост больше ничего из этой памяти не трогают.
    fn free(&self) {
        for block in self.0.lock().iter_mut() {
            block.busy = false;
        }
    }
}

struct Region {
    memory: vmbus::Shared,
    size: usize,
}

impl Memory for Region {
    fn phys(&self) -> u64 {
        self.memory.phys
    }

    fn size(&self) -> usize {
        self.size
    }

    #[inline]
    fn load(&self, index: usize) -> u64 {
        // SAFETY: `at` проверяет границы; карта пишет в эту память сама, доступ
        // атомарный.
        unsafe { &*self.memory.at::<AtomicU64>(8 * index) }.load(Ordering::Relaxed)
    }

    #[inline]
    fn store(&self, index: usize, value: u64) {
        // SAFETY: как в `load`.
        unsafe { &*self.memory.at::<AtomicU64>(8 * index) }.store(value, Ordering::Relaxed);
    }
}

/// Регистры карты.
struct Registers {
    base: u64,
    size: u64,
    pool: Pool,
}

impl Registers {
    fn at<T>(&self, at: u64) -> *mut T {
        let len = size_of::<T>() as u64;
        assert!(at.is_multiple_of(len) && at.checked_add(len).is_some_and(|end| end <= self.size));
        (self.base + at) as *mut T
    }
}

impl Card for Registers {
    type Memory = Region;

    fn memory(&self, pages: usize) -> Option<Region> {
        self.pool.take(pages).map(|memory| Region { memory, size: pages * PAGE })
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, at: u64) -> u32 {
        // SAFETY: регистр внутри отображённого участка (проверено в `at`).
        unsafe { self.at::<u32>(at).read_volatile() }
    }

    fn write(&self, at: u64, value: u32) {
        // SAFETY: как в `read`.
        unsafe { self.at::<u32>(at).write_volatile(value) };
    }

    fn ring(&self, at: u64, value: u64) {
        fence(Ordering::Release);
        // SAFETY: как в `read`.
        unsafe { self.at::<u64>(at).write_volatile(value) };
    }

    fn now_ms(&self) -> u64 {
        time::uptime_us() / 1000
    }

    fn pause(&self) -> impl Future<Output = ()> + Send {
        vmbus::pause()
    }
}

/// Буфер адаптера: индекс и место.
pub type Buffer = (usize, Piece);

/// Открытая карта или то, что от неё успело появиться.
struct Mana {
    offer: Offer,
    /// Устройство другого вида.
    foreign: bool,
    bus: vpci::Bus,
    control: Option<Control<Registers>>,
    queue: Option<Queue<Registers>>,
    /// Буферы адаптера у карты, в порядке очередей.
    receiving: VecDeque<Buffer>,
    sending: VecDeque<usize>,
    watch: TxWatch,
    since: u64,
}

impl Mana {
    async fn open(&mut self, mac: [u8; 6], pool: Pool) -> Result<(), Failure> {
        self.bus.open().await?;
        let device = self.bus.device.ok_or("no card")?;
        if (device.vendor, device.device) != (wsos_mana::VENDOR, wsos_mana::DEVICE) {
            self.foreign = true;
            return Err("the kernel has no driver for this card");
        }
        let (base, size) = self.bus.map(0)?;
        self.bus.interrupt(INTERRUPT, apic::NET_VECTOR, vmbus::processor() as u16).await?;
        let control = Control::start(Registers { base, size, pool }).await?;
        let control = self.control.insert(control);
        self.queue = Some(Queue::open(control, NAME, mac, INTERRUPT.into()).await?);
        Ok(())
    }

    /// Закрывает карту. `true` — хост предложит её заново.
    async fn close(&mut self) -> Result<bool, Failure> {
        if let Some(mut control) = self.control.take()
            && self.bus.alive()
        {
            if let Some(queue) = self.queue.take()
                && let Err(e) = queue.close(&mut control).await
            {
                log!("net", "mana: closing the queues: {e} {:x?}", control.refused);
            }
            if let Err(e) = control.stop().await {
                log!("net", "mana: closing the command queues: {e}");
            }
        }
        self.queue = None;
        // Без доступа к памяти карта не тронет её, что бы ни ответила раньше.
        self.bus.close().await
    }
}

type Work = Pin<Box<dyn Future<Output = (Box<Mana>, Result<bool, Failure>)> + Send>>;

enum Stage {
    /// Карты нет: хост её не предложил, или пауза после сбоя.
    Away,
    Opening(Work),
    Open(Box<Mana>),
    Closing(Work),
}

/// Быстрый путь кадров рядом с `netvsc`.
pub struct Fast {
    stage: Stage,
    pool: Pool,
    mac: [u8; 6],
    /// Кадры отправляются через карту: хост переключил путь.
    pub active: bool,
    next_try: u64,
    retry_us: u64,
}

/// Что изменилось с прошлого шага.
pub enum Step {
    Same,
    /// Карта готова принимать: дать ей буферы и просить хост вести кадры через неё.
    Ready,
    /// Карты нет: кадры ведёт хост. Её буферы вернутся с [`Step::Closed`].
    Lost,
    /// Карта закрыта: её буферы приёма и отправки свободны.
    Closed(VecDeque<Buffer>, VecDeque<usize>),
}

impl Fast {
    pub fn new(mac: [u8; 6]) -> Self {
        Self {
            stage: Stage::Away,
            pool: Pool::new(),
            mac,
            active: false,
            next_try: 0,
            retry_us: RETRY_MIN_US,
        }
    }

    fn open(&mut self) -> Option<&mut Mana> {
        match &mut self.stage {
            Stage::Open(mana) => Some(mana),
            _ => None,
        }
    }

    /// Карта открыта.
    pub fn is_open(&self) -> bool {
        matches!(self.stage, Stage::Open(_))
    }

    /// Хост переключил путь: кадры идут через карту.
    pub fn activate(&mut self) {
        if self.is_open() && !self.active {
            self.active = true;
            metrics::MANA_ACTIVE.set(1);
            log!("net", "mana: frames go through the card");
        }
    }

    /// Закрывает карту, начиная с момента `from`.
    fn close(&mut self, mut mana: Box<Mana>, from: u64) {
        self.active = false;
        metrics::MANA_ACTIVE.set(0);
        self.stage = Stage::Closing(Box::pin(async move {
            while time::uptime_us() < from {
                vmbus::pause().await;
            }
            let closed = mana.close().await;
            (mana, closed)
        }));
    }

    /// Отпускает открытую карту.
    pub fn drop_card(&mut self, why: Failure) -> Step {
        match core::mem::replace(&mut self.stage, Stage::Away) {
            Stage::Open(mana) => {
                log!("net", "mana: stopped: {why}; frames go through the host");
                metrics::MANA_STOPS.inc();
                if time::uptime_us().saturating_sub(mana.since) > STEADY_US {
                    self.retry_us = RETRY_MIN_US;
                }
                self.close(mana, 0);
                Step::Lost
            }
            other => {
                self.stage = other;
                Step::Same
            }
        }
    }

    /// Шаг подъёма, надзора или закрытия; хоста не ждёт. `wanted` — карту можно
    /// открывать: `netvsc` работает.
    pub fn poll(&mut self, wanted: bool) -> Step {
        let now = time::uptime_us();
        let mut cx = Context::from_waker(Waker::noop());
        match core::mem::replace(&mut self.stage, Stage::Away) {
            Stage::Away => {
                if wanted && now >= self.next_try {
                    self.start(now);
                }
                Step::Same
            }
            Stage::Open(mut mana) => {
                let why = mana.trouble(now);
                self.stage = Stage::Open(mana);
                why.map_or(Step::Same, |why| self.drop_card(why))
            }
            Stage::Opening(mut work) => {
                let Poll::Ready((mut mana, opened)) = work.as_mut().poll(&mut cx) else {
                    self.stage = Stage::Opening(work);
                    return Step::Same;
                };
                if let Err(e) = opened {
                    let refused = mana.control.as_mut().and_then(|c| c.refused.take());
                    log!("net", "mana: not up: {e} {refused:x?}");
                    self.close(mana, 0);
                    return Step::Same;
                }
                (mana.since, mana.watch) = (now, TxWatch::new());
                self.stage = Stage::Open(mana);
                Step::Ready
            }
            Stage::Closing(mut work) => {
                let Poll::Ready((mana, closed)) = work.as_mut().poll(&mut cx) else {
                    self.stage = Stage::Closing(work);
                    return Step::Same;
                };
                match closed {
                    Ok(gone) => {
                        if !gone && !mana.foreign {
                            OFFERS.lock().push(mana.offer);
                        }
                        self.pool.free();
                        self.wait(now);
                        let Mana { receiving, sending, .. } = *mana;
                        Step::Closed(receiving, sending)
                    }
                    Err(e) => {
                        // Память ещё у хоста: без ответа её не вернуть. Отказ бывает и мгновенным.
                        log!("net", "ERROR: mana: the card does not close: {e}");
                        self.close(mana, now + RETRY_MIN_US);
                        Step::Same
                    }
                }
            }
        }
    }

    fn wait(&mut self, now: u64) {
        self.next_try = now + self.retry_us;
        self.retry_us = (self.retry_us * 2).min(RETRY_MAX_US);
    }

    fn start(&mut self, now: u64) {
        let new = vmbus::take(wsos_hyperv::class::PCI);
        let mut offers = OFFERS.lock();
        offers.extend(new);
        if offers.is_empty() {
            self.next_try = now + LOOK_US;
            return;
        }
        let offer = offers.remove(0);
        drop(offers);
        let bus = self.pool.take(vpci::RING_FRAMES as usize).ok_or("no memory");
        let bus = match bus.and_then(|memory| vpci::Bus::new(&offer, memory)) {
            Ok(bus) => bus,
            Err(e) => {
                log!("net", "mana: {e}");
                return self.wait(now);
            }
        };
        let mut mana = Box::new(Mana {
            offer,
            foreign: false,
            bus,
            control: None,
            queue: None,
            receiving: VecDeque::new(),
            sending: VecDeque::new(),
            watch: TxWatch::new(),
            since: now,
        });
        let (mac, pool) = (self.mac, self.pool.clone());
        self.stage = Stage::Opening(Box::pin(async move {
            let opened = mana.open(mac, pool).await.map(|()| false);
            (mana, opened)
        }));
    }

    /// Даёт карте буфер приёма. `false` — ей хватит.
    ///
    /// # Safety
    /// Буфер не используется, пока его индекс не вернёт [`Self::receive`] или
    /// [`Step::Closed`].
    pub unsafe fn post(&mut self, buffer: Buffer) -> bool {
        let Some(mana) = self.open() else { return false };
        let posted = mana.queue.as_mut().is_some_and(|q| q.post(buffer.1));
        if posted {
            mana.receiving.push_back(buffer);
        }
        posted
    }

    pub fn has_input(&self) -> bool {
        matches!(&self.stage, Stage::Open(m) if m.queue.as_ref().is_some_and(Queue::has_input))
    }

    pub fn has_sent(&self) -> bool {
        matches!(&self.stage, Stage::Open(m) if m.queue.as_ref().is_some_and(Queue::has_sent))
    }

    /// Следующий принятый кадр и индекс его буфера.
    pub fn receive(&mut self) -> Result<Option<(usize, Arrived)>, Failure> {
        let Some(mana) = self.open() else { return Ok(None) };
        let Some(queue) = &mut mana.queue else { return Ok(None) };
        let Some(arrived) = queue.receive()? else { return Ok(None) };
        let (index, _) = mana.receiving.pop_front().ok_or("a frame in no buffer")?;
        metrics::MANA_RX_FRAMES.inc();
        if arrived.len == 0 {
            metrics::RX_BAD_LENGTH.inc();
        }
        Ok(Some((index, arrived)))
    }

    /// Индекс буфера, который карта прочитала.
    pub fn sent(&mut self) -> Result<Option<usize>, Failure> {
        let Some(mana) = self.open() else { return Ok(None) };
        let Some(queue) = &mut mana.queue else { return Ok(None) };
        let Some(good) = queue.sent()? else { return Ok(None) };
        if !good {
            metrics::TX_DROPPED.inc();
        }
        mana.watch = TxWatch::new();
        mana.sending.pop_front().map(Some).ok_or("the card has sent what it was not given")
    }

    pub fn can_send(&self) -> bool {
        matches!(&self.stage, Stage::Open(m) if m.queue.as_ref().is_some_and(Queue::can_send))
    }

    /// Ставит кадр на отправку.
    ///
    /// # Safety
    /// См. `Nic::tx_post`; индекс вернёт [`Self::sent`] или [`Step::Closed`].
    pub unsafe fn send(&mut self, index: usize, buf: &mut [u8], offload: Option<TxOffload>) -> bool {
        if !self.can_send() {
            return false;
        }
        let Some(mana) = self.open() else { return false };
        let Some(queue) = &mut mana.queue else { return false };
        let offload = offload.map(|o| {
            // Один сегмент резать нечего: карте — только сумма.
            let headers = u8::try_from(o.payload).ok();
            let segment = o.mss.filter(|&mss| !o.v6 && buf.len() - o.payload > mss.into());
            let cut = headers.zip(segment).filter(|_| net::for_segments(buf, o.l4).is_some());
            let cut = cut.map(|(headers, segment)| Cut { headers, segment });
            Offload { tcp: o.l4 as u16, v6: o.v6, cut }
        });
        if !queue.send(piece(buf), offload) {
            return false;
        }
        if mana.sending.is_empty() {
            mana.watch = TxWatch::new();
        }
        mana.sending.push_back(index);
        metrics::MANA_TX_FRAMES.inc();
        true
    }

    pub fn flush(&mut self) {
        if let Some(Mana { control: Some(control), queue: Some(queue), .. }) = self.open() {
            queue.flush(&control.card);
        }
    }

    /// Следующий кадр придёт с прерыванием, с `sent` — и завершённая отправка.
    pub fn arm(&mut self, sent: bool) -> Result<(), Failure> {
        match self.open() {
            Some(Mana { control: Some(control), queue: Some(queue), .. }) => {
                queue.arm(&control.card, sent)
            }
            _ => Ok(()),
        }
    }
}

impl Mana {
    /// Почему картой больше нельзя пользоваться.
    fn trouble(&mut self, now: u64) -> Option<Failure> {
        if !self.bus.alive() {
            return Some("the host takes the card away");
        }
        if !self.sending.is_empty() && self.watch.expired() {
            return Some("the card does not send");
        }
        if FAULT_TEST && now.saturating_sub(self.since) > FAULT_TEST_PERIOD_US {
            return Some("test");
        }
        match self.control.as_mut()?.news() {
            Ok(Some(News::Reset)) => Some("the card asks for a restart"),
            // О связи сообщает и netvsc.
            Ok(_) => None,
            Err(e) => Some(e),
        }
    }
}

/// Место буфера адаптера: его память непрерывна и физически.
pub fn piece(buf: &[u8]) -> Piece {
    let phys = memory::virt_to_phys(buf.as_ptr() as u64).expect("a buffer is not mapped");
    Piece { phys, len: buf.len() as u32 }
}
