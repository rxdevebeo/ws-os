//! Шина VMBus (Hyper-V, Azure): подключение, список устройств, каналы.
//! Разбор сообщений и кольца — в крейте `hyperv`, диск — `blk/storvsc.rs`, сеть —
//! `net/netvsc.rs`.
//!
//! Всё делает CPU 0. Прерывание шины (сообщение или пакет в канале) приходит
//! вектором `KICK_VECTOR`: своего обработчика нет, оно только будит
//! исполнитель, а тот опрашивает шину ([`poll`]) и каналы.
//!
//! Память, отданная хосту, ядру не возвращается: каналы живут до сброса машины
//! или передачи управления другому ядру ([`stop`]). Сломанный канал сети
//! или службы закрывается и открывается заново ([`Channel::close`]).
//!
//! Ответа хоста ждут без блокировки: сообщения разбирает [`poll`], а ждущий
//! берёт своё из [`Bus::replies`]. При загрузке ждать негде — [`wait`].

use crate::sync::IrqMutex;
use crate::{apic, memory, time};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use wsos_hyperv::message::{
    self, CHANNELS, Contact, Incoming, Message, Negotiated, Negotiation, Offer, Open, SLOT, Slot,
};
use wsos_hyperv::ring::{self, Kind, Received, Receiver, Sender};
use wsos_hyperv::{Guid, PAGE};
use x86_64::registers::model_specific::Msr;

const GUEST_OS_ID: u32 = 0x4000_0000;
const HYPERCALL: u32 = 0x4000_0001;
const VP_INDEX: u32 = 0x4000_0002;
const SCONTROL: u32 = 0x4000_0080;
const SIEFP: u32 = 0x4000_0082;
const SIMP: u32 = 0x4000_0083;
const EOM: u32 = 0x4000_0084;
const SINT0: u32 = 0x4000_0090;
/// Источник прерываний, который Hyper-V отводит под VMBus.
const SINT: u8 = 2;
const SINT_MASKED: u64 = 1 << 16;
/// Открытая система без зарегистрированного номера.
const OS_ID: u64 = 0xff << 56;

const TIMEOUT_US: u64 = 2_000_000;

// Страница для кода вызова гипервизора, который подставляет он сам. Лежит в
// коде ядра: она исполняемая, и программы и ядро её не пишут.
core::arch::global_asm!(
    ".pushsection .text.wsos_hypercall, \"ax\", @progbits",
    ".p2align 12",
    ".global wsos_hypercall_page",
    "wsos_hypercall_page:",
    ".skip 4096, 0xcc",
    ".popsection",
);

unsafe extern "C" {
    static wsos_hypercall_page: u8;
}

pub type Failure = &'static str;

fn read(register: u32) -> u64 {
    // SAFETY: регистры Hyper-V объявлены в CPUID (`supported`).
    unsafe { Msr::new(register).read() }
}

fn write(register: u32, value: u64) {
    // SAFETY: как в `read`; страницы в значениях принадлежат шине.
    unsafe { Msr::new(register).write(value) }
}

/// Регистры SynIC, вызовов и номера процессора — по CPUID. Прав на сами вызовы
/// (EBX, биты 4 и 5) OpenVMM на KVM не объявляет: отказ виден по их коду.
fn supported() -> bool {
    let cpuid = core::arch::x86_64::__cpuid;
    if cpuid(1).ecx & 1 << 31 == 0 {
        return false;
    }
    let top = cpuid(0x4000_0000);
    if top.eax < 0x4000_0003 || top.ebx != u32::from_le_bytes(*b"Micr") {
        return false;
    }
    const REGISTERS: u32 = 1 << 2 | 1 << 5 | 1 << 6;
    cpuid(0x4000_0003).eax & REGISTERS == REGISTERS
}

fn hypercall(control: u64, first: u64, second: u64) -> u16 {
    let status: u64;
    // SAFETY: страница включена в `Bus::start`; по соглашению TLFS вызов
    // меняет только эти регистры, адреса указывают на кадры шины.
    unsafe {
        core::arch::asm!(
            "call {page}",
            page = sym wsos_hypercall_page,
            inout("rcx") control => _,
            inout("rdx") first => _,
            inout("r8") second => _,
            lateout("rax") status,
            out("r9") _, out("r10") _, out("r11") _,
        )
    };
    status as u16
}

/// Кадры, видимые хосту, навсегда.
#[derive(Clone, Copy)]
pub struct Shared {
    pub phys: u64,
    frames: u64,
}

impl Shared {
    pub fn new(frames: u64) -> Option<Self> {
        let phys = memory::alloc_frames(frames)?;
        let shared = Self { phys, frames };
        shared.clear();
        Some(shared)
    }

    /// Обнуляет кадры, которых хост не видит.
    pub fn clear(&self) {
        // SAFETY: кадры отображены по смещению и принадлежат этой памяти.
        unsafe { self.at::<u8>(0).cast_mut().write_bytes(0, self.frames as usize * PAGE) };
    }

    pub fn at<T>(&self, offset: usize) -> *const T {
        assert!(offset + size_of::<T>() <= self.frames as usize * PAGE);
        (memory::phys_to_virt(self.phys) as usize + offset) as *const T
    }

    /// Управляющая страница и данные кольца, которое начинается с кадра `first`
    /// и занимает `frames`.
    fn ring(&self, first: u64, frames: u64) -> (&'static ring::Control, &'static [AtomicU64]) {
        assert!(frames > 1 && first + frames <= self.frames);
        let start = first as usize * PAGE;
        let words = (frames as usize - 1) * PAGE / 8;
        // SAFETY: диапазон внутри кадров (проверено выше), выровнен по
        // странице; доступ — только атомарный; кадры не освобождаются.
        unsafe { (&*self.at(start), core::slice::from_raw_parts(self.at(start + PAGE), words)) }
    }
}

static BUS: IrqMutex<Option<Bus>> = IrqMutex::new("vmbus", None);
/// Шина подключена.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Каналы, которые хост отозвал.
static RESCINDED: [AtomicU64; CHANNELS as usize / 64] =
    [const { AtomicU64::new(0) }; CHANNELS as usize / 64];
/// Страницы шины по порядку.
const MESSAGES: usize = 0;
const EVENTS: usize = 1;
const INPUT: usize = 2;
const MONITOR: u64 = 3;
/// Устройств и ответов в памяти, не больше: их число выбирает хост.
const OFFERS: usize = 256;
const REPLIES: usize = 16;

struct Bus {
    /// Страницы сообщений, событий, входа вызова и две страницы монитора.
    pages: Shared,
    connection: u32,
    /// Устройства, которых ещё никто не взял.
    offers: Vec<Offer>,
    /// Ответы хоста, которых ещё никто не забрал ([`reply`]).
    replies: VecDeque<Incoming>,
    next_gpadl: u32,
}

impl Bus {
    fn start() -> Result<Self, Failure> {
        let code = memory::virt_to_phys(&raw const wsos_hypercall_page as u64)
            .ok_or("hypercall page is not mapped")?;
        let pages = Shared::new(5).ok_or("no memory")?;
        write(GUEST_OS_ID, OS_ID);
        write(HYPERCALL, code | 1);
        if read(HYPERCALL) & 1 == 0 {
            return Err("hypercall page rejected");
        }
        write(SIMP, pages.phys | 1);
        write(SIEFP, (pages.phys + (EVENTS * PAGE) as u64) | 1);
        write(SINT0 + u32::from(SINT), u64::from(apic::KICK_VECTOR));
        write(SCONTROL, 1);
        Ok(Self {
            pages,
            connection: message::CONTACT_CONNECTION,
            offers: Vec::new(),
            replies: VecDeque::new(),
            next_gpadl: 1,
        })
    }

    /// Возвращает процессор в состояние до подключения.
    fn stop(self) {
        write(SINT0 + u32::from(SINT), SINT_MASKED | u64::from(apic::KICK_VECTOR));
        write(SCONTROL, 0);
        write(SIMP, 0);
        write(SIEFP, 0);
        write(HYPERCALL, 0);
        write(GUEST_OS_ID, 0);
    }

    fn post(&self, message: &Message) -> Result<(), Failure> {
        let input = message.post(self.connection);
        let input_at = self.pages.phys + (INPUT * PAGE) as u64;
        let mut status = 0;
        // Очередь хоста может быть занята: повтор через миллисекунду.
        for _ in 0..100 {
            // SAFETY: страница — только для входа вызова, прошлый
            // вызов закончился.
            unsafe { self.pages.at::<[u8; SLOT]>(INPUT * PAGE).cast_mut().write_volatile(input) };
            status = hypercall(message::POST_MESSAGE.into(), input_at, 0);
            if status == 0 {
                return Ok(());
            }
            let until = time::uptime_us() + 1000;
            while time::uptime_us() < until {
                core::hint::spin_loop();
            }
        }
        log!("vmbus", "HvPostMessage status {status:#x}");
        Err("HvPostMessage failed")
    }

    /// Следующее сообщение хоста, если оно есть.
    fn poll(&self) -> Option<Result<Incoming, message::Error>> {
        let at = MESSAGES * PAGE + usize::from(SINT) * SLOT;
        // SAFETY: слот внутри страницы сообщений; гипервизор пишет тип последним.
        let kind = unsafe { &*self.pages.at::<AtomicU32>(at) };
        if kind.load(Ordering::Acquire) == 0 {
            return None;
        }
        // SAFETY: пока тип не обнулён, гипервизор слот не меняет.
        let copy = unsafe { self.pages.at::<[u8; SLOT]>(at).read_volatile() };
        kind.store(0, Ordering::SeqCst);
        // SAFETY: байт флагов того же слота.
        let flags = unsafe { &*self.pages.at::<AtomicU8>(at + 5) };
        if message::more(flags.load(Ordering::SeqCst)) {
            write(EOM, 0);
        }
        match message::slot(&copy) {
            Slot::Channel(payload) => {
                let message = Incoming::parse(payload);
                if let Ok(Incoming::Rescind { channel }) = message {
                    let bit = 1 << (channel % 64);
                    RESCINDED[channel as usize / 64].fetch_or(bit, Ordering::SeqCst);
                }
                Some(message)
            }
            _ => None,
        }
    }

    /// Снимает флаги событий: пока флаг канала стоит, прерывания о нём нет.
    fn clear_events(&self) {
        const WORDS: usize = CHANNELS as usize / 64;
        for word in 0..WORDS {
            let at = EVENTS * PAGE + (usize::from(SINT) * WORDS + word) * 8;
            // SAFETY: слово внутри страницы событий; доступ — атомарный.
            let flags = unsafe { &*self.pages.at::<AtomicU64>(at) };
            if flags.load(Ordering::Relaxed) != 0 {
                flags.swap(0, Ordering::SeqCst);
            }
        }
    }

    /// Ждёт сообщения, которое примет `pick`; остальные пишет в лог.
    fn wait<T>(
        &self,
        what: Failure,
        mut pick: impl FnMut(&Incoming) -> Option<T>,
    ) -> Result<T, Failure> {
        let until = time::uptime_us() + TIMEOUT_US;
        while time::uptime_us() < until {
            match self.poll() {
                Some(Ok(message)) => match pick(&message) {
                    Some(found) => return Ok(found),
                    None => log!("vmbus", "skipped {message:?}"),
                },
                Some(Err(e)) => log!("vmbus", "bad message: {e:?}"),
                None => core::hint::spin_loop(),
            }
        }
        Err(what)
    }

    fn connect(&mut self) -> Result<u32, Failure> {
        let contact = Contact {
            target_vp: read(VP_INDEX) as u32,
            interrupt_source: SINT,
            monitor_pages: [MONITOR, MONITOR + 1].map(|page| self.pages.phys + page * PAGE as u64),
        };
        let mut negotiation = Negotiation::default();
        loop {
            let message = negotiation.message(&contact).ok_or("no version to offer")?;
            self.post(&message)?;
            let answer = self.wait("no answer to the contact", |m| match m {
                Incoming::Version(answer) => Some(*answer),
                _ => None,
            })?;
            match negotiation.answer(answer) {
                Negotiated::Connected { version, connection } => {
                    self.connection = connection;
                    return Ok(version);
                }
                Negotiated::Retry => {}
                Negotiated::Refused => return Err("the host refused every version"),
            }
        }
    }

    fn offers(&self) -> Result<Vec<Offer>, Failure> {
        let mut offers = Vec::new();
        self.post(&message::request_offers())?;
        loop {
            let offer = self.wait("the list of offers has no end", |m| match m {
                Incoming::Offer(offer) => Some(Some(*offer)),
                Incoming::OffersDelivered => Some(None),
                _ => None,
            })?;
            match offer {
                Some(offer) if offers.len() < OFFERS => offers.push(offer),
                Some(_) => return Err("too many offers"),
                None => return Ok(offers),
            }
        }
    }

    /// Сообщение хоста после загрузки.
    fn take_in(&mut self, message: Incoming) {
        match message {
            Incoming::Offer(offer) => {
                log!("vmbus", "new device on channel {}", offer.channel);
                if self.offers.len() < OFFERS {
                    self.offers.push(offer);
                }
            }
            Incoming::Rescind { channel } => {
                log!("vmbus", "channel {channel} is rescinded");
                // Взятое устройство отпускает его драйвер.
                let before = self.offers.len();
                self.offers.retain(|o| o.channel != channel);
                if self.offers.len() < before
                    && let Err(e) = self.release(channel)
                {
                    log!("vmbus", "channel {channel}: {e}");
                }
            }
            reply => {
                if self.replies.len() == REPLIES {
                    self.replies.pop_front();
                }
                self.replies.push_back(reply);
            }
        }
    }

    /// Возвращает хосту номер отозванного канала: до этого устройство он снова
    /// не предложит.
    fn release(&self, channel: u32) -> Result<(), Failure> {
        // Отметка снимается раньше: номер может достаться новому устройству.
        RESCINDED[channel as usize / 64].fetch_and(!(1 << (channel % 64)), Ordering::SeqCst);
        self.post(&message::release(channel))
    }
}

fn post(message: &Message) -> Result<(), Failure> {
    BUS.lock().as_ref().ok_or("no bus")?.post(message)
}

/// Уступка до следующего опроса задачи; задача исполнителя будит себя сама.
pub async fn pause() {
    let mut paused = false;
    poll_fn(|cx| match core::mem::replace(&mut paused, true) {
        true => Poll::Ready(()),
        false => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}

/// Ждёт на месте, разбирая шину: при загрузке исполнителя ещё нет.
pub fn wait<T>(work: impl Future<Output = T>) -> T {
    let mut work = pin!(work);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(done) = work.as_mut().poll(&mut cx) {
            return done;
        }
        poll();
        core::hint::spin_loop();
    }
}

/// Ответ хоста, который узнает `pick`.
async fn reply<T>(
    what: Failure,
    mut pick: impl FnMut(&Incoming) -> Option<T>,
) -> Result<T, Failure> {
    let until = time::uptime_us() + TIMEOUT_US;
    loop {
        {
            let mut bus = BUS.lock();
            let bus = bus.as_mut().ok_or("no bus")?;
            let found = bus.replies.iter().enumerate().find_map(|(i, m)| Some((i, pick(m)?)));
            if let Some((i, found)) = found {
                bus.replies.remove(i);
                return Ok(found);
            }
        }
        if time::uptime_us() >= until {
            return Err(what);
        }
        pause().await;
    }
}

/// Открытый канал: кольца обоих направлений.
pub struct Channel {
    sender: Sender<'static>,
    receiver: Receiver<'static>,
    number: u32,
    connection: u32,
    /// Память колец.
    pub memory: Shared,
    /// Номера памяти, которую видит хост: колец и показанной [`Self::share`].
    gpadls: Vec<u32>,
    /// Просьба открыть ушла хосту.
    opened: bool,
}

impl Channel {
    /// Канал устройства с кольцами в `memory`, половина на направление. Хост эту
    /// память не видит: ещё не показана или уже отдана ([`Self::close`]).
    pub fn new(offer: &Offer, memory: Shared) -> Result<Self, Failure> {
        let frames = memory.frames / 2;
        memory.clear();
        let (control, data) = memory.ring(0, frames);
        let sender = Sender::new(control, data).ok_or("bad ring")?;
        let (control, data) = memory.ring(frames, frames);
        let receiver = Receiver::new(control, data).ok_or("bad ring")?;
        let (number, connection) = (offer.channel, offer.connection);
        Ok(Self { sender, receiver, number, connection, memory, gpadls: Vec::new(), opened: false })
    }

    /// Показывает хосту кольца и открывает канал; прерывания — CPU 0. После
    /// ошибки память у хоста, пока не удастся [`Self::close`].
    pub async fn open(&mut self) -> Result<(), Failure> {
        let number = self.number;
        let gpadl = self.share(&{ self.memory }).await?;
        let open = message::open(&Open {
            channel: number,
            // Свой у каждой попытки: опоздавший ответ прежней не подойдёт.
            request: gpadl,
            gpadl,
            target_vp: read(VP_INDEX) as u32,
            outgoing_frames: (self.memory.frames / 2) as u32,
            user: &[],
        });
        self.opened = true;
        post(&open.ok_or("bad request to open")?)?;
        let status = reply("no answer to the request to open", |m| match m {
            Incoming::Opened { channel, request, status }
                if (*channel, *request) == (number, gpadl) =>
            {
                Some(*status)
            }
            _ => None,
        })
        .await?;
        if status != 0 {
            return Err("the channel did not open");
        }
        Ok(())
    }

    /// Показывает устройству память: её номер для хоста.
    pub async fn share(&mut self, memory: &Shared) -> Result<u32, Failure> {
        let gpadl = {
            let mut bus = BUS.lock();
            let bus = bus.as_mut().ok_or("no bus")?;
            let gpadl = bus.next_gpadl;
            bus.next_gpadl += 1;
            let first = memory.phys / PAGE as u64;
            let frames: Vec<u64> = (first..first + memory.frames).collect();
            let messages = message::gpadl_create(self.number, gpadl, &frames).ok_or("bad GPADL")?;
            // До отправки: хост мог принять и то, на что не ответил.
            self.gpadls.push(gpadl);
            for message in messages {
                bus.post(&message)?;
            }
            gpadl
        };
        let status = reply("no answer to the GPADL", |m| match m {
            Incoming::GpadlCreated { gpadl: g, status, .. } if *g == gpadl => Some(*status),
            _ => None,
        })
        .await?;
        if status != 0 {
            self.gpadls.retain(|g| *g != gpadl);
            return Err("GPADL rejected");
        }
        Ok(gpadl)
    }

    /// Закрывает канал и забирает у хоста память колец и показанную
    /// [`Self::share`]. `Ok(true)` — канал отозван: открыть его снова нельзя,
    /// устройство хост предложит заново ([`offered`]). После ошибки память ещё у
    /// хоста, вызов можно повторить.
    pub async fn close(&mut self) -> Result<bool, Failure> {
        if !active() {
            return Err("no bus");
        }
        if self.gone() {
            // Отозвав канал, хост сам забыл его память.
            BUS.lock().as_ref().ok_or("no bus")?.release(self.number)?;
            (self.opened, self.gpadls) = (false, Vec::new());
            return Ok(true);
        }
        if self.opened {
            post(&message::close(self.number))?;
            self.opened = false;
        }
        while let Some(&gpadl) = self.gpadls.last() {
            post(&message::gpadl_teardown(self.number, gpadl))?;
            reply("the host keeps the memory of the channel", |m| {
                matches!(m, Incoming::GpadlTornDown { gpadl: g } if *g == gpadl).then_some(())
            })
            .await?;
            self.gpadls.pop();
        }
        Ok(false)
    }

    /// Канала больше нет: его отозвал хост, или шина отключена ([`stop`]).
    pub fn gone(&self) -> bool {
        if !ACTIVE.load(Ordering::Acquire) {
            return true;
        }
        let word = RESCINDED[self.number as usize / 64].load(Ordering::SeqCst);
        word & 1 << (self.number % 64) != 0
    }

    pub fn send(&mut self, kind: Kind, number: u64, payload: &[u8]) -> Result<(), ring::SendError> {
        self.sender.send(kind, number, payload)?;
        self.flush();
        Ok(())
    }

    /// Кладёт пакет в кольцо; хост увидит его после [`Self::flush`].
    #[cfg(feature = "drv-netvsc")]
    pub fn queue(&mut self, kind: Kind, number: u64, payload: &[u8]) -> Result<(), ring::SendError> {
        self.sender.send(kind, number, payload)
    }

    /// Показывает хосту всё, что положено в кольцо.
    pub fn flush(&mut self) {
        if self.sender.commit() {
            self.signal();
        }
    }

    /// Свободно байт в кольце отправки; у испорченного кольца — 0.
    #[cfg(feature = "drv-netvsc")]
    pub fn room(&self) -> usize {
        self.sender.room().unwrap_or(0)
    }

    /// Есть непрочитанные пакеты хоста.
    #[cfg(feature = "drv-netvsc")]
    pub fn has_input(&self) -> bool {
        self.receiver.ready()
    }

    /// Следующий пакет хоста. `None` — их нет: место прочитанных отдано хосту,
    /// и о новых он сообщит прерыванием.
    pub fn receive<'b>(
        &mut self,
        buffer: &'b mut [u8],
    ) -> Result<Option<ring::Packet<'b>>, ring::ReceiveError> {
        if self.receiver.commit() {
            self.signal();
        }
        self.receiver.receive(buffer)
    }

    fn signal(&self) {
        // Страницы вызовов после отключения нет.
        if !ACTIVE.load(Ordering::Acquire) {
            return;
        }
        const FAST: u64 = 1 << 16;
        let control = u64::from(message::SIGNAL_EVENT) | FAST;
        let status = hypercall(control, self.connection.into(), 0);
        if status != 0 {
            log!("vmbus", "channel {}: HvSignalEvent status {status:#x}", self.number);
        }
    }

    /// Запрос без данных в памяти; ответ — в начале `buffer`. Других запросов в
    /// полёте нет.
    pub async fn request<'b>(
        &mut self,
        number: u64,
        payload: &[u8],
        buffer: &'b mut [u8],
    ) -> Result<&'b [u8], Failure> {
        self.send(Kind::Request, number, payload).map_err(|_| "cannot send a packet")?;
        let until = time::uptime_us() + TIMEOUT_US;
        let mut scratch = [0; 256];
        while time::uptime_us() < until && !self.gone() {
            match self.receive(&mut scratch) {
                Ok(None) => pause().await,
                Ok(Some(packet)) => match packet.kind {
                    Received::Completion { transaction } if transaction == number => {
                        let len = packet.payload.len().min(buffer.len());
                        buffer[..len].copy_from_slice(&packet.payload[..len]);
                        return Ok(&buffer[..len]);
                    }
                    other => log!("vmbus", "channel {}: skipped packet {other:?}", self.number),
                },
                Err(e) => {
                    log!("vmbus", "channel {}: incoming ring: {e:?}", self.number);
                    return Err("broken incoming ring");
                }
            }
        }
        Err("no completion")
    }
}

/// Подключается к шине, если это машина Hyper-V. До растяжек ядра
/// (`tripwire::arm`): гипервизор меняет страницу кода.
pub fn init() {
    if !supported() {
        return;
    }
    let mut bus = match Bus::start() {
        Ok(bus) => bus,
        Err(e) => {
            log!("vmbus", "ERROR: {e}");
            return;
        }
    };
    let connected = bus.connect().and_then(|version| {
        bus.offers = bus.offers()?;
        Ok(version)
    });
    match connected {
        Ok(version) => {
            log!(
                "vmbus",
                "connected: version {}.{}, {} devices",
                version >> 16,
                version & 0xffff,
                bus.offers.len()
            );
            *BUS.lock() = Some(bus);
            ACTIVE.store(true, Ordering::Release);
        }
        // Гипервизор с интерфейсом Hyper-V, но без шины (KVM для Windows).
        Err(e) => {
            log!("vmbus", "not connected: {e}");
            bus.stop();
        }
    }
}

/// Отключается от шины: хост забывает все каналы и общие страницы. Перед
/// передачей управления другому ядру; диски после этого не работают.
pub fn stop() {
    ACTIVE.store(false, Ordering::Release);
    let Some(bus) = BUS.lock().take() else {
        return;
    };
    let unloaded = bus.post(&message::unload()).and_then(|()| {
        bus.wait("no answer to the unload", |m| matches!(m, Incoming::Unloaded).then_some(()))
    });
    if let Err(e) = unloaded {
        log!("vmbus", "ERROR: {e}");
    }
    bus.stop();
}

/// Номер этого процессора у гипервизора.
#[cfg(feature = "drv-netvsc")]
pub fn processor() -> u32 {
    read(VP_INDEX) as u32
}

/// Ядро подключено к шине: это машина Hyper-V.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Забирает устройства класса `interface`: второй раз их нет.
pub fn take(interface: Guid) -> Vec<Offer> {
    let mut bus = BUS.lock();
    let Some(bus) = bus.as_mut() else {
        return Vec::new();
    };
    // Дополнительные каналы (`subchannel`) хост предлагает только по просьбе.
    bus.offers.extract_if(.., |o| o.interface == interface && o.subchannel == 0).collect()
}

/// Устройство `instance`, которое хост предложил заново, если оно есть.
pub fn offered(instance: Guid) -> Option<Offer> {
    let mut bus = BUS.lock();
    let offers = &mut bus.as_mut()?.offers;
    let at = offers.iter().position(|o| o.instance == instance && o.subchannel == 0)?;
    Some(offers.swap_remove(at))
}

/// Открывает канал устройства с кольцами по `frames` страниц; ждёт хост опросом
/// (только при загрузке).
pub fn open(offer: &Offer, frames: u64) -> Result<Channel, Failure> {
    let mut channel = Channel::new(offer, Shared::new(2 * frames).ok_or("no memory")?)?;
    wait(channel.open())?;
    Ok(channel)
}

/// Из исполнителя: снимает флаги событий и читает сообщения шины. Каналы
/// после этого проверяют их владельцы.
pub fn poll() {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let mut bus = BUS.lock();
    let Some(bus) = bus.as_mut() else {
        return;
    };
    bus.clear_events();
    while let Some(message) = bus.poll() {
        match message {
            Ok(message) => bus.take_in(message),
            Err(e) => log!("vmbus", "bad message: {e:?}"),
        }
    }
}
