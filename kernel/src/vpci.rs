//! Шина PCI поверх VMBus (Hyper-V и Azure): карта, которую хост отдал машине
//! целиком. Формат пакетов — `wsos_hyperv::pci`.
//!
//! Каждой карте хост даёт свою шину и свой канал. Адреса регистров карты и
//! окна настроек выбирает ядро: свободные диапазоны называет прошивка
//! ([`crate::acpi::free_memory`]). Настройки читаются и пишутся через окно, а
//! прерывание заказывают у хоста ([`Bus::interrupt`]): он отвечает, что карте
//! записать в таблицу MSI-X.

use crate::sync::IrqMutex;
use crate::{acpi, memory, time, vmbus};
use wsos_hyperv::message::Offer;
use wsos_hyperv::pci::{self, CONFIG, Device, Event, MAX_DEVICES, Message, VERSIONS, WINDOW};
use wsos_hyperv::ring::{Kind, Received};

type Failure = &'static str;

/// Страниц в кольце канала на направление.
const RING_FRAMES: u64 = 4;
const TIMEOUT_US: u64 = 2_000_000;
/// Наибольший пакет хоста.
const PACKET: usize = 512;

/// Регистры общего заголовка PCI.
const COMMAND: u16 = 0x04;
const BAR: u16 = 0x10;
const CAPABILITIES: u16 = 0x34;
/// Доступ к памяти карты и её доступ к памяти машины.
const MEMORY_AND_MASTER: u32 = 0b110;
const MSIX: u8 = 0x11;
const MSIX_ENABLE: u32 = 1 << 31;
const MSIX_MASK_ALL: u32 = 1 << 30;

/// Занятое начало верхнего свободного диапазона.
static NEXT: IrqMutex<u64> = IrqMutex::new("vpci addresses", 0);

/// Свободный участок адресов под `size` байт (степень двойки), навсегда. Берётся
/// из диапазона выше 4 ГиБ: в нижнем лежит кадровый буфер.
fn place(size: u64) -> Result<u64, Failure> {
    const FULL: Failure = "no free address space for the card";
    let (start, len) = acpi::free_memory().ok_or("the firmware names no free address space")?;
    let mut next = NEXT.lock();
    let at = (*next).max(start).checked_next_multiple_of(size).ok_or(FULL)?;
    let end = at.checked_add(size).ok_or(FULL)?;
    if end > start + len {
        return Err(FULL);
    }
    *next = end;
    Ok(at)
}

/// Память за регистром карты.
#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub phys: u64,
    pub size: u64,
}

/// Шина с одной картой.
pub struct Bus {
    channel: vmbus::Channel,
    /// Отображённое окно настроек.
    window: u64,
    pub device: Device,
    pub bars: [Option<Region>; 6],
    next_request: u64,
    /// Хост забирает карту.
    ejected: bool,
    msix: Option<Msix>,
}

/// Таблица прерываний карты.
#[derive(Clone, Copy)]
struct Msix {
    /// Место в настройках.
    offset: u16,
    /// Отображённая таблица и число записей.
    table: u64,
    entries: u16,
}

/// Ответ на запрос. События, пришедшие раньше него, — в `event`.
async fn ask<'b>(
    channel: &mut vmbus::Channel,
    number: u64,
    payload: &[u8],
    buffer: &'b mut [u8; PACKET],
    mut event: impl FnMut(Event),
) -> Result<&'b [u8], Failure> {
    channel.send(Kind::Request, number, payload).map_err(|_| "cannot send a packet")?;
    let until = time::uptime_us() + TIMEOUT_US;
    let mut packet = [0; PACKET];
    while time::uptime_us() < until && !channel.gone() {
        match channel.receive(&mut packet) {
            Ok(None) => vmbus::pause().await,
            Ok(Some(packet)) => match packet.kind {
                Received::Completion { transaction } if transaction == number => {
                    let len = packet.payload.len().min(buffer.len());
                    buffer[..len].copy_from_slice(&packet.payload[..len]);
                    return Ok(&buffer[..len]);
                }
                Received::Completion { .. } => {}
                _ => match Event::parse(packet.payload) {
                    Some(found) => event(found),
                    None => log!("vpci", "skipped a message of the host"),
                },
            },
            Err(e) => {
                log!("vpci", "incoming ring: {e:?}");
                return Err("broken incoming ring");
            }
        }
    }
    Err("no answer of the PCI bus")
}

impl Bus {
    /// Открывает шину и включает первую её карту.
    pub async fn open(offer: &Offer) -> Result<Self, Failure> {
        let memory = vmbus::Shared::new(2 * RING_FRAMES).ok_or("no memory")?;
        let mut channel = vmbus::Channel::new(offer, memory)?;
        channel.open().await?;
        let (window, device, bars) = Self::start(&mut channel).await?;
        Ok(Self { channel, window, device, bars, next_request: 100, ejected: false, msix: None })
    }

    async fn start(
        channel: &mut vmbus::Channel,
    ) -> Result<(u64, Device, [Option<Region>; 6]), Failure> {
        let mut buffer = [0; PACKET];
        let mut number = 1;
        let mut version = None;
        for v in VERSIONS {
            number += 1;
            if pci::accepted(ask(channel, number, &pci::version(v), &mut buffer, |_| ()).await?) {
                version = Some(v);
                break;
            }
        }
        let version = version.ok_or("the host knows none of our versions of the PCI bus")?;

        let window = place(WINDOW)?;
        let mut devices = [None; MAX_DEVICES];
        // Список карт хост присылает до ответа на это.
        let entered = ask(channel, number + 1, &pci::enter(window), &mut buffer, |e| {
            if let Event::Devices(found) = e {
                devices = found;
            }
        })
        .await?;
        if !pci::accepted(entered) {
            return Err("the host did not switch the PCI bus on");
        }
        let device = devices.into_iter().flatten().next().ok_or("the PCI bus is empty")?;
        let request = pci::requirements(device.slot);
        let needs = ask(channel, number + 2, &request, &mut buffer, |_| ()).await?;
        let masks = pci::bars(needs).ok_or("the host does not tell the size of the card")?;
        let request = pci::start(device.slot);
        if !pci::accepted(ask(channel, number + 3, &request, &mut buffer, |_| ()).await?) {
            return Err("the host did not start the card");
        }

        let window = memory::map_mmio(window, WINDOW);
        let config = Config { window, slot: device.slot.number() };
        let mut bars = [None; 6];
        let mut index = 0;
        while index < bars.len() {
            let Some((size, wide)) = pci::bar_size(&masks, index) else {
                index += 1;
                continue;
            };
            if !wide {
                return Err("the card wants addresses below 4 GiB");
            }
            let phys = place(size)?;
            let at = BAR + 4 * index as u16;
            config.write(at, phys as u32 | masks[index] & 0xf);
            config.write(at + 4, (phys >> 32) as u32);
            bars[index] = Some(Region { phys, size });
            index += 2;
        }
        config.write(COMMAND, MEMORY_AND_MASTER);
        log!(
            "vpci",
            "card {:04x}:{:04x}, serial {}, protocol {}.{}, registers {:x?}",
            device.vendor,
            device.device,
            device.serial,
            version >> 16,
            version & 0xffff,
            bars.iter().flatten().map(|r| (r.phys, r.size)).collect::<alloc::vec::Vec<_>>()
        );
        Ok((window, device, bars))
    }

    fn config(&self) -> Config {
        Config { window: self.window, slot: self.device.slot.number() }
    }

    /// Отображает `len` байт памяти за регистром `bar` с места `offset`.
    pub fn map(&self, bar: usize, offset: u64, len: u64) -> Result<u64, Failure> {
        let region = self.bars.get(bar).copied().flatten().ok_or("the card has no such register")?;
        match offset.checked_add(len) {
            Some(end) if end <= region.size => Ok(memory::map_mmio(region.phys + offset, len)),
            _ => Err("the place is outside the card"),
        }
    }

    /// Находит таблицу прерываний; все записи закрыты.
    fn msix(&mut self) -> Result<Msix, Failure> {
        if let Some(found) = self.msix {
            return Ok(found);
        }
        const NONE: Failure = "the card has no table of interrupts";
        let config = self.config();
        let mut at = config.read(CAPABILITIES) as u8 & !3;
        // Список с петлёй от хоста загрузку не повесит.
        for _ in 0..48 {
            if at < 0x40 {
                return Err(NONE);
            }
            let word = config.read(at.into());
            if word as u8 == MSIX {
                break;
            }
            at = (word >> 8) as u8 & !3;
        }
        let word = config.read(at.into());
        if !(0x40..=0xf4).contains(&at) || word as u8 != MSIX {
            return Err(NONE);
        }
        let entries = (word >> 16 & 0x7ff) as u16 + 1;
        let place = config.read(u16::from(at) + 4);
        let len = u64::from(entries) * 16;
        let table = self.map((place & 7) as usize, u64::from(place & !7), len)?;
        config.write(at.into(), word | MSIX_ENABLE | MSIX_MASK_ALL);
        let msix = Msix { offset: at.into(), table, entries };
        for entry in 0..entries {
            msix.write(entry, 3, 1);
        }
        config.write(at.into(), (word | MSIX_ENABLE) & !MSIX_MASK_ALL);
        self.msix = Some(msix);
        Ok(msix)
    }

    /// Прерывание карты `entry` приходит как `vector` на процессор `processor`
    /// (номер у гипервизора).
    pub async fn interrupt(
        &mut self,
        entry: u16,
        vector: u8,
        processor: u16,
    ) -> Result<Message, Failure> {
        let msix = self.msix()?;
        if entry >= msix.entries {
            return Err("the card has fewer interrupts");
        }
        let request = pci::interrupt(self.device.slot, vector, &[processor]);
        let request = request.ok_or("bad request for an interrupt")?;
        let mut buffer = [0; PACKET];
        self.next_request += 1;
        let ejected = &mut self.ejected;
        let answer = ask(&mut self.channel, self.next_request, &request, &mut buffer, |e| {
            *ejected |= matches!(e, Event::Eject(_));
        });
        let message = Message::parse(answer.await?).ok_or("the host refused an interrupt")?;
        msix.write(entry, 0, message.address as u32);
        msix.write(entry, 1, (message.address >> 32) as u32);
        msix.write(entry, 2, message.data);
        msix.write(entry, 3, 0);
        Ok(message)
    }
}

/// Настройки карты через окно шины.
#[derive(Clone, Copy)]
struct Config {
    window: u64,
    slot: u32,
}

impl Config {
    fn register(self, offset: u16) -> *mut u32 {
        assert!(offset.is_multiple_of(4) && u64::from(offset) < WINDOW - CONFIG);
        // SAFETY: первая страница окна отображена; туда идёт только номер слота.
        // Запись не обгоняет следующее обращение: окно без кэша.
        unsafe { (self.window as *mut u32).write_volatile(self.slot) };
        (self.window + CONFIG + u64::from(offset)) as *mut u32
    }

    fn read(self, offset: u16) -> u32 {
        // SAFETY: адрес внутри второй страницы окна (проверено в `register`).
        unsafe { self.register(offset).read_volatile() }
    }

    fn write(self, offset: u16, value: u32) {
        // SAFETY: как в `read`.
        unsafe { self.register(offset).write_volatile(value) };
    }
}

impl Msix {
    /// Слово `word` записи: адрес (0, 1), данные (2), запрет (3).
    fn write(self, entry: u16, word: u64, value: u32) {
        assert!(entry < self.entries && word < 4);
        let at = self.table + u64::from(entry) * 16 + word * 4;
        // SAFETY: запись внутри отображённой таблицы (проверено выше).
        unsafe { (at as *mut u32).write_volatile(value) };
    }
}

/// Ждёт карту и читает её первые регистры (стенд `tools/azure.sh`). Хост
/// предлагает карту после подъёма `netvsc`.
pub fn spawn_test() {
    crate::executor::spawn(async {
        loop {
            for offer in vmbus::take(wsos_hyperv::class::PCI) {
                match test(&offer).await {
                    // Шина остаётся открытой до перезагрузки.
                    Ok(bus) => core::mem::forget(bus),
                    Err(e) => log!("test", "FAIL vpci-test: {e}"),
                }
            }
            crate::timer::sleep_ms(500).await;
        }
    });
}

async fn test(offer: &Offer) -> Result<Bus, Failure> {
    let mut bus = Bus::open(offer).await?;
    let base = bus.map(0, 0, 0x40)?;
    // SAFETY: регистр внутри отображённого участка карты.
    let read = |at: u64| unsafe { ((base + at) as *const u32).read_volatile() };
    let version = read(0);
    let words = [8, 12, 16, 24, 28, 32].map(read);
    let message = bus.interrupt(0, crate::apic::NET_VECTOR, vmbus::processor() as u16).await?;
    let msix = bus.msix.ok_or("no table")?;
    log!(
        "test",
        "ok   vpci-test: version {}.{}.{}, registers {words:x?}, {} interrupts ({:#x}), {message:x?}",
        version >> 24,
        version >> 16 & 0xff,
        version & 0xffff,
        msix.entries,
        bus.config().read(msix.offset)
    );
    Ok(bus)
}
