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
use alloc::vec::Vec;
use wsos_hyperv::message::Offer;
use wsos_hyperv::pci::{self, CONFIG, Device, Event, MAX_DEVICES, Message, VERSIONS, WINDOW};
use wsos_hyperv::ring::{Kind, Received};

type Failure = &'static str;

/// Страниц в кольцах канала, на оба направления.
pub const RING_FRAMES: u64 = 8;
const TIMEOUT_US: u64 = 2_000_000;
/// Столько ждать, пока хост отзовёт канал карты, которую забрал.
const RESCIND_US: u64 = 10_000_000;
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

/// Участок свободных адресов, который занимали карты.
struct Place {
    phys: u64,
    size: u64,
    busy: bool,
    /// Куда отображён целиком: отображения ядро не снимает.
    virt: Option<u64>,
}

/// Выданные участки по возрастанию адресов.
static PLACES: IrqMutex<Vec<Place>> = IrqMutex::new("vpci addresses", Vec::new());

/// Свободный участок адресов под `size` байт (степень двойки). Берётся из
/// диапазона выше 4 ГиБ: в нижнем лежит кадровый буфер.
fn place(size: u64) -> Result<u64, Failure> {
    const FULL: Failure = "no free address space for the card";
    let (start, len) = acpi::free_memory().ok_or("the firmware names no free address space")?;
    let mut places = PLACES.lock();
    if let Some(place) = places.iter_mut().find(|p| !p.busy && p.size == size) {
        place.busy = true;
        return Ok(place.phys);
    }
    let used = places.last().map_or(start, |p| p.phys + p.size);
    let phys = used.checked_next_multiple_of(size).ok_or(FULL)?;
    if phys.checked_add(size).is_none_or(|end| end > start + len) {
        return Err(FULL);
    }
    places.push(Place { phys, size, busy: true, virt: None });
    Ok(phys)
}

/// Где участок `phys` отображён.
fn mapped(phys: u64) -> Result<u64, Failure> {
    let mut places = PLACES.lock();
    let place = places.iter_mut().find(|p| p.phys == phys).ok_or("not our address")?;
    Ok(*place.virt.get_or_insert_with(|| memory::map_mmio(place.phys, place.size)))
}

/// Участком больше никто не пользуется.
fn vacate(phys: u64) {
    if let Some(place) = PLACES.lock().iter_mut().find(|p| p.phys == phys) {
        place.busy = false;
    }
}

/// Карты, которым открыт доступ к памяти.
static MASTERS: IrqMutex<Vec<Config>> = IrqMutex::new("vpci cards", Vec::new());

/// Закрывает картам доступ к памяти: перед передачей управления другому ядру,
/// пока шина VMBus ещё подключена.
pub fn stop() {
    for config in core::mem::take(&mut *MASTERS.lock()) {
        config.write(COMMAND, 0);
    }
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
    /// Окно настроек: физический адрес; `None` — шина ещё не включена.
    window: Option<u64>,
    /// Пустая, пока карта не найдена.
    pub device: Option<Device>,
    pub bars: [Option<Region>; 6],
    next_request: u64,
    /// Хост забирает карту.
    ejected: bool,
    msix: Option<Msix>,
}

/// Таблица прерываний карты.
#[derive(Clone, Copy)]
struct Msix {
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
    /// Шина на канале `offer`; память колец — [`RING_FRAMES`] страниц, до успеха
    /// [`Self::close`] она у хоста.
    pub fn new(offer: &Offer, memory: vmbus::Shared) -> Result<Self, Failure> {
        Ok(Self {
            channel: vmbus::Channel::new(offer, memory)?,
            window: None,
            device: None,
            bars: [None; 6],
            next_request: 0,
            ejected: false,
            msix: None,
        })
    }

    async fn ask<'b>(
        &mut self,
        payload: &[u8],
        buffer: &'b mut [u8; PACKET],
        devices: &mut [Option<Device>; MAX_DEVICES],
    ) -> Result<&'b [u8], Failure> {
        self.next_request += 1;
        let ejected = &mut self.ejected;
        ask(&mut self.channel, self.next_request, payload, buffer, |event| match event {
            Event::Devices(found) => *devices = found,
            Event::Eject(_) => *ejected = true,
        })
        .await
    }

    /// Открывает шину и включает первую её карту. После ошибки — [`Self::close`].
    pub async fn open(&mut self) -> Result<(), Failure> {
        self.channel.open().await?;
        let mut buffer = [0; PACKET];
        let mut devices = [None; MAX_DEVICES];
        let mut version = None;
        for v in VERSIONS {
            let answer = self.ask(&pci::version(v), &mut buffer, &mut devices).await?;
            if pci::accepted(answer) {
                version = Some(v);
                break;
            }
        }
        let version = version.ok_or("the host knows none of our versions of the PCI bus")?;

        let window = place(WINDOW)?;
        self.window = Some(window);
        // Список карт хост присылает до ответа на это.
        if !pci::accepted(self.ask(&pci::enter(window), &mut buffer, &mut devices).await?) {
            return Err("the host did not switch the PCI bus on");
        }
        let device = devices.into_iter().flatten().next().ok_or("the PCI bus is empty")?;
        self.device = Some(device);
        let request = pci::requirements(device.slot);
        let needs = self.ask(&request, &mut buffer, &mut devices).await?;
        let masks = pci::bars(needs).ok_or("the host does not tell the size of the card")?;
        if !pci::accepted(self.ask(&pci::start(device.slot), &mut buffer, &mut devices).await?) {
            return Err("the host did not start the card");
        }

        let config = self.config()?;
        let mut index = 0;
        while index < self.bars.len() {
            let Some((size, wide)) = pci::bar_size(&masks, index) else {
                index += 1;
                continue;
            };
            if !wide {
                return Err("the card wants addresses below 4 GiB");
            }
            let phys = place(size)?;
            self.bars[index] = Some(Region { phys, size });
            let at = BAR + 4 * index as u16;
            config.write(at, phys as u32 | masks[index] & 0xf);
            config.write(at + 4, (phys >> 32) as u32);
            index += 2;
        }
        MASTERS.lock().push(config);
        config.write(COMMAND, MEMORY_AND_MASTER);
        log!(
            "vpci",
            "card {:04x}:{:04x}, serial {}, protocol {}.{}, registers {:x?}",
            device.vendor,
            device.device,
            device.serial,
            version >> 16,
            version & 0xffff,
            self.bars.iter().flatten().map(|r| (r.phys, r.size)).collect::<Vec<_>>()
        );
        Ok(())
    }

    /// Разбирает, что сказал хост. `false` — карту он забрал или забирает.
    pub fn alive(&mut self) -> bool {
        let mut buffer = [0; PACKET];
        while !self.ejected && !self.channel.gone() && self.channel.has_input() {
            match self.channel.receive(&mut buffer) {
                Ok(Some(packet)) => match Event::parse(packet.payload) {
                    Some(Event::Eject(_)) => self.ejected = true,
                    Some(Event::Devices(found)) => {
                        self.ejected = !found.iter().flatten().any(|d| Some(d.slot) == self.slot());
                    }
                    None => {}
                },
                Ok(None) => break,
                Err(_) => self.ejected = true,
            }
        }
        !self.ejected && !self.channel.gone()
    }

    fn slot(&self) -> Option<pci::Slot> {
        self.device.map(|d| d.slot)
    }

    /// Выключает карту и шину и закрывает канал: ни карта, ни хост больше не
    /// трогают ничего из отданной им памяти. `true` — устройства больше нет, хост
    /// предложит его заново. После ошибки вызов можно повторить.
    pub async fn close(&mut self) -> Result<bool, Failure> {
        if let Ok(config) = self.config() {
            MASTERS.lock().retain(|c| *c != config);
            config.write(COMMAND, 0);
        }
        if let Some(slot) = self.slot()
            && !self.channel.gone()
        {
            if self.ejected {
                _ = self.channel.send(Kind::InBand, 0, &pci::ejected(slot));
                let until = time::uptime_us() + RESCIND_US;
                while !self.channel.gone() && time::uptime_us() < until {
                    vmbus::pause().await;
                }
            } else {
                _ = self.channel.send(Kind::InBand, 0, &pci::release(slot));
                let mut buffer = [0; PACKET];
                _ = self.ask(&pci::exit(), &mut buffer, &mut [None; MAX_DEVICES]).await;
            }
        }
        let rescinded = self.channel.close().await?;
        for bar in &mut self.bars {
            if let Some(region) = bar.take() {
                vacate(region.phys);
            }
        }
        if let Some(window) = self.window.take() {
            vacate(window);
        }
        self.device = None;
        Ok(rescinded)
    }

    fn config(&self) -> Result<Config, Failure> {
        const NONE: Failure = "the card is not found yet";
        let window = mapped(self.window.ok_or(NONE)?)?;
        Ok(Config { window, slot: self.slot().ok_or(NONE)?.number() })
    }

    /// Память за регистром `bar`: где отображена и её размер.
    pub fn map(&self, bar: usize) -> Result<(u64, u64), Failure> {
        let region = self.bars.get(bar).copied().flatten().ok_or("the card has no such register")?;
        Ok((mapped(region.phys)?, region.size))
    }

    /// Находит таблицу прерываний; все записи закрыты.
    fn msix(&mut self) -> Result<Msix, Failure> {
        if let Some(found) = self.msix {
            return Ok(found);
        }
        const NONE: Failure = "the card has no table of interrupts";
        let config = self.config()?;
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
        let (base, size) = self.map((place & 7) as usize)?;
        let offset = u64::from(place & !7);
        if offset + len > size {
            return Err("the table of interrupts is outside the card");
        }
        let table = base + offset;
        config.write(at.into(), word | MSIX_ENABLE | MSIX_MASK_ALL);
        let msix = Msix { table, entries };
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
    ) -> Result<(), Failure> {
        let msix = self.msix()?;
        if entry >= msix.entries {
            return Err("the card has fewer interrupts");
        }
        let slot = self.slot().ok_or("the card is not found yet")?;
        let request = pci::interrupt(slot, vector, &[processor]);
        let request = request.ok_or("bad request for an interrupt")?;
        let mut buffer = [0; PACKET];
        let answer = self.ask(&request, &mut buffer, &mut [None; MAX_DEVICES]).await?;
        let message = Message::parse(answer).ok_or("the host refused an interrupt")?;
        msix.write(entry, 0, message.address as u32);
        msix.write(entry, 1, (message.address >> 32) as u32);
        msix.write(entry, 2, message.data);
        msix.write(entry, 3, 0);
        Ok(())
    }
}

/// Настройки карты через окно шины.
#[derive(Clone, Copy, PartialEq)]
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
