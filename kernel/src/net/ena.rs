//! Amazon ENA (AWS Nitro): сетевая карта для адаптера smoltcp (`nic.rs`).
//!
//! Протокол — крейт `wsos-ena`; здесь регистры BAR0, память колец и порядок
//! инициализации. Как и virtio-net, устройство опрашивается
//! без прерываний: очереди завершений создаются без MSI-X.
//!
//! Одна пара очередей. Отправка — через LLQ (очередь в памяти устройства,
//! BAR2), если устройство её предлагает, иначе из памяти хоста. Разгрузка
//! отправки — как у virtio (`device::TSO`): контрольную сумму TCP досчитывает
//! устройство, сегменты до 16 КиБ оно режет само.
//!
//! Нарушение протокола устройством (`Fault`), фатальная ошибка, пропавший
//! keep-alive и зависшая отправка останавливают карту: устройство
//! сбрасывается с причиной, кадры, бывшие у него, адаптер получает обратно
//! (потерянные TCP передаст заново). Через паузу карта инициализируется
//! заново в той же памяти колец; при неудаче пауза растёт.

use super::nic::{RxChecksum, TxOffload};
use crate::{memory, metrics, pci, time};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use core::task::{Context, Poll, Waker};
use virtio_drivers::transport::pci::bus::{Command, ConfigurationAccess, DeviceFunction, PciRoot};
use wsos_ena::admin::{
    self, Admin, Aenq, Command as AdminCommand, Direction, Event, Placement, Response, feature,
    group,
};
use wsos_ena::io::{
    LLQ_ENTRY, Offload, RX_CDESC, RX_DESC, RxQueue, TX_CDESC, TX_DESC, TxFrame, TxQueue,
};
use wsos_ena::regs::{self, Caps, ResetReason, Status};
use wsos_ena::{Dma, Fault};

type Result<T> = core::result::Result<T, &'static str>;

const PAGE: usize = 4096;
/// Глубина AQ, ACQ и AENQ.
const ADMIN_DEPTH: u16 = 32;
/// Глубина очередей ввода-вывода (и буферов приёма). 1024, как у драйвера
/// Linux: всплеск отправки четырёх соединений по 256 КиБ при 256 записях
/// кончался таймаутами повтора (A/B 2026-12-11). Кольца virtio
/// ограничены устройством (`net::QUEUE_SIZE`). LLQ глубже, чем даёт
/// устройство, не создаётся — очередь отправки тогда в памяти хоста.
/// `WSOS_ENA_QUEUE=N` при сборке — `N` (A/B на стенде).
const IO_DEPTH: u16 = match option_env!("WSOS_ENA_QUEUE") {
    Some(s) => crate::smp::parse_u64(s) as u16,
    None => 1024,
};
// Таблицы буферов — по глубине кольца, а номера буферов — до QUEUE_SIZE.
const _: () = assert!(
    IO_DEPTH.is_power_of_two() && IO_DEPTH as usize >= super::QUEUE_SIZE,
    "WSOS_ENA_QUEUE must be a power of two, not less than WSOS_NET_QUEUE"
);
/// Желаемый MTU интерфейса (IP, без заголовка Ethernet). Внутри VPC EC2
/// пропускает кадры до 9001 байта, а лимит карты — пакеты в секунду
/// (`ena_pps_allowance_exceeded`): крупный кадр несёт вшестеро больше данных.
/// Соединения из интернета это не затрагивает — их MSS (≤ 1460) меньше.
/// Берётся не больше `max_mtu` устройства; не принят — [`BASE_MTU`].
/// `WSOS_ENA_MTU=N` при сборке — `N` (1500 — обычные кадры).
const WANT_MTU: u32 = match option_env!("WSOS_ENA_MTU") {
    Some(s) => crate::smp::parse_u64(s) as u32,
    None => 9001,
};
/// MTU Ethernet по умолчанию: его устройство пропускает без настройки.
const BASE_MTU: u32 = 1500;
/// Без keep-alive дольше этого устройство считается зависшим.
const KEEP_ALIVE_TIMEOUT_US: u64 = 6_000_000;
/// Кадры у устройства без единого завершения дольше этого — отправка зависла.
const TX_TIMEOUT_US: u64 = 5_000_000;
/// Проверки состояния (AENQ, регистр DEV_STS, таймауты) не чаще раза в
/// столько: чтение регистра BAR0 на каждом кадре стоило 7–14% процессора
/// под нагрузкой (профиль на m7i-flex).
const HOUSEKEEPING_US: u64 = 1_000;
/// Перерыв между проверками длиннее этого — остановка машины (пауза,
/// миграция) вместе с картой: в её молчание идёт только это.
const MAX_GAP_US: u64 = TX_TIMEOUT_US / 5;
/// Счётчики карты (`GET_STATS`) — раз в столько: админ-команда ждёт ответа
/// синхронно (сотни микросекунд), чаще незачем.
const STATS_US: u64 = 5_000_000;
/// Пауза перед повторной инициализацией: первая и наибольшая.
const RETRY_MIN_US: u64 = 100_000;
const RETRY_MAX_US: u64 = 60_000_000;
/// Сборка с заданной переменной `WSOS_ENA_FAULT_TEST` (стенд EC2): карта намеренно
/// сбрасывается через 20 с после старта и затем каждые 30 с — проверка
/// восстановления под нагрузкой.
const FAULT_TEST: bool = option_env!("WSOS_ENA_FAULT_TEST").is_some();
const FAULT_TEST_FIRST_US: u64 = 20_000_000;
const FAULT_TEST_PERIOD_US: u64 = 30_000_000;
/// Тип ОС в сведениях о хосте. Значения «другая» в протоколе нет; WS-OS
/// исполняет программы Linux, поэтому — Linux (1).
const HOST_OS: u32 = 1;
/// Версия драйвера в сведениях о хосте. Прошивка ENA, по наблюдению iPXE,
/// толкует это поле; берётся то же значение, что у iPXE.
const DRIVER_VERSION: u32 = 2;

/// Регистры BAR0.
#[derive(Clone, Copy)]
struct Registers(usize);

impl Registers {
    fn read(self, offset: usize) -> u32 {
        // SAFETY: смещение внутри отображённого некешируемого BAR0.
        unsafe { read_volatile((self.0 + offset) as *const u32) }
    }

    fn write(self, offset: usize, value: u32) {
        // SAFETY: смещение внутри отображённого некешируемого BAR0.
        unsafe { write_volatile((self.0 + offset) as *mut u32, value) }
    }

    fn address(self, lo: usize, hi: usize, phys: u64) {
        self.write(lo, phys as u32);
        self.write(hi, (phys >> 32) as u32);
    }

    fn status(self) -> Status {
        Status(self.read(regs::DEV_STS))
    }

    /// Ждёт, пока бит «идёт сброс» станет `on`.
    async fn wait_reset(self, on: bool, timeout: u64) -> Result<()> {
        let deadline = time::uptime_us() + timeout;
        loop {
            let status = self.status();
            if status.0 == u32::MAX {
                return Err("ENA registers read as all ones");
            }
            if status.reset_in_progress() == on {
                return Ok(());
            }
            if time::uptime_us() >= deadline {
                return Err("ENA reset timeout");
            }
            pause().await;
        }
    }
}

/// Уступка до следующего опроса [`BringUp`].
async fn pause() {
    let mut paused = false;
    poll_fn(|_| {
        if core::mem::replace(&mut paused, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Ждёт на месте: при открытии карты исполнителя ещё нет.
fn wait<T>(mut work: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    loop {
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(done) = work.as_mut().poll(&mut cx) {
            return done;
        }
        core::hint::spin_loop();
    }
}

/// Кольцо в памяти хоста: непрерывные кадры, отданные устройству.
/// Освобождается, только если карта не открылась и больше в него не пишет
/// ([`Rings::free`]). Копия — те же кадры: она у [`BringUp`], пока у карты нет
/// [`Live`].
#[derive(Clone, Copy)]
struct HostRing {
    phys: u64,
    virt: usize,
    len: usize,
}

/// Участок `[offset, offset + count)` внутри `len` байт (без переполнения суммы:
/// в выпуске она обернулась бы молча).
fn within(offset: usize, count: usize, len: usize) -> bool {
    offset.checked_add(count).is_some_and(|end| end <= len)
}

impl HostRing {
    fn new(len: usize) -> Result<Self> {
        let pages = len.div_ceil(PAGE);
        let phys = memory::alloc_frames(pages as u64).ok_or("no DMA memory for ENA ring")?;
        let virt = memory::phys_to_virt(phys) as usize;
        // SAFETY: кадры только что выделены и отображены.
        unsafe { (virt as *mut u8).write_bytes(0, pages * PAGE) };
        Ok(Self { phys, virt, len })
    }

    fn free(self) {
        memory::free_frames(self.phys, self.len.div_ceil(PAGE) as u64);
    }

    fn clear(&mut self) {
        // SAFETY: кольцо целиком в своих кадрах; устройство после сброса в него не пишет.
        unsafe { (self.virt as *mut u8).write_bytes(0, self.len) };
    }
}

impl Dma for HostRing {
    // Словами по 8 байт, где выровнено (дескрипторы и завершения — по 8 и
    // 16 байт): побайтный обход стоил на каждом кадре десятки обращений.
    fn read(&self, offset: usize, buf: &mut [u8]) {
        assert!(within(offset, buf.len(), self.len));
        let mut i = 0;
        while i < buf.len() {
            let at = self.virt + offset + i;
            if at % 8 == 0 && buf.len() - i >= 8 {
                // SAFETY: в пределах кольца (проверено выше), выровнено.
                let v = unsafe { read_volatile(at as *const u64) };
                buf[i..i + 8].copy_from_slice(&v.to_le_bytes());
                i += 8;
            } else {
                // SAFETY: в пределах кольца (проверено выше).
                buf[i] = unsafe { read_volatile(at as *const u8) };
                i += 1;
            }
        }
    }

    fn write(&mut self, offset: usize, data: &[u8]) {
        assert!(within(offset, data.len(), self.len));
        let mut i = 0;
        while i < data.len() {
            let at = self.virt + offset + i;
            if at % 8 == 0 && data.len() - i >= 8 {
                let v = u64::from_le_bytes(data[i..i + 8].try_into().expect("8 bytes"));
                // SAFETY: в пределах кольца (проверено выше), выровнено.
                unsafe { write_volatile(at as *mut u64, v) };
                i += 8;
            } else {
                // SAFETY: в пределах кольца (проверено выше).
                unsafe { write_volatile(at as *mut u8, data[i]) };
                i += 1;
            }
        }
    }

    fn acquire(&self) {
        fence(Ordering::Acquire);
    }
}

/// Окно LLQ в BAR2: только запись, 64-битными словами.
struct LlqWindow {
    virt: usize,
    len: usize,
}

impl Dma for LlqWindow {
    fn read(&self, _offset: usize, buf: &mut [u8]) {
        buf.fill(0);
    }

    fn write(&mut self, offset: usize, data: &[u8]) {
        assert!(offset % 8 == 0 && data.len() % 8 == 0 && within(offset, data.len(), self.len));
        // Записи в кольцо хоста и буфер кадра — до записи в устройство.
        fence(Ordering::Release);
        for (i, word) in data.as_chunks::<8>().0.iter().enumerate() {
            let v = u64::from_le_bytes(*word);
            // SAFETY: в пределах отображённого окна LLQ (проверено выше).
            unsafe { write_volatile((self.virt + offset + i * 8) as *mut u64, v) };
        }
    }
}

/// `sfence`: записи в окно LLQ (write-combining) и в память дошли до
/// устройства раньше следующей записи в его регистры. `fence(Release)` на
/// x86 — только барьер компилятора, буферы WC он не сбрасывает.
fn store_fence() {
    // SAFETY: `sfence` есть на любом x86-64 и ничего, кроме порядка, не меняет.
    unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
}

/// Причина остановки карты.
#[derive(Clone, Copy, Debug)]
enum Stop {
    Fault(Fault),
    FatalStatus,
    FatalEvent,
    KeepAlive,
    /// Кадры у устройства, а завершений нет дольше `TX_TIMEOUT_US`.
    TxStuck,
    /// Сбой, вызванный намеренно (сборка с `WSOS_ENA_FAULT_TEST`).
    Test,
}

impl Stop {
    fn reason(self) -> ResetReason {
        match self {
            Stop::Fault(f) => f.reset_reason(),
            Stop::KeepAlive | Stop::Test => ResetReason::KeepAliveTimeout,
            Stop::TxStuck => ResetReason::MissingTxCompletion,
            Stop::FatalStatus | Stop::FatalEvent => ResetReason::Generic,
        }
    }
}

/// Память, отданная устройству. Выделяется при открытии карты и после
/// сброса используется снова: кадры не освобождаются, и сбросы не тратят
/// память.
#[derive(Clone, Copy)]
struct Rings {
    aq: HostRing,
    acq: HostRing,
    aenq: HostRing,
    info: HostRing,
    tx_sq: HostRing,
    tx_cq: HostRing,
    rx_sq: HostRing,
    rx_cq: HostRing,
    /// BAR2 (окно LLQ), отображённый целиком: адрес и размер.
    llq_bar: Option<(usize, u64)>,
}

impl Rings {
    fn new() -> Result<Self> {
        let admin = usize::from(ADMIN_DEPTH) * admin::ENTRY;
        let io = usize::from(IO_DEPTH);
        let sizes = [
            admin,
            admin,
            admin,
            PAGE,
            io * TX_DESC,
            io * TX_CDESC,
            io * RX_DESC,
            io * RX_CDESC,
        ];
        let mut rings = alloc::vec::Vec::with_capacity(sizes.len());
        for len in sizes {
            match HostRing::new(len) {
                Ok(ring) => rings.push(ring),
                Err(e) => {
                    rings.into_iter().for_each(HostRing::free);
                    return Err(e);
                }
            }
        }
        Ok(Self {
            aq: rings[0],
            acq: rings[1],
            aenq: rings[2],
            info: rings[3],
            tx_sq: rings[4],
            tx_cq: rings[5],
            rx_sq: rings[6],
            rx_cq: rings[7],
            llq_bar: None,
        })
    }

    /// Возвращает кадры колец. Вызывать, только когда карта в них не пишет.
    fn free(self) {
        [
            self.aq, self.acq, self.aenq, self.info, self.tx_sq, self.tx_cq, self.rx_sq,
            self.rx_cq,
        ]
        .into_iter()
        .for_each(HostRing::free);
    }

    /// Обнуляет кольца хоста: после сброса фазы начинаются сначала.
    fn clear(&mut self) {
        for r in [
            &mut self.aq,
            &mut self.acq,
            &mut self.aenq,
            &mut self.info,
            &mut self.tx_sq,
            &mut self.tx_cq,
            &mut self.rx_sq,
            &mut self.rx_cq,
        ] {
            r.clear();
        }
    }
}

/// Очереди, созданные на устройстве. После сброса создаются заново.
struct Live {
    aenq: Aenq,
    keep_alive: bool,
    tx: TxQueue,
    /// Окно LLQ этой инициализации; `None` — очередь отправки в памяти хоста.
    tx_llq: Option<LlqWindow>,
    tx_db: usize,
    tx_cq_db: usize,
    rx: RxQueue,
    rx_db: usize,
    rx_cq_db: usize,
    /// Головы CQ, уже сообщённые устройству (звонок головы — в `flush`).
    tx_cq_told: u32,
    rx_cq_told: u32,
    /// Очередь админ-команд этой инициализации: счётчики `GET_STATS` на ходу.
    admin: Admin,
    admin_timeout: u64,
    /// Какие счётчики спрашивать: BASIC — у всех, ENI — если устройство их даёт.
    /// Отказ устройства выключает вид до следующей инициализации.
    basic_stats: bool,
    eni_stats: bool,
    /// Запрос счётчиков в пути: вид и срок ответа.
    stats_pending: Option<(u8, u64)>,
}

pub struct EnaNic {
    regs: Registers,
    regs_size: u64,
    caps: Caps,
    bdf: u16,
    mac: [u8; 6],
    /// Разгрузка отправки: досчёт контрольной суммы TCP и разрезание (TSO).
    /// Задаётся при открытии: адаптер строит возможности smoltcp один раз.
    offload: (bool, bool),
    /// Досчёт контрольной суммы TCP для IPv6.
    offload6: bool,
    /// Разрезание TCP по IPv6 (только вместе с `offload6` и разрезанием IPv4).
    segments6: bool,
    /// MTU, принятый устройством при открытии; после сброса — тот же.
    mtu: u32,
    rings: Rings,
    /// Последнее событие устройства о линке.
    link: bool,
    /// `None` — карта остановлена и ждёт повторной инициализации.
    live: Option<Live>,
    /// Повторная инициализация в пути; `live` тогда `None`.
    rising: Option<Rising>,
    /// Буферы приёма адаптера по номеру: адрес и размер. Номер либо у
    /// устройства, либо в `rx_backlog`.
    rx_bufs: alloc::vec::Vec<Option<(u64, u16)>>,
    /// Буферы приёма, которым не хватило места в очереди (или ждущие
    /// повторной инициализации).
    rx_backlog: VecDeque<u16>,
    /// Номера кадров отправки у устройства.
    tx_busy: alloc::vec::Vec<bool>,
    /// Кадры, оставшиеся у устройства при сбросе: адаптер получает их как
    /// отправленные (потерянные кадры TCP передаст заново).
    tx_orphans: VecDeque<u16>,
    /// Длина кадра, снятого `rx_next`, ждёт `rx_finish`.
    rx_len: usize,
    /// Устройство проверило сумму TCP этого кадра.
    rx_csum_ok: bool,
    last_keep_alive: u64,
    /// Последнее завершение отправки (или момент, когда у устройства не было кадров).
    last_tx_progress: u64,
    stopped_at: u64,
    /// Первая неудачная попытка подняться после остановки.
    down_since: Option<u64>,
    /// Пауза перед следующей попыткой инициализации.
    retry_us: u64,
    /// Следующий намеренный сбой (`WSOS_ENA_FAULT_TEST`), время работы в мкс.
    next_test_fault: u64,
    /// Когда следующие проверки состояния (`housekeeping`).
    next_housekeeping: u64,
    /// Когда следующий опрос счётчиков карты.
    next_stats: u64,
}

/// Инициализация устройства. Ждать его приходится до секунд (сброс, ответы
/// админ-очереди), а карта — под замком сети с выключенными прерываниями:
/// поэтому это `async`, и [`EnaNic::maintain`] опрашивает её раз в обход.
struct BringUp {
    regs: Registers,
    regs_size: u64,
    caps: Caps,
    bdf: u16,
    /// Кольца карты: пока идёт инициализация, карта их не трогает.
    rings: Rings,
    /// Открытие карты, а не восстановление: свойства ниже ещё неизвестны.
    first: bool,
    mac: [u8; 6],
    offload: (bool, bool),
    offload6: bool,
    segments6: bool,
    mtu: u32,
    /// Устройство закончило сброс и в память больше не пишет.
    reset_done: bool,
}

type Rising = Pin<Box<dyn Future<Output = (BringUp, Result<Live>)> + Send>>;

/// Админ-очередь на время инициализации.
struct AdminQueue<'a> {
    regs: Registers,
    admin: &'a mut Admin,
    aq: &'a mut HostRing,
    acq: &'a HostRing,
    timeout: u64,
}

impl AdminQueue<'_> {
    /// Команда и ожидание ответа.
    async fn execute(&mut self, cmd: AdminCommand) -> Result<Response> {
        let opcode = cmd.opcode();
        let db = self
            .admin
            .submit(self.aq, cmd)
            .map_err(|_| "ENA admin queue busy")?;
        fence(Ordering::Release);
        self.regs.write(regs::AQ_DB, db);
        let deadline = time::uptime_us() + self.timeout;
        loop {
            match self.admin.poll(self.acq) {
                Ok(Some(r)) => {
                    if !r.ok() {
                        log!(
                            "net",
                            "ena: admin opcode {opcode} status {} ext {:#x}",
                            r.status(),
                            r.extended_status()
                        );
                    }
                    return Ok(r);
                }
                Ok(None) => {}
                Err(fault) => {
                    log!("net", "ena: admin fault {fault:?}");
                    return Err("ENA admin protocol violation");
                }
            }
            if self.regs.status().fatal() {
                return Err("ENA fatal error");
            }
            if time::uptime_us() >= deadline {
                return Err("ENA admin command timeout");
            }
            pause().await;
        }
    }

    async fn require(&mut self, cmd: AdminCommand, what: &'static str) -> Result<Response> {
        let r = self.execute(cmd).await?;
        if r.ok() { Ok(r) } else { Err(what) }
    }
}

/// Физический адрес и размер BAR памяти `bar`.
fn bar(root: &mut PciRoot<pci::PortCam>, df: DeviceFunction, bar: u8) -> Option<(u64, u64)> {
    root.bar_info(df, bar)
        .ok()
        .flatten()
        .and_then(|b| b.memory_address_size())
        .filter(|&(phys, size)| phys != 0 && size != 0 && phys.checked_add(size).is_some())
}

/// Конфигурация ENA и мостов на пути к ней: почему у функции нет BAR.
fn dump_config(df: DeviceFunction) {
    let cam = pci::PortCam;
    let words = |d: DeviceFunction, from: u8, to: u8| {
        (from..to)
            .step_by(4)
            .map(|o| cam.read_word(d, o))
            .collect::<alloc::vec::Vec<_>>()
    };
    log!(
        "net",
        "ena {:02x}:{:02x}.{} config 00..40: {:08x?}",
        df.bus,
        df.device,
        df.function,
        words(df, 0, 0x40)
    );
    for (bridge, info) in pci::devices() {
        if info.class != 0x06 || info.subclass != 0x04 {
            continue;
        }
        let buses = cam.read_word(bridge, 0x18);
        let (secondary, subordinate) = ((buses >> 8) as u8, (buses >> 16) as u8);
        if (secondary..=subordinate).contains(&df.bus) {
            log!(
                "net",
                "bridge {:02x}:{:02x}.{} cmd/buses/io/mem/pref/pref-hi: {:08x?}",
                bridge.bus,
                bridge.device,
                bridge.function,
                [
                    cam.read_word(bridge, 0x04),
                    buses,
                    cam.read_word(bridge, 0x1c),
                    cam.read_word(bridge, 0x20),
                    cam.read_word(bridge, 0x24),
                    cam.read_word(bridge, 0x28),
                    cam.read_word(bridge, 0x2c),
                ]
            );
        }
    }
}

impl BringUp {
    /// Сброс устройства и инициализация с нуля: админ-очередь, события,
    /// очереди ввода-вывода. При открытии карты MAC берётся у устройства;
    /// после сброса он не должен меняться.
    async fn run(&mut self) -> Result<Live> {
        let (regs, first) = (self.regs, self.first);
        let caps = self.caps;

        // Сброс: бит в DEV_CTL, дождаться «идёт сброс», снять, дождаться конца.
        let reset_timeout = caps.reset_timeout_us.unwrap_or(1_000_000);
        // Остановленная карта сброса уже ждёт, и с настоящей причиной
        // ([`EnaNic::stop`]): её видит AWS, затирать её нельзя.
        if first || !regs.status().reset_in_progress() {
            regs.write(regs::DEV_CTL, regs::reset(ResetReason::Normal));
        }
        regs.wait_reset(true, reset_timeout).await?;
        regs.write(regs::DEV_CTL, 0);
        regs.wait_reset(false, reset_timeout).await?;
        // Только теперь устройство не пишет в память: кольца очищаются.
        self.reset_done = true;
        self.rings.clear();

        let entry = admin::ENTRY as u16;
        let r = &mut self.rings;
        regs.address(regs::ACQ_BASE_LO, regs::ACQ_BASE_HI, r.acq.phys);
        regs.write(regs::ACQ_CAPS, regs::queue_caps(ADMIN_DEPTH, entry));
        regs.address(regs::AQ_BASE_LO, regs::AQ_BASE_HI, r.aq.phys);
        regs.write(regs::AQ_CAPS, regs::queue_caps(ADMIN_DEPTH, entry));
        regs.address(regs::AENQ_BASE_LO, regs::AENQ_BASE_HI, r.aenq.phys);
        regs.write(regs::AENQ_CAPS, regs::queue_caps(ADMIN_DEPTH, entry));
        let aenq = Aenq::new(ADMIN_DEPTH);
        let admin_timeout = caps
            .admin_timeout_us
            .unwrap_or(regs::DEFAULT_ADMIN_TIMEOUT_US);
        let mut admin = Admin::new(ADMIN_DEPTH);
        let mut adm = AdminQueue {
            regs,
            admin: &mut admin,
            aq: &mut r.aq,
            acq: &r.acq,
            timeout: admin_timeout,
        };

        // Сведения о хосте.
        r.info.write(
            0,
            &admin::host_info(
                HOST_OS,
                "WSOS",
                crate::about::VERSION,
                DRIVER_VERSION,
                self.bdf,
                crate::smp::count() as u16,
            ),
        );
        adm.require(
            AdminCommand::set_host_attributes(r.info.phys),
            "ENA rejected host attributes",
        )
        .await?;

        let attrs = adm
            .require(
                AdminCommand::get_feature(feature::DEVICE_ATTRIBUTES),
                "ENA device attributes unavailable",
            )
            .await?
            .device_attributes();
        if first {
            log!(
                "net",
                "ena: features {:#x}, capabilities {:#x} (ENI stats {}), max MTU {}, mac {:02x?}",
                attrs.supported_features,
                attrs.capabilities,
                attrs.has(admin::caps::ENI_STATS),
                attrs.max_mtu,
                attrs.mac
            );
            self.mac = attrs.mac;
        } else if attrs.mac != self.mac {
            return Err("ENA MAC changed across reset");
        }

        // События: линк, фатальная ошибка, keep-alive — из поддерживаемых.
        let mut keep_alive = false;
        if attrs.supports(feature::AENQ_CONFIG) {
            let supported = adm
                .require(
                    AdminCommand::get_feature(feature::AENQ_CONFIG),
                    "ENA AENQ config unavailable",
                )
                .await
                .map(|r| u32::from_le_bytes(r.0[8..12].try_into().unwrap()))
                .unwrap_or(0);
            let groups = supported & (group::LINK_CHANGE | group::FATAL_ERROR | group::KEEP_ALIVE);
            adm.require(AdminCommand::set_aenq(groups), "ENA rejected AENQ config")
                .await?;
            keep_alive = groups & group::KEEP_ALIVE != 0;
        }
        regs.write(regs::AENQ_HEAD_DB, aenq.head());

        // Разгрузка: при открытии — что умеет устройство; после сброса оно
        // должно уметь то же, адаптер уже на это рассчитывает.
        let (offload, offload6, segments6, rx_csum) =
            if super::device::TSO && attrs.supports(feature::STATELESS_OFFLOAD) {
                let o = adm
                    .require(
                        AdminCommand::get_feature(feature::STATELESS_OFFLOAD),
                        "ENA offload caps unavailable",
                    )
                    .await?
                    .offload();
                let csum = o.tx_l4_partial_ipv4();
                let tso = csum && o.tso_ipv4() && o.tx_l3_csum_ipv4();
                let csum6 = csum && o.tx_l4_partial_ipv6();
                (
                    (csum, tso),
                    csum6,
                    tso && csum6 && o.tso_ipv6(),
                    o.rx_l4_csum(),
                )
            } else {
                ((false, false), false, false, false)
            };
        if first {
            log!(
                "net",
                "ena: transmit offload: checksums {}, IPv6 {offload6}, TCP segmentation {}, IPv6 {segments6}",
                offload.0,
                offload.1
            );
            self.offload = offload;
            self.offload6 = offload6;
            self.segments6 = segments6;
            log!(
                "net",
                "ena: receive checksums verified by device: {rx_csum}"
            );
        } else if (self.offload.0 && !offload.0)
            || (self.offload.1 && !offload.1)
            || (self.offload6 && !offload6)
            || (self.segments6 && !segments6)
        {
            return Err("ENA offload shrank across reset");
        }

        // MTU: при открытии — желаемый в пределах устройства. Команда идёт
        // только для кадров больше BASE_MTU; отказ не мешает открытию: MTU
        // остаётся умолчанием устройства, как до поддержки крупных кадров.
        // После сброса — тот же, адаптер уже выделил под него буферы.
        if first {
            let want = WANT_MTU.min(attrs.max_mtu);
            self.mtu = BASE_MTU;
            if want > BASE_MTU && attrs.supports(feature::MTU) {
                match adm
                    .require(AdminCommand::set_mtu(want), "ENA rejected MTU")
                    .await
                {
                    Ok(_) => self.mtu = want,
                    Err(e) => log!("net", "ena: {e} {want}, using {BASE_MTU}"),
                }
            }
            log!("net", "ena: MTU {}", self.mtu);
        } else if self.mtu != BASE_MTU {
            if !attrs.supports(feature::MTU) {
                return Err("ENA MTU feature vanished across reset");
            }
            adm.require(AdminCommand::set_mtu(self.mtu), "ENA rejected MTU")
                .await?;
        }

        // LLQ, если устройство её предлагает и BAR2 есть.
        let mut llq = None;
        if let Some((bar_virt, bar_size)) = r.llq_bar.filter(|_| attrs.supports(feature::LLQ)) {
            let caps = adm
                .require(
                    AdminCommand::get_feature(feature::LLQ),
                    "ENA LLQ caps unavailable",
                )
                .await
                .map(|r| r.llq());
            match caps
                .as_ref()
                .ok()
                .and_then(|c| c.choose().map(|ch| (c, ch)))
            {
                Some((c, choice)) if c.max_depth >= u32::from(IO_DEPTH) => {
                    match adm
                        .require(AdminCommand::set_llq(&choice), "ENA rejected LLQ config")
                        .await
                    {
                        Ok(_) => llq = Some((choice, bar_virt, bar_size)),
                        // Без LLQ карта работает с очередью в памяти машины.
                        Err(e) if first => log!("net", "ena: {e}, TX queue in host memory"),
                        Err(_) => {}
                    }
                }
                _ if first => log!(
                    "net",
                    "ena: LLQ unusable ({caps:?}), TX queue in host memory"
                ),
                _ => {}
            }
        }

        // Очереди: сначала CQ, потом SQ (SQ ссылается на CQ).
        let tx_cqr = adm
            .require(
                AdminCommand::create_cq(IO_DEPTH, (TX_CDESC / 4) as u8, r.tx_cq.phys),
                "ENA TX CQ create failed",
            )
            .await?
            .created_cq();
        let rx_cqr = adm
            .require(
                AdminCommand::create_cq(IO_DEPTH, (RX_CDESC / 4) as u8, r.rx_cq.phys),
                "ENA RX CQ create failed",
            )
            .await?
            .created_cq();
        if !tx_cqr.depth.is_power_of_two()
            || !rx_cqr.depth.is_power_of_two()
            || tx_cqr.depth < 2
            || rx_cqr.depth < 2
        {
            return Err("ENA CQ depth is not a power of two");
        }
        if tx_cqr.depth > IO_DEPTH || rx_cqr.depth > IO_DEPTH {
            return Err("ENA CQ deeper than its memory");
        }

        let (tx_llq, tx_sqr) = match llq {
            Some((_, bar_virt, bar_size)) => {
                let r = adm
                    .require(
                        AdminCommand::create_sq(
                            Direction::Tx,
                            Placement::Device,
                            tx_cqr.index,
                            IO_DEPTH,
                            0,
                        ),
                        "ENA TX LLQ create failed",
                    )
                    .await?
                    .created_sq();
                if r.llq_descriptors % 8 != 0 {
                    return Err("ENA LLQ is not aligned");
                }
                let len = usize::from(IO_DEPTH) * LLQ_ENTRY;
                if u64::from(r.llq_descriptors) + len as u64 > bar_size {
                    return Err("ENA LLQ outside BAR2");
                }
                (
                    Some(LlqWindow {
                        virt: bar_virt + r.llq_descriptors as usize,
                        len,
                    }),
                    r,
                )
            }
            None => {
                let sqr = adm
                    .require(
                        AdminCommand::create_sq(
                            Direction::Tx,
                            Placement::Host,
                            tx_cqr.index,
                            IO_DEPTH,
                            r.tx_sq.phys,
                        ),
                        "ENA TX SQ create failed",
                    )
                    .await?
                    .created_sq();
                (None, sqr)
            }
        };
        let rx_sqr = adm
            .require(
                AdminCommand::create_sq(
                    Direction::Rx,
                    Placement::Host,
                    rx_cqr.index,
                    IO_DEPTH,
                    r.rx_sq.phys,
                ),
                "ENA RX SQ create failed",
            )
            .await?
            .created_sq();
        let doorbells = [
            tx_sqr.doorbell,
            rx_sqr.doorbell,
            tx_cqr.head_doorbell,
            rx_cqr.head_doorbell,
        ];
        for (i, off) in doorbells.into_iter().enumerate() {
            // Звонка головы у новых карт нет: смещение 0, и в него не пишут.
            if off == 0 && i >= 2 {
                continue;
            }
            if u64::from(off) + 4 > self.regs_size {
                return Err("ENA doorbell outside BAR0");
            }
            // Запись в него меняла бы регистр управления или чужую очередь.
            if (off as usize) < regs::END || doorbells[..i].contains(&off) {
                return Err("ENA doorbell overlaps another register");
            }
            if off % 4 != 0 {
                return Err("ENA doorbell is not aligned");
            }
        }
        if first {
            log!(
                "net",
                "ena: TX {} (SQ {}, CQ {} x{}, burst {}), RX SQ {}, CQ {} x{}, keep-alive {}",
                if llq.is_some() { "LLQ" } else { "host" },
                tx_sqr.index,
                tx_cqr.index,
                tx_cqr.depth,
                llq.as_ref().map_or(0, |(c, _, _)| c.max_tx_burst),
                rx_sqr.index,
                rx_cqr.index,
                rx_cqr.depth,
                keep_alive
            );
        }
        Ok(Live {
            aenq,
            keep_alive,
            tx: TxQueue::new(
                IO_DEPTH,
                IO_DEPTH,
                tx_cqr.depth,
                llq.as_ref().map(|(c, _, _)| c),
            ),
            tx_llq,
            tx_db: tx_sqr.doorbell as usize,
            tx_cq_db: tx_cqr.head_doorbell as usize,
            rx: RxQueue::new(IO_DEPTH, IO_DEPTH, rx_cqr.depth),
            rx_db: rx_sqr.doorbell as usize,
            rx_cq_db: rx_cqr.head_doorbell as usize,
            tx_cq_told: 0,
            rx_cq_told: 0,
            admin,
            admin_timeout,
            basic_stats: true,
            eni_stats: attrs.has(admin::caps::ENI_STATS),
            stats_pending: None,
        })
    }
}

impl EnaNic {
    pub fn open(df: DeviceFunction) -> Result<Self> {
        let mut root = PciRoot::new(pci::PortCam);
        // Прошивка может оставить BAR карты пустыми (EC2 m7i-flex): тогда их размещает ядро.
        if bar(&mut root, df, regs::REGS_BAR).is_none() {
            pci::assign_bars(df);
        }
        let Some((phys, size)) = bar(&mut root, df, regs::REGS_BAR) else {
            dump_config(df);
            return Err("ENA has no memory BAR0");
        };
        if size < regs::REGS_MIN {
            return Err("ENA BAR0 too small");
        }
        let mem_bar = bar(&mut root, df, regs::MEM_BAR);
        let (_, command) = root.get_status_command(df);
        root.set_command(
            df,
            command | Command::MEMORY_SPACE | Command::BUS_MASTER | Command::INTERRUPT_DISABLE,
        );
        // MSI и MSI-X, оставленные прошивкой, выключены: ядро опрашивает.
        let mut access = pci::PortCam;
        for cap in root.capabilities(df).take(48) {
            let mask = match cap.id {
                0x05 => 1 << 16,
                0x11 => 1 << 31,
                _ => continue,
            };
            access.write_word(df, cap.offset, access.read_word(df, cap.offset) & !mask);
        }
        let regs = Registers(memory::map_mmio(phys, size) as usize);

        let version = regs.read(regs::VERSION);
        let controller = regs.read(regs::CONTROLLER_VERSION);
        let caps = Caps::parse(regs.read(regs::CAPS));
        log!(
            "net",
            "ena at {:02x}:{:02x}.{}: version {:#x}, controller {:#x}, dma {} bits, LLQ window {}",
            df.bus,
            df.device,
            df.function,
            version,
            controller,
            caps.dma_width,
            mem_bar.map_or(0, |(_, s)| s)
        );
        if version == u32::MAX || caps.dma_width < 32 {
            return Err("ENA registers unreadable");
        }
        // В дескрипторе адрес — 48 бит, но устройство может понимать меньше.
        if memory::top() > 1 << caps.dma_width.min(48) {
            return Err("ENA DMA address width is below the top of memory");
        }

        let mut rings = Rings::new()?;
        // Окно LLQ — только запись потоком: write-combining (`flush` ставит
        // `sfence` перед звонком).
        rings.llq_bar = mem_bar.map(|(p, s)| (memory::map_mmio_wc(p, s) as usize, s));
        let now = time::uptime_us();
        let mut nic = Self {
            regs,
            regs_size: size,
            caps,
            bdf: u16::from(df.bus) << 8 | u16::from(df.device) << 3 | u16::from(df.function),
            mac: [0; 6],
            offload: (false, false),
            offload6: false,
            segments6: false,
            mtu: BASE_MTU,
            rings,
            link: true,
            live: None,
            rising: None,
            rx_bufs: alloc::vec![None; usize::from(IO_DEPTH)],
            rx_backlog: VecDeque::new(),
            tx_busy: alloc::vec![false; usize::from(IO_DEPTH)],
            tx_orphans: VecDeque::new(),
            rx_len: 0,
            rx_csum_ok: false,
            last_keep_alive: now,
            last_tx_progress: now,
            stopped_at: now,
            down_since: None,
            retry_us: RETRY_MIN_US,
            next_test_fault: now + FAULT_TEST_FIRST_US,
            next_housekeeping: now,
            next_stats: now,
        };
        let (up, live) = wait(nic.rise(true));
        match live {
            Ok(live) => nic.live = Some(live),
            Err(e) => {
                // Адреса колец карта уже могла получить: сброс и запрет DMA,
                // раз драйвера у неё не будет.
                nic.regs.write(regs::DEV_CTL, regs::reset(ResetReason::InitError));
                let (_, command) = root.get_status_command(df);
                root.set_command(df, command & !Command::BUS_MASTER);
                // Кольца возвращаются, если карта их адресов не получала или
                // подтвердила сброс. Иначе остаются за ней: запись в чужую
                // уже память хуже потери 72 КБ.
                let timeout = caps.reset_timeout_us.unwrap_or(1_000_000);
                if !up.reset_done || wait(Box::pin(regs.wait_reset(true, timeout))).is_ok() {
                    nic.rings.free();
                } else {
                    log!("net", "ena: the reset is not confirmed, the rings stay allocated");
                }
                return Err(e);
            }
        }
        (nic.mac, nic.mtu) = (up.mac, up.mtu);
        (nic.offload, nic.offload6, nic.segments6) = (up.offload, up.offload6, up.segments6);
        Ok(nic)
    }

    /// Инициализация с нуля; `first` — при открытии карты.
    fn rise(&self, first: bool) -> Rising {
        let mut up = BringUp {
            regs: self.regs,
            regs_size: self.regs_size,
            caps: self.caps,
            bdf: self.bdf,
            rings: self.rings,
            first,
            mac: self.mac,
            offload: self.offload,
            offload6: self.offload6,
            segments6: self.segments6,
            mtu: self.mtu,
            reset_done: false,
        };
        Box::pin(async move {
            let live = up.run().await;
            (up, live)
        })
    }

    /// Останавливает карту: сброс устройства с причиной. Буферы, бывшие у
    /// устройства, возвращаются адаптеру (отправка) или ждут новых очередей
    /// (приём); `maintain` инициализирует карту заново.
    fn stop(&mut self, why: Stop) {
        let Some(live) = self.live.take() else { return };
        drop(live);
        let reason = why.reason();
        log!(
            "net",
            "ena: stopped ({why:?}), resetting device with reason {reason:?}, retry in {} ms",
            self.retry_us / 1000
        );
        self.regs.write(regs::DEV_CTL, regs::reset(reason));
        metrics::ENA_RESETS.inc();
        match why {
            Stop::KeepAlive => metrics::ENA_KEEP_ALIVE_MISSED.inc(),
            Stop::TxStuck => metrics::ENA_TX_STUCK.inc(),
            Stop::Fault(_) => metrics::ENA_FAULTS.inc(),
            _ => {}
        }
        // Запись в регистр сброс только просит: буферы отправки возвращает
        // `maintain`, когда устройство его закончило.
        self.rx_backlog = (0..IO_DEPTH)
            .filter(|&id| self.rx_bufs[usize::from(id)].is_some())
            .collect();
        self.stopped_at = time::uptime_us();
    }

    /// Повторная инициализация остановленной карты, с паузой между
    /// попытками (вдвое дольше после каждой неудачи, до минуты). Каждый
    /// вызов делает шаг и не ждёт устройства.
    fn maintain(&mut self) {
        let now = time::uptime_us();
        if self.live.is_some() {
            return;
        }
        let mut rising = match self.rising.take() {
            Some(rising) => rising,
            None if now < self.stopped_at + self.retry_us => return,
            None => self.rise(false),
        };
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready((up, live)) = rising.as_mut().poll(&mut cx) else {
            self.rising = Some(rising);
            return;
        };
        if up.reset_done {
            // Буферы отправки, бывшие у устройства, возвращаются адаптеру.
            for (id, busy) in self.tx_busy.iter_mut().enumerate() {
                if core::mem::take(busy) {
                    self.tx_orphans.push_back(id as u16);
                }
            }
        }
        match live {
            Ok(live) => {
                log!(
                    "net",
                    "ena: up again after {} ms",
                    (now - self.stopped_at) / 1000
                );
                metrics::ENA_RECOVERED.inc();
                self.down_since = None;
                self.live = Some(live);
                // Как при открытии: событие о связи могло пропасть в сбросе, а
                // о лежащей карта сообщит снова.
                self.link = true;
                self.retry_us = RETRY_MIN_US;
                self.last_keep_alive = time::uptime_us();
                self.last_tx_progress = self.last_keep_alive;
                self.refill_rx();
            }
            Err(e) => {
                // Устройство снова сбрасывается с причиной; пауза растёт.
                self.retry_us = (self.retry_us * 2).min(RETRY_MAX_US);
                log!(
                    "net",
                    "ena: reinitialization failed: {e}, retry in {} ms",
                    self.retry_us / 1000
                );
                self.regs
                    .write(regs::DEV_CTL, regs::reset(ResetReason::InitError));
                self.stopped_at = time::uptime_us();
                self.down_since.get_or_insert(now);
            }
        }
    }

    /// События AENQ, живость устройства, зависшая отправка, повторная
    /// инициализация.
    fn housekeeping(&mut self) {
        let now = time::uptime_us();
        if now < self.next_housekeeping {
            return;
        }
        let paused = (now - self.next_housekeeping).saturating_sub(MAX_GAP_US);
        self.last_keep_alive = now.min(self.last_keep_alive + paused);
        self.last_tx_progress = now.min(self.last_tx_progress + paused);
        self.next_housekeeping = now + HOUSEKEEPING_US;
        self.maintain();
        let Some(live) = self.live.as_mut() else {
            return;
        };
        let mut seen = false;
        let mut stop = None;
        // За раз — не больше кольца: устройство, которое пишет события без
        // остановки, не должно занять CPU 0.
        for _ in 0..ADMIN_DEPTH {
            let Some(event) = live.aenq.poll(&self.rings.aenq) else {
                break;
            };
            seen = true;
            match event {
                Event::KeepAlive { .. } => self.last_keep_alive = time::uptime_us(),
                Event::LinkChange { up } => {
                    self.link = up;
                    log!("net", "ena: link {}", if up { "up" } else { "down" })
                }
                Event::FatalError => stop = Some(Stop::FatalEvent),
                other => log!("net", "ena: event {other:?}"),
            }
        }
        if seen {
            self.regs.write(regs::AENQ_HEAD_DB, live.aenq.head());
        }
        let now = time::uptime_us();
        if live.tx.in_flight() == 0 {
            self.last_tx_progress = now;
        }
        if stop.is_none() && self.regs.status().fatal() {
            stop = Some(Stop::FatalStatus);
        }
        if stop.is_none()
            && live.keep_alive
            && now.saturating_sub(self.last_keep_alive) > KEEP_ALIVE_TIMEOUT_US
        {
            stop = Some(Stop::KeepAlive);
        }
        if stop.is_none() && now.saturating_sub(self.last_tx_progress) > TX_TIMEOUT_US {
            stop = Some(Stop::TxStuck);
        }
        if stop.is_none() && FAULT_TEST && now >= self.next_test_fault {
            self.next_test_fault = now + FAULT_TEST_PERIOD_US;
            stop = Some(Stop::Test);
        }
        if let Some(why) = stop {
            self.stop(why);
        } else {
            self.read_stats(now);
        }
    }

    /// Счётчики карты в метрики: отбросы устройства (BASIC) и превышения
    /// пределов сети машины (ENI) — с запуска устройства, как их даёт карта.
    /// Команда уходит на одном обходе, ответ берётся на следующих: ожидание
    /// ответа до 3 с шло под замком сети с выключенными прерываниями (аудит
    /// 2026-12-16, D2). Отказ или молчание устройства выключает вид до
    /// следующей инициализации: устройство само придёт к сбросу, если с ним
    /// что-то не так.
    fn read_stats(&mut self, now: u64) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        if let Some((kind, deadline)) = live.stats_pending {
            let r = match live.admin.poll(&self.rings.acq) {
                Ok(Some(r)) => r,
                Ok(None) if now < deadline => return,
                Ok(None) | Err(_) => {
                    log!("net", "ena: stats kind {kind}: no answer, not asking again");
                    // Очередь команд занята до сброса: больше не спрашивать.
                    (live.basic_stats, live.eni_stats) = (false, false);
                    live.stats_pending = None;
                    return;
                }
            };
            live.stats_pending = None;
            if !r.ok() {
                log!("net", "ena: stats kind {kind} refused, not asking again");
                if kind == admin::stats::BASIC {
                    live.basic_stats = false;
                } else {
                    live.eni_stats = false;
                }
            } else if kind == admin::stats::BASIC {
                let b = r.basic_stats();
                metrics::ENA_RX_DROPS.set(b.rx_drops);
                metrics::ENA_TX_DROPS.set(b.tx_drops);
                metrics::ENA_RX_OVERRUNS.set(b.rx_overruns);
            } else {
                let e = r.eni_stats();
                metrics::ENA_BW_IN_EXCEEDED.set(e.bw_in_allowance_exceeded);
                metrics::ENA_BW_OUT_EXCEEDED.set(e.bw_out_allowance_exceeded);
                metrics::ENA_PPS_EXCEEDED.set(e.pps_allowance_exceeded);
                metrics::ENA_CONNTRACK_EXCEEDED.set(e.conntrack_allowance_exceeded);
                metrics::ENA_LINKLOCAL_EXCEEDED.set(e.linklocal_allowance_exceeded);
            }
            // Следом — ENI того же опроса.
            if kind == admin::stats::BASIC && live.eni_stats {
                self.send_stats(admin::stats::ENI, now);
            }
            return;
        }
        if now < self.next_stats {
            return;
        }
        self.next_stats = now + STATS_US;
        if live.basic_stats {
            self.send_stats(admin::stats::BASIC, now);
        } else if live.eni_stats {
            self.send_stats(admin::stats::ENI, now);
        }
    }

    /// Отправляет запрос счётчиков `kind`, не дожидаясь ответа.
    fn send_stats(&mut self, kind: u8, now: u64) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        match live
            .admin
            .submit(&mut self.rings.aq, AdminCommand::get_stats(kind))
        {
            Ok(db) => {
                fence(Ordering::Release);
                self.regs.write(regs::AQ_DB, db);
                live.stats_pending = Some((kind, now + live.admin_timeout));
            }
            Err(_) => log!("net", "ena: stats kind {kind}: admin queue busy"),
        }
    }

    /// Выкладывает отложенные буферы приёма, пока есть место.
    fn refill_rx(&mut self) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        while let Some(&id) = self.rx_backlog.front() {
            let (phys, cap) =
                self.rx_bufs[usize::from(id)].expect("RX backlog holds a known buffer");
            if !live.rx.post(&mut self.rings.rx_sq, id, phys, cap) {
                break;
            }
            self.rx_backlog.pop_front();
        }
    }

    /// Конец опроса сети: один звонок на очередь за опрос вместо звонка на
    /// каждый кадр (запись в BAR0 — некешируемая, на каждый кадр она стоила
    /// заметной доли времени отправки). Звонок SQ сообщает поставленные кадры
    /// и буферы приёма, звонок головы CQ (если устройство его дало) —
    /// разобранные завершения.
    pub(super) fn flush(&mut self) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        // Дескрипторы и записи LLQ (write-combining) — до звонков.
        store_fence();
        if let Some(db) = live.tx.doorbell() {
            self.regs.write(live.tx_db, db);
        }
        if let Some(db) = live.rx.doorbell() {
            self.regs.write(live.rx_db, db);
        }
        if live.tx_cq_db != 0 && live.tx.cq_head() != live.tx_cq_told {
            live.tx_cq_told = live.tx.cq_head();
            self.regs.write(live.tx_cq_db, live.tx_cq_told);
        }
        if live.rx_cq_db != 0 && live.rx.cq_head() != live.rx_cq_told {
            live.rx_cq_told = live.rx.cq_head();
            self.regs.write(live.rx_cq_db, live.rx_cq_told);
        }
    }

    /// Буферов приёма в полном кольце.
    pub(super) fn rx_most(&self) -> usize {
        usize::from(IO_DEPTH) - 1
    }

    pub(super) fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub(super) fn offload(&self) -> (bool, bool) {
        self.offload
    }

    pub(super) fn offload6(&self) -> bool {
        self.offload6
    }

    pub(super) fn segments_v6(&self) -> bool {
        self.segments6
    }

    pub(super) fn tx_headroom(&self) -> usize {
        0
    }

    /// С каких пор карта не поднимается.
    pub(super) fn down_since(&self) -> Option<u64> {
        self.down_since
    }

    pub(super) fn link_up(&self) -> bool {
        self.link
    }

    pub(super) fn mtu(&self) -> usize {
        self.mtu as usize
    }

    pub(super) unsafe fn rx_post(&mut self, index: usize, buf: &mut [u8]) {
        let phys = memory::virt_to_phys(buf.as_ptr() as u64).expect("RX buffer is not mapped");
        let cap = buf.len().min(usize::from(u16::MAX)) as u16;
        self.rx_bufs[index] = Some((phys, cap));
        self.rx_backlog.push_back(index as u16);
        self.refill_rx();
    }

    pub(super) fn rx_ready(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|l| l.rx.ready(&self.rings.rx_cq))
    }

    pub(super) fn rx_next(&mut self) -> Option<usize> {
        self.housekeeping();
        let live = self.live.as_mut()?;
        match live.rx.poll(&self.rings.rx_cq) {
            Ok(Some(f)) => {
                self.rx_len = usize::from(f.len);
                self.rx_csum_ok = f.tcp_csum_ok && super::device::TSO;
                self.rx_bufs[usize::from(f.req_id)] = None;
                Some(usize::from(f.req_id))
            }
            Ok(None) => None,
            Err(fault) => {
                self.stop(Stop::Fault(fault));
                None
            }
        }
    }

    pub(super) unsafe fn rx_finish(&mut self, _index: usize, _buf: &mut [u8]) -> (usize, usize) {
        (0, self.rx_len)
    }

    /// Вывод о контрольной сумме кадра, отданного последним `rx_finish`.
    pub(super) fn rx_checksum(&self) -> RxChecksum {
        if self.rx_csum_ok {
            RxChecksum::TcpOk
        } else {
            RxChecksum::Unknown
        }
    }

    pub(super) fn can_send(&self) -> bool {
        self.live.as_ref().is_some_and(|l| l.tx.space())
    }

    pub(super) unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        offload: Option<TxOffload>,
    ) -> bool {
        let Some(live) = self.live.as_mut() else {
            return false;
        };
        let phys = memory::virt_to_phys(buf.as_ptr() as u64).expect("TX buffer is not mapped");
        // Кадр в буфере — до дескриптора, который на него указывает.
        fence(Ordering::Release);
        // Кадр TCP без VLAN: IP с 14-го байта (`device::tcp_frame`).
        let wanted = offload.filter(|_| self.offload.0);
        let offload = wanted.as_ref().and_then(|o| {
            Some(Offload {
                l3_offset: 14,
                l3_len: u8::try_from(o.l4.checked_sub(14)?).ok()?,
                l4_len_words: u8::try_from(o.payload.checked_sub(o.l4)? / 4).ok()?,
                mss: o
                    .mss
                    .filter(|_| if o.v6 { self.segments6 } else { self.offload.1 }),
                v6: o.v6,
            })
        });
        // В кадре — только сумма псевдозаголовка: без разгрузки он ушёл бы
        // с неверной.
        if wanted.is_some() && offload.is_none() {
            return false;
        }
        let frame = TxFrame {
            req_id: index as u16,
            addr: phys,
            frame: buf,
            offload,
        };
        // Пачка достигла предела LLQ (`max_tx_burst`): звонок до кадра.
        if live.tx.must_ring()
            && let Some(db) = live.tx.doorbell()
        {
            store_fence();
            self.regs.write(live.tx_db, db);
        }
        let sq: &mut dyn Dma = match live.tx_llq.as_mut() {
            Some(w) => w,
            None => &mut self.rings.tx_sq,
        };
        if !live.tx.post(sq, frame) {
            return false;
        }
        self.tx_busy[index] = true;
        // Звонок — в `flush`, в конце опроса сети.
        true
    }

    pub(super) fn tx_done_ready(&mut self) -> bool {
        !self.tx_orphans.is_empty()
            || self
                .live
                .as_ref()
                .is_some_and(|l| l.tx.ready(&self.rings.tx_cq))
    }

    pub(super) fn tx_next(&mut self) -> Option<usize> {
        if let Some(id) = self.tx_orphans.pop_front() {
            return Some(usize::from(id));
        }
        let live = self.live.as_mut()?;
        match live.tx.poll(&self.rings.tx_cq) {
            Ok(Some(id)) => {
                self.tx_busy[usize::from(id)] = false;
                self.last_tx_progress = time::uptime_us();
                Some(usize::from(id))
            }
            Ok(None) => None,
            Err(fault) => {
                self.stop(Stop::Fault(fault));
                None
            }
        }
    }

    pub(super) unsafe fn tx_finish(&mut self, _index: usize, _buf: &[u8]) -> bool {
        true
    }
}
