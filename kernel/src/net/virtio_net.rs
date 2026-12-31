//! Драйвер virtio-net (фича `drv-virtio-net`): карта под адаптером
//! (`nic.rs`) и её инициализация. Без фичи модуля нет, а вариант
//! `Nic::Virtio` и поиск устройства — под `cfg`.

use super::nic::{Nic, RxChecksum, TxOffload, TxWatch};
use super::{QUEUE_SIZE, device, notify, trace};
use crate::virtio::KernelHal;
use crate::virtio::pci::{self, VirtioPci};
use crate::{metrics, time};
use alloc::collections::VecDeque;
use virtio_drivers::Error;
use virtio_drivers::device::net::{MTU_RANGE, VirtIONetRaw};
use virtio_drivers::queue::device_fence;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::bus::{Command, ConfigurationAccess, DeviceFunction, PciRoot};

/// PCI ID transitional-устройства virtio-net: старый интерфейс, а чаще и virtio 1.0.
const VIRTIO_NET_TRANSITIONAL_ID: u16 = 0x1000;

pub type VirtioNetRaw = VirtIONetRaw<KernelHal, trace::Traced<VirtioPci>, QUEUE_SIZE>;

/// virtio-net в функции PCI `df` с идентификатором устройства `device_id`;
/// `index` — какая это карта по счёту (`notify::DEVICES`).
pub fn open_virtio(
    df: DeviceFunction,
    device_id: u16,
    index: usize,
) -> Result<Nic, &'static str> {
    if index >= notify::DEVICES {
        return Err("too many virtio-net devices");
    }
    let mut root = PciRoot::new(crate::pci::PortCam);
    let kind = if device_id == VIRTIO_NET_TRANSITIONAL_ID {
        "transitional"
    } else {
        "modern"
    };
    log!(
        "net",
        "virtio-net at {:02x}:{:02x}.{}, {kind} device id {device_id:#06x}",
        df.bus,
        df.device,
        df.function
    );

    root.set_command(
        df,
        // Очереди опрашиваются: линия INTx не нужна.
        Command::IO_SPACE
            | Command::MEMORY_SPACE
            | Command::BUS_MASTER
            | Command::INTERRUPT_DISABLE,
    );
    let mut transport = pci::open(&mut root, df).map_err(|err| {
        log!("net", "virtio PCI transport unavailable: {err:?}");
        "virtio-net has neither a virtio 1.0 nor a legacy interface"
    })?;
    // Старый интерфейс уведомляют через один порт, у 1.0 регистры ищутся ниже.
    let (port, common_cfg, version) = match &transport {
        VirtioPci::Legacy(ports) => (Some(ports.notify_port()), 0, "legacy"),
        VirtioPci::Modern(_) => {
            let phys =
                pci::common_cfg_address(&mut root, df).ok_or("virtio-net common config not found")?;
            (None, crate::memory::map_mmio(phys, pci::COMMON_CFG_SIZE), "1.0")
        }
    };
    let msix = configure_msix(&mut root, df);
    let vector_port = match &mut transport {
        VirtioPci::Legacy(ports) if msix => Some(ports.msix_on()),
        _ => None,
    };
    let mut transport = trace::Traced::new(transport, common_cfg, index, msix, vector_port);
    log!(
        "net",
        "transport virtio {version} PCI, device features {:#018x}",
        transport.read_device_features()
    );

    log!("net", "setting up virtqueues ({QUEUE_SIZE} entries)");
    let mut virtio = VirtioNetRaw::new_with_offload(transport, device::TSO, device::MERGE).map_err(|err| {
        log!("net", "virtio-net init failed: {err:?}");
        "virtio-net init failed"
    })?;
    // Ядро опрашивает устройство; прерывание нужно только его сну
    // ([`VirtioNic::arm_wakeup`]).
    virtio.disable_interrupts();
    let wakes = msix && notify::interrupts(index);
    log!(
        "net",
        "receive: {}",
        if wakes { "polling, MSI-X wakes an idle CPU" } else { "polling, an idle CPU wakes on the timer tick" }
    );
    match port {
        Some(port) => {
            for queue in 0..NET_QUEUES {
                notify::set_address(index, queue, port.into());
            }
        }
        None => setup_notify(&mut root, df, common_cfg, index)?,
    }
    trace::finish();
    if device::TSO {
        let (csum, tso) = virtio.offload();
        log!(
            "net",
            "transmit offload: checksums {csum}, TCP segmentation {tso}, IPv6 {}",
            virtio.segments_v6()
        );
        log!(
            "net",
            "receive checksums verified by device: {}",
            virtio.guest_checksum()
        );
        log!(
            "net",
            "receive: TCP segments joined by device: {}",
            virtio.receive_merged()
        );
    }
    Ok(Nic::Virtio(VirtioNic::new(virtio, device::TSO, wakes)))
}

/// Запись 0 таблицы MSI-X — на CPU 0. `false` — таблицы нет, она негодная или
/// номер CPU 0 не помещается в адрес MSI: тогда из сна будит тик таймера.
fn configure_msix(root: &mut PciRoot<crate::pci::PortCam>, df: DeviceFunction) -> bool {
    /// `WSOS_NET_IRQ=0` при сборке — без прерываний (замеры).
    const ENABLED: bool = match option_env!("WSOS_NET_IRQ") {
        Some(s) => crate::smp::parse_u64(s) != 0,
        None => true,
    };
    if !ENABLED {
        return false;
    }
    let Some(address) = crate::apic::msi_address_for(crate::apic::id()) else {
        return false;
    };
    let bar0 = root
        .bar_info(df, 0)
        .ok()
        .flatten()
        .and_then(|bar| bar.memory_address_size())
        .unwrap_or((0, 0));
    let vector = crate::apic::NET_VECTOR;
    crate::pci_msix::Msix::configure(root, df, bar0, 0, &[(0, address)], vector).is_some()
}

/// Тип vendor capability с областью уведомлений (VIRTIO_PCI_CAP_NOTIFY_CFG).
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
/// Очереди virtio-net: 0 — приём, 1 — отправка.
const NET_QUEUES: u16 = 2;

/// Вычисляет адреса регистров уведомления очередей (см. `notify`).
fn setup_notify(
    root: &mut PciRoot<crate::pci::PortCam>,
    df: DeviceFunction,
    common_cfg: u64,
    index: usize,
) -> Result<(), &'static str> {
    let (cap, region, size) = pci::config_region(root, df, VIRTIO_PCI_CAP_NOTIFY_CFG)
        .ok_or("virtio-net notify registers not found")?;
    let multiplier = u64::from(crate::pci::PortCam.read_word(df, cap + 16));
    let common = common_cfg as *mut u8;
    for queue in 0..NET_QUEUES {
        // SAFETY: common_cfg — отображение virtio_pci_common_cfg (размер COMMON_CFG_SIZE).
        let queue_off = unsafe {
            (common.add(trace::QUEUE_SELECT) as *mut u16).write_volatile(queue);
            (common.add(trace::QUEUE_NOTIFY_OFF) as *const u16).read_volatile()
        };
        let at = u64::from(queue_off) * multiplier;
        if at + 2 > size {
            return Err("virtio-net notify register is outside its region");
        }
        let phys = region + at;
        let virt = crate::memory::map_mmio(phys, 2);
        notify::set_address(index, queue, virt);
        log!("net", "queue {queue}: notify register at {phys:#x}");
    }
    Ok(())
}

/// Заголовок virtio-net с `num_buffers`: у старого без склейки его нет, и он короче.
const VNET_HDR: usize = 12;

/// Пауза перед повторной инициализацией: первая и наибольшая.
const RETRY_MIN_US: u64 = 100_000;
const RETRY_MAX_US: u64 = 60_000_000;

/// Сборка с `WSOS_VIRTIO_FAULT_TEST=1` (`tools/test-virtio-fault.sh`): раз в
/// столько микросекунд завершение портится, как его испортило бы устройство.
const FAULT_TEST_US: u64 = 700_000;
const FAULT_TEST: bool = option_env!("WSOS_VIRTIO_FAULT_TEST").is_some();

/// Чем портить завершение (`FAULT_TEST`), по кругу.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TestFault {
    RxToken,
    RxLong,
    RxShort,
    TxToken,
    /// Завершения отправки перестают приходить.
    TxSilence,
}

/// Остановленная карта: сброшена и ждёт повторной инициализации.
struct Down {
    since_us: u64,
    next_try_us: u64,
}

/// MTU карты по совету устройства. Сеть за хостом бывает уже Ethernet (туннели
/// облаков и кластеров, 1450): без совета об этом узнают только по ICMP, а он
/// теряется. Крупнее 1500 не берём: буферы под обычный кадр. Меньше 1280 не
/// работает IPv6.
fn usable_mtu(advised: Option<u16>) -> usize {
    let (least, most) = (*MTU_RANGE.start(), *MTU_RANGE.end());
    let mtu = advised.unwrap_or(most).clamp(least, most);
    match advised {
        Some(a) if a < least => log!(
            "net",
            "WARNING: virtio-net: the device advises MTU {a}, using {mtu}: larger packets may be lost"
        ),
        Some(a) => log!("net", "virtio-net: MTU {mtu}, the device advises {a}"),
        None => {}
    }
    mtu.into()
}

/// virtio-net через `VirtIONetRaw`.
///
/// Кольцу завершений драйвер не верит: номер дескриптора не из тех, что в
/// полёте, — сброс устройства и повторная инициализация (как у ENA и gVNIC),
/// а длина, не помещающаяся в буфер, — отброшенный кадр.
pub struct VirtioNic {
    raw: VirtioNetRaw,
    mac: [u8; 6],
    mtu: usize,
    offload: (bool, bool),
    /// Кадр может разбудить CPU 0 прерыванием.
    wakes: bool,
    headroom: usize,
    /// Токен очереди приёма → индекс буфера.
    rx_by_token: [Option<usize>; QUEUE_SIZE],
    /// Токен очереди отправки → индекс буфера и длина переданных данных.
    tx_by_token: [Option<(usize, usize)>; QUEUE_SIZE],
    /// Сколько их у карты.
    tx_busy: usize,
    /// Карта отдавала кадры с прошлого опроса.
    tx_moved: bool,
    tx_watch: TxWatch,
    /// Токен, снятый `rx_next`/`tx_next`, ждёт `*_finish`.
    rx_taken: Option<u16>,
    tx_taken: Option<(u16, usize)>,
    /// Буферы приёма, отданные карте: виртуальный адрес и длина.
    rx_bufs: [Option<(usize, usize)>; QUEUE_SIZE],
    /// Буферы отправки, забранные у сброшенного устройства.
    tx_orphans: VecDeque<usize>,
    down: Option<Down>,
    retry_us: u64,
    next_test_fault_us: u64,
    test_fault: TestFault,
}

impl VirtioNic {
    pub fn new(raw: VirtioNetRaw, tso: bool, wakes: bool) -> Self {
        let mac = raw.mac_address();
        let offload = if tso { raw.offload() } else { (false, false) };
        let mut probe = [0u8; VNET_HDR];
        let headroom = raw
            .fill_buffer_header(&mut probe)
            .expect("virtio-net header does not fit");
        Self {
            mtu: usable_mtu(raw.mtu()),
            raw,
            mac,
            offload,
            wakes,
            headroom,
            rx_by_token: [None; QUEUE_SIZE],
            tx_by_token: [None; QUEUE_SIZE],
            tx_busy: 0,
            tx_moved: false,
            tx_watch: TxWatch::new(),
            rx_taken: None,
            tx_taken: None,
            rx_bufs: [None; QUEUE_SIZE],
            tx_orphans: VecDeque::with_capacity(QUEUE_SIZE),
            down: None,
            retry_us: RETRY_MIN_US,
            next_test_fault_us: time::uptime_us() + 20_000_000,
            test_fault: TestFault::RxToken,
        }
    }

    /// Останавливает карту: устройство нарушило протокол очереди `what`.
    /// Буферы остаются за картой, пока устройство не подтвердит сброс.
    fn fault(&mut self, what: &str) {
        if self.down.is_some() {
            return;
        }
        log!(
            "net",
            "virtio-net: {what}, resetting device, retry in {} ms",
            self.retry_us / 1000
        );
        metrics::VIRTIO_NET_RESETS.inc();
        self.raw.reset();
        let now = time::uptime_us();
        self.down = Some(Down {
            since_us: now,
            next_try_us: now + self.retry_us,
        });
    }

    /// Повторная инициализация остановленной карты, с паузой между
    /// попытками (вдвое дольше после каждой неудачи, до минуты).
    fn maintain(&mut self) {
        let Some(down) = &self.down else { return };
        let now = time::uptime_us();
        if now < down.next_try_us {
            return;
        }
        let since = down.since_us;
        if self.raw.is_reset() {
            // Устройство больше не трогает память: отправки возвращаются
            // адаптеру, буферы приёма ждут новых очередей.
            for slot in &mut self.tx_by_token {
                if let Some((index, _)) = slot.take() {
                    self.tx_orphans.push_back(index);
                }
            }
            self.tx_busy = 0;
            self.rx_by_token = [None; QUEUE_SIZE];
            // SAFETY: сброс подтверждён.
            match unsafe { self.raw.reinit() } {
                Ok(()) => {
                    self.raw.disable_interrupts();
                    self.down = None;
                    self.retry_us = RETRY_MIN_US;
                    for index in 0..QUEUE_SIZE {
                        if self.rx_bufs[index].is_some() {
                            self.give_rx(index);
                        }
                        // Отказ очереди снова сбросил устройство: дальше
                        // буферы не выкладывать (аудит 2026-12-16, L4).
                        if self.down.is_some() {
                            return;
                        }
                    }
                    metrics::VIRTIO_NET_RECOVERED.inc();
                    log!(
                        "net",
                        "virtio-net: up again after {} ms",
                        (now - since) / 1000
                    );
                    return;
                }
                Err(e) => log!("net", "virtio-net: reinitialization failed: {e:?}"),
            }
        }
        self.raw.reset();
        self.retry_us = (self.retry_us * 2).min(RETRY_MAX_US);
        self.down = Some(Down {
            since_us: since,
            next_try_us: now + self.retry_us,
        });
    }

    /// Выкладывает буфер `rx_bufs[index]` в очередь приёма.
    fn give_rx(&mut self, index: usize) {
        let Some((addr, len)) = self.rx_bufs[index] else {
            return;
        };
        // SAFETY: буфер отдан карте в `rx_post` и не используется адаптером,
        // пока `rx_next` не вернёт его индекс.
        let buf = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) };
        // SAFETY: то же условие.
        match unsafe { self.raw.receive_begin(buf) } {
            Ok(token) => self.rx_by_token[usize::from(token)] = Some(index),
            Err(_) => self.fault("receive queue refused a buffer"),
        }
    }

    /// Пора ли испортить завершение вида `kind` (только `FAULT_TEST`).
    fn test_fault(&mut self, kind: TestFault) -> bool {
        if !FAULT_TEST || self.test_fault != kind || time::uptime_us() < self.next_test_fault_us {
            return false;
        }
        self.next_test_fault_us = time::uptime_us() + FAULT_TEST_US;
        self.test_fault = match kind {
            TestFault::RxToken => TestFault::RxLong,
            TestFault::RxLong => TestFault::RxShort,
            TestFault::RxShort => TestFault::TxToken,
            TestFault::TxToken => TestFault::TxSilence,
            TestFault::TxSilence => TestFault::RxToken,
        };
        true
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn offload(&self) -> (bool, bool) {
        self.offload
    }

    /// Разрезание TCP по IPv6.
    pub fn segments_v6(&self) -> bool {
        self.offload.1 && self.raw.segments_v6()
    }

    pub fn tx_headroom(&self) -> usize {
        self.headroom
    }

    /// Есть ли линк. Карта в сбросе — не обрыв сети: она вернётся сама.
    pub fn link_up(&self) -> bool {
        self.down.is_some() || self.raw.link_up()
    }

    /// MTU (IP), см. [`usable_mtu`].
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub unsafe fn rx_post(&mut self, index: usize, buf: &mut [u8]) {
        self.rx_bufs[index] = Some((buf.as_mut_ptr() as usize, buf.len()));
        if self.down.is_none() {
            self.give_rx(index);
        }
    }

    pub fn rx_ready(&self) -> bool {
        self.down.is_none() && self.raw.poll_receive().is_some()
    }

    pub fn rx_next(&mut self) -> Option<usize> {
        self.maintain();
        if self.down.is_some() {
            return None;
        }
        let mut token = self.raw.poll_receive()?;
        if self.test_fault(TestFault::RxToken) {
            token = u16::MAX;
        }
        let slot = self.rx_by_token.get_mut(usize::from(token));
        let Some(index) = slot.and_then(Option::take) else {
            self.fault("completion of an unknown receive buffer");
            return None;
        };
        self.rx_bufs[index] = None;
        self.rx_taken = Some(token);
        Some(index)
    }

    pub unsafe fn rx_finish(&mut self, _index: usize, buf: &mut [u8]) -> (usize, usize) {
        let Some(token) = self.rx_taken.take() else {
            return (0, 0);
        };
        // SAFETY: тот же буфер, что был передан в receive_begin.
        let mut done = unsafe { self.raw.receive_complete(token, buf) };
        if self.test_fault(TestFault::RxLong) {
            done = Ok((VNET_HDR, usize::MAX));
        } else if self.test_fault(TestFault::RxShort) {
            done = Err(Error::IoError);
        }
        match done {
            // Длина — со слов устройства: больше буфера кадр быть не может.
            Ok((header, len)) if header.checked_add(len).is_some_and(|n| n <= buf.len()) => {
                (header, len)
            }
            // IoError — завершение короче заголовка virtio-net; буфер из
            // очереди уже снят. Пустой кадр адаптер отбросит.
            Ok(_) | Err(Error::IoError) => {
                metrics::RX_BAD_LENGTH.inc();
                // Число частей такого кадра неизвестно: остальные его буферы
                // сошли бы за отдельные кадры.
                if self.raw.receive_merged() {
                    self.fault("a completion of a wrong length");
                }
                (0, 0)
            }
            Err(_) => {
                self.fault("receive completion changed while it was read");
                (0, 0)
            }
        }
    }

    /// Может ли кадр занять несколько буферов.
    pub fn rx_merges(&self) -> bool {
        self.raw.receive_merged()
    }

    /// Сколько буферов занял кадр, чей первый буфер — `buf` целиком.
    pub fn rx_parts(&self, buf: &[u8]) -> usize {
        if !self.raw.receive_merged() {
            return 1;
        }
        usize::from(u16::from_le_bytes([buf[10], buf[11]])).max(1)
    }

    /// Завершает приём продолжения кадра в буфер, который вернул `rx_next`:
    /// байт в нём. `None` — длина негодная, кадр пропал.
    pub unsafe fn rx_finish_part(&mut self, buf: &mut [u8]) -> Option<usize> {
        let token = self.rx_taken.take()?;
        // SAFETY: тот же буфер, что был передан в receive_begin.
        match unsafe { self.raw.receive_complete_part(token, buf) } {
            Ok(len) if len <= buf.len() => Some(len),
            Ok(_) => None,
            Err(_) => {
                self.fault("receive completion changed while it was read");
                None
            }
        }
    }

    /// Продолжения кадра нет в очереди: устройство обязано выкладывать все
    /// его буферы сразу.
    pub fn rx_incomplete(&mut self) {
        self.fault("a received frame lacks its buffers");
    }

    /// Вывод хоста о контрольной сумме принятого кадра (заголовок virtio-net).
    pub fn rx_checksum(&self, buf: &[u8]) -> RxChecksum {
        const NEEDS_CSUM: u8 = 1;
        const DATA_VALID: u8 = 2;
        if !self.raw.guest_checksum() {
            return RxChecksum::Unknown;
        }
        let field = |at: usize| usize::from(u16::from_le_bytes([buf[at], buf[at + 1]]));
        if buf[0] & NEEDS_CSUM != 0 {
            RxChecksum::Partial {
                start: field(6),
                offset: field(8),
            }
        } else if buf[0] & DATA_VALID != 0 {
            RxChecksum::TcpOk
        } else {
            RxChecksum::Unknown
        }
    }

    pub fn can_send(&self) -> bool {
        self.down.is_none() && self.raw.can_send()
    }

    pub unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        offload: Option<TxOffload>,
    ) -> bool {
        if self.down.is_some() {
            return false;
        }
        let header = self
            .raw
            .fill_buffer_header(buf)
            .expect("virtio-net header does not fit");
        debug_assert_eq!(header, self.headroom);
        if let Some(o) = offload {
            let hdr = &mut buf[..header];
            hdr[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM
            hdr[6..8].copy_from_slice(&(o.l4 as u16).to_le_bytes());
            hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
            if let Some(mss) = o.mss {
                hdr[1] = if o.v6 { 4 } else { 1 }; // VIRTIO_NET_HDR_GSO_TCPV6, _TCPV4
                hdr[2..4].copy_from_slice(&(o.payload as u16).to_le_bytes());
                hdr[4..6].copy_from_slice(&mss.to_le_bytes());
            }
        }
        // SAFETY: условие tx_post.
        match unsafe { self.raw.transmit_begin(buf) } {
            Ok(token) => {
                self.tx_by_token[usize::from(token)] = Some((index, buf.len()));
                self.tx_busy += 1;
                true
            }
            Err(_) => false,
        }
    }

    /// Карта в сбросе не разбудит: её поднимает опрос по времени.
    pub fn wakes(&self) -> bool {
        self.wakes && self.down.is_none()
    }

    /// Прерывание о следующем принятом кадре, а с `tx` — и об отправленном.
    pub fn arm_wakeup(&mut self, tx: bool) {
        if self.wakes() {
            self.raw.set_interrupts(true, tx);
            // Просьба видна устройству раньше, чем проверка очередей здесь.
            device_fence();
        }
    }

    pub fn disarm_wakeup(&mut self) {
        if self.wakes() {
            self.raw.set_interrupts(false, false);
        }
    }

    pub fn tx_done_ready(&mut self) -> bool {
        !self.tx_orphans.is_empty()
            || self.down.is_none() && !self.silent() && self.raw.poll_transmit().is_some()
    }

    pub fn tx_next(&mut self) -> Option<usize> {
        if let Some(index) = self.tx_orphans.pop_front() {
            return Some(index);
        }
        if self.down.is_some() {
            return None;
        }
        if self.silent() {
            return None;
        }
        let mut token = self.raw.poll_transmit()?;
        if self.test_fault(TestFault::TxToken) {
            token = u16::MAX;
        }
        let slot = self.tx_by_token.get_mut(usize::from(token));
        let Some((index, len)) = slot.and_then(Option::take) else {
            self.fault("completion of an unknown transmit buffer");
            return None;
        };
        self.tx_busy -= 1;
        self.tx_moved = true;
        self.tx_taken = Some((token, len));
        Some(index)
    }

    pub unsafe fn tx_finish(&mut self, index: usize, buf: &[u8]) -> bool {
        // Буфер сброшенного устройства (`tx_orphans`) в очереди уже не числится.
        let Some((token, len)) = self.tx_taken.take() else {
            return true;
        };
        // SAFETY: тот же буфер и длина, что были переданы в transmit_begin.
        if unsafe { self.raw.transmit_complete(token, &buf[..len]) }.is_err() {
            // Буфер ещё может читать устройство: его вернёт `tx_orphans`
            // после подтверждённого сброса.
            self.tx_by_token[usize::from(token)] = Some((index, len));
            self.tx_busy += 1;
            self.fault("transmit completion changed while it was read");
            return false;
        }
        true
    }

    /// С каких пор карта не работает.
    pub fn down_since(&self) -> Option<u64> {
        self.down.as_ref().map(|d| d.since_us)
    }

    /// virtio-net звонит на каждый кадр сам (`notify` в `tx_post`): конец
    /// опроса — только проверка, что отправка не зависла.
    pub fn flush(&mut self) {
        if self.down.is_some() {
            return;
        }
        if self.tx_busy == 0 || core::mem::take(&mut self.tx_moved) {
            self.tx_watch = TxWatch::new();
        } else if self.tx_watch.expired() {
            // Без канала кадры и должны ждать.
            let silent = self.test_fault(TestFault::TxSilence);
            if self.link_up() && (silent || self.raw.poll_transmit().is_none()) {
                self.fault("no frame sent for 5 s");
            }
            self.tx_watch = TxWatch::new();
        }
    }

    /// Изображает ли проверка карту, которая не отдаёт отправленное.
    fn silent(&self) -> bool {
        FAULT_TEST
            && self.test_fault == TestFault::TxSilence
            && time::uptime_us() >= self.next_test_fault_us
    }
}
