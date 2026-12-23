//! Транспорт virtio на шине PCI: virtio 1.0 — через `PciTransport` из
//! `virtio-drivers`, старый (0.9.5, «legacy») — через порты из BAR 0
//! ([`Ports`]). Старый — у машин `e2` в Compute Engine: сеть, диск и virtio-rng
//! там без возможностей 1.0. Устройство, у которого есть и то и другое,
//! работает по 1.0.

use super::KernelHal;
use crate::arch::{inb, inl, inw, outb, outl, outw};
use crate::memory::PAGE_SIZE;
use crate::pci::PortCam;
use core::mem::align_of;
use virtio_drivers::transport::pci::bus::{
    BarInfo, Command, ConfigurationAccess, DeviceFunction, PciRoot,
};
use virtio_drivers::transport::pci::{PciTransport, VirtioPciError};
use virtio_drivers::transport::{DeviceStatus, DeviceType, InterruptStatus, Transport};
use virtio_drivers::{Error, PhysAddr, Result};
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// Регистры старого интерфейса (virtio 1.2, 4.1.4.10), смещения в BAR 0.
const DEVICE_FEATURES: u16 = 0;
const DRIVER_FEATURES: u16 = 4;
const QUEUE_PFN: u16 = 8;
const QUEUE_SIZE: u16 = 12;
const QUEUE_SELECT: u16 = 14;
const QUEUE_NOTIFY: u16 = 16;
const STATUS: u16 = 18;
const ISR: u16 = 19;
/// Конфигурация устройства, пока MSI-X выключен (с ним — на 4 байта дальше).
const CONFIG: u16 = 20;
/// Запись таблицы MSI-X выбранной очереди; порт есть, пока MSI-X включён.
const QUEUE_VECTOR: u16 = 22;
const CONFIG_MSIX: u16 = 24;

const PCI_CAP_ID_MSIX: u8 = 0x11;

/// Открывает устройство virtio в функции `df`, доступ к её регистрам уже
/// разрешён.
pub fn open(
    root: &mut PciRoot<PortCam>,
    df: DeviceFunction,
) -> core::result::Result<VirtioPci, VirtioPciError> {
    match PciTransport::new::<KernelHal, _>(root, df) {
        Ok(modern) => Ok(VirtioPci::Modern(modern)),
        Err(VirtioPciError::MissingCommonConfig) => Ports::new(root, df)
            .map(VirtioPci::Legacy)
            .ok_or(VirtioPciError::MissingCommonConfig),
        Err(e) => Err(e),
    }
}

const PCI_CAP_ID_VENDOR: u8 = 0x09;
/// Тип vendor capability virtio с общей конфигурацией (VIRTIO_PCI_CAP_COMMON_CFG).
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
/// Размер `virtio_pci_common_cfg`.
pub const COMMON_CFG_SIZE: u64 = 0x38;

/// Физический адрес `virtio_pci_common_cfg`: BAR и смещение из vendor capability.
pub fn common_cfg_address(root: &mut PciRoot<PortCam>, df: DeviceFunction) -> Option<u64> {
    let (_, address, size) = config_region(root, df, VIRTIO_PCI_CAP_COMMON_CFG)?;
    (size >= COMMON_CFG_SIZE).then_some(address)
}

/// Регистры вида `kind` (VIRTIO_PCI_CAP_*): смещение vendor capability,
/// физический адрес и размер. Числа — со слов устройства: область за концом
/// BAR или конфигурационного пространства — не область.
pub fn config_region(
    root: &mut PciRoot<PortCam>,
    df: DeviceFunction,
    kind: u8,
) -> Option<(u8, u64, u64)> {
    /// Capability области уведомлений; остальные — на 4 байта короче.
    const LONGEST: usize = 20;
    let cam = PortCam;
    let cap = root.capabilities(df).find(|cap| {
        cap.id == PCI_CAP_ID_VENDOR
            && (cap.private_header >> 8) as u8 == kind
            && usize::from(cap.offset) + LONGEST <= 256
    })?;
    let bar = cam.read_word(df, cap.offset + 4) as u8;
    let offset = u64::from(cam.read_word(df, cap.offset + 8));
    let size = u64::from(cam.read_word(df, cap.offset + 12));
    let (address, bar_size) = root.bar_info(df, bar).ok()??.memory_address_size()?;
    (address != 0 && offset + size <= bar_size).then_some((cap.offset, address + offset, size))
}

/// Устройство virtio со старым интерфейсом.
pub struct Ports {
    kind: DeviceType,
    base: u16,
    /// Начало конфигурации устройства: [`CONFIG`], с MSI-X — [`CONFIG_MSIX`].
    config_at: u16,
    /// Длина конфигурации устройства.
    config: usize,
}

impl Ports {
    fn new(root: &mut PciRoot<PortCam>, df: DeviceFunction) -> Option<Self> {
        let mut cam = PortCam;
        // Старый интерфейс — только у этих номеров и ревизии 0 (4.1.2.3).
        let kind = match (cam.read_word(df, 0) >> 16) as u16 {
            0x1000 => DeviceType::Network,
            0x1001 => DeviceType::Block,
            0x1004 => DeviceType::ScsiHost,
            0x1005 => DeviceType::EntropySource,
            _ => return None,
        };
        if cam.read_word(df, 8) as u8 != 0 {
            return None;
        }
        // Включённый MSI-X сдвигает конфигурацию. Очереди опрашиваются, а кому
        // прерывание нужно, включает его сам ([`Self::msix_on`]).
        let msix = root
            .capabilities(df)
            .take(48)
            .find(|cap| cap.id == PCI_CAP_ID_MSIX);
        if let Some(cap) = msix {
            let control = cam.read_word(df, cap.offset);
            cam.write_word(df, cap.offset, control & !(1 << 31));
        }
        let (_, command) = root.get_status_command(df);
        root.set_command(df, command | Command::INTERRUPT_DISABLE);
        let Some(BarInfo::IO { address, size }) = root.bar_info(df, 0).ok()? else {
            return None;
        };
        // Порты — со слов устройства: диапазон целиком в пространстве портов.
        let base = u16::try_from(address).ok().filter(|&base| base != 0)?;
        if size < u32::from(CONFIG) || u32::from(base) + size > 1 << 16 {
            return None;
        }
        log!(
            "virtio",
            "{:02x}:{:02x}.{}: {kind:?}, legacy interface at I/O {base:#x}",
            df.bus,
            df.device,
            df.function
        );
        Some(Self {
            kind,
            base,
            config_at: CONFIG,
            config: size as usize - usize::from(CONFIG),
        })
    }

    /// Порт, запись в который уведомляет устройство об очереди.
    pub fn notify_port(&self) -> u16 {
        self.base + QUEUE_NOTIFY
    }

    /// MSI-X включён: конфигурация устройства теперь дальше. Возвращает порт
    /// вектора очереди (после `queue_set` она остаётся выбранной).
    pub fn msix_on(&mut self) -> u16 {
        self.config_at = CONFIG_MSIX;
        self.config = self.config.saturating_sub(usize::from(CONFIG_MSIX - CONFIG));
        self.base + QUEUE_VECTOR
    }

    fn select(&mut self, queue: u16) {
        // SAFETY: регистр устройства (`new`).
        unsafe { outw(self.base + QUEUE_SELECT, queue) };
    }

    /// Порт поля конфигурации длиной `len` и шаг обращений: как у самого поля,
    /// но не шире 4 байт.
    fn config_port(&self, offset: usize, len: usize, align: usize) -> Result<(u16, usize)> {
        if offset.checked_add(len).is_none_or(|end| end > self.config) {
            return Err(Error::ConfigSpaceTooSmall);
        }
        // `new`: весь BAR — в пространстве портов.
        Ok((self.base + self.config_at + offset as u16, align.min(4)))
    }
}

impl Transport for Ports {
    fn device_type(&self) -> DeviceType {
        self.kind
    }

    fn read_device_features(&mut self) -> u64 {
        // SAFETY: регистр устройства (`new`); так же и ниже.
        unsafe { inl(self.base + DEVICE_FEATURES) }.into()
    }

    fn write_driver_features(&mut self, driver_features: u64) {
        // Старших флагов у старого интерфейса нет: устройство их не предлагало.
        unsafe { outl(self.base + DRIVER_FEATURES, driver_features as u32) };
    }

    fn max_queue_size(&mut self, queue: u16) -> u32 {
        self.select(queue);
        unsafe { inw(self.base + QUEUE_SIZE) }.into()
    }

    fn notify(&mut self, queue: u16) {
        unsafe { outw(self.notify_port(), queue) };
    }

    fn get_status(&self) -> DeviceStatus {
        DeviceStatus::from_bits_truncate(unsafe { inb(self.base + STATUS) }.into())
    }

    fn set_status(&mut self, status: DeviceStatus) {
        // Согласования флагов (FEATURES_OK) до 1.0 не было.
        let status = status.difference(DeviceStatus::FEATURES_OK);
        unsafe { outb(self.base + STATUS, status.bits() as u8) };
    }

    fn set_guest_page_size(&mut self, _guest_page_size: u32) {}

    fn requires_legacy_layout(&self) -> bool {
        true
    }

    fn fixed_queue_size(&self) -> bool {
        true
    }

    fn queue_set(
        &mut self,
        queue: u16,
        _size: u32,
        descriptors: PhysAddr,
        _driver_area: PhysAddr,
        _device_area: PhysAddr,
    ) {
        // Один адрес на все три части: их раскладку задаёт длина очереди.
        let Ok(page) = u32::try_from(descriptors / PAGE_SIZE) else {
            // Память выше 16 ТиБ старый интерфейс не адресует.
            log!("virtio", "ERROR: a queue at {descriptors:#x} is out of reach");
            self.set_status(DeviceStatus::FAILED);
            return;
        };
        self.select(queue);
        unsafe { outl(self.base + QUEUE_PFN, page) };
    }

    fn queue_unset(&mut self, queue: u16) {
        self.select(queue);
        unsafe { outl(self.base + QUEUE_PFN, 0) };
    }

    fn queue_used(&mut self, queue: u16) -> bool {
        self.select(queue);
        unsafe { inl(self.base + QUEUE_PFN) != 0 }
    }

    fn ack_interrupt(&mut self) -> InterruptStatus {
        InterruptStatus::from_bits_retain(unsafe { inb(self.base + ISR) }.into())
    }

    fn read_config_generation(&self) -> u32 {
        0
    }

    fn read_config_space<T: FromBytes + IntoBytes>(&self, offset: usize) -> Result<T> {
        let mut value = T::new_zeroed();
        let bytes = value.as_mut_bytes();
        let (mut port, step) = self.config_port(offset, bytes.len(), align_of::<T>())?;
        for part in bytes.chunks_mut(step) {
            unsafe {
                match step {
                    1 => part[0] = inb(port),
                    2 => part.copy_from_slice(&inw(port).to_le_bytes()),
                    _ => part.copy_from_slice(&inl(port).to_le_bytes()),
                }
            }
            port += step as u16;
        }
        Ok(value)
    }

    fn write_config_space<T: IntoBytes + Immutable>(
        &mut self,
        offset: usize,
        value: T,
    ) -> Result<()> {
        let bytes = value.as_bytes();
        let (port, _) = self.config_port(offset, bytes.len(), 1)?;
        for (at, &byte) in bytes.iter().enumerate() {
            unsafe { outb(port + at as u16, byte) };
        }
        Ok(())
    }
}

impl Drop for Ports {
    fn drop(&mut self) {
        // Сброс: устройство больше не трогает память очередей. Чтение — барьер.
        self.set_status(DeviceStatus::empty());
        let _ = self.get_status();
    }
}

pub enum VirtioPci {
    Modern(PciTransport),
    Legacy(Ports),
}

macro_rules! each {
    ($self:expr, $t:ident => $call:expr) => {
        match $self {
            VirtioPci::Modern($t) => $call,
            VirtioPci::Legacy($t) => $call,
        }
    };
}

impl Transport for VirtioPci {
    fn device_type(&self) -> DeviceType {
        each!(self, t => t.device_type())
    }

    fn read_device_features(&mut self) -> u64 {
        each!(self, t => t.read_device_features())
    }

    fn write_driver_features(&mut self, driver_features: u64) {
        each!(self, t => t.write_driver_features(driver_features))
    }

    fn max_queue_size(&mut self, queue: u16) -> u32 {
        each!(self, t => t.max_queue_size(queue))
    }

    fn notify(&mut self, queue: u16) {
        each!(self, t => t.notify(queue))
    }

    fn get_status(&self) -> DeviceStatus {
        each!(self, t => t.get_status())
    }

    fn set_status(&mut self, status: DeviceStatus) {
        each!(self, t => t.set_status(status))
    }

    fn set_guest_page_size(&mut self, guest_page_size: u32) {
        each!(self, t => t.set_guest_page_size(guest_page_size))
    }

    fn requires_legacy_layout(&self) -> bool {
        each!(self, t => t.requires_legacy_layout())
    }

    fn fixed_queue_size(&self) -> bool {
        each!(self, t => t.fixed_queue_size())
    }

    fn queue_set(
        &mut self,
        queue: u16,
        size: u32,
        descriptors: PhysAddr,
        driver_area: PhysAddr,
        device_area: PhysAddr,
    ) {
        each!(self, t => t.queue_set(queue, size, descriptors, driver_area, device_area))
    }

    fn queue_unset(&mut self, queue: u16) {
        each!(self, t => t.queue_unset(queue))
    }

    fn queue_used(&mut self, queue: u16) -> bool {
        each!(self, t => t.queue_used(queue))
    }

    fn ack_interrupt(&mut self) -> InterruptStatus {
        each!(self, t => t.ack_interrupt())
    }

    fn read_config_generation(&self) -> u32 {
        each!(self, t => t.read_config_generation())
    }

    fn read_config_space<T: FromBytes + IntoBytes>(&self, offset: usize) -> Result<T> {
        each!(self, t => t.read_config_space(offset))
    }

    fn write_config_space<T: IntoBytes + Immutable>(
        &mut self,
        offset: usize,
        value: T,
    ) -> Result<()> {
        each!(self, t => t.write_config_space(offset, value))
    }
}
