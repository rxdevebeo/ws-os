//! Обёртка транспорта virtio: трассировка инициализации и запись адресов очередей
//! 32-битными половинами.
//!
//! Каждое обращение драйвера к устройству выводится в COM1, пока трассировка
//! включена. Так по логу видно, на каком шаге инициализация остановилась.
//! Повторяющиеся чтения статуса (ожидание сброса) сворачиваются в одну строку.
//! Методы трейта по умолчанию (begin_init, read_consistent) вызывают
//! переопределённые здесь методы и поэтому тоже трассируются.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering};
use virtio_drivers::transport::{DeviceStatus, DeviceType, InterruptStatus, Transport};
use virtio_drivers::{PhysAddr, Result};
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// Сколько одинаковых чтений статуса подряд сворачивать до следующей строки лога.
const STATUS_REPEAT_LOG: u32 = 100_000;

static ENABLED: AtomicBool = AtomicBool::new(true);

/// Выключает трассировку после инициализации: дальше обращения частые (notify на каждый кадр).
pub fn finish() {
    ENABLED.store(false, Ordering::Relaxed);
}

fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Смещения полей `virtio_pci_common_cfg` (спецификация virtio 1.x, 4.1.4.3).
mod common_cfg {
    pub const QUEUE_SELECT: usize = 0x16;
    pub const QUEUE_SIZE: usize = 0x18;
    pub const QUEUE_MSIX_VECTOR: usize = 0x1A;
    pub const QUEUE_ENABLE: usize = 0x1C;
    pub const QUEUE_NOTIFY_OFF: usize = 0x1E;
    pub const QUEUE_DESC: usize = 0x20;
    pub const QUEUE_DRIVER: usize = 0x28;
    pub const QUEUE_DEVICE: usize = 0x30;
    /// Размер структуры.
    pub const SIZE: u64 = 0x38;
}

pub use common_cfg::{QUEUE_NOTIFY_OFF, QUEUE_SELECT, SIZE as COMMON_CFG_SIZE};

pub struct Traced<T> {
    inner: T,
    /// Виртуальный адрес общей конфигурации устройства (некешируемое отображение);
    /// 0 — её нет (старый интерфейс).
    common_cfg: *mut u8,
    /// Номер карты в `notify`.
    device: usize,
    /// Очереди шлют прерывания записью 0 таблицы MSI-X.
    msix: bool,
    /// Порт вектора выбранной очереди у старого интерфейса.
    vector_port: Option<u16>,
    last_status: Cell<Option<DeviceStatus>>,
    repeats: Cell<u32>,
}

impl<T: Transport> Traced<T> {
    pub fn new(inner: T, common_cfg: u64, device: usize, msix: bool, vector_port: Option<u16>) -> Self {
        Self {
            inner,
            device,
            msix,
            vector_port,
            common_cfg: common_cfg as *mut u8,
            last_status: Cell::new(None),
            repeats: Cell::new(0),
        }
    }

    fn write16(&mut self, offset: usize, value: u16) {
        // SAFETY: common_cfg указывает на отображённую структуру размером COMMON_CFG_SIZE.
        unsafe { (self.common_cfg.add(offset) as *mut u16).write_volatile(value) }
    }

    fn write32(&mut self, offset: usize, value: u32) {
        // SAFETY: см. write16.
        unsafe { (self.common_cfg.add(offset) as *mut u32).write_volatile(value) }
    }

    /// 64-битное поле записывается двумя 32-битными половинами, младшая первой.
    fn write64(&mut self, offset: usize, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }
}

macro_rules! trace {
    ($self:expr, $($arg:tt)*) => {
        if enabled() {
            log!("virtio", $($arg)*);
        }
    };
}

impl<T: Transport> Transport for Traced<T> {
    fn device_type(&self) -> DeviceType {
        self.inner.device_type()
    }

    fn read_device_features(&mut self) -> u64 {
        let features = self.inner.read_device_features();
        trace!(self, "read device features {features:#x}");
        features
    }

    fn write_driver_features(&mut self, driver_features: u64) {
        trace!(self, "write driver features {driver_features:#x}");
        self.inner.write_driver_features(driver_features);
    }

    fn max_queue_size(&mut self, queue: u16) -> u32 {
        let size = self.inner.max_queue_size(queue);
        trace!(self, "queue {queue}: max size {size}");
        size
    }

    fn notify(&mut self, queue: u16) {
        trace!(self, "notify queue {queue}");
        if !super::notify::notify(self.device, queue) {
            self.inner.notify(queue);
        }
    }

    fn get_status(&self) -> DeviceStatus {
        let status = self.inner.get_status();
        if enabled() {
            if self.last_status.get() == Some(status) {
                let repeats = self.repeats.get() + 1;
                self.repeats.set(repeats);
                if repeats.is_multiple_of(STATUS_REPEAT_LOG) {
                    log!("virtio", "status still {status:?} after {repeats} reads");
                }
            } else {
                log!("virtio", "read status {status:?}");
                self.last_status.set(Some(status));
                self.repeats.set(0);
            }
        }
        status
    }

    fn set_status(&mut self, status: DeviceStatus) {
        trace!(self, "write status {status:?}");
        self.inner.set_status(status);
        self.last_status.set(None);
    }

    fn set_guest_page_size(&mut self, guest_page_size: u32) {
        self.inner.set_guest_page_size(guest_page_size);
    }

    fn requires_legacy_layout(&self) -> bool {
        self.inner.requires_legacy_layout()
    }

    fn fixed_queue_size(&self) -> bool {
        self.inner.fixed_queue_size()
    }

    fn queue_set(
        &mut self,
        queue: u16,
        size: u32,
        descriptors: PhysAddr,
        driver_area: PhysAddr,
        device_area: PhysAddr,
    ) {
        // Своя реализация вместо PciTransport::queue_set: тот пишет 64-битные адреса
        // одной 64-битной операцией, а VirtualBox на такой записи зависает.
        // Спецификация требует обращаться к полям «естественной» ширины и
        // разрешает писать 64-битные поля двумя 32-битными половинами.
        trace!(
            self,
            "queue {queue}: set size {size}, desc {descriptors:#x}, driver {driver_area:#x}, device {device_area:#x}"
        );
        if self.common_cfg.is_null() {
            self.inner
                .queue_set(queue, size, descriptors, driver_area, device_area);
            if let Some(port) = self.vector_port {
                // SAFETY: порт вектора очереди, которую выбрал `queue_set`.
                let got = unsafe {
                    crate::arch::outw(port, 0);
                    crate::arch::inw(port)
                };
                if got != 0 {
                    super::notify::no_interrupts(self.device);
                }
            }
            return;
        }
        self.write16(common_cfg::QUEUE_SELECT, queue);
        self.write16(common_cfg::QUEUE_SIZE, size as u16);
        trace!(self, "queue {queue}: size written");
        self.write64(common_cfg::QUEUE_DESC, descriptors);
        self.write64(common_cfg::QUEUE_DRIVER, driver_area);
        self.write64(common_cfg::QUEUE_DEVICE, device_area);
        trace!(self, "queue {queue}: addresses written");
        if self.msix {
            self.write16(common_cfg::QUEUE_MSIX_VECTOR, 0);
            // Устройство, которому не хватило ресурсов, возвращает NO_VECTOR.
            // SAFETY: см. write16.
            let got = unsafe {
                (self.common_cfg.add(common_cfg::QUEUE_MSIX_VECTOR) as *const u16).read_volatile()
            };
            if got != 0 {
                super::notify::no_interrupts(self.device);
            }
        }
        self.write16(common_cfg::QUEUE_ENABLE, 1);
        trace!(self, "queue {queue}: enabled");
    }

    fn queue_unset(&mut self, queue: u16) {
        trace!(self, "queue {queue}: unset");
        self.inner.queue_unset(queue);
    }

    fn queue_used(&mut self, queue: u16) -> bool {
        let used = self.inner.queue_used(queue);
        trace!(self, "queue {queue}: used {used}");
        used
    }

    fn ack_interrupt(&mut self) -> InterruptStatus {
        self.inner.ack_interrupt()
    }

    fn read_config_generation(&self) -> u32 {
        let generation = self.inner.read_config_generation();
        trace!(self, "config generation {generation}");
        generation
    }

    fn read_config_space<V: FromBytes + IntoBytes>(&self, offset: usize) -> Result<V> {
        let value = self.inner.read_config_space(offset);
        trace!(
            self,
            "read config at {offset:#x}: {}",
            if value.is_ok() { "ok" } else { "error" }
        );
        value
    }

    fn write_config_space<V: IntoBytes + Immutable>(
        &mut self,
        offset: usize,
        value: V,
    ) -> Result<()> {
        trace!(self, "write config at {offset:#x}");
        self.inner.write_config_space(offset, value)
    }
}
