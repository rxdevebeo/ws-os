//! Машина под сетевой картой: заглушки ядра, которые видит драйвер, и память,
//! шина и часы, которые видит модель карты.
//!
//! Время идёт только от чтения часов драйвером и от теста; каждое чтение даёт
//! модели карты шаг. Поэтому прогон повторяется точь-в-точь, а ожидание
//! секунд занимает доли миллисекунды.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

macro_rules! log {
    ($subsystem:expr, $($arg:tt)*) => {
        println!("[{}] {}", $subsystem, format_args!($($arg)*))
    };
}

const PAGE: u64 = 4096;
/// Выше 4 ГиБ: потерянная старшая половина адреса сразу видна.
const RAM: u64 = 0x12_0000_0000;
const RAM_BYTES: u64 = 96 << 20;
/// Содержимое чужой памяти, занятых, но не обнулённых кадров и освобождённых.
const GUARD: u8 = 0xC7;
const DIRTY: u8 = 0xA5;
const FREED: u8 = 0xDE;

struct Block {
    pages: u64,
    freed: bool,
}

struct World {
    ram: Vec<u64>,
    next: u64,
    blocks: BTreeMap<u64, Block>,
    /// Сколько выделений ещё удастся.
    allocations: u64,
    now: u64,
    /// Чтений часов с начала вызова драйвера.
    reads: u64,
    config: [u32; 64],
    writable: [u32; 64],
    bars: Vec<(u64, Vec<u64>)>,
}

impl World {
    fn new() -> Self {
        Self {
            ram: vec![0; RAM_BYTES as usize / 8],
            next: 0,
            blocks: BTreeMap::new(),
            allocations: u64::MAX,
            now: 1_000_000,
            reads: 0,
            config: [0; 64],
            writable: [0; 64],
            bars: Vec::new(),
        }
    }

    fn at(&self, phys: u64) -> *mut u8 {
        assert!(
            (RAM..RAM + RAM_BYTES).contains(&phys),
            "{phys:#x} is not memory"
        );
        (self.ram.as_ptr() as *mut u8).wrapping_add((phys - RAM) as usize)
    }

    fn fill(&self, phys: u64, bytes: u64, value: u8) {
        // SAFETY: границы проверены при выделении.
        unsafe { self.at(phys).write_bytes(value, bytes as usize) };
    }

    fn holds(&self, phys: u64, bytes: u64, value: u8) -> bool {
        // SAFETY: границы проверены при выделении; ссылок на эту память нет.
        let bytes = unsafe { std::slice::from_raw_parts(self.at(phys), bytes as usize) };
        let page = [value; PAGE as usize];
        bytes.chunks(page.len()).all(|part| part == page)
    }
}

type Hook = Box<dyn FnMut(u64)>;

thread_local! {
    static WORLD: RefCell<World> = RefCell::new(World::new());
    static CARD: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

fn world<R>(f: impl FnOnce(&mut World) -> R) -> R {
    WORLD.with(|w| f(&mut w.borrow_mut()))
}

/// Флаги прерываний gVNIC — общие на процесс: её тесты идут по очереди.
/// Остальное у каждого потока своё.
pub fn exclusive() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Новая машина без карты.
pub fn boot() {
    CARD.with(|c| c.borrow_mut().take());
    world(|w| *w = World::new());
}

/// Модель карты: шаг на каждое чтение часов.
pub fn attach(card: Hook) {
    CARD.with(|c| *c.borrow_mut() = Some(card));
}

/// Начало вызова драйвера: счёт чтений часов заново.
pub fn begin_call() {
    world(|w| w.reads = 0);
}

/// Чтений часов с начала вызова.
pub fn reads() -> u64 {
    world(|w| w.reads)
}

/// Никто не писал за края выделенного и в освобождённое.
pub fn check_memory() {
    world(|w| {
        for (&start, block) in &w.blocks {
            let bytes = block.pages * PAGE;
            assert!(
                w.holds(start + bytes, PAGE, GUARD),
                "write past the end of the block {start:#x}"
            );
            assert!(
                !block.freed || w.holds(start, bytes, FREED),
                "write to the freed block {start:#x}"
            );
        }
    });
}

/// Кадров у драйвера и теста.
pub fn live_frames() -> u64 {
    world(|w| {
        let live = w.blocks.values().filter(|b| !b.freed);
        live.map(|b| b.pages).sum()
    })
}

/// Следующие `count` выделений удадутся, остальные — нет.
pub fn allow_allocations(count: u64) {
    world(|w| w.allocations = count);
}

/// Обмен карты с памятью: только с выделенной и не освобождённой.
fn dma(phys: u64, len: usize) -> *mut u8 {
    assert!(bus_master(), "DMA with bus mastering off");
    world(|w| {
        let block = w.blocks.range(..=phys).next_back();
        let inside = block.is_some_and(|(start, block)| {
            !block.freed && phys + len as u64 <= start + block.pages * PAGE
        });
        assert!(
            inside,
            "the card was given {phys:#x}+{len:#x}, which is not the driver's memory"
        );
        w.at(phys)
    })
}

pub fn dma_read(phys: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    // SAFETY: `dma` проверил границы.
    unsafe { dma(phys, len).copy_to_nonoverlapping(out.as_mut_ptr(), len) };
    out
}

pub fn dma_write(phys: u64, data: &[u8]) {
    // SAFETY: `dma` проверил границы.
    unsafe { dma(phys, data.len()).copy_from_nonoverlapping(data.as_ptr(), data.len()) };
}

/// Регистр карты в BAR по адресу `bar`.
fn register(bar: u64, offset: usize) -> *mut u32 {
    memory::map_mmio(bar + offset as u64, 4) as *mut u32
}

pub fn mmio_read(bar: u64, offset: usize) -> u32 {
    // SAFETY: `map_mmio` проверил границы.
    unsafe { register(bar, offset).read_volatile() }
}

pub fn mmio_write(bar: u64, offset: usize, value: u32) {
    // SAFETY: `map_mmio` проверил границы.
    unsafe { register(bar, offset).write_volatile(value) }
}

/// BAR памяти: номер, адрес, размер, 64-битный ли.
pub struct Bar(pub usize, pub u64, pub u64, pub bool);

const COMMAND: usize = 1;
const MSI: usize = 0x40 / 4;
const MSIX: usize = 0x50 / 4;

/// Вставляет карту. MSI и MSI-X включены, как их могла оставить прошивка;
/// таблица MSI-X — в начале BAR `table_bar`.
pub fn plug(bars: &[Bar], vectors: u16, table_bar: u32) {
    world(|w| {
        w.config[COMMAND] = 1 << 20;
        w.writable[COMMAND] = 0xFFFF;
        w.bars.clear();
        for &Bar(index, phys, size, wide) in bars {
            w.config[4 + index] = phys as u32 | if wide { 4 } else { 0 };
            w.writable[4 + index] = !(size as u32 - 1);
            if wide {
                w.config[5 + index] = (phys >> 32) as u32;
                w.writable[5 + index] = u32::MAX;
            }
            w.bars.push((phys, vec![0; size as usize / 8]));
        }
        w.config[0x34 / 4] = 0x40;
        w.config[MSI] = 0x05 | 0x50 << 8 | 1 << 16;
        w.writable[MSI] = 1 << 16;
        if vectors == 0 {
            w.config[MSI] = 0x05 | 1 << 16;
            return;
        }
        w.config[MSIX] = 0x11 | u32::from(vectors - 1) << 16 | 1 << 31;
        w.writable[MSIX] = 3 << 30;
        w.config[MSIX + 1] = table_bar;
        w.config[MSIX + 2] = 0x800 | table_bar;
    });
}

pub fn bus_master() -> bool {
    world(|w| w.config[COMMAND] & 4 != 0)
}

/// MSI выключен, а MSI-X включён и не замаскирован.
pub fn interrupts() -> (bool, bool) {
    world(|w| (w.config[MSI] >> 16 & 1 != 0, w.config[MSIX] >> 30 == 2))
}

pub mod memory {
    use super::*;

    pub fn alloc_frames(count: u64) -> Option<u64> {
        world(|w| {
            w.allocations = w.allocations.checked_sub(1)?;
            let start = RAM + w.next;
            w.next += (count + 1) * PAGE;
            assert!(w.next <= RAM_BYTES, "the test machine is too small");
            w.fill(start, count * PAGE, DIRTY);
            w.fill(start + count * PAGE, PAGE, GUARD);
            let block = Block {
                pages: count,
                freed: false,
            };
            w.blocks.insert(start, block);
            Some(start)
        })
    }

    /// Сколько памяти у машины по её словам; 0 — сколько есть у модели.
    pub static CLAIMED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

    /// Всего и свободно, байт.
    pub fn usage() -> (u64, u64) {
        let total = match CLAIMED.load(core::sync::atomic::Ordering::Relaxed) {
            0 => RAM_BYTES,
            claimed => claimed,
        };
        (total, total)
    }

    pub fn alloc_frame() -> Option<u64> {
        alloc_frames(1)
    }

    pub fn free_frames(start: u64, count: u64) {
        world(|w| {
            let block = w.blocks.get_mut(&start).expect("freed what was not given");
            assert!(!block.freed, "double free of {start:#x}");
            assert_eq!(block.pages, count, "freed a part of {start:#x}");
            block.freed = true;
            w.fill(start, count * PAGE, FREED);
        });
    }

    pub fn free_frame(start: u64) {
        free_frames(start, 1);
    }

    pub fn phys_to_virt(phys: u64) -> u64 {
        world(|w| w.at(phys) as u64)
    }

    pub fn direct_phys(virt: u64, len: u64) -> Option<u64> {
        let offset = virt.checked_sub(world(|w| w.ram.as_ptr() as u64))?;
        (offset + len <= RAM_BYTES).then_some(RAM + offset)
    }

    pub fn virt_to_phys(virt: u64) -> Option<u64> {
        direct_phys(virt, 1)
    }

    pub fn top() -> u64 {
        RAM + RAM_BYTES
    }

    pub fn map_mmio(phys: u64, size: u64) -> u64 {
        world(|w| {
            let found = w.bars.iter().find_map(|(start, bar)| {
                let offset = phys.checked_sub(*start)?;
                let fits = offset + size <= bar.len() as u64 * 8;
                fits.then_some(bar.as_ptr() as u64 + offset)
            });
            found.unwrap_or_else(|| panic!("{phys:#x}+{size:#x} is outside the BARs"))
        })
    }

    pub fn map_mmio_wc(phys: u64, size: u64) -> u64 {
        map_mmio(phys, size)
    }
}

pub mod time {
    use super::*;

    /// Чтений часов подряд, после которых драйвер считается ждущим на месте:
    /// дальше время идёт крупными шагами.
    const SPINNING: u64 = 256;

    pub fn uptime_us() -> u64 {
        let now = world(|w| {
            w.reads += 1;
            assert!(w.reads < 1_000_000, "the driver waits without end");
            w.now += if w.reads > SPINNING { 500 } else { 1 };
            w.now
        });
        step(now);
        now
    }

    fn step(now: u64) {
        // Модель на время шага вынута: сама она часов не читает.
        if let Some(mut card) = CARD.with(|c| c.borrow_mut().take()) {
            card(now);
            attach(card);
        }
    }

    /// Проходит `us`, карта работает.
    pub fn advance(us: u64) {
        pause(us);
        step(now());
    }

    /// Проходит `us`, а машина вместе с картой стоит.
    pub fn pause(us: u64) {
        world(|w| w.now += us);
    }

    pub fn now() -> u64 {
        world(|w| w.now)
    }
}

pub mod pci {
    use super::*;
    use virtio_drivers::transport::pci::bus::{
        ConfigurationAccess, DeviceFunction, DeviceFunctionInfo,
    };

    pub const SLOT: DeviceFunction = DeviceFunction {
        bus: 0,
        device: 5,
        function: 0,
    };

    pub struct PortCam;

    impl ConfigurationAccess for PortCam {
        fn read_word(&self, df: DeviceFunction, offset: u8) -> u32 {
            assert_eq!(df, SLOT);
            world(|w| w.config[usize::from(offset / 4)])
        }

        fn write_word(&mut self, df: DeviceFunction, offset: u8, data: u32) {
            assert_eq!(df, SLOT);
            let at = usize::from(offset / 4);
            world(|w| w.config[at] = w.config[at] & !w.writable[at] | data & w.writable[at]);
        }

        unsafe fn unsafe_clone(&self) -> Self {
            PortCam
        }
    }

    pub fn devices() -> Vec<(DeviceFunction, DeviceFunctionInfo)> {
        Vec::new()
    }

    pub fn assign_bars(_df: DeviceFunction) -> usize {
        0
    }
}

/// Счётчики: у каждого потока (теста) свои значения.
pub mod metrics {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static VALUES: RefCell<HashMap<*const Counter, u64>> = RefCell::default();
    }

    /// Счётчик — это его адрес; байт — чтобы адреса различались.
    pub struct Counter(#[allow(dead_code)] u8);

    impl Counter {
        const fn new() -> Self {
            Self(0)
        }

        fn update(&'static self, f: impl FnOnce(u64) -> u64) -> u64 {
            VALUES.with_borrow_mut(|values| {
                let value = values.entry(self).or_default();
                *value = f(*value);
                *value
            })
        }

        pub fn get(&'static self) -> u64 {
            self.update(|value| value)
        }

        pub fn inc(&'static self) {
            self.add(1);
        }

        pub fn add(&'static self, n: u64) {
            self.update(|value| value + n);
        }

        pub fn set(&'static self, n: u64) {
            self.update(|_| n);
        }
    }

    macro_rules! counters {
        ($($name:ident)*) => {
            $(pub static $name: Counter = Counter::new();)*
        };
    }

    counters! {
        ENA_RESETS ENA_KEEP_ALIVE_MISSED ENA_TX_STUCK ENA_FAULTS ENA_RECOVERED
        ENA_BW_IN_EXCEEDED ENA_BW_OUT_EXCEEDED ENA_PPS_EXCEEDED
        ENA_CONNTRACK_EXCEEDED ENA_LINKLOCAL_EXCEEDED
        ENA_RX_DROPS ENA_TX_DROPS ENA_RX_OVERRUNS
        GVE_IRQS GVE_RX_DRY GVE_AP_RX_COMPLETIONS GVE_AP_TX_COMPLETIONS
    }
    pub static GVE_RX_QUEUE: [Counter; 2] = [const { Counter::new() }; 2];
    pub static GVE_TX_QUEUE: [Counter; 2] = [const { Counter::new() }; 2];
}

pub mod apic {
    pub const GVE_VECTOR: u8 = 0x51;

    pub fn msi_address() -> u32 {
        0xFEE0_0000
    }
}

pub mod smp {
    pub const fn parse_u64(s: &str) -> u64 {
        match u64::from_str_radix(s, 10) {
            Ok(n) => n,
            Err(_) => panic!("not a number"),
        }
    }

    pub fn count() -> usize {
        2
    }

    pub fn first_ap_msi_address() -> Option<u32> {
        Some(0xFEE0_1000)
    }

    pub fn notify_bsp() {}
}

pub mod rng {
    pub fn fill(out: &mut [u8]) -> Result<(), ()> {
        out.fill(0x5C);
        Ok(())
    }
}

pub mod about {
    pub const VERSION: &str = "test";
}

pub mod sync {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    pub struct IrqMutex<T>(Mutex<T>);

    impl<T> IrqMutex<T> {
        pub const fn new(_name: &'static str, value: T) -> Self {
            Self(Mutex::new(value))
        }

        pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }

        pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
            self.0.try_lock().ok()
        }
    }
}
