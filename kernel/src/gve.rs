//! gVNIC PCI and Admin Queue transport.

use crate::{memory, pci, time};
use core::sync::atomic::{Ordering, fence};
use virtio_drivers::transport::pci::bus::{Command, ConfigurationAccess, DeviceFunction, PciRoot};
use wsos_gve::{self as gve, PAGE};

#[cfg(feature = "drv-gve")]
mod dqo;
#[cfg(feature = "drv-gve")]
pub use dqo::GveNic;
#[cfg(feature = "gve-ap")]
pub use dqo::interrupt_on_ap;
#[cfg(feature = "gve-msix")]
pub use dqo::{enable_runtime_irqs, interrupt, irq_pending};

#[cfg(feature = "drv-gve")]
pub fn present() -> bool {
    let root = PciRoot::new(pci::PortCam);
    (0..=u8::MAX).any(|bus| {
        root.enumerate_bus(bus)
            .any(|(_, info)| (info.vendor_id, info.device_id) == (gve::VENDOR, gve::DEVICE))
    })
}

const DEVICE_STATUS: usize = 0;
const DRIVER_STATUS: usize = 4;
const MAX_TX_QUEUES: usize = 8;
const MAX_RX_QUEUES: usize = 12;
const ADMIN_PFN: usize = 16;
const ADMIN_DOORBELL: usize = 20;
const ADMIN_EVENT: usize = 24;
const DRIVER_VERSION: usize = 31;
const ADMIN_ADDR_HI: usize = 32;
const ADMIN_ADDR_LO: usize = 36;
const ADMIN_LENGTH: usize = 40;
const BAR0_REGISTERS: u64 = 44;
const DEVICE_IS_RESET: u32 = 1 << 4;
const DRIVER_RUN: u32 = 1;
const DRIVER_RESET: u32 = 1 << 1;
const TIMEOUT_US: u64 = 2_000_000;

struct Registers {
    base: usize,
    revision: u8,
    #[cfg(feature = "gve-msix")]
    bar: (u64, u64),
}

impl Registers {
    fn read(&self, offset: usize) -> u32 {
        // SAFETY: offsets refer to aligned 32-bit registers in the mapped BAR0.
        u32::from_be(unsafe { ((self.base + offset) as *const u32).read_volatile() })
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: offsets refer to aligned 32-bit registers in the mapped BAR0.
        unsafe { ((self.base + offset) as *mut u32).write_volatile(value.to_be()) }
    }

    fn reset(&self) -> bool {
        self.request_reset();
        wait_until(|| self.is_reset())
    }

    fn request_reset(&self) {
        if self.revision == 0 {
            self.write(ADMIN_PFN, 0);
        } else {
            self.write(DRIVER_STATUS, DRIVER_RESET);
        }
    }

    /// The device confirmed `request_reset` and no longer touches memory.
    fn is_reset(&self) -> bool {
        if self.revision == 0 {
            self.read(ADMIN_PFN) == 0
        } else {
            let status = self.read(DEVICE_STATUS);
            status != u32::MAX && status & DEVICE_IS_RESET != 0
        }
    }

    fn start(&self, address: u64) -> Result<(), &'static str> {
        for &byte in b"WS-OS gve-probe\n" {
            // SAFETY: the version FIFO is a byte register inside BAR0.
            unsafe { ((self.base + DRIVER_VERSION) as *mut u8).write_volatile(byte) }
        }
        fence(Ordering::Release);
        if self.revision == 0 {
            let pfn = u32::try_from(address / PAGE as u64)
                .map_err(|_| "Admin Queue PFN exceeds 32 bits")?;
            self.write(ADMIN_PFN, pfn);
        } else {
            // SAFETY: the address is aligned and the mapped BAR covers this register.
            unsafe {
                ((self.base + ADMIN_LENGTH) as *mut u16).write_volatile((PAGE as u16).to_be())
            }
            self.write(ADMIN_ADDR_HI, (address >> 32) as u32);
            self.write(ADMIN_ADDR_LO, address as u32);
            self.write(DRIVER_STATUS, DRIVER_RUN);
        }
        Ok(())
    }
}

fn wait_until(mut ready: impl FnMut() -> bool) -> bool {
    let start = time::uptime_us();
    while !ready() {
        if time::uptime_us().wrapping_sub(start) >= TIMEOUT_US {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

struct DmaPage(u64);

impl DmaPage {
    fn alloc() -> Result<Self, &'static str> {
        let page = Self(memory::alloc_frame().ok_or("no DMA frame")?);
        page.clear();
        Ok(page)
    }

    fn ptr(&self) -> *mut u8 {
        memory::phys_to_virt(self.0) as *mut u8
    }

    fn clear(&self) {
        // SAFETY: caller owns the whole page and no device command is using it.
        unsafe { self.ptr().write_bytes(0, PAGE) }
    }
}

impl Drop for DmaPage {
    fn drop(&mut self) {
        memory::free_frame(self.0)
    }
}

struct AdminQueue<'a> {
    regs: &'a Registers,
    page: &'a DmaPage,
    producer: u32,
}

impl AdminQueue<'_> {
    fn execute(&mut self, command: gve::Command) -> Result<u32, &'static str> {
        self.submit(command)?;
        let mut status = None;
        wait_until(|| {
            status = self.poll();
            status.is_some()
        });
        status.ok_or("Admin Queue command timed out")
    }

    fn submit(&mut self, command: gve::Command) -> Result<(), &'static str> {
        if self.regs.read(ADMIN_EVENT) != self.producer {
            return Err("Admin Queue completion counter is out of sync");
        }
        let offset = self.producer as usize % gve::COMMANDS * gve::COMMAND_SIZE;
        // SAFETY: one command in flight; the previous command completed before reuse.
        let slot = unsafe { self.page.ptr().add(offset).cast::<gve::Command>() };
        unsafe { slot.write(command) };
        fence(Ordering::Release);
        self.producer = self.producer.wrapping_add(1);
        self.regs.write(ADMIN_DOORBELL, self.producer);
        Ok(())
    }

    /// Status of the submitted command once the device completed it.
    fn poll(&self) -> Option<u32> {
        if self.regs.read(ADMIN_EVENT) != self.producer {
            return None;
        }
        fence(Ordering::Acquire);
        let slot = self.producer.wrapping_sub(1) as usize % gve::COMMANDS * gve::COMMAND_SIZE;
        // SAFETY: completion count confirms the command and DMA response are ready.
        Some(u32::from_be(unsafe {
            self.page
                .ptr()
                .add(slot)
                .cast::<u32>()
                .add(1)
                .read_volatile()
        }))
    }
}

#[cfg(feature = "gve-probe")]
fn describe(queue: &mut AdminQueue<'_>, buffer: &DmaPage) -> Result<(), &'static str> {
    let status = queue.execute(gve::describe_device(buffer.0))?;
    log!("gve", "DESCRIBE_DEVICE status {status:#010x}");
    if status != gve::PASSED {
        return Err("DESCRIBE_DEVICE rejected");
    }
    // SAFETY: DESCRIBE_DEVICE finished and the next command has not been issued.
    let bytes = unsafe { buffer.ptr().cast::<[u8; PAGE]>().read_volatile() };
    let device = gve::Descriptor::parse(&bytes).map_err(|error| {
        log!("gve", "invalid device descriptor: {error:?}");
        "device descriptor rejected"
    })?;
    let mac = device.mac;
    log!(
        "gve",
        "MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, MTU {}, TX/RX ring entries {}/{}, default queues {}, counters {}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        device.mtu,
        device.tx_entries,
        device.rx_entries,
        device.default_queues,
        device.counters
    );
    log!(
        "gve",
        "max registered pages {}, TX/RX pages per QPL {}/{}",
        device.max_registered_pages,
        device.tx_pages_per_qpl,
        device.rx_pages_per_qpl
    );
    for option in device.options() {
        log!(
            "gve",
            "option {:#06x}: {:?}, required features {:#010x}, {} bytes",
            option.id,
            option.queue_format(),
            option.required_features,
            option.payload.len()
        );
    }

    buffer.clear();
    // SAFETY: the buffer belongs to the CPU until the next command is submitted.
    unsafe {
        buffer
            .ptr()
            .cast::<[u8; gve::DRIVER_INFO_SIZE]>()
            .write(gve::probe_driver_info())
    };
    let status = queue.execute(gve::verify_driver(buffer.0))?;
    log!(
        "gve",
        "VERIFY_DRIVER_COMPATIBILITY status {status:#010x} (diagnostic capabilities)"
    );
    Ok(())
}

fn open_pci(df: DeviceFunction, revision: u8) -> Result<(Registers, Command), &'static str> {
    log!(
        "gve",
        "PCI {:02x}:{:02x}.{} revision {:#04x}",
        df.bus,
        df.device,
        df.function,
        revision
    );
    let mut root = PciRoot::new(pci::PortCam);
    let (base, size) = root
        .bar_info(df, 0)
        .ok()
        .flatten()
        .and_then(|bar| bar.memory_address_size())
        .ok_or("BAR0 is not memory")?;
    if base == 0 || size < BAR0_REGISTERS || base.checked_add(BAR0_REGISTERS).is_none() {
        return Err("invalid BAR0 range");
    }
    let regs = Registers {
        base: memory::map_mmio(base, BAR0_REGISTERS) as usize,
        revision,
        #[cfg(feature = "gve-msix")]
        bar: (base, size),
    };
    let (_, old) = root.get_status_command(df);
    let command = (old | Command::MEMORY_SPACE | Command::INTERRUPT_DISABLE) & !Command::BUS_MASTER;
    for cap in root.capabilities(df).take(48) {
        let enable = match cap.id {
            0x05 => 1 << 16,
            0x11 => 1 << 31,
            _ => continue,
        };
        let mut access = pci::PortCam;
        let bits = access.read_word(df, cap.offset);
        access.write_word(df, cap.offset, bits & !enable);
    }
    root.set_command(df, command | (old & Command::BUS_MASTER));
    if !regs.reset() {
        root.set_command(df, command);
        return Err("initial reset timed out");
    }
    root.set_command(df, command);
    log!(
        "gve",
        "BAR0 max TX/RX queues {}/{}",
        regs.read(MAX_TX_QUEUES),
        regs.read(MAX_RX_QUEUES)
    );
    Ok((regs, command))
}

#[cfg(feature = "gve-probe")]
fn probe() -> Result<(), &'static str> {
    let (df, info) = pci::devices()
        .into_iter()
        .find(|(_, info)| (info.vendor_id, info.device_id) == (gve::VENDOR, gve::DEVICE))
        .ok_or("no PCI device 1ae0:0042")?;
    let (regs, command) = open_pci(df, info.revision)?;
    let mut root = PciRoot::new(pci::PortCam);
    let page = DmaPage::alloc()?;
    let buffer = DmaPage::alloc()?;
    root.set_command(df, command | Command::BUS_MASTER);
    let result = regs.start(page.0).and_then(|()| {
        describe(
            &mut AdminQueue {
                regs: &regs,
                page: &page,
                producer: 0,
            },
            &buffer,
        )
    });
    let released = regs.reset();
    root.set_command(df, command);
    if !released {
        // The device may have retained either address. Never recycle those frames.
        core::mem::forget(page);
        core::mem::forget(buffer);
        log!("gve", "ERROR: final reset timed out; DMA frames retained");
        return result.and(Err("Admin Queue release timed out"));
    }
    result
}

#[cfg(feature = "gve-probe")]
pub fn run() -> ! {
    match time::init_probe().and_then(|()| probe()) {
        Ok(()) => {
            log!("gve", "probe complete; Admin Queue released");
            crate::qemu::exit(crate::qemu::ExitCode::Success);
        }
        Err(error) => {
            log!("gve", "probe failed: {error}");
            crate::qemu::exit(crate::qemu::ExitCode::Failure);
        }
    }
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}
