//! WSOS: identity mapping for the time between `ExitBootServices` and the
//! kernel.
//!
//! After `ExitBootServices` the loader writes to free memory: the page tables
//! of the kernel, its stack, the boot info. Firmware with memory protection
//! (the Rust DXE core of Microsoft's `mu_msvm`, used by Hyper-V machines in
//! OpenVMM) leaves free memory out of its page tables, and the first such
//! write is a triple fault. So the loader brings tables of its own. They are
//! built while boot services still run, in memory the firmware has allocated
//! and mapped, and nothing is allocated after that.

use core::ops::Range;
use uefi::boot::{self, MemoryType};
use uefi::mem::memory_map::MemoryMap;
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::{PageTable, PageTableFlags, PhysFrame};
use x86_64::{PhysAddr, VirtAddr};

const SIZE_2M: u64 = 1 << 21;
const SIZE_1G: u64 = 1 << 30;
const SIZE_512G: u64 = 1 << 39;
const FLAGS: PageTableFlags = PageTableFlags::PRESENT.union(PageTableFlags::WRITABLE);

pub struct IdentityMap {
    /// The level 4 table is the first one.
    tables: &'static mut [PageTable],
    used: usize,
}

impl IdentityMap {
    /// Maps all memory of the UEFI memory map, at least the first 4 GiB (like
    /// `LegacyFrameAllocator::max_phys_addr`), and the framebuffer, which may
    /// lie far above it.
    pub fn new(framebuffer: Option<Range<u64>>) -> Self {
        let end = {
            let map = boot::memory_map(MemoryType::LOADER_DATA).expect("no UEFI memory map");
            map.entries()
                .map(|d| d.phys_start + d.page_count * 4096)
                .max()
                .unwrap_or(0)
                .max(4 * SIZE_1G)
        };
        let ranges = [Some(0..end), framebuffer];

        // A level 2 table per GiB, a level 3 table per 512 GiB.
        let count: u64 = ranges
            .iter()
            .flatten()
            .map(|r| touched(r, SIZE_1G) + touched(r, SIZE_512G))
            .sum();
        let count = usize::try_from(count + 1).unwrap();
        let memory = crate::allocate_loader_data(count * size_of::<PageTable>());
        // SAFETY: whole pages, zeroed, owned by nobody else; a zeroed page is
        // a valid empty table.
        let tables = unsafe { core::slice::from_raw_parts_mut(memory.as_mut_ptr().cast(), count) };

        let mut map = Self { tables, used: 1 };
        for range in ranges.into_iter().flatten() {
            let mut addr = range.start & !(SIZE_2M - 1);
            while addr < range.end {
                map.map_2m(addr);
                addr += SIZE_2M;
            }
        }
        map
    }

    fn map_2m(&mut self, addr: u64) {
        let virt = VirtAddr::new(addr);
        let level_3 = self.next_table(0, usize::from(virt.p4_index()));
        let level_2 = self.next_table(level_3, usize::from(virt.p3_index()));
        self.tables[level_2][virt.p2_index()]
            .set_addr(PhysAddr::new(addr), FLAGS | PageTableFlags::HUGE_PAGE);
    }

    /// Index of the table behind an entry; an empty entry gets the next table.
    fn next_table(&mut self, table: usize, entry: usize) -> usize {
        let base = self.tables.as_ptr() as u64;
        let size = size_of::<PageTable>() as u64;
        if self.tables[table][entry].is_unused() {
            let next = self.used;
            self.used += 1;
            self.tables[table][entry].set_addr(PhysAddr::new(base + next as u64 * size), FLAGS);
        }
        ((self.tables[table][entry].addr().as_u64() - base) / size) as usize
    }

    /// Switches to the mapping and returns its level 4 table.
    ///
    /// # Safety
    ///
    /// Boot services must have been exited: the firmware relies on its own
    /// page tables.
    pub unsafe fn activate(self) -> &'static mut PageTable {
        let level_4 = &mut self.tables[0];
        let frame = PhysFrame::containing_address(PhysAddr::new(level_4 as *mut _ as u64));
        // SAFETY: the code, the stack and all data of the loader are in the
        // UEFI memory map and keep their addresses.
        unsafe { Cr3::write(frame, Cr3Flags::empty()) };
        level_4
    }
}

/// How many aligned blocks of `size` the range touches.
fn touched(range: &Range<u64>, size: u64) -> u64 {
    range.end.div_ceil(size) - range.start / size
}
