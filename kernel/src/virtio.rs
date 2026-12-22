//! Платформенный слой для `virtio-drivers`: DMA-память и MMIO.

use crate::memory::{self, PAGE_SIZE};
use core::ptr::NonNull;
use virtio_drivers::{BufferDirection, Hal, PhysAddr};

pub mod pci;

pub struct KernelHal;

/// Кадры отскока для `share` на случай, когда кадры кончились (FAILURES Я3).
/// Берутся при первой очереди. Непрерывного запаса нет: очереди заводятся
/// только при загрузке, а после сброса устройства живут в той же памяти
/// (`VirtQueue::reinit`; видно по метрике `virtio_dma_pages`).
const SPARE_BOUNCE: usize = 8;

struct Spare {
    bounce: alloc::vec::Vec<u64>,
    /// Кадры, которые `share` отдал под отскок и `unshare` ещё не вернул.
    lent: alloc::vec::Vec<u64>,
    ready: bool,
}

static SPARE: crate::sync::IrqMutex<Spare> = crate::sync::IrqMutex::new(
    "dma spare",
    Spare {
        bounce: alloc::vec::Vec::new(),
        lent: alloc::vec::Vec::new(),
        ready: false,
    },
);

fn fill_spare() {
    let mut sp = SPARE.lock();
    if sp.ready {
        return;
    }
    sp.ready = true;
    for _ in 0..SPARE_BOUNCE {
        if let Some(f) = memory::alloc_frame() {
            sp.bounce.push(f);
        }
    }
}

/// Физический адрес буфера, который устройство может читать и писать на месте;
/// `None` — нужен отскок.
fn contiguous(virt: u64, len: u64) -> Option<PhysAddr> {
    // Куча и кадры физически непрерывны (`memory::direct_phys`), а небольшие
    // буферы на стеке (заголовок пакета, запрос и ответ диска) могут пересечь
    // границу страницы.
    if let Some(phys) = memory::direct_phys(virt, len) {
        return Some(phys);
    }
    let phys = memory::virt_to_phys(virt).expect("DMA buffer is not mapped");
    // Каждая страница, не только последняя: окно выпуска
    // (`memory::map_scattered`) непрерывно лишь по виртуальным адресам.
    let first_page = virt & !(PAGE_SIZE - 1);
    (first_page..virt + len)
        .step_by(PAGE_SIZE as usize)
        .all(|page| {
            let at = page.max(virt);
            memory::virt_to_phys(at).expect("DMA buffer is not mapped") == phys + (at - virt)
        })
        .then_some(phys)
}

// SAFETY: dma_alloc выдаёт обнулённые, выровненные по странице и ни с чем не
// пересекающиеся кадры; share возвращает настоящий физический адрес буфера.
unsafe impl Hal for KernelHal {
    fn dma_alloc(pages: usize, _direction: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        fill_spare();
        let phys = memory::alloc_frames(pages as u64).expect("out of DMA memory");
        crate::metrics::VIRTIO_DMA_PAGES.add(pages as u64);
        let virt = memory::phys_to_virt(phys) as *mut u8;
        // SAFETY: кадры только что выделены и отображены.
        unsafe { virt.write_bytes(0, pages * PAGE_SIZE as usize) };
        (phys, NonNull::new(virt).expect("null DMA pointer"))
    }

    unsafe fn dma_dealloc(_paddr: PhysAddr, _vaddr: NonNull<u8>, _pages: usize) -> i32 {
        // Кадры в 0.1 не освобождаются: очереди virtio живут до перезагрузки.
        0
    }

    unsafe fn mmio_phys_to_virt(paddr: PhysAddr, size: usize) -> NonNull<u8> {
        let virt = memory::map_mmio(paddr, size as u64);
        NonNull::new(virt as *mut u8).expect("null MMIO pointer")
    }

    unsafe fn share(buffer: NonNull<[u8]>, direction: BufferDirection) -> PhysAddr {
        // Устройство видит буфер как один физический диапазон. Иначе буфер
        // идёт через отдельный кадр («отскок»), `unshare` копирует ответ
        // устройства обратно и кадр освобождает.
        let virt = buffer.as_ptr() as *mut u8 as u64;
        let len = buffer.len() as u64;
        if let Some(phys) = contiguous(virt, len) {
            return phys;
        }
        assert!(
            len <= PAGE_SIZE,
            "DMA buffer of {len} bytes is not physically contiguous"
        );
        let frame = memory::alloc_frame()
            .or_else(|| SPARE.lock().bounce.pop())
            .expect("out of DMA memory");
        SPARE.lock().lent.push(frame);
        let bounce = memory::phys_to_virt(frame) as *mut u8;
        // SAFETY: кадр только что выделен; буфер — `len` байт по `virt`.
        unsafe {
            if direction != BufferDirection::DeviceToDriver {
                core::ptr::copy_nonoverlapping(virt as *const u8, bounce, len as usize);
            } else {
                bounce.write_bytes(0, len as usize);
            }
        }
        frame
    }

    unsafe fn unshare(paddr: PhysAddr, buffer: NonNull<[u8]>, direction: BufferDirection) {
        let virt = buffer.as_ptr() as *mut u8 as u64;
        if memory::virt_to_phys(virt) == Some(paddr) {
            return;
        }
        // Адрес косвенного дескриптора драйвер читает из памяти, которую
        // устройство могло переписать: отскок — только кадр, выданный `share`,
        // и только буферу, которому он нужен. Чужой кадр не читается и не
        // освобождается (аудит 2026-12-21, Д-2).
        let lent = contiguous(virt, buffer.len() as u64).is_none() && {
            let mut sp = SPARE.lock();
            let at = sp.lent.iter().position(|&f| f == paddr);
            at.map(|i| sp.lent.swap_remove(i)).is_some()
        };
        if !lent {
            log!("virtio", "ERROR: a device has changed a buffer address: ignored");
            crate::metrics::VIRTIO_BAD_ADDRESS.inc();
            return;
        }
        // Отскок (см. `share`): ответ устройства — в буфер, кадр — обратно.
        if direction != BufferDirection::DriverToDevice {
            let bounce = memory::phys_to_virt(paddr) as *const u8;
            // SAFETY: кадр отскока выделен в `share` под этот буфер.
            unsafe { core::ptr::copy_nonoverlapping(bounce, virt as *mut u8, buffer.len()) };
        }
        // Запас отскока пополняется первым.
        let mut sp = SPARE.lock();
        if sp.bounce.len() < SPARE_BOUNCE {
            sp.bounce.push(paddr);
        } else {
            drop(sp);
            memory::free_frame(paddr);
        }
    }
}
