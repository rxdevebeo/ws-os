//! Состояние FPU/SSE/AVX потоков пользователя.
//!
//! Ядро собрано без SSE и регистров x87/SSE/AVX не трогает, поэтому состояние
//! потока переживает входы в ядро нетронутым. Исключение — шифр дисков: на CPU 0
//! он сначала сохраняет их ([`claim`]). Сохранять и восстанавливать его
//! нужно только при смене потока, который входит в кольцо 3 (лениво: владелец
//! регистров — последний вошедший поток).
//!
//! XSAVE, если есть: в XCR0 включаются x87, SSE, AVX и AVX-512 — что
//! поддерживает процессор (Bun использует AVX2, simdutf — и AVX-512). Без
//! XSAVE — FXSAVE (x87 и SSE, 512 байт).

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Компоненты XCR0, которые ядро умеет сохранять: x87, SSE, AVX, AVX-512.
const XCR0_WANTED: u64 = 0b1110_0111;

static XSAVE: AtomicU64 = AtomicU64::new(0); // 0 — FXSAVE, иначе маска XCR0
static AREA_SIZE: AtomicUsize = AtomicUsize::new(512);
/// Поток, чьё состояние сейчас в регистрах CPU 0 (0 — ничьё), и его буфер.
/// Другие ядра владельца не помнят: `save_area`/`restore_area` на каждом заходе.
static OWNER: AtomicU64 = AtomicU64::new(0);
static OWNER_AREA: AtomicUsize = AtomicUsize::new(0);
/// Начальное состояние (после FNINIT, MXCSR по умолчанию) для новых потоков.
static CLEAN: AtomicUsize = AtomicUsize::new(0);

const ALIGN: usize = 64;

// `save`/`restore` не объявляют затирание XMM/YMM: верно, только пока LLVM не
// держит значений ядра в этих регистрах. Включённый в ядре SSE сломал бы
// состояние потоков молча — лучше не собраться.
#[cfg(all(
    target_os = "none",
    any(target_feature = "sse", target_feature = "avx")
))]
compile_error!("kernel FPU switching assumes the kernel is built without SSE/AVX");

/// Включает XSAVE (если есть) и готовит начальное состояние. После `user::init`
/// (CR0 и CR4 для SSE уже настроены).
pub fn init() {
    let leaf1 = __cpuid(1);
    let has_xsave = leaf1.ecx & (1 << 26) != 0;
    if has_xsave {
        // SAFETY: XSAVE поддерживается; CR4.OSXSAVE разрешает XGETBV/XSETBV.
        unsafe {
            x86_64::registers::control::Cr4::update(|f| {
                f.insert(x86_64::registers::control::Cr4Flags::OSXSAVE)
            });
            let supported = {
                let l = __cpuid_count(0xD, 0);
                u64::from(l.eax) | (u64::from(l.edx) << 32)
            };
            let mask = supported & XCR0_WANTED;
            asm!("xsetbv", in("ecx") 0, in("eax") mask as u32, in("edx") (mask >> 32) as u32, options(nostack));
            // Размер области для включённых компонентов — после XSETBV.
            let size = __cpuid_count(0xD, 0).ebx as usize;
            XSAVE.store(mask, Ordering::Relaxed);
            AREA_SIZE.store(size, Ordering::Relaxed);
        }
    }
    let clean = alloc_area().expect("no memory for FPU state at boot");
    // SAFETY: чистое состояние x87/SSE; область выровнена и нужного размера.
    unsafe {
        asm!("fninit", options(nostack));
        let mxcsr: u32 = 0x1F80;
        asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, readonly));
        save(clean);
    }
    CLEAN.store(clean as usize, Ordering::Relaxed);
    log!(
        "user",
        "FPU state: {}, {} bytes",
        match XSAVE.load(Ordering::Relaxed) {
            0 => alloc::string::String::from("FXSAVE (x87, SSE)"),
            m => alloc::format!("XSAVE, XCR0 {m:#x}"),
        },
        AREA_SIZE.load(Ordering::Relaxed)
    );
}

fn layout() -> Layout {
    Layout::from_size_align(AREA_SIZE.load(Ordering::Relaxed), ALIGN).unwrap()
}

/// Область состояния; `None`, если кучи нет (поток не создаётся, а не паника).
fn alloc_area() -> Option<*mut u8> {
    // SAFETY: размер ненулевой.
    let p = unsafe { alloc_zeroed(layout()) };
    (!p.is_null()).then_some(p)
}

/// # Safety
/// `area` — выровненная область `AREA_SIZE` байт.
unsafe fn save(area: *mut u8) {
    let mask = XSAVE.load(Ordering::Relaxed);
    // SAFETY: см. контракт; маска — все включённые компоненты.
    unsafe {
        if mask == 0 {
            asm!("fxsave64 [{}]", in(reg) area, options(nostack));
        } else {
            asm!("xsave64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
        }
    }
}

/// # Safety
/// `area` — сохранённое ранее состояние.
unsafe fn restore(area: *const u8) {
    let mask = XSAVE.load(Ordering::Relaxed);
    // SAFETY: см. контракт.
    unsafe {
        if mask == 0 {
            asm!("fxrstor64 [{}]", in(reg) area, options(nostack, readonly));
        } else {
            asm!("xrstor64 [{}]", in(reg) area, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack, readonly));
        }
    }
}

/// [`OWNER`] — о регистрах CPU 0: на другом ядре методы [`FpuState`] сохранили
/// бы чужие регистры или забыли бы живого владельца (L-04). Другие ядра идут
/// через [`save_area`] и [`restore_area`].
fn assert_bsp() {
    assert_eq!(super::trap::cpu_index(), 0, "FPU owner is CPU 0 only");
}

/// Состояние одного потока.
pub struct FpuState {
    area: *mut u8,
}

// SAFETY: область принадлежит потоку; доступ — только из его задачи.
unsafe impl Send for FpuState {}

impl FpuState {
    /// Начальное состояние нового процесса.
    pub fn new() -> Option<Self> {
        let area = alloc_area()?;
        // SAFETY: обе области размера AREA_SIZE.
        unsafe {
            core::ptr::copy_nonoverlapping(
                CLEAN.load(Ordering::Relaxed) as *const u8,
                area,
                AREA_SIZE.load(Ordering::Relaxed),
            )
        };
        Some(Self { area })
    }

    /// Копия текущего состояния потока `parent_tid` (для `clone`: новый поток
    /// наследует регистры родителя).
    pub fn copy_of(parent_tid: u64, parent: &FpuState) -> Option<Self> {
        assert_bsp();
        let child = Self::new()?;
        if OWNER.load(Ordering::Relaxed) == parent_tid {
            // Состояние родителя в регистрах — сохранить прямо в новый поток.
            // SAFETY: область нового потока выровнена и нужного размера.
            unsafe { save(child.area) };
        } else {
            // SAFETY: обе области размера AREA_SIZE.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    parent.area,
                    child.area,
                    AREA_SIZE.load(Ordering::Relaxed),
                )
            };
        }
        Some(child)
    }

    /// Перед входом потока `tid` в кольцо 3: его состояние — в регистры
    /// (сохранив состояние прежнего владельца).
    pub fn activate(&self, tid: u64) {
        // OWNER — о регистрах CPU 0; другие ядра идут через `restore_area`.
        debug_assert_eq!(super::trap::cpu_index(), 0, "FPU owner is CPU 0 only");
        if OWNER.load(Ordering::Relaxed) == tid {
            return;
        }
        let old = OWNER_AREA.load(Ordering::Relaxed);
        // SAFETY: область прежнего владельца жива, пока он владелец (см. Drop).
        unsafe {
            if old != 0 {
                save(old as *mut u8);
            }
            restore(self.area);
        }
        OWNER.store(tid, Ordering::Relaxed);
        OWNER_AREA.store(self.area as usize, Ordering::Relaxed);
    }
}

/// Сохраняет регистры FPU этого ядра в `area` (другое ядро после программы).
///
/// # Safety
/// `area` — область потока ([`FpuState::area`]), которой сейчас никто не пользуется.
pub unsafe fn save_area(area: *mut u8) {
    // SAFETY: см. контракт.
    unsafe { save(area) }
}

/// Загружает в регистры FPU этого ядра состояние из `area`.
///
/// # Safety
/// Как у [`save_area`].
pub unsafe fn restore_area(area: *const u8) {
    // SAFETY: см. контракт.
    unsafe { restore(area) }
}

/// Ядро CPU 0 берёт регистры xmm себе (шифр дисков, `storage.rs`): состояние
/// программы уходит в её область и вернётся с её следующим входом
/// ([`FpuState::activate`]). Дальше, до него, звать можно сколько угодно: владельца
/// уже нет.
pub fn claim() {
    assert_bsp();
    OWNER.store(0, Ordering::Relaxed);
    let old = OWNER_AREA.swap(0, Ordering::Relaxed);
    // SAFETY: область прежнего владельца жива, пока он владелец (см. Drop).
    // VZEROUPPER есть вместе с AVX: с грязными верхними половинами команды SSE
    // ждут их слияния.
    unsafe {
        if old != 0 {
            save(old as *mut u8);
        }
        if XSAVE.load(Ordering::Relaxed) & 0b100 != 0 {
            asm!("vzeroupper", options(nomem, nostack, preserves_flags));
        }
    }
}

impl FpuState {
    /// Область состояния (для выполнения потока на другом ядре, `smp`).
    pub fn area(&self) -> *mut u8 {
        self.area
    }

    /// Поток `tid` уходит на другое ядро: если его состояние в регистрах
    /// ядра 0, оно сохраняется в область, и ядро 0 больше им не владеет.
    pub fn release(&self, tid: u64) {
        debug_assert_eq!(super::trap::cpu_index(), 0, "FPU owner is CPU 0 only");
        if OWNER.load(Ordering::Relaxed) == tid {
            // SAFETY: область потока выровнена и нужного размера.
            unsafe { save(self.area) };
            OWNER.store(0, Ordering::Relaxed);
            OWNER_AREA.store(0, Ordering::Relaxed);
        }
    }
}

impl FpuState {
    /// Байты состояния потока `tid` (для кадра сигнала). `None` — нет кучи.
    pub fn snapshot(&self, tid: u64) -> Option<alloc::vec::Vec<u8>> {
        assert_bsp();
        if OWNER.load(Ordering::Relaxed) == tid {
            // SAFETY: область потока выровнена и нужного размера; регистры
            // после сохранения не меняются, поток остаётся владельцем.
            unsafe { save(self.area) };
        }
        // SAFETY: область размера AREA_SIZE.
        let area = unsafe { core::slice::from_raw_parts(self.area, area_size()) };
        let mut copy = alloc::vec::Vec::new();
        copy.try_reserve_exact(area.len()).ok()?;
        copy.extend_from_slice(area);
        Some(copy)
    }

    /// Заменяет состояние потока `tid` байтами из кадра сигнала (rt_sigreturn):
    /// их кладёт в область `read`. Поля, на которых XRSTOR/FXRSTOR дали бы #GP
    /// в ядре, исправляются и после его отказа.
    pub fn load(
        &mut self,
        tid: u64,
        read: impl FnOnce(&mut [u8]) -> Result<(), ()>,
    ) -> Result<(), ()> {
        assert_bsp();
        let size = area_size();
        // SAFETY: область размера AREA_SIZE.
        let area = unsafe { core::slice::from_raw_parts_mut(self.area, size) };
        let r = read(area);
        // MXCSR: только биты, разрешённые MXCSR_MASK (берём из чистого состояния).
        // SAFETY: CLEAN — область размера AREA_SIZE.
        let clean = unsafe {
            core::slice::from_raw_parts(CLEAN.load(Ordering::Relaxed) as *const u8, size)
        };
        let mut mxcsr_mask = u32::from_le_bytes(clean[28..32].try_into().unwrap());
        if mxcsr_mask == 0 {
            mxcsr_mask = 0xFFBF;
        }
        let mxcsr = u32::from_le_bytes(area[24..28].try_into().unwrap()) & mxcsr_mask;
        area[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        area[28..32].copy_from_slice(&clean[28..32]);
        let mask = XSAVE.load(Ordering::Relaxed);
        if mask != 0 && size >= 576 {
            // Заголовок XSAVE: XSTATE_BV — только включённые компоненты,
            // XCOMP_BV и резерв — нули (стандартный формат).
            let bv = u64::from_le_bytes(area[512..520].try_into().unwrap()) & mask;
            area[512..520].copy_from_slice(&bv.to_le_bytes());
            area[520..576].fill(0);
        }
        self.forget_registers(tid);
        r
    }

    /// Начальное состояние (для обработчика сигнала).
    pub fn reset(&mut self, tid: u64) {
        assert_bsp();
        // SAFETY: обе области размера AREA_SIZE.
        unsafe {
            core::ptr::copy_nonoverlapping(
                CLEAN.load(Ordering::Relaxed) as *const u8,
                self.area,
                area_size(),
            )
        };
        self.forget_registers(tid);
    }

    /// Регистры больше не отражают область потока: при входе в кольцо 3 она
    /// будет загружена заново.
    fn forget_registers(&self, tid: u64) {
        if OWNER.load(Ordering::Relaxed) == tid {
            OWNER.store(0, Ordering::Relaxed);
            OWNER_AREA.store(0, Ordering::Relaxed);
        }
    }
}

/// Размер области состояния FPU, байт.
pub fn area_size() -> usize {
    AREA_SIZE.load(Ordering::Relaxed)
}

/// Маска XCR0 (0 — только FXSAVE).
pub fn xsave_mask() -> u64 {
    XSAVE.load(Ordering::Relaxed)
}

impl Drop for FpuState {
    fn drop(&mut self) {
        assert_bsp();
        if OWNER_AREA.load(Ordering::Relaxed) == self.area as usize {
            OWNER.store(0, Ordering::Relaxed);
            OWNER_AREA.store(0, Ordering::Relaxed);
        }
        // SAFETY: выделено alloc_area с тем же layout.
        unsafe { dealloc(self.area, layout()) };
    }
}
