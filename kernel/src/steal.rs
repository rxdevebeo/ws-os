//! Время, отнятое гипервизором (steal time) по данным KVM.
//!
//! KVM (Hetzner, AWS Nitro, QEMU с KVM) с признаком `KVM_FEATURE_STEAL_TIME`
//! (CPUID 0x40000001, бит 5) сам ведёт для каждого виртуального процессора
//! счётчик наносекунд, когда тот был готов работать, но гипервизор отдал
//! физический процессор другим: ядро только сообщает адрес структуры
//! (`MSR_KVM_STEAL_TIME`). Тогда учёт бюджета CPU ([`crate::user::cpu`])
//! вычитает из захода в программу точное отнятое время, а не оценку по
//! длине захода (`USER_SPAN_MAX_US`). Без признака — прежняя оценка.

use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::registers::model_specific::Msr;

const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
const KVM_FEATURE_STEAL_TIME: u32 = 1 << 5;
/// Размер и выравнивание `struct kvm_steal_time`.
const AREA: u64 = 64;

/// Адрес кадра со структурами всех ядер (по [`AREA`] на ядро); 0 — нет.
static PAGE: AtomicU64 = AtomicU64::new(0);

fn supported() -> bool {
    let leaf1 = core::arch::x86_64::__cpuid(1);
    if leaf1.ecx & (1 << 31) == 0 {
        return false;
    }
    let vendor = core::arch::x86_64::__cpuid(0x4000_0000);
    let kvm = vendor.ebx == u32::from_le_bytes(*b"KVMK")
        && vendor.ecx == u32::from_le_bytes(*b"VMKV")
        && vendor.edx == u32::from_le_bytes(*b"M\0\0\0");
    // Старые KVM отдают в EAX 0 вместо наибольшего листа; лист признаков
    // 0x40000001 у KVM есть всегда (как `kvm_cpuid_base` в Linux).
    kvm && core::arch::x86_64::__cpuid(0x4000_0001).eax & KVM_FEATURE_STEAL_TIME != 0
}

/// Признаки KVM (CPUID 0x40000001 EAX) для лога: без steal time видно,
/// что гипервизор вообще предлагает.
fn kvm_features() -> u32 {
    core::arch::x86_64::__cpuid(0x4000_0001).eax
}

/// CPU 0: выделяет кадр под структуры всех ядер и включает учёт на себе.
pub fn init() {
    if !supported() {
        let leaf = core::arch::x86_64::__cpuid(0x4000_0000);
        log!(
            "cpu",
            "no KVM steal time (leaf 0x40000000 eax {:#x}, KVM features {:#x}): hypervisor pauses are estimated from long user spans",
            leaf.eax,
            kvm_features()
        );
        return;
    }
    let Some(frame) = crate::memory::alloc_frame() else {
        log!("cpu", "WARNING: no memory for KVM steal time");
        return;
    };
    // SAFETY: кадр только что выделен, доступен через отображение памяти.
    unsafe { (crate::memory::phys_to_virt(frame) as *mut u8).write_bytes(0, 4096) };
    PAGE.store(frame, Ordering::Release);
    init_cpu();
    log!("cpu", "KVM steal time enabled");
}

/// Кадр, куда пишет гипервизор, пока машина не перезагружена (`chain.rs`).
pub fn frame() -> Option<u64> {
    Some(PAGE.load(Ordering::Acquire)).filter(|&f| f != 0)
}

/// Включает учёт на текущем ядре (после настройки его базы GS).
pub fn init_cpu() {
    let frame = PAGE.load(Ordering::Acquire);
    if frame == 0 {
        return;
    }
    let cpu = crate::user::trap::cpu_index();
    if cpu as usize >= crate::smp::MAX_CPUS {
        return;
    }
    // SAFETY: признак в CPUID есть (иначе PAGE = 0); адрес выровнен по 64
    // и принадлежит ядру до перезагрузки; бит 0 — включить.
    unsafe { Msr::new(MSR_KVM_STEAL_TIME).write((frame + cpu * AREA) | 1) };
}

/// Отнятое у текущего ядра время с его старта, мкс; `None` — учёта нет.
pub fn now_us() -> Option<u64> {
    let frame = PAGE.load(Ordering::Acquire);
    if frame == 0 {
        return None;
    }
    let cpu = crate::user::trap::cpu_index();
    if cpu as usize >= crate::smp::MAX_CPUS {
        return None;
    }
    let base = crate::memory::phys_to_virt(frame + cpu * AREA);
    // Как seqlock: гипервизор держит `version` нечётной, пока пишет.
    for _ in 0..100 {
        // SAFETY: структура этого ядра в кадре PAGE; поля выровнены.
        let (before, steal, after) = unsafe {
            let version = (base + 8) as *const u32;
            let before = version.read_volatile();
            core::sync::atomic::fence(Ordering::Acquire);
            let steal = (base as *const u64).read_volatile();
            core::sync::atomic::fence(Ordering::Acquire);
            (before, steal, version.read_volatile())
        };
        if before & 1 == 0 && before == after {
            return Some(steal / 1000);
        }
        core::hint::spin_loop();
    }
    None
}
