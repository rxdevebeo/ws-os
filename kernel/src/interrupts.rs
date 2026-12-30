//! IDT: исключения CPU и аппаратные прерывания (таймер APIC, MSI диска).

use crate::{apic, gdt, metrics, qemu};
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};

/// Своя страница: с KPTI таблица видна и программе (`user/speculation.rs`).
#[repr(align(4096))]
struct Idt(InterruptDescriptorTable);

static mut IDT: Idt = Idt(InterruptDescriptorTable::new());

/// Адрес и размер страниц IDT.
pub fn idt() -> (u64, u64) {
    ((&raw const IDT) as u64, size_of::<Idt>() as u64)
}

/// Одно описание векторов для IDT, входных заглушек и разбора ловушек.
macro_rules! apic_vectors {
    ($m:ident) => {
        $m! {
            timer => TIMER_VECTOR,
            disk => DISK_VECTOR,
            kick => KICK_VECTOR,
            nvme => NVME_VECTOR,
            gve => GVE_VECTOR,
            net => NET_VECTOR,
            spurious => SPURIOUS_VECTOR,
        }
    };
}

pub fn init() {
    // SAFETY: вызывается один раз при старте; после `tripwire::arm` таблица
    // закрыта от записи.
    unsafe {
        let idt = &mut *(&raw mut IDT.0);
        // Векторы, которые могут прийти из программы пользователя, идут через
        // заглушки user::trap: из кольца 3 — возврат в задачу процесса, из
        // кольца 0 — обычный обработчик ниже.
        let stub = |f: extern "C" fn()| x86_64::VirtAddr::new(f as *const () as u64);
        idt.divide_error.set_handler_addr(stub(stubs::divide_error));
        // #DB: флаг TF, выставленный программой (popfq), даёт #DB после
        // следующей её инструкции.
        idt.debug
            .set_handler_addr(stub(stubs::debug))
            .set_stack_index(gdt::DEBUG_IST_INDEX);
        idt.non_maskable_interrupt
            .set_handler_addr(stub(stubs::nmi))
            .set_stack_index(gdt::NMI_IST_INDEX);
        idt.breakpoint
            .set_handler_addr(stub(stubs::breakpoint))
            .set_privilege_level(x86_64::PrivilegeLevel::Ring3);
        idt.invalid_opcode
            .set_handler_addr(stub(stubs::invalid_opcode));
        idt.device_not_available
            .set_handler_addr(stub(stubs::device_not_available));
        idt.x87_floating_point
            .set_handler_addr(stub(stubs::x87_floating_point));
        idt.simd_floating_point
            .set_handler_addr(stub(stubs::simd_floating_point));
        idt.general_protection_fault
            .set_handler_addr(stub(stubs::general_protection));
        // #NP и #SS: селектор сегмента или неканонический rsp программы
        // (например, `push` после `mov rsp, 1<<63`).
        idt.segment_not_present
            .set_handler_addr(stub(stubs::segment_not_present));
        idt.stack_segment_fault
            .set_handler_addr(stub(stubs::stack_segment));
        idt.alignment_check
            .set_handler_addr(stub(stubs::alignment_check));
        idt.machine_check
            .set_handler_addr(stub(stubs::machine_check))
            .set_stack_index(gdt::MACHINE_CHECK_IST_INDEX);
        idt.page_fault.set_handler_addr(stub(stubs::page_fault));
        idt.double_fault
            .set_handler_addr(stub(stubs::double_fault))
            .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
        macro_rules! install {
            ($($name:ident => $vector:ident,)*) => {
                $(idt[apic::$vector].set_handler_addr(stub(stubs::$name));)*
            };
        }
        apic_vectors!(install);
    }
    load();
    // Без CR4.MCE отказ железа — тройная ошибка: сброс без причины в логе.
    // Остальные ядра берут CR4 у этого. MCE — бит 7 EDX листа 1.
    if core::arch::x86_64::__cpuid(1).edx & 1 << 7 != 0 {
        use x86_64::registers::control::{Cr4, Cr4Flags};
        // SAFETY: бит объявлен в CPUID, обработчик #MC в таблице.
        unsafe { Cr4::update(|f| f.insert(Cr4Flags::MACHINE_CHECK_EXCEPTION)) };
    }
}

/// Загружает общую IDT на текущем ядре (CPU 0 — в `init`, остальные — при старте).
pub fn load() {
    // SAFETY: таблица заполнена в `init` и больше не изменяется.
    unsafe { (*(&raw const IDT.0)).load() };
}

mod stubs {
    use crate::apic;
    use crate::user::trap::{fatal_stub, ist_stub, trap_stub};
    trap_stub!(divide_error, 0, error_code: false, kernel: super::divide_error);
    ist_stub!(debug, 1, kernel: super::debug, window: super::debug_in_window);
    ist_stub!(nmi, 2, kernel: super::nmi, window: super::nmi_in_window);
    // Смещение заметки: кадр (40 байт) и код ошибки.
    fatal_stub!(machine_check, note: 40, kernel: super::machine_check);
    fatal_stub!(double_fault, note: 48, kernel: super::double_fault);
    trap_stub!(breakpoint, 3, error_code: false, kernel: super::breakpoint);
    trap_stub!(invalid_opcode, 6, error_code: false, kernel: super::invalid_opcode);
    trap_stub!(device_not_available, 7, error_code: false, kernel: super::unexpected_no_code);
    trap_stub!(x87_floating_point, 16, error_code: false, kernel: super::unexpected_no_code);
    trap_stub!(simd_floating_point, 19, error_code: false, kernel: super::unexpected_no_code);
    trap_stub!(segment_not_present, 11, error_code: true, kernel: super::segment_fault);
    trap_stub!(stack_segment, 12, error_code: true, kernel: super::segment_fault);
    trap_stub!(general_protection, 13, error_code: true, kernel: super::general_protection);
    trap_stub!(alignment_check, 17, error_code: true, kernel: super::segment_fault);
    trap_stub!(page_fault, 14, error_code: true, kernel: super::page_fault);
    macro_rules! routes {
        ($($name:ident => $vector:ident,)*) => {
            $(trap_stub!($name, apic::$vector, error_code: false, kernel: super::$name);)*
        };
    }
    apic_vectors!(routes);
}

/// Исключение без обработчика в коде ядра (FPU/SIMD: ядро их не использует).
extern "x86-interrupt" fn unexpected_no_code(frame: InterruptStackFrame) {
    log_raw!(
        "cpu",
        "EXCEPTION: unexpected FPU/SIMD exception in kernel\n{frame:#?}"
    );
    fatal(false)
}

/// Фатальное исключение: причина уже выведена в COM1, дальше перезагрузка.
pub(crate) fn fatal(expected: bool) -> ! {
    crate::die(if expected {
        qemu::ExitCode::Success
    } else {
        qemu::ExitCode::Failure
    })
}

extern "x86-interrupt" fn breakpoint(frame: InterruptStackFrame) {
    // В ядре — только проверка IDT при загрузке: не ошибка.
    crate::serial::log_raw(
        wsos_logrec::Level::Info,
        "cpu",
        format_args!(
            "breakpoint at rip={:#x}",
            frame.instruction_pointer.as_u64()
        ),
    );
}

extern "x86-interrupt" fn debug(frame: InterruptStackFrame) {
    debug_in_window(&frame);
}

extern "C" fn debug_in_window(frame: &InterruptStackFrame) {
    // В окне входа `syscall` база GS — ещё программы (проход 3, C1).
    let _gs = crate::user::trap::KernelGs::enter();
    // Программа вызвать его не может: TF снимает SFMASK, а DR7 — ядра. Если на
    // каком-то процессоре сможет, вывод в UART с выключенными прерываниями не
    // должен идти на каждый вызов (аудит 2026-12-28, K-1).
    static SEEN: AtomicU64 = AtomicU64::new(0);
    let n = SEEN.fetch_add(1, Ordering::Relaxed);
    if n < 4 || n.is_power_of_two() {
        log_raw!(
            "cpu",
            "debug exception in kernel at rip={:#x}",
            frame.instruction_pointer.as_u64()
        );
    }
}

/// Возврат учёта [`irq_enter`] на всех выходах обработчика NMI.
#[cfg(debug_assertions)]
struct IrqGuard(u16);

#[cfg(debug_assertions)]
impl Drop for IrqGuard {
    fn drop(&mut self) {
        irq_leave(self.0);
    }
}

/// NMI в ядре: просьба упавшего ядра записать отчёт, диагностика зависшего
/// ядра, выборка профиля; иначе — только сообщение (в ВМ — по команде
/// гипервизора).
extern "x86-interrupt" fn nmi(frame: InterruptStackFrame) {
    let rbp: u64;
    // SAFETY: кадр этого обработчика (ядро собирается с указателями
    // кадров): по [rbp] — rbp прерванного кода.
    unsafe { core::arch::asm!("mov {}, [rbp]", out(reg) rbp, options(nostack, readonly)) };
    on_nmi(&frame, rbp);
}

/// NMI между сменой таблицы страниц и кольца: rbp — уже программы.
extern "C" fn nmi_in_window(frame: &InterruptStackFrame) {
    on_nmi(frame, 0);
}

fn on_nmi(frame: &InterruptStackFrame, rbp: u64) {
    debug_assert!(
        !x86_64::registers::rflags::read()
            .contains(x86_64::registers::rflags::RFlags::ALIGNMENT_CHECK),
        "NMI runs without SMAP"
    );
    // На первой инструкции входа `syscall` и между `swapgs` и `iretq` выхода
    // в программу база GS — её: отчёт о сбое (`cpu_now`) и лог читали бы
    // `gs:` по нулю (аудит 2026-12-17, проход 3, M1).
    let _gs = crate::user::trap::KernelGs::enter();
    #[cfg(debug_assertions)]
    let _irq = IrqGuard(irq_enter(2));
    crate::smp::halt_if_asked();
    // Другие ядра не пишут в лог (блокировка): NMI им шлёт CPU 0 при
    // зависании, состояние он и выведет.
    // Другое ядро упало: отчёт о сбое пишет CPU 0 (`crash::save`).
    if crate::crash::nmi_on_bsp() {
        return;
    }
    if crate::smp::nmi_seen(
        frame.instruction_pointer.as_u64(),
        frame.cpu_flags.bits(),
        rbp,
    ) {
        return;
    }
    if crate::profile::active() {
        let rip = frame.instruction_pointer.as_u64();
        crate::profile::sample_kernel(rip, rbp, 0, [crate::stack::bounds(), (0, 0)]);
        return;
    }
    // Без причины: гипервизор или плата. Повторяться может часто — в лог
    // первые четыре и дальше каждая степень двойки.
    crate::metrics::NMI_UNKNOWN.inc();
    let n = crate::metrics::NMI_UNKNOWN.get();
    if n <= 4 || n.is_power_of_two() {
        log_raw!(
            "cpu",
            "NMI at rip={:#x}, no known reason, {n} since boot",
            frame.instruction_pointer.as_u64()
        );
    }
}

/// #NP, #SS, #AC в коде ядра.
extern "x86-interrupt" fn segment_fault(frame: InterruptStackFrame, code: u64) {
    log_raw!(
        "cpu",
        "EXCEPTION segment/stack/alignment fault in kernel at rip={:#x}, error={code:#x}",
        frame.instruction_pointer.as_u64()
    );
    fatal(false)
}

extern "x86-interrupt" fn machine_check(frame: InterruptStackFrame) -> ! {
    crate::user::trap::kernel_gs_for_fatal();
    log_raw!(
        "cpu",
        "EXCEPTION machine check at rip={:#x}",
        frame.instruction_pointer.as_u64()
    );
    fatal(false)
}

extern "x86-interrupt" fn divide_error(frame: InterruptStackFrame) {
    log_raw!(
        "cpu",
        "EXCEPTION divide error at rip={:#x}",
        frame.instruction_pointer.as_u64()
    );
    fatal(false)
}

extern "x86-interrupt" fn invalid_opcode(frame: InterruptStackFrame) {
    log_raw!(
        "cpu",
        "EXCEPTION invalid opcode at rip={:#x}",
        frame.instruction_pointer.as_u64()
    );
    fatal(false)
}

extern "x86-interrupt" fn general_protection(frame: InterruptStackFrame, code: u64) {
    crate::user::trap::kernel_gs_for_fatal();
    log_raw!(
        "cpu",
        "EXCEPTION general protection at rip={:#x}, error={code:#x}",
        frame.instruction_pointer.as_u64()
    );
    fatal(false)
}

extern "x86-interrupt" fn page_fault(frame: InterruptStackFrame, code: PageFaultErrorCode) {
    let cr2 = Cr2::read_raw();
    crate::user::trap::kernel_gs_for_fatal();
    log_raw!(
        "cpu",
        "EXCEPTION page fault at rip={:#x}, cr2={cr2:#x}, error={code:?}",
        frame.instruction_pointer.as_u64()
    );
    fatal(cfg!(any(
        feature = "fault-test",
        feature = "wp-test",
        feature = "guard-test",
        feature = "log-fault-test"
    )))
}

extern "x86-interrupt" fn double_fault(frame: InterruptStackFrame, code: u64) -> ! {
    crate::user::trap::kernel_gs_for_fatal();
    log_raw!(
        "cpu",
        "EXCEPTION double fault at rip={:#x}, error={code:#x}",
        frame.instruction_pointer.as_u64()
    );
    fatal(false)
}

/// Отладочная сборка: какой обработчик прерывания идёт на этом ядре поверх
/// кода ядра (вектор + 1; 0 — никакой). Куча ядра (`ClassList`,
/// `SharedHeap`) крутится, не запрещая прерываний: выделение памяти в
/// обработчике, прервавшем владельца лока кучи на том же ядре, зависло бы
/// навсегда. Обработчики устроены без кучи (флаги и счётчики), а
/// [`heap_in_irq`] это проверяет.
#[cfg(debug_assertions)]
static IRQ_VECTOR: [core::sync::atomic::AtomicU16; crate::smp::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU16::new(0) }; crate::smp::MAX_CPUS];
/// База GS ядра уже настроена на CPU 0 (`cpu_index` можно читать).
#[cfg(debug_assertions)]
static IRQ_TRACKING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Обработчик `vector` поверх кода ядра на этом ядре; возвращает прежнее
/// значение для [`irq_leave`].
#[cfg(debug_assertions)]
fn irq_enter(vector: u8) -> u16 {
    use core::sync::atomic::Ordering;
    if !IRQ_TRACKING.load(Ordering::Relaxed) {
        return 0;
    }
    let cpu = crate::user::trap::cpu_index() as usize % crate::smp::MAX_CPUS;
    IRQ_VECTOR[cpu].swap(u16::from(vector) + 1, Ordering::Relaxed)
}

#[cfg(debug_assertions)]
fn irq_leave(prev: u16) {
    use core::sync::atomic::Ordering;
    if !IRQ_TRACKING.load(Ordering::Relaxed) {
        return;
    }
    let cpu = crate::user::trap::cpu_index() as usize % crate::smp::MAX_CPUS;
    IRQ_VECTOR[cpu].store(prev, Ordering::Relaxed);
}

/// Включает учёт после настройки базы GS на CPU 0 (`gdt::init`).
pub fn start_irq_tracking() {
    #[cfg(debug_assertions)]
    IRQ_TRACKING.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Отладочная сборка: куча ядра вызвана из обработчика прерывания поверх
/// кода ядра — счётчик `heap_in_irq` и одна строка в лог с вектором.
#[cfg(debug_assertions)]
pub fn heap_in_irq(what: &str) {
    use core::sync::atomic::{AtomicBool, Ordering};
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if !IRQ_TRACKING.load(Ordering::Relaxed) {
        return;
    }
    let cpu = crate::user::trap::cpu_index() as usize % crate::smp::MAX_CPUS;
    let vector = IRQ_VECTOR[cpu].load(Ordering::Relaxed);
    if vector == 0 {
        return;
    }
    metrics::HEAP_IN_IRQ.inc();
    // Строка — один раз: лог сам может выделять память.
    if !REPORTED.swap(true, Ordering::Relaxed) {
        log_raw!(
            "mem",
            "WARNING: kernel heap {what} inside interrupt vector {:#x} on CPU {cpu}: a deadlock if the interrupted code holds the heap lock",
            vector - 1
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IrqContext {
    Kernel,
    BspUser,
    ApUser,
}

macro_rules! kernel_handlers {
    ($($name:ident => $vector:ident,)*) => {
        $(extern "x86-interrupt" fn $name(_frame: InterruptStackFrame) {
            #[cfg(debug_assertions)]
            let prev = irq_enter(apic::$vector);
            handle_apic_irq(apic::$vector, IrqContext::Kernel);
            #[cfg(debug_assertions)]
            irq_leave(prev);
        })*
    };
}
apic_vectors!(kernel_handlers);

/// Подтверждает известное аппаратное прерывание и выполняет его обработчик.
/// У программных исключений и NMI самостоятельные пути.
#[inline]
pub fn handle_apic_irq(vector: u8, context: IrqContext) -> bool {
    macro_rules! dispatch {
        ($($name:ident => $vector:ident,)*) => {
            match vector {
                $(apic::$vector => irq::$name(context),)*
                _ => return false,
            }
        };
    }
    apic_vectors!(dispatch);
    #[cfg(feature = "nvme-irq-test")]
    let test_nvme = vector == apic::NVME_VECTOR && context != IrqContext::Kernel;
    #[cfg(feature = "nvme-irq-test")]
    let test_mask = 1 << (apic::NVME_VECTOR - 0x20);
    #[cfg(feature = "nvme-irq-test")]
    if test_nvme {
        assert_ne!(
            apic::pending_state().0 & test_mask,
            0,
            "NVMe IRQ was not in service"
        );
    }
    if vector != apic::SPURIOUS_VECTOR {
        apic::eoi();
    }
    if vector == apic::NVME_VECTOR && context == IrqContext::BspUser {
        crate::metrics::NVME_BSP_USER_IRQS.inc();
    }
    #[cfg(feature = "nvme-irq-test")]
    if test_nvme {
        assert_eq!(
            apic::pending_state().0 & test_mask,
            0,
            "NVMe IRQ remained in service"
        );
        let cpu = if context == IrqContext::BspUser {
            "BSP"
        } else {
            "AP"
        };
        log!("test", "NVMe IRQ from {cpu} user mode acknowledged");
    }
    true
}

#[cfg(feature = "nvme-irq-test")]
pub fn test_queue_nvme_on_user_entry(context: IrqContext) {
    use core::sync::atomic::{AtomicBool, Ordering};
    static SENT: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
    if cfg!(feature = "nvme-hardware-irq-test") && context != IrqContext::BspUser {
        return;
    }
    if !SENT[usize::from(context == IrqContext::ApUser)].swap(true, Ordering::Relaxed) {
        // Перед IRET оставляем IRQ ожидающим. Его первый обработчик
        // получит кадр кольца 3, даже если программа ещё не успела исполниться.
        x86_64::instructions::interrupts::disable();
        #[cfg(feature = "nvme-hardware-irq-test")]
        crate::nvme::queue_user_irq();
        #[cfg(not(feature = "nvme-hardware-irq-test"))]
        apic::send_ipi(apic::id(), apic::NVME_VECTOR);
    }
}

mod irq {
    use super::{IrqContext, metrics};

    pub(super) fn timer(context: IrqContext) {
        // Тики ядра 0 нужны исполнителю для диагностики задержек.
        if context == IrqContext::BspUser
            || (context == IrqContext::Kernel && crate::user::trap::cpu_index() == 0)
        {
            metrics::TIMER_TICKS.inc();
        }
        // И из программы: пока ядра заняты вычислениями, в коде ядра таймер
        // может не прийти ни разу (аудит 21 декабря 2026, Я-3).
        crate::watchdog::check();
        crate::tripwire::tick(crate::user::trap::cpu_index() as usize);
    }

    pub(super) fn kick(context: IrqContext) {
        #[cfg(feature = "heap-irq-test")]
        drop(core::hint::black_box(alloc::boxed::Box::new(0u64)));
        if context == IrqContext::Kernel {
            crate::smp::kicked();
        }
    }

    pub(super) fn disk(context: IrqContext) {
        if context != IrqContext::ApUser {
            metrics::DISK_IRQS.inc();
        }
    }

    pub(super) fn nvme(context: IrqContext) {
        if context == IrqContext::BspUser
            || (context == IrqContext::Kernel && crate::user::trap::cpu_index() == 0)
        {
            crate::nvme::interrupt();
        }
    }

    pub(super) fn gve(_context: IrqContext) {
        #[cfg(feature = "gve-ap")]
        if _context == IrqContext::ApUser
            || (_context == IrqContext::Kernel && crate::user::trap::cpu_index() != 0)
        {
            crate::gve::interrupt_on_ap();
            return;
        }
        #[cfg(feature = "drv-gve")]
        if _context == IrqContext::BspUser
            || (_context == IrqContext::Kernel && crate::user::trap::cpu_index() == 0)
        {
            crate::gve::interrupt();
        }
    }

    /// Только будит CPU 0: кадры заберёт опрос.
    pub(super) fn net(_context: IrqContext) {
        metrics::NET_IRQS.inc();
    }

    pub(super) fn spurious(_context: IrqContext) {}
}
