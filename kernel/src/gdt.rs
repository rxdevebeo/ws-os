//! GDT с сегментами ядра и пользователя и TSS. TSS нужен ради отдельного стека (IST)
//! для double fault: иначе переполнение стека ядра превращается в triple fault.
//!
//! У каждого ядра процессора — свои GDT и TSS ([`CpuTables`]): в TSS его
//! стеки (вход из кольца 3, double fault, NMI), а дескриптор TSS в GDT
//! помечается занятым при загрузке. Раскладка сегментов у всех одна.

use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable};
use x86_64::structures::tss::TaskStateSegment;

pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;
/// NMI приходит в любой момент, в том числе когда `rsp` указывает не на стек
/// ядра (вход `syscall`), поэтому идёт на свой стек.
pub const NMI_IST_INDEX: u16 = 1;
/// #DB: отложенное исключение отладки (`mov ss`/`pop ss`) может прийти на
/// первой инструкции входа `syscall`, когда `rsp` — ещё программы. Без
/// своего стека процессор положил бы кадр по адресу, который выбрала она
/// (класс CVE-2018-8897; аудит 2026-12-17, проход 3, C1).
pub const DEBUG_IST_INDEX: u16 = 2;
/// Machine check — как NMI, но на своём стеке: #MC не запрещает NMI, а NMI —
/// #MC, и на общем стеке второй затёр бы кадр первого.
pub const MACHINE_CHECK_IST_INDEX: u16 = 3;
const IST_STACK_SIZE: usize = 32 * 1024;

// Поле не читается: структура только резервирует память под стек.
#[allow(dead_code)]
#[repr(align(16))]
struct Stack([u8; IST_STACK_SIZE]);

// Стеки до [`guard_bsp_stacks`]: в `.bss` подряд, без защитных страниц.
// После неё CPU 0 работает на стеках окна с защитными страницами, эти
// остаются только на время загрузки.
static mut DOUBLE_FAULT_STACK: Stack = Stack([0; IST_STACK_SIZE]);
static mut NMI_STACK: Stack = Stack([0; IST_STACK_SIZE]);
static mut DEBUG_STACK: Stack = Stack([0; IST_STACK_SIZE]);
static mut MACHINE_CHECK_STACK: Stack = Stack([0; IST_STACK_SIZE]);

/// Место над кадром IST: таблицы страниц, с которой идёт программа, и ядра
/// (`user::trap::ist_stub`); нули — KPTI выключен.
const IST_NOTE: u64 = 16;

/// Записывает таблицы страниц `shadow` и `kernel` над кадром стека IST с
/// верхом `top` (как дал `map_stack`).
///
/// # Safety
/// `top` — верх отображённого стека IST.
pub unsafe fn set_ist_note(top: u64, shadow: u64, kernel: u64) {
    // SAFETY: место выше первого кадра занято только заметкой.
    unsafe { ((top - IST_NOTE) as *mut [u64; 2]).write([shadow, kernel]) };
}

/// GDT и TSS одного ядра. Своя страница: с KPTI она видна и программе.
#[repr(align(4096))]
pub struct CpuTables {
    gdt: GlobalDescriptorTable,
    tss: TaskStateSegment,
}

impl CpuTables {
    pub const fn new() -> Self {
        Self {
            gdt: GlobalDescriptorTable::new(),
            tss: TaskStateSegment::new(),
        }
    }
}

static mut BSP_TABLES: CpuTables = CpuTables::new();

/// Верх стеков ядра в TSS: вход из кольца 3, double fault, NMI, #DB, #MC.
pub struct Stacks {
    pub trap: u64,
    pub double_fault: u64,
    pub nmi: u64,
    pub debug: u64,
    pub machine_check: u64,
}

/// Заполняет и загружает GDT и TSS на текущем ядре.
///
/// # Safety
/// Один раз на ядро, до прерываний; `t` больше никем не используется, стеки
/// живут всё время работы.
pub unsafe fn load(t: &'static mut CpuTables, stacks: Stacks) {
    t.tss.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] =
        VirtAddr::new(stacks.double_fault - IST_NOTE);
    t.tss.interrupt_stack_table[NMI_IST_INDEX as usize] = VirtAddr::new(stacks.nmi - IST_NOTE);
    t.tss.interrupt_stack_table[DEBUG_IST_INDEX as usize] = VirtAddr::new(stacks.debug - IST_NOTE);
    t.tss.interrupt_stack_table[MACHINE_CHECK_IST_INDEX as usize] =
        VirtAddr::new(stacks.machine_check - IST_NOTE);
    // Стек ядра для прерываний из кольца 3 (программы пользователя).
    t.tss.privilege_stack_table[0] = VirtAddr::new(stacks.trap);

    // Порядок важен для SYSCALL/SYSRET (STAR в user::init): код ядра 0x08,
    // данные ядра 0x10, данные пользователя 0x18, код пользователя 0x20.
    let code = t.gdt.append(Descriptor::kernel_code_segment());
    let data = t.gdt.append(Descriptor::kernel_data_segment());
    let user_data = t.gdt.append(Descriptor::user_data_segment());
    let user_code = t.gdt.append(Descriptor::user_code_segment());
    assert_eq!(user_data.0 as u64, crate::user::trap::USER_SS);
    assert_eq!(user_code.0 as u64, crate::user::trap::USER_CS);
    // SAFETY: TSS живёт всё время работы (контракт функции). Указатель, а не
    // `&'static`: стеки в TSS позже меняет [`guard_bsp_stacks`].
    let tss = unsafe { Descriptor::tss_segment_unchecked(&raw const t.tss) };
    let tss = t.gdt.append(tss);
    // SAFETY: таблица 'static и после загрузки не меняется; сегменты из неё.
    unsafe {
        (*(&raw const t.gdt)).load();
        CS::set_reg(code);
        SS::set_reg(data);
        DS::set_reg(data);
        ES::set_reg(data);
        load_tss(tss);
    }
    close_old_entries();
}

/// Входы и таблицы, которыми ядро не пользуется, — в нули: прошивка и
/// загрузчик могли их оставить. `sysenter` из программы в длинном режиме Intel
/// вёл бы по этим регистрам в кольцо 0; локальная таблица дескрипторов дала бы
/// программе чужие сегменты.
fn close_old_entries() {
    const SYSENTER: core::ops::Range<u32> = 0x174..0x177;
    // SAFETY: пустая LDT; регистры есть у процессора с SEP (CPUID.1 EDX[11]).
    unsafe {
        core::arch::asm!("lldt {0:x}", in(reg) 0u16, options(nostack, preserves_flags));
        if core::arch::x86_64::__cpuid(1).edx & 1 << 11 != 0 {
            for msr in SYSENTER {
                x86_64::registers::model_specific::Msr::new(msr).write(0);
            }
        }
    }
}

pub fn init() {
    // SAFETY: вызывается один раз при старте на CPU 0, до подключения прерываний.
    unsafe {
        let stacks = Stacks {
            trap: crate::user::trap::trap_stack_top(),
            double_fault: (&raw const DOUBLE_FAULT_STACK) as u64 + IST_STACK_SIZE as u64,
            nmi: (&raw const NMI_STACK) as u64 + IST_STACK_SIZE as u64,
            debug: (&raw const DEBUG_STACK) as u64 + IST_STACK_SIZE as u64,
            machine_check: (&raw const MACHINE_CHECK_STACK) as u64 + IST_STACK_SIZE as u64,
        };
        load(&mut *(&raw mut BSP_TABLES), stacks);
    }
    crate::user::trap::init_bsp_percpu();
    crate::interrupts::start_irq_tracking();
}

/// Страниц в стеке IST на CPU 0 (как у статических до этой функции).
const BSP_IST_PAGES: u64 = (IST_STACK_SIZE / 4096) as u64;
/// Страниц в стеке входа из кольца 3 на CPU 0 (как `user::trap::TRAP_STACK`).
const BSP_TRAP_PAGES: u64 = 4;

/// Переводит TSS CPU 0 на стеки с защитными страницами (`memory::map_stack`):
/// double fault, NMI, #DB, #MC и вход из кольца 3. Вызывается после
/// `memory::prefill_kernel_half` (окно стеков уже выбрано), до программ и
/// других ядер. Без памяти — остаются статические, с предупреждением.
pub fn guard_bsp_stacks() {
    let pages = [
        BSP_IST_PAGES,
        BSP_IST_PAGES,
        BSP_IST_PAGES,
        BSP_IST_PAGES,
        BSP_TRAP_PAGES,
    ];
    let stacks = pages.map(crate::memory::map_stack);
    let [
        Some(double_fault),
        Some(nmi),
        Some(debug),
        Some(machine_check),
        Some(trap),
    ] = stacks
    else {
        for (top, pages) in stacks.iter().zip(pages) {
            if let Some(top) = top {
                crate::memory::unmap_stack(*top, pages);
            }
        }
        log!(
            "cpu",
            "WARNING: no memory for guarded stacks: CPU 0 keeps unguarded ones"
        );
        return;
    };
    x86_64::instructions::interrupts::without_interrupts(|| {
        // SAFETY: TSS CPU 0 'static; процессор читает поле при каждом входе в
        // стек, и NMI между записями возьмёт старый или новый стек — оба
        // целы. Программ ещё нет, поэтому на стеке входа из кольца 3 никого.
        // TSS упакована (поля по 4 байта): запись без выравнивания.
        unsafe {
            let tss = &raw mut BSP_TABLES.tss;
            let ist = (&raw mut (*tss).interrupt_stack_table).cast::<VirtAddr>();
            ist.add(DOUBLE_FAULT_IST_INDEX as usize)
                .write_unaligned(VirtAddr::new(double_fault - IST_NOTE));
            ist.add(NMI_IST_INDEX as usize)
                .write_unaligned(VirtAddr::new(nmi - IST_NOTE));
            ist.add(DEBUG_IST_INDEX as usize)
                .write_unaligned(VirtAddr::new(debug - IST_NOTE));
            ist.add(MACHINE_CHECK_IST_INDEX as usize)
                .write_unaligned(VirtAddr::new(machine_check - IST_NOTE));
            (&raw mut (*tss).privilege_stack_table)
                .cast::<VirtAddr>()
                .write_unaligned(VirtAddr::new(trap));
        }
    });
    log!("cpu", "CPU 0 interrupt stacks moved under guard pages");
}

pub fn bsp_tables() -> *const CpuTables {
    &raw const BSP_TABLES
}

/// Верх и страницы стеков CPU 0, которые сейчас в TSS: вход из кольца 3,
/// double fault, NMI, #DB, #MC.
pub fn bsp_stacks() -> [(u64, u64); 5] {
    // SAFETY: как в `bsp_trap_stack_top`.
    let ist = |i: u16| unsafe {
        (&raw const BSP_TABLES.tss.interrupt_stack_table)
            .cast::<VirtAddr>()
            .add(i as usize)
            .read_unaligned()
            .as_u64()
            + IST_NOTE
    };
    [
        (bsp_trap_stack_top(), BSP_TRAP_PAGES),
        (ist(DOUBLE_FAULT_IST_INDEX), BSP_IST_PAGES),
        (ist(NMI_IST_INDEX), BSP_IST_PAGES),
        (ist(DEBUG_IST_INDEX), BSP_IST_PAGES),
        (ist(MACHINE_CHECK_IST_INDEX), BSP_IST_PAGES),
    ]
}

/// Верх стека входа из кольца 3 у CPU 0 — то, что сейчас в TSS.
pub fn bsp_trap_stack_top() -> u64 {
    // SAFETY: чтение поля 'static TSS; меняет его только `guard_bsp_stacks`
    // на CPU 0 при загрузке. TSS упакована: чтение без выравнивания.
    unsafe {
        (&raw const BSP_TABLES.tss.privilege_stack_table)
            .cast::<VirtAddr>()
            .read_unaligned()
            .as_u64()
    }
}
