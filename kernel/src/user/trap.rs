//! Переходы между ядром и программой пользователя (кольцо 3).
//!
//! Модель — сопрограмма: задача ядра вызывает [`enter`], процессор уходит в
//! кольцо 3 и возвращается из `enter`, когда программа делает системный вызов,
//! приходит прерывание (тик таймера — вытеснение) или исключение. Регистры
//! программы при этом сохранены в [`UserContext`]. Поэтому системный вызов
//! обрабатывается обычным асинхронным кодом ядра и может ждать (`await`), а
//! после тика таймера задача просто уступает исполнителю.
//!
//! Пути входа в ядро:
//! - `syscall`: процессор переходит на `LSTAR`, стек не меняет, прерывания
//!   выключены (`SFMASK`). Регистры сохраняются прямо в контекст.
//! - прерывание или исключение в кольце 3: процессор переключается на стек
//!   из `TSS.rsp0` ([`TRAP_STACK`]) и кладёт кадр прерывания; заглушка
//!   сохраняет регистры в контекст и возвращает управление в `enter`.
//! - прерывание в кольце 0 (код ядра): заглушка передаёт его обычному
//!   обработчику ядра, как будто заглушки нет.
//!
//! Данные «текущего процессора» ([`PerCpu`]) — через сегмент GS: в ядре база
//! GS указывает на них, в программе — её собственная (0); переключает
//! `swapgs` на каждом переходе между кольцами. NMI и machine check приходят и в
//! окне между `swapgs` и `iretq`: обработчик NMI GS не трогает, а #MC и
//! double fault (идут мимо заглушек) сначала возвращают базу ядра
//! ([`kernel_gs_for_fatal`]).
//!
//! Код переходов лежит в своём разделе `wsos_entry`: с KPTI
//! (`speculation.rs`) из всего ядра в таблице страниц программы есть только
//! он, и запись CR3 — первое, что делает вход, и последнее, что делает выход.

use core::arch::global_asm;

/// Сегменты из `gdt.rs`: код и данные пользователя с RPL 3.
pub const USER_CS: u64 = 0x20 | 3;
pub const USER_SS: u64 = 0x18 | 3;

/// Регистры программы. Порядок полей — порядок, в котором заглушки кладут
/// регистры командами `push` (последний — по младшему адресу).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Gprs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
}

/// Состояние потока пользователя между входами в ядро.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct UserContext {
    pub gprs: Gprs,
    pub rip: u64,
    pub rflags: u64,
    pub rsp: u64,
    /// База сегмента FS (TLS), задаётся `arch_prctl(ARCH_SET_FS)`.
    pub fs_base: u64,
}

// Смещения полей для ассемблера (проверяются ниже).
const GPRS_SIZE: usize = 15 * 8;
const OFF_RIP: usize = GPRS_SIZE;
const OFF_RFLAGS: usize = GPRS_SIZE + 8;
const OFF_RSP: usize = GPRS_SIZE + 16;
const _: () = assert!(core::mem::offset_of!(UserContext, rip) == OFF_RIP);
const _: () = assert!(core::mem::offset_of!(UserContext, rflags) == OFF_RFLAGS);
const _: () = assert!(core::mem::offset_of!(UserContext, rsp) == OFF_RSP);
const _: () = assert!(core::mem::offset_of!(Gprs, rax) == 14 * 8);
const _: () = assert!(core::mem::offset_of!(Gprs, rdi) == 9 * 8);

/// Почему программа вернула управление ядру.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Syscall,
    /// Прерывание или исключение: вектор и код ошибки (0, если его нет).
    Trap {
        vector: u8,
        error: u64,
    },
}

/// Стек ядра для прерываний из кольца 3 (`TSS.rsp0`). На нём только
/// заглушки: обработка идёт уже на стеке задачи, вызвавшей `enter`.
const TRAP_STACK_SIZE: usize = 16 * 1024;
#[repr(align(16))]
#[allow(dead_code)] // память стека, сам массив не читается
struct TrapStack([u8; TRAP_STACK_SIZE]);
static mut TRAP_STACK: TrapStack = TrapStack([0; TRAP_STACK_SIZE]);

pub fn trap_stack_top() -> u64 {
    (&raw const TRAP_STACK) as u64 + TRAP_STACK_SIZE as u64
}

/// Данные текущего процессора для ассемблера (адрес — база GS в ядре). Своя
/// страница: с KPTI она видна и в таблице программы.
#[repr(C, align(4096))]
pub struct PerCpu {
    /// `rsp` задачи ядра, вошедшей в программу (`wsos_enter_user`).
    kernel_rsp: u64,
    /// `rsp` программы при входе в ядро.
    scratch: u64,
    /// Контекст программы, которая сейчас выполняется на этом ядре.
    ctx: u64,
    trap_vector: u64,
    trap_error: u64,
    /// Номер ядра: 0 — загрузочное, на нём весь код ядра (см. `smp`).
    index: u64,
    /// KPTI: таблица страниц на время программы; 0 — выключен.
    pub(super) shadow: u64,
    /// KPTI: таблица процесса — для ядра после входа.
    pub(super) space: u64,
    /// KPTI: верх стека входа из кольца 3 — с него же и выход.
    pub(super) trap_top: u64,
    /// Не 0 — очищать буферы процессора (`VERW`) при возврате в программу.
    pub(super) verw: u64,
    /// Программа, которая шла на этом ядре последней (`speculation::run`).
    pub(super) program: u64,
    /// `SPEC_CTRL` для ядра: пишется при каждом входе; 0 — не нужно
    /// (`speculation.rs`).
    pub(super) ibrs: u64,
    /// `SPEC_CTRL` для программы (младшие 32 бита), пишется при возврате; 0 —
    /// не нужно.
    pub(super) ibrs_off: u64,
    /// KPTI: адрес теневой таблицы без номера и бита сохранения.
    pub(super) shadow_root: u64,
    /// `speculation::EDITS`, при котором сброшены записи TLB теневой таблицы
    /// и таблиц ядра.
    pub(super) shadow_edits: u64,
    pub(super) kernel_edits: u64,
}

impl PerCpu {
    pub const fn new() -> Self {
        Self {
            kernel_rsp: 0,
            scratch: 0,
            ctx: 0,
            trap_vector: 0,
            trap_error: 0,
            index: 0,
            shadow: 0,
            space: 0,
            trap_top: 0,
            verw: 0,
            program: 0,
            ibrs: 0,
            ibrs_off: 0,
            shadow_root: 0,
            shadow_edits: 0,
            kernel_edits: 0,
        }
    }
}

// Смещения полей для ассемблера.
const PC_KERNEL_RSP: usize = 0;
const PC_SCRATCH: usize = 8;
const PC_CTX: usize = 16;
const PC_VECTOR: usize = 24;
const PC_ERROR: usize = 32;
const PC_INDEX: usize = 40;
const PC_SHADOW: usize = 48;
const PC_SPACE: usize = 56;
const PC_TRAP_TOP: usize = 64;
const PC_VERW: usize = 72;
const PC_IBRS: usize = 88;
const PC_IBRS_OFF: usize = 96;
const _: () = assert!(core::mem::offset_of!(PerCpu, ibrs) == PC_IBRS);
const _: () = assert!(core::mem::offset_of!(PerCpu, ibrs_off) == PC_IBRS_OFF);
const _: () = assert!(core::mem::offset_of!(PerCpu, shadow) == PC_SHADOW);
const _: () = assert!(core::mem::offset_of!(PerCpu, space) == PC_SPACE);
const _: () = assert!(core::mem::offset_of!(PerCpu, trap_top) == PC_TRAP_TOP);
const _: () = assert!(core::mem::offset_of!(PerCpu, verw) == PC_VERW);
const _: () = assert!(core::mem::offset_of!(PerCpu, scratch) == PC_SCRATCH);
const _: () = assert!(core::mem::offset_of!(PerCpu, ctx) == PC_CTX);
const _: () = assert!(core::mem::offset_of!(PerCpu, trap_vector) == PC_VECTOR);
const _: () = assert!(core::mem::offset_of!(PerCpu, trap_error) == PC_ERROR);
const _: () = assert!(core::mem::offset_of!(PerCpu, index) == PC_INDEX);
const _: () = assert!(core::mem::offset_of!(PerCpu, kernel_rsp) == PC_KERNEL_RSP);

static mut BSP_PERCPU: PerCpu = PerCpu::new();

/// База GS ядра — `p` с номером `index`; база GS программы (до первого
/// `swapgs`) — 0.
///
/// # Safety
/// Один раз на ядро при старте; `p` живёт всё время работы.
pub unsafe fn set_percpu(p: *mut PerCpu, index: u64) {
    use x86_64::registers::model_specific::{GsBase, KernelGsBase};
    // SAFETY: см. контракт.
    unsafe { (*p).index = index };
    GsBase::write(x86_64::VirtAddr::from_ptr(p));
    KernelGsBase::write(x86_64::VirtAddr::new(0));
}

pub(crate) fn init_bsp_percpu() {
    // SAFETY: CPU 0 при старте, до прерываний.
    unsafe { set_percpu(&raw mut BSP_PERCPU, 0) };
}

pub(super) fn bsp_percpu() -> *mut PerCpu {
    &raw mut BSP_PERCPU
}

/// Данные текущего ядра: только в коде ядра (база GS — наша).
pub(super) fn percpu() -> *mut PerCpu {
    x86_64::registers::model_specific::GsBase::read().as_mut_ptr()
}

/// База GS ядра на время обработчика, который возвращается в прерванный
/// код (#DB, NMI): если прерван вход `syscall` до `swapgs` или выход между
/// `swapgs` и `iretq`, база GS — программы (у неё всегда 0, см.
/// [`kernel_gs_for_fatal`]). Тогда `swapgs` на входе и обратный при выходе
/// (`Drop`).
pub struct KernelGs(bool);

impl KernelGs {
    pub fn enter() -> Self {
        let swapped = x86_64::registers::model_specific::GsBase::read().as_u64() == 0;
        if swapped {
            // SAFETY: база GS — программы (0); у ядра — адрес `PerCpu`.
            unsafe { core::arch::asm!("swapgs", options(nostack, preserves_flags)) };
        }
        Self(swapped)
    }
}

impl Drop for KernelGs {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: вернуть прерванному коду базу программы.
            unsafe { core::arch::asm!("swapgs", options(nostack, preserves_flags)) };
        }
    }
}

/// Номер текущего ядра (0 — загрузочное). Только в коде ядра (база GS — наша).
/// Для обработчиков, которые идут мимо заглушек и не возвращаются (#MC,
/// double fault — дальше перезагрузка): если база GS — программы, вернуть
/// базу ядра. Иначе первый же лог (`log_raw` → лок → [`cpu_index`]) читал
/// бы по базе программы (аудит 9 декабря 2026, А7). База GS программы всегда
/// 0: `ARCH_SET_GS` и FSGSBASE ей недоступны; у ядра — адрес `PerCpu`.
pub fn kernel_gs_for_fatal() {
    if x86_64::registers::model_specific::GsBase::read().as_u64() == 0 {
        // SAFETY: обработчик не возвращается в прерванный код, поэтому
        // обратный `swapgs` не нужен; до `set_percpu` обе базы — 0.
        unsafe { core::arch::asm!("swapgs", options(nostack, preserves_flags)) };
    }
}

pub fn cpu_index() -> u64 {
    let i: u64;
    // SAFETY: в кольце 0 база GS — PerCpu этого ядра.
    unsafe {
        core::arch::asm!("mov {}, qword ptr gs:[{off}]", out(reg) i, off = const PC_INDEX, options(nostack, readonly, preserves_flags))
    };
    i
}

unsafe extern "C" {
    /// Входит в кольцо 3 с регистрами из `ctx`; возвращает 0 после
    /// системного вызова, 1 после прерывания или исключения.
    fn wsos_enter_user(ctx: *mut UserContext) -> u64;
    pub fn wsos_syscall_entry();
}

global_asm!(
    r#"
.pushsection wsos_entry, "ax", @progbits
.balign 16
// Селектор для VERW: очистку делает форма с операндом в памяти.
wsos_verw_selector:
    .word 0x10
.balign 16
.global wsos_enter_user
wsos_enter_user:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov qword ptr gs:[{pc_krsp}], rsp
    mov qword ptr gs:[{pc_ctx}], rdi
// IBRS — только ядру: программе он замедлил бы её переходы. Дальше до
// программы косвенных переходов нет.
    mov rax, qword ptr gs:[{pc_ibrs_off}]
    test rax, rax
    jz 5f
    xor edx, edx
    mov ecx, 0x48
    wrmsr
5:
    cmp qword ptr gs:[{pc_shadow}], 0
    jne 3f
    push {user_ss}
    push qword ptr [rdi + {off_rsp}]
    push qword ptr [rdi + {off_rflags}]
    push {user_cs}
    push qword ptr [rdi + {off_rip}]
    mov r15, [rdi + 0]
    mov r14, [rdi + 8]
    mov r13, [rdi + 16]
    mov r12, [rdi + 24]
    mov r11, [rdi + 32]
    mov r10, [rdi + 40]
    mov r9,  [rdi + 48]
    mov r8,  [rdi + 56]
    mov rbp, [rdi + 64]
    mov rsi, [rdi + 80]
    mov rdx, [rdi + 88]
    mov rcx, [rdi + 96]
    mov rbx, [rdi + 104]
    mov rax, [rdi + 112]
    mov rdi, [rdi + 72]
    cmp qword ptr gs:[{pc_verw}], 0
    je 2f
    verw word ptr [rip + wsos_verw_selector]
2:
    swapgs
    iretq

// KPTI: стек задачи в таблице программы не отображён — кадр для `iretq` и rdi
// кладутся на стек входа из кольца 3 (он сейчас пуст).
3:
    mov rsp, qword ptr gs:[{pc_trap_top}]
    push {user_ss}
    push qword ptr [rdi + {off_rsp}]
    push qword ptr [rdi + {off_rflags}]
    push {user_cs}
    push qword ptr [rdi + {off_rip}]
    push qword ptr [rdi + 72]
    mov r15, [rdi + 0]
    mov r14, [rdi + 8]
    mov r13, [rdi + 16]
    mov r12, [rdi + 24]
    mov r11, [rdi + 32]
    mov r10, [rdi + 40]
    mov r9,  [rdi + 48]
    mov r8,  [rdi + 56]
    mov rbp, [rdi + 64]
    mov rsi, [rdi + 80]
    mov rdx, [rdi + 88]
    mov rcx, [rdi + 96]
    mov rbx, [rdi + 104]
    mov rax, [rdi + 112]
    mov rdi, qword ptr gs:[{pc_shadow}]
    mov cr3, rdi
    cmp qword ptr gs:[{pc_verw}], 0
    je 4f
    verw word ptr [rip + wsos_verw_selector]
4:
    pop rdi
    swapgs
    iretq

// Возврат в задачу ядра: восстановить её регистры и выйти из wsos_enter_user.
// rax — причина (0 или 1). Сюда сходятся все входы из программы, и до этого
// места — только прямые переходы: предсказать ядру адрес программа может лишь
// дальше, уже под IBRS. `lfence` — чтобы его запись не обошли и спекулятивно.
wsos_resume_kernel:
    mov r8d, eax
    mov rax, qword ptr gs:[{pc_ibrs}]
    test rax, rax
    jz 2f
    xor edx, edx
    mov ecx, 0x48
    wrmsr
2:
    lfence
    mov eax, r8d
    mov rsp, qword ptr gs:[{pc_krsp}]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

// syscall: rcx = rip программы, r11 = rflags, стек — ещё программы. `lfence`
// после `swapgs`, как в заглушках векторов, здесь не нужен: вход всегда из
// программы, ветвления перед `swapgs` нет, и предсказать его мимо нечему.
.global wsos_syscall_entry
wsos_syscall_entry:
    swapgs
    mov qword ptr gs:[{pc_scratch}], rsp
    mov rsp, qword ptr gs:[{pc_space}]
    test rsp, rsp
    jz 2f
    mov cr3, rsp
2:
    mov rsp, qword ptr gs:[{pc_ctx}]
    add rsp, {gprs_size}
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rbx, qword ptr gs:[{pc_ctx}]
    mov [rbx + {off_rip}], rcx
    mov [rbx + {off_rflags}], r11
    mov rax, qword ptr gs:[{pc_scratch}]
    mov [rbx + {off_rsp}], rax
    xor eax, eax
    jmp wsos_resume_kernel

// Общий путь прерывания из кольца 3 (заглушка уже сделала swapgs). Стек
// (TSS.rsp0): [вектор][код ошибки][rip][cs][rflags][rsp][ss].
// Шлюз прерывания, в отличие от SFMASK у `syscall`, не сбрасывает DF и AC,
// а оба программа ставит сама (`std`, `popfq`). DF=1 — Rust (ABI x86-64)
// считает его нулевым, строковые операции ядра (`rep movs` в memcpy) пошли бы
// назад. AC=1 в кольце 0 выключает SMAP: ядро, пока не вернётся в программу,
// работало бы с доступом к её страницам. Сбрасываются оба (`clac` без SMAP —
// #UD, поэтому через `popfq`); флаги программы — в кадре, `iretq` их вернёт.
.global wsos_user_trap
wsos_user_trap:
    pushfq
    and qword ptr [rsp], {clear_flags}
    popfq
    mov qword ptr gs:[{pc_scratch}], rsp
    mov rsp, qword ptr gs:[{pc_space}]
    test rsp, rsp
    jz 2f
    mov cr3, rsp
2:
    mov rsp, qword ptr gs:[{pc_ctx}]
    add rsp, {gprs_size}
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rsp, qword ptr gs:[{pc_scratch}]
    pop rax
    mov qword ptr gs:[{pc_vector}], rax
    pop rax
    mov qword ptr gs:[{pc_error}], rax
    mov rbx, qword ptr gs:[{pc_ctx}]
    mov rax, [rsp + 0]
    mov [rbx + {off_rip}], rax
    mov rax, [rsp + 16]
    mov [rbx + {off_rflags}], rax
    mov rax, [rsp + 24]
    mov [rbx + {off_rsp}], rax
    mov eax, 1
    jmp wsos_resume_kernel
.popsection
"#,
    user_ss = const USER_SS,
    user_cs = const USER_CS,
    off_rip = const OFF_RIP,
    off_rflags = const OFF_RFLAGS,
    off_rsp = const OFF_RSP,
    gprs_size = const GPRS_SIZE,
    pc_krsp = const PC_KERNEL_RSP,
    pc_scratch = const PC_SCRATCH,
    pc_ctx = const PC_CTX,
    pc_vector = const PC_VECTOR,
    pc_error = const PC_ERROR,
    pc_shadow = const PC_SHADOW,
    pc_space = const PC_SPACE,
    pc_trap_top = const PC_TRAP_TOP,
    pc_verw = const PC_VERW,
    pc_ibrs = const PC_IBRS,
    pc_ibrs_off = const PC_IBRS_OFF,
    clear_flags = const CLEAR_FLAGS,
);

/// Маска флагов на входе в ядро: все биты, кроме DF (10) и AC (18); `and` с
/// imm32 расширяет знак.
pub(crate) const CLEAR_FLAGS: i32 = !((1 << 10) | (1 << 18));

/// Заглушки векторов: из кольца 0 — переход в обычный обработчик ядра
/// (`kernel`), из кольца 3 — в `wsos_user_trap`. `$cs_off` — смещение CS в
/// кадре (8 без кода ошибки, 16 с кодом ошибки). `lfence` после `swapgs` —
/// чтобы ядро и спекулятивно не работало с базой GS программы
/// (CVE-2019-1125).
macro_rules! trap_stub {
    ($name:ident, $vector:expr, error_code: false, kernel: $kernel:path) => {
        #[unsafe(naked)]
        #[unsafe(link_section = "wsos_entry")]
        pub extern "C" fn $name() {
            core::arch::naked_asm!(
                "test qword ptr [rsp + 8], 3",
                "jz {kernel}",
                "swapgs",
                "lfence",
                "push 0",
                "push {vector}",
                "jmp wsos_user_trap",
                kernel = sym $kernel,
                vector = const $vector,
            )
        }
    };
    ($name:ident, $vector:expr, error_code: true, kernel: $kernel:path) => {
        #[unsafe(naked)]
        #[unsafe(link_section = "wsos_entry")]
        pub extern "C" fn $name() {
            core::arch::naked_asm!(
                "test qword ptr [rsp + 16], 3",
                "jz {kernel}",
                "swapgs",
                "lfence",
                "push {vector}",
                "jmp wsos_user_trap",
                kernel = sym $kernel,
                vector = const $vector,
            )
        }
    };
}
pub(crate) use trap_stub;

/// Заглушка вектора со своим стеком IST, который возвращается: NMI и #DB
/// приходят и в окне, где процессор уже в кольце 0, а таблица страниц — ещё
/// (или уже) программы, и обычный обработчик ядра там не отображён. В окне
/// таблица меняется на ядра и обратно (обе — над кадром, `gdt::IstNote`), а
/// работает `$window`: обычная функция, ей передан кадр.
macro_rules! ist_stub {
    ($name:ident, $vector:expr, kernel: $kernel:path, window: $window:path) => {
        #[unsafe(naked)]
        #[unsafe(link_section = "wsos_entry")]
        pub extern "C" fn $name() {
            core::arch::naked_asm!(
                "test qword ptr [rsp + 8], 3",
                "jnz 4f",
                // На первых инструкциях входа DF и AC — ещё программы: с AC
                // обработчик работал бы без SMAP. `iretq` вернёт их из кадра.
                "pushfq",
                "and qword ptr [rsp], {clear_flags}",
                "popfq",
                "push rax",
                "mov rax, cr3",
                "cmp rax, [rsp + 48]",
                "je 3f",
                "pop rax",
                "jmp {kernel}",
                "3:",
                "mov rax, [rsp + 56]",
                "mov cr3, rax",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                "lea rdi, [rsp + 72]",
                "call {window}",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "mov rax, [rsp + 48]",
                "mov cr3, rax",
                "pop rax",
                "iretq",
                "4:",
                "swapgs",
                "lfence",
                "push 0",
                "push {vector}",
                "jmp wsos_user_trap",
                kernel = sym $kernel,
                window = sym $window,
                clear_flags = const $crate::user::trap::CLEAR_FLAGS,
                vector = const $vector,
            )
        }
    };
}
pub(crate) use ist_stub;

/// Заглушка фатального вектора со стеком IST (#MC, double fault): из любого
/// кольца, с любой таблицей страниц — на таблицу ядра и в обработчик, который
/// не возвращается. `$note` — смещение заметки над кадром.
macro_rules! fatal_stub {
    ($name:ident, note: $note:expr, kernel: $kernel:path) => {
        #[unsafe(naked)]
        #[unsafe(link_section = "wsos_entry")]
        pub extern "C" fn $name() {
            core::arch::naked_asm!(
                // DF и AC — ещё программы, как в `ist_stub`.
                "pushfq",
                "and qword ptr [rsp], {clear_flags}",
                "popfq",
                "push rax",
                "mov rax, cr3",
                "cmp rax, [rsp + {shadow}]",
                "jne 2f",
                "mov rax, [rsp + {shadow} + 8]",
                "mov cr3, rax",
                "2: pop rax",
                "jmp {kernel}",
                kernel = sym $kernel,
                clear_flags = const $crate::user::trap::CLEAR_FLAGS,
                shadow = const $note + 8,
            )
        }
    };
}
pub(crate) use fatal_stub;

/// Входит в программу и ждёт её возврата в ядро. Прерывания при возврате
/// выключены (их выключил вход в ядро) и включаются здесь.
///
/// # Safety
/// Адресное пространство программы должно быть активно (CR3), а `ctx`
/// жить до возврата. Вызывать только из задачи ядра (не из прерывания).
pub unsafe fn enter(ctx: &mut UserContext) -> Exit {
    // `iretq` на адрес вне памяти программы — #GP уже в кольце 0 (после
    // `swapgs`). Такой адрес — #GP программы, как дал бы процессор на её
    // инструкции: сигнал ей, а не сбой ядра (проход 3, C2).
    if ctx.rip >= super::vm::USER_END {
        return Exit::Trap {
            vector: 13,
            error: 0,
        };
    }
    x86_64::instructions::interrupts::disable();
    super::speculation::enter();
    // SAFETY: см. контракт функции.
    let reason = unsafe { wsos_enter_user(ctx) };
    super::speculation::left();
    // DF и AC программы не должны дойти до ядра (`wsos_user_trap`, SFMASK):
    // иначе memcpy идёт назад, а SMAP выключен. Проверка — одна `pushfq`;
    // нарушение — ошибка ядра, как исключение в кольце 0 (аудит 9 декабря
    // 2026, А3: сообщение исключения, а не паника).
    let flags = x86_64::registers::rflags::read_raw();
    if flags & ((1 << 10) | (1 << 18)) != 0 {
        log_raw!(
            "cpu",
            "EXCEPTION user flags leaked into the kernel: rflags={flags:#x}"
        );
        crate::interrupts::fatal(false)
    }
    if reason == 0 {
        Exit::Syscall
    } else {
        let (vector, error): (u64, u64);
        // SAFETY: в кольце 0 база GS — PerCpu этого ядра.
        unsafe {
            core::arch::asm!(
                "mov {v}, qword ptr gs:[{ov}]",
                "mov {e}, qword ptr gs:[{oe}]",
                v = out(reg) vector,
                e = out(reg) error,
                ov = const PC_VECTOR,
                oe = const PC_ERROR,
                options(nostack, readonly, preserves_flags)
            )
        };
        Exit::Trap {
            vector: vector as u8,
            error,
        }
    }
}
