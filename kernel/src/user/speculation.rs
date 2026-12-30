//! Меры против спекулятивных атак: программа не должна вытянуть память ядра
//! и других программ через состояние процессора (Spectre, Meltdown, MDS).
//!
//! Что нужно процессору, решает [`wsos_manifest::speculation::plan`] по CPUID;
//! здесь — сами меры:
//! - IBRS (Intel eIBRS, AMD AutoIBRS), STIBP, BHI_DIS_S — регистрами, один раз
//!   на ядро: переходы ядра не предсказываются по истории программ;
//! - там, где IBRS «на всё время» нет (Zen 3, Skylake), его пишет каждый вход
//!   в ядро (`trap.rs`), а возврат в программу снимает;
//! - Intel до Skylake, а без регистра IBRS (Azure) — любому: retpoline. Косвенный переход ядра идёт
//!   через заглушку [`__x86_indirect_thunk_r11`], и предсказатель не участвует. Где
//!   работает другая мера, [`init`] ставит в заглушку обычный переход;
//! - IBPB, если он есть, и заполнение стека возвратов — когда ядро процессора переходит к
//!   другой программе ([`run`]): экземпляры и потоки одной программы друг от
//!   друга не отделяются;
//! - VERW — при каждом возврате в программу (`trap.rs`);
//! - KPTI — только уязвимым к Meltdown: пока идёт программа, в таблице страниц
//!   есть её память и несколько страниц входа в ядро ([`attach`]).
//!
//! KPTI. У каждого ядра процессора своя «теневая» таблица 4-го уровня: нижняя
//! половина перед каждым заходом копируется из таблицы процесса ([`enter`]),
//! верхняя — общая: страницы кода входа (раздел `wsos_entry`), IDT, GDT, TSS,
//! [`PerCpu`] и стеки прерываний. Таблица одна на ядро, а не на процесс:
//! таблицы процесса меняются как раньше, ничего держать в согласии не нужно.
//! Цена — запись CR3 на каждом переходе, поэтому на остальных процессорах KPTI
//! выключен.
//!
//! PCID. Записи TLB помечены номером: 0 — таблицы ядра и процессов, 1 —
//! теневая ([`SHADOW_PCID`]). Записи ядра программе с номером 1 не достаются,
//! и переход TLB не сбрасывает (бит [`KEEP`]). Сброс на каждом переходе был и
//! правилом для других ядер: таблицы меняет CPU 0, а они избавлялись от
//! устаревших записей загрузкой CR3. Теперь об изменениях говорит счётчик
//! [`EDITS`]: его увеличивает всё, что меняет или освобождает таблицы
//! ([`tables_changed`]), а ядро на входе и на выходе сверяет его со своим и при
//! расхождении сбрасывает TLB, как без PCID.
//!
//! `WSOS_SPECULATION` при сборке меняет решение: `off` — без мер (замеры),
//! `kpti`, `verw` через запятую — включить и там, где процессор не просит
//! (тесты: эмулятор изображает неуязвимый процессор); `ibrs` — писать IBRS на
//! входе, `ibrs-keep` — и не снимать на выходе, `no-ibrs` — не писать,
//! `no-stibp`, `no-ibpb` — без этой меры (замеры), `no-pcid` — KPTI со сбросом
//! TLB на каждом переходе, `retpoline` — заглушки на
//! любом процессоре.

use super::trap::PerCpu;
use crate::gdt::{self, CpuTables};
use crate::memory;
use crate::metrics;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use wsos_manifest::speculation::{Cpu, Ibrs, Plan, Vendor, plan};
use x86_64::registers::model_specific::Msr;

const MSR_SPEC_CTRL: u32 = 0x48;
const MSR_PRED_CMD: u32 = 0x49;
const MSR_ARCH_CAPABILITIES: u32 = 0x10A;
const MSR_EFER: u32 = 0xC000_0080;
const EFER_AUTO_IBRS: u64 = 1 << 21;

static PLAN: crate::sync::IrqMutex<Option<Plan>> = crate::sync::IrqMutex::new("speculation", None);
static SPEC_CTRL: AtomicU64 = AtomicU64::new(0);
static IBPB: AtomicBool = AtomicBool::new(false);
/// Стек возвратов заполняется при смене программы: всегда, кроме замеров `off`.
static FILL: AtomicBool = AtomicBool::new(false);
/// IBRS пишется на входе в ядро ([`Ibrs::OnEntry`]).
static IBRS_ENTRY: AtomicBool = AtomicBool::new(false);
static VERW: AtomicBool = AtomicBool::new(false);
static KPTI: AtomicBool = AtomicBool::new(false);
static PCID: AtomicBool = AtomicBool::new(false);
/// Сколько раз менялись таблицы страниц — любые ([`tables_changed`]).
static EDITS: AtomicU64 = AtomicU64::new(0);
/// Номер записей TLB теневой таблицы. У всех остальных — 0.
const SHADOW_PCID: u64 = 1;
/// Бит 63 значения для CR3: записи TLB этого номера остаются.
const KEEP: u64 = 1 << 63;
/// Общая верхняя половина теневых таблиц.
static UPPER: AtomicU64 = AtomicU64::new(0);

fn option(name: &str) -> bool {
    option_env!("WSOS_SPECULATION").is_some_and(|list| list.split(',').any(|w| w == name))
}

/// Ядро собрано с `kernel/mitigations.toml`: косвенные переходы — через заглушку.
const RETPOLINE: bool = cfg!(wsos_retpoline);

// Заглушка для `call` и `jmp` по адресу в r11: имя задаёт LLVM. `ret` берёт
// предсказание со стека возвратов, то есть из ловушки `2:`, а настоящий адрес —
// со стека. Пока [`init`] не решил иначе, стоит защитный вариант.
#[cfg(wsos_retpoline)]
core::arch::global_asm!(
    r#"
.pushsection .text.wsos_retpoline, "ax", @progbits
.balign 64
.global __x86_indirect_thunk_r11
__x86_indirect_thunk_r11:
    call 3f
2:
    pause
    lfence
    jmp 2b
.balign 16
3:
    mov qword ptr [rsp], r11
    ret
    int3
.balign 64
.popsection
"#
);

/// Ставит в заглушку `jmp r11`: переходы ядра защищает другая мера. До запуска
/// остальных ядер, прерывания выключены.
#[cfg(wsos_retpoline)]
fn plain_jumps() {
    use x86_64::registers::control::{Cr0, Cr0Flags};
    unsafe extern "C" {
        #[link_name = "__x86_indirect_thunk_r11"]
        static THUNK: [u8; 4];
    }
    // jmp r11; int3
    const JUMP: u32 = u32::from_le_bytes([0x41, 0xff, 0xe3, 0xcc]);
    let cr0 = Cr0::read();
    // SAFETY: заглушка выровнена на 64 байта и длиннее четырёх; код ядра
    // отображён только для чтения, поэтому на время одной записи снимается
    // защита записи. Другие ядра ещё не запущены, прерывания выключены, а
    // CPUID заставляет процессор перечитать код.
    unsafe {
        Cr0::write(cr0 & !Cr0Flags::WRITE_PROTECT);
        core::ptr::write_volatile((&raw const THUNK).cast::<u32>().cast_mut(), JUMP);
        Cr0::write(cr0);
    }
    core::arch::x86_64::__cpuid(0);
}

fn read() -> Cpu {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let zero = || core::arch::x86_64::CpuidResult { eax: 0, ebx: 0, ecx: 0, edx: 0 };
    let first = __cpuid(0);
    let leaf = |n: u32, sub: u32| {
        let max = if n >= 0x8000_0000 { __cpuid(0x8000_0000).eax } else { first.eax };
        if n <= max { __cpuid_count(n, sub) } else { zero() }
    };
    let vendor = match (first.ebx, first.edx, first.ecx) {
        // GenuineIntel, AuthenticAMD, HygonGenuine.
        (0x756e_6547, 0x4965_6e69, 0x6c65_746e) => Vendor::Intel,
        (0x6874_7541, 0x6974_6e65, 0x444d_4163) => Vendor::Amd,
        (0x6f67_7948, 0x6e65_476e, 0x656e_6975) => Vendor::Amd,
        _ => Vendor::Other,
    };
    let id = leaf(1, 0).eax;
    let family = match id >> 8 & 0xf {
        0xf => 0xf + (id >> 20 & 0xff),
        f => f,
    };
    let model = (id >> 4 & 0xf) | (id >> 16 & 0xf) << 4;
    let seven = leaf(7, 0);
    let arch = if seven.edx & 1 << 29 != 0 {
        // SAFETY: регистр объявлен в CPUID.
        unsafe { Msr::new(MSR_ARCH_CAPABILITIES).read() }
    } else {
        0
    };
    // Уровень 0 листа 0xB — потоки физического ядра.
    let threads = leaf(0xb, 0);
    let ext8 = leaf(0x8000_0008, 0);
    let ext21 = leaf(0x8000_0021, 0);
    Cpu {
        vendor,
        family,
        model,
        leaf7_ebx: seven.ebx,
        leaf7_edx: seven.edx,
        leaf7_2_edx: if seven.eax >= 2 { leaf(7, 2).edx } else { 0 },
        arch,
        ext8_ebx: ext8.ebx,
        ext21_eax: ext21.eax,
        ext21_ecx: ext21.ecx,
        smt: threads.ecx >> 8 & 0xff == 1 && threads.ebx & 0xffff > 1,
        retpoline: RETPOLINE,
    }
}

/// Выбирает меры и включает их на CPU 0: после `gdt::guard_bsp_stacks`, до
/// `smp::start` (остальные ядра копируют EFER).
pub fn init() {
    let mut p = plan(&read());
    if option("off") {
        p = Plan {
            ibrs: Ibrs::None,
            ibpb: false,
            stibp: false,
            bhi: false,
            verw: false,
            kpti: false,
            gaps: alloc::vec!["built with WSOS_SPECULATION=off"],
        };
    }
    p.kpti |= option("kpti");
    p.verw |= option("verw");
    if option("ibrs") {
        p.ibrs = Ibrs::OnEntry;
    }
    if option("no-ibrs") && p.ibrs == Ibrs::OnEntry {
        p.ibrs = Ibrs::None;
        p.gaps.push("built with WSOS_SPECULATION=no-ibrs");
    }
    if option("no-stibp") {
        p.stibp = false;
        p.gaps.push("built with WSOS_SPECULATION=no-stibp");
    }
    if option("no-ibpb") {
        p.ibpb = false;
        p.gaps.push("built with WSOS_SPECULATION=no-ibpb");
    }
    if option("retpoline") {
        if !RETPOLINE {
            panic!("WSOS_SPECULATION=retpoline needs a kernel built with kernel/mitigations.toml");
        }
        p.ibrs = Ibrs::Retpoline;
    }
    // Без меры (`None`) остаётся защитная заглушка: она закрывает не всё, но
    // лучше, чем ничего. Замеры `off` и `no-ibrs` хотят ядро без защиты.
    #[cfg(wsos_retpoline)]
    if !matches!(p.ibrs, Ibrs::Retpoline | Ibrs::None) || option("off") || option("no-ibrs") {
        plain_jumps();
    }
    IBRS_ENTRY.store(p.ibrs == Ibrs::OnEntry, Ordering::Relaxed);
    // SPEC_CTRL: IBRS — бит 0, STIBP — 1, BHI_DIS_S — 10.
    let ctrl = u64::from(p.ibrs == Ibrs::Enhanced)
        | u64::from(p.stibp) << 1
        | u64::from(p.bhi) << 10;
    SPEC_CTRL.store(ctrl, Ordering::Relaxed);
    IBPB.store(p.ibpb, Ordering::Relaxed);
    FILL.store(!option("off"), Ordering::Relaxed);
    VERW.store(p.verw, Ordering::Relaxed);
    if p.ibrs == Ibrs::Automatic {
        let mut efer = Msr::new(MSR_EFER);
        // SAFETY: бит объявлен в CPUID (8000_0021 EAX[8]).
        unsafe { efer.write(efer.read() | EFER_AUTO_IBRS) };
    }
    if p.kpti {
        match upper_half() {
            Some(upper) => {
                UPPER.store(upper, Ordering::Relaxed);
                PCID.store(!option("no-pcid") && enable_pcid(), Ordering::Relaxed);
                KPTI.store(true, Ordering::Release);
            }
            None => {
                p.kpti = false;
                p.gaps.push("no memory for page tables without the kernel (Meltdown)");
            }
        }
    }
    init_cpu();
    // SAFETY: CPU 0 до первой программы: её структуры никто не меняет.
    unsafe {
        let (percpu, tables, stacks) = (super::trap::bsp_percpu(), gdt::bsp_tables(), gdt::bsp_stacks());
        attach(percpu, tables, &stacks);
    }
    log!("cpu", "speculation: {}", describe(&p));
    for gap in &p.gaps {
        log!("cpu", "WARNING: speculation: {gap}");
    }
    *PLAN.lock() = Some(p);
}

/// Регистры мер на текущем ядре (CPU 0 — из [`init`], остальные — при старте).
pub fn init_cpu() {
    let ctrl = SPEC_CTRL.load(Ordering::Relaxed);
    if ctrl != 0 {
        // SAFETY: каждый бит объявлен в CPUID или ARCH_CAPABILITIES.
        unsafe { Msr::new(MSR_SPEC_CTRL).write(ctrl) };
    }
}

fn describe(p: &Plan) -> alloc::string::String {
    let ibrs = match p.ibrs {
        Ibrs::None => None,
        Ibrs::OnEntry => Some("IBRS on kernel entry"),
        Ibrs::Enhanced => Some("enhanced IBRS"),
        Ibrs::Automatic => Some("automatic IBRS"),
        Ibrs::Retpoline => Some("retpolines"),
    };
    let on = [
        ibrs,
        p.stibp.then_some("STIBP"),
        p.bhi.then_some("BHI_DIS_S"),
        p.ibpb.then_some("IBPB between programs"),
        p.verw.then_some("VERW on return to programs"),
        p.kpti.then_some(if PCID.load(Ordering::Relaxed) { "separate page tables (PCID)" } else { "separate page tables" }),
    ];
    let on: alloc::vec::Vec<&str> = on.into_iter().flatten().collect();
    if on.is_empty() {
        "nothing to turn on".into()
    } else {
        on.join(", ")
    }
}

/// Строки команды `boot`.
pub fn text() -> alloc::string::String {
    let plan = PLAN.lock();
    let Some(p) = plan.as_ref() else {
        return Default::default();
    };
    let mut t = alloc::format!("cpu speculation: {}\n", describe(p));
    for gap in &p.gaps {
        t.push_str("  not covered: ");
        t.push_str(gap);
        t.push('\n');
    }
    t
}

// --- Смена программы -----------------------------------------------------------

/// Перед заходом в программу `program` (номер — любой, у экземпляров и потоков
/// одной программы общий): прежняя программа этого ядра не должна направлять
/// её переходы.
pub fn run(program: u64) {
    let percpu = super::trap::percpu();
    // SAFETY: поле — только этого ядра; заданий в прерываниях нет.
    let last = unsafe { core::mem::replace(&mut (*percpu).program, program) };
    if last == program {
        return;
    }
    metrics::CPU_PROGRAM_SWITCHES.inc();
    if IBPB.load(Ordering::Relaxed) {
        // SAFETY: команда объявлена в CPUID.
        unsafe { Msr::new(MSR_PRED_CMD).write(1) };
        metrics::CPU_IBPB.inc();
    }
    if !FILL.load(Ordering::Relaxed) {
        return;
    }
    // И без IBPB: возвраты по чужому стеку закрывает только его заполнение.
    // SAFETY: стек заполняется парами `call`, `rsp` возвращается на место.
    unsafe {
        core::arch::asm!(
            "mov {n:e}, 16",
            "2:",
            "call 4f",
            "3: pause",
            "lfence",
            "jmp 3b",
            "4: call 6f",
            "5: pause",
            "lfence",
            "jmp 5b",
            "6: dec {n:e}",
            "jnz 2b",
            "add rsp, 256",
            "lfence",
            n = out(reg) _,
        );
    }
}

// --- KPTI ----------------------------------------------------------------------

/// Включает номера записей TLB; остальные ядра копируют CR4 при старте.
fn enable_pcid() -> bool {
    use x86_64::registers::control::{Cr3, Cr4, Cr4Flags};
    let known = core::arch::x86_64::__cpuid(1).ecx & 1 << 17 != 0;
    // Бит включается, только пока номер в CR3 — 0.
    if !known || Cr3::read_raw().1 != 0 {
        return false;
    }
    // SAFETY: бит объявлен в CPUID, номер текущей таблицы — 0.
    unsafe { Cr4::update(|f| f.insert(Cr4Flags::PCID)) };
    true
}

/// Таблицы страниц изменились или освобождены: каждое ядро процессора сбросит
/// TLB на ближайшем переходе. Вызывать до того, как программа снова пойдёт, а
/// освобождённые кадры достанутся другим.
#[inline]
pub fn tables_changed() {
    EDITS.fetch_add(1, Ordering::Release);
}

/// После возврата из программы: вход в ядро записи TLB не сбросил, и если
/// таблицы менялись, сбросить их нужно до обращения к памяти программы.
/// Прерывания выключены.
#[inline]
pub fn left() {
    if !PCID.load(Ordering::Relaxed) {
        return;
    }
    let edits = EDITS.load(Ordering::Acquire);
    let percpu = super::trap::percpu();
    // SAFETY: поля — только этого ядра; таблица та же, что загружена.
    unsafe {
        if (*percpu).kernel_edits != edits {
            (*percpu).kernel_edits = edits;
            x86_64::instructions::tlb::flush_all();
            metrics::CPU_KPTI_FLUSHES.inc();
        }
    }
}

unsafe extern "C" {
    #[link_name = "__start_wsos_entry"]
    static ENTRY_START: u8;
    #[link_name = "__stop_wsos_entry"]
    static ENTRY_END: u8;
}

const PAGE: u64 = 4096;
const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const NO_EXECUTE: u64 = 1 << 63;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

fn table(phys: u64) -> *mut u64 {
    memory::phys_to_virt(phys) as *mut u64
}

fn new_table() -> Option<u64> {
    let phys = memory::alloc_frame()?;
    // SAFETY: кадр новый, доступен через отображение памяти.
    unsafe { table(phys).write_bytes(0, 512) };
    Some(phys)
}

/// Отображает страницы ядра `[start, end)` в таблицу `root` по тем же адресам.
fn share(root: u64, start: u64, end: u64, flags: u64) -> Option<()> {
    let mut at = start & !(PAGE - 1);
    while at < end {
        let phys = memory::virt_to_phys(at).expect("the kernel maps its entry pages");
        let mut t = root;
        for shift in [39, 30, 21] {
            // SAFETY: таблицы этого раздела созданы здесь и никем не меняются.
            unsafe {
                let e = table(t).add((at >> shift & 511) as usize);
                if *e & PRESENT == 0 {
                    *e = new_table()? | PRESENT | WRITABLE;
                }
                t = *e & ADDRESS;
            }
        }
        // SAFETY: как выше.
        unsafe { *table(t).add((at >> 12 & 511) as usize) = phys & ADDRESS | flags | PRESENT };
        at += PAGE;
    }
    Some(())
}

/// Общая часть теневых таблиц: код входа и IDT.
fn upper_half() -> Option<u64> {
    let root = new_table()?;
    let code = ((&raw const ENTRY_START) as u64, (&raw const ENTRY_END) as u64);
    share(root, code.0, code.1, 0)?;
    let (idt, size) = crate::interrupts::idt();
    share(root, idt, idt + size, NO_EXECUTE)?;
    Some(root)
}

/// Готовит ядро процессора к заходам в программы: меры на выходе и, с KPTI,
/// его теневая таблица. На CPU 0, до первой программы этого ядра.
///
/// # Safety
/// `percpu` и `tables` — структуры ядра, которое ещё не входило в программы;
/// `stacks` — верх и страницы его стеков TSS: вход из кольца 3, затем IST.
pub unsafe fn attach(percpu: *mut PerCpu, tables: *const CpuTables, stacks: &[(u64, u64); 5]) {
    // SAFETY: контракт функции.
    unsafe { (*percpu).verw = u64::from(VERW.load(Ordering::Relaxed)) };
    if IBRS_ENTRY.load(Ordering::Relaxed) {
        let outside = SPEC_CTRL.load(Ordering::Relaxed);
        // SAFETY: контракт функции.
        unsafe {
            (*percpu).ibrs = outside | 1;
            if !option("ibrs-keep") {
                (*percpu).ibrs_off = outside | 1 << 32;
            }
        }
    }
    if !KPTI.load(Ordering::Acquire) {
        return;
    }
    let root = UPPER.load(Ordering::Relaxed);
    let data = NO_EXECUTE | WRITABLE;
    let range = |at: u64, size: usize| share(root, at, at + size as u64, data);
    let shadow = range(percpu as u64, size_of::<PerCpu>())
        .and_then(|()| range(tables as u64, size_of::<CpuTables>()))
        .and_then(|()| {
            stacks
                .iter()
                .try_for_each(|(top, pages)| range(top - pages * PAGE, (pages * PAGE) as usize))
        })
        .and_then(|()| new_table());
    let Some(shadow) = shadow else {
        panic!("no memory for the page tables of a CPU");
    };
    let marked = if PCID.load(Ordering::Relaxed) { shadow | SHADOW_PCID } else { shadow };
    // SAFETY: таблицы — свои, `percpu` и стеки — по контракту. Верхняя
    // половина копируется последней: `share` мог добавить в неё области.
    unsafe {
        (*percpu).trap_top = stacks[0].0;
        (*percpu).shadow = marked;
        (*percpu).shadow_root = shadow;
        for (top, _) in &stacks[1..] {
            gdt::set_ist_note(*top, marked, memory::kernel_pml4().start_address().as_u64());
        }
    }
    // SAFETY: обе таблицы — по 512 записей, создаются здесь.
    unsafe { core::ptr::copy_nonoverlapping(table(root).add(256), table(shadow).add(256), 256) };
}

/// Перед заходом: память программы — в теневую таблицу этого ядра. Прерывания
/// выключены.
#[inline]
pub fn enter() {
    if !KPTI.load(Ordering::Relaxed) {
        return;
    }
    let percpu = super::trap::percpu();
    let space = x86_64::registers::control::Cr3::read().0.start_address().as_u64();
    // SAFETY: таблица процесса загружена и жива; теневая — только этого ядра,
    // и она сейчас не загружена.
    unsafe {
        let root = (*percpu).shadow_root;
        if PCID.load(Ordering::Relaxed) {
            let edits = EDITS.load(Ordering::Acquire);
            let same = (*percpu).space == space | KEEP && (*percpu).shadow_edits == edits;
            (*percpu).shadow_edits = edits;
            (*percpu).space = space | KEEP;
            (*percpu).shadow = root | SHADOW_PCID | if same { KEEP } else { 0 };
            if !same {
                metrics::CPU_KPTI_FLUSHES.inc();
            }
        } else {
            (*percpu).space = space;
        }
        core::ptr::copy_nonoverlapping(table(space), table(root), 256);
    }
}

/// Проверка при загрузке: адрес кода ядра и отображение физической памяти в
/// теневой таблице отсутствуют, а вход в ядро — есть.
pub fn self_test() {
    if !KPTI.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: поле своего ядра.
    let shadow = unsafe { (*super::trap::percpu()).shadow_root };
    let mapped = |at: u64| {
        let mut t = shadow;
        for shift in [39, 30, 21, 12] {
            // SAFETY: чтение таблиц, созданных здесь.
            let e = unsafe { *table(t).add((at >> shift & 511) as usize) };
            if e & PRESENT == 0 {
                return false;
            }
            t = e & ADDRESS;
        }
        true
    };
    assert!(mapped((&raw const ENTRY_START) as u64), "entry code is mapped");
    let secret = alloc::boxed::Box::new(0u64);
    for (what, at) in [
        ("physical memory", memory::phys_to_virt(0)),
        ("the heap", &raw const *secret as u64),
        ("kernel code", crate::reboot as *const () as u64),
        ("kernel data", (&raw const UPPER) as u64),
    ] {
        // Обычный код может делить страницу с кодом входа.
        let end = (&raw const ENTRY_END) as u64 | (PAGE - 1);
        if (((&raw const ENTRY_START) as u64 & !(PAGE - 1))..=end).contains(&at) {
            continue;
        }
        assert!(!mapped(at), "{what} is visible to programs at {at:#x}");
    }
}
