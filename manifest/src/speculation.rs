//! Что процессор требует против спекулятивных атак (Spectre, Meltdown, MDS):
//! решение по CPUID и `IA32_ARCH_CAPABILITIES`.
//!
//! Чистая функция, чтобы таблица процессоров проверялась тестом на хосте
//! (`tests/speculation.rs`); сами меры — `kernel/src/user/speculation.rs`.
//!
//! Неизвестный процессор считается уязвимым, как в Linux: гипервизор может
//! скрывать `ARCH_CAPABILITIES`, и тогда о защите в кремнии не узнать.

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    Intel,
    /// AMD и Hygon.
    Amd,
    Other,
}

/// Что прочитано из процессора. Отсутствующий лист — нули.
#[derive(Debug, Clone, Copy)]
pub struct Cpu {
    pub vendor: Vendor,
    pub family: u32,
    pub model: u32,
    /// CPUID.7.0: EBX и EDX.
    pub leaf7_ebx: u32,
    pub leaf7_edx: u32,
    /// CPUID.7.2 EDX.
    pub leaf7_2_edx: u32,
    /// `IA32_ARCH_CAPABILITIES`; 0, если регистра нет.
    pub arch: u64,
    /// CPUID.8000_0008 EBX.
    pub ext8_ebx: u32,
    /// CPUID.8000_0021 EAX и ECX.
    pub ext21_eax: u32,
    pub ext21_ecx: u32,
    /// Два потока на физическом ядре.
    pub smt: bool,
    /// Ядро собрано с заглушками retpoline (`kernel/mitigations.toml`).
    pub retpoline: bool,
}

/// Как процессор отделяет предсказания переходов ядра от программ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ibrs {
    /// Никак: у процессора нет для этого регистра.
    None,
    /// `SPEC_CTRL.IBRS` при каждом входе в ядро: процессоры старше
    /// `Enhanced` и `Automatic` (AMD Zen 3, Intel Skylake).
    OnEntry,
    /// `SPEC_CTRL.IBRS`, включённый навсегда (Intel, «enhanced»).
    Enhanced,
    /// `EFER.AIBRSE` (AMD Zen 4 и новее).
    Automatic,
    /// Косвенные переходы ядра идут через заглушку, адрес которой берётся со
    /// стека возвратов, а не у предсказателя. Intel до Skylake этого довольно, а
    /// IBRS замедляет всё ядро: на Haswell с ним 19,7 тысячи запросов в секунду,
    /// с заглушками — 23,3. Остальным — когда регистра IBRS нет: Azure не отдаёт
    /// его гостю, и Linux там делает то же.
    Retpoline,
}

/// Процессор, на котором заглушек достаточно: пустой стек возвратов он не
/// дополняет предсказателем переходов. Это Intel от Sandy Bridge до Broadwell;
/// список, а не «всё старше»: у неизвестной модели остаётся IBRS. RSBA — так
/// гипервизор говорит, что гость может переехать на процессор новее. Без SMEP
/// программа могла бы оставить на стеке возвратов адрес своего кода.
fn retpoline_is_enough(c: &Cpu) -> bool {
    const MODELS: [u32; 12] =
        [0x2a, 0x2d, 0x3a, 0x3e, 0x3c, 0x3f, 0x45, 0x46, 0x3d, 0x47, 0x4f, 0x56];
    c.vendor == Vendor::Intel
        && c.family == 6
        && MODELS.contains(&c.model)
        && bit(c.leaf7_ebx, 7)
        && !cap(c.arch, 2)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub ibrs: Ibrs,
    /// Предсказатель переходов сбрасывается при смене программы.
    pub ibpb: bool,
    /// Соседний поток физического ядра не влияет на предсказания.
    pub stibp: bool,
    /// История переходов программы не действует в ядре (`BHI_DIS_S`).
    pub bhi: bool,
    /// Буферы процессора очищаются при возврате в программу.
    pub verw: bool,
    /// Память ядра не отображена, пока выполняется программа.
    pub kpti: bool,
    /// Уязвимости, от которых на этом процессоре меры нет.
    pub gaps: Vec<&'static str>,
}

const fn bit(value: u32, n: u32) -> bool {
    value & (1 << n) != 0
}

const fn cap(value: u64, n: u32) -> bool {
    value & (1 << n) != 0
}

pub fn plan(c: &Cpu) -> Plan {
    let mut gaps = Vec::new();
    let intel = c.vendor != Vendor::Amd;

    let ibrs = if intel && cap(c.arch, 1) {
        Ibrs::Enhanced
    } else if !intel && bit(c.ext21_eax, 8) {
        Ibrs::Automatic
    } else if c.retpoline && retpoline_is_enough(c) {
        Ibrs::Retpoline
    } else if intel && bit(c.leaf7_edx, 26) || !intel && bit(c.ext8_ebx, 14) {
        Ibrs::OnEntry
    } else if c.retpoline {
        // У AMD возвраты — отдельно, ниже.
        if intel {
            gaps.push("a program can steer returns of the kernel when the return stack is empty (Retbleed)");
        }
        Ibrs::Retpoline
    } else {
        gaps.push("branch prediction of the kernel is not isolated from programs (Spectre v2)");
        Ibrs::None
    };
    if intel {
        // Программа не подставляет адреса, но подбирает историю переходов, и
        // косвенный переход ядра идёт по чужой записи предсказателя. BHI_NO —
        // бит 20, ITS_NO — 62.
        if ibrs == Ibrs::Enhanced && !bit(c.leaf7_2_edx, 4) && !cap(c.arch, 20) {
            gaps.push("no BHI_DIS_S: branch history of a program reaches the kernel (BHI)");
        }
        const ITS: [u32; 11] =
            [0x55, 0x6a, 0x6c, 0x7d, 0x7e, 0x8c, 0x8d, 0x8e, 0x9e, 0xa5, 0xa7];
        if ibrs == Ibrs::Enhanced && c.family == 6 && ITS.contains(&c.model) && !cap(c.arch, 62) {
            gaps.push("indirect jumps of the kernel can use a wrong prediction (ITS)");
        }
    } else {
        // BTC_NO — 8000_0008 EBX[29], SRSO_NO — 8000_0021 EAX[29]. IBRS
        // предсказания возвратов не закрывает.
        if matches!(c.family, 0x15..=0x18) && !bit(c.ext8_ebx, 29) {
            gaps.push("a program can steer returns of the kernel (Retbleed)");
        }
        if matches!(c.family, 0x17..=0x19) && !bit(c.ext21_eax, 29) {
            gaps.push("a program can steer returns of the kernel (SRSO)");
        }
    }
    let (ibpb, stibp) = if intel {
        (bit(c.leaf7_edx, 26), bit(c.leaf7_edx, 27))
    } else {
        (bit(c.ext8_ebx, 12), bit(c.ext8_ebx, 15))
    };
    if !ibpb {
        gaps.push("no IBPB: a program can steer branch prediction of another one (Spectre v2)");
    }

    let verw = if intel {
        // MDS; TAA — при RTM; MMIO Stale Data; RFDS (ядра Atom).
        let mds = !cap(c.arch, 5);
        let taa = bit(c.leaf7_ebx, 11) && !cap(c.arch, 8);
        let mmio = !(cap(c.arch, 13) && cap(c.arch, 14) && cap(c.arch, 15));
        let rfds = cap(c.arch, 28) && !cap(c.arch, 27);
        let clears = bit(c.leaf7_edx, 10);
        // MMIO без FB_CLEAR — процессор с микрокодом, который не знает о ней
        // или которому она не страшна; очистка буферов им не помешает.
        let needed = mds || taa || mmio || rfds;
        if (mds || taa) && !clears {
            gaps.push("no microcode to clear CPU buffers (MDS, TAA)");
        }
        needed && clears
    } else {
        // TSA (Zen 3 и Zen 4).
        let immune = bit(c.ext21_ecx, 1) && bit(c.ext21_ecx, 2);
        let clears = bit(c.ext21_eax, 5);
        if c.family == 0x19 && !immune && !clears {
            gaps.push("no microcode to clear CPU buffers (TSA)");
        }
        clears && !immune
    };

    if verw && c.smt {
        gaps.push("two programs can share a processor core at the same time: clearing buffers does not separate them (MDS, TSA)");
    }

    Plan {
        ibrs,
        ibpb,
        stibp: stibp && c.smt,
        bhi: ibrs == Ibrs::Enhanced && bit(c.leaf7_2_edx, 4),
        verw,
        // AMD к Meltdown не уязвим.
        kpti: intel && !cap(c.arch, 0),
        gaps,
    }
}
