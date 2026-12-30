//! Меры против спекулятивных атак по процессорам облаков.
use wsos_manifest::speculation::{Cpu, Ibrs, Vendor, plan};

const NONE: Cpu = Cpu {
    vendor: Vendor::Intel,
    family: 6,
    model: 0x55,
    leaf7_ebx: 0,
    leaf7_edx: 0,
    leaf7_2_edx: 0,
    arch: 0,
    ext8_ebx: 0,
    ext21_eax: 0,
    ext21_ecx: 0,
    smt: false,
    retpoline: true,
};
/// SPEC_CTRL (IBRS, IBPB), STIBP, MD_CLEAR.
const INTEL_MICROCODE: u32 = 1 << 26 | 1 << 27 | 1 << 10;

#[test]
fn skylake_needs_everything() {
    let cpu = Cpu { leaf7_edx: INTEL_MICROCODE, ..NONE };
    let p = plan(&cpu);
    assert!(p.kpti && p.verw && p.ibpb && !p.stibp);
    assert_eq!((p.ibrs, p.gaps.len()), (Ibrs::OnEntry, 0));
    // Соседний поток ядра видит буферы, пока их не очистили.
    let p = plan(&Cpu { smt: true, ..cpu });
    assert!(p.stibp && p.gaps.len() == 1 && p.gaps[0].contains("share a processor core"), "{:?}", p.gaps);
}

#[test]
fn unknown_processor_is_vulnerable() {
    for vendor in [Vendor::Intel, Vendor::Other] {
        let p = plan(&Cpu { vendor, ..NONE });
        assert!(p.kpti && !p.verw && !p.ibpb);
        // Регистра IBRS нет — остаются заглушки, если ядро с ними собрано.
        assert_eq!(p.ibrs, Ibrs::Retpoline);
        assert!(p.gaps.len() == 3 && p.gaps[0].contains("Retbleed"), "{:?}", p.gaps);
        let p = plan(&Cpu { vendor, retpoline: false, ..NONE });
        assert_eq!((p.ibrs, p.gaps.len()), (Ibrs::None, 3));
        assert!(p.gaps[0].contains("not isolated"), "{:?}", p.gaps);
    }
}

#[test]
fn ice_lake_is_fixed_in_silicon() {
    // RDCL_NO, IBRS_ALL, MDS_NO, TAA_NO, но MMIO Stale Data и ITS — есть.
    let arch = 1 | 1 << 1 | 1 << 5 | 1 << 8;
    let cpu = Cpu { model: 0x6a, leaf7_edx: INTEL_MICROCODE, leaf7_2_edx: 1 << 4, arch, ..NONE };
    let p = plan(&cpu);
    assert!(!p.kpti && p.verw && p.bhi);
    assert_eq!(p.ibrs, Ibrs::Enhanced);
    assert!(p.gaps.len() == 1 && p.gaps[0].contains("(ITS)"), "{:?}", p.gaps);
    assert!(plan(&Cpu { arch: arch | 1 << 62, ..cpu }).gaps.is_empty());
    // Гость без BHI_DIS_S: если нет и BHI_NO, история переходов видна ядру.
    let old = Cpu { leaf7_2_edx: 0, arch: arch | 1 << 62, ..cpu };
    let p = plan(&old);
    assert!(!p.bhi && p.gaps.len() == 1 && p.gaps[0].contains("(BHI)"), "{:?}", p.gaps);
    assert!(plan(&Cpu { arch: old.arch | 1 << 20, ..old }).gaps.is_empty());
    // Sapphire Rapids: защищён и от MMIO, и от ITS.
    let p = plan(&Cpu { model: 0x8f, arch: arch | 7 << 13, smt: true, ..cpu });
    assert!(!p.verw && p.stibp && p.gaps.is_empty());
}

#[test]
fn amd_generations() {
    let zen2 = Cpu { vendor: Vendor::Amd, family: 0x17, ext8_ebx: 1 << 12 | 1 << 14 | 1 << 15, ..NONE };
    let p = plan(&zen2);
    assert!(!p.kpti && !p.verw && p.ibpb);
    assert_eq!(p.ibrs, Ibrs::OnEntry);
    // Возвраты из функций ядра IBRS не защищает: Retbleed и SRSO.
    assert!(p.gaps.len() == 2 && p.gaps[0].contains("Retbleed") && p.gaps[1].contains("SRSO"), "{:?}", p.gaps);
    assert_eq!(plan(&Cpu { family: 0x19, ext21_eax: 1 << 5, ..zen2 }).gaps, p.gaps[1..]);
    // Дальше — процессоры, которые назвали себя неуязвимыми к ним.
    let amd = Cpu { ext8_ebx: zen2.ext8_ebx | 1 << 29, ext21_eax: 1 << 29, ..zen2 };
    assert!(plan(&amd).gaps.is_empty());
    // Zen 3 без микрокода от TSA и с ним.
    let zen3 = Cpu { family: 0x19, ..amd };
    assert_eq!(plan(&zen3).gaps.len(), 1);
    // Гипервизор не отдал IBRS гостю.
    let hidden = Cpu { ext8_ebx: 1 << 12 | 1 << 29, ..amd };
    let p = plan(&hidden);
    assert_eq!((p.ibrs, p.gaps.len()), (Ibrs::Retpoline, 0));
    assert_eq!(plan(&Cpu { retpoline: false, ..hidden }).gaps.len(), 1);
    assert!(plan(&Cpu { ext21_eax: 1 << 5, ..zen3 }).verw);
    // Zen 4: AutoIBRS.
    let p = plan(&Cpu { ext21_eax: 1 << 5 | 1 << 8 | 1 << 29, ..zen3 });
    assert_eq!((p.ibrs, p.verw, p.gaps.len()), (Ibrs::Automatic, true, 0));
    // Zen 5: TSA в кремнии нет.
    let p = plan(&Cpu { family: 0x1a, ext21_eax: 1 << 8, ext21_ecx: 6, ..amd });
    assert!(!p.verw && p.gaps.is_empty());
}

#[test]
fn before_skylake_retpolines_replace_ibrs() {
    // Haswell с SMEP.
    let haswell = Cpu { model: 0x3c, leaf7_ebx: 1 << 7, leaf7_edx: INTEL_MICROCODE, ..NONE };
    let p = plan(&haswell);
    assert_eq!((p.ibrs, p.gaps.len()), (Ibrs::Retpoline, 0));
    // Остальные меры — прежние.
    assert!(p.kpti && p.verw && p.ibpb && !p.bhi);
    let ibrs = |c: Cpu| plan(&c).ibrs;
    // Ядро собрано без заглушек; гость может переехать; нет SMEP.
    assert_eq!(ibrs(Cpu { retpoline: false, ..haswell }), Ibrs::OnEntry);
    assert_eq!(ibrs(Cpu { arch: 1 << 2, ..haswell }), Ibrs::OnEntry);
    assert_eq!(ibrs(Cpu { leaf7_ebx: 0, ..haswell }), Ibrs::OnEntry);
    // Skylake и новее, неизвестная модель, чужой процессор с тем же номером.
    for model in [0x4e, 0x55, 0x5e, 0x8e, 0x9e, 0xa5, 0xff] {
        assert_eq!(ibrs(Cpu { model, ..haswell }), Ibrs::OnEntry, "{model:#x}");
    }
    assert_eq!(ibrs(Cpu { vendor: Vendor::Other, ..haswell }), Ibrs::OnEntry);
    // Без микрокода заглушки защищают ядро, программы друг от друга — нет.
    let p = plan(&Cpu { leaf7_edx: 0, ..haswell });
    assert_eq!((p.ibrs, p.ibpb), (Ibrs::Retpoline, false));
}
