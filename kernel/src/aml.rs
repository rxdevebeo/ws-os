//! Поиск в байт-коде AML без интерпретатора.

/// SLP_TYPa и SLP_TYPb (выключение) из `Name (_S5, Package () { a, b, … })`:
/// NameOp (0x08), имя (возможно с `\`), PackageOp (0x12), длина пакета, число
/// элементов, затем числа. `table` — DSDT или SSDT целиком: у GCE и EC2 этот
/// объект лежит в SSDT. Имя без NameOp — упоминание, а не объект: поиск идёт
/// дальше.
pub fn s5(table: &[u8]) -> Option<(u8, u8)> {
    const NAME: &[u8] = b"_S5_";
    let body = table.get(36..)?;
    body.windows(NAME.len())
        .enumerate()
        .filter(|&(at, w)| {
            let before = &body[..at];
            w == NAME && (before.ends_with(&[0x08]) || before.ends_with(&[0x08, b'\\']))
        })
        .find_map(|(at, _)| package(&body[at + NAME.len()..]))
}

/// Адрес блока, где прошивка Hyper-V второго поколения называет свободные
/// диапазоны адресов ([`gaps`]) и место поколения машины ([`generation`]):
/// [`BLOCK`] байт словами по 32 бита. Диапазоны отдаёт устройствам метод
/// `\_SB.VMOD._INI`, поколение — `\_SB.GENC.ADDR`, а блок — `OperationRegion (BIOS, SystemMemory, …)`,
/// поля которого начинаются с `MG2B`, `MG2L`, `HMIB`, `HMIL`, `GCAL`, `GCAH`. Иная
/// раскладка — `None`.
#[cfg(any(test, feature = "vmbus"))]
pub fn hyperv_block(table: &[u8]) -> Option<u64> {
    // ExtOpPrefix OpRegionOp, имя, SystemMemory, DWordConst.
    const REGION: &[u8] = b"\x5b\x80BIOS\0\x0c";
    // Имя области, доступ словами, поля по 32 бита.
    const FIELDS: &[u8] = b"BIOS\x01MG2B\x20MG2L\x20HMIB\x20HMIL\x20GCAL\x20GCAH\x20";
    let body = table.get(36..)?;
    let at = body.windows(REGION.len()).position(|w| w == REGION)? + REGION.len();
    let address = u32::from_le_bytes(body.get(at..at + 4)?.try_into().ok()?);
    let rest = body.get(at + 4..)?;
    // Поля объявлены сразу за областью: длина (число с кодом), FieldOp, длина.
    let near = rest.get(..rest.len().min(FIELDS.len() + 16))?;
    near.windows(FIELDS.len()).any(|w| w == FIELDS).then_some(u64::from(address))
}

/// Длина блока [`hyperv_block`].
#[cfg(any(test, feature = "vmbus"))]
pub const BLOCK: usize = 24;

/// Физический адрес 16 байт поколения машины из блока [`hyperv_block`].
#[cfg(any(test, feature = "vmbus"))]
pub fn generation(block: &[u8; BLOCK]) -> Option<u64> {
    let address = u64::from_le_bytes(*block.last_chunk()?);
    (address != 0).then_some(address)
}

/// Начало и длина свободных диапазонов из блока [`hyperv_block`]: ниже 4 ГиБ (в
/// байтах) и выше (в мебибайтах). `None` — диапазона нет или он невозможен.
#[cfg(any(test, feature = "drv-netvsc"))]
pub fn gaps(block: &[u8; BLOCK]) -> [Option<(u64, u64)>; 2] {
    let word = |i: usize| {
        let b = [block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]];
        u64::from(u32::from_le_bytes(b))
    };
    let low = (word(0), word(1));
    let high = (word(2) << 20, word(3) << 20);
    let good = |(start, len): (u64, u64), from: u64, end: u64| {
        (len != 0 && start >= from && start + len <= end).then_some((start, len))
    };
    [good(low, 1 << 20, 1 << 32), good(high, 1 << 32, 1 << 52)]
}

/// Где у VMware лежит адрес поколения машины. Метод `ADDR` собирает его из
/// полей `GENL` и `GENH` области `EREG` — это регистры, а начало области лежит в
/// поле `ECFG` области `OEMD`, адрес которой прошивка вписывает в таблицу.
#[derive(Debug, PartialEq)]
pub struct Vmware {
    /// Физический адрес числа (32 бита) — начала регистров.
    pub base: u64,
    /// Смещение регистра `GENL`; `GENH` — следом.
    pub register: u64,
}

/// Разбирает DSDT VMware; иная раскладка — `None`.
pub fn vmware(table: &[u8]) -> Option<Vmware> {
    // ExtOpPrefix OpRegionOp, имя, SystemMemory, начало: DWordConst или имя.
    const OEMD: &[u8] = b"\x5b\x80OEMD\0\x0c";
    const EREG: &[u8] = b"\x5b\x80EREG\0ECFG\x0c";
    let body = table.get(36..)?;
    let after = |what: &[u8]| {
        let at = body.windows(what.len()).position(|w| w == what)?;
        let number = body.get(at + what.len()..)?.first_chunk()?;
        Some(u64::from(u32::from_le_bytes(*number)))
    };
    let (oem, size) = (after(OEMD).filter(|&a| a != 0)?, after(EREG)?);
    let base = oem + field(body, b"OEMD", b"ECFG")?;
    let register = field(body, b"EREG", b"GENL")?;
    let next = field(body, b"EREG", b"GENH")?;
    (next == register + 4 && next + 4 <= size).then_some(Vmware { base, register })
}

/// Адрес 16 байт поколения из регистров `GENL` и `GENH`: младший бит — устройство
/// включено, биты 1–3 не значат ничего.
pub fn vmware_generation(low: u32, high: u32) -> Option<u64> {
    let address = u64::from(high) << 32 | u64::from(low & !0xF);
    (low & 1 != 0 && address != 0).then_some(address)
}

/// Смещение поля `name` (32 бита, по границе байта) в области `region`.
fn field(body: &[u8], region: &[u8; 4], name: &[u8; 4]) -> Option<u64> {
    // ExtOpPrefix FieldOp, длина, имя области, доступ, поля.
    let lists = body.windows(2).enumerate().filter(|(_, w)| w == b"\x5b\x81");
    lists.filter_map(|(at, _)| {
        let list = content(body.get(at + 2..)?)?.strip_prefix(region)?;
        offset_in(list.get(1..)?, name)
    })
    .next()
}

fn offset_in(mut list: &[u8], name: &[u8; 4]) -> Option<u64> {
    let mut bits = 0u64;
    loop {
        let (&first, rest) = list.split_first()?;
        // ReservedField — нуль и длина в битах; доступ и соединения не нужны.
        let (found, sized) = match first {
            0 => (false, rest),
            b'A'..=b'Z' | b'_' => (list.starts_with(name), list.get(4..)?),
            _ => return None,
        };
        let (len, taken) = length(sized)?;
        if found {
            return (len == 32 && bits % 8 == 0).then_some(bits / 8);
        }
        bits += len as u64;
        list = sized.get(taken..)?;
    }
}

/// PkgLength и сколько байт он занял: старшие два бита первого байта — число
/// следующих байтов, в них — старшие разряды длины.
fn length(p: &[u8]) -> Option<(usize, usize)> {
    let lead = *p.first()?;
    let extra = usize::from(lead >> 6);
    let mut len = usize::from(lead & if extra == 0 { 0x3F } else { 0x0F });
    for (i, &b) in p.get(1..1 + extra)?.iter().enumerate() {
        len |= usize::from(b) << (4 + 8 * i);
    }
    Some((len, 1 + extra))
}

/// Содержимое с длиной впереди: она считает и свои байты. Дальше — чужие байты
/// таблицы.
fn content(p: &[u8]) -> Option<&[u8]> {
    let (len, taken) = length(p)?;
    p.get(..len)?.get(taken..)
}

/// Первые два числа пакета; второго может не быть.
fn package(p: &[u8]) -> Option<(u8, u8)> {
    if *p.first()? != 0x12 {
        return None;
    }
    let p = content(p.get(1..)?)?;
    let (&count, mut p) = p.split_first()?;
    // Zero, One, ByteConst, WordConst, DWordConst; SLP_TYP — три младших бита.
    let mut value = || -> Option<u8> {
        let (v, len) = match *p.first()? {
            v @ (0x00 | 0x01) => (v, 1),
            0x0A => (*p.get(1)?, 2),
            0x0B => (*p.get(1)?, 3),
            0x0C => (*p.get(1)?, 5),
            _ => return None,
        };
        p = p.get(len..)?;
        Some(v & 7)
    };
    match count {
        0 => None,
        1 => Some((value()?, 0)),
        _ => Some((value()?, value()?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn table(body: &[u8]) -> Vec<u8> {
        [&[0; 36], body].concat()
    }

    /// Куски настоящих таблиц, снятых 23 декабря 2026.
    #[test]
    fn clouds_keep_s5_in_ssdt() {
        // GCE c3-standard-4: рядом `_S3` и `_S4` с другими числами.
        let c3 = b"\x10\x27\\\0\x08_S3_\x12\x06\x04\x01\x01\0\0\x08_S4_\x12\x06\x04\0\0\0\0\
            \x08_S5_\x12\x06\x04\0\0\0\0\x10\x40\x0c\\\x2f\x03_SB_PCI";
        assert_eq!(s5(&table(c3)), Some((0, 0)));
        // GCE e2-small.
        let e2 = b"\x08_S4_\x12\x08\x04\x0a\0\x0a\0\0\0\x08_S5_\x12\x06\x04\0\0\0\0\x10\x40\x0c";
        assert_eq!(s5(&table(e2)), Some((0, 0)));
        // EC2 m7i-flex.large.
        let ec2 = b"\x06\x0a\x06\0\0\x08_S5_\x12\x06\x04\0\0\0\0\x10\x85\x51\x01_SB_";
        assert_eq!(s5(&table(ec2)), Some((0, 0)));
    }

    /// Начало DSDT и границы, снятые на Azure (`Standard_D2s_v5`) 30 декабря
    /// 2026: Linux назвал там 0x40000000–0xfed3ffff и 0xfc0000000–0xfffffffff.
    #[test]
    fn hyper_v_names_its_free_addresses() {
        let azure = b"\x5b\x80BIOS\0\x0c\0\x90\xf8\x3f\x0a\xff\x5b\x81\x41\x06BIOS\x01MG2B\x20\
            MG2L\x20HMIB\x20HMIL\x20GCAL\x20GCAH\x20PCNT\x20";
        let whole = table(azure);
        assert_eq!(hyperv_block(&whole), Some(0x3ff8_9000));
        for n in 0..whole.len() - 5 {
            assert_eq!(hyperv_block(&whole[..n]), None, "{n}");
        }
        // Поля в другом порядке, другой ширины или далеко от области.
        let swapped = b"\x5b\x80BIOS\0\x0c\0\x90\xf8\x3f\x0a\xff\x5b\x81\x41\x06BIOS\x01MG2L\x20MG2B\x20";
        assert_eq!(hyperv_block(&table(swapped)), None);
        let far = [&azure[..14], &[0; 20], &azure[14..]].concat();
        assert_eq!(hyperv_block(&table(&far)), None);
        assert_eq!(hyperv_block(&table(b"MG2B HMIB")), None);

        let block = |w: [u32; 4]| -> [u8; BLOCK] {
            let words = [w[0], w[1], w[2], w[3], 0x3ff8_a000, 1];
            words.map(u32::to_le_bytes).concat().try_into().unwrap()
        };
        assert_eq!(generation(&block([0; 4])), Some(0x1_3ff8_a000));
        assert_eq!(generation(&[0; BLOCK]), None);
        let azure = block([0x4000_0000, 0xbed4_0000, 0xfc00, 0x400]);
        let (low, high) = ((0x4000_0000, 0xbed4_0000), (0xf_c000_0000, 0x4000_0000));
        assert_eq!(gaps(&azure), [Some(low), Some(high)]);
        assert_eq!(gaps(&block([0, 0, 0xfc00, 0x400])), [None, Some(high)]);
        assert_eq!(gaps(&block([0; 4])), [None, None]);
        // За пределами адресов, и верхний диапазон ниже 4 ГиБ.
        assert_eq!(gaps(&block([0xffff_ffff, 2, 0xffff_ffff, 0x10])), [None, None]);
        assert_eq!(gaps(&block([0x1000, 0x1000, 0xfff, 0x10])), [None, None]);
    }

    /// Куски DSDT прошивки VMware Workstation, снятые 31 декабря 2026: адрес области
    /// `OEMD` прошивка впишет вместо 0x12345678.
    #[test]
    fn vmware_keeps_the_generation_behind_registers() {
        const OEMD: &[u8] = b"\x5b\x80OEMD\0\x0c\x78\x56\x34\x12\x0c\x10\x34\0\x01\x5b\x81\x3eOEMD\0\
            \0\x40\x12CCAP\x20ECFG\x20VMGC@\x10LDDV\x20POSC\x20SIOC\x20NVDM\x20NVDH\x10\0\x10MSHD\x20ECFP\x20";
        const EREG: &[u8] = b"\x5b\x80EREG\0ECFG\x0c\0\xc0\x02\0\x5b\x81\x45\x0aEREG\x03\0\x40\x50DCFI\x20DSLI\x20\
            \0\x40\x04HPST\x20HPCM\x20HPSL\x20\0\x40\x22QSTA\x20QCMD\x20QQUA\x20QDAT\x20\0\x40\x91ACKW\x20\
            \0\x40\xe5VVTB\x20VVTS\x20GENL\x20GENH\x20DBDF\x20DNAM\x40\x10\0\x40\x0eCPUB\x20\0\x20PCST\x20\
            \0\x40\x52AIOB\x20AIOS\x20EMNA\x40\x04ELNG\x40\x04ELNX\x40\x04EPCS\x08\0\x88\x71\x15LDST\x01\0\x1f";
        let whole = table(&[OEMD, b"\x08TOOS\0", EREG].concat());
        let want = Vmware { base: 0x1234_5678 + 0x28, register: 0x408 };
        assert_eq!(vmware(&whole), Some(want));
        for n in 0..whole.len() {
            assert_eq!(vmware(&whole[..n]), None, "{n}");
        }
        let changed = |from: &[u8], to: &[u8]| {
            let mut t = whole.clone();
            let at = t.windows(from.len()).position(|w| w == from).unwrap();
            t[at..at + to.len()].copy_from_slice(to);
            vmware(&t)
        };
        // Нет адреса; поле не в 32 бита; регистры не рядом; область коротка.
        assert_eq!(changed(b"\x78\x56\x34\x12", &[0; 4]), None);
        assert_eq!(changed(b"GENL\x20", b"GENL\x10"), None);
        assert_eq!(changed(b"GENH\x20", b"GENX\x20"), None);
        assert_eq!(changed(b"ECFG\x0c\0\xc0\x02", b"ECFG\x0c\x0c\x04\0"), None);

        assert_eq!(vmware_generation(0xbfee_d001, 0), Some(0xbfee_d000));
        assert_eq!(vmware_generation(0x0000_1001, 1), Some(0x1_0000_1000));
        // Выключено; включено, но адреса нет.
        assert_eq!(vmware_generation(0xbfee_d000, 0), None);
        assert_eq!(vmware_generation(1, 0), None);
    }

    #[test]
    fn every_way_to_write_a_number() {
        for (body, want) in [
            (&b"\x08_S5_\x12\x08\x04\x0a\x05\x0a\x06\0\0"[..], (5, 6)),
            (b"\x08\\_S5_\x12\x06\x04\x01\0\0\0", (1, 0)),
            (b"\x08_S5_\x12\x0a\x04\x0b\x07\0\x0b\x02\0\0\0", (7, 2)),
            (
                b"\x08_S5_\x12\x0e\x04\x0c\x05\0\0\0\x0c\x05\0\0\0\0\0",
                (5, 5),
            ),
            (b"\x08_S5_\x12\x48\0\x04\x0a\x05\x01\0\0", (5, 1)),
            // Один элемент — и таблица кончилась.
            (b"\x08_S5_\x12\x04\x01\x0a\x05", (5, 0)),
            // За пакетом из одного элемента — чужое число.
            (b"\x08_S5_\x12\x04\x01\x0a\x05\x0a\x07", (5, 0)),
        ] {
            assert_eq!(s5(&table(body)), Some(want), "{body:x?}");
        }
    }

    /// Упоминание имени в методе до самого объекта поиску не мешает.
    #[test]
    fn a_mention_is_not_the_object() {
        let both = b"\x14\x0c_PTS\x01\xa0\x05_S5_\x12\x08_S5_\x12\x07\x04\x0a\x05\0\0\0";
        assert_eq!(s5(&table(both)), Some((5, 0)));
        assert_eq!(s5(&table(b"\xa0\x05_S5_\x12\x06\x04\x01\x01\0\0")), None);
    }

    #[test]
    fn damaged_tables_are_refused() {
        let whole = table(b"\x08_S5_\x12\x4a\0\x02\x0c\x05\0\0\0\x0a\x05");
        assert_eq!(s5(&whole), Some((5, 5)));
        for n in 0..whole.len() {
            assert_eq!(s5(&whole[..n]), None, "{n}");
        }
        // Элементов объявлено два, а в пакете один: второй — не за пакетом.
        assert_eq!(s5(&table(b"\x08_S5_\x12\x04\x02\x0a\x05\x0a\x07")), None);
        // Длина больше таблицы и пакет без элементов.
        assert_eq!(s5(&table(b"\x08_S5_\x12\x3f\x02\x0a\x05\x0a\x07")), None);
        assert_eq!(s5(&table(b"\x08_S5_\x12\x02\0\x0a\x05")), None);
        assert_eq!(s5(&table(b"\x08_S5_\x0a\x05")), None);
        assert_eq!(s5(&table(b"\x08_S5_\x12\x06\x04\x70\x01")), None);
    }
}
