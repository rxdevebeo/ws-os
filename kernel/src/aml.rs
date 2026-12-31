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

/// Первые два числа пакета; второго может не быть.
fn package(p: &[u8]) -> Option<(u8, u8)> {
    if *p.first()? != 0x12 {
        return None;
    }
    // PkgLength: старшие два бита первого байта — число следующих байтов, в
    // них — старшие разряды длины. Длина считает и сами эти байты.
    let lead = *p.get(1)?;
    let extra = usize::from(lead >> 6);
    let mut len = usize::from(lead & if extra == 0 { 0x3F } else { 0x0F });
    for (i, &b) in p.get(2..2 + extra)?.iter().enumerate() {
        len |= usize::from(b) << (4 + 8 * i);
    }
    // Дальше пакета — чужие байты таблицы.
    let p = p.get(1..)?.get(..len)?.get(1 + extra..)?;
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
