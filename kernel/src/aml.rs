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
