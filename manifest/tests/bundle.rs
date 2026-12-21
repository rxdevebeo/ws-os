//! Контейнер и ссылка на слой базы (`wsos_manifest::bundle`).

use wsos_manifest::bundle::{ALIGN, BaseRef, base_in, bundle_len, sections};

/// Контейнер, как его пишет tools/bundle.py.
fn bundle(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut header = b"WSOSBNDL".to_vec();
    header.extend_from_slice(&1u32.to_le_bytes());
    header.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    let mut offset = ALIGN;
    let mut body = Vec::new();
    for (name, data) in parts {
        let mut n = name.as_bytes().to_vec();
        n.resize(16, 0);
        header.extend_from_slice(&n);
        header.extend_from_slice(&offset.to_le_bytes());
        header.extend_from_slice(&(data.len() as u64).to_le_bytes());
        body.push((offset, *data));
        offset += (data.len() as u64).div_ceil(ALIGN) * ALIGN;
    }
    let mut out = vec![0u8; offset as usize];
    out[..header.len()].copy_from_slice(&header);
    for (o, d) in body {
        out[o as usize..o as usize + d.len()].copy_from_slice(d);
    }
    out
}

const HASH: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

#[test]
fn length_is_the_aligned_end_of_the_last_section() {
    let b = bundle(&[("rootfs", &[1u8; 5000]), ("id", b"abc")]);
    assert_eq!(bundle_len(&b), Some(b.len() as u64));
    assert_eq!(b.len() as u64, ALIGN + 2 * ALIGN + ALIGN);
    assert_eq!(sections(&b).unwrap().len(), 2);
    assert_eq!(bundle_len(&bundle(&[])), Some(ALIGN));
    assert_eq!(bundle_len(b"not a bundle"), None);
    // Раздел за пределами u64 — не паника.
    let mut bad = bundle(&[("x", b"1")]);
    bad[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(bundle_len(&bad), None);
}

/// Обрезанный заголовок — `None` на любой длине, без паники: этим разбором
/// ядро читает ramdisk и выпуски (аудит 9 декабря 2026, А4).
#[test]
fn truncated_header_is_rejected() {
    let b = bundle(&[("rootfs", &[1u8; 10]), ("id", b"abc")]);
    let table_end = 16 + 2 * 32;
    for n in 8..table_end {
        assert_eq!(sections(&b[..n]), None, "length {n}");
    }
    assert_eq!(sections(&b[..table_end]).unwrap().len(), 2);
}

/// Разделы в заголовке, поверх друг друга, другая версия, лишние разделы —
/// не контейнер (аудит 2026-12-16, M14).
#[test]
fn odd_layouts_are_rejected() {
    let good = bundle(&[("rootfs", &[1u8; 5000]), ("manifest", b"x"), ("id", b"")]);
    assert_eq!(sections(&good).unwrap().len(), 3);
    let entry = |i: usize| 16 + i * 32;
    let mut in_header = good.clone();
    in_header[entry(1) + 16..entry(1) + 24].copy_from_slice(&100u64.to_le_bytes());
    assert_eq!(sections(&in_header), None);
    let mut overlap = good.clone();
    overlap[entry(1) + 16..entry(1) + 24].copy_from_slice(&(ALIGN + 4096).to_le_bytes());
    assert_eq!(sections(&overlap), None);
    let mut version = good.clone();
    version[8] = 2;
    assert_eq!(sections(&version), None);
    let mut many = good.clone();
    many[12..16].copy_from_slice(&101u32.to_le_bytes());
    assert_eq!(sections(&many), None);
}

#[test]
fn base_reference() {
    let r = BaseRef::parse(format!("{HASH} 12345\n").as_bytes()).unwrap();
    assert_eq!(r.len, 12345);
    assert_eq!(r.sha256[1], 0x11);
    assert_eq!(r.short(), "001122334455");
    for bad in [
        "",
        HASH,
        "00 5",
        &format!("{HASH} x"),
        &format!("{HASH} 0"),
        &format!("{}zz 5", &HASH[..62]),
    ] {
        assert!(BaseRef::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn base_follows_the_bundle() {
    let text = format!("{HASH} 8192");
    let b = bundle(&[("rootfs", b"app"), ("base", text.as_bytes())]);
    let at = b.len() as u64;
    assert_eq!(
        base_in(&b, at + 8192).unwrap().map(|(o, r)| (o, r.len)),
        Some((at, 8192))
    );
    assert!(base_in(&b, at + 100).is_err(), "обрезанная база");
    assert!(base_in(&b, at).is_err(), "базы нет за контейнером");
    let plain = bundle(&[("rootfs", b"all")]);
    assert_eq!(base_in(&plain, plain.len() as u64).unwrap(), None);
    let broken = bundle(&[("base", b"nonsense")]);
    assert!(base_in(&broken, 1 << 20).is_err());
}
