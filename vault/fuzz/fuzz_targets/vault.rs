//! Хранилище секретов: файл тома с чужим ключом или повреждением не
//! открывается и не паникует, `seal`/`open` сходятся, разбор текста пропускает
//! испорченные строки, а `encode`/`decode` возвращают те же значения и сброс.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_vault::{
    Entry, MAX_ENTRIES, MAX_VALUE, aead, decode, digest, ed25519_public, ed25519_verify, encode,
    open_file, resolve, seal_file, valid_name,
};

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn u8(&mut self) -> u8 {
        let b = self.bytes.get(self.at).copied().unwrap_or(0);
        self.at = self.at.saturating_add(1).min(self.bytes.len());
        b
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for b in &mut out {
            *b = self.u8();
        }
        out
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.at.saturating_add(n).min(self.bytes.len());
        let s = &self.bytes[self.at..end];
        self.at = end;
        s
    }
}

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    let key: [u8; 32] = r.array();
    let nonce: [u8; 12] = r.array();
    let aad_len = usize::from(r.u8()) % 32;
    let aad = r.take(aad_len);
    let sealed_len = usize::from(r.u16()) % 512;
    let sealed = r.take(sealed_len);

    if let Some(opened) = aead::open(&key, &nonce, aad, sealed) {
        assert_eq!(opened.len() + 16, sealed.len());
        assert_eq!(aead::seal(&key, &nonce, aad, &opened), sealed);
    }

    let plaintext_len = usize::from(r.u16()) % 512;
    let plaintext = r.take(plaintext_len);
    let sealed = aead::seal(&key, &nonce, aad, plaintext);
    assert_eq!(
        aead::open(&key, &nonce, aad, &sealed).as_deref(),
        Some(plaintext)
    );

    let file = seal_file(&key, &nonce, plaintext);
    let opened = open_file(&key, &file).expect("own vault file opens");
    assert_eq!(&opened[..], plaintext);

    // Любые байты как файл тома: ошибка, не паника.
    let _ = open_file(&key, data);

    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let (entries, reset) = decode(text);
    assert!(entries.len() <= MAX_ENTRIES);
    for entry in &entries {
        assert!(valid_name(&entry.program));
        assert!(valid_name(&entry.name));
        assert!(entry.value.len() <= MAX_VALUE);
    }
    for (i, a) in entries.iter().enumerate() {
        for b in &entries[i + 1..] {
            assert!(!(a.program == b.program && a.name == b.name));
        }
    }
    let text = encode(reset.as_deref(), &entries);
    let (again, reset_again) = decode(text.as_str());
    assert_eq!(again, entries);
    assert_eq!(reset_again, reset);

    if valid_name(text.as_str()) {
        assert!(!text.is_empty());
        assert!(text.len() <= 64);
        assert!(!text.starts_with('.'));
        assert!(text.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        }));
    }

    // Старшинство значения консоли над образом.
    let image_len = usize::from(r.u8()) % 32;
    let image = r.take(image_len);
    let value_len = usize::from(r.u8()) % 32;
    let value = r.take(value_len).to_vec();
    let base = if r.u8() & 1 == 0 {
        digest(Some(image))
    } else {
        Some(r.array::<32>())
    };
    let console = Entry {
        program: "p".into(),
        name: "n".into(),
        value,
        base,
        set_unix: 0,
    };
    let got = resolve(Some(image), Some(&console));
    let want = if console.base == digest(Some(image)) {
        Some(&console.value[..])
    } else {
        Some(image)
    };
    assert_eq!(got, want);

    let public_key: [u8; 32] = r.array();
    let signature: [u8; 64] = r.array();
    let _ = ed25519_public(&public_key);
    let _ = ed25519_verify(&public_key, data, &signature);
});
