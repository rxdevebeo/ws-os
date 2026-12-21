use wsos_vault::{
    Entry, aead, decode, digest, encode, file_key, open_file, resolve, seal_file, valid_name,
};

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// RFC 8439, 2.8.2: пример AEAD_CHACHA20_POLY1305.
#[test]
fn rfc8439_vector() {
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let key: [u8; 32] = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .try_into()
        .unwrap();
    let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
    let sealed = aead::seal(&key, &nonce, &aad, pt);
    let ct = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6 3dbea45e8ca9671282fafb69da92728b
         1a71de0a9e060b2905d6a5b67ecd3b36 92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
         3ff4def08e4b7a9de576d26586cec64b 6116",
    );
    let tag = unhex("1ae10b594f09e26a7e902ecbd0600691");
    assert_eq!(&sealed[..ct.len()], &ct[..]);
    assert_eq!(&sealed[ct.len()..], &tag[..]);
    assert_eq!(aead::open(&key, &nonce, &aad, &sealed).unwrap(), pt);
    let mut bad = sealed.clone();
    bad[3] ^= 1;
    assert!(aead::open(&key, &nonce, &aad, &bad).is_none());
    assert!(aead::open(&key, &nonce, b"other", &sealed).is_none());
    assert!(aead::open(&key, &nonce, &aad, &sealed[..10]).is_none());
}

fn entry(program: &str, name: &str, value: &[u8], base: Option<[u8; 32]>) -> Entry {
    Entry {
        program: program.into(),
        name: name.into(),
        value: value.to_vec(),
        base,
        set_unix: 1_796_461_470,
    }
}

#[test]
fn file_roundtrip() {
    let entries = vec![
        entry("app", "db_password", b"s3cret\n\x00x", None),
        entry(
            "migrate",
            "db_url",
            b"postgres://u:p@h/db",
            digest(Some(b"old")),
        ),
    ];
    let text = encode(Some("r1"), &entries);
    assert!(
        !text.contains("s3cret"),
        "values are hex in the plaintext, never echoed"
    );
    let key = file_key(&[7; 32]);
    let sealed = seal_file(&key, &[1; 12], text.as_bytes());
    assert!(!sealed.windows(6).any(|w| w == b"s3cret"));
    let opened = open_file(&key, &sealed).unwrap();
    let (back, reset) = decode(core::str::from_utf8(&opened).unwrap());
    assert_eq!(back, entries);
    assert_eq!(reset.as_deref(), Some("r1"));
    assert!(
        open_file(&file_key(&[8; 32]), &sealed).is_err(),
        "another key"
    );
    let mut damaged = sealed.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(open_file(&key, &damaged).is_err());
    assert!(open_file(&key, b"WSOSVLT1short").is_err());
    assert!(open_file(&key, b"").is_err());
    // Отладочный вывод без значения.
    assert!(!format!("{:?}", entries[0]).contains("s3cret"));
}

#[test]
fn image_vs_console() {
    let image = b"from-image".as_slice();
    let e = entry("app", "db_password", b"from-console", digest(Some(image)));
    assert_eq!(
        resolve(Some(image), Some(&e)),
        Some(b"from-console".as_slice())
    );
    // Новый образ поменял значение — действует образ.
    assert_eq!(
        resolve(Some(b"new-image".as_slice()), Some(&e)),
        Some(b"new-image".as_slice())
    );
    // Значение задано, когда в образе его не было; образ его так и не задал.
    let fresh = entry("app", "token", b"t", None);
    assert_eq!(resolve(None, Some(&fresh)), Some(b"t".as_slice()));
    assert_eq!(
        resolve(Some(b"i".as_slice()), Some(&fresh)),
        Some(b"i".as_slice())
    );
    assert_eq!(resolve(None, None), None);
}

#[test]
fn names_and_garbage() {
    assert!(
        valid_name("db_password")
            && valid_name("app.0")
            && !valid_name(".x")
            && !valid_name("A")
            && !valid_name("a/b")
            && !valid_name("")
    );
    let (e, r) = decode(
        "set app x - 1 zz\nset app y - 1 41\nset ../etc y - 1 41\nnonsense\nset app y - 2 42\n",
    );
    assert_eq!(r, None);
    assert_eq!(e.len(), 1);
    assert_eq!(
        (e[0].value.clone(), e[0].set_unix),
        (b"B".to_vec(), 2),
        "a later line for the same name wins"
    );
}
