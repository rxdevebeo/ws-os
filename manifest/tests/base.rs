use wsos_manifest::base::{Base, Runtime, parse};

#[test]
fn runtimes_and_profiles() {
    let bun = Runtime { name: "bun", version: "1.4.5", revision: 3 };
    let php = Runtime { name: "php", version: "8.4.29", revision: 1 };
    assert_eq!(
        parse(b"bun 1.4.5 r3\nphp 8.4.29 r1\nprofiles 1\n"),
        Base { runtimes: vec![bun, php], profiles: Some(1) }
    );
}

/// Файл приходит с выпуском: чужие строки и байты до консоли не доходят.
#[test]
fn garbage_is_skipped() {
    assert_eq!(parse(b"\xff\xfe"), Base::default());
    assert_eq!(
        parse(b"bun 1.4.5\nbun 1.4.5 3\nbun 1.4\x1b[31m r3\n r3\nbun  r3\nprofiles x\nprofiles 1 2\n"),
        Base::default()
    );
}
