//! `wsos dev report` и формат открытого ключа OpenSSH: разбор произвольного
//! лога не паникует, сводка всегда даёт код 0/1, а открытый ключ переживает
//! `public_line` → `parse_public`; проверка подписи не паникует на чужом тексте.
#![no_main]
#![allow(dead_code)]

#[path = "../../src/openssh.rs"]
mod openssh;
#[path = "../../src/report.rs"]
mod report;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    let summary = report::parse(text);
    let live = report::Live {
        budgets: report::parse_budgets(text),
        volume: report::volume_fill(text),
    };
    let (out, code) = report::render(&summary, Some(&live));
    assert!(code <= 1);
    assert!(!out.is_empty());
    let _ = report::render(&summary, None);
    let _ = report::parse_budgets(text);
    let _ = report::volume_fill(text);

    if let Ok(key) = openssh::parse_public(text) {
        let line = openssh::public_line(&key, "fuzz");
        assert_eq!(openssh::parse_public(&line), Ok(key));
        assert!(openssh::fingerprint(&key).starts_with("SHA256:"));
    }

    let key = [0u8; 32];
    let _ = openssh::verify(text, &key, "wsos-release", data);
});
