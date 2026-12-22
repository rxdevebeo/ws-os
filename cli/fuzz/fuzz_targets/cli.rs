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
    // Ответ `metrics` — пары «имя значение» по строке.
    let metrics: std::collections::BTreeMap<String, String> = text
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
    let live = report::Live {
        budgets: report::parse_budgets(text),
        volume: report::volume_fill(&metrics),
    };
    let (out, code) = report::render(&summary, Some(&live));
    assert!(code <= 1);
    assert!(!out.is_empty());
    let _ = report::render(&summary, None);
    let _ = report::parse_budgets(text);
    if let Some((used, total)) = report::volume_fill(&metrics) {
        assert_eq!(metrics["vol_used_blocks"].parse(), Ok(used));
        assert_eq!(metrics["vol_blocks"].parse(), Ok(total));
    }

    if let Ok(key) = openssh::parse_public(text) {
        assert!(openssh::key_fingerprint(&key).starts_with("SHA256:"));
        // Обычный ключ переживает `public_line`; у аппаратного другая строка.
        if key.blob() == openssh::public_blob(&key.key) {
            let line = openssh::public_line(&key.key, "fuzz");
            let back = openssh::parse_public(&line).expect("public_line");
            assert_eq!((back.key, back.blob()), (key.key, key.blob()));
            assert_eq!(
                openssh::fingerprint(&key.key),
                openssh::key_fingerprint(&key)
            );
        }
    }

    let key = wsos_manifest::keys::Key::admin([0u8; 32], "fuzz");
    let _ = openssh::verify(text, &key, "wsos-release", data);
});
