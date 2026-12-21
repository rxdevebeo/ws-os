//! Разбор PROXY v1/v2 от терминатора и доверенного балансировщика
//! (`wsos_http1::check::proxy`). `tools/fuzz.sh proxy 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_http1::check::proxy(data));
