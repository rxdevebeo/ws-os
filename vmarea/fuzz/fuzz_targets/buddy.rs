//! Склейка свободных кадров против модели (`wsos_vmarea::check_buddy::run`).
//! `tools/fuzz.sh buddy 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_vmarea::check_buddy::run(data));
