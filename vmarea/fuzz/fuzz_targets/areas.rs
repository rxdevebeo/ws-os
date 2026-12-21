//! Список областей против эталонной модели (`wsos_vmarea::check::run`).
//! `tools/fuzz.sh areas 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_vmarea::check::run(data));
