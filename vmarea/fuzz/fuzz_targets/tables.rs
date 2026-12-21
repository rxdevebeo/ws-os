//! Таблицы страниц против модели (`wsos_vmarea::check_tables::run`).
//! `tools/fuzz.sh tables 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_vmarea::check_tables::run(data));
