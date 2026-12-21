//! Реактивный контур на случайных последовательностях операций
//! (`wsos_control::check::run`). `tools/fuzz.sh control 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_control::check::run(data));
