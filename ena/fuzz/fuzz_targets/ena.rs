//! Очереди ENA против устройства, которое пишет что угодно
//! (`wsos_ena::check::run`). `tools/fuzz.sh ena 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wsos_ena::check::run(data);
});
