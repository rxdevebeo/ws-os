//! HTTP/2 на краю: кадры клиента в произвольном порядке, перевод потоков в
//! запросы HTTP/1.1 и их сверка со строгим разбором `wsos_http1`
//! (`wsos_h2::check::run`). `tools/fuzz.sh h2 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_h2::check::run(data));
