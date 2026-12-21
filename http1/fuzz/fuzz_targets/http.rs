//! Разбор HTTP/1.1 входной точки: chunked, запросы и ответы, перезапись
//! (`wsos_http1::check::run`). `tools/fuzz.sh http 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_http1::check::run(data));
