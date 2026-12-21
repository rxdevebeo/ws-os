//! Враждебный диск: любые байты метаданных при печати, которая сходится
//! всегда. Разбор, чтение, изменения и фиксация — ошибка или работа, но не
//! паника и не бесконечный обход.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/hostile/mod.rs"]
mod hostile;

fuzz_target!(|data: &[u8]| hostile::run(data));
