//! Дерево файлов: операции и разбор cpio (`wsos_tmpfs::check::run`).
//! `tools/fuzz.sh tree 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_tmpfs::check::run(data));
