//! Загрузчик ELF ядра на произвольных байтах: заголовки, сегменты,
//! `PT_INTERP`, `AT_PHDR` и таблица `RELA` (`wsos_elf::check::run`).
//! `tools/fuzz.sh elf 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_elf::check::run(data));
