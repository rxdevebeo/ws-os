//! Разбор плана задачи на произвольном входе (`wsos_approval::plan::run`):
//! без паники, принятый план соблюдает правила.
//! `tools/fuzz.sh plan 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_approval::plan::run(data));
