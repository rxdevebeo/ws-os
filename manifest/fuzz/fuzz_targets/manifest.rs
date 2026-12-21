//! Разбор манифеста на произвольном входе (`wsos_manifest::check::run`):
//! без паники, принятый манифест соблюдает инварианты.
//! `tools/fuzz.sh manifest 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_manifest::check::run(data));
