//! Кадр сигнала: rt_sigreturn с произвольным ucontext, размещение, запись и
//! разбор (`wsos_sigframe::check::run`). `tools/fuzz.sh frame 60`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| wsos_sigframe::check::run(data));
