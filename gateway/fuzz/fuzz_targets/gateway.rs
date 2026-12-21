//! Автомат входной точки против модели клиента и программы
//! (`wsos_gateway::check::run`). `tools/fuzz.sh gateway 60` — минута
//! фаззинга; разбор падения — `wsos_gateway::check::explain`
//! (`GATEWAY_INPUT=... cargo test -p wsos-gateway explain -- --nocapture`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wsos_gateway::check::run(data);
});
