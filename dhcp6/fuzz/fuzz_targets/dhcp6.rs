//! Клиент DHCPv6 против сервера, который отвечает чем угодно
//! (`wsos_dhcp6::check::run`). `tools/fuzz.sh dhcp6 60` — минута фаззинга.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wsos_dhcp6::check::run(data);
});
