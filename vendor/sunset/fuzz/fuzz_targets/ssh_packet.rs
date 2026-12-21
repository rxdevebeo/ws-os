//! Разбор одного пакета SSH (`sunset::sshwire::packet_from_bytes`) — все типы
//! сообщений, включая запросы входа с каждым видом проверки. Первый байт
//! выбирает контекст разбора. `tools/fuzz.sh ssh-packet 60`.

#![no_main]

use sunset::packets::ParseContext;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, payload)) = data.split_first() else { return };
    let mut ctx = ParseContext::new();
    ctx.seen_unknown = mode & 1 != 0;
    let _ = sunset::sshwire::packet_from_bytes(payload, &ctx);
});
