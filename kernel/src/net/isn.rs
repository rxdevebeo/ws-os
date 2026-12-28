//! Начальные номера TCP по RFC 6528 (находка 15):
//! ISN = M + F(локальный адрес, локальный порт, удалённый адрес, удалённый порт, секрет),
//! где M — таймер с шагом 4 мкс, а F — ключевая псевдослучайная функция.
//!
//! Раньше номер давал PCG32 smoltcp с зерном от TSC: по нескольким номерам
//! своих соединений состояние восстанавливается, и номера чужих соединений
//! (а с ними — подмена сегментов вслепую) предсказуемы. Теперь номер для
//! другой четвёрки адресов без секрета не вычислить, а таймер M сохраняет
//! рост номеров для одной четвёрки (повторное соединение с тем же портом не
//! путается со старыми сегментами).
//!
//! F — первые 4 байта потока ChaCha20 с ключом-секретом и nonce из четвёрки
//! (IPv4: 4 + 2 + 4 + 2 = 12 байт — ровно nonce). Четвёрка IPv6 — 36 байт,
//! три nonce: ключ следующего шага — первые 32 байта потока предыдущего, а
//! первого — второй секрет. Секреты — по 32 байта из генератора ядра (`rng`)
//! при старте сети.

use crate::sync::IrqMutex;
use crate::{rng, time};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use smoltcp::wire::{IpAddress, IpEndpoint};

/// Секреты для IPv4 и IPv6.
static SECRET: IrqMutex<[[u8; 32]; 2]> = IrqMutex::new("tcp isn secret", [[0; 32]; 2]);
/// Свои секреты SYN cookies: номер-cookie не связан с ISN обычных соединений.
static COOKIE_SECRET: IrqMutex<[[u8; 32]; 2]> = IrqMutex::new("syn cookie secret", [[0; 32]; 2]);

/// Берёт секрет из генератора и подключает функцию к smoltcp. Без источника
/// энтропии (`rng` не готов) — секрет из TSC: номера не хуже прежних, и в лог
/// идёт предупреждение.
pub fn init() {
    let mut secret = [[0u8; 32]; 2];
    if rng::fill(secret.as_flattened_mut()).is_err() {
        for chunk in secret.as_flattened_mut().as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&time::rdtsc().to_le_bytes());
        }
        log!(
            "net",
            "WARNING: no entropy source, TCP initial sequence numbers are predictable"
        );
    }
    *SECRET.lock() = secret;
    // Cookie с угадываемым секретом — соединение с подменённого адреса без
    // рукопожатия: без генератора SYN cookies выключены (аудит 2026-12-14,
    // п. 1.7), порт под флудом просто сбрасывает давние полуоткрытые.
    let cookies = rng::fill(secret.as_flattened_mut()).is_ok();
    *COOKIE_SECRET.lock() = secret;
    secret.as_flattened_mut().fill(0);
    if cookies {
        let _ = smoltcp::socket::tcp::set_syn_cookies(smoltcp::socket::tcp::SynCookies {
            make: cookie_make,
            check: cookie_check,
        });
    } else {
        log!("net", "WARNING: no entropy source: SYN cookies are off");
    }
    let _ = smoltcp::socket::tcp::set_isn_generator(isn);
    let _ = smoltcp::socket::tcp::set_syn_drop_policy(super::tcp::syn_drop_policy);
    let _ = smoltcp::socket::tcp::set_state_hook(super::tcp::state_changed);
}

fn isn(local: IpEndpoint, remote: IpEndpoint) -> u32 {
    let m = (time::uptime_us() / 4) as u32;
    m.wrapping_add(keyed(&SECRET.lock(), local, remote))
}

/// SYN cookies (FAILURES С5, как у Linux): номер SYN-ACK несёт всё, что
/// нужно, чтобы принять соединение по ACK без хранимого SYN.
/// Биты 0–1 — номер MSS в [`COOKIE_MSS`], 2 — чётность счётчика времени (шаг
/// 64 с: cookie действует 64–128 с, то есть счётчик — нынешний или прошлый),
/// 3–31 — ключевая функция от четвёрки адресов, ISN клиента, всего счётчика и
/// номера MSS. Без секрета подобрать номер для чужой четвёрки — 1 из 2^29
/// (прежде счётчик занимал 5 битов и оставлял 2^25: аудит 2026-12-21, С-4).
const COOKIE_HASH: u32 = !0x7;
const COOKIE_MSS: [u16; 4] = [536, 1220, 1440, 1460];
const COOKIE_PERIOD_S: u64 = 64;

/// Когда выдан последний cookie (мкс от загрузки; 0 — не выдавались).
static LAST_COOKIE_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Порты, которым cookie выдавались с загрузки: ACK на остальные (SSH, порты
/// программ) проверки не стоят.
static ISSUED: [core::sync::atomic::AtomicU64; 1024] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 1024];

/// Сколько cookie выдал порт с загрузки: по этому счёту он решает, кончился ли
/// его флуд. Без блокировки: счёт растёт на каждый поддельный SYN. Порты,
/// равные по модулю 1024, делят счётчик: флуд на один продлит режим другого.
static SENT: [core::sync::atomic::AtomicU64; 1024] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 1024];

fn sent(port: u16) -> &'static core::sync::atomic::AtomicU64 {
    &SENT[usize::from(port) % SENT.len()]
}

pub fn cookies_sent(port: u16) -> u64 {
    sent(port).load(core::sync::atomic::Ordering::Relaxed)
}

/// `salt` — счётчик времени и номер MSS: подменить MSS в номере нельзя.
/// Ключ четвёрки выводится из секрета и данных SYN отдельным блоком.
fn cookie_hash(local: IpEndpoint, remote: IpEndpoint, client_isn: u32, salt: u32) -> u32 {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&client_isn.to_le_bytes());
    nonce[4..8].copy_from_slice(&salt.to_le_bytes());
    let mut keys = [[0u8; 32]; 2];
    // Нужен один ключ: у IPv4 — первый, у IPv6 — второй (`keyed`).
    let i = usize::from(matches!(local.addr, IpAddress::Ipv6(_)));
    keys[i] = stream(&COOKIE_SECRET.lock()[i], &nonce);
    let h = keyed(&keys, local, remote);
    keys.as_flattened_mut().fill(0);
    h
}

fn issued(port: u16) -> bool {
    ISSUED[usize::from(port / 64)].load(core::sync::atomic::Ordering::Relaxed) & (1 << (port % 64))
        != 0
}

fn cookie_make(local: IpEndpoint, remote: IpEndpoint, client_isn: u32, mss: u16) -> Option<u32> {
    // Соседу, чья доля порта занята, отказ не обойти и через cookie.
    // Порту, закрытому для этого клиента, нужен обычный отказ: номер выдал бы,
    // что порт занят.
    if !super::tcp::cookie_mode(local.port)
        || !super::tcp::has_pool(remote.addr, local.addr, local.port)
        || !super::tcp::may_land(local.port, remote)
    {
        return None;
    }
    let idx = COOKIE_MSS.iter().rposition(|&m| m <= mss).unwrap_or(0) as u32;
    let t = (time::uptime_us() / 1_000_000 / COOKIE_PERIOD_S) as u32;
    crate::metrics::SYN_COOKIES_SENT.inc();
    sent(local.port).fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    ISSUED[usize::from(local.port / 64)].fetch_or(
        1 << (local.port % 64),
        core::sync::atomic::Ordering::Relaxed,
    );
    LAST_COOKIE_US.store(
        time::uptime_us().max(1),
        core::sync::atomic::Ordering::Relaxed,
    );
    Some((cookie_hash(local, remote, client_isn, (t << 2) | idx) & COOKIE_HASH) | ((t & 1) << 2) | idx)
}

fn cookie_check(
    local: IpEndpoint,
    remote: IpEndpoint,
    client_isn: u32,
    cookie: u32,
) -> Option<u16> {
    // Cookie выдаются только в режиме cookie; ACK к ним приходит, пока
    // режим не снят или в срок действия cookie (до двух периодов) после
    // последнего выданного — считать ChaCha20 на каждый чужой ACK к порту
    // без режима потом незачем: один давний флуд иначе включал проверку
    // навсегда (аудит 2026-12-14, п. 1.7).
    let last = LAST_COOKIE_US.load(core::sync::atomic::Ordering::Relaxed);
    if !issued(local.port) {
        return None;
    }
    if !super::tcp::cookie_mode(local.port)
        && (last == 0 || time::uptime_us().saturating_sub(last) > 2 * COOKIE_PERIOD_S * 1_000_000)
    {
        return None;
    }
    let now = (time::uptime_us() / 1_000_000 / COOKIE_PERIOD_S) as u32;
    let t = now.wrapping_sub((now ^ (cookie >> 2)) & 1);
    let hash = cookie_hash(local, remote, client_isn, (t << 2) | (cookie & 3));
    if (hash ^ cookie) & COOKIE_HASH != 0 {
        crate::metrics::SYN_COOKIES_BAD.inc();
        return None;
    }
    crate::metrics::SYN_COOKIES_OK.inc();
    Some(COOKIE_MSS[(cookie & 3) as usize])
}

/// Первые `N` байт потока ChaCha20.
fn stream<const N: usize>(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; N] {
    let mut out = [0u8; N];
    ChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut out);
    out
}

/// F(четвёрка, секрет). Адреса у соединения одного семейства.
fn keyed(secret: &[[u8; 32]; 2], local: IpEndpoint, remote: IpEndpoint) -> u32 {
    let (lp, rp) = (local.port.to_be_bytes(), remote.port.to_be_bytes());
    if let (IpAddress::Ipv4(l), IpAddress::Ipv4(r)) = (local.addr, remote.addr) {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&l.octets());
        nonce[4..6].copy_from_slice(&lp);
        nonce[6..10].copy_from_slice(&r.octets());
        nonce[10..12].copy_from_slice(&rp);
        return u32::from_le_bytes(stream(&secret[0], &nonce));
    }
    let v6 = |a: IpAddress| match a {
        IpAddress::Ipv4(a) => a.to_ipv6_mapped().octets(),
        IpAddress::Ipv6(a) => a.octets(),
    };
    let mut tuple = [0u8; 36];
    tuple[0..16].copy_from_slice(&v6(local.addr));
    tuple[16..32].copy_from_slice(&v6(remote.addr));
    tuple[32..34].copy_from_slice(&lp);
    tuple[34..36].copy_from_slice(&rp);
    let [a, b, c] = tuple.as_chunks::<12>().0 else {
        return 0;
    };
    let key = stream::<32>(&stream::<32>(&secret[1], a), b);
    u32::from_le_bytes(stream(&key, c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::Ordering;
    use smoltcp::wire::{Ipv4Address, Ipv6Address};
    use std::sync::MutexGuard;

    const SECRETS: [[u8; 32]; 2] = [[0x11; 32], [0x22; 32]];

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        crate::time::set(0);
        crate::rng::reset();
        crate::metrics::reset();
        crate::net::reset();
        *SECRET.lock() = [[0; 32]; 2];
        *COOKIE_SECRET.lock() = [[0; 32]; 2];
        for issued in &ISSUED {
            issued.store(0, Ordering::Relaxed);
        }
        LAST_COOKIE_US.store(0, Ordering::Relaxed);
        for sent in &SENT {
            sent.store(0, Ordering::Relaxed);
        }
        guard
    }

    fn v4(a: [u8; 4], port: u16) -> IpEndpoint {
        IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::new(a[0], a[1], a[2], a[3])),
            port,
        )
    }

    fn v6(a: [u16; 8], port: u16) -> IpEndpoint {
        IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Address::new(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
            )),
            port,
        )
    }

    #[test]
    fn stream_is_deterministic_and_keyed_per_secret() {
        let _guard = setup();
        let key = [0x11; 32];
        let nonce = [0x22; 12];
        let out = stream::<32>(&key, &nonce);
        assert_eq!(out, stream::<32>(&key, &nonce));
        assert_ne!(out, [0u8; 32]);
        assert_ne!(out, stream::<32>(&[0x12; 32], &nonce));
        assert_ne!(out, stream::<32>(&key, &[0x23; 12]));
        // Поток — префикс более длинного потока с тем же ключом и nonce.
        assert_eq!(stream::<4>(&key, &nonce), out[..4]);
    }

    #[test]
    fn keyed_binds_tuple_and_secret_family() {
        let _guard = setup();
        let l4 = v4([10, 0, 0, 1], 443);
        let r4 = v4([198, 51, 100, 7], 40000);
        let h4 = keyed(&SECRETS, l4, r4);
        assert_eq!(h4, keyed(&SECRETS, l4, r4));
        assert_ne!(h4, keyed(&SECRETS, v4([10, 0, 0, 2], 443), r4));
        assert_ne!(h4, keyed(&SECRETS, v4([10, 0, 0, 1], 444), r4));
        assert_ne!(h4, keyed(&SECRETS, l4, v4([198, 51, 100, 8], 40000)));
        assert_ne!(h4, keyed(&SECRETS, l4, v4([198, 51, 100, 7], 40001)));
        let mut other = SECRETS;
        other[0] = [0x33; 32];
        assert_ne!(h4, keyed(&other, l4, r4));
        other = SECRETS;
        other[1] = [0x33; 32];
        assert_eq!(h4, keyed(&other, l4, r4));

        let l6 = v6([0x2001, 0xdb8, 0, 1, 0, 0, 0, 1], 443);
        let r6 = v6([0x2001, 0xdb8, 0, 2, 0, 0, 0, 7], 40000);
        let h6 = keyed(&SECRETS, l6, r6);
        assert_eq!(h6, keyed(&SECRETS, l6, r6));
        assert_ne!(h6, h4);
        other = SECRETS;
        other[0] = [0x33; 32];
        assert_eq!(h6, keyed(&other, l6, r6));
        other = SECRETS;
        other[1] = [0x33; 32];
        assert_ne!(h6, keyed(&other, l6, r6));
        assert_ne!(
            h6,
            keyed(&SECRETS, v6([0x2001, 0xdb8, 0, 1, 0, 0, 0, 2], 443), r6)
        );
        assert_ne!(
            h6,
            keyed(&SECRETS, l6, v6([0x2001, 0xdb8, 0, 2, 0, 0, 0, 8], 40000))
        );
        assert_ne!(
            h6,
            keyed(&SECRETS, l6, v6([0x2001, 0xdb8, 0, 2, 0, 0, 0, 7], 40001))
        );

        // IPv4-адрес в паре с IPv6 приводится к ::ffff:a.b.c.d.
        let l4m = v6([0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001], 443);
        let r4m = v6([0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6407], 40000);
        let mapped = keyed(&SECRETS, l4m, r4m);
        assert_eq!(mapped, keyed(&SECRETS, l4, r4m));
        assert_ne!(mapped, h4);
    }

    #[test]
    fn isn_adds_uptime_counter_to_keyed_flow() {
        let _guard = setup();
        *SECRET.lock() = SECRETS;
        let local = v4([10, 0, 0, 1], 443);
        let remote = v4([198, 51, 100, 7], 40000);
        let key = keyed(&SECRET.lock(), local, remote);
        crate::time::set(4_000_004);
        assert_eq!(isn(local, remote), 1_000_001u32.wrapping_add(key));
        crate::time::set(8_000_000);
        assert_eq!(isn(local, remote), 2_000_000u32.wrapping_add(key));
        *SECRET.lock() = [[0x33; 32], [0x22; 32]];
        assert_ne!(isn(local, remote), 2_000_000u32.wrapping_add(key));
    }

    #[test]
    fn cookie_make_encodes_mss_and_time_and_tracks_ports() {
        let _guard = setup();
        let local = v4([10, 0, 0, 1], 443);
        let remote = v4([198, 51, 100, 7], 40000);
        let client_isn = 0x1122_3344;
        *COOKIE_SECRET.lock() = SECRETS;
        crate::net::tcp::set_cookie_ports(&[443]);
        crate::time::set(130_000_000);
        let t = 2u32;
        for (mss, idx) in [
            (0u16, 0u32),
            (536, 0),
            (1219, 0),
            (1220, 1),
            (1439, 1),
            (1440, 2),
            (1460, 3),
            (1461, 3),
            (9000, 3),
        ] {
            let expected = (cookie_hash(local, remote, client_isn, (t << 2) | idx) & !0x7)
                | ((t & 1) << 2)
                | idx;
            assert_eq!(
                cookie_make(local, remote, client_isn, mss),
                Some(expected),
                "mss={mss}"
            );
        }
        assert_eq!(crate::metrics::SYN_COOKIES_SENT.get(), 9);
        assert!(issued(443));
        assert!(!issued(444));
        assert_eq!(LAST_COOKIE_US.load(Ordering::Relaxed), 130_000_000);

        // Без режима cookie номер не выдаётся и счётчик не растёт.
        crate::net::tcp::set_cookie_ports(&[]);
        assert_eq!(cookie_make(local, remote, client_isn, 1460), None);
        assert_eq!(crate::metrics::SYN_COOKIES_SENT.get(), 9);
        assert!(!issued(444));

        // Порт без пула для этого клиента номером себя не выдаёт.
        crate::net::tcp::set_cookie_ports(&[443, 8443]);
        assert_eq!(cookie_make(v4([10, 0, 0, 1], 8443), remote, client_isn, 1460), None);
        assert!(!issued(8443));

        // У каждого порта свой счёт.
        crate::net::tcp::set_cookie_ports(&[443, 22]);
        assert!(cookie_make(v4([10, 0, 0, 1], 22), remote, client_isn, 1460).is_some());
        assert_eq!((cookies_sent(443), cookies_sent(22), cookies_sent(8443)), (9, 1, 0));

        // На нулевом времени LAST_COOKIE_US не остаётся нулём.
        crate::net::tcp::set_cookie_ports(&[443]);
        crate::time::set(0);
        assert!(cookie_make(local, remote, client_isn, 1460).is_some());
        assert_eq!(LAST_COOKIE_US.load(Ordering::Relaxed), 1);
        assert!(issued(443));
    }

    #[test]
    fn cookie_check_accepts_only_exact_fresh_cookie() {
        let _guard = setup();
        let local = v4([10, 0, 0, 1], 443);
        let remote = v4([198, 51, 100, 7], 40000);
        let client_isn = 0x1122_3344u32;
        *COOKIE_SECRET.lock() = SECRETS;
        crate::net::tcp::set_cookie_ports(&[443]);
        crate::time::set(130_000_000);
        assert_eq!(cookie_check(local, remote, client_isn, 0), None);

        // Отметка порта без выданного cookie при снятом режиме не проверяется.
        ISSUED[500usize / 64].fetch_or(1u64 << (500u16 % 64), Ordering::Relaxed);
        assert_eq!(
            cookie_check(v4([10, 0, 0, 1], 500), remote, client_isn, 0),
            None
        );

        let cookie = cookie_make(local, remote, client_isn, 1440).unwrap();
        assert_eq!(cookie_check(local, remote, client_isn, cookie), Some(1440));
        assert_eq!(crate::metrics::SYN_COOKIES_OK.get(), 1);
        assert_eq!(crate::metrics::SYN_COOKIES_BAD.get(), 0);
        // Подмена номера (0x8 — младший бит подписи), ISN, четвёрки, номера
        // MSS, чётности периода или порта — отказ.
        assert_eq!(cookie_check(local, remote, client_isn, cookie ^ 0x8), None);
        assert_eq!(cookie_check(local, remote, client_isn, cookie ^ 0x80), None);
        assert_eq!(cookie_check(local, remote, client_isn ^ 1, cookie), None);
        assert_eq!(
            cookie_check(local, v4([198, 51, 100, 8], 40000), client_isn, cookie),
            None
        );
        assert_eq!(
            cookie_check(v4([10, 0, 0, 2], 443), remote, client_isn, cookie),
            None
        );
        assert_eq!(
            cookie_check(local, v4([198, 51, 100, 7], 40001), client_isn, cookie),
            None
        );
        assert_eq!(cookie_check(local, remote, client_isn, cookie ^ 1), None);
        assert_eq!(cookie_check(local, remote, client_isn, cookie ^ 2), None);
        assert_eq!(cookie_check(local, remote, client_isn, cookie ^ 3), None);
        assert_eq!(cookie_check(local, remote, client_isn, cookie ^ 4), None);
        assert_eq!(
            cookie_check(v4([10, 0, 0, 1], 444), remote, client_isn, cookie),
            None
        );
        assert_eq!(crate::metrics::SYN_COOKIES_OK.get(), 1);
        // Порт 444 cookie не выдавал: его ACK не проверяется и не считается.
        assert_eq!(crate::metrics::SYN_COOKIES_BAD.get(), 10);

        // Cookie прошлого периода принимается, позапрошлого — уже нет.
        crate::time::set(130_000_000 + 64_000_000);
        assert_eq!(cookie_check(local, remote, client_isn, cookie), Some(1440));
        assert_eq!(crate::metrics::SYN_COOKIES_OK.get(), 2);
        crate::time::set(130_000_000 + 128_000_000);
        assert_eq!(cookie_check(local, remote, client_isn, cookie), None);
        assert_eq!(crate::metrics::SYN_COOKIES_OK.get(), 2);
        assert_eq!(crate::metrics::SYN_COOKIES_BAD.get(), 11);

        // Cookie нечётного периода действует и в следующем, чётном.
        crate::time::set(3 * COOKIE_PERIOD_S * 1_000_000);
        let odd = cookie_make(local, remote, client_isn, 536).unwrap();
        assert_eq!(odd & 0x7, 0x4);
        crate::time::set(5 * COOKIE_PERIOD_S * 1_000_000 - 1);
        assert_eq!(cookie_check(local, remote, client_isn, odd), Some(536));
        crate::time::set(5 * COOKIE_PERIOD_S * 1_000_000);
        assert_eq!(cookie_check(local, remote, client_isn, odd), None);
        crate::time::set(130_000_000);
        assert!(cookie_make(local, remote, client_isn, 1440).is_some());

        // Снятый режим: свежий cookie ещё принимается, после 2 периодов — нет.
        crate::net::tcp::set_cookie_ports(&[]);
        crate::time::set(130_000_000);
        assert_eq!(cookie_check(local, remote, client_isn, cookie), Some(1440));
        assert_eq!(
            cookie_check(v4([10, 0, 0, 1], 444), remote, client_isn, cookie),
            None
        );
        crate::time::set(130_000_000 + 2 * COOKIE_PERIOD_S * 1_000_000 + 1);
        assert_eq!(cookie_check(local, remote, client_isn, cookie), None);
    }

    #[test]
    fn init_uses_rng_or_falls_back_to_tsc() {
        let _guard = setup();
        crate::rng::set_ok(true);
        init();
        assert_eq!(crate::rng::calls(), 2);
        assert_eq!(*SECRET.lock(), [[0x42; 32]; 2]);
        assert_eq!(*COOKIE_SECRET.lock(), [[0x42; 32]; 2]);

        crate::rng::reset();
        crate::rng::set_ok(false);
        init();
        assert_eq!(crate::rng::calls(), 2);
        let tsc = crate::time::rdtsc().to_le_bytes();
        let mut fallback = [0u8; 32];
        for chunk in fallback.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&tsc);
        }
        assert_eq!(*SECRET.lock(), [fallback; 2]);
        assert_eq!(*COOKIE_SECRET.lock(), [fallback; 2]);
    }
}
