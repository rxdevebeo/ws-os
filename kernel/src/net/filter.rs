//! Фильтр входящих кадров до smoltcp (этап 5): белые списки адресов на
//! порты и решения по адресам (баны с TTL). Файрвола у WS-OS нет — это он:
//! отброшенный кадр не доходит до TCP, и закрытый для адреса порт не отвечает
//! ему ни SYN-ACK, ни RST (порт себя не выдаёт).
//!
//! - Белые списки (`allow` у программы, `ssh_allow`, `http_allow` манифеста)
//!   неизменны: их задаёт манифест, программа их не меняет.
//! - Решения — с TTL, без вечных банов, их не больше [`MAX_BANS`]. Жёсткое —
//!   кадры с адреса отбрасываются, кроме ответов на соединения, которые
//!   открыла эта машина; мягкое — адрес получает десятую долю
//!   своей частоты запросов у входной точки (`limits::admit_addr`): за NAT и
//!   CGNAT сидят невиновные (как в этапе 4).
//! - Сигналы, от которых решения принимаются сами: отказы строгого разбора
//!   (`http1`) и «неудачный вход» от приложения (`/sys/wsos/bans`). Порог —
//!   число событий с адреса за окно; пороги — `signals.rs` (манифест,
//!   консоль).
//!
//! Адреса этой машины (петля, свои адреса) фильтр не трогает.
//!
//! IPv6 проверяется строже IPv4: проходит только то, что фильтр понял.
//! Портам TCP и UDP негде спрятаться за заголовками расширений — пакеты с
//! ними отбрасываются (кроме запросов MLD). Решения и сигналы для IPv6 — на
//! сеть /64 (`client_net`): внутри неё клиент меняет адрес свободно.

use core::net::{IpAddr, Ipv6Addr};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::IrqMutex;
use crate::{metrics, time};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_manifest::Cidr;
use wsos_web::admission::client_net;

/// Решений не больше: при переполнении вытесняется то, что кончается раньше.
pub const MAX_BANS: usize = 4096;
/// Наибольший TTL решения, с.
pub const MAX_TTL_S: u64 = 24 * 3600;

/// Белые списки: локальный порт TCP — разрешённые сети.
static ALLOW: IrqMutex<Vec<(u16, Vec<Cidr>)>> = IrqMutex::new("filter allow", Vec::new());

#[derive(Clone)]
struct Ban {
    /// Адрес IPv4 или сеть /64 IPv6 ([`client_net`]).
    addr: IpAddr,
    until_us: u64,
    hard: bool,
    reason: String,
}

/// Решения, упорядоченные по адресу: поиск на каждом входящем кадре —
/// двоичный, а не проход по всем [`MAX_BANS`] под локом.
static BANS: IrqMutex<Vec<Ban>> = IrqMutex::new("filter bans", Vec::new());

/// Есть ли записи в [`BANS`] и [`ALLOW`]: обычно таблицы пусты, и кадр
/// проходит фильтр без локов и без чтения времени. Выставляются под локом
/// таблицы после каждого её изменения.
static HAS_BANS: AtomicBool = AtomicBool::new(false);
static HAS_ALLOW: AtomicBool = AtomicBool::new(false);

/// Действующее решение по адресу.
fn active(bans: &[Ban], addr: IpAddr, now: u64) -> Option<&Ban> {
    let addr = client_net(addr);
    let i = bans.binary_search_by_key(&addr, |b| b.addr).ok()?;
    Some(&bans[i]).filter(|b| b.until_us > now)
}

/// Сигнал о поведении адреса.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Signal {
    /// Отказ строгого разбора запроса (контрабанда, неоднозначный заголовок).
    BadRequest,
    /// Неудачный вход — сообщило приложение.
    LoginFailed,
    /// Запрос с адреса заставил программу сделать запрещённое (`breach.rs`).
    Breach,
}

impl Signal {
    fn name(self) -> &'static str {
        match self {
            Signal::BadRequest => "bad-request",
            Signal::LoginFailed => "login-failed",
            Signal::Breach => "breach",
        }
    }

    /// Окно, порог мягкого и порог жёсткого решения (0 — нет) и их TTL, с:
    /// значения ядра, манифеста или консоли (`signals.rs`).
    fn policy(self) -> (u64, u32, u32, u64, u64) {
        let p = crate::signals::policy(self.name());
        (
            u64::from(p.window_s),
            p.soft_at,
            p.hard_at,
            u64::from(p.soft_ttl_s),
            u64::from(p.hard_ttl_s),
        )
    }
}

/// Счётчик сигналов: клиент ([`client_net`]), сигнал, начало окна, число.
type SignalCount = (IpAddr, Signal, u64, u32);
static SIGNALS: IrqMutex<Vec<SignalCount>> = IrqMutex::new("filter signals", Vec::new());
const MAX_SIGNALS: usize = 4096;

/// Белый список порта `port` (пустой — снять).
pub fn set_allow(port: u16, nets: Vec<Cidr>) {
    let mut allow = ALLOW.lock();
    allow.retain(|(p, _)| *p != port);
    if !nets.is_empty() {
        allow.push((port, nets));
    }
    HAS_ALLOW.store(!allow.is_empty(), Ordering::Release);
}

/// Адреса, к которым решения не применяются: эта машина и доверенный шлюз
/// (NAT QEMU и VirtualBox, `WSOS_TRUST_GATEWAY`: за ним все клиенты).
/// Белые списки к шлюзу применяются: их задал владелец.
fn exempt(addr: IpAddr) -> bool {
    super::own::is_own(addr)
        || crate::net::tcp::is_trusted(addr)
        || crate::net::tcp::is_trusted_proxy(addr)
}

/// Порт клиента DHCP: ответы сервера DHCP (аренда адреса) приходят на него.
const DHCP_CLIENT_PORT: u16 = 68;

/// Ответ сервера DHCPv6: только с канала — чужой маршрутизатор пакеты с
/// link-local не передаёт.
fn is_dhcp6(src: IpAddr, dport: u16) -> bool {
    dport == wsos_dhcp6::CLIENT_PORT && matches!(src, IpAddr::V6(a) if a.is_unicast_link_local())
}

/// Отбросить ли входящий кадр Ethernet: IPv4 TCP с адреса под жёстким
/// решением (кроме порта SSH) или на порт, белый список которого адрес не
/// проходит; IPv4 UDP извне — кроме ответов клиентским сокетам (см. ниже).
/// Фрагменты IPv4 smoltcp ядра не собирает (нет `proto-ipv4-fragmentation`)
/// и отбрасывает сам: порт в них фильтр не ищет. IPv6 — [`drop_ipv6`].
pub fn drop_inbound(frame: &[u8]) -> bool {
    // Ethernet II.
    match frame.get(12..14) {
        Some([0x08, 0x00]) => drop_ipv4(&frame[14..]),
        Some([0x86, 0xDD]) => {
            let drop = drop_ipv6(&frame[14..]);
            if drop == Some(Reason::Unknown) {
                metrics::RX_FILTERED.inc();
            }
            drop.is_some()
        }
        _ => false,
    }
}

/// Почему пакет IPv6 отброшен.
#[derive(PartialEq, Eq)]
enum Reason {
    /// Правилом порта или решением по адресу: уже посчитан.
    Rule,
    /// Не наш, испорчен или такого ядро не принимает.
    Unknown,
}

/// Пакет IPv4: `true` — отбросить (аудит 2026-12-16, M4). TCP — только на
/// свой адрес: SYN на широковещательный или групповой адрес занимал бы
/// место в очереди и получал ответ от такого адреса. ICMP — кроме адресов
/// под жёстким решением. Прочие протоколы — нет: smoltcp отвечал бы на
/// каждый «протокол недоступен», и решения по адресу не действовали бы.
fn drop_ipv4(ip: &[u8]) -> bool {
    let Some(&vihl) = ip.first() else {
        return false;
    };
    let ihl = usize::from(vihl & 0x0F) * 4;
    if vihl >> 4 != 4 || ihl < 20 {
        return false;
    }
    let (Some(&proto), Some(src), Some(dst)) = (ip.get(9), ip.get(12..16), ip.get(16..20)) else {
        return false;
    };
    let src = IpAddr::from([src[0], src[1], src[2], src[3]]);
    let dst = IpAddr::from([dst[0], dst[1], dst[2], dst[3]]);
    let udp = match proto {
        6 => {
            if !super::own::is_own(dst) {
                metrics::RX_FILTERED.inc();
                return true;
            }
            false
        }
        17 => true,
        1 => return hard_banned(src),
        _ => {
            metrics::RX_FILTERED.inc();
            return true;
        }
    };
    let Some(dport) = ip.get(ihl + 2..ihl + 4) else {
        return false;
    };
    let dport = u16::from_be_bytes([dport[0], dport[1]]);
    if udp {
        drop_udp(src, port_at(ip, ihl), dport)
    } else {
        drop_tcp(src, dport, ip.get(ihl + 13)) || {
            count_syn(src, dport, ip.get(ihl + 13));
            false
        }
    }
}

/// Адрес под жёстким решением (не свой и не в исключениях): считается.
fn hard_banned(src: IpAddr) -> bool {
    let banned = HAS_BANS.load(Ordering::Acquire)
        && !super::own::is_own(src)
        && !exempt(src)
        && active(&BANS.lock(), src, time::uptime_us()).is_some_and(|b| b.hard);
    if banned {
        metrics::RX_BANNED.inc();
    }
    banned
}

/// Пакет IPv6: `None` — пропустить. Проходят TCP и UDP на свой адрес (по тем
/// же правилам, что IPv4) и ICMPv6; остальное — нет: адрес назначения
/// чужой, неизвестный протокол, фрагмент, заголовки расширений. smoltcp сам
/// этого не проверяет: адресу, у которого с нашим совпали два последних
/// байта, он отвечает как своему (`has_solicited_node`).
fn drop_ipv6(ip: &[u8]) -> Option<Reason> {
    const HEADER: usize = 40;
    if !super::own::ipv6_enabled() || ip.len() < HEADER || ip[0] >> 4 != 6 {
        return Some(Reason::Unknown);
    }
    let len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    let Some(payload) = ip.get(HEADER..HEADER + len) else {
        return Some(Reason::Unknown);
    };
    let addr =
        |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&ip[at..at + 16]).unwrap_or([0; 16]));
    let (next, hops, src, dst) = (ip[6], ip[7], addr(8), addr(24));
    let own = super::own::is_own(IpAddr::V6(dst));
    if !own && !(dst.is_multicast() && matches!(next, 0 | 58)) {
        return Some(Reason::Unknown);
    }
    match next {
        6 | 17 => {
            // Порты — в первых четырёх байтах и TCP, и UDP.
            let &[from_hi, from_lo, hi, lo, ..] = payload else {
                return Some(Reason::Unknown);
            };
            if src.is_unspecified() {
                return Some(Reason::Unknown);
            }
            let dport = u16::from_be_bytes([hi, lo]);
            let drop = if next == 17 {
                drop_udp(src.into(), u16::from_be_bytes([from_hi, from_lo]), dport)
            } else {
                drop_tcp(src.into(), dport, payload.get(13)) || {
                    count_syn(src.into(), dport, payload.get(13));
                    false
                }
            };
            drop.then_some(Reason::Rule)
        }
        58 => match payload.first() {
            // Ошибки и эхо — кроме адресов под жёстким решением, как у ICMP.
            Some(1..=4 | 128 | 129) => hard_banned(src.into()).then_some(Reason::Rule),
            // NDP — только с этого канала: маршрутизатор уменьшил бы предел
            // переходов. Перенаправления (137) не принимаются.
            Some(133..=136) if hops == 255 => None,
            _ => Some(Reason::Unknown),
        },
        // Hop-by-hop — только запрос MLD (RFC 3810): заголовок в 8 байт
        // (Router Alert и PadN) и за ним ICMPv6. Другие опции не нужны, а на
        // неизвестную стек отвечал бы ошибкой ICMP.
        0 => match payload {
            [58, 0, 5, 2, 0, 0, 1, 0, 130, ..] | [58, 0, 1, 0, 5, 2, 0, 0, 130, ..] if hops == 1 => None,
            _ => Some(Reason::Unknown),
        },
        _ => Some(Reason::Unknown),
    }
}

/// Замер сканеров: SYN извне на порт без слушателя.
fn count_syn(src: IpAddr, dport: u16, flags: Option<&u8>) {
    const SYN: u8 = 2;
    const ACK: u8 = 16;
    if flags.is_some_and(|f| f & (SYN | ACK) == SYN) && !super::own::is_own(src) {
        crate::scans::syn(src, dport);
    }
}

/// Порт в двух байтах с места `at`; нет — 0.
fn port_at(ip: &[u8], at: usize) -> u16 {
    ip.get(at..at + 2)
        .map_or(0, |p| u16::from_be_bytes([p[0], p[1]]))
}

/// Может ли сегмент быть ответом на соединение, которое открыла эта машина:
/// не первый SYN и на порт, который ядро выдаёт исходящим
/// (`user::socket::ephemeral_port` — не порт манифеста и не слушающий).
/// Решение по адресу — про клиента: сервер базы, который заодно опрашивает
/// сайт и получил жёсткое решение, иначе пропадал бы для всех программ.
fn answers_our_tcp(dport: u16, flags: Option<&u8>) -> bool {
    const SYN: u8 = 2;
    const RST: u8 = 4;
    const ACK: u8 = 16;
    dport >= crate::user::socket::EPHEMERAL_START
        && flags.is_some_and(|f| f & (SYN | ACK) != SYN && f & (ACK | RST) != 0)
        && !crate::apps::is_claimed(dport)
        && !super::tcp::pool_exists(dport)
}

/// TCP извне на порт `dport`.
fn drop_tcp(src: IpAddr, dport: u16, flags: Option<&u8>) -> bool {
    if super::own::is_own(src) {
        return false;
    }
    let has_bans = HAS_BANS.load(Ordering::Acquire);
    if !has_bans && !HAS_ALLOW.load(Ordering::Acquire) {
        return false;
    }
    // Порт SSH жёсткие решения не закрывают (FAILURES С2): решение по адресу
    // ставят отказы на портах входной точки — соседи за общим NAT,
    // нагрузочный тест, опечатка в `ban` — и владелец не терял бы консоль
    // до суток. У SSH свои пределы: вход только по ключу, попытки, одно
    // неавторизованное соединение на адрес; доступ сужает `allow ssh`.
    if has_bans
        && dport != crate::config::ssh_port()
        && !exempt(src)
        && active(&BANS.lock(), src, time::uptime_us()).is_some_and(|b| b.hard)
        && !answers_our_tcp(dport, flags)
    {
        metrics::RX_BANNED.inc();
        return true;
    }
    let allow = ALLOW.lock();
    if let Some((_, nets)) = allow.iter().find(|(p, _)| *p == dport)
        && !nets.iter().any(|n| n.contains(src))
    {
        metrics::RX_FILTERED.inc();
        return true;
    }
    false
}

/// UDP извне. Своих служб на UDP у WS-OS нет (порты программ — TCP), а
/// белые списки и решения — по TCP: без этой проверки программа, открывшая
/// UDP на постоянном порту, принимала бы датаграммы с любого адреса мимо
/// `allow` и банов. Пропускаются только ответы клиентским сокетам — на
/// эфемерные порты (DNS, исходящие запросы программ) — и ответы DHCP; с
/// адреса под жёстким решением — ничего, кроме ответов сервера DNS или
/// времени этой машины. Доверенный шлюз проверяется так же:
/// его датаграммы — тоже ответы (DNS QEMU).
fn drop_udp(src: IpAddr, sport: u16, dport: u16) -> bool {
    if super::own::is_own(src) {
        return false;
    }
    let dhcp = (dport == DHCP_CLIENT_PORT && src.is_ipv4()) || is_dhcp6(src, dport);
    if !dhcp && dport < crate::user::socket::EPHEMERAL_START {
        metrics::RX_FILTERED.inc();
        crate::scans::udp(src);
        return true;
    }
    if HAS_BANS.load(Ordering::Acquire)
        && !exempt(src)
        && active(&BANS.lock(), src, time::uptime_us()).is_some_and(|b| b.hard)
        && !(sport == 53 && super::dns_servers().contains(&src))
        && !(sport == 123 && super::dhcp_ntp().contains(&src))
    {
        metrics::RX_BANNED.inc();
        return true;
    }
    false
}

/// Мягкое решение на адрес (или жёсткое: жёсткое строже).
pub fn is_restricted(addr: IpAddr) -> bool {
    // Доверенный шлюз и балансировщик решениям не подлежат — как у
    // `is_banned` (аудит 2026-12-16, L10).
    if !HAS_BANS.load(Ordering::Acquire) || exempt(addr) {
        return false;
    }
    let now = time::uptime_us();
    active(&BANS.lock(), addr, now).is_some()
}

/// Жёсткое решение на адрес: клиенту за доверенным балансировщиком
/// (RESILIENCE Т3) отказывает входная точка — кадры приходят с адреса
/// балансировщика, и фильтр кадров его не видит.
pub fn is_banned(addr: IpAddr) -> bool {
    HAS_BANS.load(Ordering::Acquire)
        && !exempt(addr)
        && active(&BANS.lock(), addr, time::uptime_us()).is_some_and(|b| b.hard)
}

/// Решение по адресу на `ttl_s` секунд (не больше суток). Решение по тому же
/// адресу заменяется; жёсткое не смягчается, пока не истечёт.
/// Для IPv6 — по сети /64 адреса.
pub fn ban(addr: IpAddr, ttl_s: u64, hard: bool, reason: &str) -> Result<(), &'static str> {
    if exempt(addr) {
        return Err("own or trusted address");
    }
    let addr = client_net(addr);
    let ttl_s = ttl_s.clamp(1, MAX_TTL_S);
    // Причину пишет и управляющий процесс, а читает её терминал оператора.
    let reason: String = reason
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let now = time::uptime_us();
    let until_us = now + ttl_s * 1_000_000;
    let mut bans = BANS.lock();
    bans.retain(|b| b.until_us > now);
    match bans.binary_search_by_key(&addr, |b| b.addr) {
        Ok(i) => {
            let b = &mut bans[i];
            if b.hard && !hard {
                return Ok(());
            }
            b.until_us = b.until_us.max(until_us);
            b.hard |= hard;
            b.reason = reason.clone();
        }
        Err(_) => {
            if bans.len() >= MAX_BANS
                && let Some(i) = bans
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, b)| b.until_us)
                    .map(|(i, _)| i)
            {
                bans.remove(i);
                metrics::BANS_EVICTED.inc();
            }
            let at = bans.binary_search_by_key(&addr, |b| b.addr).unwrap_err();
            bans.insert(
                at,
                Ban {
                    addr,
                    until_us,
                    hard,
                    reason: reason.clone(),
                },
            );
        }
    }
    metrics::BANS_ACTIVE.set(bans.len() as u64);
    HAS_BANS.store(!bans.is_empty(), Ordering::Release);
    drop(bans);
    log!(
        "filter",
        "{}: {} ban for {ttl_s} s ({reason})",
        show(addr),
        if hard { "hard" } else { "soft" }
    );
    crate::audit::record(
        "ban",
        &alloc::format!(
            "{} {} {ttl_s} {reason}",
            crate::audit::ip(addr),
            if hard { "hard" } else { "soft" }
        ),
    );
    Ok(())
}

/// Клиент в решениях: адрес IPv4 или сеть `2001:db8:1:2::/64`.
fn show(net: IpAddr) -> String {
    match net {
        IpAddr::V4(a) => alloc::format!("{a}"),
        IpAddr::V6(a) => alloc::format!("{a}/64"),
    }
}

/// Снять решение по адресу.
pub fn unban(addr: IpAddr) -> bool {
    let addr = client_net(addr);
    let mut bans = BANS.lock();
    let before = bans.len();
    bans.retain(|b| b.addr != addr);
    metrics::BANS_ACTIVE.set(bans.len() as u64);
    HAS_BANS.store(!bans.is_empty(), Ordering::Release);
    let removed = bans.len() != before;
    drop(bans);
    // И счёт сигналов адреса: иначе первый же сигнал после снятия снова
    // принял бы решение (порог — «не меньше»).
    SIGNALS.lock().retain(|e| e.0 != addr);
    if removed {
        crate::audit::record("unban", &crate::audit::ip(addr));
    }
    removed
}

/// Событие `signal` с адреса: при пороге за окно — решение.
pub fn signal(addr: IpAddr, signal: Signal) {
    signal_from(addr, signal, None);
}

/// Решений по сигналам одной программы за [`PROGRAM_BANS_WINDOW_S`] — не
/// больше (разбор атак 2026-12-15, п. 4): захваченная программа шлёт
/// `login-failed` обо всех своих клиентах и отрезает их. Сигналы сверх —
/// учитываются, но решения по ним нет (`ban_signals_limited`).
pub const PROGRAM_BANS: u32 = 64;
pub const PROGRAM_BANS_WINDOW_S: u64 = 600;
/// Программа, начало окна, решений в нём.
static PROGRAM_BAN_COUNT: IrqMutex<Vec<(String, u64, u32)>> =
    IrqMutex::new("program bans", Vec::new());

/// Можно ли решение по сигналу программы `name`: `true` — и оно учтено.
fn program_may_ban(name: &str, now: u64) -> bool {
    let window = PROGRAM_BANS_WINDOW_S * 1_000_000;
    let mut list = PROGRAM_BAN_COUNT.lock();
    list.retain(|e| now.saturating_sub(e.1) < window);
    let i = match list.iter().position(|e| e.0 == name) {
        Some(i) => i,
        None => {
            list.push((String::from(name), now, 0));
            list.len() - 1
        }
    };
    let e = &mut list[i];
    if e.2 >= PROGRAM_BANS {
        return false;
    }
    e.2 += 1;
    true
}

/// Место в полной таблице сигналов: уходит самая старая запись того сигнала,
/// которого больше всего. Поток одних сигналов не стирает счёт других (аудит
/// 2026-12-28, P-3).
fn make_place(sig: &mut Vec<SignalCount>) {
    let of = |s: Signal| sig.iter().filter(|e| e.1 == s).count();
    let most = [Signal::BadRequest, Signal::LoginFailed, Signal::Breach]
        .into_iter()
        .max_by_key(|&s| of(s));
    if let Some(at) = sig.iter().position(|e| Some(e.1) == most) {
        sig.remove(at);
    }
}

/// Сигнал о клиенте `addr`; `program` — от какой программы
/// (`/sys/wsos/bans`), `None` — от ядра или консоли.
pub fn signal_from(addr: IpAddr, signal: Signal, program: Option<&str>) {
    if exempt(addr) {
        return;
    }
    let addr = client_net(addr);
    let (_, soft_at, hard_at, soft_ttl, hard_ttl) = signal.policy();
    let now = time::uptime_us();
    // Окна сигналов — свои у каждого: запись живёт по окну своего сигнала,
    // а не того, что пришёл сейчас (аудит 2026-12-16, M1: короткое окно
    // bad-request стирало счёт login-failed всех адресов).
    let windows = [Signal::BadRequest, Signal::LoginFailed, Signal::Breach]
        .map(|s| (s, s.policy().0 * 1_000_000));
    let count = {
        let mut sig = SIGNALS.lock();
        sig.retain(|e| {
            let window = windows.iter().find(|w| w.0 == e.1).map_or(0, |w| w.1);
            now.saturating_sub(e.2) < window
        });
        match sig.iter_mut().find(|e| e.0 == addr && e.1 == signal) {
            Some(e) => {
                e.3 += 1;
                e.3
            }
            None => {
                if sig.len() >= MAX_SIGNALS {
                    make_place(&mut sig);
                }
                sig.push((addr, signal, now, 1));
                1
            }
        }
    };
    metrics::BAN_SIGNALS.inc();
    // Порог — «не меньше», а не «равно»: после истёкшего решения, `unban`
    // или снижения порога счёт уже за порогом, и адрес иначе не получал бы
    // решения до конца окна (аудит 2026-12-16, M1). Решение — если нет
    // действующего того же или более строгого.
    let current = {
        let bans = BANS.lock();
        active(&bans, addr, now).map(|b| b.hard)
    };
    let decision = if hard_at > 0 && count >= hard_at && current != Some(true) {
        Some(true)
    } else if soft_at > 0 && count >= soft_at && current.is_none() {
        Some(false)
    } else {
        None
    };
    let Some(hard) = decision else {
        return;
    };
    if let Some(name) = program
        && !program_may_ban(name, now)
    {
        let n = metrics::BAN_SIGNALS_LIMITED.get();
        metrics::BAN_SIGNALS_LIMITED.inc();
        if n < 4 || n.is_power_of_two() {
            log!(
                "filter",
                "WARNING: {name}: more than {PROGRAM_BANS} address decisions from its signals in {} min: {} signal not acted on",
                PROGRAM_BANS_WINDOW_S / 60,
                signal.name()
            );
        }
        return;
    }
    let ttl = if hard { hard_ttl } else { soft_ttl };
    let _ = ban(addr, ttl, hard, signal.name());
}

/// `/sys/wsos/bans`: решения (адрес, вид, осталось с, причина) и белые списки.
pub fn text() -> String {
    let now = time::uptime_us();
    let mut out = String::new();
    for b in BANS.lock().iter().filter(|b| b.until_us > now) {
        let _ = writeln!(
            out,
            "ban {} {} {} {}",
            show(b.addr),
            if b.hard { "hard" } else { "soft" },
            (b.until_us - now) / 1_000_000,
            b.reason
        );
    }
    for (port, nets) in ALLOW.lock().iter() {
        let _ = write!(out, "allow {port}");
        for n in nets {
            let _ = write!(out, " {n}");
        }
        out.push('\n');
    }
    out
}

/// Запись в `/sys/wsos/bans`:
/// - `ban A.B.C.D СЕКУНД soft|hard [причина]`, `unban A.B.C.D` — решение
///   (управляющий процесс, консоль);
/// - `login-failed A.B.C.D` — сигнал приложения (учитывается, только если
///   с адреса были запросы за окно сигнала; решений по сигналам одной
///   программы — не больше [`PROGRAM_BANS`] за окно). `from` — программа и её
///   порт входной точки, `None` — консоль.
///
/// Адрес IPv6 — `2001:db8::1` или, как в [`text`], сеть `2001:db8::/64`.
pub fn command(
    line: &str,
    may_decide: bool,
    from: Option<(&str, Option<u16>)>,
) -> Result<(), &'static str> {
    let mut w = line.split_ascii_whitespace();
    let parse_ip = |s: Option<&str>| {
        s.and_then(|s| match s.strip_suffix("/64") {
            Some(net) => wsos_manifest::parse_ipv6(net).map(IpAddr::V6),
            // Программа, слушающая `::`, видит клиента IPv4 как ::ffff:a.b.c.d.
            None => wsos_manifest::parse_ip(s)
                .or_else(|| Some(IpAddr::V4(s.parse::<Ipv6Addr>().ok()?.to_ipv4_mapped()?))),
        })
        .ok_or("address: a.b.c.d or 2001:db8::1")
    };
    match w.next() {
        Some("login-failed") => {
            let ip = parse_ip(w.next())?;
            // От приложения — только об адресе, с которого недавно были
            // запросы к нему самому (аудит 2026-12-23, С-3): иначе скомпрометированная программа банит любой
            // адрес полусотней строк (аудит 2026-12-14, п. 2.4). Об ином
            // адресе сигнал молча не учитывается.
            let (window_s, ..) = Signal::LoginFailed.policy();
            let own =
                |port| crate::limits::seen_within(ip, port, window_s.saturating_mul(1_000_000));
            if may_decide || from.and_then(|f| f.1).is_some_and(own) {
                signal_from(ip, Signal::LoginFailed, from.map(|f| f.0));
            }
            Ok(())
        }
        Some("ban") if may_decide => {
            let ip = parse_ip(w.next())?;
            let ttl = w
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or("ttl: seconds")?;
            let hard = match w.next() {
                Some("hard") => true,
                Some("soft") => false,
                _ => return Err("kind: soft or hard"),
            };
            let reason: Vec<&str> = w.collect();
            let reason = if reason.is_empty() {
                String::from("manual")
            } else {
                reason.join(" ")
            };
            ban(ip, ttl, hard, &reason)
        }
        Some("unban") if may_decide => {
            unban(parse_ip(w.next())?);
            Ok(())
        }
        Some("ban" | "unban") => Err("decisions: control process and console only"),
        _ => Err(
            "commands: login-failed A.B.C.D; ban A.B.C.D SECONDS soft|hard [reason]; unban A.B.C.D",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use core::sync::atomic::Ordering;
    use std::sync::MutexGuard;
    use wsos_manifest::signals::Policy;

    fn reset_state() {
        crate::time::set(1_000_000_000);
        crate::limits::set_seen(false);
        crate::net::reset();
        crate::signals::reset();
        crate::scans::reset();
        crate::audit::reset();
        crate::metrics::reset();
        ALLOW.lock().clear();
        HAS_ALLOW.store(false, Ordering::Release);
        BANS.lock().clear();
        HAS_BANS.store(false, Ordering::Release);
        SIGNALS.lock().clear();
        PROGRAM_BAN_COUNT.lock().clear();
    }

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        reset_state();
        guard
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    const OWN4: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    const CLIENT2: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    const TRUSTED: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

    fn own4() {
        crate::net::own::set_own(&[OWN4]);
    }

    fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4_packet(proto: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        ip.extend_from_slice(payload);
        ip
    }

    fn ipv4_frame(proto: u8, src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst) else {
            panic!("ожидался IPv4");
        };
        eth(
            0x0800,
            &ipv4_packet(proto, src.octets(), dst.octets(), payload),
        )
    }

    fn tcp(src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&src_port.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[13] = flags;
        t
    }

    fn udp(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut u = vec![0u8; 8];
        u[0..2].copy_from_slice(&src_port.to_be_bytes());
        u[2..4].copy_from_slice(&dst_port.to_be_bytes());
        u
    }

    fn tcp_frame(src: IpAddr, dst: IpAddr, src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        ipv4_frame(6, src, dst, &tcp(src_port, dst_port, flags))
    }

    fn udp_frame(src: IpAddr, dst: IpAddr, src_port: u16, dst_port: u16) -> Vec<u8> {
        ipv4_frame(17, src, dst, &udp(src_port, dst_port))
    }

    #[allow(clippy::too_many_arguments)]
    fn v6(a: u16, b: u16, c: u16, d: u16, e: u16, f: u16, g: u16, h: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h))
    }

    fn ipv6_packet(next: u8, hops: u8, src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (src, dst) else {
            panic!("ожидался IPv6");
        };
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        ip[6] = next;
        ip[7] = hops;
        ip[8..24].copy_from_slice(&src.octets());
        ip[24..40].copy_from_slice(&dst.octets());
        ip.extend_from_slice(payload);
        ip
    }

    fn ipv6_frame(next: u8, hops: u8, src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        eth(0x86DD, &ipv6_packet(next, hops, src, dst, payload))
    }

    #[test]
    fn drops_malformed_and_foreign_ipv4() {
        let _guard = setup();
        own4();
        let client = v4(198, 51, 100, 7);
        let own = v4(10, 0, 0, 1);

        assert!(!drop_inbound(&[]));
        assert!(!drop_inbound(&[0u8; 13]));
        assert!(!drop_inbound(&eth(0x0806, &[])));
        assert!(!drop_inbound(&eth(0x0800, &[0x10; 20])));

        // SYN на свой адрес проходит и считается сканером.
        let passage = tcp_frame(CLIENT, OWN4, 40000, 80, 0x02);
        assert!(!drop_inbound(&passage));
        assert_eq!(crate::scans::counts(), (1, 0));

        // SYN-ACK — не SYN: счётчик сканеров не растёт.
        let syn_ack = tcp_frame(CLIENT, OWN4, 40000, 80, 0x12);
        assert!(!drop_inbound(&syn_ack));
        assert_eq!(crate::scans::counts(), (1, 0));

        // TCP не на свой адрес отбрасывается.
        let foreign = ipv4_frame(6, client, v4(198, 51, 100, 99), &tcp(40000, 80, 0x02));
        assert!(drop_inbound(&foreign));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 1);

        // Неизвестный протокол и ICMP.
        let unknown = ipv4_frame(47, client, own, &[0u8; 8]);
        assert!(drop_inbound(&unknown));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 2);
        let icmp = ipv4_frame(1, client, own, &[8, 0, 0, 0]);
        assert!(!drop_inbound(&icmp));

        // UDP: только эфемерные порты и DHCP-клиент.
        let udp_ok = udp_frame(CLIENT, OWN4, 53, 53000);
        assert!(!drop_inbound(&udp_ok));
        let udp_dhcp = udp_frame(CLIENT, OWN4, 67, 68);
        assert!(!drop_inbound(&udp_dhcp));
        let udp_fixed = udp_frame(CLIENT, OWN4, 53, 53);
        assert!(drop_inbound(&udp_fixed));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 3);
        assert_eq!(crate::scans::counts(), (1, 1));

        // Граница эфемерных портов.
        let udp_edge = udp_frame(CLIENT, OWN4, 53, crate::user::socket::EPHEMERAL_START);
        assert!(!drop_inbound(&udp_edge));
        let udp_before = udp_frame(CLIENT, OWN4, 53, crate::user::socket::EPHEMERAL_START - 1);
        assert!(drop_inbound(&udp_before));

        // Короткий IPv4 с нехваткой байт порта не роняет фильтр.
        let short = ipv4_frame(6, client, own, &[0u8; 2]);
        assert!(!drop_inbound(&short));
    }

    #[test]
    fn filters_ipv6_and_allows_only_known_traffic() {
        let _guard = setup();
        own4();
        let own6 = v6(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
        let client6 = v6(0x2001, 0xdb8, 0, 2, 0, 0, 0, 5);
        let foreign6 = v6(0x2001, 0xdb8, 0, 3, 0, 0, 0, 5);
        let multicast = v6(0xff02, 0, 0, 0, 0, 0, 0, 1);
        crate::net::own::set_own(&[OWN4, own6]);

        // Выключенный IPv6 отбрасывается как непонятый.
        crate::net::own::set_ipv6(false);
        let tcp_on = ipv6_frame(6, 64, client6, own6, &tcp(40000, 80, 0x02));
        assert!(drop_inbound(&tcp_on));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 1);
        assert_eq!(crate::scans::counts(), (0, 0));
        crate::net::own::set_ipv6(true);

        // TCP на свой IPv6 проходит, на чужой — нет.
        assert!(!drop_inbound(&ipv6_frame(
            6,
            64,
            client6,
            own6,
            &tcp(40000, 80, 0x02)
        )));
        assert_eq!(crate::scans::counts(), (1, 0));
        assert!(drop_inbound(&ipv6_frame(
            6,
            64,
            client6,
            foreign6,
            &tcp(40000, 80, 0x02)
        )));
        // TCP на multicast-адрес запрещён.
        assert!(drop_inbound(&ipv6_frame(
            6,
            64,
            client6,
            multicast,
            &tcp(40000, 80, 0x02)
        )));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 3);

        // UDP: эфемерный порт проходит, фиксированный — нет.
        assert!(!drop_inbound(&ipv6_frame(
            17,
            64,
            client6,
            own6,
            &udp(53000, 50000)
        )));
        assert!(drop_inbound(&ipv6_frame(
            17,
            64,
            client6,
            own6,
            &udp(53000, 53)
        )));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 4);
        assert_eq!(crate::scans::counts(), (1, 1));

        // ICMPv6 echo на свой адрес и multicast проходит.
        assert!(!drop_inbound(&ipv6_frame(
            58,
            64,
            client6,
            own6,
            &[128, 0, 0, 0]
        )));
        assert!(!drop_inbound(&ipv6_frame(
            58,
            64,
            client6,
            multicast,
            &[129, 0, 0, 0]
        )));

        // NDP — только с hop limit 255.
        assert!(!drop_inbound(&ipv6_frame(
            58,
            255,
            client6,
            multicast,
            &[134, 0, 0, 0]
        )));
        assert!(drop_inbound(&ipv6_frame(
            58,
            254,
            client6,
            multicast,
            &[134, 0, 0, 0]
        )));

        // MLD в hop-by-hop: Router Alert и ICMPv6, hop limit 1.
        let mld = [58, 0, 5, 2, 0, 0, 1, 0, 130, 0, 0, 0];
        assert!(!drop_inbound(&ipv6_frame(0, 1, client6, multicast, &mld)));
        assert!(drop_inbound(&ipv6_frame(0, 2, client6, multicast, &mld)));
        assert!(drop_inbound(&ipv6_frame(
            0,
            1,
            client6,
            multicast,
            &[58, 0, 5, 2, 0, 0, 1, 0, 131]
        )));
        // Неизвестная опция: стек ответил бы на неё ошибкой ICMP.
        assert!(drop_inbound(&ipv6_frame(
            0,
            1,
            client6,
            multicast,
            &[58, 0, 0x9e, 4, 0, 0, 0, 0, 130, 0, 0, 0]
        )));

        // Неизвестный следующий заголовок (фрагмент), пустой источник, обрезанный кадр.
        assert!(drop_inbound(&ipv6_frame(44, 64, client6, own6, &[0u8; 8])));
        let unspecified = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        assert!(drop_inbound(&ipv6_frame(
            6,
            64,
            unspecified,
            own6,
            &tcp(40000, 80, 0)
        )));
        assert!(drop_inbound(&eth(0x86DD, &[0x60; 12])));
        let mut bad_len = ipv6_packet(6, 64, client6, own6, &tcp(40000, 80, 0));
        bad_len[4..6].copy_from_slice(&100u16.to_be_bytes());
        assert!(drop_inbound(&eth(0x86DD, &bad_len)));
    }

    #[test]
    fn allow_list_applies_to_tcp_ports() {
        let _guard = setup();
        own4();
        crate::net::tcp::set_trusted(&[TRUSTED]);
        let allowed = Cidr::parse("203.0.113.0/24").unwrap();
        let allowed_client = v4(203, 0, 113, 5);
        set_allow(443, vec![allowed]);

        assert!(!drop_inbound(&tcp_frame(
            allowed_client,
            OWN4,
            40000,
            443,
            0x02
        )));
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 443, 0x02)));
        assert_eq!(crate::metrics::RX_FILTERED.get(), 1);
        // Белый список не мешает другим портам.
        assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 80, 0x02)));
        // Доверенный шлюз тоже подчиняется белому списку порта.
        assert!(drop_inbound(&tcp_frame(TRUSTED, OWN4, 40000, 443, 0x02)));

        set_allow(443, Vec::new());
        assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 443, 0x02)));
        assert!(!HAS_ALLOW.load(Ordering::Acquire));

        // Повторная запись того же порта заменяет список, а не добавляет второй.
        set_allow(443, vec![allowed]);
        set_allow(443, vec![Cidr::parse("198.51.100.0/24").unwrap()]);
        assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 443, 0x02)));
        assert!(drop_inbound(&tcp_frame(
            allowed_client,
            OWN4,
            40000,
            443,
            0x02
        )));
    }

    #[test]
    fn bans_ttl_hardness_and_exemptions() {
        let _guard = setup();
        own4();
        crate::net::tcp::set_trusted(&[TRUSTED]);
        crate::net::tcp::set_trusted_proxy(&[PROXY]);

        for exempt in [OWN4, TRUSTED, PROXY] {
            assert_eq!(ban(exempt, 60, true, "x"), Err("own or trusted address"));
            assert!(!is_banned(exempt));
            assert!(!is_restricted(exempt));
        }
        assert_eq!(ban(CLIENT, 60, true, "abuse"), Ok(()));
        assert!(is_banned(CLIENT));
        assert!(is_restricted(CLIENT));
        assert_eq!(text(), "ban 198.51.100.7 hard 60 abuse\n");

        // Жёсткий бан режет TCP (кроме SSH), UDP и ICMP.
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 80, 0x02)));
        assert_eq!(crate::metrics::RX_BANNED.get(), 1);
        assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 22, 0x02)));
        assert!(drop_inbound(&udp_frame(CLIENT, OWN4, 40000, 50000)));
        assert_eq!(crate::metrics::RX_BANNED.get(), 2);
        let icmp = ipv4_frame(1, CLIENT, OWN4, &[8, 0, 0, 0]);
        assert!(drop_inbound(&icmp));
        assert_eq!(crate::metrics::RX_BANNED.get(), 3);

        // Ответы на соединения этой машины решение не трогает: SYN-ACK, данные
        // и RST на порт исходящего. SYN туда же, порт слушающей программы и
        // порт из манифеста — закрыты.
        for flags in [0x12, 0x10, 0x18, 0x04, 0x14] {
            assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 3306, 50000, flags)));
        }
        let banned = crate::metrics::RX_BANNED.get();
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 3306, 50000, 0x02)));
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 3306, 50000, 0x00)));
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 3306, 8080, 0x10)));
        crate::net::tcp::set_pools(&[50000]);
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 3306, 50000, 0x10)));
        crate::net::tcp::set_pools(&[]);
        crate::apps::set_claimed(&[50000]);
        assert!(drop_inbound(&tcp_frame(CLIENT, OWN4, 3306, 50000, 0x10)));
        crate::apps::set_claimed(&[]);
        assert_eq!(crate::metrics::RX_BANNED.get(), banned + 5);
        // Сервер DNS этой машины отвечает и под решением, но только с порта 53.
        crate::net::set_dns_servers(&[CLIENT]);
        assert!(!drop_inbound(&udp_frame(CLIENT, OWN4, 53, 50000)));
        assert!(drop_inbound(&udp_frame(CLIENT, OWN4, 54, 50000)));
        crate::net::set_dns_servers(&[]);

        // Доверенный шлюз не банится и проходит.
        assert!(!drop_inbound(&tcp_frame(TRUSTED, OWN4, 40000, 80, 0x02)));

        let records = crate::audit::records();
        assert_eq!(records.last().map(|(k, _)| k.as_str()), Some("ban"));
        assert!(records.last().unwrap().1.contains("198.51.100.7"));
        assert!(records.last().unwrap().1.contains("hard"));

        assert!(unban(CLIENT));
        assert!(!unban(CLIENT));
        assert!(!is_banned(CLIENT));
        assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 80, 0x02)));

        // Мягкий бан: в фильтре кадров не режет, но ограничивает вход.
        assert_eq!(ban(CLIENT, 30, false, "soft"), Ok(()));
        assert!(is_restricted(CLIENT));
        assert!(!is_banned(CLIENT));
        assert!(!drop_inbound(&tcp_frame(CLIENT, OWN4, 40000, 80, 0x02)));
        assert_eq!(text(), "ban 198.51.100.7 soft 30 soft\n");

        // Жёсткий бан ужесточает мягкий; обратное не смягчает.
        assert_eq!(ban(CLIENT, 120, true, "hard"), Ok(()));
        assert!(is_banned(CLIENT));
        assert_eq!(ban(CLIENT, 5, false, "weak"), Ok(()));
        assert!(is_banned(CLIENT));
        assert_eq!(text(), "ban 198.51.100.7 hard 120 hard\n");

        // Истечение TTL, ограничение 1 с и 24 ч.
        crate::time::advance(121_000_000);
        assert!(!is_banned(CLIENT));
        assert!(!is_restricted(CLIENT));
        assert_eq!(text(), "");
        assert_eq!(ban(CLIENT, 0, false, "clamp"), Ok(()));
        assert_eq!(text(), "ban 198.51.100.7 soft 1 clamp\n");
        crate::time::advance(2_000_000);
        assert_eq!(ban(CLIENT, u64::MAX, false, "long"), Ok(()));
        assert_eq!(text(), "ban 198.51.100.7 soft 86400 long\n");
    }

    #[test]
    fn ipv6_bans_are_per_client_network() {
        let _guard = setup();
        own4();
        let a: IpAddr = "2001:db8:1:2::5".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::5".parse().unwrap();
        assert_eq!(ban(a, 60, true, "v6"), Ok(()));
        assert!(is_banned(a));
        assert!(is_banned(b));
        assert!(!is_banned(c));
        assert_eq!(text(), "ban 2001:db8:1:2::/64 hard 60 v6\n");
        assert!(unban(b));
        assert!(!is_banned(a));

        // IPv4 в IPv6-записи — тот же IPv4-клиент.
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(ban(mapped, 60, true, "mapped"), Ok(()));
        assert!(is_banned(CLIENT));
        assert_eq!(text(), "ban 198.51.100.7 hard 60 mapped\n");
    }

    #[test]
    fn signal_thresholds_windows_and_unban() {
        let _guard = setup();
        own4();
        crate::signals::set(
            "bad-request",
            Policy {
                window_s: 10,
                soft_at: 2,
                hard_at: 4,
                soft_ttl_s: 5,
                hard_ttl_s: 10,
            },
        );
        signal(CLIENT, Signal::BadRequest);
        assert!(!is_restricted(CLIENT));
        signal(CLIENT, Signal::BadRequest);
        assert!(is_restricted(CLIENT));
        assert!(!is_banned(CLIENT));
        assert_eq!(text(), "ban 198.51.100.7 soft 5 bad-request\n");
        assert_eq!(crate::metrics::BAN_SIGNALS.get(), 2);

        signal(CLIENT, Signal::BadRequest);
        assert!(!is_banned(CLIENT));
        signal(CLIENT, Signal::BadRequest);
        assert!(is_banned(CLIENT));
        assert_eq!(text(), "ban 198.51.100.7 hard 10 bad-request\n");

        crate::time::advance(11_000_000);
        assert!(!is_banned(CLIENT));
        signal(CLIENT, Signal::BadRequest);
        assert!(!is_restricted(CLIENT));

        // Окно каждого сигнала своё: короткое bad-request не стирает
        // счёт login-failed (аудит 2026-12-16, M1).
        reset_state();
        own4();
        crate::signals::set(
            "bad-request",
            Policy {
                window_s: 1,
                soft_at: 10,
                hard_at: 0,
                soft_ttl_s: 5,
                hard_ttl_s: 10,
            },
        );
        crate::signals::set(
            "login-failed",
            Policy {
                window_s: 10,
                soft_at: 2,
                hard_at: 0,
                soft_ttl_s: 5,
                hard_ttl_s: 10,
            },
        );
        signal(CLIENT, Signal::LoginFailed);
        crate::time::advance(2_000_000);
        signal(CLIENT, Signal::BadRequest);
        signal(CLIENT, Signal::LoginFailed);
        assert!(is_restricted(CLIENT));

        // Breach по умолчанию — жёсткий бан с первого сигнала.
        reset_state();
        own4();
        crate::net::tcp::set_trusted(&[TRUSTED]);
        signal(TRUSTED, Signal::Breach);
        assert!(!is_banned(TRUSTED));
        signal(CLIENT, Signal::Breach);
        assert!(is_banned(CLIENT));

        // Снятие бана очищает счёт сигналов адреса.
        reset_state();
        own4();
        crate::signals::set(
            "bad-request",
            Policy {
                window_s: 10,
                soft_at: 2,
                hard_at: 0,
                soft_ttl_s: 5,
                hard_ttl_s: 10,
            },
        );
        signal(CLIENT, Signal::BadRequest);
        assert!(!unban(CLIENT));
        signal(CLIENT, Signal::BadRequest);
        assert!(!is_restricted(CLIENT));
    }

    #[test]
    fn a_flood_of_one_signal_keeps_the_others() {
        let _guard = setup();
        own4();
        signal(CLIENT, Signal::BadRequest);
        for i in 0..MAX_SIGNALS as u32 + 10 {
            let addr = IpAddr::V4(Ipv4Addr::from_bits(0xCB00_7100 + i));
            signal_from(addr, Signal::LoginFailed, Some("evil"));
        }
        let sig = SIGNALS.lock();
        assert_eq!(sig.len(), MAX_SIGNALS);
        assert!(sig.iter().any(|e| e.0 == CLIENT && e.1 == Signal::BadRequest));
    }

    #[test]
    fn program_decisions_are_capped() {
        let _guard = setup();
        own4();
        for i in 0..PROGRAM_BANS {
            let addr = v4(198, 51, 100, i as u8 + 1);
            signal_from(addr, Signal::Breach, Some("evil"));
            assert!(is_banned(addr), "адрес {i}");
        }
        let limited = v4(198, 51, 100, PROGRAM_BANS as u8 + 1);
        signal_from(limited, Signal::Breach, Some("evil"));
        assert!(!is_banned(limited));
        assert_eq!(crate::metrics::BAN_SIGNALS_LIMITED.get(), 1);
        assert_eq!(crate::metrics::BANS_ACTIVE.get(), u64::from(PROGRAM_BANS));

        // После окна лимит программы снова действует.
        crate::time::advance(PROGRAM_BANS_WINDOW_S * 1_000_000 + 1_000_000);
        let fresh = v4(198, 51, 100, PROGRAM_BANS as u8 + 2);
        signal_from(fresh, Signal::Breach, Some("evil"));
        assert!(is_banned(fresh));
        assert_eq!(crate::metrics::BAN_SIGNALS_LIMITED.get(), 1);
    }

    #[test]
    fn commands_parse_bans_allows_and_signals() {
        let _guard = setup();
        own4();

        assert_eq!(
            command("", false, None),
            Err(
                "commands: login-failed A.B.C.D; ban A.B.C.D SECONDS soft|hard [reason]; unban A.B.C.D"
            )
        );
        assert_eq!(
            command("ban 198.51.100.7 60 hard", false, None),
            Err("decisions: control process and console only")
        );
        assert_eq!(
            command("unban 198.51.100.7", false, None),
            Err("decisions: control process and console only")
        );
        assert_eq!(
            command("ban 198.51.100.7 x hard", true, None),
            Err("ttl: seconds")
        );
        assert_eq!(
            command("ban 198.51.100.7 60 medium", true, None),
            Err("kind: soft or hard")
        );
        assert_eq!(
            command("ban no-ip 60 hard", true, None),
            Err("address: a.b.c.d or 2001:db8::1")
        );
        assert_eq!(
            command("ban", true, None),
            Err("address: a.b.c.d or 2001:db8::1")
        );
        assert_eq!(
            command("login-failed no-ip", true, None),
            Err("address: a.b.c.d or 2001:db8::1")
        );

        assert_eq!(
            command("ban 198.51.100.7 60 hard abuse scanner", true, None),
            Ok(())
        );
        assert_eq!(text(), "ban 198.51.100.7 hard 60 abuse scanner\n");
        assert_eq!(command("unban 198.51.100.7", true, None), Ok(()));
        assert!(!is_banned(CLIENT));

        assert_eq!(command("ban 198.51.100.7 60 soft", true, None), Ok(()));
        assert_eq!(text(), "ban 198.51.100.7 soft 60 manual\n");
        assert_eq!(command("unban 198.51.100.7", true, None), Ok(()));

        assert_eq!(
            command("ban ::ffff:198.51.100.8 60 hard mapped", true, None),
            Ok(())
        );
        assert!(is_banned(CLIENT2));
        assert_eq!(command("unban ::ffff:198.51.100.8", true, None), Ok(()));

        assert_eq!(
            command("ban 2001:db8:1:2::/64 60 hard v6", true, None),
            Ok(())
        );
        assert!(is_banned("2001:db8:1:2::5".parse().unwrap()));
        assert_eq!(command("unban 2001:db8:1:2::/64", true, None), Ok(()));

        // login-failed от приложения учитывается только по недавно видевшему
        // адресу; консоль и управляющий процесс решают сами.
        crate::signals::set(
            "login-failed",
            Policy {
                window_s: 10,
                soft_at: 1,
                hard_at: 0,
                soft_ttl_s: 5,
                hard_ttl_s: 10,
            },
        );
        crate::limits::set_seen(false);
        assert_eq!(
            command(
                "login-failed 198.51.100.7",
                false,
                Some(("prog", Some(3000)))
            ),
            Ok(())
        );
        assert!(!is_restricted(CLIENT));
        crate::limits::set_seen(true);
        assert_eq!(
            command(
                "login-failed 198.51.100.7",
                false,
                Some(("prog", Some(3000)))
            ),
            Ok(())
        );
        assert!(is_restricted(CLIENT));
        assert_eq!(command("unban 198.51.100.7", true, None), Ok(()));
        // Программа без порта входной точки своих клиентов не имеет.
        assert_eq!(
            command("login-failed 198.51.100.7", false, Some(("job", None))),
            Ok(())
        );
        assert!(!is_restricted(CLIENT));
        crate::limits::set_seen(false);
        assert_eq!(
            command(
                "login-failed 198.51.100.8",
                true,
                Some(("prog", Some(3000)))
            ),
            Ok(())
        );
        assert!(is_restricted(CLIENT2));
        // Доверенный адрес не получает решения и через команду.
        assert_eq!(command("unban 198.51.100.7", true, None), Ok(()));
        assert_eq!(command("unban 198.51.100.8", true, None), Ok(()));

        let allow = Cidr::parse("203.0.113.0/24").unwrap();
        set_allow(443, vec![allow]);
        assert_eq!(text(), "allow 443 203.0.113.0/24\n");
        assert_eq!(command("unban 203.0.113.5", true, None), Ok(()));
    }

    #[test]
    fn evicts_soonest_ban_and_drops_expired() {
        let _guard = setup();
        own4();
        let now = crate::time::uptime_us();
        let expired = v4(10, 9, 9, 9);
        let kept = v4(10, 9, 9, 8);
        *BANS.lock() = vec![
            Ban {
                addr: kept,
                until_us: now + 60_000_000,
                hard: false,
                reason: "kept".into(),
            },
            Ban {
                addr: expired,
                until_us: now - 1,
                hard: false,
                reason: "expired".into(),
            },
        ];
        HAS_BANS.store(true, Ordering::Release);
        assert_eq!(ban(CLIENT, 30, true, "new"), Ok(()));
        assert!(!BANS.lock().iter().any(|b| b.addr == expired));
        assert!(active(&BANS.lock(), kept, now).is_some());
        assert_eq!(crate::metrics::BANS_EVICTED.get(), 0);

        // При переполнении уходит запись с самым ранним сроком.
        *BANS.lock() = (0..MAX_BANS)
            .map(|i| Ban {
                addr: IpAddr::V4(Ipv4Addr::from(0x0a01_0001 + i as u32)),
                until_us: now + if i == 7 { 10_000_000 } else { 60_000_000 },
                hard: false,
                reason: String::new(),
            })
            .collect();
        let soonest = IpAddr::V4(Ipv4Addr::from(0x0a01_0001 + 7));
        HAS_BANS.store(true, Ordering::Release);
        assert_eq!(ban(CLIENT, 30, true, "new"), Ok(()));
        let bans = BANS.lock();
        assert_eq!(bans.len(), MAX_BANS);
        assert!(!bans.iter().any(|b| b.addr == soonest));
        assert!(bans.iter().any(|b| b.addr == CLIENT));
        drop(bans);
        assert_eq!(crate::metrics::BANS_EVICTED.get(), 1);
        assert_eq!(crate::metrics::BANS_ACTIVE.get(), MAX_BANS as u64);
    }
}
