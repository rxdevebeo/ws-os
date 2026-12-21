//! Ответы на ping с ограничением частоты.
//!
//! Автоответ smoltcp (`auto-icmp-echo-reply`) отвечает на каждый запрос, и
//! поток ping занимает CPU и канал. Вместо него сырой сокет ICMP получает все
//! входящие пакеты ICMP, а ответ на эхо-запрос отправляется, только если в
//! общем ведре (`config::ICMP_ECHO_PER_SEC`, `ICMP_ECHO_BURST`) есть жетон.
//! Остальные запросы молча отбрасываются (`icmp_echo_dropped`). Сначала —
//! ведро адреса отправителя (FAILURES С14): поток ping с одного адреса не
//! съедает общий бюджет, и мониторинг с другого адреса видит машину живой.
//! Для ICMPv6 — то же самое и из тех же вёдер (адрес IPv6 — по сети /64);
//! остальной ICMPv6 (NDP, MLD) обрабатывает smoltcp.
//!
//! MTU пути (RFC 1191, RFC 8201): «Fragmentation Needed» (ICMPv4 3/4) и
//! «Packet Too Big» (ICMPv6 2) о своём соединении TCP уменьшают его MSS
//! (`tcp::Socket::path_mtu`), и неподтверждённое уходит заново. Без этого
//! соединение через туннель или PPPoE зависает на первом крупном ответе: IPv4
//! уходит с DF, а IPv6 маршрутизаторы не дробят вовсе. Сообщение принимается,
//! только если сумма сходится, вложенный пакет — от своего адреса, а номер
//! TCP в нём — ещё не подтверждённый отправленный (RFC 5927).

use crate::{config, metrics, time};
use alloc::vec;
use alloc::vec::Vec;
use core::net::IpAddr;
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::{raw, tcp};
use smoltcp::wire::{IpAddress, IpEndpoint, TcpSeqNumber, 
    Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpProtocol, IpVersion, Ipv4Packet,
    Ipv4Repr, Ipv6Packet, Ipv6Repr,
};
use wsos_web::admission::{RateTable, TokenBucket, client_key};

/// Пакет обычного ping с запасом: по нему считается место в буферах.
const TYPICAL_PACKET: usize = 1500;
/// Пакетов в буферах приёма и отправки: пачка ping обрабатывается за один опрос.
const PACKETS: usize = 16;
/// Ответов в секунду одному адресу и всплеск; адресов в таблице.
const PER_ADDR_PER_SEC: u64 = 2;
const PER_ADDR_BURST: u64 = 5;
const ADDRS: usize = 256;

/// Сообщений о MTU пути за один опрос, не больше.
const TOO_BIG_PER_POLL: usize = 16;

/// Сообщение о MTU пути: соединение (свой конец, чужой), номер TCP из
/// вложенного пакета, MTU звена, отправитель сообщения.
struct TooBig {
    local: IpEndpoint,
    remote: IpEndpoint,
    seq: TcpSeqNumber,
    mtu: usize,
    from: IpAddress,
}

/// Эхо-ответ в буфер: длина и отправитель запроса.
type Echo = fn(&[u8], &mut [u8]) -> Option<(usize, IpAddr)>;

pub struct Icmp {
    /// Сокеты ICMP и ICMPv6.
    sockets: [(SocketHandle, Echo); 2],
    /// Ответ размером до MTU интерфейса: ENA внутри VPC — 9001
    /// (`ping -M do -s 8972` проверяет путь крупных кадров).
    reply: Vec<u8>,
    bucket: TokenBucket,
    by_addr: RateTable,
}

impl Icmp {
    /// `mtu` — наибольший IP-пакет интерфейса.
    pub fn new(sockets: &mut SocketSet<'static>, mtu: usize) -> Self {
        // Пачка обычных ping и ещё один пакет размером в MTU: крупный пакет
        // помещается в кольцо, даже когда в нём лежат обычные.
        let buffer = || {
            raw::PacketBuffer::new(
                vec![raw::PacketMetadata::EMPTY; PACKETS],
                vec![0u8; PACKETS * TYPICAL_PACKET + mtu],
            )
        };
        let v4 = raw::Socket::new(
            Some(IpVersion::Ipv4),
            Some(IpProtocol::Icmp),
            buffer(),
            buffer(),
        );
        let v6 = raw::Socket::new(
            Some(IpVersion::Ipv6),
            Some(IpProtocol::Icmpv6),
            buffer(),
            buffer(),
        );
        Self {
            sockets: [
                (sockets.add(v4), echo_reply),
                (sockets.add(v6), echo_reply6),
            ],
            reply: vec![0; mtu.max(TYPICAL_PACKET)],
            bucket: TokenBucket::full(config::ICMP_ECHO_BURST, time::uptime_us()),
            by_addr: RateTable::new(ADDRS, crate::limits::salt()),
        }
    }

    /// Обрабатывает принятые пакеты ICMP; ответы уйдут при следующем опросе сети.
    pub fn process(&mut self, sockets: &mut SocketSet<'static>) {
        let mut too_big = Vec::new();
        for (handle, echo) in self.sockets {
            let socket = sockets.get_mut::<raw::Socket>(handle);
            let reply = &mut self.reply[..];
            while socket.can_recv() {
                let Ok(packet) = socket.recv() else { break };
                if let Some(t) = too_big4(packet).or_else(|| too_big6(packet)) {
                    if too_big.len() < TOO_BIG_PER_POLL {
                        too_big.push(t);
                    } else {
                        metrics::ICMP_PMTU_IGNORED.inc();
                    }
                    continue;
                }
                let Some((len, from)) = echo(packet, reply) else {
                    continue;
                };
                let now = time::uptime_us();
                let allowed = self
                    .by_addr
                    .take(client_key(from), now, PER_ADDR_PER_SEC, PER_ADDR_BURST)
                    .1
                    .is_ok()
                    && self
                        .bucket
                        .take(now, config::ICMP_ECHO_PER_SEC, config::ICMP_ECHO_BURST)
                        .is_ok();
                if allowed && socket.send_slice(&reply[..len]).is_ok() {
                    metrics::ICMP_ECHO_REPLIED.inc();
                } else {
                    metrics::ICMP_ECHO_DROPPED.inc();
                }
            }
        }
        for t in too_big {
            apply(sockets, &t);
        }
    }
}

/// Уменьшает MSS соединения по сообщению о MTU пути.
fn apply(sockets: &mut SocketSet<'static>, t: &TooBig) {
    let Some(handle) = sockets.tcp_find(t.local, t.remote) else {
        metrics::ICMP_PMTU_IGNORED.inc();
        return;
    };
    match sockets.get_mut::<tcp::Socket>(handle).path_mtu(t.seq, t.mtu) {
        Some(mss) => {
            metrics::ICMP_PMTU_APPLIED.inc();
            // Строка — не чаще раза в минуту: за туннелем таких соединений
            // тысячи, у каждого — своё сообщение.
            static LOGGED_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
            let now = time::uptime_us();
            let last = LOGGED_AT.load(core::sync::atomic::Ordering::Relaxed);
            if last == 0 || now.saturating_sub(last) >= 60_000_000 {
                LOGGED_AT.store(now, core::sync::atomic::Ordering::Relaxed);
                log!(
                    "net",
                    "path MTU {} to {} (reported by {}): MSS {mss}",
                    t.mtu,
                    t.remote,
                    t.from
                );
            }
        }
        None => metrics::ICMP_PMTU_IGNORED.inc(),
    }
}

/// Наибольшая ступень MTU меньше длины пакета (RFC 1191, таблица 7-1): у
/// маршрутизатора без поля MTU (до RFC 1191) — оно нулевое.
fn plateau(len: usize) -> usize {
    [32_000, 17_914, 8_166, 4_352, 2_002, 1_492, 1_006, 508, 296, 68]
        .into_iter()
        .find(|&p| p < len)
        .unwrap_or(68)
}

/// Порты и номер из начала заголовка TCP вложенного пакета (первые 8 байт —
/// столько ICMPv4 обязательно возвращает).
fn tcp_head(tcp: &[u8]) -> Option<(u16, u16, TcpSeqNumber)> {
    let h = tcp.get(..8)?;
    Some((
        u16::from_be_bytes([h[0], h[1]]),
        u16::from_be_bytes([h[2], h[3]]),
        TcpSeqNumber(i32::from_be_bytes([h[4], h[5], h[6], h[7]])),
    ))
}

/// ICMPv4 «Fragmentation Needed and DF set» (тип 3, код 4) к своему адресу о
/// пакете TCP со своего адреса.
fn too_big4(packet: &[u8]) -> Option<TooBig> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Icmp || !super::own::is_own(ip.dst_addr().into()) {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
    if icmp.msg_type() != smoltcp::wire::Icmpv4Message::DstUnreachable
        || icmp.msg_code() != 4
        || !icmp.verify_checksum()
    {
        return None;
    }
    let body = ip.payload();
    let mtu = usize::from(u16::from_be_bytes([*body.get(6)?, *body.get(7)?]));
    let inner = body.get(8..)?;
    let ihl = usize::from(inner.first()? & 0x0f) * 4;
    if inner.first()? >> 4 != 4 || ihl < 20 || *inner.get(9)? != 6 {
        return None;
    }
    let src = core::net::Ipv4Addr::from(<[u8; 4]>::try_from(inner.get(12..16)?).ok()?);
    let dst = core::net::Ipv4Addr::from(<[u8; 4]>::try_from(inner.get(16..20)?).ok()?);
    if !super::own::is_own(IpAddr::V4(src)) {
        return None;
    }
    let (sport, dport, seq) = tcp_head(inner.get(ihl..)?)?;
    let total = usize::from(u16::from_be_bytes([*inner.get(2)?, *inner.get(3)?]));
    Some(TooBig {
        local: IpEndpoint::new(IpAddress::Ipv4(src), sport),
        remote: IpEndpoint::new(IpAddress::Ipv4(dst), dport),
        seq,
        mtu: if mtu == 0 { plateau(total) } else { mtu },
        from: IpAddress::Ipv4(ip.src_addr()),
    })
}

/// ICMPv6 «Packet Too Big» (тип 2) к своему адресу о пакете TCP со своего
/// адреса (вложенный пакет — без заголовков расширения).
fn too_big6(packet: &[u8]) -> Option<TooBig> {
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Icmpv6 || !super::own::is_own(ip.dst_addr().into()) {
        return None;
    }
    let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
    if icmp.msg_type() != smoltcp::wire::Icmpv6Message::PktTooBig
        || !icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr())
    {
        return None;
    }
    let body = ip.payload();
    let mtu = u32::from_be_bytes(<[u8; 4]>::try_from(body.get(4..8)?).ok()?);
    let inner = body.get(8..)?;
    if inner.first()? >> 4 != 6 || *inner.get(6)? != 6 {
        return None;
    }
    let src = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(inner.get(8..24)?).ok()?);
    let dst = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(inner.get(24..40)?).ok()?);
    if !super::own::is_own(IpAddr::V6(src)) {
        return None;
    }
    let (sport, dport, seq) = tcp_head(inner.get(40..)?)?;
    Some(TooBig {
        local: IpEndpoint::new(IpAddress::Ipv6(src), sport),
        remote: IpEndpoint::new(IpAddress::Ipv6(dst), dport),
        seq,
        mtu: usize::try_from(mtu).unwrap_or(usize::MAX),
        from: IpAddress::Ipv6(ip.src_addr()),
    })
}

/// Собирает в `out` эхо-ответ на эхо-запрос к своему адресу. Длина ответа и
/// отправитель или `None`, если пакет не эхо-запрос к нам или повреждён.
fn echo_reply(packet: &[u8], out: &mut [u8]) -> Option<(usize, IpAddr)> {
    let caps = ChecksumCapabilities::default();
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    let ip_repr = Ipv4Repr::parse(&ip, &caps).ok()?;
    if !super::own::is_own(ip_repr.dst_addr.into())
        || ip_repr.next_header != IpProtocol::Icmp
        || ip_repr.src_addr.is_unspecified()
    {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
    let Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv4Repr::parse(&icmp, &caps).ok()?
    else {
        return None;
    };
    let icmp_repr = Icmpv4Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let reply_ip = Ipv4Repr {
        src_addr: ip_repr.dst_addr,
        dst_addr: ip_repr.src_addr,
        next_header: IpProtocol::Icmp,
        payload_len: icmp_repr.buffer_len(),
        hop_limit: 64,
    };
    let total = reply_ip.buffer_len() + icmp_repr.buffer_len();
    let out = out.get_mut(..total)?;
    let mut out_ip = Ipv4Packet::new_unchecked(&mut *out);
    reply_ip.emit(&mut out_ip, &caps);
    let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
    icmp_repr.emit(&mut out_icmp, &caps);
    Some((total, ip_repr.src_addr.into()))
}

/// [`echo_reply`] для ICMPv6. Запросы на групповые адреса остаются без
/// ответа: ответ не ограничен числом машин в сети.
fn echo_reply6(packet: &[u8], out: &mut [u8]) -> Option<(usize, IpAddr)> {
    let caps = ChecksumCapabilities::default();
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    let ip_repr = Ipv6Repr::parse(&ip).ok()?;
    if !super::own::is_own(ip_repr.dst_addr.into())
        || ip_repr.next_header != IpProtocol::Icmpv6
        || ip_repr.src_addr.is_unspecified()
    {
        return None;
    }
    let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
    let Icmpv6Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv6Repr::parse(&ip_repr.src_addr, &ip_repr.dst_addr, &icmp, &caps).ok()?
    else {
        return None;
    };
    let icmp_repr = Icmpv6Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let reply_ip = Ipv6Repr {
        src_addr: ip_repr.dst_addr,
        dst_addr: ip_repr.src_addr,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp_repr.buffer_len(),
        hop_limit: 64,
    };
    let total = reply_ip.buffer_len() + icmp_repr.buffer_len();
    let out = out.get_mut(..total)?;
    let mut out_ip = Ipv6Packet::new_unchecked(&mut *out);
    reply_ip.emit(&mut out_ip);
    let mut out_icmp = Icmpv6Packet::new_unchecked(out_ip.payload_mut());
    icmp_repr.emit(&reply_ip.src_addr, &reply_ip.dst_addr, &mut out_icmp, &caps);
    Some((total, ip_repr.src_addr.into()))
}
