//! PROXY protocol v1 и v2: адрес клиента от терминатора TLS (этап 6), который
//! пересылает соединения на входную точку по loopback; в v2 — ещё имя из SNI
//! (TLV `PP2_TYPE_AUTHORITY`, этап 14), протокол ALPN (`h2` — поток HTTP/2,
//! `PP2_TYPE_ALPN`), версия TLS (`PP2_TYPE_SSL`) и номер соединения клиента
//! у терминатора (`PP2_TYPE_UNIQUE_ID`: потоки одного соединения HTTP/2 —
//! один номер; этап 13). Принимается только с 127.0.0.1 — решает входная
//! точка, здесь только разбор.

use core::net::{IpAddr, Ipv6Addr};

/// Строка PROXY v1 вместе с CRLF не длиннее 107 байт.
pub const MAX_PROXY_LINE: usize = 107;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyHeader {
    /// Адрес и порт клиента (`TCP4` или `TCP6`). Адрес IPv4 в записи IPv6
    /// (`::ffff:a.b.c.d`) приводится к IPv4: иначе клиент обошёл бы списки
    /// и лимиты своего адреса.
    Tcp { addr: IpAddr, port: u16 },
    /// `PROXY UNKNOWN`: адрес не передан, остаётся адрес соединения.
    Unknown,
}

fn ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split(|&b| b == b'.');
    for o in &mut out {
        let p = parts.next()?;
        // Без ведущих нулей: «010» по-разному понимают разные разборщики.
        if p.is_empty()
            || p.len() > 3
            || (p.len() > 1 && p[0] == b'0')
            || !p.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        *o = u8::try_from(p.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'))).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Адрес `IPv6`; зон и скобок нет.
fn ipv6(s: &[u8]) -> Option<Ipv6Addr> {
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn port(s: &[u8]) -> Option<u16> {
    if s.is_empty()
        || s.len() > 5
        || (s.len() > 1 && s[0] == b'0')
        || !s.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    u16::try_from(s.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'))).ok()
}

/// Разбирает строку PROXY v1 в начале `buf`. `Ok(Some((длина, заголовок)))`
/// — строка целиком, `Ok(None)` — нужно больше байт, `Err` — не PROXY v1.
#[allow(clippy::result_unit_err)]
pub fn parse_proxy_v1(buf: &[u8]) -> Result<Option<(usize, ProxyHeader)>, ()> {
    const PREFIX: &[u8] = b"PROXY ";
    let n = buf.len().min(PREFIX.len());
    if buf[..n] != PREFIX[..n] {
        return Err(());
    }
    let Some(end) = buf.windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= MAX_PROXY_LINE {
            Err(())
        } else {
            Ok(None)
        };
    };
    if end + 2 > MAX_PROXY_LINE {
        return Err(());
    }
    let line = &buf[PREFIX.len()..end];
    if line.starts_with(b"UNKNOWN") {
        return Ok(Some((end + 2, ProxyHeader::Unknown)));
    }
    let mut f = line.split(|&b| b == b' ');
    let (Some(family), Some(src), Some(dst), Some(sport), Some(dport), None) =
        (f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
    else {
        return Err(());
    };
    let parse = |s| match family {
        b"TCP4" => ipv4(s).map(IpAddr::from),
        b"TCP6" => ipv6(s).map(|a| a.to_canonical()),
        _ => None,
    };
    let (Some(addr), Some(_), Some(port), Some(_)) =
        (parse(src), parse(dst), port(sport), port(dport))
    else {
        return Err(());
    };
    Ok(Some((end + 2, ProxyHeader::Tcp { addr, port })))
}

/// Подпись PROXY v2.
pub const PROXY_V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// Предел заголовка v2 (адреса, до IPv6, и TLV): терминатор шлёт адреса и имя.
pub const MAX_PROXY_V2: usize = 16 + 36 + 3 + 255 + 64 + 35;
/// Байт семейства и протокола: TCP по IPv4 и по IPv6.
const TCP4: u8 = 0x11;
const TCP6: u8 = 0x21;

/// Длина адресов и портов в заголовке v2 по байту семейства.
fn address_len(family: u8) -> Option<usize> {
    match family {
        TCP4 => Some(12),
        TCP6 => Some(36),
        _ => None,
    }
}
pub const PP2_TYPE_ALPN: u8 = 0x01;
pub const PP2_TYPE_AUTHORITY: u8 = 0x02;
pub const PP2_TYPE_UNIQUE_ID: u8 = 0x05;
pub const PP2_TYPE_SSL: u8 = 0x20;
pub const PP2_SUBTYPE_SSL_VERSION: u8 = 0x21;
/// SHA-256 открытого ключа из сертификата клиента, владение которым клиент
/// доказал рукопожатием (`PP2_TYPE_MIN_CUSTOM`).
pub const PP2_TYPE_CLIENT_KEY: u8 = 0xe0;
/// `PP2_CLIENT_SSL`: соединение клиента — по TLS.
const PP2_CLIENT_SSL: u8 = 0x01;

/// Разбирает заголовок PROXY v2 в начале `buf`: `Ok(Some((длина, адрес,
/// имя)))` — заголовок целиком, имя — диапазон байт `buf` (SNI клиента,
/// `PP2_TYPE_AUTHORITY`), `Ok(None)` — нужно больше байт, `Err` — не v2
/// или не TCP по IPv4 и IPv6 (команда `LOCAL` — [`ProxyHeader::Unknown`]).
#[allow(clippy::result_unit_err, clippy::type_complexity)]
pub fn parse_proxy_v2(
    buf: &[u8],
) -> Result<Option<(usize, ProxyHeader, Option<core::ops::Range<usize>>)>, ()> {
    let n = buf.len().min(PROXY_V2_SIGNATURE.len());
    if buf[..n] != PROXY_V2_SIGNATURE[..n] {
        return Err(());
    }
    if buf.len() < 16 {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if 16 + len > MAX_PROXY_V2 {
        return Err(());
    }
    if buf.len() < 16 + len {
        return Ok(None);
    }
    let total = 16 + len;
    match buf[12] {
        // LOCAL: адреса нет (проверка связи и т. п.).
        0x20 => return Ok(Some((total, ProxyHeader::Unknown, None))),
        0x21 => {}
        _ => return Err(()),
    }
    // PROXY: два адреса и два порта.
    let addresses = address_len(buf[13]).filter(|&n| len >= n).ok_or(())?;
    let a = &buf[16..16 + addresses];
    let addr = if buf[13] == TCP4 {
        IpAddr::from([a[0], a[1], a[2], a[3]])
    } else {
        let mut v6 = [0; 16];
        v6.copy_from_slice(&a[..16]);
        IpAddr::from(v6).to_canonical()
    };
    let port = u16::from_be_bytes([a[addresses - 4], a[addresses - 3]]);
    let mut authority = None;
    let mut i = 16 + addresses;
    while i < total {
        if i + 3 > total {
            return Err(());
        }
        let (kind, l) = (
            buf[i],
            usize::from(u16::from_be_bytes([buf[i + 1], buf[i + 2]])),
        );
        let start = i + 3;
        if start + l > total {
            return Err(());
        }
        if kind == PP2_TYPE_AUTHORITY {
            if authority.is_some() || l == 0 || l > 255 {
                return Err(());
            }
            authority = Some(start..start + l);
        }
        i = start + l;
    }
    Ok(Some((total, ProxyHeader::Tcp { addr, port }, authority)))
}

/// Сведения о соединении клиента с терминатором для TLV PROXY v2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyTls<'a> {
    /// Протокол ALPN (`h2`, `http/1.1`), не длиннее 16 байт.
    pub alpn: Option<&'a [u8]>,
    /// Версия TLS (`TLSv1.3`), не длиннее 16 байт.
    pub version: Option<&'a str>,
    /// Номер соединения клиента у терминатора (0 — не передавать).
    pub conn: u64,
    /// Ключ клиента ([`PP2_TYPE_CLIENT_KEY`]).
    pub client_key: Option<[u8; 32]>,
}

fn tlv(v: &mut alloc::vec::Vec<u8>, kind: u8, value: &[u8]) {
    v.push(kind);
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
}

/// Заголовок PROXY v2 для TCP с именем `authority` (SNI), как его шлёт
/// терминатор. Семейство — по адресам; если у них оно разное, IPv4
/// записывается в виде IPv6.
pub fn proxy_v2(
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    authority: Option<&str>,
) -> alloc::vec::Vec<u8> {
    proxy_v2_tls(src, dst, authority, &ProxyTls::default())
}

/// [`proxy_v2`] со сведениями о TLS: ALPN, версия, номер соединения.
/// Заголовок не длиннее [`MAX_PROXY_V2`]: длинные значения пропускаются.
pub fn proxy_v2_tls(
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    authority: Option<&str>,
    tls: &ProxyTls,
) -> alloc::vec::Vec<u8> {
    let mut tlvs = alloc::vec::Vec::new();
    if let Some(a) = authority.filter(|a| !a.is_empty() && a.len() <= 255) {
        tlv(&mut tlvs, PP2_TYPE_AUTHORITY, a.as_bytes());
    }
    if let Some(a) = tls.alpn.filter(|a| !a.is_empty() && a.len() <= 16) {
        tlv(&mut tlvs, PP2_TYPE_ALPN, a);
    }
    if tls.conn != 0 {
        tlv(&mut tlvs, PP2_TYPE_UNIQUE_ID, &tls.conn.to_be_bytes());
    }
    if let Some(key) = &tls.client_key {
        tlv(&mut tlvs, PP2_TYPE_CLIENT_KEY, key);
    }
    if let Some(ver) = tls.version.filter(|v| !v.is_empty() && v.len() <= 16) {
        let mut ssl = alloc::vec![PP2_CLIENT_SSL, 0, 0, 0, 0];
        tlv(&mut ssl, PP2_SUBTYPE_SSL_VERSION, ver.as_bytes());
        tlv(&mut tlvs, PP2_TYPE_SSL, &ssl);
    }
    let mut addresses = alloc::vec::Vec::with_capacity(36);
    let family = if let (IpAddr::V4(s), IpAddr::V4(d)) = (src.0, dst.0) {
        addresses.extend_from_slice(&s.octets());
        addresses.extend_from_slice(&d.octets());
        TCP4
    } else {
        for a in [src.0, dst.0] {
            let a = match a {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            };
            addresses.extend_from_slice(&a.octets());
        }
        TCP6
    };
    let mut v = alloc::vec::Vec::with_capacity(16 + 36 + tlvs.len());
    v.extend_from_slice(PROXY_V2_SIGNATURE);
    v.extend_from_slice(&[0x21, family]);
    v.extend_from_slice(&((addresses.len() + 4 + tlvs.len()) as u16).to_be_bytes());
    v.extend_from_slice(&addresses);
    v.extend_from_slice(&src.1.to_be_bytes());
    v.extend_from_slice(&dst.1.to_be_bytes());
    v.extend_from_slice(&tlvs);
    v
}

/// Значение TLV `kind` в заголовке PROXY v2 длиной `total` (из
/// [`parse_proxy_v2`]): диапазон байт `buf`. Для `PP2_TYPE_SSL` —
/// подтип версии [`PP2_SUBTYPE_SSL_VERSION`] внутри него.
pub fn proxy_v2_tlv(buf: &[u8], total: usize, kind: u8) -> Option<core::ops::Range<usize>> {
    let total = total.min(buf.len());
    let mut i = 16 + address_len(*buf.get(13)?)?;
    while i + 3 <= total {
        let (k, l) = (
            buf[i],
            usize::from(u16::from_be_bytes([buf[i + 1], buf[i + 2]])),
        );
        let start = i + 3;
        if start + l > total {
            return None;
        }
        if k == kind {
            return Some(start..start + l);
        }
        if k == PP2_TYPE_SSL && kind == PP2_SUBTYPE_SSL_VERSION && l >= 5 {
            let mut j = start + 5;
            while j + 3 <= start + l {
                let (sk, sl) = (
                    buf[j],
                    usize::from(u16::from_be_bytes([buf[j + 1], buf[j + 2]])),
                );
                if j + 3 + sl > start + l {
                    return None;
                }
                if sk == kind {
                    return Some(j + 3..j + 3 + sl);
                }
                j += 3 + sl;
            }
        }
        i = start + l;
    }
    None
}
