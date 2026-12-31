//! Частные сети (`[network.ИМЯ]` манифеста, `wsos_manifest::links`): второй
//! и следующие адаптеры, каждый — со своим интерфейсом smoltcp над общим
//! набором сокетов (`net::Net::links`).
//!
//! Адрес принадлежит ровно одной сети, и это решает всё остальное:
//! - куда уходит пакет: интерфейс отправляет только по адресам своей сети
//!   (`Interface::set_scope`). Частная сеть без линка или адаптера —
//!   `ENETUNREACH`, а не путь через публичный шлюз;
//! - откуда он приходит ([`admits`]): пакет с частным адресом отправителя из
//!   основной сети (и наоборот) отбрасывается. Поэтому списки `ssh_allow`,
//!   `allow` и `trusted_proxies` с частными адресами действуют только на
//!   частном адаптере;
//! - какое правило `outbound` действует: о частной сети — только с её именем.

use super::Net;
use crate::{metrics, time};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use smoltcp::iface::Interface;
use smoltcp::socket::{Socket, tcp};
use smoltcp::wire::{IpCidr, Ipv4Address, Ipv4Cidr, Ipv6Cidr};
use wsos_manifest::links::Link;
use wsos_manifest::{Cidr, Rule};

/// Сеть и её адреса. Список не меняется после [`set`].
struct Known {
    link: Link,
    prefixes: Vec<Cidr>,
}

static KNOWN: AtomicPtr<Vec<Known>> = AtomicPtr::new(core::ptr::null_mut());
/// Протокол IPv6 включён в основной сети.
static MAIN_IPV6: AtomicBool = AtomicBool::new(false);

/// Частная сеть с адаптером.
pub struct Attached {
    /// Номер в [`KNOWN`].
    pub index: usize,
    pub iface: Interface,
    pub device: super::device::NetDevice,
    mac: [u8; 6],
    pub up: bool,
    /// Когда пропал линк; `None` — он есть дольше [`STEADY_US`] или
    /// соединения уже сброшены.
    down_us: Option<u64>,
    /// Когда линк появился.
    up_us: u64,
}

/// Как часто спрашивать адаптер о линке, мкс: у virtio это выход в гипервизор.
const CHECK_US: u64 = 500_000;
/// Через сколько без линка сбрасываются соединения частной сети, мкс:
/// короткий обрыв (переключение на стороне провайдера) они переживают.
const CUT_US: u64 = 5_000_000;
/// Линк, который появился на меньшее время, обрыва не кончает, мкс: иначе
/// мигающий адаптер держал бы соединения без связи без конца.
const STEADY_US: u64 = 2_000_000;
/// Строка об отказе соединения — не чаще, мкс.
const LOG_US: u64 = 10_000_000;
static NEXT_CHECK: AtomicU64 = AtomicU64::new(0);
static NEXT_LOG: AtomicU64 = AtomicU64::new(0);

fn known() -> &'static [Known] {
    let p = KNOWN.load(Ordering::Acquire);
    if p.is_null() {
        return &[];
    }
    // SAFETY: указатель — из `Box::leak` в `set`, больше не меняется.
    unsafe { &*p }
}

/// Сети машины; один раз, до инициализации адаптеров.
pub(super) fn set(links: Vec<Link>, main_ipv6: bool) {
    MAIN_IPV6.store(main_ipv6, Ordering::Relaxed);
    if links.is_empty() {
        return;
    }
    let list = links
        .into_iter()
        .map(|link| Known {
            prefixes: link.prefixes(),
            link,
        })
        .collect();
    KNOWN.store(Box::leak(Box::new(list)), Ordering::Release);
}

/// Частная сеть адреса `ip`; `None` — основная.
pub fn of(ip: IpAddr) -> Option<usize> {
    let known = known();
    if known.is_empty() {
        return None;
    }
    let ip = ip.to_canonical();
    known
        .iter()
        .position(|k| k.prefixes.iter().any(|n| n.contains(ip)))
        .filter(|_| wsos_manifest::scope(ip).is_none())
}

/// Имя частной сети адреса `ip`.
pub fn name_of(ip: IpAddr) -> Option<&'static str> {
    of(ip).map(|i| known()[i].link.name.as_str())
}

/// Разрешает ли правило `rule` соединение с `ip:port` (в своей сети). На
/// широковещательный адрес подсети — только правило ровно о нём.
pub fn allows(
    rule: &Rule,
    ip: IpAddr,
    port: u16,
    dns: &[IpAddr],
    resolves: &dyn Fn(&str, IpAddr) -> bool,
) -> bool {
    let exact = || matches!(rule.base(), Rule::Addr { net: Some(n), .. } if n.is_host());
    (!super::own::is_broadcast(ip) || exact())
        && rule.allows_on(name_of(ip), ip, port, dns, resolves)
}

/// Служебные адреса внутри частных сетей: они — основной.
pub(super) fn holes() -> Vec<IpCidr> {
    let nets = || known().iter().flat_map(|k| &k.prefixes);
    wsos_manifest::SCOPES
        .iter()
        .filter(|area| nets().any(|n| n.overlaps(area)))
        .map(|n| IpCidr::new(n.addr.into(), n.prefix))
        .collect()
}

/// Адреса всех частных сетей (`None`) или одной — для `Interface::set_scope`.
pub(super) fn scope(index: Option<usize>) -> Vec<IpCidr> {
    known()
        .iter()
        .enumerate()
        .filter(|(i, _)| index.is_none_or(|want| want == *i))
        .flat_map(|(_, k)| &k.prefixes)
        .map(|n| IpCidr::new(n.addr.into(), n.prefix))
        .collect()
}

/// Может ли кадр прийти из сети `on` (`None` — основная): отправитель и
/// получатель — её адреса. Из частной сети не принимаются ни DHCP, ни
/// объявления маршрутизатора: её адреса заданы манифестом. Короткие кадры
/// разберёт и отбросит smoltcp.
pub(super) fn admits(on: Option<usize>, frame: &[u8]) -> bool {
    if known().is_empty() {
        return true;
    }
    let v4 = |at: usize| {
        frame
            .get(at..at + 4)
            .and_then(|a| <[u8; 4]>::try_from(a).ok())
            .map(|a| IpAddr::V4(Ipv4Addr::from(a)))
    };
    let v6 = |at: usize| {
        frame
            .get(at..at + 16)
            .and_then(|a| <[u8; 16]>::try_from(a).ok())
            .map(Ipv6Addr::from)
    };
    let here = |ip: IpAddr| of(ip) == on;
    match frame.get(12..14) {
        Some([0x08, 0x00]) => {
            let (Some(src), Some(dst)) = (v4(14 + 12), v4(14 + 16)) else {
                return true;
            };
            here(src) && here(dst)
        }
        // ARP: отправитель; чужую цель отбросит smoltcp.
        Some([0x08, 0x06]) => v4(14 + 14).is_none_or(here),
        Some([0x86, 0xDD]) => {
            let (Some(src), Some(dst)) = (v6(14 + 8), v6(14 + 24)) else {
                return true;
            };
            let Some(index) = on else {
                return MAIN_IPV6.load(Ordering::Relaxed)
                    && of(src.into()).is_none()
                    && of(dst.into()).is_none();
            };
            if known()[index].link.address6.is_none() {
                return false;
            }
            // NDP говорит с link-local адресов (и `::` при проверке адреса);
            // остальное — только от адресов сети.
            let icmp = frame.get(14 + 6) == Some(&58);
            let advertisement = icmp && frame.get(14 + 40) == Some(&134);
            let from = here(src.into())
                || icmp && (src.is_unicast_link_local() || src.is_unspecified());
            let to = here(dst.into()) || dst.is_multicast() || dst.is_unicast_link_local();
            from && to && !advertisement
        }
        _ => true,
    }
}

/// Интерфейс частной сети `index` над адаптером `device`.
pub(super) fn attach(
    index: usize,
    mut device: super::device::NetDevice,
    mac: [u8; 6],
    up: bool,
    mut config: smoltcp::iface::Config,
) -> Attached {
    let link = &known()[index].link;
    config.slaac = false;
    let mut iface = Interface::new(config, &mut device, super::now());
    iface.set_scope(smoltcp::iface::Scope::Only, &scope(Some(index)), &holes());
    iface.update_ip_addrs(|addrs| {
        let v4 = link
            .address
            .map(|(a, p)| IpCidr::Ipv4(Ipv4Cidr::new(a.into(), p)));
        let v6 = link
            .address6
            .map(|(a, p)| IpCidr::Ipv6(Ipv6Cidr::new(a, p)));
        let local = v6.and_then(|_| super::link_local(mac)).map(IpCidr::Ipv6);
        for a in [v4, v6, local].into_iter().flatten() {
            addrs.push(a).expect("too many IP addresses");
        }
    });
    iface.routes_mut().update(|routes| {
        for n in &link.routes {
            let via = match n.addr {
                IpAddr::V4(_) => link.gateway.map(|g| Ipv4Address::from(g).into()),
                IpAddr::V6(_) => link.gateway6.map(Into::into),
            };
            let Some(via_router) = via else { continue };
            routes
                .push(smoltcp::iface::Route {
                    cidr: IpCidr::new(n.addr.into(), n.prefix),
                    via_router,
                    preferred_until: None,
                    expires_at: None,
                })
                .expect("too many routes");
        }
    });
    Attached {
        index,
        iface,
        device,
        mac,
        up,
        down_us: (!up).then(time::uptime_us),
        up_us: 0,
    }
}

/// Линк адаптеров; соединения сети, у которой его нет дольше [`CUT_US`],
/// сбрасываются: программа узнаёт об обрыве сразу, а не по срокам TCP, и
/// новое соединение получает `ENETUNREACH`.
pub(super) fn follow(net: &mut Net) {
    let now = time::uptime_us();
    if net.links.is_empty() || now < NEXT_CHECK.load(Ordering::Relaxed) {
        return;
    }
    NEXT_CHECK.store(now + CHECK_US, Ordering::Relaxed);
    let mut down = 0;
    for l in &mut net.links {
        let name = &known()[l.index].link.name;
        let up = l.device.link_up();
        if up != l.up {
            l.up = up;
            match up {
                true => l.up_us = now,
                false => l.down_us = l.down_us.or(Some(now)),
            }
            log!(
                "net",
                "{}network {name}: link {}",
                if up { "" } else { "WARNING: " },
                if up { "up" } else { "down, its addresses are unreachable" }
            );
        }
        down += u64::from(!up);
        if up {
            if now - l.up_us >= STEADY_US {
                l.down_us = None;
            }
            continue;
        }
        if l.down_us.is_none_or(|t| now - t < CUT_US) {
            continue;
        }
        l.down_us = None;
        let mut cut = 0;
        for (_, socket) in net.sockets.iter_mut() {
            let Socket::Tcp(s) = socket else { continue };
            let gone = s.remote_endpoint().is_some_and(|e| {
                let ip = IpAddr::from(e.addr);
                of(ip) == Some(l.index) && !super::own::is_own(ip)
            });
            if gone && s.state() != tcp::State::Closed {
                s.abort();
                cut += 1;
            }
        }
        if cut > 0 {
            log!(
                "net",
                "network {name}: no steady link for {} s, {cut} connections closed",
                CUT_US / 1_000_000
            );
        }
    }
    metrics::NET_LINKS_DOWN.set(down + (known().len() - net.links.len()) as u64);
}

/// Почему до адреса `ip` частной сети нет пути; `None` — адрес основной сети.
pub fn why_unreachable(ip: IpAddr) -> Option<String> {
    let index = of(ip)?;
    let link = &known()[index].link;
    let state = super::with(|net| net.links.iter().find(|l| l.index == index).map(|l| l.up));
    let why = match state {
        None => "has no adapter",
        Some(false) => "has no link",
        Some(true) => "has no address of this family",
    };
    Some(alloc::format!("network {} {why}", link.name))
}

/// Программа `who` не соединилась с `ip:port`: пути нет. Строка в лог, если
/// адрес — частной сети.
pub fn refused(ip: IpAddr, port: u16) {
    let Some(why) = why_unreachable(ip) else {
        return;
    };
    metrics::NET_LINK_REFUSED.inc();
    let now = time::uptime_us();
    let next = NEXT_LOG.load(Ordering::Relaxed);
    if now >= next
        && NEXT_LOG
            .compare_exchange(next, now + LOG_US, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        log!(
            "net",
            "WARNING: {}: ENETUNREACH (private addresses never go through the public gateway)",
            alloc::format!("{why}, connect to {}", core::net::SocketAddr::new(ip, port))
        );
    }
}

/// Строки команды `net`: сеть, адреса, маршруты, адаптер.
pub fn report(out: &mut String) {
    for (i, k) in known().iter().enumerate() {
        let l = &k.link;
        let _ = write!(out, "network  {}", l.name);
        if let Some((a, p)) = l.address {
            let _ = write!(out, ", {}/{p}", Ipv4Addr::from(a));
        }
        if let Some((a, p)) = l.address6 {
            let _ = write!(out, ", {a}/{p}");
        }
        if !l.routes.is_empty() {
            let routes: Vec<String> = l.routes.iter().map(|r| alloc::format!("{r}")).collect();
            let via: Vec<String> = l
                .gateway
                .map(|g| alloc::format!("{}", Ipv4Addr::from(g)))
                .into_iter()
                .chain(l.gateway6.map(|g| alloc::format!("{g}")))
                .collect();
            let _ = write!(out, ", {} via {}", routes.join(" "), via.join(" "));
        }
        let state = super::with(|net| {
            let a = net.links.iter().find(|a| a.index == i)?;
            Some((a.mac, a.up))
        });
        let _ = match state {
            Some((mac, up)) => writeln!(
                out,
                ", adapter {}, link {}",
                smoltcp::wire::EthernetAddress(mac),
                if up { "up" } else { "down" }
            ),
            None => writeln!(out, ", NO ADAPTER"),
        };
    }
}

/// MAC адаптера сети `index`, если он задан, и её MTU.
pub(super) fn wanted(index: usize) -> (Option<[u8; 6]>, Option<u16>) {
    let l = &known()[index].link;
    (l.mac, l.mtu)
}

pub(super) fn count() -> usize {
    known().len()
}

pub(super) fn name(index: usize) -> &'static str {
    &known()[index].link.name
}

/// Есть ли IPv6 хотя бы в одной частной сети.
pub(super) fn any_ipv6() -> bool {
    known().iter().any(|k| k.link.address6.is_some())
}
