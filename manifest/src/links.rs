//! Частные сети: `[network.ИМЯ]` — адаптер кроме основного, его адреса и
//! сети за ним. Ключи в начале манифеста (`ipv4_address` и прочие) относятся
//! к основной (публичной) сети.
//!
//! Адрес принадлежит ровно одной сети ([`of`]): адреса подсетей, шлюзов и
//! `routes` — частной, остальные — основной. От состояния адаптера это не
//! зависит: без адаптера или линка частные адреса недоступны, а не видны
//! через публичный шлюз.

use crate::{Cidr, Error, Keys, Network, Rule, host4, host6, ipv4, network, parse_ipv6, prefix, toml};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

/// Частных сетей не больше.
pub const MAX_LINKS: usize = 3;
/// Маршрутов у сети не больше.
pub const MAX_ROUTES: usize = 4;

/// Частная сеть `[network.ИМЯ]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    /// MAC адаптера (`mac`). Без него — следующий адаптер после основного в
    /// порядке PCI.
    pub mac: Option<[u8; 6]>,
    /// MTU сети (`mtu`), не больше MTU адаптера: у Hetzner Networks — 1450.
    pub mtu: Option<u16>,
    /// Адрес и длина префикса. В манифесте его может не быть: тогда он — из
    /// секрета `net/ipv4`, свой у каждого сервера.
    pub address: Option<([u8; 4], u8)>,
    pub gateway: Option<[u8; 4]>,
    pub address6: Option<(Ipv6Addr, u8)>,
    pub gateway6: Option<Ipv6Addr>,
    /// Сети за шлюзом (`routes`, обоих семейств). Маршрута по умолчанию у
    /// частной сети не бывает.
    pub routes: Vec<Cidr>,
}

/// Имя, которое сети не дать: так называются основная сеть и обе стороны
/// вывода.
const RESERVED: [&str; 3] = ["main", "public", "dns"];

/// Самые широкие маршруты: более широкий почти наверняка увёл бы в частную
/// сеть чужие адреса.
const MIN_ROUTE4: u8 = 8;
const MIN_ROUTE6: u8 = 7;

impl Link {
    /// Адреса этой сети: подсети своих адресов, шлюзы и `routes`.
    pub fn prefixes(&self) -> Vec<Cidr> {
        let own4 = self.address.map(|(a, p)| Cidr::around(a.into(), p));
        let own6 = self.address6.map(|(a, p)| Cidr::around(a.into(), p));
        let gateway4 = self.gateway.map(|a| Cidr::around(a.into(), 32));
        let gateway6 = self
            .gateway6
            .filter(|a| !a.is_unicast_link_local())
            .map(|a| Cidr::around(a.into(), 128));
        [own4, own6, gateway4, gateway6]
            .into_iter()
            .flatten()
            .chain(self.routes.iter().copied())
            .collect()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.prefixes().iter().any(|n| n.contains(ip))
    }

    /// Ключи сети из секрета поверх ключей манифеста.
    fn override_with(&mut self, over: &Link) {
        self.mac = over.mac.or(self.mac);
        self.mtu = over.mtu.or(self.mtu);
        self.address = over.address.or(self.address);
        self.gateway = over.gateway.or(self.gateway);
        self.address6 = over.address6.or(self.address6);
        self.gateway6 = over.gateway6.or(self.gateway6);
        if !over.routes.is_empty() {
            self.routes = over.routes.clone();
        }
    }
}

/// Сеть адреса `ip`: номер в `links` или `None` — основная.
pub fn of(links: &[Link], ip: IpAddr) -> Option<usize> {
    links.iter().position(|l| l.contains(ip))
}

/// Сети машины: ключи секрета `net/ipv4` поверх манифеста, по имени. Сеть,
/// которой в манифесте нет, — ошибка: правила `outbound` о ней не знают.
pub fn merge(manifest: &[Link], secret: &[Link]) -> Result<Vec<Link>, &'static str> {
    let mut out = manifest.to_vec();
    for over in secret {
        out.iter_mut()
            .find(|l| l.name == over.name)
            .ok_or("no such network in the manifest")?
            .override_with(over);
    }
    check(&out)?;
    Ok(out)
}

/// Ключи секции `[network.ИМЯ]`.
pub(crate) fn link(name: &str, keys: &mut Keys, line: usize) -> Result<Link, Error> {
    if RESERVED.contains(&name) {
        return Err(Error {
            line,
            msg: "network: the names main, public and dns are taken",
        });
    }
    let mut l = Link {
        name: name.into(),
        ..Link::default()
    };
    if let Some((v, line)) = keys.string("mac")? {
        l.mac = Some(mac(&v).ok_or(Error {
            line,
            msg: "mac: \"86:00:00:12:34:56\", not a group address",
        })?);
    }
    if let Some((v, line)) = keys.int("mtu")? {
        let mtu = u16::try_from(v).ok().filter(|n| (1280..=9216).contains(n));
        l.mtu = Some(mtu.ok_or(Error {
            line,
            msg: "mtu: 1280..9216",
        })?);
    }
    if let Some((v, line)) = keys.string("ipv4_address")? {
        let parsed = v.split_once('/').and_then(|(a, p)| {
            Some((
                ipv4(a).filter(|&a| host4(a))?,
                prefix(p, 32).filter(|&p| p >= MIN_ROUTE4)?,
            ))
        });
        l.address = Some(parsed.ok_or(Error {
            line,
            msg: "ipv4_address: \"10.0.0.2/n\" (n 8..32)",
        })?);
    }
    if let Some((v, line)) = keys.string("ipv4_gateway")? {
        l.gateway = Some(ipv4(&v).filter(|&a| host4(a)).ok_or(Error {
            line,
            msg: "ipv4_gateway: \"a.b.c.d\"",
        })?);
    }
    if let Some((v, line)) = keys.string("ipv6_address")? {
        let parsed = v.split_once('/').and_then(|(a, p)| {
            Some((
                parse_ipv6(a).filter(host6)?,
                prefix(p, 128).filter(|&p| p >= 16)?,
            ))
        });
        l.address6 = Some(parsed.ok_or(Error {
            line,
            msg: "ipv6_address: \"fd00::2/n\" (n 16..128), not link-local",
        })?);
    }
    if let Some((v, line)) = keys.string("ipv6_gateway")? {
        let gateway =
            parse_ipv6(&v).filter(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast());
        l.gateway6 = Some(gateway.ok_or(Error {
            line,
            msg: "ipv6_gateway: \"fe80::1\" or \"fd00::1\"",
        })?);
    }
    if let Some((list, line)) = keys.list("routes")? {
        let msg = "routes: 1..4 networks \"10.0.0.0/16\" (from /8) or \"fd00::/48\" (from /7), not loopback, link-local or multicast";
        if list.is_empty() || list.len() > MAX_ROUTES {
            return Err(Error { line, msg });
        }
        for r in list {
            let net = Cidr::parse(&r)
                .filter(|n| n.prefix >= if n.addr.is_ipv4() { MIN_ROUTE4 } else { MIN_ROUTE6 })
                .filter(|n| !l.routes.contains(n))
                .ok_or(Error { line, msg })?;
            l.routes.push(net);
        }
    }
    if l.prefixes().is_empty() {
        return Err(Error {
            line,
            msg: "network: an address or routes are required",
        });
    }
    Ok(l)
}

fn mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        let p = parts.next()?;
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    (parts.next().is_none() && out != [0; 6] && out[0] & 1 == 0).then_some(out)
}

/// Ключи сетей вместе: шлюз у каждого маршрута, адреса разных сетей не
/// пересекаются.
fn check(links: &[Link]) -> Result<(), &'static str> {
    for (i, l) in links.iter().enumerate() {
        let (v4, v6): (Vec<&Cidr>, Vec<&Cidr>) = l.routes.iter().partition(|n| n.addr.is_ipv4());
        if !v4.is_empty() && l.gateway.is_none() || !v6.is_empty() && l.gateway6.is_none() {
            return Err("network: routes need ipv4_gateway or ipv6_gateway of the same family");
        }
        let prefixes = l.prefixes();
        if prefixes.iter().any(|n| crate::scope(n.addr).is_some()) {
            return Err("network: loopback, link-local and multicast addresses belong to no private network");
        }
        if links[i + 1..]
            .iter()
            .flat_map(Link::prefixes)
            .any(|n| prefixes.iter().any(|m| m.overlaps(&n)))
        {
            return Err("network: addresses of two networks overlap");
        }
        if links[i + 1..]
            .iter()
            .any(|o| o.mac.is_some() && o.mac == l.mac)
        {
            return Err("network: two networks with the same mac");
        }
    }
    Ok(())
}

/// Проверка манифеста целиком: основная сеть не попадает в частные, а
/// правила `outbound` называют сеть, которой принадлежат их адреса.
pub(crate) fn check_manifest<'a>(
    main: &Network,
    links: &[Link],
    rules: impl Iterator<Item = &'a Rule>,
) -> Result<(), Error> {
    let whole = |msg| Error { line: 0, msg };
    check(links).map_err(whole)?;
    let own4 = main.address.iter().chain(&main.extra);
    let own6 = main.address6.iter().chain(&main.extra6);
    let mut own = own4
        .map(|&(a, _)| IpAddr::from(a))
        .chain(own6.map(|&(a, _)| IpAddr::V6(a)))
        .chain(main.gateway.map(IpAddr::from))
        .chain(main.gateway6.map(IpAddr::V6));
    if own.any(|a| of(links, a).is_some()) {
        return Err(whole(
            "network: the address or gateway of the main network is inside a [network.*]",
        ));
    }
    for rule in rules {
        let net = match rule.base() {
            Rule::Addr { net: Some(n), .. } => Some(*n),
            _ => None,
        };
        match rule.network() {
            Some(name) => {
                let link = links.iter().find(|l| l.name == name).ok_or(whole(
                    "outbound: no [network.*] with the name after \"@\"",
                ))?;
                let inside = |n: Cidr| {
                    link.prefixes()
                        .iter()
                        .any(|p| p.prefix <= n.prefix && p.contains(n.addr))
                };
                if net.is_some_and(|n| !inside(n)) {
                    return Err(whole(
                        "outbound: the address is not in the network after \"@\" (its subnet, gateway or routes)",
                    ));
                }
            }
            // Сеть шире частной без `@` значит «остальные адреса».
            None => {
                let inside = |n: Cidr| {
                    links
                        .iter()
                        .flat_map(Link::prefixes)
                        .any(|p| p.prefix <= n.prefix && p.contains(n.addr))
                };
                if net.is_some_and(inside) {
                    return Err(whole(
                        "outbound: the address is in a [network.*]: add its name, \"10.0.0.5:5432@private\"",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Сеть машины из секрета развёртывания `net/ipv4`: ключи основной сети, как
/// в начале манифеста (если есть, адрес обязателен), и секции
/// `[network.ИМЯ]` — ключи частных сетей поверх манифеста ([`merge`]).
pub fn machine(text: &str) -> Result<(Option<Network>, Vec<Link>), Error> {
    let mut main = None;
    let mut links = Vec::new();
    for section in &toml::parse(text)? {
        let mut keys = Keys {
            entries: &section.entries,
            used: alloc::vec![false; section.entries.len()],
        };
        match section.kind.as_str() {
            "" if section.entries.is_empty() => {}
            "" => main = Some(network(&mut keys)?),
            "network" => links.push(link(&section.name, &mut keys, section.line)?),
            _ => {
                return Err(Error {
                    line: section.line,
                    msg: "net/ipv4: only [network.NAME] sections and ipv4_address, ipv4_gateway, ipv4_extra, ipv6_address, ipv6_gateway, ipv6_extra, slaac, slaac_router, dns, dhcp",
                });
            }
        }
        keys.finish()?;
    }
    let addressed = |n: &Network| {
        n.address.is_some() || n.address6.is_some() || !n.extra.is_empty() || !n.extra6.is_empty()
    };
    if main.as_ref().map_or(links.is_empty(), |n| !addressed(n)) {
        return Err(Error {
            line: 0,
            msg: "net/ipv4: ipv4_address or ipv6_address is required",
        });
    }
    Ok((main, links))
}
