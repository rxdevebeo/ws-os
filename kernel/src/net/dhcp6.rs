//! Адрес IPv6 от сервера DHCPv6 (крейт `wsos-dhcp6`), когда так велит
//! объявление маршрутизатора (флаг M): AWS и Google Cloud иначе IPv6 не дают.
//! Адрес ставится с длиной 128: соседние адреса канала он не обещает, пакеты
//! идут через маршрутизатор из объявления.
//!
//! Адрес из манифеста главнее: с `ipv6_address` клиента нет.

use super::Net;
use crate::time;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::udp;
use smoltcp::wire::{IpCidr, IpEndpoint, Ipv6Cidr};
use wsos_dhcp6::{CLIENT_PORT, Client, SERVER_PORT, SERVERS};

pub(super) struct Dhcp6 {
    socket: SocketHandle,
    mac: [u8; 6],
    local: Ipv6Addr,
    /// `None` — маршрутизатор ещё не велел спрашивать.
    client: Option<Client>,
    /// Адрес, стоящий на интерфейсе.
    address: Option<Ipv6Addr>,
    /// Серверы DNS заданы манифестом: из ответа не берутся.
    own_dns: bool,
}

fn random() -> u32 {
    let mut bytes = [0; 4];
    // Без генератора номер обмена предсказуем только соседу по каналу, а он и
    // так видит его в кадре.
    if crate::rng::fill(&mut bytes).is_err() {
        return time::uptime_us() as u32;
    }
    u32::from_ne_bytes(bytes)
}

impl Dhcp6 {
    pub fn new(sockets: &mut SocketSet<'static>, mac: [u8; 6], local: Ipv6Addr, own_dns: bool) -> Self {
        let buffer = |packets: usize, bytes: usize| {
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; packets], vec![0; bytes])
        };
        // Приём — с запасом: ответы нескольких серверов и чужие датаграммы
        // приходят пачкой, и нужный ответ не должен остаться за ней.
        let mut socket = udp::Socket::new(buffer(16, 8192), buffer(1, 1024));
        socket.bind(CLIENT_PORT).expect("dhcpv6 client port");
        Dhcp6 {
            socket: sockets.add(socket),
            mac,
            local,
            client: None,
            address: None,
            own_dns,
        }
    }

    fn send(&self, sockets: &mut SocketSet<'static>, message: &[u8]) {
        let mut to = udp::UdpMetadata::from(IpEndpoint::new(SERVERS.into(), SERVER_PORT));
        to.local_address = Some(self.local.into());
        // Буфер полон — карта не отправляет: клиент повторит в свой срок.
        let _ = sockets.get_mut::<udp::Socket>(self.socket).send_slice(message, to);
    }
}

/// Ответы сервера и сроки клиента; из опроса сети.
pub(super) fn follow(net: &mut Net) {
    let Some(state) = &mut net.dhcp6 else { return };
    let now = time::uptime_us();
    let client = match &mut state.client {
        Some(client) => client,
        None if net.iface.slaac_managed() => {
            log!("net", "dhcpv6: the router tells to ask a server for the address");
            state.client.insert(Client::new(state.mac, now, random()))
        }
        None => return,
    };
    let socket = net.sockets.get_mut::<udp::Socket>(state.socket);
    while let Ok((data, _)) = socket.recv() {
        client.receive(data, now, random());
    }
    let message = if now >= client.poll_at() { client.poll(now, random()) } else { None };
    let lease = client.lease().map(|l| (l.address, l.valid_until));
    let dns: Vec<IpAddr> = client.lease().map_or_else(Vec::new, |l| l.dns.iter().map(|&a| a.into()).collect());
    if let Some(message) = message {
        state.send(&mut net.sockets, &message);
    }
    if !state.own_dns && *super::DNS6.lock() != dns {
        log!("net", "dhcpv6: dns {dns:?}");
        let mut all = super::DNS.lock();
        all.retain(IpAddr::is_ipv4);
        all.extend(&dns);
        *super::DNS6.lock() = dns;
    }
    let address = lease.map(|l| l.0);
    if state.address == address {
        return;
    }
    let old = core::mem::replace(&mut state.address, address);
    let before = super::primary();
    let mut full = false;
    net.iface.update_ip_addrs(|addrs| {
        let cidr = |a| IpCidr::Ipv6(Ipv6Cidr::new(a, 128));
        addrs.retain(|a| old.is_none_or(|old| *a != cidr(old)));
        if let Some(new) = address
            && !addrs.iter().any(|a| a.address() == new.into())
        {
            full = addrs.push(cidr(new)).is_err();
        }
    });
    super::sync_own(net);
    match (lease, old) {
        _ if full => log!("net", "WARNING: dhcpv6: no room for the address among those of the machine"),
        (Some((a, u64::MAX)), _) => log!("net", "dhcpv6: ipv6 {a}, no time limit"),
        (Some((a, until)), _) => log!("net", "dhcpv6: ipv6 {a} for {} s", (until - now) / 1_000_000),
        (None, Some(old)) => log!("net", "dhcpv6: ipv6 {old} is gone"),
        (None, None) => {}
    }
    super::note_change(before);
}

/// Машину выключают: адрес серверу больше не нужен держать. При перезагрузке
/// не зовётся — иначе за эти секунды его мог бы получить другой.
pub fn release() {
    super::with(|net| {
        let Some(state) = &mut net.dhcp6 else { return };
        let Some(message) = state.client.as_mut().and_then(|c| c.release(random())) else {
            return;
        };
        state.send(&mut net.sockets, &message);
        log!("net", "dhcpv6: address released");
        // Клиент больше не спрашивает: адрес стоит до выключения.
        net.dhcp6 = None;
    });
    super::poll();
}
