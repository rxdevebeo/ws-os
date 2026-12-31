use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[path = "../../../kernel/src/net/filter.rs"]
pub mod filter;
#[path = "../../../kernel/src/net/isn.rs"]
pub mod isn;
#[path = "../../../kernel/src/net/names.rs"]
pub mod names;
#[path = "../../../kernel/src/net/resolve.rs"]
pub mod resolve;
#[path = "../../../kernel/src/net/pipe.rs"]
pub mod pipe;
#[path = "../../../kernel/src/net/ring.rs"]
pub mod ring;
#[path = "../../../kernel/src/net/txbuf.rs"]
pub mod txbuf;

pub mod own {
    use super::*;

    pub fn set_own(addrs: &[IpAddr]) {
        *OWN.lock().unwrap() = addrs.to_vec();
    }

    pub fn is_own(addr: IpAddr) -> bool {
        let addr = addr.to_canonical();
        addr.is_loopback() || OWN.lock().unwrap().contains(&addr)
    }

    pub fn set_ipv6(enabled: bool) {
        IPV6.store(enabled, Ordering::Relaxed);
    }

    pub fn ipv6_enabled() -> bool {
        IPV6.load(Ordering::Relaxed)
    }
}

pub mod tcp {
    use super::*;

    pub fn set_trusted(addrs: &[IpAddr]) {
        *TRUSTED.lock().unwrap() = addrs.to_vec();
    }

    pub fn is_trusted(addr: IpAddr) -> bool {
        TRUSTED.lock().unwrap().contains(&addr)
    }

    pub fn set_trusted_proxy(addrs: &[IpAddr]) {
        *TRUSTED_PROXY.lock().unwrap() = addrs.to_vec();
    }

    pub fn is_trusted_proxy(addr: IpAddr) -> bool {
        TRUSTED_PROXY.lock().unwrap().contains(&addr)
    }

    pub fn set_cookie_ports(ports: &[u16]) {
        *COOKIE_PORTS.lock().unwrap() = ports.to_vec();
    }

    pub fn cookie_mode(port: u16) -> bool {
        COOKIE_PORTS.lock().unwrap().contains(&port)
    }

    /// Порт 8443 закрыт для клиентов снаружи.
    pub fn has_pool(_src: smoltcp::wire::IpAddress, _dst: smoltcp::wire::IpAddress, port: u16) -> bool {
        port != 8443
    }

    pub fn may_land(_port: u16, _client: smoltcp::wire::IpEndpoint) -> bool {
        true
    }

    pub fn syn_drop_policy(
        _src: smoltcp::wire::IpAddress,
        _dst: smoltcp::wire::IpAddress,
        _port: u16,
    ) -> bool {
        false
    }

    /// Сокетов здесь нет: туннель к клиенту по TCP тесты не зовут.
    pub fn with_socket<R>(
        _handle: smoltcp::iface::SocketHandle,
        _f: impl FnOnce(&mut smoltcp::socket::tcp::Socket) -> R,
    ) -> R {
        unimplemented!("no sockets on the host")
    }

    pub fn state_changed(_handle: smoltcp::iface::SocketHandle) {}

    /// Порты, которые слушают программы.
    pub fn set_pools(ports: &[u16]) {
        *POOLS.lock().unwrap() = ports.to_vec();
    }

    pub fn pool_exists(port: u16) -> bool {
        POOLS.lock().unwrap().contains(&port)
    }

    pub fn reset() {
        COOKIE_PORTS.lock().unwrap().clear();
        POOLS.lock().unwrap().clear();
    }
}

/// DNS-серверы машины (`net::set_dns_servers`) для `resolve` и `names`.
pub fn dns_servers() -> Vec<IpAddr> {
    DNS.lock().unwrap().clone()
}

pub fn set_dns_servers(servers: &[IpAddr]) {
    *DNS.lock().unwrap() = servers.to_vec();
}

/// Серверы времени из аренды DHCP.
pub fn dhcp_ntp() -> Vec<IpAddr> {
    Vec::new()
}

/// Свой адрес машины (`net::set_address`); `None` — машина без IPv4.
pub fn address() -> Option<IpAddr> {
    *ADDRESS.lock().unwrap()
}

pub fn set_address(addr: Option<IpAddr>) {
    *ADDRESS.lock().unwrap() = addr;
}

/// Заглушка `net::udp::exchange`: сценарий ответов и журнал отправленного.
pub mod udp {
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;
    use core::net::SocketAddr;
    use std::sync::Mutex;

    static SCRIPT: Mutex<VecDeque<Option<Vec<u8>>>> = Mutex::new(VecDeque::new());
    static SENT: Mutex<Vec<(SocketAddr, Vec<u8>)>> = Mutex::new(Vec::new());

    pub fn set_script(replies: Vec<Option<Vec<u8>>>) {
        *SCRIPT.lock().unwrap() = replies.into();
    }

    pub fn sent() -> Vec<(SocketAddr, Vec<u8>)> {
        SENT.lock().unwrap().clone()
    }

    pub fn reset() {
        SCRIPT.lock().unwrap().clear();
        SENT.lock().unwrap().clear();
    }

    pub async fn exchange<T>(
        to: SocketAddr,
        data: &[u8],
        _timeout_ms: u64,
        mut accept: impl FnMut(&[u8], u64) -> Option<T>,
    ) -> Option<T> {
        SENT.lock().unwrap().push((to, data.to_vec()));
        let reply = SCRIPT.lock().unwrap().pop_front().flatten()?;
        accept(&reply, 0)
    }
}

static OWN: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());
static TRUSTED: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());
static TRUSTED_PROXY: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());
static COOKIE_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());
static POOLS: Mutex<Vec<u16>> = Mutex::new(Vec::new());
static IPV6: AtomicBool = AtomicBool::new(true);
static DNS: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());
static ADDRESS: Mutex<Option<IpAddr>> = Mutex::new(None);

pub fn reset() {
    OWN.lock().unwrap().clear();
    TRUSTED.lock().unwrap().clear();
    TRUSTED_PROXY.lock().unwrap().clear();
    tcp::reset();
    IPV6.store(true, Ordering::Relaxed);
    DNS.lock().unwrap().clear();
    *ADDRESS.lock().unwrap() = None;
    udp::reset();
}
