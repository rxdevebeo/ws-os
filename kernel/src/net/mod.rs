//! Сеть: сетевая карта (`nic`), интерфейс smoltcp и общий для задач набор сокетов.
//!
//! Адреса интерфейса: петля (127.0.0.1, `::1`), основной IPv4 (DHCP или
//! манифест), дополнительные (`ipv4_extra`, `ipv6_extra`), IPv6 — статический
//! из объявлений маршрутизатора (SLAAC) или от сервера, к которому они
//! отсылают (DHCPv6, `dhcp6`), — и link-local. Отвечают все
//! (`own`); шлюз по умолчанию один на семейство. Без адресов IPv6 и SLAAC в
//! манифесте протокол выключен: `filter` отбрасывает его кадры.
//!
//! Частные сети манифеста (`[network.ИМЯ]`) — отдельные адаптеры со своими
//! интерфейсами над тем же набором сокетов: `links`.

pub mod capture;
pub mod device;
#[cfg(feature = "drv-ena")]
mod ena;
pub mod filter;
mod dhcp6;
pub use dhcp6::release as release_address;
mod icmp;
#[cfg(feature = "drv-e1000")]
mod intel;
pub(crate) mod intel_ids;
mod isn;
pub mod links;
pub mod names;
#[cfg(feature = "drv-netvsc")]
mod mana;
#[cfg(feature = "drv-netvsc")]
mod netvsc;
pub(crate) mod nic;
mod notify;
pub mod own;
pub mod mailbox;
pub mod pipe;
pub mod resolve;
mod ring;
pub mod tcp;
#[cfg(feature = "drv-virtio-net")]
mod trace;
mod txbuf;
pub mod udp;
#[cfg(feature = "drv-virtio-net")]
mod virtio_net;

use crate::sync::IrqMutex;
use crate::{config, metrics, time};
use alloc::boxed::Box;
use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use device::NetDevice;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::dhcpv4;
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr, Ipv6Address, Ipv6Cidr,
};
use virtio_drivers::transport::DeviceType;
use virtio_drivers::transport::pci::bus::DeviceFunction;
use virtio_drivers::transport::pci::virtio_device_type;

/// Размер очередей virtio. Не больше максимума устройства (256 в QEMU и VirtualBox).
/// Ответ 64 КиБ — 45 кадров: при 16 кольцо отправки заполнялось за треть
/// ответа, остальное ждало следующего опроса (стенд этапа 11а, статика 64 КиБ).
/// `WSOS_NET_QUEUE=N` при сборке — `N` (A/B на стенде).
pub(crate) const QUEUE_SIZE: usize = match option_env!("WSOS_NET_QUEUE") {
    Some(s) => crate::smp::parse_u64(s) as usize,
    None => 256,
};
/// Опрос на следующем круге после заполненного кольца отправки;
/// `WSOS_NET_REPOLL=0` при сборке — нет, ждать события или `POLL_PERIOD_US`.
const REPOLL_ON_RING_FULL: bool = match option_env!("WSOS_NET_REPOLL") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};

pub struct Net {
    pub iface: Interface,
    pub device: NetDevice,
    pub sockets: SocketSet<'static>,
    /// Частные сети, у которых есть адаптер.
    links: alloc::vec::Vec<links::Attached>,
    icmp: icmp::Icmp,
    /// Клиент DHCP; `None` — статический адрес из манифеста (`dhcp = false`).
    dhcp: Option<SocketHandle>,
    /// Действующая аренда: адрес, шлюз, серверы DNS.
    lease: Option<(Ipv4Cidr, Option<Ipv4Address>, alloc::vec::Vec<Ipv4Address>)>,
    /// Дополнительные адреса IPv4 (`ipv4_extra`).
    extra: alloc::vec::Vec<Ipv4Cidr>,
    /// Адреса IPv6 меняют объявления маршрутизатора; когда smoltcp сделал
    /// это последний раз из учтённых здесь.
    slaac: Option<Instant>,
    /// Клиент DHCPv6; `None` — адрес IPv6 не спрашиваем.
    dhcp6: Option<dhcp6::Dhcp6>,
}

impl Net {
    /// Интерфейс, через который идут соединения с `to`; `None` — адрес
    /// частной сети без адаптера.
    pub fn context(&mut self, to: IpAddr) -> Option<&mut smoltcp::iface::Context> {
        let Some(index) = links::of(to) else {
            return Some(self.iface.context());
        };
        self.links
            .iter_mut()
            .find(|l| l.index == index)
            .map(|l| l.iface.context())
    }

    /// Наибольшие данные датаграммы UDP на `to`: длиннее MTU smoltcp не
    /// отправит (фрагментов IPv4 и IPv6 здесь нет), а отправителю об этом не
    /// скажет. На свои адреса — тот же MTU: петля идёт через ту же карту.
    pub fn udp_most(&self, to: IpAddr) -> usize {
        use smoltcp::phy::Device;
        let link = links::of(to).and_then(|i| self.links.iter().find(|l| l.index == i));
        let device = link.map_or(&self.device, |l| &l.device);
        let ip = if to.is_ipv4() { 20 } else { 40 };
        device.capabilities().ip_mtu().saturating_sub(ip + 8)
    }

    /// Есть ли у какого-нибудь адаптера то, о чём спрашивает `f`.
    fn any_device(&self, f: impl Fn(&NetDevice) -> bool) -> bool {
        f(&self.device) || self.links.iter().any(|l| f(&l.device))
    }
}

/// Текущие основной адрес IPv4 и шлюз (0 — нет) для кода вне лока сети:
/// лимиты, лог. Все адреса — в `own`.
static ADDRESS: AtomicU32 = AtomicU32::new(0);
/// Адрес, по которому терминатор TLS приходит к входной точке ([`primary`]),
/// сменился.
static ADDRESS_CHANGED: AtomicBool = AtomicBool::new(false);

/// Забирает отметку «адрес сменился» (`true` один раз на смену).
pub fn take_address_changed() -> bool {
    ADDRESS_CHANGED.swap(false, Ordering::AcqRel)
}
static GATEWAY: AtomicU32 = AtomicU32::new(0);

fn load(cell: &AtomicU32) -> Option<Ipv4Address> {
    match cell.load(Ordering::Relaxed) {
        0 => None,
        v => Some(Ipv4Address::from_bits(v)),
    }
}

/// DNS-серверы для /etc/resolv.conf: из аренды DHCP (и адреса IPv6 из
/// `dns`), из `dns` или `config::STATIC_DNS`.
static DNS: IrqMutex<alloc::vec::Vec<IpAddr>> =
    IrqMutex::new("dns servers", alloc::vec::Vec::new());
/// Серверы IPv6 из `dns`: DHCP даёт только адреса IPv4.
static DNS6: IrqMutex<alloc::vec::Vec<IpAddr>> =
    IrqMutex::new("dns servers ipv6", alloc::vec::Vec::new());

pub fn dns_servers() -> alloc::vec::Vec<IpAddr> {
    DNS.lock().clone()
}

/// Серверы времени из аренды DHCP (опция 42).
static NTP: IrqMutex<alloc::vec::Vec<IpAddr>> =
    IrqMutex::new("ntp servers", alloc::vec::Vec::new());
const DHCP_NTP: u8 = 42;
/// Что спросить у DHCP: маска, шлюз, DNS и серверы времени.
const DHCP_REQUEST: &[u8] = &[1, 3, 6, DHCP_NTP];
/// Повтор первого запроса DHCP. У smoltcp — 10 с, а в Azure хост при загрузке на
/// две секунды гасит связь, первый запрос теряется, и машина ждала бы сеть все
/// десять, уже на запасном статическом адресе.
const DHCP_DISCOVER_RETRY: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(2);

pub fn dhcp_ntp() -> alloc::vec::Vec<IpAddr> {
    NTP.lock().clone()
}

/// Сервер времени облака по карте, которую даёт только оно: Amazon Time Sync
/// у ENA, `metadata.google.internal` у gVNIC.
pub fn cloud_ntp() -> Option<IpAddr> {
    with(|net| net.device.cloud_ntp()).map(IpAddr::from)
}

/// Основной адрес IPv4, если он уже настроен.
pub fn address() -> Option<Ipv4Address> {
    load(&ADDRESS)
}

/// Шлюз IPv4 по умолчанию, если он есть.
pub fn gateway() -> Option<Ipv4Address> {
    load(&GATEWAY)
}

/// Основной адрес машины: IPv4, а без него — IPv6.
pub fn primary() -> Option<IpAddr> {
    address()
        .map(IpAddr::V4)
        .or_else(|| own::global6().map(IpAddr::V6))
}

/// Шлюзы IPv6 по умолчанию: статический или из объявлений.
pub fn gateways6() -> alloc::vec::Vec<Ipv6Address> {
    with(|net| routers6(&mut net.iface))
}

fn routers6(iface: &mut Interface) -> alloc::vec::Vec<Ipv6Address> {
    let mut out = alloc::vec::Vec::new();
    iface.routes_mut().update(|routes| {
        out.extend(routes.iter().filter(|r| r.is_ipv6_gateway()).filter_map(
            |r| match r.via_router {
                smoltcp::wire::IpAddress::Ipv6(a) => Some(a),
                smoltcp::wire::IpAddress::Ipv4(_) => None,
            },
        ));
    });
    out
}

/// Адрес, с которого уйдёт пакет на `to`; `None` — сети до него нет. Для
/// IPv6 это надо знать до `connect`: программа с адресами обоих семейств
/// переходит к IPv4 по отказу, а не по тайм-ауту.
pub fn source_for(to: IpAddr) -> Option<IpAddr> {
    if to.is_loopback() {
        return Some(match to {
            IpAddr::V4(_) => LOOPBACK.address().into(),
            IpAddr::V6(_) => to,
        });
    }
    if let Some(index) = links::of(to) {
        // Свой адрес частной сети доступен и без линка: это петля.
        let own = own::is_own(to);
        return with(|net| {
            let l = net.links.iter().find(|l| l.index == index)?;
            let from = l.iface.get_source_address(&to.into())?;
            let from = IpAddr::from(from);
            ((l.up || own) && links::of(from) == Some(index)).then_some(from)
        });
    }
    let to = match to {
        IpAddr::V4(to) => {
            return with(|net| net.iface.get_source_address_ipv4(&to)).map(IpAddr::V4);
        }
        IpAddr::V6(to) => to,
    };
    if to.is_unspecified() {
        return None;
    }
    with(|net| {
        let on_link = net
            .iface
            .ip_addrs()
            .iter()
            .any(|a| a.contains_addr(&to.into()));
        if !on_link && routers6(&mut net.iface).is_empty() {
            return None;
        }
        let from = net.iface.get_source_address_ipv6(&to);
        (!from.is_loopback() && (on_link || !from.is_unicast_link_local()))
            .then_some(IpAddr::V6(from))
    })
}

/// Адрес петли. Пакеты на свои адреса возвращает в приём `device`.
pub const LOOPBACK: Ipv4Cidr = Ipv4Cidr::new(Ipv4Address::new(127, 0, 0, 1), 8);

/// Назначает адрес и шлюз интерфейсу. Шлюз может лежать вне подсети адреса
/// (маска /32 у Hetzner): ARP от него принимает правка smoltcp (vendor/README.md).
fn configure(net: &mut Net, address: Ipv4Cidr, router: Option<Ipv4Address>, source: &str) {
    let before = primary();
    set_ipv4(net, Some(address));
    let iface = &mut net.iface;
    iface.routes_mut().remove_default_ipv4_route();
    if let Some(router) = router {
        iface
            .routes_mut()
            .add_default_ipv4_route(router)
            .expect("too many routes");
    }
    for a in core::iter::once(address.address()).chain(router) {
        if let Some(name) = links::name_of(IpAddr::V4(a)) {
            log!(
                "net",
                "ERROR: {a} of the main network is inside [network.{name}]: packets to it go to the private adapter"
            );
        }
    }
    ADDRESS.store(address.address().to_bits(), Ordering::Relaxed);
    note_change(before);
    GATEWAY.store(router.map_or(0, Ipv4Address::to_bits), Ordering::Relaxed);
    match router {
        Some(router) => log!("net", "{source}: ip {address}, gateway {router}"),
        None => log!("net", "{source}: ip {address}, no gateway"),
    }
}

/// Сменился ли адрес входной точки (был `before`) после того, как терминатор
/// TLS его получил: аренда DHCP позже запасного адреса, новый адрес, новая
/// сеть IPv6 у машины без IPv4. Слушающие сокеты переставлять не нужно: они
/// не привязаны к адресу (`tcp::Listen`).
fn note_change(before: Option<IpAddr>) {
    if before.is_some() && primary() != before {
        ADDRESS_CHANGED.store(true, Ordering::Release);
    }
}

/// Адреса IPv4 интерфейса: основной — первым (с него уходят соединения, если
/// другой не ближе), дополнительные и петля. Адреса IPv6 остаются.
fn set_ipv4(net: &mut Net, main: Option<Ipv4Cidr>) {
    let extra = &net.extra;
    net.iface.update_ip_addrs(|addrs| {
        let v6: alloc::vec::Vec<IpCidr> = addrs
            .iter()
            .filter(|a| matches!(a, IpCidr::Ipv6(_)))
            .copied()
            .collect();
        addrs.clear();
        let others = extra
            .iter()
            .filter(|e| main.is_none_or(|m| m.address() != e.address()));
        let v4 = main
            .iter()
            .chain(others)
            .chain([&LOOPBACK])
            .map(|&a| IpCidr::Ipv4(a));
        for a in v4.chain(v6) {
            addrs.push(a).expect("too many IP addresses");
        }
    });
    sync_own(net);
}

/// `::1`: есть всегда, как 127.0.0.1, — и когда IPv6 выключен.
fn add_loopback6(net: &mut Net) {
    net.iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::Ipv6(Ipv6Cidr::new(Ipv6Address::LOCALHOST, 128)))
            .expect("too many IP addresses");
    });
}

/// Адрес link-local карты.
fn link_local(mac: [u8; 6]) -> Option<Ipv6Cidr> {
    Ipv6Cidr::from_link_prefix(
        &Ipv6Cidr::new(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 64),
        HardwareAddress::Ethernet(EthernetAddress(mac)),
    )
}

/// Адреса и шлюз IPv6 из манифеста и link-local.
fn configure_ipv6(net: &mut Net, config: &wsos_manifest::Network, mac: [u8; 6], source: &str) {
    let link_local = link_local(mac);
    let given = config
        .address6
        .iter()
        .chain(&config.extra6)
        .map(|&(a, prefix)| Ipv6Cidr::new(a, prefix));
    net.iface.update_ip_addrs(|addrs| {
        for a in given.chain(link_local) {
            addrs.push(IpCidr::Ipv6(a)).expect("too many IP addresses");
        }
    });
    if let Some(router) = config.gateway6 {
        net.iface
            .routes_mut()
            .add_default_ipv6_route(router)
            .expect("too many routes");
    }
    sync_own(net);
    if let Some((a, prefix)) = config.address6 {
        match config.gateway6 {
            Some(router) => log!("net", "{source}: ipv6 {a}/{prefix}, gateway {router}"),
            None => log!("net", "{source}: ipv6 {a}/{prefix}, no gateway"),
        }
    }
    for (a, prefix) in &config.extra6 {
        log!("net", "{source}: extra ipv6 {a}/{prefix}");
    }
}

/// smoltcp применил объявление маршрутизатора (или истёк его срок): новые
/// адреса — в `own` и в лог.
fn follow_slaac(net: &mut Net) {
    let Some(seen) = net.slaac else { return };
    metrics::NET_RA_IGNORED.set(u64::from(net.iface.slaac_ignored()));
    let updated = net.iface.slaac_updated_at();
    if updated == seen {
        return;
    }
    net.slaac = Some(updated);
    let before = (own::all(), primary());
    sync_own(net);
    let routers = routers6(&mut net.iface);
    if own::all() != before.0 {
        for a in net.iface.ip_addrs() {
            if let IpCidr::Ipv6(a) = a
                && !a.address().is_loopback()
                && !before.0.contains(&IpAddr::V6(a.address()))
            {
                log!("net", "slaac: ipv6 {a}, gateway {routers:?}");
            }
        }
        for gone in before.0.iter().filter(|&&a| !own::is_own(a)) {
            log!("net", "slaac: ipv6 {gone} expired");
        }
    } else {
        log!("net", "slaac: gateway {routers:?}");
    }
    note_change(before.1);
}

fn sync_own(net: &Net) {
    let ifaces = core::iter::once(&net.iface).chain(net.links.iter().map(|l| &l.iface));
    own::set(ifaces.flat_map(|i| i.ip_addrs()).map(|a| {
        let cast = match a {
            IpCidr::Ipv4(a) => a.broadcast(),
            IpCidr::Ipv6(_) => None,
        };
        (a.address().into(), cast)
    }));
}

// SAFETY: устройство и стек принадлежат ядру, а не потоку; доступ только под NET.
unsafe impl Send for Net {}

/// Сетевой стек целиком под одним локом: у smoltcp и virtio-net одна очередь,
/// поэтому у сети один владелец.
static NET: IrqMutex<Option<Net>> = IrqMutex::new("net", None);

pub fn now() -> Instant {
    Instant::from_micros(time::uptime_us() as i64)
}

/// Доступ к сетевому состоянию. Замыкание не должно ждать: только синхронная работа.
pub fn with<R>(f: impl FnOnce(&mut Net) -> R) -> R {
    TOUCHED.store(true, Ordering::Relaxed);
    NET.with(|net| f(net.as_mut().expect("network is not initialized")))
}

/// Другое ядро изменило сокет (`user::fast`: прочитало — окно, записало —
/// данные к отправке): CPU 0 опросит сеть на следующем круге. Отметка в
/// [`with`] ставится до блокировки и стирается концом опроса, который мог
/// идти в это время, — поэтому ещё раз, после изменения.
pub fn touch() {
    TOUCHED.store(true, Ordering::Release);
}

/// Пробуждение исполнителя по завершённой отправке, пока кольцо отправки
/// было полным (стенд этапа 11а, статика 64 КиБ: `tx_ring_full` под 140
/// тысяч при 70% простоя — ядро ждало входящий кадр или тик, хотя
/// устройство уже освободило дескрипторы). `WSOS_NET_TX_WAKE=0` при
/// сборке — без него (A/B).
const TX_WAKE: bool = match option_env!("WSOS_NET_TX_WAKE") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Последний опрос упёрся в полное кольцо отправки.
static RING_BLOCKED: AtomicBool = AtomicBool::new(false);

/// Кольцо отправки было полным, и устройство вернуло кадры: опросить сеть,
/// не засыпая.
pub fn tx_unblocked() -> bool {
    TX_WAKE
        && RING_BLOCKED.load(Ordering::Relaxed)
        && NET.with(|net| net.as_ref().is_some_and(|n| n.any_device(NetDevice::has_tx_done)))
}

/// Код ядра обращался к сокетам после последнего опроса (данные к отправке,
/// прочитанный буфер — окно, закрытие): опрос нужен.
static TOUCHED: AtomicBool = AtomicBool::new(true);
/// Когда был последний опрос, мкс.
static LAST_POLL_US: AtomicU64 = AtomicU64::new(0);
/// Опрос без событий — не реже (таймеры TCP: повтор, задержанный ACK,
/// keep-alive; все они — от миллисекунд), мкс.
const POLL_PERIOD_US: u64 = 1_000;

/// Опрос, если есть зачем: входящий кадр, обращение к сокетам или прошёл
/// [`POLL_PERIOD_US`]. Исполнитель зовёт опрос на каждом круге, а круг под
/// нагрузкой — это и задачи, которым сеть не нужна (системные вызовы
/// программ, соединения входной точки с программой): полный опрос обходит
/// все сокеты набора (этап 11а).
pub fn poll_if_needed() -> bool {
    let now = time::uptime_us();
    #[cfg(feature = "drv-gve")]
    if crate::gve::irq_pending() {
        return poll();
    }
    let quiet = !TOUCHED.load(Ordering::Relaxed)
        && !mailbox::pending()
        && now.saturating_sub(LAST_POLL_US.load(Ordering::Relaxed)) < POLL_PERIOD_US
        && !NET.with(|net| net.as_ref().is_some_and(|n| n.any_device(NetDevice::has_input)));
    if quiet {
        metrics::NET_POLLS_SKIPPED.inc();
        return false;
    }
    poll()
}

/// Обрабатывает входящие кадры, таймеры TCP и отправку.
/// `true`, если состояние сокетов могло измениться: задачи стоит опросить снова.
pub fn poll() -> bool {
    // Снимок или клон: унаследованные соединения есть и у исходной машины.
    // До перезагрузки (`vmgenid::spawn`) ни один кадр не принят и не отправлен.
    if crate::vmgenid::changed() {
        return false;
    }
    with(|net| {
        let start = time::uptime_us();
        let rx = metrics::RX_FRAMES.get();
        let tx = metrics::TX_FRAMES.get();
        let ring_full = metrics::TX_RING_FULL.get();
        notify::take_stats();
        notify::begin_batch();
        mailbox::drain(net);
        let mut changed = false;
        let mut flood = false;
        // Кадры петли, отправленные на шаге отправки, принимаются на следующем
        // круге. Кругов не больше LOOP_ROUNDS: остаток — на следующей итерации
        // исполнителя (он не засыпает, пока очередь петли не пуста).
        for _ in 0..LOOP_ROUNDS {
            net.device.begin_poll();
            changed |= net.iface.poll(now(), &mut net.device, &mut net.sockets)
                == smoltcp::iface::PollResult::SocketStateChanged;
            for l in &mut net.links {
                l.device.begin_poll();
                changed |= l.iface.poll(now(), &mut l.device, &mut net.sockets)
                    == smoltcp::iface::PollResult::SocketStateChanged;
            }
            flood |= net.any_device(NetDevice::exhausted);
            if !net.any_device(NetDevice::has_looped) {
                break;
            }
        }
        follow_slaac(net);
        dhcp6::follow(net);
        links::follow(net);
        net.icmp.process(&mut net.sockets);
        mailbox::fill(net);
        net.device.end_poll();
        net.links.iter().for_each(|l| l.device.end_poll());
        let event = net
            .dhcp
            .and_then(|h| net.sockets.get_mut::<dhcpv4::Socket>(h).poll());
        // `Some(None)` — аренды нет.
        let event = event.map(|e| match e {
            dhcpv4::Event::Configured(lease) => {
                let ntp = lease.packet.iter().flat_map(|p| {
                    p.options()
                        .filter(|o| o.kind == DHCP_NTP)
                        .flat_map(|o| o.data.as_chunks::<4>().0.iter().copied())
                });
                *NTP.lock() = ntp.map(IpAddr::from).collect();
                Some((lease.address, lease.router, lease.dns_servers))
            }
            dhcpv4::Event::Deconfigured => None,
        });
        match event {
            // Продление аренды без изменений (событие приходит на каждое:
            // smoltcp отдаёт весь пакет).
            Some(Some((address, router, dns)))
                if net.lease.as_ref() == Some(&(address, router, dns.to_vec())) => {}
            Some(Some((address, router, dns))) => {
                net.lease = Some((address, router, dns.to_vec()));
                configure(net, address, router, "dhcp");
                log!("net", "dhcp: dns {dns:?}");
                let dns6 = DNS6.lock().clone();
                *DNS.lock() = dns.into_iter().map(IpAddr::V4).chain(dns6).collect();
            }
            // Адрес остаётся прежним: сервер продолжает работать, клиент DHCP
            // будет пытаться получить аренду снова.
            // Это событие приходит и при старте клиента, когда аренды ещё не было.
            Some(None) if address().is_some() => {
                log!("net", "dhcp: lease lost, keeping address")
            }
            Some(None) | None => {}
        }
        notify::end_batch();
        metrics::NET_POLLS.inc();
        // Кольцо отправки заполнилось: у сокетов осталось, что слать, — опрос
        // нужен снова на следующем круге, а не через POLL_PERIOD_US.
        let blocked = metrics::TX_RING_FULL.get() != ring_full;
        TOUCHED.store(REPOLL_ON_RING_FULL && blocked, Ordering::Relaxed);
        RING_BLOCKED.store(blocked, Ordering::Relaxed);
        LAST_POLL_US.store(start, Ordering::Relaxed);
        // Отброшенные фильтром в `RX_FRAMES` не входят, и одиночный мусор
        // простою не мешает. Но под их потоком CPU 0 засыпал до тика, а кольцо
        // приёма (256 кадров) переполнялось за это время: терялись и честные
        // кадры — потолок в 256 тысяч в секунду при простое процессора.
        if flood || metrics::RX_FRAMES.get() != rx {
            LAST_RX_US.store(start, Ordering::Relaxed);
        }
        if changed || metrics::RX_FRAMES.get() != rx {
            tcp::mark_dirty();
        }
        let end = time::uptime_us();
        let (notifies, notify_us) = notify::take_stats();
        if end - start >= SLOW_POLL_US {
            let last = LAST_SLOW_LOG.load(Ordering::Relaxed);
            if end - last >= 1_000_000 {
                LAST_SLOW_LOG.store(end, Ordering::Relaxed);
                log!(
                    "net",
                    "slow poll {} us: rx {} frames, tx {} frames, notify rx {}x {} us, notify tx {}x {} us",
                    end - start,
                    metrics::RX_FRAMES.get() - rx,
                    metrics::TX_FRAMES.get() - tx,
                    notifies[0],
                    notify_us[0],
                    notifies[1],
                    notify_us[1]
                );
            }
        }
        changed
    })
}

/// Сколько раз подряд опрашивать интерфейс, пока в петле есть кадры.
const LOOP_ROUNDS: usize = 8;

/// Когда последний раз пришёл кадр, мкс.
static LAST_RX_US: AtomicU64 = AtomicU64::new(0);
/// Сколько после последнего кадра CPU 0 вместо `hlt` опрашивает очередь
/// приёма, мкс.
const BUSY_POLL_WINDOW_US: u64 = 5_000;

/// Сеть активна (кадр был недавно): исполнителю не засыпать в `hlt`, а
/// сначала опрашивать очередь приёма. Карта с прерыванием ([`wakes`]) разбудит
/// и из `hlt`, опрос перед ним короткий; с остальными CPU 0 будит только тик
/// таймера (1 мс), и без опроса каждый кадр после простоя ждал до миллисекунды —
/// медиана ответа 1,5 мс при половине простоя (этап 11а).
pub fn busy(now: u64) -> bool {
    now.saturating_sub(LAST_RX_US.load(Ordering::Relaxed)) < BUSY_POLL_WINDOW_US
}

/// Кадр был только что: следующий, скорее всего, рядом, и короткий опрос до
/// `hlt` дешевле сна с прерыванием. После тика таймера опрашивать незачем.
pub fn just_received(now: u64) -> bool {
    const RECENT_US: u64 = 200;
    now.saturating_sub(LAST_RX_US.load(Ordering::Relaxed)) < RECENT_US
}

/// Пришёл кадр (устройство или петля) — без обработки — или прерывание gVNIC:
/// до опроса, который разрешит следующее, карта придерживает и новые кадры.
/// Без этого после длинного ответа каждый третий запрос ждал тика таймера —
/// до миллисекунды.
pub fn has_input() -> bool {
    #[cfg(feature = "drv-gve")]
    if crate::gve::irq_pending() {
        return true;
    }
    NET.with(|net| net.as_ref().is_some_and(|n| n.any_device(NetDevice::has_input)))
}

/// Кадр любой карты разбудит CPU 0 из `hlt` ([`arm_wakeup`]).
pub fn wakes() -> bool {
    NET.with(|net| net.as_ref().is_some_and(|n| !n.any_device(|d| !d.wakes())))
}

/// Когда сети нужен опрос без событий, но не позже `until`: сроки TCP. Реже
/// идут остальные (DHCP, SLAAC) — секунды, им хватит и `until`.
pub fn next_before(until: u64) -> u64 {
    if TOUCHED.load(Ordering::Relaxed) || mailbox::waiting() {
        return 0;
    }
    let due = NET.with(|net| net.as_ref().and_then(|n| n.sockets.next_egress()));
    due.map_or(until, |at| (at.total_micros().max(0) as u64).min(until))
}

/// CPU 0 засыпает: карты сообщат о кадре прерыванием. После этого — проверить
/// [`has_input`] и [`tx_unblocked`]: пришедшее раньше прерывания не даст.
/// Прерывания запрещены.
pub fn arm_wakeup() {
    // Место в кольце отправки ждут, только если его не хватило.
    let tx = TX_WAKE && RING_BLOCKED.load(Ordering::Relaxed);
    each_device(|d| d.arm_wakeup(tx));
}

/// CPU 0 проснулся: дальше карты опрашиваются.
pub fn disarm_wakeup() {
    each_device(NetDevice::disarm_wakeup);
}

fn each_device(f: impl Fn(&NetDevice)) {
    NET.with(|net| {
        if let Some(net) = net {
            f(&net.device);
            net.links.iter().for_each(|l| f(&l.device));
        }
    });
}

/// В петле остались кадры: сеть нужно опросить, не засыпая.
pub fn has_pending() -> bool {
    NET.with(|net| net.as_ref().is_some_and(|n| n.any_device(NetDevice::has_looped)))
}

/// Опрос сети дольше этого порога выводится в лог с разбивкой.
const SLOW_POLL_US: u64 = 3_000;
static LAST_SLOW_LOG: AtomicU64 = AtomicU64::new(0);

/// Карта на шине, драйвер которой собран.
#[derive(Clone, Copy)]
enum Found {
    #[cfg(feature = "drv-ena")]
    Ena(DeviceFunction),
    #[cfg(feature = "drv-gve")]
    Gve(DeviceFunction, u8),
    #[cfg(feature = "drv-netvsc")]
    Netvsc(wsos_hyperv::message::Offer),
    #[cfg(feature = "drv-virtio-net")]
    Virtio(DeviceFunction, u16),
    #[cfg(feature = "drv-e1000")]
    Intel(DeviceFunction, u16),
}

impl Found {
    /// Порядок видов: карта облака, затем virtio-net, затем Intel.
    fn rank(self) -> u8 {
        match self {
            #[cfg(feature = "drv-ena")]
            Found::Ena(_) => 0,
            #[cfg(feature = "drv-gve")]
            Found::Gve(..) => 1,
            #[cfg(feature = "drv-netvsc")]
            Found::Netvsc(_) => 2,
            #[cfg(feature = "drv-virtio-net")]
            Found::Virtio(..) => 3,
            #[cfg(feature = "drv-e1000")]
            Found::Intel(..) => 4,
        }
    }

    /// Открывает карту; `index` — номер среди открытых.
    #[inline(never)]
    fn open(self, index: usize) -> Result<Box<nic::Nic>, &'static str> {
        let _ = index;
        let nic = match self {
            #[cfg(feature = "drv-ena")]
            Found::Ena(df) => nic::Nic::Ena(ena::EnaNic::open(df)?),
            #[cfg(feature = "drv-gve")]
            Found::Gve(df, revision) => nic::Nic::Gve(crate::gve::GveNic::open(df, revision, index)?),
            #[cfg(feature = "drv-netvsc")]
            Found::Netvsc(offer) => nic::Nic::Netvsc(netvsc::NetvscNic::open(&offer)?),
            #[cfg(feature = "drv-virtio-net")]
            Found::Virtio(df, device) => virtio_net::open_virtio(df, device, index)?,
            #[cfg(feature = "drv-e1000")]
            Found::Intel(df, device) => nic::Nic::Intel(intel::IntelNic::open(df, device)?),
        };
        Ok(Box::new(nic))
    }
}

/// Основная карта и карты частных сетей. В куче: состояние карты — десятки
/// КиБ, копии на стеке загрузки ни к чему.
type Nics = (Box<nic::Nic>, alloc::vec::Vec<Option<Box<nic::Nic>>>);

/// Открывает карты: основную и по одной на частную сеть. Сеть с `mac`
/// получает свою карту, остальные — следующие после основной в порядке PCI.
/// Без частных сетей открывается одна карта.
fn open_nics(found: &[Found]) -> Result<Nics, &'static str> {
    const NONE: &str =
        "no network card with a built-in driver (see the drivers line in the log)";
    let (&first, rest) = found.split_first().ok_or(NONE)?;
    let mut nics = alloc::vec![first.open(0)?];
    if links::count() > 0 {
        for (i, card) in rest.iter().enumerate() {
            match card.open(i + 1) {
                Ok(n) => nics.push(n),
                Err(e) => log!("net", "ERROR: network card {}: {e}", i + 2),
            }
        }
    }
    let mut private: alloc::vec::Vec<Option<Box<nic::Nic>>> = (0..links::count())
        .map(|i| {
            let mac = links::wanted(i).0?;
            let at = nics.iter().position(|n| n.mac() == mac)?;
            Some(nics.remove(at))
        })
        .collect();
    if nics.is_empty() {
        return Err("the only network card belongs to a private network, no card for the main one");
    }
    let mut free = nics.into_iter();
    let main = free.next().ok_or(NONE)?;
    for (i, slot) in private.iter_mut().enumerate() {
        if links::wanted(i).0.is_none() {
            *slot = free.next();
        }
    }
    for extra in free {
        log!(
            "net",
            "network card {} is not used: no [network.*] for it",
            EthernetAddress(extra.mac())
        );
        // Устройству уже отданы очереди: память под ними не освобождается.
        core::mem::forget(extra);
    }
    Ok((main, private))
}

/// Настройки интерфейса карты `mac`. Зерно PCG32 smoltcp (xid DHCP, порты по
/// умолчанию) — от генератора ядра; номера TCP он не даёт (`isn.rs`).
fn iface_config(mac: [u8; 6]) -> Config {
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    let mut seed = [0u8; 8];
    config.random_seed = match crate::rng::fill(&mut seed) {
        Ok(()) => u64::from_le_bytes(seed),
        Err(()) => time::rdtsc(),
    };
    config
}

/// Сеть машины из секрета развёртывания `net/ipv4` поверх манифеста `m`:
/// основная (ключи сети, как в манифесте, в том числе IPv6 и дополнительные
/// адреса) и частные (`[network.ИМЯ]`). Ошибка — в лог, тогда действуют ключи
/// манифеста.
pub fn machine_networks(
    m: Option<&wsos_manifest::Manifest>,
) -> (
    Option<wsos_manifest::Network>,
    alloc::vec::Vec<wsos_manifest::links::Link>,
) {
    let main = m.map(|m| m.network.clone());
    let links = m.map(|m| m.links.clone()).unwrap_or_default();
    let Some(text) = crate::secrets::get("net/ipv4") else {
        return (main, links);
    };
    let parsed = core::str::from_utf8(text)
        .map_err(|_| wsos_manifest::toml::Error {
            line: 0,
            msg: "not UTF-8",
        })
        .and_then(wsos_manifest::links::machine)
        .and_then(|(own, over)| {
            wsos_manifest::links::merge(&links, &over)
                .map(|merged| (own, merged))
                .map_err(|msg| wsos_manifest::toml::Error { line: 0, msg })
        });
    match parsed {
        Ok((own, merged)) => {
            log!("net", "address from secret net/ipv4");
            (own.or(main), merged)
        }
        Err(e) => {
            log!(
                "net",
                "ERROR: secret net/ipv4, line {}: {}; using the manifest",
                e.line,
                e.msg
            );
            (main, links)
        }
    }
}

/// Карты на шинах PCI (в том числе за мостами) и VMBus, драйвер которых собран: по
/// видам ([`Found::rank`]), внутри вида — в порядке шины.
fn find_nics() -> alloc::vec::Vec<Found> {
    let mut found = alloc::vec::Vec::new();
    for (df, info) in crate::pci::devices() {
        log!(
            "pci",
            "{:02x}:{:02x}.{} {:04x}:{:04x} class {:02x}.{:02x}",
            df.bus,
            df.device,
            df.function,
            info.vendor_id,
            info.device_id,
            info.class,
            info.subclass
        );
        #[cfg(feature = "drv-virtio-net")]
        if virtio_device_type(&info) == Some(DeviceType::Network) {
            found.push(Found::Virtio(df, info.device_id));
        }
        #[cfg(feature = "drv-ena")]
        if wsos_ena::regs::is_ena(info.vendor_id, info.device_id) {
            found.push(Found::Ena(df));
        }
        #[cfg(feature = "drv-e1000")]
        if intel_ids::is_supported(info.vendor_id, info.device_id) {
            found.push(Found::Intel(df, info.device_id));
        }
        #[cfg(feature = "drv-gve")]
        if (info.vendor_id, info.device_id) == (wsos_gve::VENDOR, wsos_gve::DEVICE) {
            found.push(Found::Gve(df, info.revision));
        }
    }
    #[cfg(feature = "drv-netvsc")]
    found.extend(
        crate::vmbus::take(wsos_hyperv::class::NET).into_iter().map(Found::Netvsc),
    );
    found.sort_by_key(|f| f.rank());
    found
}

/// Инициализирует карты и интерфейсы: основную сеть `manifest` и частные
/// `private`.
pub fn init(
    manifest: Option<&wsos_manifest::Network>,
    private: alloc::vec::Vec<wsos_manifest::links::Link>,
) -> Result<(), &'static str> {
    let default_network = wsos_manifest::Network {
        dhcp: true,
        slaac: true,
        ..Default::default()
    };
    let network = manifest.unwrap_or(&default_network);
    links::set(private, network.ipv6());
    let (nic, private) = open_nics(&find_nics())?;
    let mac = nic.mac();
    let mtu = nic.mtu();
    let mut device = NetDevice::new(nic, None, None);
    let mut main_config = iface_config(mac);
    main_config.slaac = network.slaac;
    isn::init();
    txbuf::init();
    let mut iface = Interface::new(main_config, &mut device, now());
    if links::count() > 0 {
        iface.set_scope(smoltcp::iface::Scope::Except, &links::scope(None), &links::holes());
    }
    log!("net", "mac {}", EthernetAddress(mac));

    let mut attached = alloc::vec::Vec::new();
    for (index, nic) in private.into_iter().enumerate() {
        let name = links::name(index);
        let Some(nic) = nic else {
            log!(
                "net",
                "WARNING: network {name}: no network card for it, its addresses are unreachable"
            );
            continue;
        };
        let mac = nic.mac();
        let up = nic.link_up();
        let device = NetDevice::new(nic, Some(index), links::wanted(index).1);
        attached.push(links::attach(index, device, mac, up, iface_config(mac)));
        log!(
            "net",
            "network {name}: mac {}, link {}",
            EthernetAddress(mac),
            if up { "up" } else { "down" }
        );
    }

    let mut sockets = SocketSet::new(alloc::vec::Vec::new());
    let icmp = icmp::Icmp::new(&mut sockets, mtu);
    let manual = network.address;
    let dhcp = network.dhcp.then(|| {
        let mut socket = dhcpv4::Socket::new();
        socket.set_parameter_request_list(DHCP_REQUEST);
        let mut retry = socket.get_retry_config();
        retry.discover_timeout = DHCP_DISCOVER_RETRY;
        socket.set_retry_config(retry);
        // Пакет целиком — ради опции 42: сам smoltcp её не разбирает.
        socket.set_receive_packet_buffer(alloc::vec![0; 1500].leak());
        sockets.add(socket)
    });
    let extra: alloc::vec::Vec<Ipv4Cidr> = network
        .extra
        .iter()
        .map(|&(a, prefix)| Ipv4Cidr::new(a.into(), prefix))
        .collect();
    for a in &extra {
        log!("net", "manifest: extra ip {a}");
    }
    let slaac = network.slaac.then(|| iface.slaac_updated_at());
    let dhcp6 = link_local(mac)
        .filter(|_| network.slaac && network.address6.is_none())
        .map(|local| dhcp6::Dhcp6::new(&mut sockets, mac, local.address(), !network.dns.is_empty()));
    iface.set_slaac_router(network.slaac_router);
    NET.with(|net| {
        *net = Some(Net {
            iface,
            device,
            sockets,
            links: attached,
            icmp,
            dhcp,
            lease: None,
            extra,
            slaac,
            dhcp6,
        })
    });
    // До первого опроса: link-local нужен запросу маршрутизатора (SLAAC).
    with(|net| {
        set_ipv4(net, None);
        if network.ipv6() {
            configure_ipv6(net, network, mac, "manifest");
        }
        add_loopback6(net);
    });
    own::set_ipv6(network.ipv6() || links::any_ipv6());
    log!(
        "net",
        "ipv6: {}",
        if !network.ipv6() {
            "off"
        } else if network.slaac_router.is_some() {
            "on, router advertisements accepted from slaac_router only"
        } else if network.slaac {
            "on, router advertisements accepted from the first router heard"
        } else {
            "on, static"
        }
    );
    *DNS6.lock() = network
        .dns
        .iter()
        .copied()
        .filter(IpAddr::is_ipv6)
        .collect();

    // Статический адрес: из манифеста, а без него (и без своего адреса IPv6:
    // машина может быть только с ним) — адрес NAT QEMU и VirtualBox.
    let only_ipv6 = manual.is_none() && (network.address6.is_some() || dhcp.is_none());
    let set_static = |source: &str| {
        let (address, gateway, mut dns) = match manual {
            Some((addr, prefix)) => (
                Some(Ipv4Cidr::new(addr.into(), prefix)),
                network.gateway.map(Ipv4Address::from_octets),
                network.dns.clone(),
            ),
            None if only_ipv6 => (None, None, network.dns.clone()),
            None => (
                Some(Ipv4Cidr::new(
                    config::STATIC_IPV4_ADDRESS,
                    config::STATIC_IPV4_PREFIX_LEN,
                )),
                Some(config::STATIC_IPV4_GATEWAY),
                alloc::vec![IpAddr::V4(config::STATIC_DNS)],
            ),
        };
        match address {
            Some(address) => with(|net| configure(net, address, gateway, source)),
            None => log!("net", "{source}: no main ip, ipv6 only"),
        }
        // Серверы из ответа DHCPv6 могли прийти раньше.
        if network.dns.is_empty() {
            dns.extend(DNS6.lock().iter());
        }
        log!("net", "{source}: dns {dns:?}");
        *DNS.lock() = dns;
    };
    let deadline = time::uptime_us() + config::DHCP_TIMEOUT_MS * 1000;
    if dhcp.is_none() {
        set_static("manifest");
        // Машина только со SLAAC: программам нужен адрес — ждём объявления.
        while primary().is_none() && time::uptime_us() < deadline {
            poll();
            time::spin_us(1000);
        }
        return Ok(());
    }
    // Ждём аренду DHCP; без неё — статический адрес (клиент DHCP продолжает работать).
    while address().is_none() {
        if time::uptime_us() >= deadline {
            let instead = if only_ipv6 {
                "ipv6 only"
            } else {
                "using static address"
            };
            log!(
                "net",
                "dhcp: no answer in {} ms, {instead}",
                config::DHCP_TIMEOUT_MS
            );
            set_static(if manual.is_some() || only_ipv6 {
                "manifest"
            } else {
                "static"
            });
            break;
        }
        poll();
        time::spin_us(1000);
    }
    Ok(())
}

#[cfg(not(any(
    feature = "drv-virtio-net",
    feature = "drv-ena",
    feature = "drv-gve",
    feature = "drv-e1000",
    feature = "drv-netvsc"
)))]
compile_error!(
    "no network driver: enable drv-virtio-net, drv-ena, drv-gve, drv-e1000 or drv-netvsc (kernel/Cargo.toml)"
);
