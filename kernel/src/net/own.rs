//! Свои адреса машины: основной IPv4, дополнительные, IPv6 — статический и
//! из SLAAC. Интерфейс smoltcp под локом сети, а спрашивают их на каждом
//! входящем кадре (`device`, `filter` — уже под этим локом) и вне его
//! (лимиты, правила исходящих), поэтому здесь копия в атомиках.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

/// Адресов одного семейства не больше, чем у интерфейса
/// (`iface-max-addr-count-16`).
const MAX: usize = 16;

/// Чётный — копия целая, нечётный — её меняют ([`set`], под локом сети).
static VERSION: AtomicU32 = AtomicU32::new(0);
static V4: [AtomicU32; MAX] = [const { AtomicU32::new(0) }; MAX];
/// Широковещательный адрес подсети каждого из [`V4`]; 0 — нет (`/31`, `/32`).
static CAST: [AtomicU32; MAX] = [const { AtomicU32::new(0) }; MAX];
static V6: [[AtomicU64; 2]; MAX] = [const { [const { AtomicU64::new(0) }; 2] }; MAX];
/// Протокол IPv6 включён: есть адрес или SLAAC.
static IPV6: AtomicBool = AtomicBool::new(false);

/// Записывает адреса интерфейса, кроме петли, и широковещательные адреса их
/// подсетей. Вызывается под локом сети.
pub(super) fn set(addrs: impl Iterator<Item = (IpAddr, Option<Ipv4Addr>)>) {
    let version = VERSION.load(Ordering::Relaxed);
    VERSION.store(version.wrapping_add(1), Ordering::Relaxed);
    fence(Ordering::Release);
    let (mut n4, mut n6) = (0, 0);
    for (a, cast) in addrs.filter(|(a, _)| !a.is_loopback()) {
        match a {
            IpAddr::V4(a) if n4 < MAX => {
                V4[n4].store(a.to_bits(), Ordering::Relaxed);
                CAST[n4].store(cast.map_or(0, Ipv4Addr::to_bits), Ordering::Relaxed);
                n4 += 1;
            }
            IpAddr::V6(a) if n6 < MAX => {
                V6[n6][0].store((a.to_bits() >> 64) as u64, Ordering::Relaxed);
                V6[n6][1].store(a.to_bits() as u64, Ordering::Relaxed);
                n6 += 1;
            }
            _ => {}
        }
    }
    for slot in &V4[n4..] {
        slot.store(0, Ordering::Relaxed);
    }
    for slot in &V6[n6..] {
        slot[0].store(0, Ordering::Relaxed);
        slot[1].store(0, Ordering::Relaxed);
    }
    VERSION.store(version.wrapping_add(2), Ordering::Release);
}

/// Читает копию, пока она не окажется целой.
fn read<R>(f: impl Fn() -> R) -> R {
    loop {
        let before = VERSION.load(Ordering::Acquire);
        let r = f();
        fence(Ordering::Acquire);
        if before % 2 == 0 && VERSION.load(Ordering::Relaxed) == before {
            return r;
        }
        core::hint::spin_loop();
    }
}

fn v4() -> impl Iterator<Item = Ipv4Addr> {
    V4.iter()
        .map(|a| a.load(Ordering::Relaxed))
        .take_while(|&a| a != 0)
        .map(Ipv4Addr::from_bits)
}

fn v6() -> impl Iterator<Item = Ipv6Addr> {
    V6.iter()
        .map(|a| {
            u128::from(a[0].load(Ordering::Relaxed)) << 64
                | u128::from(a[1].load(Ordering::Relaxed))
        })
        .take_while(|&a| a != 0)
        .map(Ipv6Addr::from_bits)
}

/// Адрес этой машины: петля (127.0.0.0/8, `::1`) или адрес интерфейса.
/// Снаружи пакетов с таким источником не бывает (их отбрасывает
/// `rx_martian`).
pub fn is_own(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || read(|| match ip {
            IpAddr::V4(ip) => v4().any(|a| a == ip),
            IpAddr::V6(ip) => v6().any(|a| a == ip),
        })
}

/// Широковещательный адрес подсети машины: ответят на него все соседи сразу.
pub fn is_broadcast(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip.to_canonical() else {
        return false;
    };
    read(|| {
        v4().zip(&CAST)
            .any(|(_, c)| c.load(Ordering::Relaxed) == ip.to_bits())
    })
}

/// Адреса интерфейса, кроме петли: IPv4 (первый — основной), затем IPv6.
pub fn all() -> Vec<IpAddr> {
    read(|| v4().map(IpAddr::V4).chain(v6().map(IpAddr::V6)).collect())
}

/// Адрес IPv6 для внешнего мира (не link-local и не частной сети), если он есть.
pub fn global6() -> Option<Ipv6Addr> {
    read(|| {
        v6().find(|a| !a.is_unicast_link_local() && super::links::of(IpAddr::V6(*a)).is_none())
    })
}

pub(super) fn set_ipv6(on: bool) {
    IPV6.store(on, Ordering::Relaxed);
}

/// Включён ли IPv6; нет — кадры IPv6 отбрасываются.
pub fn ipv6_enabled() -> bool {
    IPV6.load(Ordering::Relaxed)
}
