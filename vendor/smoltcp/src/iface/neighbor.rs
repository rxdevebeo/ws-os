// Heads up! Before working on this file you should read, at least,
// the parts of RFC 1122 that discuss ARP.

#[cfg(feature = "alloc")]
use alloc::vec::Vec as SilentVec;
#[cfg(not(feature = "alloc"))]
use heapless::Vec as SilentVec;
use heapless::LinearMap;

#[cfg(not(feature = "alloc"))]
use crate::config::IFACE_MAX_ROUTE_COUNT;
use crate::config::IFACE_NEIGHBOR_CACHE_COUNT;
use crate::time::{Duration, Instant};
use crate::wire::{HardwareAddress, IpAddress};

/// A cached neighbor.
///
/// A neighbor mapping translates from a protocol address to a hardware address,
/// and contains the timestamp past which the mapping should be discarded.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Neighbor {
    hardware_addr: HardwareAddress,
    expires_at: Instant,
    /// WSOS: we asked for it, and did not only hear a question from it.
    asked: bool,
}

/// An answer to a neighbor cache lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum Answer {
    /// The neighbor address is in the cache and not expired.
    Found(HardwareAddress),
    /// The neighbor address is not in the cache, or has expired.
    NotFound,
    /// The neighbor address is not in the cache, or has expired,
    /// and a lookup has been made recently.
    RateLimited,
}

impl Answer {
    /// Returns whether a valid address was found.
    pub(crate) fn found(&self) -> bool {
        match self {
            Answer::Found(_) => true,
            _ => false,
        }
    }
}

/// A neighbor cache backed by a map.
#[derive(Debug)]
pub struct Cache {
    storage: LinearMap<IpAddress, Neighbor, IFACE_NEIGHBOR_CACHE_COUNT>,
    /// WSOS: addresses asked for and until when not to ask again. It was one
    /// moment for the whole cache: a request for one address held up the
    /// connections to every other for a second.
    #[cfg(feature = "alloc")]
    silent: SilentVec<Silent>,
    #[cfg(not(feature = "alloc"))]
    silent: SilentVec<Silent, { SILENT_COUNT + IFACE_NEIGHBOR_CACHE_COUNT + IFACE_MAX_ROUTE_COUNT }>,
    /// WSOS: on whose behalf the next lookups are (`SocketSet::set_owner`).
    pub(crate) asker: u32,
}

/// WSOS: a request on the way, or a recent one.
#[derive(Debug)]
struct Silent {
    addr: IpAddress,
    until: Instant,
    owner: u32,
}

/// WSOS: addresses with a request on the way, at most, for one owner; its
/// further ones wait, except routers and those in the cache. The places are
/// not shared: a program that sends to dead addresses would hold up the first
/// connection of every other one.
const SILENT_COUNT: usize = 16;

/// WSOS: the owner of what the interface sends itself, in answer to a packet.
pub(crate) const NO_SOCKET: u32 = u32::MAX;

impl Cache {
    /// Minimum delay between discovery requests, in milliseconds.
    pub(crate) const SILENT_TIME: Duration = Duration::from_millis(1_000);

    /// Neighbor entry lifetime, in milliseconds.
    pub(crate) const ENTRY_LIFETIME: Duration = Duration::from_millis(60_000);

    /// Create a cache.
    pub fn new() -> Self {
        Self {
            storage: LinearMap::new(),
            silent: SilentVec::new(),
            asker: NO_SOCKET,
        }
    }

    pub fn reset_expiry_if_existing(
        &mut self,
        protocol_addr: IpAddress,
        source_hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) {
        if let Some(Neighbor {
            expires_at,
            hardware_addr,
            ..
        }) = self.storage.get_mut(&protocol_addr)
            && source_hardware_addr == *hardware_addr
        {
            *expires_at = timestamp + Self::ENTRY_LIFETIME;
        }
    }

    pub fn fill(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) {
        debug_assert!(protocol_addr.is_unicast());
        debug_assert!(hardware_addr.is_unicast());

        let expires_at = timestamp + Self::ENTRY_LIFETIME;
        self.fill_with_expiration(protocol_addr, hardware_addr, expires_at);
    }

    /// WSOS: an address learned from a question of the neighbor itself. A stranger
    /// on the link asks from as many addresses as it likes: a new entry takes
    /// only the place of an expired or another unasked one, and the gateway
    /// stays. Who is left out is asked for when there is something to send.
    pub fn fill_unasked(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) {
        if self.expects(&protocol_addr) {
            let asked = self.storage.get(&protocol_addr).is_none_or(|n| n.asked);
            self.fill(protocol_addr, hardware_addr, timestamp);
            if let Some(n) = self.storage.get_mut(&protocol_addr) {
                n.asked = asked;
            }
            return;
        }
        if self.storage.len() == self.storage.capacity() {
            let spare = self
                .storage
                .iter()
                .filter(|(_, n)| !n.asked || n.expires_at <= timestamp)
                .min_by_key(|(_, n)| n.expires_at)
                .map(|(addr, _)| *addr);
            let Some(spare) = spare else { return };
            self.storage.remove(&spare);
        }
        let neighbor = Neighbor {
            expires_at: timestamp + Self::ENTRY_LIFETIME,
            hardware_addr,
            asked: false,
        };
        let _ = self.storage.insert(protocol_addr, neighbor);
    }

    pub fn fill_with_expiration(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        expires_at: Instant,
    ) {
        debug_assert!(protocol_addr.is_unicast());
        debug_assert!(hardware_addr.is_unicast());

        let neighbor = Neighbor {
            expires_at,
            hardware_addr,
            asked: true,
        };
        match self.storage.insert(protocol_addr, neighbor) {
            Ok(Some(old_neighbor)) => {
                if old_neighbor.hardware_addr != hardware_addr {
                    net_trace!(
                        "replaced {} => {} (was {})",
                        protocol_addr,
                        hardware_addr,
                        old_neighbor.hardware_addr
                    );
                }
            }
            Ok(None) => {
                net_trace!("filled {} => {} (was empty)", protocol_addr, hardware_addr);
            }
            Err((protocol_addr, neighbor)) => {
                // If we're going down this branch, it means the cache is full, and we need to evict an entry.
                let old_protocol_addr = *self
                    .storage
                    .iter()
                    .min_by_key(|(_, neighbor)| (neighbor.asked, neighbor.expires_at))
                    .expect("empty neighbor cache storage")
                    .0;

                let _old_neighbor = self.storage.remove(&old_protocol_addr).unwrap();
                match self.storage.insert(protocol_addr, neighbor) {
                    Ok(None) => {
                        net_trace!(
                            "filled {} => {} (evicted {} => {})",
                            protocol_addr,
                            hardware_addr,
                            old_protocol_addr,
                            _old_neighbor.hardware_addr
                        );
                    }
                    // We've covered everything else above.
                    _ => unreachable!(),
                }
            }
        }
    }

    pub(crate) fn lookup(&self, protocol_addr: &IpAddress, timestamp: Instant) -> Answer {
        self.lookup_via(protocol_addr, false, timestamp)
    }

    /// WSOS: the same; `router` is set when the packet goes through the address
    /// and not to it.
    pub(crate) fn lookup_via(
        &self,
        protocol_addr: &IpAddress,
        router: bool,
        timestamp: Instant,
    ) -> Answer {
        // WSOS: the address may be a gateway that came from the network: no
        // one answers for such an address, and that is not worth a panic.
        if !protocol_addr.is_unicast() {
            return Answer::RateLimited;
        }

        if let Some(&Neighbor {
            expires_at,
            hardware_addr,
            ..
        }) = self.storage.get(protocol_addr)
            && timestamp < expires_at
        {
            return Answer::Found(hardware_addr);
        }

        let waiting = |s: &&Silent| timestamp < s.until;
        // A router and an address that has answered before do not queue behind
        // the ones that never did: a program that sends to dead addresses would
        // cut the machine off its network.
        let known = router || self.storage.contains_key(protocol_addr);
        let mut asked = self.silent.iter().filter(waiting);
        if asked.clone().any(|s| s.addr == *protocol_addr)
            || !known && asked.by_ref().filter(|s| s.owner == self.asker).count() >= SILENT_COUNT
        {
            Answer::RateLimited
        } else {
            Answer::NotFound
        }
    }

    /// WSOS: we asked for the address lately or have talked to it: an
    /// advertisement about any other one is ignored (RFC 4861 section 7.2.5).
    pub(crate) fn expects(&self, protocol_addr: &IpAddress) -> bool {
        self.storage.contains_key(protocol_addr)
            || self.silent.iter().any(|s| s.addr == *protocol_addr)
    }

    /// A request for `protocol_addr` went out.
    pub(crate) fn limit_rate(&mut self, protocol_addr: IpAddress, timestamp: Instant) {
        self.silent.retain(|s| timestamp < s.until && s.addr != protocol_addr);
        // `lookup` bounds the length: the known addresses and `SILENT_COUNT`
        // unknown ones for every owner.
        let _ = self.silent.push(Silent {
            addr: protocol_addr,
            until: timestamp + Self::SILENT_TIME,
            owner: self.asker,
        });
    }

    pub(crate) fn flush(&mut self) {
        self.storage.clear()
    }
}

#[cfg(feature = "medium-ethernet")]
#[cfg(test)]
mod test {
    use super::*;
    #[cfg(all(feature = "proto-ipv4", not(feature = "proto-ipv6")))]
    use crate::wire::ipv4::test::{MOCK_IP_ADDR_1, MOCK_IP_ADDR_2, MOCK_IP_ADDR_3, MOCK_IP_ADDR_4};
    #[cfg(feature = "proto-ipv6")]
    use crate::wire::ipv6::test::{MOCK_IP_ADDR_1, MOCK_IP_ADDR_2, MOCK_IP_ADDR_3, MOCK_IP_ADDR_4};

    use crate::wire::EthernetAddress;

    const HADDR_A: HardwareAddress = HardwareAddress::Ethernet(EthernetAddress([0, 0, 0, 0, 0, 1]));
    const HADDR_B: HardwareAddress = HardwareAddress::Ethernet(EthernetAddress([0, 0, 0, 0, 0, 2]));
    const HADDR_C: HardwareAddress = HardwareAddress::Ethernet(EthernetAddress([0, 0, 0, 0, 0, 3]));
    const HADDR_D: HardwareAddress = HardwareAddress::Ethernet(EthernetAddress([0, 0, 0, 0, 0, 4]));

    /// A gateway from the network may be any address.
    #[test]
    fn test_lookup_not_unicast() {
        let cache = Cache::new();
        #[cfg(feature = "proto-ipv4")]
        for addr in [
            crate::wire::Ipv4Address::UNSPECIFIED,
            crate::wire::Ipv4Address::BROADCAST,
            crate::wire::Ipv4Address::new(224, 0, 0, 1),
        ] {
            assert!(!cache.lookup(&addr.into(), Instant::from_millis(0)).found());
        }
        #[cfg(feature = "proto-ipv6")]
        for addr in [
            crate::wire::Ipv6Address::UNSPECIFIED,
            crate::wire::Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        ] {
            assert!(!cache.lookup(&addr.into(), Instant::from_millis(0)).found());
        }
    }

    #[test]
    fn test_fill() {
        let mut cache = Cache::new();

        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0))
                .found()
        );
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(0))
                .found()
        );

        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_A, Instant::from_millis(0));
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0)),
            Answer::Found(HADDR_A)
        );
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(0))
                .found()
        );
        assert!(
            !cache
                .lookup(
                    &MOCK_IP_ADDR_1.into(),
                    Instant::from_millis(0) + Cache::ENTRY_LIFETIME * 2
                )
                .found(),
        );

        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_A, Instant::from_millis(0));
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(0))
                .found()
        );
    }

    #[test]
    fn test_expire() {
        let mut cache = Cache::new();

        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_A, Instant::from_millis(0));
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0)),
            Answer::Found(HADDR_A)
        );
        assert!(
            !cache
                .lookup(
                    &MOCK_IP_ADDR_1.into(),
                    Instant::from_millis(0) + Cache::ENTRY_LIFETIME * 2
                )
                .found(),
        );
    }

    #[test]
    fn test_replace() {
        let mut cache = Cache::new();

        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_A, Instant::from_millis(0));
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0)),
            Answer::Found(HADDR_A)
        );
        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_B, Instant::from_millis(0));
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0)),
            Answer::Found(HADDR_B)
        );
    }

    #[test]
    fn test_evict() {
        let mut cache = Cache::new();

        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_A, Instant::from_millis(100));
        cache.fill(MOCK_IP_ADDR_2.into(), HADDR_B, Instant::from_millis(50));
        cache.fill(MOCK_IP_ADDR_3.into(), HADDR_C, Instant::from_millis(200));
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(1000)),
            Answer::Found(HADDR_B)
        );
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_4.into(), Instant::from_millis(1000))
                .found()
        );

        cache.fill(MOCK_IP_ADDR_4.into(), HADDR_D, Instant::from_millis(300));
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(1000))
                .found()
        );
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_4.into(), Instant::from_millis(1000)),
            Answer::Found(HADDR_D)
        );
    }

    #[test]
    fn test_hush() {
        let mut cache = Cache::new();

        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0)),
            Answer::NotFound
        );

        cache.limit_rate(MOCK_IP_ADDR_1.into(), Instant::from_millis(0));
        // Another address does not wait for the first.
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(100)),
            Answer::NotFound
        );
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(100)),
            Answer::RateLimited
        );
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(2000)),
            Answer::NotFound
        );
    }

    /// WSOS: questions from any number of addresses do not push out the gateway.
    #[test]
    #[cfg(feature = "proto-ipv4")]
    fn test_questions_do_not_evict_the_gateway() {
        let addr = |n: usize| IpAddress::v4(10, 1, (n >> 8) as u8, n as u8);
        let at = Instant::from_secs;
        let mut cache = Cache::new();
        cache.fill(addr(0), HADDR_A, at(0));
        for n in 1..=3 * IFACE_NEIGHBOR_CACHE_COUNT {
            cache.fill_unasked(addr(n), HADDR_B, at(1));
        }
        assert_eq!(cache.lookup(&addr(0), at(2)), Answer::Found(HADDR_A));
        // The gateway asks too, and stays what it was.
        cache.fill_unasked(addr(0), HADDR_A, at(30));
        for n in 1..=3 * IFACE_NEIGHBOR_CACHE_COUNT {
            cache.fill_unasked(addr(n), HADDR_B, at(31));
        }
        assert_eq!(cache.lookup(&addr(0), at(80)), Answer::Found(HADDR_A));
        // An answer finds a place among the questions, full of answers there is none for them.
        let mut cache = Cache::new();
        for n in 1..=IFACE_NEIGHBOR_CACHE_COUNT {
            cache.fill_unasked(addr(n), HADDR_B, at(1));
        }
        for n in 0..IFACE_NEIGHBOR_CACHE_COUNT {
            cache.fill(addr(1000 + n), HADDR_C, at(2));
        }
        cache.fill_unasked(addr(1), HADDR_B, at(3));
        assert!(!cache.lookup(&addr(1), at(3)).found());
        for n in 0..IFACE_NEIGHBOR_CACHE_COUNT {
            assert_eq!(cache.lookup(&addr(1000 + n), at(3)), Answer::Found(HADDR_C));
        }
        // Expired answers give way.
        cache.fill_unasked(addr(1), HADDR_B, at(70));
        assert!(cache.lookup(&addr(1), at(70)).found());
    }

    /// WSOS: sixteen dead addresses do not stop the gateway's renewal.
    #[test]
    fn test_known_address_does_not_wait_for_dead_ones() {
        let mut cache = Cache::new();
        let gateway = MOCK_IP_ADDR_1.into();
        cache.fill(gateway, HADDR_A, Instant::from_millis(0));
        let late = Instant::from_millis(0) + Cache::ENTRY_LIFETIME;
        for i in 0..SILENT_COUNT as u8 {
            let dead = IpAddress::v4(10, 0, 0, 100 + i);
            assert_eq!(cache.lookup(&dead, late), Answer::NotFound);
            cache.limit_rate(dead, late);
        }
        let more = IpAddress::v4(10, 0, 0, 200);
        assert_eq!(cache.lookup(&more, late), Answer::RateLimited);
        assert_eq!(cache.lookup_via(&more, true, late), Answer::NotFound);
        assert_eq!(cache.lookup(&gateway, late), Answer::NotFound);
        cache.limit_rate(gateway, late);
        assert_eq!(cache.lookup(&gateway, late), Answer::RateLimited);
        cache.fill(gateway, HADDR_A, late);
        assert_eq!(cache.lookup(&gateway, late), Answer::Found(HADDR_A));
    }

    /// WSOS: dead addresses of one owner take no places of another.
    #[test]
    fn test_owners_do_not_share_places() {
        let mut cache = Cache::new();
        let now = Instant::from_millis(0);
        cache.asker = 1;
        for i in 0..SILENT_COUNT as u8 {
            let dead = IpAddress::v4(10, 0, 0, 100 + i);
            assert_eq!(cache.lookup(&dead, now), Answer::NotFound);
            cache.limit_rate(dead, now);
        }
        let new = IpAddress::v4(10, 0, 0, 200);
        assert_eq!(cache.lookup(&new, now), Answer::RateLimited);
        cache.asker = 2;
        assert_eq!(cache.lookup(&new, now), Answer::NotFound);
        cache.limit_rate(new, now);
        // One request for an address is enough for all.
        assert_eq!(cache.lookup(&new, now), Answer::RateLimited);
        assert_eq!(cache.lookup(&IpAddress::v4(10, 0, 0, 100), now), Answer::RateLimited);
        // The places come back with time, and the list does not grow.
        cache.asker = 1;
        let later = now + Cache::SILENT_TIME;
        assert_eq!(cache.lookup(&new, later), Answer::NotFound);
        cache.limit_rate(new, later);
        assert_eq!(cache.silent.len(), 1);
    }

    #[test]
    fn test_flush() {
        let mut cache = Cache::new();

        cache.fill(MOCK_IP_ADDR_1.into(), HADDR_A, Instant::from_millis(0));
        assert_eq!(
            cache.lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0)),
            Answer::Found(HADDR_A)
        );
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_2.into(), Instant::from_millis(0))
                .found()
        );

        cache.flush();
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0))
                .found()
        );
        assert!(
            !cache
                .lookup(&MOCK_IP_ADDR_1.into(), Instant::from_millis(0))
                .found()
        );
    }
}
