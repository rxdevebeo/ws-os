//! Доказательства Kani (`cargo kani -p wsos-manifest`): решение о ключе при
//! любом времени и адресе. Права, ключи и выбор слота перебраны целиком в
//! `tests/decisions.rs`.

use crate::Cidr;
use crate::keys::{Deny, Key, Keys};
use alloc::string::String;
use alloc::vec;
use core::net::{IpAddr, Ipv4Addr};

/// Ключ со сроком и сетью принимается ровно тогда, когда время известно,
/// срок не вышел и адрес — из сети.
#[kani::proof]
#[kani::unwind(34)]
fn key_is_admitted_only_within_its_limits() {
    let expires: Option<u64> = kani::any();
    let limited: bool = kani::any();
    let prefix: u8 = kani::any_where(|&p: &u8| p <= 32);
    let net: u32 = kani::any();
    let from = if limited {
        vec![Cidr {
            addr: IpAddr::V4(Ipv4Addr::from_bits(net)),
            prefix,
        }]
    } else {
        vec![]
    };
    let mut key = Key::admin([7; 32], String::new());
    key.expires = expires;
    key.from = from;
    let keys = Keys { keys: vec![key] };

    let now: Option<u64> = kani::any();
    let peer: Option<u32> = kani::any();
    let ip = peer.map(|p| IpAddr::V4(Ipv4Addr::from_bits(p)));
    let shift = 32 - u32::from(prefix);
    let near = !limited
        || peer.is_some_and(|p| (u64::from(p) >> shift) == (u64::from(net) >> shift));
    let got = keys.admit(&[7; 32], ip, now);
    match (expires, now) {
        (Some(_), None) => assert!(matches!(got, Err(Deny::Clock))),
        (Some(at), Some(now)) if at <= now => assert!(matches!(got, Err(Deny::Expired))),
        _ if !near => assert!(matches!(got, Err(Deny::Address))),
        _ => assert!(got.is_ok()),
    }
    assert!(matches!(keys.admit(&[8; 32], ip, now), Err(Deny::Unknown)));
}
