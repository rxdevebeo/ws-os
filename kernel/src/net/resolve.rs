//! Адреса имени для самого ядра (сервер времени, `netdiag`). Программы
//! спрашивают DNS сами, их ответы разбирает `names`.

use super::udp;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

const TIMEOUT_MS: u64 = 2000;
pub const A: u16 = 1;
pub const AAAA: u16 = 28;

/// Ответ сервера DNS: код ошибки (0 — нет) и адреса с TTL.
pub struct Reply {
    pub rcode: u8,
    pub addrs: Vec<(IpAddr, u32)>,
}

/// Спрашивает `server` о записях `kind` имени `name`; `None` — ответа нет.
pub async fn ask(server: IpAddr, name: &str, kind: u16) -> Option<Reply> {
    let mut id = [0; 2];
    crate::rng::fill(&mut id).ok()?;
    let query = wsos_manifest::dns::query(u16::from_le_bytes(id), name, kind)?;
    // Вопрос своего запроса должен разбираться: иначе `None == None`, и
    // годился бы любой ответ (аудит 2026-12-16, M5).
    let asked = Some(wsos_manifest::dns::question(&query, false)?);
    udp::exchange(
        SocketAddr::new(server, 53),
        &query,
        TIMEOUT_MS,
        |data, _| {
            let rcode = *data.get(3)? & 0x0F;
            (wsos_manifest::dns::question(data, true) == asked).then(|| Reply {
                rcode,
                addrs: wsos_manifest::dns::answers(data)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(_, addr, ttl)| (addr, ttl))
                    .collect(),
            })
        },
    )
    .await
}

/// Адреса `name` от `server`: IPv4, а у машины без него — IPv6.
pub async fn addresses(server: IpAddr, name: &str) -> Vec<IpAddr> {
    let kind = if super::address().is_some() { A } else { AAAA };
    ask(server, name, kind)
        .await
        .map_or_else(Vec::new, |r| r.addrs.into_iter().map(|(a, _)| a).collect())
}

/// Адреса `name` от первого ответившего DNS-сервера машины. Пусто — ответа
/// нет.
pub async fn lookup(name: &str) -> Vec<IpAddr> {
    for server in super::dns_servers() {
        let found = addresses(server, name).await;
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::MutexGuard;
    use wsos_manifest::dns;

    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53));
    const SERVER2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 54));
    const NAME: &str = "api.example.com";

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        crate::net::reset();
        crate::rng::reset();
        guard
    }

    fn block_on<F: core::future::Future>(future: F) -> F::Output {
        use core::task::{Context, Poll, Waker};
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = core::pin::pin!(future);
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    fn response(id: u16, name: &str, kind: u16, rcode: u8, records: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let q = dns::query(id, name, kind).unwrap();
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(&[0x81, 0x80 | (rcode & 0x0F), 0, 1]);
        msg.extend_from_slice(&(records.len() as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        msg.extend_from_slice(&q[12..]);
        for (ttl, rdata) in records {
            msg.extend_from_slice(&[0xC0, 0x0C]);
            let rtype: u16 = if rdata.len() == 4 { 1 } else { 28 };
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&[0, 1]);
            msg.extend_from_slice(&ttl.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    fn answer(id: u16, name: &str, kind: u16, records: &[(u32, Vec<u8>)]) -> Vec<u8> {
        response(id, name, kind, 0, records)
    }

    #[test]
    fn ask_parses_rcode_and_answers() {
        let _guard = setup();
        let reply = answer(
            0x4242,
            NAME,
            A,
            &[
                (300, Ipv4Addr::new(93, 184, 216, 34).octets().to_vec()),
                (60, Ipv4Addr::new(8, 8, 8, 8).octets().to_vec()),
            ],
        );
        crate::net::udp::set_script(vec![Some(reply)]);
        let got = block_on(ask(SERVER, NAME, A)).unwrap();
        assert_eq!(got.rcode, 0);
        assert_eq!(
            got.addrs,
            vec![
                (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 300),
                (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 60),
            ]
        );
        let sent = crate::net::udp::sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, SocketAddr::new(SERVER, 53));
        assert_eq!(sent[0].1, dns::query(0x4242, NAME, A).unwrap());

        let nx = response(0x4242, NAME, A, 3, &[]);
        crate::net::udp::set_script(vec![Some(nx)]);
        let got = block_on(ask(SERVER, NAME, A)).unwrap();
        assert_eq!(got.rcode, 3);
        assert!(got.addrs.is_empty());
    }

    #[test]
    fn ask_rejects_mismatched_or_non_reply() {
        let _guard = setup();
        let records = [(300, Ipv4Addr::new(93, 184, 216, 34).octets().to_vec())];
        let mismatch = [
            answer(0x9999, NAME, A, &records),
            answer(0x4242, "other.example.com", A, &records),
            answer(0x4242, NAME, AAAA, &records),
            dns::query(0x4242, NAME, A).unwrap(),
            vec![0u8; 3],
        ];
        for reply in mismatch {
            crate::net::udp::set_script(vec![Some(reply)]);
            assert!(block_on(ask(SERVER, NAME, A)).is_none());
        }
        crate::net::udp::set_script(vec![None]);
        assert!(block_on(ask(SERVER, NAME, A)).is_none());
        crate::net::udp::set_script(vec![]);
        assert!(block_on(ask(SERVER, NAME, A)).is_none());
    }

    #[test]
    fn addresses_uses_a_with_ipv4_and_aaaa_without() {
        let _guard = setup();
        let v4 = Ipv4Addr::new(93, 184, 216, 34);
        crate::net::set_address(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        crate::net::udp::set_script(vec![Some(answer(
            0x4242,
            NAME,
            A,
            &[(300, v4.octets().to_vec())],
        ))]);
        assert_eq!(block_on(addresses(SERVER, NAME)), vec![IpAddr::V4(v4)]);
        let sent = crate::net::udp::sent();
        assert_eq!(
            &sent[0].1[sent[0].1.len() - 4..sent[0].1.len() - 2],
            &A.to_be_bytes()
        );

        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        crate::net::set_address(None);
        crate::net::udp::reset();
        crate::net::udp::set_script(vec![Some(answer(
            0x4242,
            NAME,
            AAAA,
            &[(300, v6.octets().to_vec())],
        ))]);
        assert_eq!(block_on(addresses(SERVER, NAME)), vec![IpAddr::V6(v6)]);
        let sent = crate::net::udp::sent();
        assert_eq!(
            &sent[0].1[sent[0].1.len() - 4..sent[0].1.len() - 2],
            &AAAA.to_be_bytes()
        );

        // Пустой ответ и отсутствие ответа — пусто.
        crate::net::udp::reset();
        crate::net::udp::set_script(vec![Some(response(0x4242, NAME, AAAA, 0, &[]))]);
        assert!(block_on(addresses(SERVER, NAME)).is_empty());
        crate::net::udp::set_script(vec![None]);
        assert!(block_on(addresses(SERVER, NAME)).is_empty());
    }

    #[test]
    fn lookup_tries_servers_until_answer() {
        let _guard = setup();
        let v4 = Ipv4Addr::new(93, 184, 216, 34);
        crate::net::set_address(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        crate::net::set_dns_servers(&[SERVER, SERVER2]);
        let good = answer(0x4242, NAME, A, &[(300, v4.octets().to_vec())]);
        crate::net::udp::set_script(vec![None, Some(good.clone())]);
        assert_eq!(block_on(lookup(NAME)), vec![IpAddr::V4(v4)]);
        let sent = crate::net::udp::sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0, SocketAddr::new(SERVER, 53));
        assert_eq!(sent[1].0, SocketAddr::new(SERVER2, 53));

        crate::net::udp::reset();
        crate::net::udp::set_script(vec![None, None]);
        assert!(block_on(lookup(NAME)).is_empty());
        assert_eq!(crate::net::udp::sent().len(), 2);

        crate::net::set_dns_servers(&[]);
        crate::net::udp::reset();
        assert!(block_on(lookup(NAME)).is_empty());
        assert!(crate::net::udp::sent().is_empty());
    }
}
