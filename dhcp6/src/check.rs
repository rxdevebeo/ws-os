//! Клиент против произвольного сервера: для фаззера и тестов. Каждый шаг —
//! байт действия и датаграмма; чаще всего к ней дописывается верное начало,
//! иначе почти всё отсеялось бы на номере обмена.

use crate::{Client, wire};
use alloc::vec::Vec;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

pub fn run(mut data: &[u8]) {
    let mut now = 0;
    let mut random = 0x1234_5678_u32;
    let mut client = Client::new(MAC, now, random);
    let mut xid = [0; 3];
    while let Some((&[op, len, step], rest)) = data.split_first_chunk::<3>() {
        let (body, rest) = rest.split_at(usize::from(len).min(rest.len()));
        data = rest;
        random = random.wrapping_mul(0x9E37_79B9).wrapping_add(u32::from(step));
        now += u64::from(step) * [1_000, 1_000_000, 60_000_000, 3_600_000_000][usize::from(op & 3)];
        for _ in 0..4 {
            let Some(out) = client.poll(now, random) else { break };
            assert!(out.len() <= 400, "сообщение {} байт", out.len());
            xid.copy_from_slice(&out[1..4]);
        }
        assert!(client.poll_at() > now, "время {now}, а срок {}", client.poll_at());
        let mut packet = Vec::new();
        if op & 4 == 0 {
            packet.push(if op & 8 == 0 { wire::REPLY } else { wire::ADVERTISE });
            packet.extend_from_slice(&xid);
            packet.extend_from_slice(&[0, 1, 0, 10]);
            packet.extend_from_slice(&wire::client_id(MAC));
            if op & 16 == 0 {
                packet.extend_from_slice(&[0, 2, 0, 4, 0, 3, 0, op >> 7]);
            }
        }
        packet.extend_from_slice(body);
        client.receive(&packet, now, random);
        if op & 0x60 == 0x60 && step == 0 {
            client.release(random);
            client = Client::new(MAC, now, random);
        }
        if let Some(l) = client.lease() {
            let a = l.address;
            assert!(!a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && !a.is_unicast_link_local());
            assert!(l.valid_until > now && l.renew_at <= l.rebind_at && l.rebind_at <= l.valid_until);
            assert!(l.dns.len() <= wire::MAX_DNS);
        }
    }
}
