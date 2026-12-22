use std::net::Ipv6Addr;
use wsos_dhcp6::{Client, check, wire};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];
const S: u64 = 1_000_000;
const ADDR: &str = "2001:db8:1::77";

fn option(kind: u16, data: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &(data.len() as u16).to_be_bytes(), data].concat()
}

fn ip(text: &str) -> [u8; 16] {
    text.parse::<Ipv6Addr>().unwrap().octets()
}

fn status(code: u16) -> Vec<u8> {
    option(13, &[&code.to_be_bytes()[..], b"no"].concat())
}

/// IA_NA с адресами (адрес, желательный срок, срок) и опциями следом.
fn ia(t1: u32, t2: u32, addresses: &[(&str, u32, u32)], more: &[u8]) -> Vec<u8> {
    let mut data = [&MAC[2..], &t1.to_be_bytes(), &t2.to_be_bytes()].concat();
    for (a, preferred, valid) in addresses {
        data.extend(option(5, &[&ip(a)[..], &preferred.to_be_bytes(), &valid.to_be_bytes()].concat()));
    }
    data.extend(more);
    option(3, &data)
}

/// Ответ сервера `server` на `request`.
fn answer(kind: u8, request: &[u8], server: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(&request[1..4]);
    out.extend(option(1, &wire::client_id(MAC)));
    out.extend(option(2, &[0, 3, 0, 1, server]));
    out.extend(body);
    out
}

fn has(message: &[u8], kind: u16) -> bool {
    let mut at = 4;
    while at < message.len() {
        if message[at..at + 2] == kind.to_be_bytes() {
            return true;
        }
        at += 4 + usize::from(u16::from_be_bytes([message[at + 2], message[at + 3]]));
    }
    false
}

/// Клиент с арендой, полученной в `S`: T1 100 с, T2 200 с, срок 400 с.
fn bound() -> Client {
    let mut c = Client::new(MAC, 0, 7);
    let solicit = c.poll(S, 1).unwrap();
    assert_eq!(solicit[0], wire::SOLICIT);
    let offer = ia(100, 200, &[(ADDR, 300, 400)], &[]);
    assert!(!c.receive(&answer(wire::ADVERTISE, &solicit, 1, &offer), S, 2));
    let request = c.poll(S, 3).unwrap();
    assert_eq!(request[0], wire::REQUEST);
    assert!(has(&request, 2) && request.windows(16).any(|w| w == ip(ADDR)));
    // Негодный адрес — не отказ: верный ответ может прийти следом.
    let unusable = ia(100, 200, &[("ff02::5", 300, 400)], &[]);
    assert!(!c.receive(&answer(wire::REPLY, &request, 1, &unusable), S, 4));
    let dns = option(23, &[ip("2001:db8::53"), ip("ff02::1")].concat());
    let reply = answer(wire::REPLY, &request, 1, &[offer, dns].concat());
    assert!(c.receive(&reply, S, 4));
    let l = c.lease().unwrap();
    assert_eq!((l.address, l.valid_until), (ADDR.parse().unwrap(), 401 * S));
    assert_eq!(l.dns, ["2001:db8::53".parse::<Ipv6Addr>().unwrap()]);
    // Повтор того же ответа — уже ничей.
    assert!(!c.receive(&reply, S, 5));
    c
}

#[test]
fn renew_rebind_and_expiry() {
    let mut c = bound();
    assert_eq!((c.poll_at(), c.poll(100 * S, 1)), (101 * S, None));
    let renew = c.poll(101 * S, 1).unwrap();
    assert!(renew[0] == wire::RENEW && has(&renew, 2));
    // Чужой сервер на Renew не отвечает.
    let more = ia(100, 200, &[(ADDR, 300, 400)], &[]);
    let dns = option(23, &ip("2001:db8::53"));
    let body = [more, dns].concat();
    assert!(!c.receive(&answer(wire::REPLY, &renew, 9, &body), 102 * S, 1));
    assert_eq!(c.lease().unwrap().valid_until, 401 * S);
    // Свой продлил: та же аренда с новым сроком.
    assert!(!c.receive(&answer(wire::REPLY, &renew, 1, &body), 102 * S, 1));
    assert_eq!(c.lease().unwrap().valid_until, 502 * S);

    // Сервер молчит: Renew с T1, Rebind с T2, конец срока — без адреса.
    assert_eq!(c.poll(202 * S, 1).unwrap()[0], wire::RENEW);
    let rebind = c.poll(302 * S, 1).unwrap();
    assert!(rebind[0] == wire::REBIND && !has(&rebind, 2));
    assert!(c.lease().is_some());
    assert_eq!(c.poll(502 * S, 1).unwrap()[0], wire::SOLICIT);
    assert!(c.lease().is_none());
}

#[test]
fn rebind_takes_any_server_and_a_new_address() {
    let mut c = bound();
    let rebind = c.poll(201 * S, 1).unwrap();
    let body = ia(0, 0, &[(ADDR, 0, 0), ("2001:db8:1::88", 1000, 2000)], &[]);
    assert!(c.receive(&answer(wire::REPLY, &rebind, 2, &body), 201 * S, 1));
    assert_eq!(c.lease().unwrap().address, "2001:db8:1::88".parse::<Ipv6Addr>().unwrap());
    // T1 не назван — половина желательного срока.
    assert_eq!(c.poll_at(), 701 * S);
}

#[test]
fn refusals() {
    // Сервер забыл аренду: тот же адрес просим заново, пока он ещё наш.
    let mut c = bound();
    let renew = c.poll(101 * S, 1).unwrap();
    assert!(!c.receive(&answer(wire::REPLY, &renew, 1, &ia(0, 0, &[], &status(3))), 101 * S, 2));
    let request = c.poll(102 * S, 3).unwrap();
    assert!(request[0] == wire::REQUEST && request.windows(16).any(|w| w == ip(ADDR)));
    assert!(c.lease().is_some());
    // Не наш канал — адрес потерян.
    assert!(c.receive(&answer(wire::REPLY, &request, 1, &ia(0, 0, &[], &status(4))), 102 * S, 4));
    assert!(c.lease().is_none());
    // Отобран сроком 0.
    let mut c = bound();
    let renew = c.poll(101 * S, 1).unwrap();
    assert!(c.receive(&answer(wire::REPLY, &renew, 1, &ia(0, 0, &[(ADDR, 0, 0)], &[])), 101 * S, 2));
    assert!(c.lease().is_none());
    // Нет адресов: предложение не берётся.
    let mut c = Client::new(MAC, 0, 7);
    let solicit = c.poll(S, 1).unwrap();
    c.receive(&answer(wire::ADVERTISE, &solicit, 1, &ia(0, 0, &[], &status(2))), S, 2);
    assert_eq!(c.poll(4 * S, 3).unwrap()[0], wire::SOLICIT);
}

#[test]
fn bad_answers_are_dropped() {
    let good = ia(0, 0, &[(ADDR, 300, 400)], &[]);
    let offer = |change: &dyn Fn(&[u8]) -> Vec<u8>| {
        let mut c = Client::new(MAC, 0, 7);
        let solicit = c.poll(S, 1).unwrap();
        c.receive(&change(&solicit), S, 2);
        c.poll(S, 3).is_some()
    };
    let adv = |s: &[u8], body: &[u8]| answer(wire::ADVERTISE, s, 1, body);
    assert!(offer(&|s| adv(s, &good)));
    for len in 0..adv(&[0; 4], &good).len() {
        assert!(!offer(&|s| adv(s, &good)[..len].to_vec()), "обрезан до {len}");
    }
    assert!(!offer(&|s| answer(wire::REPLY, s, 1, &good)), "Reply вместо Advertise");
    assert!(!offer(&|_| adv(&[0, 9, 9, 9], &good)), "чужой обмен");
    assert!(!offer(&|s| [adv(s, &good), option(1, &[0; 10])].concat()), "два клиента");
    for bad in ["::", "::1", "fe80::5", "ff02::5", "::ffff:10.0.0.1"] {
        assert!(!offer(&|s| adv(s, &ia(0, 0, &[(bad, 300, 400)], &[]))), "{bad}");
    }
    assert!(!offer(&|s| adv(s, &ia(0, 0, &[(ADDR, 500, 400)], &[]))), "желательный срок больше срока");
    assert!(!offer(&|s| adv(s, &ia(300, 200, &[(ADDR, 300, 400)], &[]))), "T1 позже T2");
}

#[test]
fn retries_slow_down_and_request_gives_up() {
    let mut c = Client::new(MAC, 0, 7);
    let (mut now, mut gaps) = (S, vec![]);
    for i in 0..16_u32 {
        assert_eq!(c.poll(now, i.wrapping_mul(0x9E37_79B9)).unwrap()[0], wire::SOLICIT);
        gaps.push(c.poll_at() - now);
        now = c.poll_at();
    }
    assert!((S..=S * 11 / 10 + 1).contains(&gaps[0]), "{gaps:?}");
    assert!(gaps.windows(2).take(8).all(|g| g[1] > g[0] * 3 / 2), "{gaps:?}");
    assert!(gaps.iter().all(|&g| g <= 3960 * S), "{gaps:?}");

    let mut c = Client::new(MAC, 0, 7);
    let solicit = c.poll(S, 1).unwrap();
    c.receive(&answer(wire::ADVERTISE, &solicit, 1, &ia(0, 0, &[(ADDR, 300, 400)], &[])), S, 2);
    let mut now = S;
    for _ in 0..10 {
        assert_eq!(c.poll(now, 5).unwrap()[0], wire::REQUEST);
        now = c.poll_at();
    }
    assert_eq!(c.poll(now, 5).unwrap()[0], wire::SOLICIT);
}

#[test]
fn infinite_lease_and_release() {
    let mut c = Client::new(MAC, 0, 7);
    let solicit = c.poll(S, 1).unwrap();
    let body = ia(0, 0, &[(ADDR, u32::MAX, u32::MAX)], &[]);
    c.receive(&answer(wire::ADVERTISE, &solicit, 1, &body), S, 2);
    let request = c.poll(S, 3).unwrap();
    assert!(c.receive(&answer(wire::REPLY, &request, 1, &body), S, 4));
    assert_eq!((c.poll_at(), c.poll(u64::MAX - 1, 5)), (u64::MAX, None));
    let release = c.release(6).unwrap();
    assert!(release[0] == wire::RELEASE && release.windows(16).any(|w| w == ip(ADDR)));
    assert!(c.lease().is_none() && c.release(7).is_none());
}

/// Псевдослучайный сервер: то же, что делает фаззер, без него.
#[test]
fn arbitrary_server() {
    let mut x = 0x2545_F491_4F6C_DD1D_u64;
    for _ in 0..20_000 {
        let data: Vec<u8> = (0..120)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x & 0x300 == 0 { (x >> 32) as u8 } else { (x >> 32) as u8 & 7 }
            })
            .collect();
        check::run(&data);
    }
}
