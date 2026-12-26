//! Список сетевых интерфейсов для `getifaddrs` (libc спрашивает его у
//! `AF_NETLINK`): ответы ровно на два вопроса — интерфейсы и их адреса, и
//! только петля. Адреса машины программе за входной точкой не нужны, а без
//! ответа `os.networkInterfaces()` бросает исключение: fastify падал на
//! `listen` с `0.0.0.0`. Маршрутов и изменений нет — другие вопросы получают
//! `EOPNOTSUPP`, а подписка на адреса — ни одного события.

use alloc::vec::Vec;

/// Длина `nlmsghdr`.
const HEADER: usize = 16;
const NLM_F_MULTI: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
/// Длина запроса Go (`syscall.NetlinkRIB`): `nlmsghdr` и `rtgenmsg`.
const GO_REQUEST: usize = HEADER + 1;

/// Профили, которым отвечают: `getifaddrs` есть в любой libc, а на отказе Home
/// Assistant и Node не открывают порт. Puma без ответа не знает, есть ли у
/// машины IPv6. Go спрашивает сам, без libc: NATS и Caddy отказ переживают, а
/// lnd без списка интерфейсов не выписывает себе сертификат и завершается.
pub fn offered(profile: &str) -> bool {
    matches!(
        profile,
        "node" | "bun" | "ruby" | "python" | "php" | "native" | "go" | "cgo" | "unrestricted"
    )
}

/// Сообщение: заголовок и тело, выровненное до 4 байт.
fn message(out: &mut Vec<u8>, ty: u16, seq: [u8; 4], body: &[u8]) {
    out.extend_from_slice(&((HEADER + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&NLM_F_MULTI.to_le_bytes());
    out.extend_from_slice(&seq);
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// Атрибут `rtattr`, выровненный до 4 байт.
fn attribute(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// Ответ на запрос `nlmsghdr`; `None` — такой вопрос не поддержан.
///
/// Адреса — только после интерфейсов (`links`), как спрашивает `getifaddrs`.
/// Одни адреса спрашивает `getaddrinfo` из glibc: увидев одну петлю, он с
/// `AI_ADDRCONFIG` решил бы, что IPv4 у машины нет, и не нашёл бы ни одного
/// имени, а после отказа считает, что есть всё. Go берёт на каждый вопрос
/// новый сокет, и его запрос короче: тело `rtgenmsg` в 1 байт без
/// выравнивания, у libc — 4 байта. Своё имя Go ищет без этого списка.
pub fn reply(request: &[u8], links: &mut bool) -> Option<Vec<u8>> {
    let head = request.get(..HEADER)?;
    let seq = [head[8], head[9], head[10], head[11]];
    let mut body = Vec::new();
    let ty = match u16::from_le_bytes([head[4], head[5]]) {
        RTM_GETLINK => {
            *links = true;
            // ifinfomsg: ARPHRD_LOOPBACK, номер 1, UP | LOOPBACK | RUNNING.
            body.extend_from_slice(&[0, 0]);
            body.extend_from_slice(&772u16.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&0x49u32.to_le_bytes());
            body.extend_from_slice(&[0; 4]);
            attribute(&mut body, 3, b"lo\0"); // IFLA_IFNAME
            attribute(&mut body, 1, &[0; 6]); // IFLA_ADDRESS
            RTM_NEWLINK
        }
        RTM_GETADDR if *links || request.len() == GO_REQUEST => {
            // ifaddrmsg: AF_INET, /8, постоянный, область узла, номер 1.
            body.extend_from_slice(&[2, 8, 0x80, 254]);
            body.extend_from_slice(&1u32.to_le_bytes());
            attribute(&mut body, 1, &[127, 0, 0, 1]); // IFA_ADDRESS
            attribute(&mut body, 2, &[127, 0, 0, 1]); // IFA_LOCAL
            attribute(&mut body, 3, b"lo\0"); // IFA_LABEL
            RTM_NEWADDR
        }
        _ => return None,
    };
    let mut out = Vec::new();
    message(&mut out, ty, seq, &body);
    message(&mut out, NLMSG_DONE, seq, &[0; 4]);
    Some(out)
}
