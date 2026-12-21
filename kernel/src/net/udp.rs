//! Один обмен датаграммами от имени ядра: запрос и ответ (DNS, SNTP).
//! Порт — случайный эфемерный, общий счёт с программами: ответ не попадёт
//! чужому сокету.

use crate::time;
use crate::user::socket::UdpPort;
use alloc::vec;
use alloc::vec::Vec;
use core::net::SocketAddr;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::udp;
use smoltcp::wire::IpEndpoint;

/// Наибольшая датаграмма ответа.
const MAX: usize = 1500;

struct Socket {
    handle: SocketHandle,
    _port: UdpPort,
}

impl Drop for Socket {
    fn drop(&mut self) {
        super::with(|n| {
            n.sockets.remove(self.handle);
        });
    }
}

impl Socket {
    fn new() -> Option<Self> {
        let buffer = |n: usize| {
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; n], vec![0u8; n * MAX])
        };
        let port = UdpPort::reserve()?;
        let mut socket = udp::Socket::new(buffer(4), buffer(1));
        socket.bind(port.number()).ok()?;
        Some(Self {
            handle: super::with(|n| n.sockets.add(socket)),
            _port: port,
        })
    }
}

/// Шлёт `data` и ждёт до `timeout_ms` ответа с того же адреса и порта,
/// который примет `accept(данные, когда отправлено)`. `None` — сети нет,
/// ответа нет.
pub async fn exchange<T>(
    to: SocketAddr,
    data: &[u8],
    timeout_ms: u64,
    mut accept: impl FnMut(&[u8], u64) -> Option<T>,
) -> Option<T> {
    super::source_for(to.ip())?;
    let peer = IpEndpoint::from(to);
    let socket = Socket::new()?;
    let sent = time::uptime_us();
    super::with(|n| {
        n.sockets
            .get_mut::<udp::Socket>(socket.handle)
            .send_slice(data, peer)
    })
    .ok()?;
    while time::uptime_us() - sent < timeout_ms * 1000 {
        crate::timer::sleep_ms(1).await;
        loop {
            let got: Option<(Vec<u8>, IpEndpoint)> = super::with(|n| {
                let s = n.sockets.get_mut::<udp::Socket>(socket.handle);
                s.recv().ok().map(|(d, m)| (d.to_vec(), m.endpoint))
            });
            let Some((data, from)) = got else { break };
            if from == peer
                && let Some(answer) = accept(&data, sent)
            {
                return Some(answer);
            }
        }
    }
    None
}
