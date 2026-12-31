use super::*;

use crate::iface::SocketHandle;
use crate::phy::Checksum;
use crate::socket::tcp::Socket;

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        // WSOS: a segment to everyone neither opens a connection nor gets a
        // reset (RFC 1122 section 4.2.3.10).
        if dst_addr.is_multicast() || self.is_broadcast(&dst_addr) {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        // WSOS: the device has already verified this segment's checksum.
        let mut checksum_caps = self.caps.checksum.clone();
        if meta.tcp_checksum_verified {
            checksum_caps.tcp = Checksum::None;
        }
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &checksum_caps
        ));

        // WSOS: while the port hands out SYN cookies, a SYN of no connection
        // gets one even if a socket listens: under a flood every SYN took a
        // socket only to be evicted, and that costs five times as much as the
        // answer. The free sockets are left to the clients that return the
        // cookie. The kernel's own connections keep the usual way.
        #[cfg(feature = "alloc")]
        if tcp_repr.control == TcpControl::Syn
            && tcp_repr.ack_number.is_none()
            && src_addr != dst_addr
            && !core::net::IpAddr::from(src_addr).is_loopback()
            && sockets
                .tcp_connection(&(src_addr, tcp_repr.src_port, dst_addr, tcp_repr.dst_port))
                .is_none()
            && let Some(reply) = self.syn_cookie(&ip_repr, &tcp_repr)
        {
            return Some(reply);
        }

        // WSOS: the connection's socket, or a listening one for a segment that
        // is not an answer, without a walk over the set (`SocketSet::tcp_index`).
        #[cfg(feature = "alloc")]
        let found = {
            let key = (src_addr, tcp_repr.src_port, dst_addr, tcp_repr.dst_port);
            sockets.tcp_connection(&key).or_else(|| {
                (tcp_repr.ack_number.is_none() && tcp_repr.control != TcpControl::Rst)
                    .then(|| sockets.tcp_listener(tcp_repr.dst_port, |s| s.accepts(self, &ip_repr, &tcp_repr)))?
            })
        };
        #[cfg(not(feature = "alloc"))]
        let found = sockets.items_mut().find_map(|item| {
            Socket::downcast_mut(&mut item.socket)?
                .accepts(self, &ip_repr, &tcp_repr)
                .then_some(item.meta.handle)
        });
        if let Some(handle) = found {
            return self.process_tcp_socket(sockets, handle, &ip_repr, &tcp_repr);
        }

        // WSOS: SYN на порт, у которого все сокеты заняты, — SYN cookie
        // (FAILURES С5), если ядро решило, что пул забит полуоткрытыми, иначе
        // молча.
        if tcp_repr.control == TcpControl::Syn
            && tcp_repr.ack_number.is_none()
            && crate::socket::tcp::drop_unmatched_syn(src_addr, dst_addr, tcp_repr.dst_port)
        {
            return self.syn_cookie(&ip_repr, &tcp_repr);
        }

        // WSOS: ACK на SYN cookie — соединение принимает свободный
        // слушающий сокет порта; нет свободного — молча (клиент повторит).
        if let (TcpControl::None, Some(ack)) = (tcp_repr.control.quash_psh(), tcp_repr.ack_number)
            && let Some(cookies) = crate::socket::tcp::syn_cookies()
            && let Some(options) = (cookies.check)(
                IpEndpoint::new(dst_addr, tcp_repr.dst_port),
                IpEndpoint::new(src_addr, tcp_repr.src_port),
                (tcp_repr.seq_number - 1).0 as u32,
                (ack - 1).0 as u32,
                tcp_repr.timestamp.map(|t| t.tsecr),
            )
        {
            #[cfg(feature = "alloc")]
            let adopted = sockets.tcp_listener(tcp_repr.dst_port, |s| {
                s.adopt_syn_cookie(self, &ip_repr, &tcp_repr, options, &cookies)
            });
            #[cfg(not(feature = "alloc"))]
            let adopted = sockets.items_mut().find_map(|item| {
                Socket::downcast_mut(&mut item.socket)?
                    .adopt_syn_cookie(self, &ip_repr, &tcp_repr, options, &cookies)
                    .then_some(item.meta.handle)
            });
            return self.process_tcp_socket(sockets, adopted?, &ip_repr, &tcp_repr);
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }

    /// WSOS: a SYN-ACK whose number is a cookie, if the port hands them out.
    fn syn_cookie(&self, ip_repr: &IpRepr, tcp_repr: &TcpRepr) -> Option<Packet<'static>> {
        let cookies = crate::socket::tcp::syn_cookies()?;
        let options = tcp::Socket::syn_options(tcp_repr);
        let cookie = (cookies.make)(
            IpEndpoint::new(ip_repr.dst_addr(), tcp_repr.dst_port),
            IpEndpoint::new(ip_repr.src_addr(), tcp_repr.src_port),
            tcp_repr.seq_number.0 as u32,
            options,
        )?;
        let our_mss = (self.ip_mtu() - ip_repr.header_len() - 20).min(u16::MAX as usize) as u16;
        let (ip, tcp) = tcp::Socket::cookie_reply(
            ip_repr,
            tcp_repr,
            cookie,
            options,
            cookies.window_shift,
            our_mss,
        );
        Some(Packet::new(ip, IpPayload::Tcp(tcp)))
    }

    /// WSOS: gives the segment to its socket.
    fn process_tcp_socket<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handle: SocketHandle,
        ip_repr: &IpRepr,
        tcp_repr: &TcpRepr,
    ) -> Option<Packet<'frame>> {
        let item = sockets.item_mut(handle)?;
        item.meta.egress_at = None;
        let reply = Socket::downcast_mut(&mut item.socket)?
            .process(self, ip_repr, tcp_repr)
            .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        #[cfg(feature = "alloc")]
        {
            // A listening socket has the 4-tuple once it took the SYN.
            sockets.tcp_register(handle);
            sockets.mark_due(handle);
        }
        reply
    }
}
