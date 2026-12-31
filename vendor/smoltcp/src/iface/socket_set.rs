use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};
#[cfg(feature = "alloc")]
use crate::wire::IpAddress;

/// WSOS: key of the TCP index — (remote address, remote port, local address,
/// local port) of a segment as it arrives.
#[cfg(feature = "alloc")]
pub(crate) type TcpKey = (IpAddress, u16, IpAddress, u16);

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// WSOS: connected TCP sockets by 4-tuple, so that an incoming segment
    /// does not walk every socket of the set (thousands of keep-alive
    /// connections). A socket gets here when it takes a connection from a
    /// segment, or on the egress after the application touched it
    /// (`egress_order`); until then it is in `egress_due`. So a connection
    /// that is in neither does not exist, and a stray segment costs no walk
    /// (audit of 21 December 2026, С-3). Entries may be stale.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    tcp_index: alloc::collections::BTreeMap<TcpKey, SocketHandle>,
    /// WSOS: listening TCP sockets by port, kept the same way. Entries may be
    /// stale and leave the list when found so.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    tcp_listeners: alloc::collections::BTreeMap<u16, alloc::vec::Vec<SocketHandle>>,
    /// WSOS: sockets that are not TCP (raw, UDP, DHCP...): the walks that look
    /// only for them — raw sockets on every IP packet, UDP and DHCP — go over
    /// this list instead of thousands of TCP sockets.
    #[cfg(feature = "alloc")]
    non_tcp: alloc::vec::Vec<SocketHandle>,
    /// WSOS: TCP sockets to dispatch on the next egress — touched by the
    /// application or by an incoming segment (`egress_at` is `None`).
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    egress_due: alloc::vec::Vec<SocketHandle>,
    /// WSOS: TCP sockets that cannot send yet ([`Self::park`]), and when the
    /// first of them wants the next egress.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    egress_parked: alloc::vec::Vec<SocketHandle>,
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    parked_until: Option<crate::time::Instant>,
    /// WSOS: TCP sockets with a timer (`egress_at` in the future), earliest
    /// first. Entries whose `egress_at` changed since are stale and skipped.
    /// With both, egress visits only sockets that may have something to send,
    /// not every socket of the set on every poll.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    egress_timed: alloc::collections::BinaryHeap<core::cmp::Reverse<(crate::time::Instant, SocketHandle)>>,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            tcp_index: alloc::collections::BTreeMap::new(),
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            tcp_listeners: alloc::collections::BTreeMap::new(),
            #[cfg(feature = "alloc")]
            non_tcp: alloc::vec::Vec::new(),
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            egress_due: alloc::vec::Vec::new(),
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            egress_parked: alloc::vec::Vec::new(),
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            parked_until: None,
            #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
            egress_timed: alloc::collections::BinaryHeap::new(),
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        let socket = socket.upcast();
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        let is_tcp = matches!(socket, Socket::Tcp(_));
        #[cfg(all(feature = "alloc", not(feature = "socket-tcp")))]
        let is_tcp = false;
        let handle = self.add_socket(socket);
        #[cfg(feature = "alloc")]
        if !is_tcp {
            self.non_tcp.push(handle);
        }
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        self.mark_due(handle);
        #[cfg(feature = "socket-tcp")]
        if let Some(Item { socket: Socket::Tcp(tcp), .. }) = self.sockets[handle.0].inner.as_mut() {
            tcp.set_wsos_handle(handle);
        }
        handle
    }

    /// WSOS: whose socket `handle` is: every owner has its own places for
    /// requests to neighbours that have not answered. 0 — nobody's in
    /// particular, `u32::MAX` is taken.
    pub fn set_owner(&mut self, handle: SocketHandle, owner: u32) {
        if let Some(item) = self.item_mut(handle) {
            item.meta.owner = owner;
        }
    }

    fn add_socket(&mut self, socket: Socket<'a>) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item { meta, socket }),
            };
            handle
        }

        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                return put(index, slot, socket);
            }
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        }
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// WSOS: the socket behind `handle`, or `None` if the slot is free or
    /// holds a socket of another type. Never panics; the slot may have been
    /// reused, so the caller has to check that it is still the same socket.
    pub fn try_get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> Option<&T> {
        let item = self.sockets.get(handle.0)?.inner.as_ref()?;
        T::downcast(&item.socket)
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => {
                item.meta.egress_at = None;
                #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
                if !item.meta.due && matches!(item.socket, Socket::Tcp(_)) {
                    item.meta.due = true;
                    self.egress_due.push(handle);
                }
                T::downcast_mut(&mut item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        #[cfg(feature = "alloc")]
        self.non_tcp.retain(|&h| h != handle);
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        {
            self.tcp_unlist(handle);
            if let Some(key) = self.item_mut(handle).and_then(|item| item.meta.indexed) {
                self.tcp_unindex(&key);
            }
        }
        match self.sockets[handle.0].inner.take() {
            Some(item) => item.socket,
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        // WSOS: every TCP socket may change — all go to the egress queue.
        #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
        for i in 0..self.sockets.len() {
            self.mark_due(SocketHandle(i));
        }
        self.items_mut().map(|i| {
            i.meta.egress_at = None;
            (i.meta.handle, &mut i.socket)
        })
    }

    /// WSOS: the open socket of the connection `key` (remote address and port,
    /// local address and port): the index, then the sockets touched since
    /// the last egress.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn tcp_connection(&mut self, key: &TcpKey) -> Option<SocketHandle> {
        if let Some(&handle) = self.tcp_index.get(key) {
            if self.tcp_key(handle) == Some(*key) {
                return Some(handle);
            }
            self.tcp_unindex(key);
        }
        let found = self.egress_due.iter().copied().find(|&h| self.tcp_key(h) == Some(*key));
        // Against the walk that the index replaces.
        #[cfg(any(test, fuzzing))]
        assert_eq!(found.is_some(), self.items().any(|item| self.tcp_key(item.meta.handle) == Some(*key)));
        found
    }

    /// WSOS: the TCP socket connected from `local` to `remote` (ICMP errors
    /// about the connection: `tcp::Socket::path_mtu`).
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub fn tcp_find(
        &mut self,
        local: crate::wire::IpEndpoint,
        remote: crate::wire::IpEndpoint,
    ) -> Option<SocketHandle> {
        self.tcp_connection(&(remote.addr, remote.port, local.addr, local.port))
    }

    /// WSOS: a listening socket of `port` that `takes` the segment.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn tcp_listener(
        &mut self,
        port: u16,
        mut takes: impl FnMut(&mut crate::socket::tcp::Socket<'a>) -> bool,
    ) -> Option<SocketHandle> {
        let mut found = None;
        let mut i = self.tcp_listeners.get(&port).map_or(0, |list| list.len());
        while i > 0 && found.is_none() {
            i -= 1;
            let handle = self.tcp_listeners[&port][i];
            match self.tcp_listening(handle, port) {
                Some(socket) => found = takes(socket).then_some(handle),
                None => self.tcp_unlist(handle),
            }
        }
        for i in 0..self.egress_due.len() {
            if found.is_some() {
                break;
            }
            let handle = self.egress_due[i];
            if let Some(socket) = self.tcp_listening(handle, port) {
                found = takes(socket).then_some(handle);
            }
        }
        #[cfg(any(test, fuzzing))]
        if found.is_none() {
            for i in 0..self.sockets.len() {
                assert!(!self.tcp_listening(SocketHandle(i), port).is_some_and(&mut takes));
            }
        }
        found
    }

    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    fn tcp_listening(&mut self, handle: SocketHandle, port: u16) -> Option<&mut crate::socket::tcp::Socket<'a>> {
        match &mut self.item_mut(handle)?.socket {
            Socket::Tcp(t) if t.state() == crate::socket::tcp::State::Listen && t.listen_endpoint().port == port => {
                Some(t)
            }
            _ => None,
        }
    }

    /// WSOS: the connection of an open TCP socket.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    fn tcp_key(&self, handle: SocketHandle) -> Option<TcpKey> {
        match &self.sockets.get(handle.0)?.inner.as_ref()?.socket {
            Socket::Tcp(t) if t.state() != crate::socket::tcp::State::Closed => {
                let (local, remote) = (t.local_endpoint()?, t.remote_endpoint()?);
                Some((remote.addr, remote.port, local.addr, local.port))
            }
            _ => None,
        }
    }

    /// WSOS: puts a TCP socket into the index or the list of listeners.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn tcp_register(&mut self, handle: SocketHandle) {
        if let Some(key) = self.tcp_key(handle) {
            if self.item_mut(handle).is_some_and(|item| item.meta.indexed != Some(key)) {
                self.tcp_reindex(key, handle);
            }
            return;
        }
        let Some(item) = self.item_mut(handle) else {
            return;
        };
        if let Socket::Tcp(t) = &item.socket
            && t.state() == crate::socket::tcp::State::Listen
        {
            let port = t.listen_endpoint().port;
            if item.meta.listed != Some(port) {
                self.tcp_unlist(handle);
                self.tcp_listeners.entry(port).or_default().push(handle);
                if let Some(item) = self.item_mut(handle) {
                    item.meta.listed = Some(port);
                }
            }
        }
    }

    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    fn tcp_unlist(&mut self, handle: SocketHandle) {
        let Some(port) = self.item_mut(handle).and_then(|item| item.meta.listed.take()) else {
            return;
        };
        if let Some(list) = self.tcp_listeners.get_mut(&port) {
            // From the end, as `tcp_listener` looks.
            if let Some(i) = list.iter().rposition(|&h| h == handle) {
                list.swap_remove(i);
            }
            if list.is_empty() {
                self.tcp_listeners.remove(&port);
            }
        }
    }

    /// WSOS: forget an index entry.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    fn tcp_unindex(&mut self, key: &TcpKey) {
        if let Some(handle) = self.tcp_index.remove(key)
            && let Some(item) = self.item_mut(handle)
            && item.meta.indexed == Some(*key)
        {
            item.meta.indexed = None;
        }
    }

    /// WSOS: remember the socket of a connection; its former entry goes.
    /// So there is at most one entry per socket.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    fn tcp_reindex(&mut self, key: TcpKey, handle: SocketHandle) {
        if let Some(old) = self.item_mut(handle).and_then(|item| item.meta.indexed) {
            self.tcp_unindex(&old);
        }
        self.tcp_unindex(&key);
        self.tcp_index.insert(key, handle);
        if let Some(item) = self.item_mut(handle) {
            item.meta.indexed = Some(key);
        }
    }

    /// WSOS: number of non-TCP sockets, for [`Self::non_tcp_item_mut`].
    #[cfg(feature = "alloc")]
    pub(crate) fn non_tcp_count(&self) -> usize {
        self.non_tcp.len()
    }

    /// WSOS: the `i`-th non-TCP socket.
    #[cfg(feature = "alloc")]
    pub(crate) fn non_tcp_item_mut(&mut self, i: usize) -> Option<&mut Item<'a>> {
        let handle = *self.non_tcp.get(i)?;
        self.sockets.get_mut(handle.0)?.inner.as_mut()
    }

    /// WSOS: the sockets that are not TCP: a datagram on a stray port must not
    /// cost a walk over every connection.
    #[cfg(feature = "alloc")]
    pub(crate) fn non_tcp_find<R>(
        &mut self,
        mut f: impl FnMut(&mut Item<'a>) -> Option<R>,
    ) -> Option<R> {
        (0..self.non_tcp_count()).find_map(|i| f(self.non_tcp_item_mut(i)?))
    }

    #[cfg(not(feature = "alloc"))]
    pub(crate) fn non_tcp_find<R>(
        &mut self,
        f: impl FnMut(&mut Item<'a>) -> Option<R>,
    ) -> Option<R> {
        self.items_mut().find_map(f)
    }

    /// WSOS: the socket at `handle`, if there is one.
    pub(crate) fn item_mut(&mut self, handle: SocketHandle) -> Option<&mut Item<'a>> {
        self.sockets.get_mut(handle.0)?.inner.as_mut()
    }

    /// WSOS: every slot of the set (some may be empty).
    #[allow(unused)]
    pub(crate) fn handles(&self) -> impl Iterator<Item = SocketHandle> + use<> {
        (0..self.sockets.len()).map(SocketHandle)
    }

    /// WSOS: dispatch this TCP socket on the next egress.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn mark_due(&mut self, handle: SocketHandle) {
        if let Some(item) = self.sockets.get_mut(handle.0).and_then(|s| s.inner.as_mut()) {
            if matches!(item.socket, Socket::Tcp(_)) {
                item.meta.egress_at = None;
                if !item.meta.due {
                    item.meta.due = true;
                    self.egress_due.push(handle);
                }
            }
        }
    }

    /// WSOS: this TCP socket has something to send and cannot: the neighbor has
    /// not answered, or another interface carries it. Every egress looks at it,
    /// as after [`Self::mark_due`], but on its account alone the next one is
    /// needed only at `at`: otherwise the caller would poll without a pause.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn park(&mut self, handle: SocketHandle, at: crate::time::Instant) {
        if let Some(item) = self.item_mut(handle)
            && matches!(item.socket, Socket::Tcp(_))
            && !item.meta.parked
        {
            item.meta.egress_at = None;
            item.meta.parked = true;
            self.egress_parked.push(handle);
            self.parked_until = Some(self.parked_until.map_or(at, |t| t.min(at)));
        }
    }

    /// WSOS: the device had no room for these: they go first on the next
    /// egress, before the ones that have just sent and want more. Otherwise
    /// the sockets at the head of the queue would take the room every time.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn mark_due_first(&mut self, handles: impl Iterator<Item = SocketHandle>) {
        let sent = core::mem::take(&mut self.egress_due);
        for handle in handles {
            if let Some(item) = self.item_mut(handle) {
                item.meta.due = false;
            }
            self.mark_due(handle);
        }
        // Whoever is in both lists has its place already; `due` keeps
        // `egress_order` from visiting it twice.
        self.egress_due.extend(sent);
    }

    /// WSOS: after a dispatch — next egress of this TCP socket at `at`
    /// (`None` — the next poll; the far future — only when touched).
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn schedule_egress(&mut self, handle: SocketHandle, at: Option<crate::time::Instant>) {
        match at {
            None => self.mark_due(handle),
            Some(t) => {
                let Some(item) = self.item_mut(handle) else {
                    return;
                };
                item.meta.egress_at = Some(t);
                if t == crate::time::Instant::from_micros_const(i64::MAX)
                    || item.meta.heap_at.is_some_and(|h| h <= t)
                {
                    // Idle, or an earlier entry is in the heap: when it comes
                    // due, `egress_order` puts the socket back at `t`.
                    return;
                }
                item.meta.heap_at = Some(t);
                self.egress_timed.push(core::cmp::Reverse((t, handle)));
                if self.egress_timed.len() > 4 * self.sockets.len() + 64 {
                    self.rebuild_egress_timed();
                }
            }
        }
    }

    /// WSOS: the heap anew from the sockets' timers — only stale entries are
    /// dropped. A safety net: `heap_at` keeps one live entry per socket.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    fn rebuild_egress_timed(&mut self) {
        let idle = crate::time::Instant::from_micros_const(i64::MAX);
        let mut heap = core::mem::take(&mut self.egress_timed).into_vec();
        heap.clear();
        for (i, slot) in self.sockets.iter_mut().enumerate() {
            let Some(item) = slot.inner.as_mut() else {
                continue;
            };
            item.meta.heap_at = None;
            if let (false, Some(t)) = (item.meta.due, item.meta.egress_at) {
                if t != idle {
                    item.meta.heap_at = Some(t);
                    heap.push(core::cmp::Reverse((t, SocketHandle(i))));
                }
            }
        }
        self.egress_timed = heap.into();
    }

    /// WSOS: sockets to visit on egress at `now`: non-TCP sockets, TCP
    /// sockets touched since the last egress and TCP sockets whose timer is
    /// due. They leave the queue; egress puts them back with
    /// [`Self::schedule_egress`].
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub(crate) fn egress_order(&mut self, now: crate::time::Instant) -> alloc::vec::Vec<SocketHandle> {
        let mut order = self.non_tcp.clone();
        // The parked ones first: they have waited longer. One that was touched
        // meanwhile is in both queues and comes from the other.
        self.parked_until = None;
        for handle in core::mem::take(&mut self.egress_parked) {
            if let Some(item) = self.item_mut(handle)
                && core::mem::take(&mut item.meta.parked)
                && !item.meta.due
            {
                order.push(handle);
            }
        }
        let due = core::mem::take(&mut self.egress_due);
        for handle in due {
            if let Some(item) = self.item_mut(handle) {
                if item.meta.due {
                    item.meta.due = false;
                    order.push(handle);
                    self.tcp_register(handle);
                }
            }
        }
        while let Some(&core::cmp::Reverse((t, handle))) = self.egress_timed.peek() {
            if t > now {
                break;
            }
            self.egress_timed.pop();
            let Some(item) = self.item_mut(handle) else {
                continue;
            };
            // Stale: an older entry, superseded by an earlier one.
            if item.meta.heap_at != Some(t) {
                continue;
            }
            item.meta.heap_at = None;
            // Touched since (it is in `due`): visited from there.
            if item.meta.due {
                continue;
            }
            match item.meta.egress_at {
                Some(at) if at <= now => order.push(handle),
                // Rescheduled later while this entry waited: back in the heap.
                Some(at) if at != crate::time::Instant::from_micros_const(i64::MAX) => {
                    item.meta.heap_at = Some(at);
                    self.egress_timed.push(core::cmp::Reverse((at, handle)));
                }
                _ => {}
            }
        }
        order
    }

    /// WSOS: when a TCP socket has something to send, at the latest: a stale
    /// entry of the queue gives an earlier time. `None`: only after an event.
    #[cfg(all(feature = "alloc", feature = "socket-tcp"))]
    pub fn next_egress(&self) -> Option<crate::time::Instant> {
        if !self.egress_due.is_empty() {
            return Some(crate::time::Instant::from_micros_const(0));
        }
        let timed = self.egress_timed.peek().map(|&core::cmp::Reverse((t, _))| t);
        timed.into_iter().chain(self.parked_until).min()
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }
}

// WSOS: egress visits only touched sockets and sockets with a due timer.
#[cfg(all(test, feature = "alloc", feature = "socket-tcp"))]
mod test {
    use super::*;
    use crate::socket::tcp;
    use crate::time::Instant;
    use alloc::vec;

    fn tcp_socket() -> tcp::Socket<'static> {
        tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 64]), tcp::SocketBuffer::new(vec![0; 64]))
    }

    /// WSOS: the sockets that found no room go before those that sent.
    #[test]
    fn a_full_device_serves_sockets_in_turn() {
        let mut set = SocketSet::new(vec![]);
        let [a, b, c] = [0; 3].map(|_| set.add(tcp_socket()));
        let now = Instant::from_millis(0);
        assert_eq!(set.egress_order(now), [a, b, c]);
        // `a` sent and wants more; for `b` there was no room.
        set.schedule_egress(a, None);
        set.schedule_egress(b, None);
        set.mark_due_first([b, c].into_iter());
        assert_eq!(set.egress_order(now), [b, c, a]);
        assert_eq!(set.egress_order(now), []);
    }

    #[test]
    fn egress_order_skips_idle_sockets() {
        let mut set = SocketSet::new(vec![]);
        let a = set.add(tcp_socket());
        let b = set.add(tcp_socket());
        let c = set.add(tcp_socket());
        let now = Instant::from_millis(0);
        // New sockets are due once.
        assert_eq!(set.next_egress(), Some(now));
        assert_eq!(set.egress_order(now), vec![a, b, c]);
        assert!(set.egress_order(now).is_empty());
        assert_eq!(set.next_egress(), None);
        // Idle (`Ingress`) and with a timer.
        let idle = Instant::from_micros_const(i64::MAX);
        set.schedule_egress(a, Some(idle));
        set.schedule_egress(b, Some(Instant::from_millis(10)));
        set.schedule_egress(c, Some(idle));
        assert_eq!(set.next_egress(), Some(Instant::from_millis(10)));
        assert!(set.egress_order(Instant::from_millis(5)).is_empty());
        assert_eq!(set.egress_order(Instant::from_millis(10)), vec![b]);
        // Touched by the application: due again, a stale timer is skipped.
        set.schedule_egress(b, Some(Instant::from_millis(20)));
        let _ = set.get_mut::<tcp::Socket>(b);
        let _ = set.get_mut::<tcp::Socket>(a);
        assert_eq!(set.egress_order(Instant::from_millis(30)), vec![b, a]);
        // Not dispatched again (`schedule_egress` puts sockets back).
        assert!(set.egress_order(Instant::from_millis(40)).is_empty());
        // A removed socket is not visited.
        set.schedule_egress(c, None);
        set.remove(c);
        assert!(set.egress_order(Instant::from_millis(50)).is_empty());
    }

    /// Listeners are found by port before and after the egress that lists
    /// them, once each, and not after they closed, moved or were removed.
    #[test]
    fn listeners_by_port() {
        let mut set = SocketSet::new(vec![]);
        let a = set.add(tcp_socket());
        let b = set.add(tcp_socket());
        for h in [a, b] {
            set.get_mut::<tcp::Socket>(h).listen(80).unwrap();
        }
        let now = Instant::from_millis(0);
        for _ in 0..3 {
            assert!(set.tcp_listener(80, |_| true).is_some());
            assert_eq!(set.tcp_listener(81, |_| true), None);
            let mut asked = 0;
            assert_eq!(set.tcp_listener(82, |_| { asked += 1; false }), None);
            assert_eq!(asked, 0);
            set.egress_order(now);
            assert_eq!(set.tcp_listeners[&80].len(), 2);
            // Touched and still listening: not listed twice.
            set.get_mut::<tcp::Socket>(a);
        }
        set.get_mut::<tcp::Socket>(a).abort();
        assert_eq!(set.tcp_listener(80, |_| true), Some(b));
        set.get_mut::<tcp::Socket>(a).listen(81).unwrap();
        set.egress_order(now);
        assert_eq!(set.tcp_listener(81, |_| true), Some(a));
        assert_eq!(set.tcp_listener(80, |_| true), Some(b));
        set.remove(b);
        assert_eq!(set.tcp_listener(80, |_| true), None);
        assert!(!set.tcp_listeners.contains_key(&80));
    }

    // WSOS audit 2026-12-16, H1: every segment reschedules its socket; the
    // heap held one entry per segment until the timer came due.
    #[test]
    fn egress_timed_one_entry_per_socket() {
        let mut set = SocketSet::new(vec![]);
        let a = set.add(tcp_socket());
        let b = set.add(tcp_socket());
        assert_eq!(set.egress_order(Instant::from_millis(0)), vec![a, b]);
        for i in 0..100_000 {
            // A retransmission or keep-alive timer moving forward.
            set.schedule_egress(a, Some(Instant::from_millis(10_000 + i)));
        }
        set.schedule_egress(b, Some(Instant::from_millis(500)));
        assert_eq!(set.egress_timed.len(), 2);
        // The first entry comes due before the timer moved: back in the heap.
        assert_eq!(set.egress_order(Instant::from_millis(10_000)), vec![b]);
        assert_eq!(set.egress_timed.len(), 1);
        assert!(set.egress_order(Instant::from_millis(109_998)).is_empty());
        assert_eq!(set.egress_order(Instant::from_millis(109_999)), vec![a]);
        assert!(set.egress_timed.is_empty());
        // An earlier timer replaces the later one at once.
        set.schedule_egress(a, Some(Instant::from_millis(200_000)));
        set.schedule_egress(a, Some(Instant::from_millis(150_000)));
        assert_eq!(set.egress_order(Instant::from_millis(150_000)), vec![a]);
        assert!(set.egress_order(Instant::from_millis(300_000)).is_empty());
    }

    // A socket that waits for its neighbor is looked at on every egress, but
    // does not ask for one before its time.
    #[test]
    fn parked_sockets_do_not_hurry_the_next_egress() {
        let mut set = SocketSet::new(vec![]);
        let (a, b) = (set.add(tcp_socket()), set.add(tcp_socket()));
        assert_eq!(set.egress_order(Instant::from_millis(0)), vec![a, b]);
        assert_eq!(set.next_egress(), None);
        set.park(b, Instant::from_millis(1000));
        set.park(a, Instant::from_millis(500));
        assert_eq!(set.next_egress(), Some(Instant::from_millis(500)));
        assert_eq!(set.egress_order(Instant::from_millis(1)), vec![b, a]);
        assert_eq!(set.next_egress(), None);
        // One that something new has happened to does ask, and is visited once.
        set.park(a, Instant::from_millis(500));
        set.park(b, Instant::from_millis(500));
        set.mark_due(b);
        assert_eq!(set.next_egress(), Some(Instant::from_millis(0)));
        assert_eq!(set.egress_order(Instant::from_millis(2)), vec![a, b]);
    }

    // Timers that keep moving earlier leave stale entries: the heap is
    // rebuilt from the sockets before it outgrows them.
    #[test]
    fn egress_timed_rebuilt_when_stale() {
        let mut set = SocketSet::new(vec![]);
        let a = set.add(tcp_socket());
        assert_eq!(set.egress_order(Instant::from_millis(0)), vec![a]);
        for i in 0..10_000 {
            set.schedule_egress(a, Some(Instant::from_millis(1_000_000 - i)));
        }
        assert!(set.egress_timed.len() <= 4 * 1 + 64 + 1);
        assert!(set.egress_order(Instant::from_millis(990_000)).is_empty());
        assert_eq!(set.egress_order(Instant::from_millis(990_001)), vec![a]);
        assert!(set.egress_order(Instant::from_millis(2_000_000)).is_empty());
    }
}
