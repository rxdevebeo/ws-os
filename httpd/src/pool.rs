//! Свободные каналы к программам: кому сколько оставить.

use alloc::vec::Vec;

struct Idle<T> {
    port: u16,
    item: T,
    since: u64,
}

/// Давние — впереди.
pub struct Pool<T>(Vec<Idle<T>>);

impl<T> Default for Pool<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Pool<T> {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    pub fn count(&self, port: u16) -> usize {
        self.0.iter().filter(|i| i.port == port).count()
    }

    /// Последний освободившийся канал к `port` и с какого времени он свободен.
    pub fn newest(&mut self, port: u16) -> Option<(T, u64)> {
        let at = self.0.iter().rposition(|i| i.port == port)?;
        let i = self.0.remove(at);
        Some((i.item, i.since))
    }

    pub fn oldest(&mut self, port: u16) -> Option<T> {
        let at = self.0.iter().position(|i| i.port == port)?;
        Some(self.0.remove(at).item)
    }

    /// Канал — в свободные, к `port` их не больше `limit`. Ответ — лишние: они и
    /// один просроченный, чей бы он ни был, закрываются.
    pub fn put(&mut self, port: u16, item: T, now: u64, limit: usize, max_idle: u64) -> Vec<T> {
        let mut closed = Vec::new();
        let stale = |i: &Idle<T>| now.saturating_sub(i.since) >= max_idle;
        if self.0.first().is_some_and(stale) {
            closed.push(self.0.remove(0).item);
        }
        self.0.push(Idle { port, item, since: now });
        while self.count(port) > limit {
            closed.extend(self.oldest(port));
        }
        closed
    }

    /// Забирает каналы, о которых `gone` отвечает «да».
    pub fn drain(&mut self, gone: impl Fn(u16, &T) -> bool) -> Vec<T> {
        let gone = self.0.extract_if(.., |i| gone(i.port, &i.item));
        gone.map(|i| i.item).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_channel_of_another_port_does_not_lift_the_limit() {
        let mut pool = Pool::new();
        pool.put(1, 'a', 0, 2, 100);
        assert!(pool.put(2, 'b', 90, 2, 100).is_empty());
        assert!(pool.put(2, 'c', 91, 2, 100).is_empty());
        assert_eq!(pool.put(2, 'd', 101, 2, 100), ['a', 'b']);
        assert_eq!(pool.count(2), 2);
        assert_eq!(pool.newest(2), Some(('d', 101)));
        assert_eq!(pool.oldest(2), Some('c'));
    }

    #[test]
    fn no_channel_is_kept_with_a_limit_of_zero() {
        let mut pool = Pool::new();
        assert_eq!(pool.put(1, 'a', 0, 0, 100), ['a']);
        // Предел убавили на ходу.
        for c in ['b', 'c', 'd'] {
            pool.put(1, c, 0, 3, 100);
        }
        assert_eq!(pool.put(1, 'e', 1, 1, 100), ['b', 'c', 'd']);
        assert_eq!(pool.put(1, 'f', 2, 0, 100), ['e', 'f']);
        assert_eq!(pool.count(1), 0);
    }

    #[test]
    fn drained_channels_are_given_back() {
        let mut pool = Pool::new();
        for (port, c) in [(1, 'a'), (2, 'b'), (1, 'c')] {
            pool.put(port, c, 0, 4, 100);
        }
        assert_eq!(pool.drain(|port, _| port == 1), ['a', 'c']);
        assert_eq!(pool.count(2), 1);
    }
}
