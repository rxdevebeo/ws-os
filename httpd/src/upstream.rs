//! Каналы к программам: обмен и свободные, ждущие следующего запроса.

use crate::io::Conn;
use crate::{clock, sys};
use core::cell::Cell;
use wsos_gateway::Upstream;
use wsos_gateway::ring3::Op;
use wsos_httpd::local::Local;
use wsos_httpd::pool::Pool;

/// Канал к экземпляру программы.
pub struct Channel {
    conn: Conn,
    /// Выпуск программы.
    generation: u32,
    /// Записано в канал: всего и до нынешнего запроса.
    written: Cell<u64>,
    before: Cell<u64>,
}

impl Channel {
    pub fn new(fd: u32, generation: u32) -> Self {
        Self {
            conn: Conn::new(fd),
            generation,
            written: Cell::new(0),
            before: Cell::new(0),
        }
    }

    pub fn fd(&self) -> u32 {
        self.conn.fd()
    }

    pub fn conn(&self) -> &Conn {
        &self.conn
    }

    /// Ядро поверит в этом канале ответу на следующий запрос.
    pub fn is_believed(&self) -> bool {
        sys::call(Op::Believed, 0, self.fd().into(), &mut []) == 1
    }

    /// Программа забрала из канала всё записанное.
    pub fn all_taken(&self) -> bool {
        let taken = sys::call(Op::Taken, 0, self.fd().into(), &mut []);
        taken.max(0) as u64 >= self.written.get()
    }
}

impl Upstream for Channel {
    async fn read(&self, buf: &mut [u8]) -> Result<usize, ()> {
        self.conn.read(buf).await
    }

    async fn write(&self, data: &[u8]) -> Result<usize, ()> {
        loop {
            if let Some(done) = self.conn.try_write(data, false) {
                if let Ok(n) = done {
                    self.written.set(self.written.get() + n as u64);
                }
                return done;
            }
            self.conn.room().await;
        }
    }

    fn untouched(&self) -> bool {
        let taken = sys::call(Op::Taken, 0, self.fd().into(), &mut []);
        taken.max(0) as u64 <= self.before.get()
    }

    fn generation(&self) -> u32 {
        self.generation
    }

    fn reset(&self) {
        sys::call(Op::Reset, 0, self.fd().into(), &mut []);
    }
}

static IDLE: Local<Pool<Channel>> = Local::new(Pool::new());

/// Последний освободившийся канал к экземпляру; негодные по пути закрываются.
pub fn take(port: u16, generation: u32, max_idle_us: u64) -> Option<Channel> {
    let now = clock::now_us();
    loop {
        let (channel, since) = IDLE.get().newest(port)?;
        if channel.generation == generation
            && now.saturating_sub(since) < max_idle_us
            && channel.conn.quiet()
        {
            channel.before.set(channel.written.get());
            return Some(channel);
        }
    }
}

/// Канал — в свободные; сверх `limit` закрывается самый давний.
pub fn put(port: u16, channel: Channel, limit: usize, max_idle_us: u64) {
    if !channel.conn.quiet() {
        return;
    }
    let closed = IDLE.get().put(port, channel, clock::now_us(), limit, max_idle_us);
    drop(closed);
}

/// Свободных каналов к экземпляру хватает: не меньше шестнадцатой доли
/// предела. Запрос с телом открывает новый канал всегда; вместе с этим
/// самый давний закрывается, и свободных остаётся сколько было. Иначе загрузки
/// копят каналы до предела, а лишний закрывает [`put`] после ответа: программа
/// просыпается отдельно ради него. На стенде (загрузки 64 КиБ, 4 соединения)
/// при 96 каналах 4,4 засыпания ядер на запрос, при 8 — 3,3.
pub fn many(port: u16, limit: usize) -> bool {
    IDLE.get().count(port) >= (limit / 16).max(1)
}

/// Самый давний свободный канал к экземпляру закрывается: программе не хватает
/// памяти на новые соединения или свободных много ([`many`]).
pub fn make_room(port: u16) {
    let oldest = IDLE.get().oldest(port);
    drop(oldest);
}

/// Закрывает каналы экземпляра `port` или (0) выпуска `generation`.
pub fn drain(port: u16, generation: u32) {
    let closed = IDLE.get().drain(|at, channel| match port {
        0 => channel.generation == generation,
        _ => at == port,
    });
    drop(closed);
}
