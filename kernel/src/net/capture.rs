//! Захват кадров для команды `capture` (`tcpdump` без оболочки): pcap в
//! stdout сеанса SSH. Разбор, фильтр и формат — `wsos_manifest::capture`.
//!
//! Видно то, что пришло от карты, до белых списков и блокировок (в том числе
//! кадры, которые ядро отбросит), и то, что ядро отдало карте. Кадров петли
//! нет: в ней запросы HTTPS идут к программам уже расшифрованными. Нет и
//! SSH адреса, с которого идёт захват: иначе каждый показанный кадр порождал
//! бы новые.
//!
//! Захват один на машину и ограничен числом кадров, временем и памятью:
//! [`BUFFER`] копится под блокировкой, пока второй такой же уходит клиенту.
//! Медленный клиент теряет кадры (счёт — в логе), сеть его не ждёт.

use crate::sync::IrqMutex;
use crate::time::uptime_us;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_manifest::capture::{Args, Filter, Packet, record_header};

const BUFFER: usize = 512 * 1024;

struct State {
    filter: Filter,
    snap: usize,
    peer: Option<IpAddr>,
    until_us: u64,
    /// Сколько кадров ещё записать.
    left: u32,
    stored: u32,
    dropped: u64,
    /// Записи pcap; больше [`BUFFER`] не растёт.
    data: Vec<u8>,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("capture", None);
/// Захват идёт: без него кадр не стоит ничего, кроме этой проверки.
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Кадр прошёл через карту.
pub fn frame(frame: &[u8]) {
    if !active() {
        return;
    }
    let packet = Packet::parse(frame);
    let mut state = STATE.lock();
    let Some(s) = state.as_mut() else { return };
    if s.left == 0
        || uptime_us() >= s.until_us
        || !s.filter.matches(&packet)
        || packet.is_session(crate::config::ssh_port(), s.peer)
    {
        return;
    }
    let part = &frame[..frame.len().min(s.snap)];
    let header = record_header(crate::clock::now_unix_us(), part.len(), frame.len());
    if s.data.len() + header.len() + part.len() > s.data.capacity() {
        s.dropped += 1;
        return;
    }
    s.data.extend_from_slice(&header);
    s.data.extend_from_slice(part);
    s.stored += 1;
    s.left -= 1;
}

/// Идущий захват: заканчивается, когда уничтожен.
pub struct Capture(());

impl Capture {
    /// Начинает захват; второй буфер — вызывающему для [`Capture::take`].
    pub fn start(args: Args, peer: Option<IpAddr>) -> Result<(Self, Vec<u8>), &'static str> {
        let buffer = || {
            let mut v = crate::memory::try_zeroed(BUFFER).ok_or("not enough kernel memory")?;
            v.clear();
            Ok(v)
        };
        let (data, spare) = (buffer()?, buffer()?);
        let state = State {
            filter: args.filter,
            snap: args.snap as usize,
            peer,
            until_us: uptime_us() + args.seconds * 1_000_000,
            left: args.frames,
            stored: 0,
            dropped: 0,
            data,
        };
        {
            let mut slot = STATE.lock();
            if slot.is_some() {
                return Err("another capture is running");
            }
            *slot = Some(state);
        }
        ACTIVE.store(true, Ordering::Relaxed);
        Ok((Self(()), spare))
    }

    /// Меняет накопленное на пустой `out`. `true` — новых кадров не будет.
    pub fn take(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let mut state = STATE.lock();
        let Some(s) = state.as_mut() else { return true };
        core::mem::swap(&mut s.data, out);
        s.left == 0 || uptime_us() >= s.until_us
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Relaxed);
        let state = STATE.lock().take();
        if let Some(s) = state {
            let text = alloc::format!("{} frames, {} dropped", s.stored, s.dropped);
            log!("net", "capture: stopped: {text}");
            crate::audit::record("capture-end", &text);
        }
    }
}
