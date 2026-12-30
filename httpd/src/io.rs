//! Соединения: готовность дескрипторов, чтение с записью, ждущие её.
//!
//! Подписка — часть чтения и записи: ядро отвечает, осталось ли что читать и
//! было ли место, а об изменении сообщает событием ([`raise`]). Лишних
//! вызовов с ответом `EAGAIN` и обхода всех соединений нет.

use crate::sys;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::{Context, Poll, Waker};
use wsos_gateway::ring3::{END, MAX_IO, MORE, Op};
use wsos_httpd::local::Local;

const EAGAIN: i64 = -11;

#[derive(Default)]
struct Ready {
    readable: bool,
    writable: bool,
    /// Собеседник закончил, и всё прочитано.
    ended: bool,
    /// Ядро сообщит о новых данных и об уходе собеседника.
    armed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
    /// Ждёт ухода собеседника.
    leaver: Option<Waker>,
}

/// По номеру дескриптора.
static READY: Local<Vec<Ready>> = Local::new(Vec::new());

fn with<R>(fd: u32, f: impl FnOnce(&mut Ready) -> R) -> R {
    let mut all = READY.get();
    let at = fd as usize;
    if all.len() <= at {
        all.resize_with(at + 1, Ready::default);
    }
    f(&mut all[at])
}

fn keep(place: &mut Option<Waker>, cx: &Context<'_>) {
    if !place.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
        *place = Some(cx.waker().clone());
    }
}

/// Событие ядра: есть новые данные (или конец) и место для записи.
pub fn raise(fd: u32, read: bool, write: bool) {
    let woken = with(fd, |r| {
        let mut woken = [None, None, None];
        if read {
            r.readable = true;
            r.armed = false;
            woken[0] = r.reader.take();
            woken[1] = r.leaver.take();
        }
        if write {
            r.writable = true;
            woken[2] = r.writer.take();
        }
        woken
    });
    woken.into_iter().flatten().for_each(Waker::wake);
}

/// Открытый дескриптор; закрывается при сбросе.
pub struct Conn(u32);

impl Conn {
    /// `fd` — новый, от ядра.
    pub fn new(fd: u32) -> Self {
        with(fd, |r| {
            *r = Ready {
                readable: true,
                writable: true,
                ..Ready::default()
            }
        });
        Self(fd)
    }

    pub fn fd(&self) -> u32 {
        self.0
    }

    /// Чтение; `None` — данных пока нет, о них сообщит ядро.
    fn try_read(&self, buf: &mut [u8]) -> Option<Result<usize, ()>> {
        let (readable, ended) = with(self.0, |r| (r.readable, r.ended));
        if ended {
            return Some(Ok(0));
        }
        if !readable {
            return None;
        }
        let n = sys::read(self.0, buf);
        if n > 0 {
            wsos_httpd::task::moved(n as u32 as usize);
        }
        with(self.0, |r| {
            r.readable = n >= 0 && n & MORE != 0;
            r.ended = n >= 0 && n & END != 0;
            r.armed = !r.readable && !r.ended;
        });
        match n {
            EAGAIN => None,
            0.. => Some(Ok(n as u32 as usize)),
            _ => Some(Err(())),
        }
    }

    pub async fn read(&self, buf: &mut [u8]) -> Result<usize, ()> {
        poll_fn(|cx| {
            if let Some(done) = self.try_read(buf) {
                return Poll::Ready(done);
            }
            with(self.0, |r| keep(&mut r.reader, cx));
            Poll::Pending
        })
        .await
    }

    /// Пишет, сколько войдёт; `None` — места пока нет ([`Conn::room`]).
    /// `more` — следом уйдёт ещё ([`sys::write`]).
    pub fn try_write(&self, data: &[u8], more: bool) -> Option<Result<usize, ()>> {
        let n = self.send(|fd| sys::write(fd, data, more))?;
        let n = usize::try_from(n).map_err(|_| ());
        // Вошло не всё: места уже нет, и о новом сообщит ядро. Длиннее
        // `MAX_IO` оно не берёт и при свободном месте: события не будет.
        if n.is_ok_and(|n| n < data.len().min(MAX_IO)) {
            with(self.0, |r| r.writable = false);
        }
        Some(n)
    }

    /// Вызов `send` с номером соединения, если место есть; `None` — его нет.
    /// Короткая запись ещё не значит, что место кончилось.
    pub fn send(&self, send: impl FnOnce(u32) -> i64) -> Option<i64> {
        if !with(self.0, |r| r.writable) {
            return None;
        }
        let n = send(self.0);
        if n == EAGAIN {
            with(self.0, |r| r.writable = false);
            return None;
        }
        wsos_httpd::task::moved(n.max(0) as usize);
        Some(n)
    }

    /// Байты этого канала — сразу клиенту `to`, не больше `max`; `None` — у него
    /// нет места ([`Self::room`]). `Ok(None)` — в канале пусто ([`Self::filled`]),
    /// `Ok(Some(0))` — конец.
    pub fn relay(&self, to: &Self, max: u64) -> Option<Result<Option<usize>, ()>> {
        let (readable, ended) = with(self.0, |r| (r.readable, r.ended));
        if !readable {
            return Some(Ok(ended.then_some(0)));
        }
        if !with(to.0, |r| r.writable) {
            return None;
        }
        let max = max.min(MAX_IO as u64) << 32;
        let n = sys::call(Op::Relay, to.0, max | u64::from(self.0), &mut []);
        if n == EAGAIN {
            with(to.0, |r| r.writable = false);
            return None;
        }
        with(self.0, |r| {
            r.readable = n >= 0 && n & MORE != 0;
            r.ended = n >= 0 && n & END != 0;
            r.armed = !r.readable && !r.ended;
        });
        let ended = n & END != 0;
        Some(match n {
            0.. => match n as u32 as usize {
                0 => Ok(ended.then_some(0)),
                n => {
                    wsos_httpd::task::moved(n);
                    Ok(Some(n))
                }
            },
            _ => Err(()),
        })
    }

    /// Ждёт данных или конца канала.
    pub async fn filled(&self) {
        poll_fn(|cx| {
            with(self.0, |r| {
                if r.readable || r.ended {
                    return Poll::Ready(());
                }
                keep(&mut r.reader, cx);
                Poll::Pending
            })
        })
        .await
    }

    /// Ждёт места для записи.
    pub async fn room(&self) {
        poll_fn(|cx| {
            with(self.0, |r| {
                if r.writable {
                    return Poll::Ready(());
                }
                keep(&mut r.writer, cx);
                Poll::Pending
            })
        })
        .await
    }

    /// Собеседник ушёл: закрыл или оборвал соединение.
    pub async fn gone(&self) {
        poll_fn(|cx| {
            if self.gone_now() {
                return Poll::Ready(());
            }
            with(self.0, |r| keep(&mut r.leaver, cx));
            Poll::Pending
        })
        .await
    }

    /// Закрыл ли он только свою сторону или ушёл совсем, знает ядро. Пока
    /// после его прошлого ответа ничего не менялось, не спрашивает.
    pub fn gone_now(&self) -> bool {
        if with(self.0, |r| r.armed) {
            return false;
        }
        let gone = sys::call(Op::Gone, self.0, 0, &mut []) == 1;
        with(self.0, |r| r.armed = !gone);
        gone
    }

    /// Канал жив, и в нём нет ничего лишнего.
    pub fn quiet(&self) -> bool {
        self.try_read(&mut [0]).is_none()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = with(self.0, core::mem::take);
        sys::call(Op::Close, self.0, 0, &mut []);
    }
}
