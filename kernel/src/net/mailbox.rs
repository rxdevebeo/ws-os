//! Ящик соединения, которое ведёт процесс HTTP или терминатор TLS: короткие
//! запросы и ответы — без блокировки сети.
//!
//! Блокировку сети почти всё время держит опрос на CPU 0, и каждое чтение и
//! запись с другого ядра ждали его конца: под нагрузкой — треть времени
//! процесса. Поэтому пришедшее опрос сам раскладывает по ящикам ([`fill`]), а
//! записанное забирает в начале следующего ([`drain`]). Длинное идёт прямо в
//! сокет: там копия дороже ожидания.
//!
//! Порядок блокировок: сеть, затем ящик.

use super::{Net, tcp::with_socket};
use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Waker;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{Socket, State};

/// Запись и приём не длиннее этого идут через ящик.
const SMALL: usize = 4096;
/// Записанного в ящике — не больше. Столько помещается и в наименьший буфер
/// отправки.
const QUEUED: usize = 2 * SMALL;

pub struct Mailbox {
    handle: SocketHandle,
    mail: IrqMutex<Mail>,
    /// Есть что читать (или конец) и есть место для записи.
    reader: Waker,
    writer: Waker,
}

#[derive(Default)]
struct Mail {
    rx: Vec<u8>,
    /// В сокете читать нечего, и опрос сообщит о новом.
    armed: bool,
    /// В сокете ничего нет и не будет.
    end: bool,
    tx: Vec<u8>,
    /// Ящик в [`QUEUE`].
    queued: bool,
    /// Сколько точно войдёт в сокет: с последнего взгляда место только росло.
    room: usize,
    /// Записанное не вошло в сокет при прошлом опросе: не было памяти.
    starved: bool,
    /// Процесс отпустил соединение: сокет уже не его.
    closed: bool,
}

/// Ящики с записанным.
static QUEUE: IrqMutex<Vec<Arc<Mailbox>>> = IrqMutex::new("mailbox tx", Vec::new());
/// Ящики, чей сокет принял данные или сменил состояние.
static ARRIVED: IrqMutex<Vec<Arc<Mailbox>>> = IrqMutex::new("mailbox rx", Vec::new());
/// Опрос нужен: после прошлого ящики изменились.
static PENDING: AtomicBool = AtomicBool::new(false);

pub fn pending() -> bool {
    PENDING.load(Ordering::Acquire)
}

/// Записанное процессом ещё не в сокетах: изменилось после опроса или не
/// хватило памяти, и нужен новый опрос.
pub fn waiting() -> bool {
    pending() || !QUEUE.lock().is_empty()
}

/// Сокет получил данные или сменил состояние. Вызывается под блокировкой
/// сети — обычно самим опросом, и он же разберёт [`ARRIVED`].
impl Wake for Mailbox {
    fn wake(self: Arc<Self>) {
        ARRIVED.lock().push(self);
        PENDING.store(true, Ordering::Release);
        crate::smp::notify_bsp();
    }
}

/// Начало опроса: записанное процессом — в сокеты.
pub fn drain(net: &mut Net) {
    PENDING.store(false, Ordering::Release);
    let boxes = core::mem::take(&mut *QUEUE.lock());
    for b in boxes {
        let mut mail = b.mail.lock();
        mail.queued = false;
        if mail.closed {
            continue;
        }
        let s = net.sockets.get_mut::<Socket>(b.handle);
        mail.flush(s);
        // Не хватило памяти под буфер отправки: ещё раз в следующий опрос.
        let starved = !mail.tx.is_empty();
        let freed = core::mem::replace(&mut mail.starved, starved) && !starved;
        mail.queued = starved;
        drop(mail);
        if starved {
            QUEUE.lock().push(b);
        } else if freed {
            b.writer.wake_by_ref();
        }
    }
}

/// Конец опроса: принятое — в ящики, процессу — событие.
pub fn fill(net: &mut Net) {
    let boxes = core::mem::take(&mut *ARRIVED.lock());
    for b in boxes {
        let mut mail = b.mail.lock();
        if mail.closed {
            continue;
        }
        let s = net.sockets.get_mut::<Socket>(b.handle);
        let (had, new) = (mail.rx.len(), s.recv_queue());
        // Нет памяти — останется в сокете, и процесс прочтёт оттуда.
        if new > 0 && had + new <= SMALL && mail.rx.try_reserve(new).is_ok() {
            mail.rx.resize(had + new, 0);
            let n = s.recv_slice(&mut mail.rx[had..]).unwrap_or(0);
            mail.rx.truncate(had + n);
        }
        mail.look(s, &b);
        drop(mail);
        b.reader.wake_by_ref();
    }
}

impl Mail {
    fn take(&mut self, out: &mut [u8]) -> usize {
        let n = self.rx.len().min(out.len());
        out[..n].copy_from_slice(&self.rx[..n]);
        self.rx.drain(..n);
        n
    }

    /// Записанное — в сокет. Соединение уже не пишется — оно пропадает, как
    /// пропало бы и в буфере сокета.
    fn flush(&mut self, s: &mut Socket<'_>) {
        if !self.tx.is_empty() {
            match s.send_slice(&self.tx) {
                Ok(n) => drop(self.tx.drain(..n)),
                Err(_) => self.tx.clear(),
            }
        }
        self.measure(s);
    }

    fn measure(&mut self, s: &Socket<'_>) {
        self.room = if s.may_send() {
            s.send_certain()
        } else {
            0
        };
    }

    /// После [`Self::flush`]: есть ли место для записи — нет, пока записанному
    /// раньше не нашлось памяти. Нет места — о нём сообщит `writer`: сокет, а
    /// когда появится память — опрос ([`drain`]). Второе — ящик пора поставить
    /// в [`QUEUE`].
    fn room_or_wait(&mut self, s: &mut Socket<'_>, writer: &Waker) -> (bool, bool) {
        let stuck = !self.tx.is_empty();
        let room = !stuck && s.can_send();
        if !room {
            s.register_send_waker(writer);
        }
        self.starved |= stuck;
        (room, stuck && !core::mem::replace(&mut self.queued, true))
    }

    /// Запоминает состояние сокета; читать нечего — подписывается на новое.
    fn look(&mut self, s: &mut Socket<'_>, mailbox: &Arc<Mailbox>) {
        self.end = !s.may_recv();
        self.armed = !self.end && !s.can_recv();
        if self.armed {
            s.register_recv_waker(&mailbox.clone().into());
        }
        self.measure(s);
    }
}

/// Что дало чтение [`Mailbox::recv_with`].
pub enum Received {
    /// Столько байт; `true` — за ними конец потока.
    Data(usize, bool),
    End,
    Empty,
    /// Память читателя недоступна: всё осталось непрочитанным.
    Fault,
}

/// Почему не записано ([`Mailbox::send_with`]).
pub enum Refused {
    /// Места нет: о нём сообщит событие.
    Full,
    /// Соединение не пишется.
    Closed,
    /// Память писателя недоступна.
    Fault,
}

/// CPU 0 опросит сеть: у сокета новые данные или окно.
fn touch() {
    super::touch();
    crate::smp::notify_bsp();
}

impl Mailbox {
    pub fn new(handle: SocketHandle, reader: Waker, writer: Waker) -> Arc<Self> {
        Arc::new(Self {
            handle,
            mail: IrqMutex::new("mailbox", Mail::default()),
            reader,
            writer,
        })
    }

    /// Прочитанные байты, есть ли ещё и кончился ли поток. Ни того, ни
    /// другого — о новом сообщит событие.
    pub fn read(self: &Arc<Self>, out: &mut [u8]) -> (usize, bool, bool) {
        let mut n = {
            let mut mail = self.mail.lock();
            let n = mail.take(out);
            if !mail.rx.is_empty() {
                return (n, true, false);
            }
            if mail.armed || mail.end {
                return (n, false, mail.end);
            }
            n
        };
        let done = with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            n += mail.take(&mut out[n..]);
            if !mail.rx.is_empty() {
                return (n, true, false);
            }
            if s.can_recv() {
                n += s.recv_slice(&mut out[n..]).unwrap_or(0);
            }
            mail.look(s, self);
            (n, !mail.armed && !mail.end, mail.end)
        });
        touch();
        done
    }

    /// Сколько байт записано; `None` — соединение не пишется. Вошло не всё —
    /// о месте сообщит событие. `more` — следующая запись будет сейчас же:
    /// короткое ждёт в ящике, и она заберёт его в сокет с собой. Иначе опрос
    /// на CPU 0 успевал отправить заголовок ответа отдельным кадром.
    pub fn write(self: &Arc<Self>, data: &[u8], more: bool) -> Option<usize> {
        {
            let mut mail = self.mail.lock();
            let len = mail.tx.len() + data.len();
            if data.len() <= SMALL && len <= mail.room.min(QUEUED) {
                mail.tx.extend_from_slice(data);
                if more {
                    return Some(data.len());
                }
                let queued = core::mem::replace(&mut mail.queued, true);
                drop(mail);
                if !queued {
                    QUEUE.lock().push(self.clone());
                }
                PENDING.store(true, Ordering::Release);
                crate::smp::notify_bsp();
                return Some(data.len());
            }
        }
        let send = |s: &mut Socket<'_>| Some(s.send_slice(data).unwrap_or(0));
        self.write_now(data.len(), send).unwrap_or(None)
    }

    /// [`Self::write`] большого куска без промежуточной копии:
    /// `put(место, смещение)` кладёт байты сам. `Err` — он ответил `false`, и не
    /// записано ничего.
    pub fn write_with(
        self: &Arc<Self>,
        len: usize,
        put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Result<Option<usize>, Refused> {
        let send = |s: &mut Socket<'_>| s.send_with(len, put).unwrap_or(Some(0));
        self.write_now(len, send)
    }

    /// Пишет до `len` байт прямо в сокет; `send` ответил `None` — память
    /// программы недоступна.
    fn write_now(
        self: &Arc<Self>,
        len: usize,
        send: impl FnOnce(&mut Socket<'_>) -> Option<usize>,
    ) -> Result<Option<usize>, Refused> {
        let n = with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            mail.flush(s);
            if !s.may_send() {
                return Ok(None);
            }
            let mut n = Some(0);
            if mail.tx.is_empty() && s.can_send() {
                n = send(s);
            }
            if n.is_some_and(|n| n < len) {
                s.register_send_waker(&self.writer);
            }
            mail.measure(s);
            n.map(Some).ok_or(Refused::Fault)
        });
        touch();
        n
    }

    /// [`Self::read`] для сокета программы: `take(данные, смещение)` забирает
    /// байты сам. Прочитано меньше `max` — значит, читать больше нечего, и о
    /// новом сообщит событие.
    pub fn recv_with(
        self: &Arc<Self>,
        max: usize,
        mut take: impl FnMut(&[u8], usize) -> bool,
    ) -> Received {
        let done = |mail: &mut Mail, n: usize| match n {
            0 if mail.end => Received::End,
            0 => Received::Empty,
            n => Received::Data(n, mail.end && mail.rx.is_empty()),
        };
        {
            let mut mail = self.mail.lock();
            if mail.armed || mail.end || mail.rx.len() >= max {
                let n = mail.rx.len().min(max);
                if n > 0 && !take(&mail.rx[..n], 0) {
                    return Received::Fault;
                }
                mail.rx.drain(..n);
                return done(&mut mail, n);
            }
        }
        let r = with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            let had = mail.rx.len().min(max);
            if had > 0 && !take(&mail.rx[..had], 0) {
                return Received::Fault;
            }
            let mut n = had;
            if had < max && s.can_recv() {
                match s.recv_with(max - had, |part, at| take(part, had + at)) {
                    Ok(Some(more)) => n += more,
                    Ok(None) => return Received::Fault,
                    Err(_) => {}
                }
            }
            mail.rx.drain(..had);
            mail.look(s, self);
            done(&mut mail, n)
        });
        touch();
        r
    }

    /// Первые байты без чтения (`MSG_PEEK`); `None` — конец потока.
    pub fn peek(self: &Arc<Self>, out: &mut [u8]) -> Option<usize> {
        with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            let had = mail.rx.len().min(out.len());
            out[..had].copy_from_slice(&mail.rx[..had]);
            let n = had + s.peek_slice(&mut out[had..]).unwrap_or(0);
            mail.look(s, self);
            (n > 0 || !mail.end).then_some(n)
        })
    }

    /// [`Self::write`] для сокета программы: `put(место, смещение)` кладёт
    /// байты сам.
    pub fn send_with(
        self: &Arc<Self>,
        len: usize,
        mut put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Result<usize, Refused> {
        {
            let mut mail = self.mail.lock();
            let had = mail.tx.len();
            if (1..=SMALL).contains(&len)
                && had + len <= mail.room.min(QUEUED)
                && mail.tx.try_reserve(len).is_ok()
            {
                mail.tx.resize(had + len, 0);
                if !put(&mut mail.tx[had..], 0) {
                    mail.tx.truncate(had);
                    return Err(Refused::Fault);
                }
                let queued = core::mem::replace(&mut mail.queued, true);
                drop(mail);
                if !queued {
                    QUEUE.lock().push(self.clone());
                }
                PENDING.store(true, Ordering::Release);
                crate::smp::notify_bsp();
                return Ok(len);
            }
        }
        let r = self.with(|s, waiting| {
            if !s.may_send() {
                return Err(Refused::Closed);
            }
            if len == 0 {
                return Ok(0);
            }
            // Длину писатель мог уже урезать до места в буфере, поэтому
            // подписка нужна и тогда, когда вошло всё.
            s.register_send_waker(&self.writer);
            if waiting > 0 || !s.can_send() {
                return Err(Refused::Full);
            }
            match s.send_with(len, put) {
                Ok(Some(0)) => Err(Refused::Full),
                Ok(Some(n)) => Ok(n),
                Ok(None) => Err(Refused::Fault),
                Err(_) => Err(Refused::Closed),
            }
        });
        touch();
        r
    }

    /// Обращение к сокету мимо ящика: записанное — в сокет раньше. Второе у
    /// `f` — сколько байт туда не вошло (нет памяти под буфер отправки).
    pub fn with<R>(&self, f: impl FnOnce(&mut Socket<'static>, usize) -> R) -> R {
        with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            mail.flush(s);
            let r = f(s, mail.tx.len());
            mail.measure(s);
            r
        })
    }

    /// Байт, готовых к чтению.
    pub fn pending(&self) -> usize {
        with_socket(self.handle, |s| self.mail.lock().rx.len() + s.recv_queue())
    }

    /// Соединение живо, место для записи есть, а о новом сообщит событие:
    /// ответ — есть ли что читать. Иначе `None`: спросить у сокета
    /// ([`Self::inspect`]).
    pub fn glance(&self) -> Option<bool> {
        let mail = self.mail.lock();
        (mail.armed && !mail.end && mail.tx.len() < mail.room).then_some(!mail.rx.is_empty())
    }

    /// Подписка на всё новое и взгляд на сокет. `f` получает сокет, есть ли
    /// прочитанное опросом и есть ли место для записи.
    pub fn inspect<R>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut Socket<'static>, bool, bool) -> R,
    ) -> R {
        let (r, queue) = with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            mail.flush(s);
            mail.look(s, self);
            s.register_recv_waker(&self.clone().into());
            let (room, queue) = mail.room_or_wait(s, &self.writer);
            (f(s, !mail.rx.is_empty(), room), queue)
        });
        if queue {
            self.enqueue();
        }
        r
    }

    /// В [`QUEUE`] и опрос: `queued` ящика уже стоит.
    fn enqueue(self: &Arc<Self>) {
        QUEUE.lock().push(self.clone());
        PENDING.store(true, Ordering::Release);
        crate::smp::notify_bsp();
    }

    /// Конец записи: записанное, затем FIN. Записанному не нашлось памяти —
    /// сброс, как в [`Self::close`].
    pub fn shutdown_write(&self) {
        self.with(|s, waiting| if waiting > 0 { s.abort() } else { s.close() });
        touch();
    }

    /// Есть ли место для записи; нет — о нём сообщит событие.
    pub fn has_room(self: &Arc<Self>) -> bool {
        let (room, queue) = with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            mail.flush(s);
            let (room, queue) = mail.room_or_wait(s, &self.writer);
            (room || !s.may_send(), queue)
        });
        if queue {
            self.enqueue();
        }
        room
    }

    /// Записанному раньше не нашлось памяти в сокете: новое ушло бы перед ним.
    pub fn is_stuck(&self) -> bool {
        let empty = self.mail.lock().tx.is_empty();
        !empty && self.with(|_, waiting| waiting > 0)
    }

    /// Ушёл ли собеседник; нет — об изменении сообщит событие.
    pub fn gone(self: &Arc<Self>) -> bool {
        if self.mail.lock().armed {
            return false;
        }
        with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            mail.look(s, self);
            let lost = matches!(s.state(), State::Closed | State::TimeWait);
            lost || (super::tcp::gone(s) && mail.rx.is_empty())
        })
    }

    /// Процесс отпускает соединение: записанное — в сокет, а прочитанное
    /// опросом, но не процессом, — ответ. Записанному не нашлось памяти —
    /// сброс: обрезанный ответ нельзя выдать за целый.
    pub fn close(&self) -> Vec<u8> {
        let rest = with_socket(self.handle, |s| {
            let mut mail = self.mail.lock();
            mail.flush(s);
            mail.closed = true;
            if !mail.tx.is_empty() {
                s.abort();
            }
            core::mem::take(&mut mail.rx)
        });
        touch();
        rest
    }
}
