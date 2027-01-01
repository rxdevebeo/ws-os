//! Соединения входной точки с экземплярами программы без TCP (этап 11а).
//!
//! Раньше входная точка ходила к программе по TCP через петлю smoltcp: каждый
//! запрос — несколько кадров в обе стороны (данные, подтверждения, FIN), и на
//! каждый кадр — круг опроса сети с обходом всех сокетов набора (сотни: пул
//! входной точки и по 32 слушающих сокета на экземпляр). Замер на CCX33:
//! обход сокетов — пятая часть CPU 0 при 17 тысячах запросов в секунду.
//!
//! Здесь соединение — два ограниченных буфера байтов в памяти ядра (от входной
//! точки к программе и обратно) с флагами конца записи, закрытия и сброса.
//! Программа видит обычный сокет TCP (`user::socket`, состояние `Pipe`):
//! `accept`, `read`/`recv`, `write`/`send`, `sendfile`, `shutdown`, epoll,
//! адреса 127.0.0.1. Сброс (клиент ушёл) — `ECONNRESET` и `EPOLLHUP|EPOLLERR`,
//! как RST. Слушающий сокет экземпляра заводит очередь по порту ([`listen`]);
//! [`connect`] кладёт в неё новое соединение, `accept` программы забирает.

use super::ring::Ring;
use crate::metrics;
use crate::sync::IrqMutex;
use crate::user::budget::{Charge, HeapBudget};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use picoserve::io::{ErrorType, Read};
use picoserve::mem::BorrowedBuffer;

/// Сторона входной точки.
pub const GATEWAY: usize = 0;
/// Сторона программы.
pub const PROGRAM: usize = 1;

/// Соединений в очереди одного порта, не принятых программой, не больше: все
/// запросы, которые контур пускает к ней сразу, ещё половина — загрузки, и
/// запас на пробы здоровья. Меньше — и программа, занятая одним вызовом или
/// принимающая по соединению на рабочего, отвечала бы 503 вместо ожидания.
fn backlog() -> usize {
    use crate::{config, tuning};
    let limit = (tuning::get(tuning::P::LimitMax) as usize).min(config::gateway_conns());
    2 * limit.max(config::GATEWAY_SLOTS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    /// Данных или места пока нет.
    WouldBlock,
    /// Другая сторона закрыла соединение (запись — `EPIPE`).
    Closed,
    /// Соединение сброшено (`ECONNRESET`).
    Reset,
    /// Память программы недоступна, в канале ничего не изменилось
    /// ([`End::read_with`], [`End::write_with`]).
    Fault,
    /// Нет памяти под первые байты: канал пуст, и разбудить пишущего некому.
    NoMemory,
}

impl core::fmt::Display for PipeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("local connection closed")
    }
}

impl core::error::Error for PipeError {}

impl picoserve::io::Error for PipeError {
    fn kind(&self) -> picoserve::io::ErrorKind {
        picoserve::io::ErrorKind::ConnectionReset
    }
}

// A pipe usually has a single waiter on each side. Keep it inline and
// allocate only when several tasks wait on the same endpoint.
#[derive(Default)]
struct Waiters {
    first: Option<Waker>,
    others: Vec<Waker>,
}

impl Waiters {
    fn register(&mut self, waker: &Waker) {
        match &self.first {
            None => self.first = Some(waker.clone()),
            Some(first)
                if !first.will_wake(waker) && !self.others.iter().any(|w| w.will_wake(waker)) =>
            {
                self.others.push(waker.clone());
            }
            _ => {}
        }
    }

    fn wake(self) {
        if let Some(w) = self.first {
            w.wake();
        }
        for w in self.others {
            w.wake();
        }
    }
}

/// `WSOS_PIPE_LATE=0` при сборке — будить пишущего после первого же чтения
/// из полного канала, как раньше (A/B на стенде).
const WAKE_LATE: bool = match option_env!("WSOS_PIPE_LATE") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};

/// Запись не длиннее входит в канал `pipe2` целиком: столько места в нём и
/// значит «можно писать», как в Linux.
const PIPE_BUF: usize = 4096;

struct Inner {
    /// `data[s]` — байты, записанные стороной `s` и ещё не прочитанные другой.
    data: [Ring; 2],
    /// Ёмкость направления `s`.
    cap: [usize; 2],
    /// С неё направление начинает и до неё сужается.
    start: [usize; 2],
    /// Обычная ёмкость: до неё канал растёт за счёт программы.
    full: [usize; 2],
    /// До скольких байт она вырастет, когда запись не поместится; 0 — не
    /// растёт.
    grow: [usize; 2],
    /// На сколько байт выросла (посчитано в [`GROWN`]).
    grown: usize,
    /// Сторона `s` закрыла запись (FIN).
    shut: [bool; 2],
    /// Сторона `s` закрыла соединение целиком.
    gone: [bool; 2],
    reset: bool,
    /// Сколько байт стороны `s` другая сторона уже прочитала (за всё время).
    taken: [u64; 2],
    /// Стороне `s` не хватило места (канал полон или нет памяти): разбудить
    /// её, когда другая прочитает. Прочие чтения её не будят — ждёт она не
    /// места, а данных, и опрос был бы впустую (на коротком запросе — третий
    /// из трёх).
    starved: [bool; 2],
    /// Пара `socketpair`, а не соединение TCP.
    unix: bool,
    /// Канал `pipe2` ([`Self::roomy`]).
    fifo: bool,
    /// Другая сторона закрыта, не прочитав написанного стороной `s`: ей об
    /// этом — один ECONNRESET (только `unix`).
    torn: [bool; 2],
    /// Ждущие изменений стороны `s`.
    wakers: [Waiters; 2],
    /// Куча программы, принявшей соединение, и добавки к ней по направлениям
    /// ([`End::settle`]).
    charge: Option<Charge>,
    /// Кто платит за рост, пока соединение не принято: программа, которая
    /// слушает порт. Иначе тело загрузки шло бы к ней первым куском в 8 КиБ, и
    /// она просыпалась бы лишний раз.
    payer: Option<Arc<HeapBudget>>,
    more: [Option<Charge>; 2],
    /// Возвращённая куча: сбросить вне блокировки канала (сброс будит ждущих).
    freed: Option<Charge>,
    /// Туннель: растёт в доле туннелей, а не запросов.
    settled: bool,
}

/// С этой ёмкости начинает канал к программе и от неё, до неё же сужается
/// туннель. Короткому запросу и ответу хватает, а ждущий ответа клиент
/// большего не держит: иначе медленная программа принимала бы вчетверо меньше
/// запросов, чем к ней пускает контур.
const START_CAP: [usize; 2] = [8 * 1024, 16 * 1024];
/// Куча программы на принятое соединение и на молчащий туннель.
pub const START_HEAP: u64 = (START_CAP[0] + START_CAP[1]) as u64;

/// Байт, на которые выросли каналы, до их закрытия. Все вместе — не больше
/// 1/16 кучи: программа с большими ответами и медленные читатели её не займут,
/// остальные работают с исходной ёмкостью.
static GROWN: AtomicUsize = AtomicUsize::new(0);

impl Inner {
    /// Пора ли сказать стороне `side`, что ей снова есть куда писать. В
    /// соединении — когда свободна хотя бы треть, как у TCP в Linux: не будить
    /// её на каждый кусок. В канале `pipe2` — когда войдёт [`PIPE_BUF`]:
    /// прочитавший страницу может ждать следующей записи, и больше места само
    /// не появится.
    fn roomy(&self, side: usize) -> bool {
        let (len, cap) = (self.data[side].len(), self.cap[side]);
        if self.fifo {
            cap.saturating_sub(len) >= PIPE_BUF.min(cap)
        } else {
            !WAKE_LATE || len <= cap / 3 * 2
        }
    }

    /// Растит направление `side`, если память есть.
    fn make_room(&mut self, side: usize) {
        let want = core::mem::take(&mut self.grow[side]);
        if self.cap[side] < want.min(self.full[side]) {
            let to = want.min(self.full[side]);
            let more = to - self.cap[side];
            let budget = self.charge.as_ref().map(|c| c.budget().clone());
            let budget = budget.or_else(|| self.payer.clone());
            let paid = budget.and_then(|b| b.charge_growth(more as u64, self.settled));
            // Нет кучи — канал остаётся узким, следующая запись попробует снова.
            // Память под добавку берёт сама запись, удвоением: загрузке редко
            // нужна вся, а новый канал открывает каждая.
            if paid.is_some() {
                self.cap[side] = to;
                match (&mut self.more[side], paid) {
                    (Some(had), Some(mut paid)) => {
                        had.absorb(&mut paid);
                        self.freed.get_or_insert(paid);
                    }
                    (more, paid) => *more = paid,
                }
            } else {
                self.grow[side] = want;
                return;
            }
        }
        let Some(more) = want.checked_sub(self.cap[side]).filter(|&n| n > 0) else {
            return;
        };
        let out = GROWN.fetch_add(more, Ordering::Relaxed);
        if !crate::memory::heap_share_allows(out, more, 16) {
            GROWN.fetch_sub(more, Ordering::Relaxed);
            // Другие каналы закроются — попробовать снова при следующей записи.
            self.grow[side] = want;
            return;
        }
        if self.data[side].reserve(want).is_err() {
            GROWN.fetch_sub(more, Ordering::Relaxed);
            return;
        }
        self.cap[side] = want;
        self.grown += more;
        metrics::PIPE_GROWN.inc();
    }

    /// Из направления `side` прочитали всё: если куча программы кончается
    /// (у туннеля — доля туннелей), добавка возвращается. Пойдут данные — канал вырастет снова.
    fn narrow(&mut self, side: usize) {
        let more = self.more[side].as_ref();
        if self.freed.is_some() || !more.is_some_and(|c| c.budget().crowded(self.settled)) {
            return;
        }
        self.freed = self.more[side].take();
        let shared = self.cap[side].saturating_sub(self.full[side]).min(self.grown);
        self.grown -= shared;
        GROWN.fetch_sub(shared, Ordering::Relaxed);
        self.grow[side] = self.grow[side].max(self.cap[side]);
        self.cap[side] = self.start[side];
        self.data[side].shrink_to(self.start[side]);
    }
}

impl Inner {
    /// Программа закрыла свой конец. Присланное ей больше никто не прочтёт, а её
    /// ответ ещё читает входная точка: за ним запись о куче остаётся, пока жив
    /// канал, — иначе медленные клиенты держали бы буферы сверх предела.
    /// Возвращает лишнее, сбросить вне блокировки.
    fn left_by_program(&mut self) -> Option<Charge> {
        self.data[GATEWAY] = Ring::new();
        let mut all = self.charge.take();
        for mut more in self.more.iter_mut().filter_map(Option::take) {
            match &mut all {
                Some(all) => all.absorb(&mut more),
                None => all = Some(more),
            }
        }
        // Выросшее сверх обычного числится в [`GROWN`].
        let kept = self.data[PROGRAM].capacity().min(self.full[PROGRAM]);
        if kept == 0 {
            return all;
        }
        let rest = all.as_mut().and_then(|c| c.split_above(kept as u64));
        self.charge = all;
        rest
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        GROWN.fetch_sub(self.grown, Ordering::Relaxed);
    }
}

pub struct Pipe {
    inner: IrqMutex<Inner>,
    /// Запись о буферах пары в куче программы: живёт, пока живы они, а не
    /// пока открыт один из концов.
    _heap: Option<Charge>,
}

impl Pipe {
    fn new(to_program: usize, to_gateway: usize, heap: Option<Charge>) -> Arc<Self> {
        Arc::new(Self {
            _heap: heap,
            inner: IrqMutex::new(
                "local connection",
                Inner {
                    data: [Ring::new(), Ring::new()],
                    cap: [to_program, to_gateway],
                    start: [to_program, to_gateway],
                    full: [to_program, to_gateway],
                    grow: [0; 2],
                    grown: 0,
                    shut: [false; 2],
                    gone: [false; 2],
                    reset: false,
                    taken: [0; 2],
                    starved: [false; 2],
                    unix: false,
                    fifo: false,
                    torn: [false; 2],
                    wakers: Default::default(),
                    charge: None,
                    payer: None,
                    more: [None, None],
                    freed: None,
                    settled: false,
                },
            ),
        })
    }

    /// Будит ждущих стороны `side` (вне блокировки).
    fn wake(&self, side: usize) {
        let list = core::mem::take(&mut self.inner.lock().wakers[side]);
        list.wake();
    }

    fn wake_both(&self) {
        self.wake(0);
        self.wake(1);
    }
}

/// Одна сторона соединения. Закрывается при сбросе значения.
pub struct End {
    pipe: Arc<Pipe>,
    side: usize,
    /// Порт входной точки (для `getpeername` программы).
    pub peer_port: u16,
    /// Порт экземпляра.
    pub port: u16,
    /// Поколение выпуска экземпляра (этап 15).
    pub generation: u32,
}

impl End {
    fn peer(&self) -> usize {
        1 - self.side
    }

    // Register on WouldBlock or detach the peer's waiters under the same
    // lock as the transfer. Never call wake while holding the pipe lock.
    // `op` returns the moved bytes and whether the peer has to know.
    fn transfer(
        &self,
        waker: Option<&Waker>,
        peek: bool,
        op: impl FnOnce(&mut Inner) -> Result<(usize, bool), PipeError>,
    ) -> Result<usize, PipeError> {
        let mut s = self.pipe.inner.lock();
        let r = op(&mut s);
        let notify = matches!(r, Ok((_, true)));
        let r = r.map(|(n, _)| n);
        let freed = s.freed.take();
        if notify && !peek {
            let waiters = core::mem::take(&mut s.wakers[self.peer()]);
            drop(s);
            waiters.wake();
        } else {
            if r == Err(PipeError::WouldBlock)
                && let Some(waker) = waker
            {
                s.wakers[self.side].register(waker);
            }
            drop(s);
        }
        drop(freed);
        r
    }

    /// Чтение: 0 байт — конец потока (`out` не пуст). Ещё ответ — прочитано
    /// ли всё до закрытой записи другой стороны.
    pub fn read(&self, out: &mut [u8], peek: bool) -> Result<(usize, bool), PipeError> {
        let from = self.peer();
        let mut last = false;
        let n = self.transfer(None, peek, |s| {
            let r = Self::read_slice(s, from, out, peek)?;
            last = s.data[from].is_empty() && (s.shut[from] || s.gone[from]);
            Ok(r)
        })?;
        Ok((n, last))
    }

    /// Чтение процессом HTTP: вычитал всё — `waker` уже подписан на новое.
    /// Ответ — байты, есть ли ещё и кончился ли поток.
    pub fn read_armed(
        &self,
        out: &mut [u8],
        waker: &Waker,
    ) -> Result<(usize, bool, bool), PipeError> {
        let max = out.len();
        let take = |part: &[u8], at: usize| {
            out[at..at + part.len()].copy_from_slice(part);
            true
        };
        self.read_armed_with(max, waker, take)
    }

    /// [`Self::read_armed`] без промежуточной копии: `take` — как у
    /// [`Self::read_with`].
    pub fn read_armed_with(
        &self,
        max: usize,
        waker: &Waker,
        take: impl FnMut(&[u8], usize) -> bool,
    ) -> Result<(usize, bool, bool), PipeError> {
        let from = self.peer();
        let (mut more, mut end) = (false, false);
        let n = self.transfer(Some(waker), false, |s| {
            let r = Self::read_locked(s, from, max, take, false)?;
            more = !s.data[from].is_empty();
            end = !more && (s.shut[from] || s.gone[from]);
            if !more && !end {
                s.wakers[self.side].register(waker);
            }
            Ok(r)
        })?;
        Ok((n, more, end))
    }

    /// Байты к чтению — для копии мимо буфера ([`Source::copy`]).
    pub fn source(&self) -> Source {
        Source(self.pipe.clone(), self.peer())
    }

    /// Прочитано `n` байт, скопированных через [`Source`]: `seen` видит их,
    /// остальное — как у [`Self::read_armed`]. `n` — не больше, чем в канале.
    pub fn take_armed(
        &self,
        n: usize,
        waker: &Waker,
        mut seen: impl FnMut(&[u8]),
    ) -> Result<(bool, bool), PipeError> {
        let from = self.peer();
        let (mut more, mut end) = (false, false);
        self.transfer(Some(waker), false, |s| {
            let take = |part: &[u8], _: usize| {
                seen(part);
                true
            };
            let r = Self::read_locked(s, from, n, take, false)?;
            more = !s.data[from].is_empty();
            end = !more && (s.shut[from] || s.gone[from]);
            if !more && !end {
                s.wakers[self.side].register(waker);
            }
            Ok(r)
        })?;
        Ok((more, end))
    }

    /// Запись процессом HTTP: вошло не всё — `waker` подписан на место.
    pub fn write_armed(&self, data: &[u8], waker: &Waker) -> Result<usize, PipeError> {
        self.transfer(Some(waker), false, |s| {
            let r = Self::write_slice(s, self.side, data)?;
            if r.0 < data.len() {
                s.wakers[self.side].register(waker);
            }
            Ok(r)
        })
    }

    /// [`Self::write_armed`] без промежуточной копии: `put` — как у
    /// [`Self::write_with`].
    pub fn write_armed_with(
        &self,
        len: usize,
        waker: &Waker,
        put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Result<usize, PipeError> {
        self.transfer(Some(waker), false, |s| {
            let r = Self::write_locked(s, self.side, len, Self::fill(put))?;
            if r.0 < len {
                s.wakers[self.side].register(waker);
            }
            Ok(r)
        })
    }

    /// Заполняет `n` байт свободного места через `put(место, смещение)`.
    fn fill(mut put: impl FnMut(&mut [u8], usize) -> bool) -> impl FnOnce(&mut Ring, usize) -> bool {
        move |q, n| {
            let (a, b) = q.space();
            let k = n.min(a.len());
            if !put(&mut a[..k], 0) || (k < n && !put(&mut b[..n - k], k)) {
                return false;
            }
            q.commit(n);
            true
        }
    }

    /// Чтение до `max` байт без промежуточной копии: `take(данные, смещение)`
    /// забирает их под блокировкой канала (брать в нём другие нельзя).
    /// `take` ответил `false` — всё осталось в канале ([`PipeError::Fault`]).
    /// Ответ — как у [`End::read`].
    pub fn read_with(
        &self,
        max: usize,
        take: impl FnMut(&[u8], usize) -> bool,
    ) -> Result<(usize, bool), PipeError> {
        let from = self.peer();
        let mut last = false;
        let n = self.transfer(None, false, |s| {
            let r = Self::read_locked(s, from, max, take, false)?;
            last = s.data[from].is_empty() && (s.shut[from] || s.gone[from]);
            Ok(r)
        })?;
        Ok((n, last))
    }

    fn read_slice(
        s: &mut Inner,
        from: usize,
        out: &mut [u8],
        peek: bool,
    ) -> Result<(usize, bool), PipeError> {
        let max = out.len();
        let take = |part: &[u8], at: usize| {
            out[at..at + part.len()].copy_from_slice(part);
            true
        };
        Self::read_locked(s, from, max, take, peek)
    }

    fn read_locked(
        s: &mut Inner,
        from: usize,
        max: usize,
        mut take: impl FnMut(&[u8], usize) -> bool,
        peek: bool,
    ) -> Result<(usize, bool), PipeError> {
        if s.reset {
            return Err(PipeError::Reset);
        }
        if max == 0 {
            return Ok((0, false));
        }
        let full = s.data[from].len() >= s.cap[from];
        let q = &mut s.data[from];
        if q.is_empty() {
            if core::mem::take(&mut s.torn[1 - from]) {
                return Err(PipeError::Reset);
            }
            return if s.shut[from] || s.gone[from] {
                Ok((0, false))
            } else {
                Err(PipeError::WouldBlock)
            };
        }
        let n = max.min(q.len());
        let (a, b) = q.as_slices();
        let k = n.min(a.len());
        if !take(&a[..k], 0) || (k < n && !take(&b[..n - k], k)) {
            return Err(PipeError::Fault);
        }
        if peek {
            return Ok((n, false));
        }
        q.consume(n);
        if q.is_empty() {
            s.narrow(from);
        }
        s.taken[from] += n as u64;
        // До нужного места ([`Inner::roomy`]) долг остаётся в `starved`.
        s.starved[from] |= full;
        let starved = s.roomy(from) && core::mem::take(&mut s.starved[from]);
        // Пара `socketpair` сообщает о месте после каждого чтения, как Linux.
        Ok((n, starved || s.unix))
    }

    /// Запись: сколько поместилось.
    pub fn write(&self, data: &[u8]) -> Result<usize, PipeError> {
        self.transfer(None, false, |s| Self::write_slice(s, self.side, data))
    }

    /// Запись всего `data` или ничего: датаграмма по частям не передаётся.
    pub fn write_whole(&self, data: &[u8]) -> Result<usize, PipeError> {
        self.transfer(None, false, |s| {
            let side = self.side;
            let queued = s.data[side].len();
            let open = !(s.reset || s.gone[1 - side] || s.shut[side] || s.gone[side]);
            if open && s.cap[side] - queued < data.len() {
                s.starved[side] = true;
                return Err(PipeError::WouldBlock);
            }
            if open && s.data[side].reserve(queued + data.len()).is_err() {
                return Err(PipeError::NoMemory);
            }
            Self::write_slice(s, side, data)
        })
    }

    /// Запись до `len` байт без промежуточной копии: `put(место, смещение)`
    /// заполняет их под блокировкой канала (брать в нём другие нельзя), место
    /// — в одной или двух частях. `put` ответил `false` — в канал не попало
    /// ничего ([`PipeError::Fault`]).
    pub fn write_with(
        &self,
        len: usize,
        put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Result<usize, PipeError> {
        self.transfer(None, false, |s| Self::write_locked(s, self.side, len, Self::fill(put)))
    }

    fn write_slice(s: &mut Inner, side: usize, data: &[u8]) -> Result<(usize, bool), PipeError> {
        Self::write_locked(s, side, data.len(), |q, n| {
            q.extend(&data[..n]);
            true
        })
    }

    fn write_locked(
        s: &mut Inner,
        side: usize,
        len: usize,
        put: impl FnOnce(&mut Ring, usize) -> bool,
    ) -> Result<(usize, bool), PipeError> {
        if s.reset {
            return Err(PipeError::Reset);
        }
        if s.gone[1 - side] || s.shut[side] || s.gone[side] {
            return Err(PipeError::Closed);
        }
        if len == 0 {
            return Ok((0, false));
        }
        if len > s.cap[side] - s.data[side].len() {
            s.make_room(side);
        }
        let room = s.cap[side] - s.data[side].len();
        if room == 0 {
            return Err(PipeError::WouldBlock);
        }
        let mut n = room.min(len);
        // Удвоением, но не дальше ёмкости: на неё рассчитан учёт кучи.
        let (queued, held) = (s.data[side].len(), s.data[side].capacity());
        let want = (2 * held).clamp(queued + n, s.cap[side]);
        if held < queued + n && s.data[side].reserve(want).is_err() {
            // Памяти мало: сколько войдёт в то, что есть.
            n = held - queued;
            if n == 0 && queued == 0 {
                return Err(PipeError::NoMemory);
            }
            if n == 0 {
                s.starved[side] = true;
                return Err(PipeError::WouldBlock);
            }
        }
        if !put(&mut s.data[side], n) {
            return Err(PipeError::Fault);
        }
        Ok((n, true))
    }

    /// Свободно под запись в `len` байт (0 — закрыто или полно); если её
    /// больше, канал сначала растёт. Запись, обрезанная по свободному месту,
    /// всегда помещается, и канал не узнал бы, что данные в него не влезли.
    pub fn room_for(&self, len: usize) -> usize {
        let mut s = self.pipe.inner.lock();
        if s.reset || s.gone[self.peer()] || s.shut[self.side] {
            return 0;
        }
        let free = s.cap[self.side] - s.data[self.side].len();
        if len <= free {
            return free;
        }
        s.make_room(self.side);
        let free = s.cap[self.side] - s.data[self.side].len();
        let freed = s.freed.take();
        drop(s);
        drop(freed);
        free
    }

    /// Сколько байт эта сторона может прочитать.
    fn queued(&self) -> usize {
        self.pipe.inner.lock().data[self.peer()].len()
    }

    /// Сколько байт, записанных этой стороной, другая уже прочитала: по
    /// нему входная точка видит, взяла ли программа хоть что-то из запроса.
    pub fn taken_by_peer(&self) -> u64 {
        self.pipe.inner.lock().taken[self.side]
    }

    /// Байт, готовых к чтению.
    pub fn pending(&self) -> usize {
        self.pipe.inner.lock().data[self.peer()].len()
    }

    /// Конец записи (FIN).
    pub fn shutdown_write(&self) {
        self.pipe.inner.lock().shut[self.side] = true;
        self.pipe.wake(self.peer());
    }

    /// Соединение — пара `socketpair`: закрытие с непрочитанным видно другой
    /// стороне.
    pub fn mark_unix(&self) {
        self.pipe.inner.lock().unix = true;
    }

    /// Это канал `pipe2`.
    pub fn mark_fifo(&self) {
        self.pipe.inner.lock().fifo = true;
    }

    /// Одинаков у обеих сторон канала, у живых каналов — разный.
    pub fn pipe_id(&self) -> usize {
        Arc::as_ptr(&self.pipe) as usize
    }

    /// `shutdown(SHUT_RD)` у пары `socketpair`: другая сторона больше не
    /// пишет (EPIPE), а уже записанное читается.
    pub fn shutdown_read(&self) {
        self.pipe.inner.lock().shut[self.peer()] = true;
        self.pipe.wake_both();
    }

    /// Сброс (RST): другая сторона получит `ECONNRESET`.
    pub fn reset(&self) {
        self.pipe.inner.lock().reset = true;
        self.pipe.wake_both();
    }

    /// Готовность для epoll: (можно читать, можно писать, другая сторона
    /// закончила запись, соединение закрыто или сброшено, сброшено).
    pub fn state(&self) -> Readiness {
        let s = self.pipe.inner.lock();
        let peer = self.peer();
        // Пишущего, которому не хватило места, разбудят, когда его станет
        // довольно ([`Inner::roomy`]): до тех пор и готовности нет. В пустом
        // канале (не хватило памяти) будить некому — писать можно сразу.
        let owed = s.starved[self.side]
            && !s.unix
            && !s.data[self.side].is_empty()
            && !s.roomy(self.side);
        Readiness {
            readable: !s.data[peer].is_empty(),
            writable: !s.reset
                && !s.gone[peer]
                && !s.shut[self.side]
                && !owed
                && s.data[self.side].len() < s.cap[self.side],
            peer_done: s.shut[peer] || s.gone[peer],
            hangup: s.reset || s.gone[peer],
            shut: s.shut[self.side],
            reset: s.reset,
            torn: s.torn[self.side],
        }
    }

    /// То, что пишут эта сторона и другая, вырастет до `own` и `incoming` байт,
    /// если не поместится.
    pub fn grow(&self, own: usize, incoming: usize) {
        let mut s = self.pipe.inner.lock();
        for (side, bytes) in [(self.side, own), (self.peer(), incoming)] {
            s.grow[side] = s.grow[side].max(bytes);
        }
    }

    /// Куча программы, принявшей соединение: числится за ним до закрытия.
    pub fn keep(&self, charge: Charge) {
        self.pipe.inner.lock().charge = Some(charge);
    }

    /// Соединение стало туннелем (WebSocket, поток событий): канал сужается до
    /// [`START_CAP`], добавки возвращаются программе. Пойдёт много
    /// данных — вырастет снова, пока туннелям хватает их доли кучи программы.
    pub fn settle(&self) {
        let freed = {
            let mut guard = self.pipe.inner.lock();
            let s = &mut *guard;
            let Some(charge) = s.charge.as_mut().filter(|_| !s.settled) else {
                return;
            };
            s.settled = true;
            charge.mark_tunnel();
            let mut freed = [None, None];
            for side in 0..2 {
                // Непрочитанное остаётся в канале.
                let cap = s.start[side].max(s.data[side].len());
                if cap < s.cap[side] {
                    s.grow[side] = s.grow[side].max(s.cap[side]);
                    s.cap[side] = cap;
                    s.data[side].shrink_to(cap);
                }
                if let Some(more) = s.more[side].as_mut() {
                    freed[side] = more.split_above((cap.min(s.full[side]) - s.start[side]) as u64);
                    more.mark_tunnel();
                }
            }
            // Общую долю роста сверх оставшейся ёмкости — остальным.
            let kept: usize = (0..2).map(|i| s.cap[i].saturating_sub(s.full[i])).sum();
            let back = s.grown.saturating_sub(kept);
            s.grown -= back;
            GROWN.fetch_sub(back, Ordering::Relaxed);
            freed
        };
        // Вне блокировки: возврат кучи будит ждущих.
        drop(freed);
    }

    /// Свободное соединение годится для следующего запроса: открыто в обе
    /// стороны и программа ничего не прислала сверх ответа.
    pub fn idle_alive(&self) -> bool {
        let s = self.pipe.inner.lock();
        let peer = self.peer();
        !s.reset && !s.gone[peer] && !s.shut[peer] && !s.shut[self.side] && s.data[peer].is_empty()
    }

    /// Ждёт изменения этой стороны: данные, место, закрытие.
    pub fn register(&self, waker: &Waker) {
        self.pipe.inner.lock().wakers[self.side].register(waker);
    }

    fn poll_read(&self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize, PipeError>> {
        match self.transfer(Some(cx.waker()), false, |s| {
            Self::read_slice(s, self.peer(), out, false)
        }) {
            Err(PipeError::WouldBlock) => Poll::Pending,
            result => Poll::Ready(result),
        }
    }

    fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<usize, PipeError>> {
        match self.transfer(Some(cx.waker()), false, |s| {
            Self::write_slice(s, self.side, data)
        }) {
            Err(PipeError::WouldBlock) => Poll::Pending,
            result => Poll::Ready(result),
        }
    }

    /// Чтение с ожиданием.
    pub async fn read_async(&self, out: &mut [u8]) -> Result<usize, PipeError> {
        poll_fn(|cx| self.poll_read(cx, out)).await
    }

    /// Запись с ожиданием места.
    pub async fn write_async(&self, data: &[u8]) -> Result<usize, PipeError> {
        poll_fn(|cx| self.poll_write(cx, data)).await
    }

    /// Чтение и запись для входной точки (picoserve).
    pub fn split(&self) -> (Reader<'_>, Writer<'_>) {
        (Reader(self), Writer(self))
    }
}

/// Непрочитанные байты канала. Читатель у канала один, поэтому скопированное
/// остаётся на месте до [`End::take_armed`].
pub struct Source(Arc<Pipe>, usize);

impl Source {
    /// Байты с места `at`; ответ — сколько скопировано.
    pub fn copy(&self, at: usize, out: &mut [u8]) -> usize {
        let s = self.0.inner.lock();
        let (a, b) = s.data[self.1].as_slices();
        let first = a.get(at..).unwrap_or(&[]);
        let k = first.len().min(out.len());
        out[..k].copy_from_slice(&first[..k]);
        let second = b.get((at + k).saturating_sub(a.len())..).unwrap_or(&[]);
        let m = second.len().min(out.len() - k);
        out[k..k + m].copy_from_slice(&second[..m]);
        k + m
    }
}

impl Drop for End {
    fn drop(&mut self) {
        if self.side == GATEWAY {
            let mut open = OPEN.lock();
            if let Some(i) = open
                .iter()
                .position(|e| e.0 == self.port && e.1 == self.generation)
            {
                open[i].2 -= 1;
                if open[i].2 == 0 {
                    open.swap_remove(i);
                }
            }
        }
        // Запись о куче сбрасывается вне блокировки: она будит ждущих.
        let held = {
            let mut s = self.pipe.inner.lock();
            s.gone[self.side] = true;
            s.torn[self.peer()] = s.unix && !s.data[self.peer()].is_empty();
            (self.side == PROGRAM).then(|| s.left_by_program())
        };
        drop(held);
        self.pipe.wake(self.peer());
    }
}

#[derive(Clone, Copy)]
pub struct Readiness {
    pub readable: bool,
    pub writable: bool,
    pub peer_done: bool,
    pub hangup: bool,
    /// Эта сторона закончила запись.
    pub shut: bool,
    pub reset: bool,
    /// Другая сторона закрыта, не прочитав написанного этой.
    pub torn: bool,
}

pub struct Reader<'a>(&'a End);
pub struct Writer<'a>(&'a End);

impl ErrorType for Reader<'_> {
    type Error = PipeError;
}

impl ErrorType for Writer<'_> {
    type Error = PipeError;
}

impl Read for Reader<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.read_async(buf).await
    }
}

impl picoserve::io::BaseWrite for Writer<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.write_async(buf).await
    }

    async fn flush(&mut self) -> Result<(), PipeError> {
        Ok(())
    }
}

impl picoserve::io::Write for Writer<'_> {
    async fn write_with<F: FnOnce(picoserve::mem::BorrowedCursor<'_>) -> R, R>(
        &mut self,
        f: F,
    ) -> Result<R, PipeError> {
        // Через промежуточный буфер: место в очереди не непрерывно.
        let mut tmp = [0u8; 2048];
        let mut buffer = BorrowedBuffer::new(&mut tmp);
        let output = f(buffer.unfilled());
        let n = buffer.len();
        let mut done = 0;
        while done < n {
            done += self.0.write_async(&tmp[done..n]).await?;
        }
        Ok(output)
    }
}

// ---- Очереди слушающих портов --------------------------------------------

// Слушатель — пара (порт, поколение выпуска): при подмене выпуска на ходу
// (этап 15) экземпляры старого и нового поколений слушают один и тот же порт,
// а входная точка выбирает поколение ([`connect`]).
struct Listener {
    port: u16,
    generation: u32,
    /// Бюджет кучи программы: соединения записываются на него при `accept`.
    budget: Arc<HeapBudget>,
    queue: VecDeque<(Arc<Pipe>, u16)>,
    wakers: Vec<Waker>,
}

impl Listener {
    /// Забирает из очереди соединения, которые входная точка уже закрыла:
    /// клиент ушёл, не дождавшись `accept`, и отвечать некому. Иначе клиенты,
    /// бросающие запросы, заняли бы очередь занятой программы.
    fn drop_abandoned(&mut self) -> Vec<Arc<Pipe>> {
        let mut gone = Vec::new();
        self.queue.retain(|(pipe, _)| {
            let live = !pipe.inner.lock().gone[GATEWAY];
            if !live {
                gone.push(pipe.clone());
            }
            live
        });
        gone
    }
}

static LISTENERS: IrqMutex<Vec<Listener>> = IrqMutex::new("local listeners", Vec::new());
/// Открытые соединения входной точки по (порт, поколение): старое поколение
/// останавливается, когда его соединения закрыты (`swap.rs`).
static OPEN: IrqMutex<Vec<(u16, u32, usize)>> = IrqMutex::new("local open", Vec::new());

/// Открытых соединений входной точки с экземплярами поколения на `port`.
pub fn open(port: u16, generation: u32) -> usize {
    OPEN.lock()
        .iter()
        .find(|e| e.0 == port && e.1 == generation)
        .map_or(0, |e| e.2)
}

static NEXT_PEER_PORT: IrqMutex<u16> = IrqMutex::new("local peer port", 49152);

/// Меняется вместе с ответами [`pick_generation`].
static EPOCH: AtomicU32 = AtomicU32::new(0);

pub fn epoch() -> u32 {
    EPOCH.load(Ordering::Acquire)
}

/// [`pick_generation`] теперь может ответить иначе.
pub fn changed() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
}

/// Экземпляр поколения `generation` слушает `port`: соединения входной
/// точки — сюда.
pub fn listen(port: u16, generation: u32, budget: &Arc<HeapBudget>) {
    let mut l = LISTENERS.lock();
    changed();
    if !l
        .iter()
        .any(|x| x.port == port && x.generation == generation)
    {
        l.push(Listener {
            port,
            generation,
            budget: budget.clone(),
            queue: VecDeque::new(),
            wakers: Vec::new(),
        });
    }
}

/// Хватит ли программе кучи принять ещё одно соединение сверх ждущих в очереди,
/// оставив запас на 8 (у малого бюджета — четверть). Нет — входной точке пора
/// закрывать свободные: иначе они держат всю кучу программы, `accept` ждёт, и
/// программа не отвечает, пока свободные не устареют.
pub fn has_room(port: u16, generation: u32) -> bool {
    let l = LISTENERS.lock();
    let Some(x) = l
        .iter()
        .find(|x| x.port == port && x.generation == generation)
    else {
        return true;
    };
    let reserve = (8 * START_HEAP).min(x.budget.limit() / 4);
    x.budget
        .fits_conn((x.queue.len() as u64 + 1) * START_HEAP + reserve)
}

/// Предел кучи ядра у экземпляра на `port` и поместится ли в долю туннелей ещё
/// один; `None` — порт никто не слушает.
pub fn tunnel_heap(port: u16) -> Option<(u64, bool)> {
    let l = LISTENERS.lock();
    let x = l.iter().filter(|x| x.port == port).max_by_key(|x| x.generation)?;
    Some((x.budget.limit(), x.budget.fits_tunnel(START_HEAP)))
}

/// Порт закрыт: соединения в очереди сбрасываются.
pub fn unlisten(port: u16, generation: u32) {
    let removed = {
        let mut l = LISTENERS.lock();
        changed();
        l.iter()
            .position(|x| x.port == port && x.generation == generation)
            .map(|i| l.remove(i))
    };
    if let Some(listener) = removed {
        for (pipe, _) in listener.queue {
            pipe.inner.lock().reset = true;
            pipe.wake_both();
        }
    }
}

/// Слушает ли `port` экземпляр какого-нибудь поколения.
pub fn listening(port: u16) -> bool {
    LISTENERS.lock().iter().any(|x| x.port == port)
}

/// Слушает ли `port` экземпляр поколения `generation`.
pub fn listening_in(port: u16, generation: u32) -> bool {
    LISTENERS
        .lock()
        .iter()
        .any(|x| x.port == port && x.generation == generation)
}

/// Поколение для нового соединения с `port`: `prefer`, если его экземпляр
/// слушает, иначе любое слушающее (новое поколение ещё не слушает или
/// перезапускается после падения).
pub fn pick_generation(port: u16, prefer: u32) -> Option<u32> {
    let l = LISTENERS.lock();
    if l.iter().any(|x| x.port == port && x.generation == prefer) {
        return Some(prefer);
    }
    l.iter()
        .filter(|x| x.port == port)
        .map(|x| x.generation)
        .max()
}

/// Соединение входной точки с экземпляром поколения `generation` на
/// `port`; `None` — порт не слушают или очередь полна.
pub fn connect(port: u16, generation: u32, to_program: usize, to_gateway: usize) -> Option<End> {
    let peer_port = {
        let mut p = NEXT_PEER_PORT.lock();
        let v = *p;
        *p = if v == u16::MAX { 49152 } else { v + 1 };
        v
    };
    let full = [to_program, to_gateway];
    let start = [0, 1].map(|side: usize| full[side].min(START_CAP[side]));
    let pipe = Pipe::new(start[0], start[1], None);
    {
        let mut s = pipe.inner.lock();
        (s.full, s.grow) = (full, full);
    }
    let most = backlog();
    let abandoned: Vec<Arc<Pipe>>;
    let wakers = {
        let mut l = LISTENERS.lock();
        let listener = l
            .iter_mut()
            .find(|x| x.port == port && x.generation == generation)?;
        abandoned = if listener.queue.len() >= most {
            listener.drop_abandoned()
        } else {
            Vec::new()
        };
        if listener.queue.len() >= most {
            return None;
        }
        pipe.inner.lock().payer = Some(listener.budget.clone());
        listener.queue.push_back((pipe.clone(), peer_port));
        core::mem::take(&mut listener.wakers)
    };
    drop(abandoned);
    {
        let mut open = OPEN.lock();
        match open.iter_mut().find(|e| e.0 == port && e.1 == generation) {
            Some(e) => e.2 += 1,
            None => open.push((port, generation, 1)),
        }
    }
    for w in wakers {
        w.wake();
    }
    Some(End {
        pipe,
        side: GATEWAY,
        peer_port,
        port,
        generation,
    })
}

/// Анонимная пара без порта: `socketpair(AF_UNIX, SOCK_STREAM)` и `pipe2`
/// программы (этап 12). Обе стороны — программы; порт 0 в учёт открытых
/// соединений входной точки не попадает. `heap` — запись о буферах в куче
/// программы (у каналов SSH её нет).
pub fn pair(cap: usize, heap: Option<Charge>) -> (End, End) {
    let pipe = Pipe::new(cap, cap, heap);
    (
        End {
            pipe: pipe.clone(),
            side: GATEWAY,
            peer_port: 0,
            port: 0,
            generation: u32::MAX,
        },
        End {
            pipe,
            side: PROGRAM,
            peer_port: 0,
            port: 0,
            generation: u32::MAX,
        },
    )
}

/// Есть ли непринятые соединения на `port` у поколения `generation`.
pub fn has_queued(port: u16, generation: u32) -> bool {
    LISTENERS
        .lock()
        .iter()
        .any(|x| x.port == port && x.generation == generation && !x.queue.is_empty())
}

/// Принимает соединение с `port` (сторона программы поколения `generation`).
pub fn accept(port: u16, generation: u32) -> Option<End> {
    let (pipe, peer_port) = {
        let mut l = LISTENERS.lock();
        l.iter_mut()
            .find(|x| x.port == port && x.generation == generation)?
            .queue
            .pop_front()?
    };
    Some(End {
        pipe,
        side: PROGRAM,
        peer_port,
        port,
        generation,
    })
}

/// Будит `waker`, когда на `port` появится соединение для поколения
/// `generation`.
pub fn register_acceptor(port: u16, generation: u32, waker: &Waker) {
    let mut l = LISTENERS.lock();
    if let Some(listener) = l
        .iter_mut()
        .find(|x| x.port == port && x.generation == generation)
        && !listener.wakers.iter().any(|w| w.will_wake(waker))
    {
        listener.wakers.push(waker.clone());
    }
}

/// Дописывает программе `early` — байты клиента, прочитанные до туннеля, — с
/// места `told`, сколько войдёт: их бывает больше, чем свободно в канале.
/// `Err` — программа ушла.
fn push_early(up: &End, early: &[u8], told: &mut usize) -> Result<usize, ()> {
    let from = *told;
    while *told < early.len() {
        let rest = &early[*told..];
        let room = up.room_for(rest.len()).min(rest.len());
        if room == 0 {
            return if up.state().hangup { Err(()) } else { Ok(*told - from) };
        }
        if !matches!(up.write(&rest[..room]), Ok(n) if n == room) {
            up.reset();
            return Err(());
        }
        *told += room;
    }
    Ok(*told - from)
}

/// Туннель байтов между клиентом (TCP) и программой (WebSocket после `101`):
/// до закрытия одной из сторон, `idle_us` без единого байта или вытеснения.
/// `evicted(waker)` — туннель вытеснен (тогда — конец), иначе запомнить
/// `waker`, чтобы вытеснение разбудило; `moved()` — через туннель прошли байты.
pub async fn tunnel(
    client: smoltcp::iface::SocketHandle,
    up: &End,
    early: &[u8],
    idle_us: u64,
    evicted: impl Fn(&Waker) -> bool,
    moved_now: impl Fn(),
) -> u64 {
    use smoltcp::socket::tcp;
    let mut told = 0;
    let mut moved = 0u64;
    let mut last = crate::time::uptime_us();
    loop {
        let step = poll_fn(|cx| {
            if evicted(cx.waker()) {
                return Poll::Ready((0, true));
            }
            let mut tmp = [0u8; 2048];
            // Проход, регистрация, ещё один проход: программа пишет в канал с
            // другого ядра, и байты между проходом и регистрацией остались бы
            // без пробуждения.
            let mut armed = false;
            loop {
                let mut progress = 0usize;
                let mut done = false;
                // Программа → клиент.
                loop {
                    let room = super::tcp::with_socket(client, |c| {
                        if c.may_send() {
                            c.send_capacity() - c.send_queue()
                        } else {
                            0
                        }
                    });
                    if room == 0 {
                        if !super::tcp::with_socket(client, |c: &mut tcp::Socket| c.may_send()) {
                            done = true;
                        }
                        break;
                    }
                    let k = room.min(tmp.len());
                    match up.read(&mut tmp[..k], false) {
                        Ok((0, _)) | Err(PipeError::Closed | PipeError::Reset | PipeError::Fault | PipeError::NoMemory) => {
                            done = true;
                            break;
                        }
                        Ok((n, _)) => {
                            let sent = super::tcp::with_socket(client, |c| c.send_slice(&tmp[..n]));
                            progress += n;
                            if sent != Ok(n) {
                                // Памяти на буфер отправки нет, а байты уже
                                // забраны: дальше шёл бы поток с дырой.
                                super::tcp::with_socket(client, |c| c.abort());
                                done = true;
                                break;
                            }
                        }
                        Err(PipeError::WouldBlock) => break,
                    }
                }
                // Клиент → программа.
                match push_early(up, early, &mut told) {
                    Ok(n) => progress += n,
                    Err(()) => done = true,
                }
                loop {
                    if told < early.len() {
                        break;
                    }
                    let (avail, open) =
                        super::tcp::with_socket(client, |c| (c.recv_queue(), c.may_recv()));
                    let room = up.room_for(avail);
                    if avail == 0 {
                        if !open {
                            done = true;
                        }
                        break;
                    }
                    if room == 0 {
                        if up.state().hangup {
                            done = true;
                        }
                        break;
                    }
                    let k = room.min(avail).min(tmp.len());
                    let got = super::tcp::with_socket(client, |c| {
                        c.recv_slice(&mut tmp[..k]).unwrap_or(0)
                    });
                    if got == 0 {
                        break;
                    }
                    progress += got;
                    if !matches!(up.write(&tmp[..got]), Ok(n) if n == got) {
                        up.reset();
                        done = true;
                        break;
                    }
                }
                if progress > 0 || done {
                    return Poll::Ready((progress, done));
                }
                if armed {
                    return Poll::Pending;
                }
                armed = true;
                up.register(cx.waker());
                super::tcp::with_socket(client, |c| {
                    c.register_recv_waker(cx.waker());
                    c.register_send_waker(cx.waker());
                });
            }
        });
        let deadline = last + idle_us;
        match embassy_futures::select::select(step, crate::timer::sleep_until(deadline)).await {
            embassy_futures::select::Either::First((progress, done)) => {
                moved += progress as u64;
                if progress > 0 {
                    last = crate::time::uptime_us();
                    moved_now();
                }
                if done {
                    return moved;
                }
            }
            embassy_futures::select::Either::Second(()) => return moved,
        }
    }
}

// ---- Терминатор TLS → входная точка ---------------------------------------
//
// Терминатор ходил к входной точке своей машины по TCP через петлю smoltcp:
// на каждый запрос — кадры данных и подтверждений в обе стороны, два сокета
// smoltcp и обход набора на каждом круге опроса, и всё это — на CPU 0 вместе
// с системными вызовами терминатора (EC2 2026-12-11: keep-alive через TLS
// 8,5 тыс. запросов в секунду при 22,5 тыс. без TLS). Теперь `connect`
// процесса терминатора к порту входной точки ([`connect_terminator`]) кладёт
// канал в очередь порта, входная точка забирает его ([`accept_terminator`]) и
// разбирает как соединение из пула TCP. Создать такой канал может только
// терминатор (`user/socket.rs`), поэтому строку PROXY по нему входная точка
// принимает без сверки сокетов (`tcp::from_proxy_sender`).

/// С этой ёмкости канал терминатора начинает в обе стороны: запись TLS в неё
/// помещается, а молчащий клиент большего не держит.
const TERMINATOR_BUFFER: usize = 16 * 1024;
/// Запись канала на процесс терминатора; выросшее — в общем пределе
/// ([`GROWN`]).
pub const TERMINATOR_HEAP: u64 = 2 * TERMINATOR_BUFFER as u64;
/// До скольких байт вырастают ответ (входная точка → терминатор) и запрос
/// (обратно), когда не помещаются.
pub const TERMINATOR_RESPONSE_BUFFER: usize = 64 * 1024;
pub const TERMINATOR_REQUEST_BUFFER: usize = 64 * 1024;
/// Каналов в очереди порта, ещё не взятых входной точкой, не больше: дальше
/// `connect` терминатора получает отказ, как SYN при полном пуле.
const TERMINATOR_BACKLOG: usize = 1024;
/// Поколение выпуска в сторонах канала терминатора: в учёт открытых
/// соединений экземпляров ([`OPEN`]) такие каналы не попадают.
const TERMINATOR_GENERATION: u32 = u32::MAX - 1;

struct TerminatorQueue {
    port: u16,
    queue: VecDeque<Arc<Pipe>>,
    wakers: Vec<Waker>,
}

static TERMINATOR_QUEUES: IrqMutex<Vec<TerminatorQueue>> =
    IrqMutex::new("terminator queues", Vec::new());

/// Входная точка порта `port` принимает каналы терминатора (повторный вызов
/// ничего не меняет).
pub fn listen_terminator(port: u16) {
    let mut q = TERMINATOR_QUEUES.lock();
    if !q.iter().any(|x| x.port == port) {
        q.push(TerminatorQueue {
            port,
            queue: VecDeque::new(),
            wakers: Vec::new(),
        });
    }
}

/// Принимает ли входная точка порта `port` каналы терминатора.
pub fn terminator_listening(port: u16) -> bool {
    TERMINATOR_QUEUES.lock().iter().any(|x| x.port == port)
}

/// Канал терминатора к входной точке порта `port`: сторона терминатора
/// (`PROGRAM`); `None` — порт каналы не принимает или очередь полна. `heap` —
/// запись о буферах ([`TERMINATOR_HEAP`]): она у канала, а не у сокета, потому
/// что терминатор закроется раньше, чем входная точка прочтёт запрос.
pub fn connect_terminator(port: u16, heap: Charge) -> Option<End> {
    let local_port = {
        let mut p = NEXT_PEER_PORT.lock();
        let v = *p;
        *p = if v == u16::MAX { 49152 } else { v + 1 };
        v
    };
    let pipe = Pipe::new(TERMINATOR_BUFFER, TERMINATOR_BUFFER, None);
    {
        let mut s = pipe.inner.lock();
        s.grow = [TERMINATOR_RESPONSE_BUFFER, TERMINATOR_REQUEST_BUFFER];
        s.charge = Some(heap);
    }
    let wakers = {
        let mut q = TERMINATOR_QUEUES.lock();
        let entry = q.iter_mut().find(|x| x.port == port)?;
        if entry.queue.len() >= TERMINATOR_BACKLOG {
            return None;
        }
        entry.queue.push_back(pipe.clone());
        core::mem::take(&mut entry.wakers)
    };
    for w in wakers {
        w.wake();
    }
    Some(End {
        pipe,
        side: PROGRAM,
        peer_port: port,
        port: local_port,
        generation: TERMINATOR_GENERATION,
    })
}

/// Ждёт канал терминатора на `port` (сторона входной точки). Отмена до
/// готовности ничего не забирает из очереди.
pub async fn accept_terminator(port: u16) -> End {
    poll_fn(|cx| {
        let mut q = TERMINATOR_QUEUES.lock();
        let Some(entry) = q.iter_mut().find(|x| x.port == port) else {
            return Poll::Pending;
        };
        match entry.queue.pop_front() {
            Some(pipe) => Poll::Ready(End {
                pipe,
                side: GATEWAY,
                peer_port: 0,
                port,
                generation: TERMINATOR_GENERATION,
            }),
            None => {
                if !entry.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    entry.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    })
    .await
}

/// Ушла ли другая сторона: сброс, закрытие или конец записи без
/// непрочитанных данных — как `tcp::peer_gone` для сокета.
pub fn peer_gone_now(end: &End) -> bool {
    let s = end.state();
    s.hangup || (s.peer_done && !s.readable)
}

/// Туннель байтов между каналом терминатора и программой (WebSocket после
/// `101`) — как [`tunnel`] для клиента по TCP.
pub async fn tunnel_pipes(
    client: &End,
    up: &End,
    early: &[u8],
    idle_us: u64,
    evicted: impl Fn(&Waker) -> bool,
    moved_now: impl Fn(),
) -> u64 {
    let mut told = 0;
    let mut moved = 0u64;
    let mut last = crate::time::uptime_us();
    loop {
        let step = poll_fn(|cx| {
            if evicted(cx.waker()) {
                return Poll::Ready((0, true));
            }
            let mut tmp = [0u8; 2048];
            // Проход, регистрация, ещё один проход: программа пишет в канал с
            // другого ядра, и байты между проходом и регистрацией остались бы
            // без пробуждения.
            let mut armed = false;
            loop {
                let mut progress = 0usize;
                let mut done = false;
                match push_early(up, early, &mut told) {
                    Ok(n) => progress += n,
                    Err(()) => done = true,
                }
                for (from, to, ready) in [(up, client, true), (client, up, told == early.len())] {
                    loop {
                        if !ready {
                            break;
                        }
                        let room = to.room_for(from.queued());
                        if room == 0 {
                            if to.state().hangup {
                                done = true;
                            }
                            break;
                        }
                        let k = room.min(tmp.len());
                        match from.read(&mut tmp[..k], false) {
                            Ok((0, _))
                            | Err(PipeError::Closed | PipeError::Reset | PipeError::Fault | PipeError::NoMemory) => {
                                done = true;
                                break;
                            }
                            Ok((n, _)) => {
                                progress += n;
                                if !matches!(to.write(&tmp[..n]), Ok(w) if w == n) {
                                    to.reset();
                                    done = true;
                                    break;
                                }
                            }
                            Err(PipeError::WouldBlock) => break,
                        }
                    }
                }
                if progress > 0 || done {
                    return Poll::Ready((progress, done));
                }
                if armed {
                    return Poll::Pending;
                }
                armed = true;
                up.register(cx.waker());
                client.register(cx.waker());
            }
        });
        let deadline = last + idle_us;
        match embassy_futures::select::select(step, crate::timer::sleep_until(deadline)).await {
            embassy_futures::select::Either::First((progress, done)) => {
                moved += progress as u64;
                if progress > 0 {
                    last = crate::time::uptime_us();
                    moved_now();
                }
                if done {
                    return moved;
                }
            }
            embassy_futures::select::Either::Second(()) => return moved,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{setup, without_memory};
    use crate::user::budget::HeapBudget;

    const PORT: u16 = 3000;

    #[test]
    fn a_write_without_memory_fails_only_when_the_pipe_is_empty() {
        let _guard = setup();
        let (out, input) = pair(64 * 1024, None);
        let mut buf = [0; 100];
        // Пустой канал: разбудить пишущего было бы некому.
        assert_eq!(without_memory(|| input.write(&[1; 100])), Err(PipeError::NoMemory));
        assert_eq!(input.write(&[1; 100]), Ok(100));
        // В канале что-то есть: читатель освободит место и разбудит.
        assert_eq!(without_memory(|| input.write(&[2; 100])), Err(PipeError::WouldBlock));
        assert_eq!(out.read(&mut buf[..60], false), Ok((60, false)));
        // Входит столько, сколько есть места.
        assert_eq!(without_memory(|| input.write(&[2; 100])), Ok(60));
        assert_eq!(out.read(&mut buf, false), Ok((100, false)));
        assert_eq!((buf[..40].iter().all(|b| *b == 1), buf[40..].iter().all(|b| *b == 2)), (true, true));
    }

    /// Копия мимо буфера ядра: страниц процесса нет на середине — в канале
    /// ничего не прибавилось и не пропало, и повтор проходит.
    #[test]
    fn a_direct_copy_that_fails_halfway_moves_nothing() {
        let _guard = setup();
        let (out, input) = pair(1000, None);
        let waker = Waker::noop();
        // Кольцо выросло до конца, и свободное место в нём — через край: копия
        // идёт двумя частями.
        assert_eq!(input.write(&[0; 1000]), Ok(1000));
        assert_eq!(out.read(&mut [0; 1000], false), Ok((1000, false)));
        assert_eq!(input.write(&[1; 800]), Ok(800));
        assert_eq!(out.read(&mut [0; 700], false), Ok((700, false)));
        let data: Vec<u8> = (0..600).map(|i| i as u8).collect();
        let mut parts = 0;
        let failed = input.write_armed_with(600, waker, |to, _| {
            to.fill(9);
            parts += 1;
            parts < 2
        });
        assert_eq!((failed, parts), (Err(PipeError::Fault), 2));
        let wrote = input.write_armed_with(600, waker, |to, at| {
            to.copy_from_slice(&data[at..at + to.len()]);
            true
        });
        assert_eq!(wrote, Ok(600));
        let mut parts = 0;
        let failed = out.read_armed_with(1000, waker, |_, _| {
            parts += 1;
            parts < 2
        });
        assert_eq!((failed, parts), (Err(PipeError::Fault), 2));
        let mut got = [0; 1000];
        let read = out.read_armed_with(1000, waker, |from, at| {
            got[at..at + from.len()].copy_from_slice(from);
            true
        });
        assert_eq!(read, Ok((700, false, false)));
        assert!(got[..100].iter().all(|b| *b == 1) && got[100..700] == data[..]);
        // Места нет — в канал входит часть, нечего читать — ответ прежний.
        assert_eq!(input.write_armed_with(1500, waker, |_, _| true), Ok(1000));
        assert_eq!(input.write_armed_with(1, waker, |_, _| true), Err(PipeError::WouldBlock));
    }

    #[test]
    fn an_unread_answer_stays_on_the_heap_of_the_program_that_left() {
        let _guard = setup();
        let budget = HeapBudget::new(1 << 20, false);
        listen(PORT, 1, &budget);
        // Ответ в исходной ёмкости канала и ответ, ради которого он вырос.
        for answer in [10_000, 40_000] {
            let gateway = connect(PORT, 1, 64 * 1024, 64 * 1024).unwrap();
            let program = accept(PORT, 1).unwrap();
            program.keep(budget.charge_conn(START_HEAP).unwrap());
            assert_eq!(gateway.write(&[1; 5000]), Ok(5000));
            assert_eq!(program.write(&vec![2; answer]), Ok(answer));
            let open = budget.usage().0;
            drop(program);
            // Запрос никто не прочтёт, его место вернулось; ответ ещё в канале.
            let left = budget.usage().0;
            assert!((answer as u64..open).contains(&left), "{left} of {open}");
            assert_eq!(gateway.read(&mut vec![0; answer], false), Ok((answer, true)));
            drop(gateway);
            assert_eq!(budget.usage().0, 0);
        }
        unlisten(PORT, 1);
    }

    #[test]
    fn an_unread_request_stays_on_the_heap_of_the_tls_terminator() {
        let _guard = setup();
        let budget = HeapBudget::new(1 << 20, false);
        listen_terminator(PORT);
        let heap = budget.charge_conn(TERMINATOR_HEAP).unwrap();
        let terminator = connect_terminator(PORT, heap).unwrap();
        assert_eq!(terminator.write(&[1; 10_000]), Ok(10_000));
        assert_eq!(budget.usage().0, TERMINATOR_HEAP);
        // Терминатор закрылся раньше, чем входная точка взяла канал.
        drop(terminator);
        assert!((10_000..TERMINATOR_HEAP).contains(&budget.usage().0), "{}", budget.usage().0);
        let mut accepted = core::pin::pin!(accept_terminator(PORT));
        let Poll::Ready(gateway) = accepted.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("the pipe is in the queue");
        };
        let mut buf = [0; 10_000];
        assert_eq!(gateway.read(&mut buf, false), Ok((10_000, true)));
        drop(gateway);
        assert_eq!(budget.usage().0, 0);
        // Отказ возвращает запись сразу.
        let heap = budget.charge_conn(TERMINATOR_HEAP).unwrap();
        assert!(connect_terminator(PORT + 1, heap).is_none());
        assert_eq!(budget.usage().0, 0);
    }
}
