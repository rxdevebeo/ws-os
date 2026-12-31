//! Готовность файлов, eventfd, timerfd и epoll.
//!
//! У ожидаемого объекта (eventfd, сокет) есть список waker'ов
//! (`Waiters`): тот, кто ждёт его готовности (`read` eventfd, `epoll_wait`),
//! добавляет туда свой waker; изменение состояния будит всех. `epoll_wait`
//! проверяет готовность каждого файла из списка интересов и, если ничего не
//! готово, регистрируется у всех и спит до изменения или тайм-аута.
//!
//! EPOLLET (по фронту): у объекта есть счётчик поколений (`Waiters::generation`),
//! он растёт при каждом изменении — запись в eventfd, пробуждение от smoltcp,
//! `EAGAIN` при чтении или записи сокета (так в Linux снова «взводится»
//! фронт). Готовый объект с EPOLLET сообщается, только если поколение
//! изменилось с прошлого сообщения. Без этого eventfd, который программа не
//! вычитывает (Bun будит им потоки), сообщался бы на каждом вызове. ONESHOT
//! снимает интерес после первого сообщения.

use super::files::{FileKind, OpenFile};
use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::Waker;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

/// Ожидающие готовности объекта и поколение его состояния (для EPOLLET).
pub struct Waiters {
    list: IrqMutex<Vec<Waker>>,
    generation: AtomicU64,
}

impl Waiters {
    pub const fn new() -> Self {
        Self {
            list: IrqMutex::new("poll waiters", Vec::new()),
            generation: AtomicU64::new(0),
        }
    }

    pub fn register(&self, waker: &Waker) {
        self.add(waker);
    }

    /// Подписывает `waker`; поколение, при котором это сделано, `None` — нет
    /// кучи: `waker` разбужен, ждущий проверит объект ещё раз и подпишется
    /// снова.
    ///
    /// Поток, который дождался другого объекта или срока, свою подписку не
    /// снимает: искать её во всех списках дорого, а следующее ожидание найдёт
    /// её на месте. Но поток мог и завершиться, поэтому список, прежде чем
    /// вырасти, избавляется от завершившихся: иначе программа копила бы их
    /// без предела, запуская потоки на миллисекунду.
    fn add(&self, waker: &Waker) -> Option<u64> {
        const AT_ONCE: usize = 32;
        let mut gone = [const { None }; AT_ONCE];
        let mut list = self.list.lock();
        if !list.iter().any(|w| w.will_wake(waker)) {
            if list.len() == list.capacity() {
                let (mut i, mut n) = (0, 0);
                while n < AT_ONCE && i < list.len() {
                    match crate::executor::finished(&list[i]) {
                        true => {
                            gone[n] = Some(list.swap_remove(i));
                            n += 1;
                        }
                        false => i += 1,
                    }
                }
            }
            if !crate::memory::try_grow(&mut list, 1) {
                drop(list);
                waker.wake_by_ref();
                return None;
            }
            list.push(waker.clone());
        }
        let at = self.generation();
        // Последняя ссылка на задачу освобождается вне замка.
        drop(list);
        drop(gone);
        Some(at)
    }

    /// Подписка и поколение, при котором она сделана: пока оно то же,
    /// `waker` ещё в списке ([`Self::wake_all`] меняет их вместе).
    pub fn register_at(&self, waker: &Waker) -> u64 {
        // Без подписки — поколение, которого у объекта сейчас нет.
        self.add(waker)
            .unwrap_or_else(|| self.generation().wrapping_sub(1))
    }

    /// Ждущий больше не вернётся: его подписку никто другой не снимет.
    pub fn forget(&self, waker: &Waker) {
        let mut gone = None;
        let mut list = self.list.lock();
        if let Some(i) = list.iter().position(|w| w.will_wake(waker)) {
            gone = Some(list.swap_remove(i));
        }
        // Последняя ссылка на задачу освобождается вне замка.
        drop(list);
        drop(gone);
    }

    /// Изменение состояния: новое поколение и пробуждение ждущих.
    pub fn wake_all(&self) {
        let list = {
            let mut list = self.list.lock();
            self.bump();
            core::mem::take(&mut *list)
        };
        for w in list {
            w.wake();
        }
    }

    /// Пробуждение ждущих, когда новое поколение уже отмечено.
    pub fn wake(&self) {
        let list = core::mem::take(&mut *self.list.lock());
        for w in list {
            w.wake();
        }
    }

    /// Новое поколение без пробуждения (EAGAIN «взводит» фронт).
    pub fn bump(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }
}

/// Очередь ждущих, из которой изменение будит одного: соединение достанется
/// одному потоку, сколько бы их ни стояло в `accept`. Разбуди всех — и 64
/// потока вдвое замедляли бы каждое соединение. Разбуженный отвечает за
/// остальных ([`Turn`]). Будится вставший последним: его память ещё в кэше
/// процессора.
pub struct Queue(IrqMutex<Vec<Waker>>);

impl Queue {
    pub const fn new() -> Self {
        Self(IrqMutex::new("poll queue", Vec::new()))
    }

    /// Ставит `waker` в очередь; нет кучи — будит его: он проверит ещё раз.
    fn join(&self, waker: &Waker) {
        let mut q = self.0.lock();
        if q.iter().any(|w| w.will_wake(waker)) {
            return;
        }
        let grown = crate::memory::try_grow(&mut q, 1);
        if grown {
            q.push(waker.clone());
        }
        drop(q);
        if !grown {
            waker.wake_by_ref();
        }
    }

    /// Убирает `waker`; ответ — стоит ли в очереди кто-то ещё.
    fn leave(&self, waker: &Waker) -> bool {
        let mut q = self.0.lock();
        let at = q.iter().position(|w| w.will_wake(waker));
        let gone = at.map(|i| q.remove(i));
        let others = !q.is_empty();
        // Последняя ссылка на задачу освобождается вне замка.
        drop(q);
        drop(gone);
        others
    }

    pub fn wake_one(&self) {
        let last = self.0.lock().pop();
        if let Some(w) = last {
            w.wake();
        }
    }
}

/// Место потока в очереди слушающего сокета на время вызова `accept`. Поток
/// мог взять соединение, не дождаться его или погибнуть; в любом случае,
/// уходя, он взводит сокет заново и, если соединения ещё есть, будит
/// следующего: израсходованное им пробуждение не пропадает.
struct Turn {
    file: Arc<OpenFile>,
    waker: Option<Waker>,
}

impl Turn {
    fn enter(&mut self, waker: &Waker) {
        let FileKind::Socket(s) = &self.file.kind else {
            return;
        };
        s.queue().join(waker);
        s.arm();
        self.waker = Some(waker.clone());
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let (FileKind::Socket(s), Some(waker)) = (&self.file.kind, self.waker.take()) else {
            return;
        };
        if s.queue().leave(&waker) {
            s.arm();
            if s.readiness() & EPOLLIN != 0 {
                s.queue().wake_one();
            }
        }
    }
}

/// eventfd: 64-битный счётчик.
pub struct EventFd {
    pub counter: IrqMutex<u64>,
    pub semaphore: bool,
    pub waiters: Waiters,
}

impl EventFd {
    pub fn new(initval: u64, semaphore: bool) -> Self {
        Self {
            counter: IrqMutex::new("eventfd", initval),
            semaphore,
            waiters: Waiters::new(),
        }
    }

    /// Чтение: значение счётчика (у семафора — единица); пустой — `None`.
    pub fn take(&self) -> Option<u64> {
        let mut c = self.counter.lock();
        if *c == 0 {
            return None;
        }
        let v = if self.semaphore { 1 } else { *c };
        *c -= v;
        drop(c);
        self.waiters.wake_all();
        Some(v)
    }

    /// Запись `v`; `false` — счётчик переполнился бы, надо ждать чтения.
    pub fn add(&self, v: u64) -> bool {
        let mut c = self.counter.lock();
        if *c > u64::MAX - 1 - v {
            return false;
        }
        *c += v;
        drop(c);
        self.waiters.wake_all();
        true
    }
}

/// Сверять молчащие подписки с настоящей готовностью (сборка для проверки).
const CHECK_QUIET: bool = option_env!("WSOS_EPOLL_CHECK").is_some();

/// Наибольшая вложенность epoll, как EP_MAX_NESTS в Linux.
const MAX_NESTS: usize = 4;
/// Сколько раз опрос одного epoll может дойти до вложенных разными путями:
/// готовность и подписка обходят их деревом, и без предела четыре слоя по
/// сотне epoll давали бы сотни миллионов шагов (в Linux — path_limits).
const MAX_PATHS: u16 = 64;
/// Подписок epoll на epoll в процессе.
const MAX_EDGES: usize = 256;

/// Один просмотр готовности или одна подписка набора файлов: каждый epoll
/// обходится в нём не больше раза. Программа повторяет один epoll в `poll`
/// (до 1024 записей, `dup`) и приходит к вложенному разными путями
/// ([`MAX_PATHS`]); без памяти о пройденных список его подписок просматривался
/// бы столько же раз — миллиарды шагов за один вызов на CPU 0. С ней шагов не
/// больше, чем подписок у процесса, а их число держит его куча ядра.
#[derive(Default)]
pub struct Pass {
    /// Адреса пройденных [`Epoll`] по возрастанию и их готовность.
    seen: Vec<(usize, u32)>,
    short: bool,
}

impl Pass {
    /// На память о пройденных не хватило кучи: обход неполон, вызов отвечает
    /// `ENOMEM`.
    pub fn short(&self) -> bool {
        self.short
    }

    fn place(&self, ep: &Epoll) -> Result<usize, usize> {
        let id = core::ptr::from_ref(ep) as usize;
        self.seen.binary_search_by_key(&id, |s| s.0)
    }

    /// Готовность, если `ep` уже пройден; иначе он запоминается как не
    /// готовый — до [`Self::set`]. Колец нет ([`within_limits`]).
    fn enter(&mut self, ep: &Epoll) -> Option<u32> {
        match self.place(ep) {
            Ok(i) => Some(self.seen[i].1),
            Err(_) if self.short => Some(0),
            Err(_) if !crate::memory::try_grow(&mut self.seen, 1) => {
                self.short = true;
                Some(0)
            }
            Err(i) => {
                self.seen.insert(i, (core::ptr::from_ref(ep) as usize, 0));
                None
            }
        }
    }

    fn set(&mut self, ep: &Epoll, ready: u32) {
        if let Ok(i) = self.place(ep) {
            self.seen[i].1 = ready;
        }
    }
}

/// Почему epoll не подписать на epoll.
pub enum NestError {
    /// Кольцо или вложенность глубже [`MAX_NESTS`] (`ELOOP`).
    Loop,
    /// Больше [`MAX_PATHS`] путей или [`MAX_EDGES`] подписок (`EINVAL`,
    /// `ENOSPC` в Linux).
    Limit,
}

/// Граф «epoll подписан на epoll» одного процесса: рёбра между адресами
/// [`Epoll`]. Подписка держит `Arc` файла: кольцо никогда не освободилось бы.
#[derive(Clone)]
pub struct Nesting(Arc<IrqMutex<Vec<(usize, usize)>>>);

/// Ребро графа; снимается вместе с подпиской.
pub struct Nested {
    graph: Nesting,
    edge: (usize, usize),
}

impl Drop for Nested {
    fn drop(&mut self) {
        let mut edges = self.graph.0.lock();
        if let Some(i) = edges.iter().position(|e| *e == self.edge) {
            edges.swap_remove(i);
        }
    }
}

impl Nesting {
    pub fn new() -> Self {
        Self(Arc::new(IrqMutex::new("epoll nesting", Vec::new())))
    }

    /// Ребро `outer` → `inner`, если граф с ним остаётся в пределах — для
    /// любого epoll, а не только для `outer`: глубину наращивают и сверху.
    pub fn add(&self, outer: &Epoll, inner: &Epoll) -> Result<Nested, NestError> {
        let id = |e: &Epoll| core::ptr::from_ref(e) as usize;
        let edge = (id(outer), id(inner));
        let mut edges = self.0.lock();
        if edges.len() >= MAX_EDGES || !crate::memory::try_grow(&mut edges, 1) {
            return Err(NestError::Limit);
        }
        edges.push(edge);
        if let Err(e) = within_limits(&edges) {
            edges.pop();
            return Err(e);
        }
        drop(edges);
        Ok(Nested {
            graph: self.clone(),
            edge,
        })
    }
}

/// Пути от вершины длиной не больше `k` считаются слоями: `1 + сумма по
/// детям` для `k - 1`. Если слой сверх [`MAX_NESTS`] ещё что-то добавил,
/// есть путь длиннее — или кольцо.
fn within_limits(edges: &[(usize, usize)]) -> Result<(), NestError> {
    let mut nodes: Vec<usize> = Vec::new();
    if !crate::memory::try_grow(&mut nodes, 2 * edges.len()) {
        return Err(NestError::Limit);
    }
    nodes.extend(edges.iter().flat_map(|&(a, b)| [a, b]));
    nodes.sort_unstable();
    nodes.dedup();
    let at = |id: usize| nodes.binary_search(&id).unwrap_or(0);
    let mut paths = [1u16; 2 * MAX_EDGES];
    for step in 0..=MAX_NESTS {
        let mut next = [1u16; 2 * MAX_EDGES];
        for &(a, b) in edges {
            let a = at(a);
            next[a] = next[a].saturating_add(paths[at(b)]);
        }
        if step == MAX_NESTS && next != paths {
            return Err(NestError::Loop);
        }
        paths = next;
    }
    if paths.iter().any(|&n| n > MAX_PATHS) {
        return Err(NestError::Limit);
    }
    Ok(())
}

/// Запись списка интересов epoll.
pub struct Interest {
    pub fd: u64,
    pub file: Arc<OpenFile>,
    pub events: u32,
    pub data: u64,
    /// EPOLLET: поколение объекта и его готовность при последнем просмотре.
    /// Фронт — новое поколение или бит готовности, которого тогда не было
    /// (поколение растёт не при каждом изменении: место в буфере отправки
    /// после ACK не будит никого, если никто не ждал).
    pub reported: Option<(u64, u32)>,
    /// Каким сбором и которым по счёту выдано последнее событие
    /// ([`Epoll::undelivered`]).
    pub given: (u32, u32),
    /// EPOLLONESHOT сработал: до `EPOLL_CTL_MOD` молчит совсем. Подписка без
    /// событий — другое: об ошибке и обрыве она сообщает.
    pub fired: bool,
    /// Поколение сокета, при котором он был взведён ([`arm`]) и ни к чему из
    /// `events` не готов: пока оно то же, опрашивать его незачем. Иначе
    /// каждый `epoll_wait` обходил бы с блокировками все простаивающие
    /// соединения.
    pub quiet: Option<u64>,
    /// Ждущий, уже подписанный на сокет, и поколение при подписке.
    pub waiting: Option<(u64, Waker)>,
    /// Поколение и готовность, какими их видел epoll снаружи ([`Epoll::look`]).
    pub watched: Option<(u64, u32)>,
    /// Подписка на epoll: ребро графа вложенности.
    pub _nested: Option<Nested>,
    /// Куча ядра под подписку, записанная на процесс.
    pub _heap: super::budget::Charge,
}

pub struct Epoll {
    pub interests: IrqMutex<Vec<Interest>>,
    /// Изменение списка интересов будит ждущих в epoll_wait.
    pub waiters: Waiters,
    /// Фронтов у файлов внутри, замеченных снаружи: сам epoll о событиях своих
    /// файлов не узнаёт, пока его не просмотрят.
    fronts: AtomicU64,
    /// Номер последнего сбора событий; меняется под `interests`.
    collects: AtomicU32,
}

impl Epoll {
    pub fn new() -> Self {
        Self {
            interests: IrqMutex::new("epoll", Vec::new()),
            waiters: Waiters::new(),
            fronts: AtomicU64::new(0),
            collects: AtomicU32::new(0),
        }
    }

    /// Готов ли хоть один файл: взгляд снаружи, из `poll` или другого epoll.
    /// О подписке EPOLLET — только пока её фронт не выдан: иначе ждущий
    /// `poll` просыпался бы, а `epoll_wait` ничего ему не давал.
    /// Просматриваются все и после первого готового: новое событие в любом —
    /// фронт для внешнего EPOLLET, и пропущенного никто не сообщит.
    fn look(&self, pass: &mut Pass) -> u32 {
        let (mut ready, mut front) = (false, false);
        for i in self.interests.lock().iter_mut().filter(|i| !i.fired) {
            let (g, r) = i.look(pass);
            let r = if i.events & EPOLLET == 0 || i.fresh(g, r) { r } else { 0 };
            let before = i.watched.replace((g, r));
            ready |= r != 0;
            front |= r != 0 && before.is_none_or(|(was, had)| was != g || r & !had != 0);
        }
        if front {
            self.fronts.fetch_add(1, Ordering::Relaxed);
        }
        if ready { EPOLLIN } else { 0 }
    }

    /// Номер нового сбора событий; `interests` заняты вызывающим.
    pub fn collect_number(&self) -> u32 {
        let n = self.collects.load(Ordering::Relaxed).wrapping_add(1);
        self.collects.store(n, Ordering::Relaxed);
        n
    }

    /// События сбора `number` начиная с `from` до программы не дошли: их
    /// выдаст следующий вызов.
    pub fn undelivered(&self, number: u32, from: u32) {
        for i in self.interests.lock().iter_mut() {
            if i.given.0 == number && i.given.1 >= from {
                i.fired = false;
                i.reported = None;
            }
        }
        // Другой поток мог за это время увидеть их выданными и уснуть.
        self.waiters.wake_all();
    }

    fn generation(&self) -> u64 {
        let fronts = self.fronts.load(Ordering::Relaxed);
        self.waiters.generation().wrapping_add(fronts)
    }
}

/// Подписка `epoll` на `file`, которую процессу делает ядро; событие несёт
/// номер `fd`.
pub fn watch(
    proc: &super::Process,
    epoll: &OpenFile,
    fd: u64,
    file: Arc<OpenFile>,
    events: u32,
) -> bool {
    let FileKind::Epoll(ep) = &epoll.kind else {
        return false;
    };
    let Some(heap) = proc.heap.charge(super::syscall::INTEREST_HEAP) else {
        return false;
    };
    let mut list = ep.interests.lock();
    if !crate::memory::try_grow(&mut list, 1) {
        return false;
    }
    list.push(Interest {
        fd,
        file,
        events,
        data: fd,
        reported: None,
        given: (0, 0),
        fired: false,
        quiet: None,
        waiting: None,
        watched: None,
        _nested: None,
        _heap: heap,
    });
    true
}

/// Текущая готовность файла (маска EPOLL*).
pub fn readiness(file: &OpenFile, pass: &mut Pass) -> u32 {
    match &file.kind {
        FileKind::EventFd(e) => {
            let count = *e.counter.lock();
            let mut r = 0;
            if count > 0 {
                r |= EPOLLIN;
            }
            // Есть место хотя бы для единицы.
            if count < u64::MAX - 1 {
                r |= EPOLLOUT;
            }
            r
        }
        FileKind::Inotify(i) if i.pending() > 0 => EPOLLIN,
        FileKind::Inotify(_) => 0,
        FileKind::TimerFd(t) if t.ready() => EPOLLIN,
        FileKind::TimerFd(_) => 0,
        FileKind::Epoll(ep) => {
            if let Some(known) = pass.enter(ep) {
                return known;
            }
            let r = ep.look(pass);
            pass.set(ep, r);
            r
        }
        FileKind::Socket(s) => s.readiness(),
        FileKind::Http(i) if crate::gateway::ring3::slot(*i).has_items() => EPOLLIN,
        FileKind::Http(_) => 0,
        FileKind::Stdin => EPOLLIN | EPOLLHUP,
        FileKind::Log(_) => EPOLLOUT,
        _ => EPOLLIN | EPOLLOUT,
    }
}

/// Поколение состояния объекта (см. EPOLLET).
pub fn generation(file: &OpenFile) -> u64 {
    match &file.kind {
        FileKind::EventFd(e) => e.waiters.generation(),
        FileKind::TimerFd(t) => t.generation(),
        FileKind::Inotify(i) => i.waiters.generation(),
        FileKind::Socket(s) => s.generation(),
        FileKind::Epoll(ep) => ep.generation(),
        FileKind::Http(i) => crate::gateway::ring3::slot(*i).waiters.generation(),
        _ => 0,
    }
}

/// Поколение и готовность. Поколение — первым: изменение после него видно в
/// следующий раз. У epoll наоборот: своё поколение он узнаёт просмотром.
fn seen(file: &OpenFile, wanted: u32, pass: &mut Pass) -> (u64, u32) {
    let before = generation(file);
    let r = readiness(file, pass) & wanted;
    match &file.kind {
        FileKind::Epoll(ep) => (ep.generation(), r),
        _ => (before, r),
    }
}

impl Interest {
    /// Готовность к `events`.
    pub fn readiness(&mut self, pass: &mut Pass) -> u32 {
        self.look(pass).1
    }

    /// Поколение и готовность к `events`. Молчащий сокет узнаётся по поколению.
    fn look(&mut self, pass: &mut Pass) -> (u64, u32) {
        let wanted = self.events | EPOLLERR | EPOLLHUP;
        let FileKind::Socket(s) = &self.file.kind else {
            return seen(&self.file, wanted, pass);
        };
        let now = s.generation();
        if self.quiet == Some(now) {
            if CHECK_QUIET {
                // Другое ядро меняет состояние под блокировкой, а будит после
                // неё: поколение может отстать от данных на это время.
                let from = crate::time::uptime_us();
                let mut r = s.readiness() & wanted;
                while r != 0 && self.quiet == Some(s.generation()) {
                    assert!(
                        crate::time::uptime_us() - from < 200_000,
                        "a socket became ready ({r:#x}) without a new generation"
                    );
                    core::hint::spin_loop();
                    r = s.readiness() & wanted;
                }
            }
            return (now, 0);
        }
        let (g, r) = s.arm_ready();
        let r = r & wanted;
        self.quiet = (r == 0).then_some(g);
        (g, r)
    }

    /// EPOLLET: новый ли фронт — готовность `r` при поколении `g`. У сокета
    /// каждое изменение меняет поколение, и [`Self::edge`] смотрит только на
    /// него.
    fn fresh(&self, g: u64, r: u32) -> bool {
        let socket = matches!(self.file.kind, FileKind::Socket(_));
        self.reported
            .is_none_or(|(was, had)| was != g || !socket && r & !had != 0)
    }

    /// EPOLLET: готовность, если она — новый фронт, иначе 0.
    pub fn edge(&mut self, pass: &mut Pass) -> u32 {
        let wanted = self.events | EPOLLERR | EPOLLHUP;
        if let FileKind::Socket(s) = &self.file.kind {
            // Сокет взведён при прошлом просмотре, и с тех пор ничего не
            // менялось: блокировки не нужны.
            if let Some((g, before)) = self.reported
                && g == s.generation()
            {
                if CHECK_QUIET {
                    let from = crate::time::uptime_us();
                    while s.readiness() & wanted & !before != 0 && g == s.generation() {
                        assert!(
                            crate::time::uptime_us() - from < 200_000,
                            "a socket became ready without a new generation"
                        );
                        core::hint::spin_loop();
                    }
                }
                return 0;
            }
            let (g, r) = s.arm_ready();
            self.reported = Some((g, r & wanted));
            return r & wanted;
        }
        let (g, r) = seen(&self.file, wanted, pass);
        // Готовность запоминается и когда её нет: следующий переход «не готов →
        // готов» — фронт.
        let fresh = self.fresh(g, r);
        self.reported = Some((g, r));
        if fresh { r } else { 0 }
    }

    fn register(&mut self, waker: &Waker, pass: &mut Pass) {
        let FileKind::Socket(s) = &self.file.kind else {
            return register(&self.file, waker, pass);
        };
        let now = s.generation();
        let armed = if self.events & EPOLLET != 0 {
            self.reported.map(|(g, _)| g)
        } else {
            self.quiet
        };
        // Просмотр уже взвёл сокет, и с тех пор ничего не менялось: осталось
        // встать в список ждущих, блокировка сети не нужна.
        if armed == Some(now) {
            if self
                .waiting
                .as_ref()
                .is_some_and(|(g, w)| *g == now && w.will_wake(waker))
            {
                return;
            }
            if s.join(waker) == now {
                self.waiting = Some((now, waker.clone()));
                return;
            }
        }
        self.waiting = Some((s.register(waker), waker.clone()));
    }
}

/// Регистрирует waker у объекта, чья готовность может измениться.
pub fn register(file: &OpenFile, waker: &Waker, pass: &mut Pass) {
    match &file.kind {
        FileKind::EventFd(e) => e.waiters.register(waker),
        FileKind::TimerFd(t) => t.waiters().register(waker),
        FileKind::Inotify(i) => i.waiters.register(waker),
        FileKind::Http(i) => crate::gateway::ring3::slot(*i).waiters.register(waker),
        FileKind::Socket(s) => {
            s.register(waker);
        }
        FileKind::Epoll(ep) => {
            if pass.enter(ep).is_some() {
                return;
            }
            ep.waiters.register(waker);
            for i in ep.interests.lock().iter_mut() {
                i.register(waker, pass);
            }
        }
        _ => {}
    }
}

/// Ожидание изменения объектов в цикле «проверить — [`Change::wait`]». Канал
/// и TCP читает и пишет и другое ядро (`super::fast`): изменение между
/// проверкой и подпиской никого бы не разбудило. Поэтому первое ожидание
/// только подписывает и сразу возвращается, чтобы проверить ещё раз, а
/// засыпает второе. Других `await` в цикле быть не должно: такой израсходовал
/// бы пробуждение, пришедшее после подписки.
#[derive(Default)]
pub struct Change {
    armed: bool,
    turn: Option<Turn>,
}

impl Change {
    /// Ожидание `accept`: новое соединение будит один поток ([`Queue`]).
    pub fn in_turn(file: &Arc<OpenFile>) -> Self {
        Self {
            armed: false,
            turn: Some(Turn {
                file: file.clone(),
                waker: None,
            }),
        }
    }

    /// `false` — подписаться не на всё: не хватило кучи ядра ([`Pass::short`]).
    /// Бывает только с epoll среди `files`.
    pub async fn wait(&mut self, files: &[Arc<OpenFile>]) -> bool {
        let mut slept = false;
        core::future::poll_fn(|cx| {
            if slept {
                self.armed = false;
                return core::task::Poll::Ready(true);
            }
            if !self.armed {
                let mut pass = Pass::default();
                match &mut self.turn {
                    Some(turn) => turn.enter(cx.waker()),
                    None => {
                        for f in files {
                            register(f, cx.waker(), &mut pass);
                        }
                    }
                }
                self.armed = true;
                return core::task::Poll::Ready(!pass.short());
            }
            slept = true;
            core::task::Poll::Pending
        })
        .await
    }
}
