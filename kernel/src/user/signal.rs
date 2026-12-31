//! Сигналы: действия (`rt_sigaction`), маски и ожидающие сигналы потоков,
//! доставка обработчику через кадр сигнала, `rt_sigreturn`, `kill`/`tgkill`,
//! `rt_sigsuspend`, `rt_sigtimedwait`, `sigaltstack`, исключения программы как сигналы.
//!
//! Действия — общие для процесса; маска и ожидающие сигналы — у потока, в
//! общей части (`ThreadSig`), чтобы `tgkill` из другого потока мог отметить
//! сигнал и разбудить поток, ждущий в системном вызове.
//!
//! Доставка — перед входом потока в кольцо 3 (`deliver`): на стеке программы
//! (или альтернативном, `SA_ONSTACK`) строится кадр как у Linux x86-64
//! (`rt_sigframe`: адрес возврата `sa_restorer`, `ucontext` с регистрами и
//! маской, `siginfo`, состояние FPU в формате XSAVE/FXSAVE), и поток
//! продолжается с обработчика. `rt_sigreturn` восстанавливает регистры,
//! маску и FPU из кадра (программа может их изменить, как делает обработчик
//! ловушек WebAssembly).
//!
//! Ожидание в системном вызове прерывается сигналом (см. `interrupt`): вызов
//! отвечает `EINTR` или, с `SA_RESTART` (и всегда — если обработчика нет),
//! перезапускается, как в Linux: `rip` назад на инструкцию `syscall`.
//! `epoll_wait`, `poll`, `nanosleep`, `rt_sigsuspend` не перезапускаются.
//!
//! Так работает приостановка потоков сборщиком мусора JavaScriptCore:
//! `tgkill(SIGPWR)`, обработчик сохраняет регистры и ждёт в `rt_sigsuspend`
//! второго `SIGPWR`.

use super::poll::Waiters;
use super::trap::{USER_CS, USER_SS};
use super::uaddr::UserAddr;
use super::{Process, Thread};
use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::Poll;
use wsos_sigframe as sigframe;

pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGSEGV: u32 = 11;
pub const SIGSTOP: u32 = 19;
const NSIG: u32 = 64;

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SA_SIGINFO: u64 = 4;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const MINSIGSTKSZ: u64 = 2048;

/// Коды siginfo: `kill`, `tkill`/`tgkill`, исключения.
const SI_USER: i32 = 0;
const SI_TKILL: i32 = -6;
/// Срок таймера `timer_create`; `si_pid` — его номер.
const SI_TIMER: i32 = -2;
pub const SI_KERNEL: i32 = 0x80;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;
pub const BUS_ADRERR: i32 = 2;
pub const ILL_ILLOPN: i32 = 2;
pub const FPE_INTDIV: i32 = 1;

const EINVAL: i64 = 22;
const EFAULT: i64 = 14;
const ESRCH: i64 = 3;
const EAGAIN: i64 = 11;
const EPERM: i64 = 1;
const ENOMEM: i64 = 12;

fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

/// Сигналы, которые нельзя заблокировать, поймать или игнорировать.
const UNBLOCKABLE: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));

#[derive(Clone, Copy, Default)]
pub struct Action {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// Сведения для siginfo.
#[derive(Clone, Copy, Default)]
pub struct Info {
    pub code: i32,
    pub pid: u32,
    pub addr: u64,
    /// `si_value` таймера (`timer_create`).
    pub value: u64,
}

/// Сигналы, которые по умолчанию игнорируются (SIGCHLD, SIGCONT, SIGURG,
/// SIGWINCH) и останавливающие (без управления заданиями — тоже игнорируются).
fn default_ignored(sig: u32) -> bool {
    matches!(sig, 17 | 18 | 20 | 21 | 22 | 23 | 28)
}

/// Действия сигналов процесса.
pub struct Actions(IrqMutex<[Action; NSIG as usize]>);

impl Actions {
    pub fn new() -> Self {
        Self(IrqMutex::new(
            "signal actions",
            [Action::default(); NSIG as usize],
        ))
    }

    fn get(&self, sig: u32) -> Action {
        self.0.lock()[sig as usize - 1]
    }

    /// Сигнал будет отброшен при отправке (игнорируется).
    fn ignores(&self, sig: u32) -> bool {
        let a = self.get(sig);
        a.handler == SIG_IGN || (a.handler == SIG_DFL && default_ignored(sig))
    }
}

/// Сигнальное состояние потока, доступное другим потокам.
pub struct ThreadSig {
    pub tid: u32,
    mask: AtomicU64,
    pending: AtomicU64,
    /// Из `pending` — посланные процессу, а не этому потоку (`kill`, ядро):
    /// их вправе забрать `rt_sigtimedwait` любого потока.
    shared: AtomicU64,
    /// Сигналы, которых поток сейчас ждёт в `rt_sigtimedwait`.
    wanted: AtomicU64,
    info: IrqMutex<[Info; NSIG as usize]>,
    /// Ждущий в системном вызове поток будится новым сигналом.
    waiters: Waiters,
    /// Вызов, который нельзя повторить (`close` с записью на диск): сигнал
    /// ждёт его конца.
    shielded: AtomicBool,
    /// Вызов, в котором поток сейчас (номер + 1; 0 — в программе), и с
    /// какого времени, мкс ([`super::Process::describe_calls`]).
    call: AtomicU64,
    call_since: AtomicU64,
}

impl ThreadSig {
    pub fn new(tid: u32, mask: u64) -> Arc<Self> {
        Arc::new(Self {
            tid,
            mask: AtomicU64::new(mask & !UNBLOCKABLE),
            pending: AtomicU64::new(0),
            shared: AtomicU64::new(0),
            wanted: AtomicU64::new(0),
            info: IrqMutex::new("signal info", [Info::default(); NSIG as usize]),
            waiters: Waiters::new(),
            shielded: AtomicBool::new(false),
            call: AtomicU64::new(0),
            call_since: AtomicU64::new(0),
        })
    }

    /// Где поток сейчас: номер вызова (`None` — в программе) и сколько мкс.
    pub fn at(&self, now: u64) -> (Option<u64>, u64) {
        let since = self.call_since.load(Ordering::Relaxed);
        let call = self.call.load(Ordering::Relaxed);
        (call.checked_sub(1), now.saturating_sub(since))
    }

    /// Поток вошёл в вызов `nr` или вышел из него (`None`).
    pub fn calling(&self, nr: Option<u64>, now: u64) {
        self.call_since.store(now, Ordering::Relaxed);
        self.call.store(nr.map_or(0, |n| n + 1), Ordering::Relaxed);
    }

    /// Не прерывать идущий вызов сигналами; снимается с его концом.
    pub fn shield(&self, on: bool) {
        self.shielded.store(on, Ordering::Relaxed);
    }

    /// Прервёт ли ожидание вызова ждущий сигнал.
    fn interrupts(&self) -> bool {
        self.deliverable() != 0 && !self.shielded.load(Ordering::Relaxed)
    }

    pub fn mask(&self) -> u64 {
        self.mask.load(Ordering::Relaxed)
    }

    fn set_mask(&self, mask: u64) {
        self.mask.store(mask & !UNBLOCKABLE, Ordering::Relaxed);
    }

    fn post(&self, sig: u32, info: Info) {
        self.info.lock()[sig as usize - 1] = info;
        if matches!(info.code, SI_TKILL | SI_TIMER) {
            self.shared.fetch_and(!bit(sig), Ordering::Relaxed);
        } else {
            self.shared.fetch_or(bit(sig), Ordering::Relaxed);
        }
        self.pending.fetch_or(bit(sig), Ordering::Relaxed);
        self.waiters.wake_all();
    }

    /// Ожидающие незаблокированные сигналы.
    /// Ожидание на другом ядре (`fast`) будится новым сигналом.
    pub fn register_waiter(&self, waker: &core::task::Waker) {
        self.waiters.register(waker);
    }

    pub fn deliverable(&self) -> u64 {
        self.pending.load(Ordering::Relaxed) & !self.mask()
    }

    /// Какой из `ready` забрать первым: посланные потоку — раньше посланных
    /// процессу, среди них — меньший номер (`dequeue_signal` в Linux).
    fn first(&self, ready: u64) -> u32 {
        let own = ready & !self.shared.load(Ordering::Relaxed);
        (if own != 0 { own } else { ready }).trailing_zeros() + 1
    }

    fn take(&self, sig: u32) -> Info {
        self.pending.fetch_and(!bit(sig), Ordering::Relaxed);
        self.info.lock()[sig as usize - 1]
    }
}

/// Альтернативный стек сигналов потока (`sigaltstack`), `wsos_sigframe`.
pub use wsos_sigframe::AltStack;

/// Готова, когда ожидание потока в системном вызове нужно прервать: процесс
/// завершается или пришёл незаблокированный сигнал.
pub fn interrupt<'a>(sig: &'a ThreadSig, proc: &'a Process) -> impl Future<Output = ()> + 'a {
    poll_fn(move |cx| {
        if proc.exiting() || sig.interrupts() {
            return Poll::Ready(());
        }
        sig.waiters.register(cx.waker());
        proc.register_exit(cx.waker());
        if proc.exiting() || sig.interrupts() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
}

/// Вызовы, которые после обработчика не перезапускаются даже с SA_RESTART
/// (как в Linux): ожидание событий, сна и сигнала.
fn restartable(nr: u64) -> bool {
    !matches!(
        nr,
        7 | 23 | 232 | 270 | 271 | 281 | 441 // poll, select, epoll_wait, pselect6, ppoll, epoll_pwait, epoll_pwait2
            | 35 | 230 // nanosleep, clock_nanosleep
            | 34 | 130 | 128 // pause, rt_sigsuspend, rt_sigtimedwait
    )
}

/// Перезапуск прерванного вызова: снова выполнить инструкцию `syscall`.
fn restart(t: &mut Thread, nr: u64) {
    t.ctx.rip -= 2;
    t.ctx.gprs.rax = nr;
}

/// Доставляет ожидающий сигнал перед входом в кольцо 3. `Err(sig)` — сигнал
/// с действием по умолчанию «завершить процесс» (или кадр не записать).
/// Кадры — для всех, кого пускает маска, один поверх другого, как в Linux:
/// маска `ppoll` и `sigsuspend` открывает и те, что после возврата первого
/// обработчика снова закрыты.
pub fn deliver(t: &mut Thread) -> Result<(), u32> {
    loop {
        let ready = t.sig.deliverable();
        if ready == 0 {
            // Прерванный вызов без обработчика перезапускается.
            if let Some(nr) = t.interrupted.take() {
                restart(t, nr);
            }
            return Ok(());
        }
        let sig = t.sig.first(ready);
        let info = t.sig.take(sig);
        let action = t.proc.actions.get(sig);
        match action.handler {
            SIG_IGN => continue,
            SIG_DFL if default_ignored(sig) => continue,
            SIG_DFL => return Err(sig),
            _ => {}
        }
        if let Some(nr) = t.interrupted.take()
            && (action.flags & SA_RESTART != 0 && restartable(nr)
                || nr == 202 && super::pi::restarts(t.ctx.gprs.rsi as u32))
        {
            restart(t, nr);
        }
        // иначе rax уже -EINTR (см. run_thread)
        setup_frame(t, sig, info, action, None).map_err(|()| SIGSEGV)?;
    }
}

/// Исключение программы как сигнал: `true`, если у сигнала есть обработчик
/// и он не заблокирован — кадр построен; иначе процесс завершается.
pub fn fault(t: &mut Thread, sig: u32, info: Info, trapno: u64, err: u64, cr2: u64) -> bool {
    let action = t.proc.actions.get(sig);
    if action.handler == SIG_DFL || action.handler == SIG_IGN || t.sig.mask() & bit(sig) != 0 {
        return false;
    }
    setup_frame(t, sig, info, action, Some((trapno, err, cr2))).is_ok()
}

/// Строит кадр сигнала (`wsos_sigframe`) на стеке программы или
/// альтернативном стеке и переводит поток в обработчик.
fn setup_frame(
    t: &mut Thread,
    sig: u32,
    info: Info,
    action: Action,
    fault: Option<(u64, u64, u64)>,
) -> Result<(), ()> {
    if action.restorer == 0 {
        return Err(()); // x86-64: без SA_RESTORER возвращаться некуда
    }
    // Адрес обработчика уходит в rip и возвращается через iretq: адрес вне
    // нижней половины дал бы #GP в кольце 0. Как в Linux, rt_sigaction его не
    // проверяет, а доставка завершает процесс по SIGSEGV.
    let handler = UserAddr::new(action.handler).ok_or(())?;
    let tid = u64::from(t.tid);
    let mut fp_area = t.fpu.snapshot(tid).ok_or(())?;
    let ctx = t.ctx;
    let alt = t.altstack;
    let nested = alt.contains(ctx.rsp);
    let alt_top =
        (action.flags & SA_ONSTACK != 0 && !alt.disabled() && !nested).then(|| alt.top());
    let floor = if nested || alt_top.is_some() { alt.sp() } else { 0 };
    let place = sigframe::place(ctx.rsp, alt_top, floor, fp_area.len()).ok_or(())?;
    let xsave = super::fpu::xsave_mask();
    sigframe::mark_xstate(&mut fp_area, xsave);

    let g = &ctx.gprs;
    let regs = sigframe::Regs([
        g.r8, g.r9, g.r10, g.r11, g.r12, g.r13, g.r14, g.r15, g.rdi, g.rsi, g.rbp, g.rbx, g.rdx,
        g.rax, g.rcx, ctx.rsp, ctx.rip, ctx.rflags,
    ]);
    let b = sigframe::encode(&sigframe::Frame {
        restorer: action.restorer,
        xstate: xsave != 0,
        altstack: alt,
        regs,
        cs: USER_CS as u16,
        ss: USER_SS as u16,
        fault: fault.unwrap_or((0, 0, 0)),
        mask: t.sig.mask(),
        fp_addr: place.fp_addr,
        restore_mask: t.saved_mask.take().unwrap_or(t.sig.mask()),
        sig,
        code: info.code,
        addr_or_pid: if fault.is_some() {
            info.addr
        } else {
            u64::from(info.pid)
        },
        value: info.value,
    });
    {
        let mut space = t.proc.space.lock();
        space.write(place.fp_addr, &fp_area).map_err(|_| ())?;
        space.write(place.frame, &b).map_err(|_| ())?;
    }
    let frame = place.frame;
    t.fpu.reset(tid);
    t.ctx.rsp = frame;
    t.ctx.rip = handler.get();
    t.ctx.gprs.rdi = u64::from(sig);
    t.ctx.gprs.rsi = frame + sigframe::INFO_OFF as u64;
    t.ctx.gprs.rdx = frame + sigframe::UC_OFF as u64;
    t.ctx.gprs.rax = 0;
    t.ctx.rflags &= !(0x400 | 0x100 | 0x4_0000); // DF, TF, AC
    let mut mask = t.sig.mask() | action.mask;
    if action.flags & SA_NODEFER == 0 {
        mask |= bit(sig);
    }
    t.sig.set_mask(mask);
    if action.flags & SA_RESETHAND != 0 {
        t.proc.actions.0.lock()[sig as usize - 1] = Action::default();
    }
    let _ = SA_SIGINFO; // обработчик всегда получает siginfo и ucontext
    Ok(())
}

/// rt_sigreturn: регистры, маска и FPU из кадра (`wsos_sigframe::decode`:
/// rip только в нижней половине, RFLAGS — только флаги программы). Возвращает rax.
pub fn sigreturn(t: &mut Thread) -> Result<i64, ()> {
    let mut b = [0u8; sigframe::UC_SIZE];
    t.proc
        .space
        .lock()
        .read(t.ctx.rsp, &mut b)
        .map_err(|_| ())?;
    let r = sigframe::decode(&b).ok_or(())?;
    let v = r.regs.0;
    let g = &mut t.ctx.gprs;
    (g.r8, g.r9, g.r10, g.r11, g.r12, g.r13, g.r14, g.r15) =
        (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
    (g.rdi, g.rsi, g.rbp, g.rbx, g.rdx, g.rax, g.rcx) =
        (v[8], v[9], v[10], v[11], v[12], v[13], v[14]);
    t.ctx.rsp = v[sigframe::Regs::RSP];
    t.ctx.rip = v[sigframe::Regs::RIP];
    t.ctx.rflags = v[sigframe::Regs::RFLAGS];
    t.sig.set_mask(r.mask);
    if r.fp_addr != 0 {
        let mut space = t.proc.space.lock();
        t.fpu
            .load(u64::from(t.tid), |area| space.read(r.fp_addr, area).map_err(|_| ()))?;
    }
    t.interrupted = None;
    Ok(t.ctx.gprs.rax as i64)
}

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}

// --- Системные вызовы ----------------------------------------------------

pub fn valid(sig: u64) -> bool {
    (1..=u64::from(NSIG)).contains(&sig)
}

/// rt_sigaction: struct kernel_sigaction { handler, flags, restorer, mask }.
pub fn sigaction(t: &mut Thread, sig: u64, act: u64, oact: u64) -> i64 {
    if !valid(sig) {
        return -EINVAL;
    }
    let sig = sig as u32;
    let old = t.proc.actions.get(sig);
    if act != 0 {
        if sig == SIGKILL || sig == SIGSTOP {
            return -EINVAL;
        }
        let mut b = [0u8; 32];
        if t.proc.space.lock().read(act, &mut b).is_err() {
            return -EFAULT;
        }
        let v = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        let new = Action {
            handler: v(0),
            flags: v(1),
            restorer: v(2),
            mask: v(3) & !UNBLOCKABLE,
        };
        t.proc.actions.0.lock()[sig as usize - 1] = new;
        // Ставший игнорируемым сигнал отбрасывается у всех потоков.
        if t.proc.actions.ignores(sig) {
            for th in t.proc.threads.lock().iter() {
                th.pending.fetch_and(!bit(sig), Ordering::Relaxed);
            }
        }
    }
    if oact != 0 {
        let mut b = [0u8; 32];
        for (i, v) in [old.handler, old.flags, old.restorer, old.mask]
            .iter()
            .enumerate()
        {
            put(&mut b, i * 8, &v.to_le_bytes());
        }
        if t.proc.space.lock().write(oact, &b).is_err() {
            return -EFAULT;
        }
    }
    0
}

/// rt_sigprocmask: SIG_BLOCK (0), SIG_UNBLOCK (1), SIG_SETMASK (2).
pub fn sigprocmask(t: &mut Thread, how: u64, set: u64, oset: u64) -> i64 {
    let old = t.sig.mask();
    if set != 0 {
        let mut b = [0u8; 8];
        if t.proc.space.lock().read(set, &mut b).is_err() {
            return -EFAULT;
        }
        let s = u64::from_le_bytes(b);
        let new = match how {
            0 => old | s,
            1 => old & !s,
            2 => s,
            _ => return -EINVAL,
        };
        t.sig.set_mask(new);
    }
    if oset != 0 && t.proc.space.lock().write(oset, &old.to_le_bytes()).is_err() {
        return -EFAULT;
    }
    0
}

pub fn sigpending(t: &mut Thread, set: u64) -> i64 {
    // Посланные процессу видны любому потоку, у кого бы они ни лежали.
    let shared = t.proc.threads.lock().iter().fold(0, |all, th| {
        all | (th.pending.load(Ordering::Relaxed) & th.shared.load(Ordering::Relaxed))
    });
    let p = (t.sig.pending.load(Ordering::Relaxed) | shared) & t.sig.mask();
    if t.proc.space.lock().write(set, &p.to_le_bytes()).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// sigaltstack: stack_t { ss_sp, ss_flags (i32), ss_size }.
pub fn sigaltstack(t: &mut Thread, ss: u64, oss: u64) -> i64 {
    let on = t.altstack.contains(t.ctx.rsp);
    if oss != 0 {
        let mut b = [0u8; 24];
        let flags = t.altstack.flags(t.ctx.rsp);
        put(&mut b, 0, &t.altstack.sp().to_le_bytes());
        put(&mut b, 8, &flags.to_le_bytes());
        put(&mut b, 16, &t.altstack.size().to_le_bytes());
        if t.proc.space.lock().write(oss, &b).is_err() {
            return -EFAULT;
        }
    }
    if ss != 0 {
        if on {
            return -EPERM;
        }
        let mut b = [0u8; 24];
        if t.proc.space.lock().read(ss, &mut b).is_err() {
            return -EFAULT;
        }
        let sp = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let flags = u32::from_le_bytes(b[8..12].try_into().unwrap());
        let size = u64::from_le_bytes(b[16..24].try_into().unwrap());
        if flags & SS_DISABLE != 0 {
            t.altstack = AltStack::none();
        } else if flags & !SS_ONSTACK != 0 {
            return -EINVAL;
        } else if size < MINSIGSTKSZ {
            return -ENOMEM;
        } else {
            // Стек целиком в нижней половине: иначе кадр сигнала строился бы
            // по завёрнутому адресу.
            let Some(alt) = AltStack::new(sp, size) else {
                return -EINVAL;
            };
            t.altstack = alt;
        }
    }
    0
}

/// Поток для сигнала процессу: у которого он не заблокирован или который
/// ждёт его в `rt_sigtimedwait`, иначе главный (останется ожидающим).
fn pick(threads: &[Arc<ThreadSig>], sig: u32) -> Option<Arc<ThreadSig>> {
    let takes = |th: &&Arc<ThreadSig>| {
        th.mask() & bit(sig) == 0 || th.wanted.load(Ordering::Relaxed) & bit(sig) != 0
    };
    threads.iter().find(takes).or(threads.first()).cloned()
}

/// Отправка сигнала потоку процесса.
fn send(proc: &Process, target: &ThreadSig, sig: u32, info: Info) {
    if sig == SIGKILL {
        proc.exit_group(128 + SIGKILL as i32);
        return;
    }
    // Игнорируемый незаблокированный сигнал отбрасывается сразу.
    if proc.actions.ignores(sig) && target.mask() & bit(sig) == 0 {
        return;
    }
    target.post(sig, info);
}

/// Сигнал процессу от ядра (`SIGHUP` терминатору TLS: перечитать набор
/// сертификатов, этап 14). Поток — как у `kill`: у которого сигнал не
/// заблокирован, иначе главный.
pub fn post_kernel(proc: &Process, sig: u32) {
    if !valid(u64::from(sig)) {
        return;
    }
    let info = Info {
        code: SI_KERNEL,
        pid: 0,
        addr: 0,
        value: 0,
    };
    let target = {
        let threads = proc.threads.lock();
        pick(&threads, sig)
    };
    if let Some(th) = target {
        send(proc, &th, sig, info);
    }
}

/// Сигнал потоку от его таймера `id` (`timer_create`).
pub fn post_timer(proc: &Process, thread: &ThreadSig, sig: u32, id: u32, value: u64) {
    let info = Info {
        code: SI_TIMER,
        pid: id,
        addr: 0,
        value,
    };
    send(proc, thread, sig, info);
}

/// kill: сигнал процессу (свой pid, 0 или -1 — свой процесс; других нет).
pub fn kill(t: &mut Thread, pid: i64, sig: u64) -> i64 {
    if sig != 0 && !valid(sig) {
        return -EINVAL;
    }
    if !(pid == i64::from(t.proc.pid) || pid == 0 || pid == -1) {
        return -ESRCH;
    }
    if sig == 0 {
        return 0;
    }
    let sig = sig as u32;
    let info = Info {
        code: SI_USER,
        pid: t.proc.pid,
        addr: 0,
        value: 0,
    };
    // Поток, у которого сигнал не заблокирован; иначе — главный.
    let target = {
        let threads = t.proc.threads.lock();
        pick(&threads, sig)
    };
    if let Some(th) = target {
        send(&t.proc, &th, sig, info);
    }
    0
}

/// tgkill(tgid, tid, sig) и tkill(tid, sig) (`tgid == None`).
pub fn tgkill(t: &mut Thread, tgid: Option<i64>, tid: i64, sig: u64) -> i64 {
    if (sig != 0 && !valid(sig)) || tid <= 0 {
        return -EINVAL;
    }
    if tgid.is_some_and(|g| g != i64::from(t.proc.pid)) {
        return -ESRCH;
    }
    let target = t
        .proc
        .threads
        .lock()
        .iter()
        .find(|th| i64::from(th.tid) == tid)
        .cloned();
    let Some(th) = target else { return -ESRCH };
    if sig != 0 {
        send(
            &t.proc,
            &th,
            sig as u32,
            Info {
                code: SI_TKILL,
                pid: t.proc.pid,
                addr: 0,
                value: 0,
            },
        );
    }
    0
}

/// rt_sigsuspend: временная маска и ожидание сигнала с обработчиком. Вызов
/// прерывается сигналом (`interrupt`) и отвечает EINTR; прежняя маска
/// возвращается через кадр сигнала (`saved_mask`).
pub async fn sigsuspend(t: &mut Thread, set: u64) -> i64 {
    if let Err(e) = wait_mask(t, set) {
        return e;
    }
    core::future::pending::<()>().await;
    unreachable!()
}

/// Маска сигналов на время ожидания (`rt_sigsuspend`, `pselect6`) — из
/// памяти программы. Прерванный вызов возвращает прежнюю через кадр сигнала,
/// дождавшийся — [`unwait_mask`].
pub fn wait_mask(t: &mut Thread, set: u64) -> Result<(), i64> {
    let mut b = [0u8; 8];
    if t.proc.space.lock().read(set, &mut b).is_err() {
        return Err(-EFAULT);
    }
    // При перезапуске (сигнал без обработчика) прежняя маска уже сохранена.
    if t.saved_mask.is_none() {
        t.saved_mask = Some(t.sig.mask());
    }
    t.sig.set_mask(u64::from_le_bytes(b));
    Ok(())
}

pub fn unwait_mask(t: &mut Thread) {
    if let Some(mask) = t.saved_mask.take() {
        t.sig.set_mask(mask);
    }
}

/// [`wait_mask`] по паре аргументов вызова: NULL — маска прежняя.
pub fn wait_mask_arg(t: &mut Thread, set: u64, size: u64) -> Result<(), i64> {
    match (set, size) {
        (0, _) => Ok(()),
        (_, 8) => wait_mask(t, set),
        _ => Err(-EINVAL),
    }
}

/// Конец ожидания `ppoll` и `pselect6`. Срок вышел (`r` = 0), а новая маска
/// открыла ждущий сигнал — вызов прерван им, как в Linux, хотя бы срок был 0.
pub async fn end_masked(t: &mut Thread, r: i64) -> i64 {
    if r == 0 && t.saved_mask.is_some() && t.sig.interrupts() {
        core::future::pending::<()>().await;
    }
    unwait_mask(t);
    r
}

/// Снимает отметку «ждёт сигналов», чем бы ожидание ни кончилось: прерванный
/// вызов просто бросает будущее.
struct Wanted(Arc<ThreadSig>);

impl Drop for Wanted {
    fn drop(&mut self) {
        self.0.wanted.store(0, Ordering::Relaxed);
    }
}

/// Забирает ожидающий сигнал из `set`: свой или посланный процессу и
/// лежащий у другого потока.
fn claim(proc: &Process, own: &Arc<ThreadSig>, set: u64) -> Option<(u32, Info)> {
    let take = |th: &ThreadSig, from: u64| {
        let ready = from & set;
        (ready != 0).then(|| {
            let sig = th.first(ready);
            (sig, th.take(sig))
        })
    };
    if let Some(got) = take(own, own.pending.load(Ordering::Relaxed)) {
        return Some(got);
    }
    let threads = proc.threads.lock();
    threads.iter().find_map(|th| {
        let shared = th.shared.load(Ordering::Relaxed);
        take(th, th.pending.load(Ordering::Relaxed) & shared)
    })
}

/// rt_sigtimedwait (`sigwait`, `sigwaitinfo`): ждёт сигнал из набора и
/// забирает его без обработчика. Так поток сигналов MariaDB узнаёт о
/// `SIGTERM`. Срок вышел — EAGAIN, `None` — без срока.
pub async fn sigtimedwait(t: &mut Thread, set: u64, info: u64, limit_us: Option<u64>) -> i64 {
    let mut b = [0u8; 8];
    if t.proc.space.lock().read(set, &mut b).is_err() {
        return -EFAULT;
    }
    let set = u64::from_le_bytes(b) & !UNBLOCKABLE;
    let own = t.sig.clone();
    let got = {
        let proc = &t.proc;
        // Отметка — до первой проверки: сигнал, посланный между ними, придёт
        // уже этому потоку.
        own.wanted.store(set, Ordering::Relaxed);
        let _wanted = Wanted(own.clone());
        let wait = poll_fn(|cx| {
            if let Some(got) = claim(proc, &own, set) {
                return Poll::Ready(got);
            }
            own.waiters.register(cx.waker());
            match claim(proc, &own, set) {
                Some(got) => Poll::Ready(got),
                None => Poll::Pending,
            }
        });
        match limit_us {
            None => Some(wait.await),
            Some(us) => {
                use embassy_futures::select::{Either, select};
                let until = crate::time::uptime_us().saturating_add(us);
                match select(wait, crate::timer::sleep_until(until)).await {
                    Either::First(got) => Some(got),
                    Either::Second(()) => None,
                }
            }
        }
    };
    let Some((sig, from)) = got else {
        return -EAGAIN;
    };
    if info != 0 {
        // siginfo_t: si_signo, si_errno, si_code, с 16-го байта — pid и uid.
        let mut b = [0u8; 128];
        put(&mut b, 0, &sig.to_le_bytes());
        put(&mut b, 8, &from.code.to_le_bytes());
        put(&mut b, 16, &from.pid.to_le_bytes());
        put(&mut b, 24, &from.value.to_le_bytes());
        if t.proc.space.lock().write(info, &b).is_err() {
            return -EFAULT;
        }
    }
    i64::from(sig)
}

/// Список сигнальных состояний потоков процесса.
pub type ThreadList = IrqMutex<Vec<Arc<ThreadSig>>>;
