//! Кооперативный исполнитель задач с пробуждением через `Waker`.
//!
//! Задача опрашивается, только когда её разбудили: сокет smoltcp (фича
//! `async`), таймер (`timer`), завершение команды диска (`ahci::poll`) или
//! очередь соединений (`tcp::maintain`). Каждая итерация обслуживает сеть и
//! источники событий, затем опрашивает разбуженные задачи. Если разбуженных
//! нет, CPU останавливается инструкцией `hlt` до прерывания: таймера APIC
//! (1 кГц), MSI диска или сетевой карты. Лог выводится из буфера частями, см. `serial`. Прерывания в коде ядра разрешены; общие данные
//! защищены `IrqMutex`.

use crate::sync::IrqMutex;
use crate::user::cpu::CpuBudget;
use crate::{ahci, metrics, net, serial, time, timer};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use x86_64::instructions::interrupts;

/// Активное ожидание CPU 0 за раз с картой, которая не будит из `hlt`
/// (см. `net::busy`), мкс.
const BUSY_POLL_US: u64 = 1_000;
/// То же перед `hlt`, из которого карта разбудит: под нагрузкой следующий кадр
/// приходит раньше, и сон с прерыванием обошлись бы дороже.
/// `WSOS_NET_SPIN_US=N` при сборке — другое значение (замеры).
const SPIN_US: u64 = match option_env!("WSOS_NET_SPIN_US") {
    Some(s) => crate::smp::parse_u64(s),
    None => 50,
};

/// Дольше CPU 0 без прерываний не спит, мкс: что бы ни ждало опроса без срока,
/// оно опоздает не больше чем на столько.
const NAP_US: u64 = match option_env!("WSOS_NAP_US") {
    Some(s) => crate::smp::parse_u64(s),
    None => 10_000,
};
/// Сон короче — обычный тик: перестановка таймера стоит двух выходов в гипервизор.
const NAP_MIN_US: u64 = 2_000;

/// Задачи, которые надо опросить.
static READY: IrqMutex<VecDeque<TaskId>> = IrqMutex::new("ready queue", VecDeque::new());

/// Место задачи в таблице и номер её рождения: место занимают снова, а запись
/// в очереди от прежней задачи новой не касается.
type TaskId = (usize, u64);

struct TaskWaker {
    id: TaskId,
    /// Задача завершилась: будить некого.
    finished: AtomicBool,
    /// Задача уже стоит в очереди READY (у завершившейся — навсегда).
    scheduled: AtomicBool,
    /// Программа потока: от пробуждения до опроса он ждёт CPU 0
    /// (`user::pressure`).
    program: Option<Arc<CpuBudget>>,
}

impl TaskWaker {
    /// Задача ждёт CPU 0 (`true`) или дождалась.
    fn waits(&self, on: bool) {
        if crate::user::pressure::ENABLED
            && let Some(p) = &self.program
        {
            let now = time::uptime_us();
            if on {
                p.pressure.cpu.enter(now);
            } else {
                p.pressure.cpu.leave(now);
            }
        }
    }
}

/// Таблица функций, по которой узнают `Waker` задачи исполнителя.
static TASK_VTABLE: core::sync::atomic::AtomicPtr<core::task::RawWakerVTable> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Завершилась ли задача, которую будит `waker`: её подписки больше никому не
/// нужны. О `Waker` не от исполнителя ответ — `false`.
pub fn finished(waker: &Waker) -> bool {
    // SAFETY: указатель — нулевой или на статическую таблицу (`spawn_boxed`).
    let Some(known) = (unsafe { TASK_VTABLE.load(Ordering::Acquire).as_ref() }) else {
        return false;
    };
    // SAFETY: таблица — от `Arc<TaskWaker>`, её функции есть только у него:
    // данные указывают на `TaskWaker`, живой, пока жив `waker`.
    waker.vtable() == known
        && unsafe { &*waker.data().cast::<TaskWaker>() }.finished.load(Ordering::Acquire)
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // Отметка — до постановки: иначе опрос или конец задачи снял бы её
        // раньше, чем она появилась.
        self.waits(true);
        if self.scheduled.swap(true, Ordering::AcqRel) {
            self.waits(false);
        } else {
            READY.lock().push_back(self.id);
            // Разбудили с другого ядра (системный вызов программы там,
            // `user::fast`): CPU 0 может спать или выполнять программу.
            if crate::smp::on_ap() {
                crate::smp::notify_bsp();
            }
        }
    }
}

struct Task {
    future: Pin<Box<dyn Future<Output = ()>>>,
    waker: Arc<TaskWaker>,
    /// Поток программы долго считает и не ждал ([`behind`]).
    behind: bool,
}

/// Отметка [`behind`] задачи, которую исполнитель опрашивает сейчас.
static BEHIND: AtomicBool = AtomicBool::new(false);

/// Поток, чью задачу опрашивают, долго считает и не ждал: следующий его заход —
/// после всех проснувшихся. Зовётся из опроса задачи.
pub fn behind() {
    BEHIND.store(true, Ordering::Relaxed);
}

/// Считающие потоки ([`behind`]) получают CPU 0, когда больше делать нечего:
/// запрос проходит несколько задач подряд, и по куску на каждом шаге он ждал
/// бы 7 мс вместо 1. Но если остальным работы хватает на всё время, считающим
/// достаётся [`BATCH_US`] не реже чем раз в столько, мкс: без этого поток
/// запросов к соседу остановил бы их совсем.
const STARVE_US: u64 = 4_000;
/// Столько времени CPU 0 считается полученным куском, мкс.
const BATCH_US: u64 = 500;
/// Заход считающего потока стоит программе не меньше, мкс: круг исполнителя
/// ради одного `sched_yield` дороже самого вызова.
const BATCH_MIN_US: u64 = 50;

/// Источники событий в `service_sources`, в порядке обслуживания.
const SOURCES: usize = 4;
const SOURCE_NAMES: [&str; SOURCES] = ["net", "maintain", "timers", "ahci"];

/// Итерация дольше этого порога выводится в лог с разбивкой по частям.
const SLOW_LOOP_US: u64 = 10_000;
/// Сеть и таймеры посреди круга задач — не реже, мкс (П12).
/// `WSOS_SERVICE_US=N` при сборке — другое значение (замеры).
const SERVICE_EVERY_US: u64 = match option_env!("WSOS_SERVICE_US") {
    Some(s) => crate::smp::parse_u64(s),
    None => 2_000,
};
/// Не больше одной такой строки в секунду.
const SLOW_LOOP_LOG_PERIOD_US: u64 = 1_000_000;

/// Окно, за которое считается доля простоя CPU.
const IDLE_WINDOW_US: u64 = 1_000_000;

pub struct Executor {
    tasks: Vec<Option<Task>>,
    /// Свободные места в `tasks` (после завершившихся задач): новая задача
    /// не ищет место обходом тысяч задач.
    free: Vec<usize>,
    /// Очередь готовых задач текущей итерации: меняется местами с
    /// [`READY`], а не забирается из неё — ёмкость обеих переживает
    /// итерацию, и ни очередь, ни постановка в неё не выделяют память.
    ready: VecDeque<TaskId>,
    /// Потоки программ, чья доля круга кончилась
    /// ([`CpuBudget::turn_over`]): они первые в следующем.
    later: Vec<TaskId>,
    /// Считающие потоки этого круга ([`behind`]).
    batch: VecDeque<TaskId>,
    /// Сколько получила программа, чей считающий поток шёл последним
    /// (`CpuBudget::batch_us`).
    floor: u64,
    /// Когда считающие потоки получили последний кусок ([`BATCH_US`]) или их
    /// не было, мкс, и сколько они набрали с тех пор.
    fed: u64,
    fed_us: u64,
    /// Сколько задач уже родилось.
    born: u64,
}

/// Ёмкость очереди готовых, которую исполнитель держит после всплеска.
const READY_KEEP: usize = 1024;

/// Задачи, запущенные изнутри других задач (поток создаёт поток через
/// `clone`): исполнитель забирает их в начале каждой итерации.
static SPAWNED: IrqMutex<Vec<Spawned>> = IrqMutex::new("spawn queue", Vec::new());

/// Сколько раз CPU 0 оставался без дела: засыпал или ждал, опрашивая сеть.
static WAITS: AtomicU64 = AtomicU64::new(0);

struct Spawned {
    future: Pin<Box<dyn Future<Output = ()>>>,
    program: Option<Arc<CpuBudget>>,
    /// [`WAITS`] при запуске; `None` — запустило другое ядро: оно могло успеть
    /// между последней проверкой и `hlt`, и разбудит прерыванием.
    waits: Option<u64>,
}

impl Spawned {
    fn new(future: Pin<Box<dyn Future<Output = ()>>>, program: Option<Arc<CpuBudget>>) -> Self {
        let waits = (!crate::smp::on_ap()).then(|| WAITS.load(Ordering::Relaxed));
        Self { future, program, waits }
    }
}

/// Есть что опросить: разбуженная задача или новая. Без проверки новых CPU 0
/// засыпал, и обработчик принятого соединения начинал работу только с
/// тиком таймера.
fn has_tasks() -> bool {
    !READY.lock().is_empty() || !SPAWNED.lock().is_empty()
}

// SAFETY: футуры ядра не Send, но с CPU 0 не уходят: [`spawn`] проверяет, что
// вызвана на нём, а забирает, опрашивает и удаляет задачи только исполнитель,
// он тоже на CPU 0.
unsafe impl Send for Spawned {}

/// Запускает задачу из кода, у которого нет доступа к исполнителю. Только на
/// CPU 0 (см. `Send` у [`Spawned`]); другие ядра отдают ему работу сами, как
/// `user::fast::drain`.
pub fn spawn(future: impl Future<Output = ()> + 'static) {
    spawn_boxed(Box::pin(future), None);
}

/// Задача потока программы со счётом `program`.
pub fn spawn_for(program: Arc<CpuBudget>, future: impl Future<Output = ()> + 'static) {
    spawn_boxed(Box::pin(future), Some(program));
}

fn spawn_boxed(future: Pin<Box<dyn Future<Output = ()>>>, program: Option<Arc<CpuBudget>>) {
    assert!(!crate::smp::on_ap(), "executor::spawn is CPU 0 only");
    SPAWNED.lock().push(Spawned::new(future, program));
}

/// Исполнитель запущен: задачи из [`SPAWNED`] выполняются.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Как [`spawn`], с любого ядра: такую задачу можно передать другому.
pub fn spawn_from_any(future: impl Future<Output = ()> + Send + 'static) {
    SPAWNED.lock().push(Spawned::new(Box::pin(future), None));
    crate::smp::notify_bsp();
}

/// Выполняет `f` отдельной задачей и ждёт результата. Если ждущего
/// отменят (обрыв сеанса SSH во время команды консоли), операция всё равно
/// дойдёт до конца: откат и запись на том не останутся на полпути.
/// Так же — прямой запрос к диску из задачи, которую могут отменить:
/// брошенный, он ждёт ответа на месте, вместе со всем ядром.
///
/// До запуска исполнителя ([`block_on`]) задачу никто не начал бы, а отменить
/// ждущего некому: `f` идёт на месте.
pub async fn detached<T: 'static>(f: impl Future<Output = T> + 'static) -> T {
    if !RUNNING.load(Ordering::Relaxed) {
        return f.await;
    }
    let cell: Arc<IrqMutex<(Option<T>, Option<core::task::Waker>)>> =
        Arc::new(IrqMutex::new("detached result", (None, None)));
    let done = cell.clone();
    spawn(async move {
        let r = f.await;
        let w = {
            let mut s = done.lock();
            s.0 = Some(r);
            s.1.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    });
    core::future::poll_fn(|cx| {
        let mut s = cell.lock();
        match s.0.take() {
            Some(r) => core::task::Poll::Ready(r),
            None => {
                s.1 = Some(cx.waker().clone());
                core::task::Poll::Pending
            }
        }
    })
    .await
}

impl Executor {
    pub fn new() -> Self {
        Self {
            tasks: Vec::new(),
            free: Vec::new(),
            ready: VecDeque::new(),
            later: Vec::new(),
            batch: VecDeque::new(),
            floor: 0,
            fed: 0,
            fed_us: 0,
            born: 0,
        }
    }

    pub fn spawn(&mut self, future: impl Future<Output = ()> + 'static) {
        self.spawn_boxed(Box::pin(future), None);
    }

    /// Занимает свободное место в таблице задач (после завершившейся) или новое.
    fn spawn_boxed(
        &mut self,
        future: Pin<Box<dyn Future<Output = ()>>>,
        program: Option<Arc<CpuBudget>>,
    ) {
        let id = self.free.pop().unwrap_or(self.tasks.len());
        self.born += 1;
        let waker = Arc::new(TaskWaker {
            id: (id, self.born),
            finished: AtomicBool::new(false),
            scheduled: AtomicBool::new(false),
            program,
        });
        let vtable = core::ptr::from_ref(Waker::from(waker.clone()).vtable());
        TASK_VTABLE.store(vtable.cast_mut(), Ordering::Release);
        waker.wake_by_ref();
        let task = Some(Task { future, waker, behind: false });
        if id == self.tasks.len() {
            self.tasks.push(task);
        } else {
            self.tasks[id] = task;
        }
    }

    /// Следующий считающий поток: той программы, которая получила меньше
    /// времени, а её потоки — по очереди. Иначе сотня потоков одной программы
    /// держала бы соседа с одним. По числу заходов делить нельзя: один идёт до
    /// тика, другой кончается раньше, на `sched_yield` — сразу.
    ///
    /// `None` — их нет или сейчас не их время ([`STARVE_US`]).
    fn next_batch(&mut self, now: u64) -> Option<TaskId> {
        if self.batch.is_empty() {
            (self.fed, self.fed_us) = (now, 0);
            return None;
        }
        // Голодный кусок событиями не прерывается: иначе частые кадры
        // оставили бы от него ничего.
        let hungry = now.saturating_sub(self.fed) >= STARVE_US;
        if !hungry && (!self.later.is_empty() || has_tasks() || !quiet()) {
            return None;
        }
        let got = |id: &TaskId| {
            let task = self.tasks.get(id.0).and_then(Option::as_ref);
            let program = task.and_then(|t| t.waker.program.as_ref());
            program.map_or(self.floor, |p| p.batch_us(self.floor))
        };
        // Из равных — первый в очереди.
        let (at, us) = self.batch.iter().map(got).enumerate().min_by_key(|&(_, us)| us)?;
        self.floor = us;
        self.batch.remove(at)
    }

    /// Обслуживает сеть и источники событий: они будят ждущие задачи.
    /// Время каждого источника прибавляется к `spent` (для разбора медленных итераций).
    fn service_sources(spent: &mut [u64; SOURCES]) {
        let mut t = time::uptime_us();
        let mut step = |i: usize| {
            let now = time::uptime_us();
            spent[i] += now - t;
            t = now;
        };
        net::poll_if_needed();
        step(0);
        net::tcp::maintain();
        step(1);
        timer::fire_expired();
        step(2);
        ahci::poll();
        #[cfg(feature = "vmbus")]
        crate::vmbus::poll();
        crate::blk::poll();
        crate::nvme::poll_interrupt();
        crate::smp::poll();
        step(3);
    }

    pub fn run(mut self) -> ! {
        RUNNING.store(true, Ordering::Relaxed);
        serial::start_buffering();
        interrupts::enable();
        #[cfg(feature = "drv-gve")]
        crate::gve::enable_runtime_irqs();
        let mut window_start = time::uptime_us();
        let mut halted_us = 0;
        let mut last_slow_log = 0;
        let mut turn = 0u64;
        loop {
            turn += 1;
            let start = time::uptime_us();
            crate::watchdog::beat(start);
            let ticks_start = metrics::TIMER_TICKS.get();
            let mut spent = [0u64; SOURCES];
            let mut tasks_us = 0;
            let mut polls = 0u64;
            let mut slowest = (0usize, 0u64);
            Self::service_sources(&mut spent);
            crate::smp::clear_remote_wake();
            crate::user::fast_drain();

            let spawned = core::mem::take(&mut *SPAWNED.lock());
            for task in spawned {
                if task.waits.is_some_and(|w| w != WAITS.load(Ordering::Relaxed)) {
                    metrics::TASKS_OVERSLEPT.inc();
                }
                self.spawn_boxed(task.future, task.program);
            }
            core::mem::swap(&mut self.ready, &mut *READY.lock());
            // Одно чтение часов на опрос (`rdtsc` — заметная доля CPU 0 под
            // нагрузкой): конец опроса — начало следующего и момент проверки
            // сети между порциями.
            let mut now = time::uptime_us();
            let mut serviced = now;
            // Считающий поток — один за круг и последним.
            let mut batch = false;
            loop {
                let id = match self.ready.pop_front() {
                    Some(id) => id,
                    None if batch => break,
                    None => match self.next_batch(now) {
                        Some(id) => {
                            batch = true;
                            id
                        }
                        None => break,
                    },
                };
                // Готовых потоков программ много, AP заняты (FAILURES П12):
                // каждый идёт до тика 1 мс, и сеть ждала бы конца всего
                // круга. Сеть и таймеры — между порциями, не реже раза в
                // `SERVICE_EVERY_US`.
                if now.saturating_sub(serviced) >= SERVICE_EVERY_US {
                    Self::service_sources(&mut spent);
                    metrics::LOOP_MID_SERVICE.inc();
                    now = time::uptime_us();
                    serviced = now;
                }
                let slot = id.0;
                let Some(task) = self
                    .tasks
                    .get_mut(slot)
                    .and_then(Option::as_mut)
                    .filter(|t| t.waker.id == id)
                else {
                    continue;
                };
                if !batch && task.behind {
                    self.batch.push_back(id);
                    continue;
                }
                if !batch && task.waker.program.as_ref().is_some_and(|p| p.turn_over(turn)) {
                    self.later.push(id);
                    continue;
                }
                task.waker.scheduled.store(false, Ordering::Release);
                task.waker.waits(false);
                let waker = Waker::from(task.waker.clone());
                let mut cx = Context::from_waker(&waker);
                metrics::TASK_POLLS.inc();
                polls += 1;
                let poll_start = now;
                let done = task.future.as_mut().poll(&mut cx).is_ready();
                now = time::uptime_us();
                let poll_us = now - poll_start;
                tasks_us += poll_us;
                task.behind = BEHIND.swap(false, Ordering::Relaxed);
                if let Some(p) = &task.waker.program {
                    p.took_turn(turn, poll_us);
                    if batch {
                        p.took_batch(self.floor, poll_us.max(BATCH_MIN_US));
                        self.fed_us += poll_us;
                        if self.fed_us >= BATCH_US {
                            (self.fed, self.fed_us) = (now, 0);
                        }
                    }
                }
                if poll_us > slowest.1 {
                    slowest = (slot, poll_us);
                }
                if done {
                    task.waker.finished.store(true, Ordering::Release);
                    // Запись, пережившая задачу, больше её не поставит; стоит
                    // она уже — снять отметку ожидания.
                    if task.waker.scheduled.swap(true, Ordering::AcqRel) {
                        task.waker.waits(false);
                    }
                    self.tasks[slot] = None;
                    self.free.push(slot);
                }
            }
            if batch {
                net::disarm_wakeup();
            }
            if self.ready.capacity() > READY_KEEP {
                self.ready.shrink_to(READY_KEEP);
            }
            if !self.later.is_empty() || !self.batch.is_empty() {
                let mut ready = READY.lock();
                for id in self.batch.drain(..).rev() {
                    ready.push_front(id);
                }
                for id in self.later.drain(..).rev() {
                    ready.push_front(id);
                }
            }
            // Задачи могли записать в сокеты: отправляем сразу.
            Self::service_sources(&mut spent);
            // Лог — частями, чтобы итерация не затягивалась (остаток — на
            // следующей итерации, не позже тика таймера).
            let log_start = time::uptime_us();
            let budget_us = if net::busy(log_start) {
                serial::DRAIN_BUDGET_BUSY_US
            } else {
                serial::DRAIN_BUDGET_US
            };
            let ticks = metrics::TIMER_TICKS.get();
            let printing = serial::drain(budget_us, || work_waits(ticks));
            let log_us = time::uptime_us() - log_start;
            let end = time::uptime_us();
            let loop_us = end - start;
            metrics::LOOP_US_MAX.max(loop_us);
            if loop_us >= SLOW_LOOP_US && end - last_slow_log >= SLOW_LOOP_LOG_PERIOD_US {
                last_slow_log = end;
                // Тиков таймера заметно меньше, чем миллисекунд: прерывания были
                // запрещены (долгий лок) или гипервизор не давал CPU.
                let ticks = metrics::TIMER_TICKS.get() - ticks_start;
                log!(
                    "executor",
                    "slow iteration {} us (ticks {}): {} {} us, {} {} us, {} {} us, {} {} us, tasks {} us in {} polls (slowest task {} {} us), log {} us",
                    loop_us,
                    ticks,
                    SOURCE_NAMES[0],
                    spent[0],
                    SOURCE_NAMES[1],
                    spent[1],
                    SOURCE_NAMES[2],
                    spent[2],
                    SOURCE_NAMES[3],
                    spent[3],
                    tasks_us,
                    polls,
                    slowest.0,
                    slowest.1,
                    log_us
                );
            }

            let reclaimed = !has_tasks() && crate::smp::reclaim();
            if !reclaimed && !has_tasks() && !crate::smp::overloaded() {
                // Процессор не нужен никому: сверх квоты — тем, кто её
                // исчерпал. Кого разбудит, увидят проверки ниже.
                crate::user::cpu::lend();
            }
            if reclaimed {
                // Все другие ядра заняты, а CPU 0 — нет: поток из их очереди.
            } else if !printing {
                // Карта с прерыванием разбудит и из `hlt`: перед ним — короткий
                // опрос очереди, если кадр был только что. Остальные ждали бы
                // тика таймера: с ними опрос вместо сна, пока сеть активна.
                // И то и другое считается простоем.
                let wakes = net::wakes();
                let (busy, spin_us) = if wakes {
                    (net::just_received(end), SPIN_US)
                } else {
                    (net::busy(end), BUSY_POLL_US)
                };
                let busy = busy || net::tx_unblocked();
                let event = busy && spin(end + spin_us);
                let spun = time::uptime_us();
                if busy {
                    metrics::BSP_SPIN_US.add(spun - end);
                }
                if !event && (wakes || !busy) {
                    halt(wakes);
                }
                halted_us += time::uptime_us() - end;
            }

            let now = time::uptime_us();
            if now - window_start >= IDLE_WINDOW_US {
                let elapsed = now - window_start;
                metrics::CPU_IDLE_PCT.set((halted_us * 100 / elapsed).min(100));
                metrics::BSP_BUSY_US.add(elapsed.saturating_sub(halted_us));
                metrics::BSP_OBSERVED_US.add(elapsed);
                window_start = now;
                halted_us = 0;
            }
        }
    }
}

/// Источникам событий есть что обслужить.
fn events() -> bool {
    net::has_pending()
        || net::has_input()
        || net::tx_unblocked()
        || crate::nvme::interrupt_pending()
        || crate::blk::answered()
        || crate::smp::has_done_work()
        // Записанное другим ядром: без этого ответ процесса
        // HTTP ждал чужого кадра или тика таймера.
        || crate::smp::remote_wake()
}

/// Делать нечего, кроме долгого счёта, а кадр или ответ диска прервёт его:
/// программу в кольце 3 снимает любое прерывание. Диску без прерываний хватит
/// тика. После `true` — [`net::disarm_wakeup`].
fn quiet() -> bool {
    interrupts::disable();
    net::arm_wakeup();
    let _ = crate::blk::may_halt();
    let quiet = !events();
    interrupts::enable();
    if !quiet {
        net::disarm_wakeup();
    }
    quiet
}

/// Есть работа для главного цикла или прошёл тик после `ticks`.
fn work_waits(ticks: u64) -> bool {
    has_tasks()
        || events()
        || crate::smp::overloaded()
        || metrics::TIMER_TICKS.get() != ticks
}

/// Ждёт работы, не засыпая, до `until`. `true` — она есть или прошёл тик.
fn spin(until: u64) -> bool {
    let ticks = metrics::TIMER_TICKS.get();
    let mut waiting = false;
    loop {
        if work_waits(ticks) {
            return true;
        }
        if time::uptime_us() >= until {
            return false;
        }
        if !waiting {
            waiting = true;
            WAITS.fetch_add(1, Ordering::Relaxed);
        }
        for _ in 0..32 {
            core::hint::spin_loop();
        }
    }
}

/// Сколько CPU 0 может спать без тика 1 мс; `None` — тик нужен: кто-то ждёт
/// опроса, а не прерывания. Прерывания запрещены.
fn nap() -> Option<u64> {
    if crate::serial::pending() || crate::blk::waiting() || ahci::waiting() {
        return None;
    }
    let now = time::uptime_us();
    let until = timer::sleep_before(net::next_before(now + NAP_US));
    let us = until.saturating_sub(now);
    if us < NAP_MIN_US {
        timer::awake();
        return None;
    }
    Some(us)
}

/// Останавливает CPU 0 до прерывания, если работы нет. `wakes` — карта разбудит
/// сама: без этого кадр ждал бы тика, и он остаётся.
fn halt(wakes: bool) {
    // Проверка и hlt без окна: прерывание между ними останется ожидающим и
    // разбудит hlt сразу (sti действует со следующей инструкции).
    interrupts::disable();
    net::arm_wakeup();
    if !has_tasks()
        && !net::has_pending()
        && !net::has_input()
        && !net::tx_unblocked()
        && !crate::nvme::interrupt_pending()
        && crate::blk::may_halt()
        && crate::smp::bsp_may_halt()
    {
        WAITS.fetch_add(1, Ordering::Relaxed);
        let nap = if wakes { nap() } else { None };
        if let Some(us) = nap {
            crate::apic::tick_after(us);
        }
        let slept = time::uptime_us();
        interrupts::enable_and_hlt();
        metrics::BSP_SLEEP_US.add(time::uptime_us().saturating_sub(slept));
        if nap.is_some() {
            timer::awake();
            crate::apic::tick_again();
        }
        crate::smp::bsp_awake();
    } else {
        interrupts::enable();
    }
    net::disarm_wakeup();
}

/// Выполняет футуру до конца при старте ядра, до запуска исполнителя.
/// Между опросами — короткая пауза, чтобы не забивать устройство чтениями регистров.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        ahci::poll();
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        time::spin_us(20);
    }
}
