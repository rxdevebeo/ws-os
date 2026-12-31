//! Синхронизация общего состояния ядра.
//!
//! Правило: общие данные — только
//! под `IrqMutex`. Это спинлок, который на время владения запрещает прерывания
//! на текущем ядре: обработчик прерывания не может прервать владельца на том же
//! ядре, а другие ядра ждут на спинлоке. На одном ядре лок почти бесплатен,
//! на нескольких работает без изменений.
//!
//! Повторный захват того же лока на том же ядре — взаимная блокировка. Чтобы
//! она не выглядела как зависание, ожидание ограничено временем
//! ([`DEADLOCK_MS`] по TSC; до калибровки TSC — числом итераций) и
//! заканчивается panic с именем лока.
//!
//! Замер (подготовка к нескольким ядрам, этап 11: дробить блокировки — по
//! измерениям). У каждого лока — класс по имени (все `process space` —
//! один класс): число захватов, ожидания (на одном ядре их не бывает — это
//! уже ошибка), наибольшее ожидание, среднее и наибольшее удержание в тактах
//! TSC (удержание — по выборке захватов, [`LOCK_TIMING`]). Порядок захвата: пока держится лок класса A, берётся лок класса B —
//! ребро A → B; если раньше было B → A, это инверсия порядка (на нескольких
//! ядрах — взаимная блокировка), она запоминается. Всё — на атомарных
//! счётчиках: консоль (`locks`, `locks order`, `locks reset`) читает их, не
//! захватывая ни одного лока, поэтому видит и зависший.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use wsos_clock::stall::Patience;
use x86_64::instructions::interrupts;

/// Сколько ждать лок, прежде чем считать это взаимной блокировкой, мс. Порог
/// по времени, а не по числу итераций: не зависит от скорости процессора.
/// На одном ядре любое ожидание — уже ошибка; запас нужен для SMP.
pub const DEADLOCK_MS: u64 = 2_000;
/// Держатель — другое ядро: оно может быть снято гипервизором (vCPU не
/// получает времени секундами, FAILURES Я5). После [`DEADLOCK_MS`] — дамп
/// держателя через NMI и ожидание до этого срока, мс; свой же лок на своём
/// ядре — паника сразу.
pub const DEADLOCK_REMOTE_MS: u64 = 10_000;
/// Скачок TSC между соседними проверками лока: столько это ядро не
/// исполнялось само, и держатель тоже мог стоять. В срок идёт только это, мс.
pub const PAUSE_MS: u64 = 500;
/// До калибровки TSC — порог в итерациях.
const SPIN_LIMIT: u64 = 100_000_000;

/// Замер удержания (`rdtsc` при захвате и освобождении на CPU 0) — у
/// каждого [`TIMING_EVERY`]-го захвата класса. Два `rdtsc` на каждый захват
/// стоили на EC2 (m7i-flex.large, декабрь 2026) четверть CPU 0: HTTPS с
/// keep-alive — 14 000 запросов в секунду против 18 500 без замера. Долгое
/// удержание растёт с таблицами (атакующий раздувает их многими действиями)
/// и повторяется на каждом обращении к ним, поэтому выборку не минует
/// (`tools/test-tables.sh`). Разовое долгое удержание выборка пропускает:
/// его видно по `loop_us_max`. Мерить весь класс после одного долгого
/// удержания нельзя: самые частые локи (`net`, `process`) держатся долго
/// при загрузке. `WSOS_LOCK_TIMING=0` при сборке — без замера.
const LOCK_TIMING: bool = match option_env!("WSOS_LOCK_TIMING") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Замеряется каждый такой захват класса (см. [`LOCK_TIMING`]).
const TIMING_EVERY: u64 = 16;
/// Учёт захватов: счётчики, стек удерживаемых, граф порядка.
/// `WSOS_LOCK_STATS=0` при сборке — без него (замеры этапа 11а).
const LOCK_STATS: bool = match option_env!("WSOS_LOCK_STATS") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};

pub struct IrqMutex<T> {
    name: &'static str,
    locked: AtomicBool,
    /// Номер класса в [`CLASSES`] (`NO_CLASS` — ещё не найден).
    class: AtomicU16,
    /// Ядро, взявшее лок последним (диагностика зависания).
    holder: AtomicU8,
    /// Кто-то ждёт в [`IrqMutex::lock`]: `try_lock` на других ядрах уступает.
    /// Иначе поток отказов страниц на других ядрах (каждый — `try_lock`)
    /// держит лок почти всё время, и CPU 0 не успевает его взять.
    /// Сколько ядер ждёт лок: пока кто-то ждёт, `try_lock` не перехватывает
    /// его. Счётчик, а не флаг: при трёх ядрах первое получившее лок
    /// снимало бы флаг и за остальных (аудит 2026-12-17, P2-L3).
    waiting: AtomicU32,
    /// Где взят последний раз (`Location`), для того же.
    site: core::sync::atomic::AtomicPtr<core::panic::Location<'static>>,
    value: UnsafeCell<T>,
}

// ---- Замер блокировок -------------------------------------------------

/// Классов (имён) не больше: остальные считаются в последнем, `(other)`.
const MAX_CLASSES: usize = 512;
const NO_CLASS: u16 = u16::MAX;
/// Глубина вложенных захватов, которую видит проверка порядка.
const MAX_HELD: usize = 16;
/// Сколько разных инверсий порядка запоминается.
const MAX_INVERSIONS: usize = 8;

struct Class {
    name_ptr: core::sync::atomic::AtomicPtr<u8>,
    name_len: AtomicUsize,
    acquires: AtomicU64,
    contended: AtomicU64,
    wait_max: AtomicU64,
    hold_total: AtomicU64,
    hold_max: AtomicU64,
    /// Захватов с замером удержания (делитель среднего).
    timed: AtomicU64,
}

impl Class {
    const fn new() -> Self {
        Self {
            name_ptr: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            name_len: AtomicUsize::new(0),
            acquires: AtomicU64::new(0),
            contended: AtomicU64::new(0),
            wait_max: AtomicU64::new(0),
            hold_total: AtomicU64::new(0),
            hold_max: AtomicU64::new(0),
            timed: AtomicU64::new(0),
        }
    }

    fn name(&self) -> &'static str {
        let p = self.name_ptr.load(Ordering::Acquire);
        if p.is_null() {
            return "";
        }
        // SAFETY: указатель и длина — из `&'static str` (см. `class_of`).
        unsafe {
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(
                p,
                self.name_len.load(Ordering::Relaxed),
            ))
        }
    }
}

static CLASSES: [Class; MAX_CLASSES] = [const { Class::new() }; MAX_CLASSES];
static CLASSES_USED: AtomicUsize = AtomicUsize::new(0);
/// Рёбра порядка: бит `a * MAX_CLASSES + b` — B брался, пока держался A.
static ORDER: [AtomicU64; MAX_CLASSES * MAX_CLASSES / 64] =
    [const { AtomicU64::new(0) }; MAX_CLASSES * MAX_CLASSES / 64];
/// Захваченные сейчас (классы), по порядку захвата. Ядро одно; на
/// нескольких — по стеку на ядро.
static HELD: [AtomicU16; MAX_HELD] = [const { AtomicU16::new(NO_CLASS) }; MAX_HELD];
static DEPTH: AtomicUsize = AtomicUsize::new(0);
/// Стеки удерживаемых на других ядрах (FAILURES Я5): ABBA между AP и CPU 0
/// видна по общей таблице рёбер. Счётчиков захватов и удержания у AP нет.
static AP_HELD: [[AtomicU16; MAX_HELD]; crate::smp::MAX_CPUS] =
    [const { [const { AtomicU16::new(NO_CLASS) }; MAX_HELD] }; crate::smp::MAX_CPUS];
static AP_DEPTH: [AtomicUsize; crate::smp::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; crate::smp::MAX_CPUS];
/// Класс в стороже захвата на AP (снимается со стека своего ядра).
const AP_FLAG: u16 = 0x4000;
/// Инверсии порядка: `a << 16 | b` — было `b → a`, затем `a → b`.
static INVERSIONS: [AtomicU32; MAX_INVERSIONS] =
    [const { AtomicU32::new(u32::MAX) }; MAX_INVERSIONS];
static INVERSION_COUNT: AtomicU64 = AtomicU64::new(0);

/// Класс лока по имени: первый захват ищет или заводит его.
fn class_of(cached: &AtomicU16, name: &'static str) -> usize {
    let c = cached.load(Ordering::Relaxed);
    if c != NO_CLASS {
        return usize::from(c);
    }
    // Первый захват одного лока на двух ядрах сразу завёл бы два класса с
    // одним именем: поиск и регистрация — под своим замком (P2-L3). Он
    // держится считанные инструкции, один раз на лок. Ожидание ограничено:
    // NMI, прервавший регистрацию на этом же ядре, не должен ждать её вечно —
    // тогда регистрация без замка, как прежде (в худшем случае — второй класс).
    let mut registering = false;
    for _ in 0..1_000_000 {
        if REGISTERING
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            registering = true;
            break;
        }
        core::hint::spin_loop();
    }
    let used = CLASSES_USED.load(Ordering::Acquire).min(MAX_CLASSES);
    let found = CLASSES[..used].iter().position(|k| k.name() == name);
    let i = found.unwrap_or_else(|| {
        let i = CLASSES_USED.fetch_add(1, Ordering::AcqRel);
        if i >= MAX_CLASSES - 1 {
            CLASSES_USED.store(MAX_CLASSES, Ordering::Release);
            let last = &CLASSES[MAX_CLASSES - 1];
            last.name_len.store(7, Ordering::Relaxed);
            last.name_ptr
                .store("(other)".as_ptr().cast_mut(), Ordering::Release);
            return MAX_CLASSES - 1;
        }
        CLASSES[i].name_len.store(name.len(), Ordering::Relaxed);
        CLASSES[i]
            .name_ptr
            .store(name.as_ptr().cast_mut(), Ordering::Release);
        i
    });
    if registering {
        REGISTERING.store(false, Ordering::Release);
    }
    cached.store(i as u16, Ordering::Relaxed);
    i
}

/// Замок регистрации классов (`class_of`).
static REGISTERING: AtomicBool = AtomicBool::new(false);

// Счётчики замера и стек захваченных пишет только CPU 0 с запрещёнными
// прерываниями: другие ядра берут `IrqMutex` только в системных вызовах
// программ на своём ядре (`user::fast`) и захваты не считают — только
// порядок, в своём стеке (`AP_HELD`). NMI и исключения берут локи только
// через `try_lock` и отпускают до возврата: стек захваченных после них
// прежний, а счётчик может потерять единицу. Поэтому — чтение и запись без
// `lock` у инструкции: атомарные RMW на каждом захвате стоили заметной доли CPU 0 под
// нагрузкой (этап 11а). Консоль только читает.
fn bump(c: &AtomicU64, v: u64) {
    c.store(c.load(Ordering::Relaxed).wrapping_add(v), Ordering::Relaxed);
}

fn raise(c: &AtomicU64, v: u64) {
    if v > c.load(Ordering::Relaxed) {
        c.store(v, Ordering::Relaxed);
    }
}

fn edge(a: usize, b: usize) -> (usize, u64) {
    let bit = a * MAX_CLASSES + b;
    (bit / 64, 1 << (bit % 64))
}

/// Захват класса `c` (прерывания уже запрещены): рёбра порядка от всех
/// удерживаемых, затем — в стек удерживаемых.
fn note_acquire(c: usize) {
    push_held(&HELD, &DEPTH, c);
}

/// Ребро порядка `a → c`: `c` ждали, пока держался `a`.
fn note_edge(a: usize, c: usize) {
    if a == c || a >= MAX_CLASSES {
        return;
    }
    let (w, m) = edge(a, c);
    if ORDER[w].load(Ordering::Relaxed) & m != 0 {
        return;
    }
    // Новое ребро — редкость: атомарно, его пишут и другие ядра.
    if ORDER[w].fetch_or(m, Ordering::Relaxed) & m != 0 {
        return;
    }
    // Новое ребро a → c: было ли обратное?
    let (rw, rm) = edge(c, a);
    if ORDER[rw].load(Ordering::Relaxed) & rm != 0 {
        INVERSION_COUNT.fetch_add(1, Ordering::Relaxed);
        crate::metrics::LOCK_ORDER_INVERSIONS.add(1);
        let pair = ((a as u32) << 16) | c as u32;
        for slot in &INVERSIONS {
            if slot
                .compare_exchange(u32::MAX, pair, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
    }
}

/// Класс ожидания, пока поток уйдёт с другого ядра. Это тоже замок: ядро
/// программы «держит» его всё время в системном вызове и отпускает, только
/// закончив, а CPU 0 ждёт. Замок, который CPU 0 держит при этом ожидании, а
/// другое ядро берёт с ожиданием, — взаимная блокировка: её видно по графу
/// порядка, даже если ни разу не случилось.
fn eviction() -> usize {
    static CLASS: AtomicU16 = AtomicU16::new(NO_CLASS);
    class_of(&CLASS, "eviction from a CPU")
}

/// CPU 0 сейчас будет ждать, пока потоки уйдут с других ядер.
pub fn note_eviction() {
    if !LOCK_STATS || crate::smp::on_ap() {
        return;
    }
    let irq = interrupts::are_enabled();
    interrupts::disable();
    let c = eviction();
    for h in HELD.iter().take(DEPTH.load(Ordering::Relaxed).min(MAX_HELD)) {
        note_edge(usize::from(h.load(Ordering::Relaxed)), c);
    }
    if irq {
        interrupts::enable();
    }
}

/// Рёбра от удерживаемых `held` к `c`, затем `c` — на стек.
fn push_held(held: &[AtomicU16; MAX_HELD], depth: &AtomicUsize, c: usize) {
    let d = depth.load(Ordering::Relaxed);
    for h in held.iter().take(d.min(MAX_HELD)) {
        note_edge(usize::from(h.load(Ordering::Relaxed)), c);
    }
    if d < MAX_HELD {
        held[d].store(c as u16, Ordering::Relaxed);
    }
    depth.store(d + 1, Ordering::Relaxed);
}

/// Ядра, которым включить прерывания с последним замком: первый отпустили
/// раньше взятых после него.
static OWED: [AtomicBool; crate::smp::MAX_CPUS] = [const { AtomicBool::new(false) }; crate::smp::MAX_CPUS];

/// Замок отпущен; `were` — были ли прерывания включены, когда его брали.
/// Включаются они, только когда замков у этого ядра (`depth`) не осталось:
/// обработчик, которому нужен ещё взятый, ждал бы сам себя.
#[inline]
fn give_interrupts(depth: &AtomicUsize, cpu: usize, were: bool) {
    let last = depth.load(Ordering::Relaxed) == 0;
    if were && !last {
        OWED[cpu].store(true, Ordering::Relaxed);
    } else if last && (were || OWED[cpu].load(Ordering::Relaxed)) {
        OWED[cpu].store(false, Ordering::Relaxed);
        interrupts::enable();
    }
}

/// `c` — со стека удерживаемых (освобождать можно не по порядку).
fn pop_held(held: &[AtomicU16; MAX_HELD], depth: &AtomicUsize, c: usize) {
    let d = depth.load(Ordering::Relaxed);
    if d == 0 {
        return;
    }
    let top = d.min(MAX_HELD);
    if let Some(i) = (0..top)
        .rev()
        .find(|&i| usize::from(held[i].load(Ordering::Relaxed)) == c)
    {
        for j in i..top - 1 {
            held[j].store(held[j + 1].load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
    depth.store(d - 1, Ordering::Relaxed);
}

/// Освобождение класса `c`: из стека удерживаемых (освобождать можно не по
/// порядку), удержание (если мерилось) — в счётчики.
fn note_release(c: usize, hold: Option<u64>) {
    let k = &CLASSES[c];
    if let Some(hold) = hold {
        bump(&k.hold_total, hold);
        bump(&k.timed, 1);
        raise(&k.hold_max, hold);
    }
    pop_held(&HELD, &DEPTH, c);
}

/// Наибольшее удержание и ожидание любого лока с загрузки (или `locks
/// reset`), мкс: метрики `lock_hold_us_max`, `lock_wait_us_max`. Запас до
/// [`DEADLOCK_MS`] — то, что атакующему пришлось бы съесть, растягивая
/// критическую секцию (раздутые таблицы), чтобы детектор перезагрузил
/// машину. Не захватывает ни одного лока.
pub fn max_us() -> (u64, u64) {
    let (mut hold, mut wait) = (0, 0);
    for k in CLASSES.iter() {
        hold = hold.max(k.hold_max.load(Ordering::Relaxed));
        wait = wait.max(k.wait_max.load(Ordering::Relaxed));
    }
    (
        crate::time::ticks_to_us(hold),
        crate::time::ticks_to_us(wait),
    )
}

/// Сводка для консоли (`locks`): классы по наибольшему удержанию. Не
/// захватывает ни одного лока.
pub fn report() -> alloc::string::String {
    use core::fmt::Write as _;
    let used = CLASSES_USED.load(Ordering::Acquire).min(MAX_CLASSES);
    let mut idx: alloc::vec::Vec<usize> = (0..used).collect();
    idx.sort_by_key(|&i| core::cmp::Reverse(CLASSES[i].hold_max.load(Ordering::Relaxed)));
    let us = crate::time::ticks_to_us;
    let mut t = alloc::string::String::new();
    let _ = writeln!(
        t,
        "{:<24} {:>10} {:>9} {:>11} {:>11} {:>11}",
        "lock", "taken", "contended", "wait max us", "hold avg us", "hold max us"
    );
    for i in idx {
        let k = &CLASSES[i];
        let n = k.acquires.load(Ordering::Relaxed);
        let avg = k
            .hold_total
            .load(Ordering::Relaxed)
            .checked_div(k.timed.load(Ordering::Relaxed))
            .unwrap_or(0);
        let _ = writeln!(
            t,
            "{:<24} {:>10} {:>9} {:>11} {:>11} {:>11}",
            k.name(),
            n,
            k.contended.load(Ordering::Relaxed),
            us(k.wait_max.load(Ordering::Relaxed)),
            us(avg),
            us(k.hold_max.load(Ordering::Relaxed))
        );
    }
    let inv = INVERSION_COUNT.load(Ordering::Relaxed);
    let _ = writeln!(
        t,
        "lock order inversions: {inv}{}",
        if inv > 0 { " (locks order)" } else { "" }
    );
    t
}

/// `locks order`: наблюдаемый порядок захвата (A → B: B брался под A) и
/// инверсии.
pub fn order_report() -> alloc::string::String {
    use core::fmt::Write as _;
    let used = CLASSES_USED.load(Ordering::Acquire).min(MAX_CLASSES);
    let mut t = alloc::string::String::new();
    for (a, class) in CLASSES.iter().enumerate().take(used) {
        let after: alloc::vec::Vec<&str> = (0..used)
            .filter(|&b| {
                let (w, m) = edge(a, b);
                ORDER[w].load(Ordering::Relaxed) & m != 0
            })
            .map(|b| CLASSES[b].name())
            .collect();
        if !after.is_empty() {
            let _ = writeln!(t, "{} -> {}", class.name(), after.join(", "));
        }
    }
    for slot in &INVERSIONS {
        let p = slot.load(Ordering::Relaxed);
        if p != u32::MAX {
            let (a, b) = ((p >> 16) as usize, (p & 0xffff) as usize);
            let _ = writeln!(
                t,
                "INVERSION: {} -> {} after {} -> {}",
                CLASSES[a].name(),
                CLASSES[b].name(),
                CLASSES[b].name(),
                CLASSES[a].name()
            );
        }
    }
    if t.is_empty() {
        t.push_str("no nested locks seen\n");
    }
    t
}

/// `locks reset`: счётчики захватов и времени — с нуля (порядок и
/// инверсии остаются: это наблюдения, а не замер).
pub fn reset() {
    for k in &CLASSES {
        for c in [
            &k.acquires,
            &k.contended,
            &k.wait_max,
            &k.hold_total,
            &k.hold_max,
            &k.timed,
        ] {
            c.store(0, Ordering::Relaxed);
        }
    }
}

// SAFETY: доступ к значению только через guard, который выдаётся одному
// владельцу за раз (атомарный флаг `locked`).
unsafe impl<T: Send> Sync for IrqMutex<T> {}
unsafe impl<T: Send> Send for IrqMutex<T> {}

impl<T> IrqMutex<T> {
    pub const fn new(name: &'static str, value: T) -> Self {
        Self {
            name,
            locked: AtomicBool::new(false),
            class: AtomicU16::new(NO_CLASS),
            holder: AtomicU8::new(0),
            waiting: AtomicU32::new(0),
            site: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            value: UnsafeCell::new(value),
        }
    }

    #[track_caller]
    pub fn lock(&self) -> IrqGuard<'_, T> {
        let interrupts_were_enabled = interrupts::are_enabled();
        interrupts::disable();
        let class = class_of(&self.class, self.name);
        if LOCK_STATS && crate::smp::on_ap() {
            note_edge(eviction(), class);
        }
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.wait(class);
        }
        self.acquired(class, interrupts_were_enabled)
    }

    /// Лок занят: ждать (на одном ядре это уже ошибка — счётчик `contended`)
    /// не дольше [`DEADLOCK_MS`].
    #[cold]
    fn wait(&self, class: usize) {
        // Отсчёт — с первой неудачи: без ожидания `rdtsc` не нужен.
        let t0 = crate::time::rdtsc();
        // Машину могли остановить (снимок, миграция) посреди ожидания: это не
        // взаимная блокировка, скачок счётчика в срок не идёт.
        let mut patience =
            Patience::new(t0, crate::time::tsc_hz().saturating_mul(PAUSE_MS) / 1000);
        CLASSES[class].contended.fetch_add(1, Ordering::Relaxed);
        crate::metrics::LOCK_CONTENDED.add(1);
        let mut limit = crate::time::tsc_hz().saturating_mul(DEADLOCK_MS) / 1000;
        let mut extended = false;
        let mut spins = 0u64;
        self.waiting.fetch_add(1, Ordering::Relaxed);
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spins += 1;
            let waited = patience.waited(crate::time::rdtsc());
            if (limit != 0 && waited > limit) || (limit == 0 && spins == SPIN_LIMIT) {
                let holder = self.holder.load(Ordering::Relaxed);
                if !extended && limit != 0 && holder != crate::smp::cpu_now() {
                    extended = true;
                    limit = crate::time::tsc_hz().saturating_mul(DEADLOCK_REMOTE_MS) / 1000;
                    log_raw!(
                        "sync",
                        "lock {} held by CPU {holder} for {} ms: waiting up to {} ms",
                        self.name,
                        DEADLOCK_MS,
                        DEADLOCK_REMOTE_MS
                    );
                    crate::smp::dump_cpu(holder);
                    continue;
                }
                let site = self.site.load(Ordering::Relaxed);
                if !site.is_null() {
                    // SAFETY: указатель на статическую `Location`.
                    log_raw!(
                        "sync",
                        "lock {} was taken at {} by CPU {holder}",
                        self.name,
                        unsafe { &*site }
                    );
                }
                // SAFETY: только чтение байтов самого лока для диагностики.
                let raw = unsafe {
                    core::ptr::read_volatile(&self.locked as *const AtomicBool as *const u8)
                };
                let around = unsafe {
                    core::ptr::read_volatile(
                        &self.locked as *const AtomicBool as *const u8 as *const [u8; 8],
                    )
                };
                log_raw!(
                    "sync",
                    "lock {} at {:p}: locked byte {raw:#x}, bytes {around:02x?}",
                    self.name,
                    &self.locked
                );
                crate::smp::dump_cpu(holder);
                panic!(
                    "lock {} is held too long (deadlock?): waited {} ms, {} locks held on this CPU {}, holder CPU {}",
                    self.name,
                    crate::time::ticks_to_us(waited) / 1000,
                    DEPTH.load(Ordering::Relaxed),
                    crate::smp::cpu_now(),
                    holder
                );
            }
            core::hint::spin_loop();
        }
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        CLASSES[class]
            .wait_max
            .fetch_max(crate::time::rdtsc().wrapping_sub(t0), Ordering::Relaxed);
    }

    #[track_caller]
    fn acquired(&self, class: usize, interrupts_were_enabled: bool) -> IrqGuard<'_, T> {
        self.holder.store(crate::smp::cpu_now(), Ordering::Relaxed);
        self.site.store(
            core::panic::Location::caller() as *const _ as *mut _,
            Ordering::Relaxed,
        );
        if !LOCK_STATS {
            return IrqGuard {
                mutex: self,
                interrupts_were_enabled,
                class: NO_CLASS,
                since: 0,
            };
        }
        if crate::smp::on_ap() {
            // Только порядок (Я5): стек своего ядра, рёбра — общие.
            let cpu = usize::from(crate::smp::cpu_now()).min(crate::smp::MAX_CPUS - 1);
            push_held(&AP_HELD[cpu], &AP_DEPTH[cpu], class);
            return IrqGuard {
                mutex: self,
                interrupts_were_enabled,
                class: class as u16 | AP_FLAG,
                since: 0,
            };
        }
        let k = &CLASSES[class];
        let n = k.acquires.load(Ordering::Relaxed);
        k.acquires.store(n.wrapping_add(1), Ordering::Relaxed);
        note_acquire(class);
        let timed = LOCK_TIMING && n.is_multiple_of(TIMING_EVERY);
        IrqGuard {
            mutex: self,
            interrupts_were_enabled,
            class: class as u16,
            since: if timed { crate::time::rdtsc() } else { 0 },
        }
    }

    /// Захватывает лок, только если он свободен. Для кода, который не может
    /// ждать: обработчиков исключений и panic, прервавших владельца лока.
    #[track_caller]
    pub fn try_lock(&self) -> Option<IrqGuard<'_, T>> {
        if self.waiting.load(Ordering::Relaxed) != 0 {
            return None;
        }
        self.try_lock_fatal()
    }

    /// [`Self::try_lock`] мимо очереди: в ней может стоять код, прерванный
    /// сбоем, — свободного лока он уже не возьмёт.
    #[track_caller]
    pub fn try_lock_fatal(&self) -> Option<IrqGuard<'_, T>> {
        let interrupts_were_enabled = interrupts::are_enabled();
        interrupts::disable();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(self.acquired(class_of(&self.class, self.name), interrupts_were_enabled))
        } else {
            if interrupts_were_enabled {
                interrupts::enable();
            }
            None
        }
    }

    /// Занят ли лок сейчас: кем угодно, в том числе прерванным кодом этого же
    /// ядра.
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }

    /// Владелец лока — прерванный код этого же ядра: ждать его бесполезно.
    /// Подсказка, а не гарантия: владелец записывается сразу после захвата.
    pub fn held_here(&self) -> bool {
        self.is_locked() && self.holder.load(Ordering::Relaxed) == crate::smp::cpu_now()
    }

    /// Значение в обход лока: его владельца прервал сбой ядра.
    ///
    /// # Safety
    /// Прерванный владелец больше не продолжится, остальные ядра к значению
    /// не обращаются; дальше — только сброс машины.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn seize(&self) -> &mut T {
        // SAFETY: см. контракт.
        unsafe { &mut *self.value.get() }
    }

    /// Выполняет `f` под локом.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.lock())
    }
}

pub struct IrqGuard<'a, T> {
    mutex: &'a IrqMutex<T>,
    interrupts_were_enabled: bool,
    class: u16,
    /// TSC в момент захвата (0 — захват без замера): удержание — до `drop`.
    since: u64,
}

impl<T> Deref for IrqGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: лок захвачен этим guard.
        unsafe { &*self.mutex.value.get() }
    }
}

impl<T> DerefMut for IrqGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: лок захвачен этим guard.
        unsafe { &mut *self.mutex.value.get() }
    }
}

impl<T> Drop for IrqGuard<'_, T> {
    fn drop(&mut self) {
        let mut cpu = 0;
        if self.class == NO_CLASS {
        } else if self.class & AP_FLAG != 0 {
            cpu = usize::from(crate::smp::cpu_now()).min(crate::smp::MAX_CPUS - 1);
            pop_held(
                &AP_HELD[cpu],
                &AP_DEPTH[cpu],
                usize::from(self.class & !AP_FLAG),
            );
        } else {
            let hold = (self.since != 0).then(|| crate::time::rdtsc().wrapping_sub(self.since));
            note_release(usize::from(self.class), hold);
        }
        self.mutex.locked.store(false, Ordering::Release);
        if self.class == NO_CLASS {
            if self.interrupts_were_enabled {
                interrupts::enable();
            }
        } else {
            let depth = if self.class & AP_FLAG != 0 { &AP_DEPTH[cpu] } else { &DEPTH };
            give_interrupts(depth, cpu, self.interrupts_were_enabled);
        }
    }
}

/// [`IrqMutex`], который ядра программ берут и на чтение, несколько сразу.
/// Пишущий (CPU 0) ждёт, пока выйдут читатели, а новых при нём уже нет, так
/// что их поток его не задержит.
pub struct SharedMutex<T> {
    inner: IrqMutex<T>,
    readers: AtomicU32,
}

// SAFETY: `&mut T` — только у владельца `inner`, когда читателей нет; `&T` у
// нескольких ядер сразу требует `Sync`.
unsafe impl<T: Send + Sync> Sync for SharedMutex<T> {}

impl<T> SharedMutex<T> {
    pub const fn new(name: &'static str, value: T) -> Self {
        Self {
            inner: IrqMutex::new(name, value),
            readers: AtomicU32::new(0),
        }
    }

    #[track_caller]
    pub fn lock(&self) -> IrqGuard<'_, T> {
        let g = self.inner.lock();
        // Захват виден читателям раньше, чем здесь читается их число
        // (обратная пара — в `read_within`).
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.readers.load(Ordering::Acquire) != 0 {
            self.wait_readers();
        }
        g
    }

    #[cold]
    fn wait_readers(&self) {
        let t0 = crate::time::rdtsc();
        // Остановка машины — не ожидание: как в `IrqMutex::wait`.
        let mut patience =
            Patience::new(t0, crate::time::tsc_hz().saturating_mul(PAUSE_MS) / 1000);
        let limit = crate::time::tsc_hz().saturating_mul(DEADLOCK_REMOTE_MS) / 1000;
        let mut spins = 0u64;
        while self.readers.load(Ordering::Acquire) != 0 {
            spins += 1;
            let waited = patience.waited(crate::time::rdtsc());
            assert!(
                if limit == 0 { spins < SPIN_LIMIT } else { waited <= limit },
                "lock {}: readers do not leave",
                self.inner.name
            );
            core::hint::spin_loop();
        }
        let class = class_of(&self.inner.class, self.inner.name);
        CLASSES[class]
            .wait_max
            .fetch_max(crate::time::rdtsc().wrapping_sub(t0), Ordering::Relaxed);
    }

    /// На чтение, не дольше `us` мкс ожидания: `None` — пишут. Только на ядрах
    /// программ: CPU 0, прервав своего же пишущего, ждал бы себя.
    pub fn read_within(&self, us: u64) -> Option<ReadGuard<'_, T>> {
        let interrupts_were_enabled = interrupts::are_enabled();
        let mut until = None;
        loop {
            interrupts::disable();
            self.readers.fetch_add(1, Ordering::SeqCst);
            core::sync::atomic::fence(Ordering::SeqCst);
            if !self.inner.is_locked() {
                break;
            }
            self.readers.fetch_sub(1, Ordering::Release);
            if interrupts_were_enabled {
                interrupts::enable();
            }
            while self.inner.is_locked() {
                let now = crate::time::uptime_us();
                if now >= *until.get_or_insert(now + us) {
                    return None;
                }
                core::hint::spin_loop();
            }
        }
        // Порядок захвата (Я5) — как у `IrqMutex` на этом ядре.
        let cpu = usize::from(crate::smp::cpu_now()).min(crate::smp::MAX_CPUS - 1);
        let class = LOCK_STATS.then(|| class_of(&self.inner.class, self.inner.name));
        if let Some(class) = class {
            push_held(&AP_HELD[cpu], &AP_DEPTH[cpu], class);
        }
        Some(ReadGuard {
            lock: self,
            cpu,
            class,
            interrupts_were_enabled,
        })
    }
}

pub struct ReadGuard<'a, T> {
    lock: &'a SharedMutex<T>,
    cpu: usize,
    class: Option<usize>,
    interrupts_were_enabled: bool,
}

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: пока `readers` не ноль, пишущий значения не трогает.
        unsafe { &*self.lock.inner.value.get() }
    }
}

impl<T> Drop for ReadGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(class) = self.class {
            pop_held(&AP_HELD[self.cpu], &AP_DEPTH[self.cpu], class);
        }
        self.lock.readers.fetch_sub(1, Ordering::Release);
        if self.class.is_some() {
            give_interrupts(&AP_DEPTH[self.cpu], self.cpu, self.interrupts_were_enabled);
        } else if self.interrupts_were_enabled {
            interrupts::enable();
        }
    }
}

/// Асинхронный замок: ожидающий отдаёт исполнитель другим задачам, а не
/// крутится. Для операций, которые ждут диск или процесс между шагами
/// (запись служебного файла и фиксация тома, смена сертификата TLS).
pub struct AsyncLock {
    state: IrqMutex<(bool, alloc::vec::Vec<core::task::Waker>)>,
}

pub struct AsyncGuard<'a> {
    lock: &'a AsyncLock,
}

impl AsyncLock {
    pub const fn new(name: &'static str) -> Self {
        Self {
            state: IrqMutex::new(name, (false, alloc::vec::Vec::new())),
        }
    }

    /// Занят ли замок сейчас.
    pub fn busy(&self) -> bool {
        self.state.lock().0
    }

    /// Замок, только если он свободен.
    pub fn try_lock(&self) -> Option<AsyncGuard<'_>> {
        let mut s = self.state.lock();
        if s.0 {
            return None;
        }
        s.0 = true;
        Some(AsyncGuard { lock: self })
    }

    /// Ждёт, пока замок освободится, и занимает его.
    pub async fn lock(&self) -> AsyncGuard<'_> {
        core::future::poll_fn(|cx| {
            let mut s = self.state.lock();
            if !s.0 {
                s.0 = true;
                return core::task::Poll::Ready(());
            }
            if !s.1.iter().any(|w| w.will_wake(cx.waker())) {
                s.1.push(cx.waker().clone());
            }
            core::task::Poll::Pending
        })
        .await;
        AsyncGuard { lock: self }
    }
}

impl Drop for AsyncGuard<'_> {
    fn drop(&mut self) {
        let waiters = {
            let mut s = self.lock.state.lock();
            s.0 = false;
            core::mem::take(&mut s.1)
        };
        for w in waiters {
            w.wake();
        }
    }
}
