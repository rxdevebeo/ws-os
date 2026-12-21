//! Выборочный профиль ядер (этап 11а): где машина тратит время под нагрузкой.
//!
//! Таймер CPU 0 для выборок не годится: код ядра подолгу идёт с запрещёнными
//! прерываниями (`IrqMutex`, опрос сети), и выборка из таймера всегда
//! попадала бы на место, где их снова разрешили. Поэтому выборки берёт NMI:
//! на время профиля последнее из других ядер не получает заданий и раз в
//! [`PERIOD_US`] шлёт NMI CPU 0 или всем остальным (`profile N all`).
//! Обработчик NMI записывает адрес прерванной инструкции и цепочку адресов
//! возврата по кадрам (`rbp`; ядро собирается с `force-frame-pointers`) в
//! кольцо без блокировок. NMI из программы — её номер и адрес инструкции, из
//! `hlt` — простой.
//!
//! `ssh HOST profile [секунды]` собирает выборки и выводит одинаковые цепочки
//! с числом выборок; адреса переводит в имена `tools/profile.sh` по ELF ядра
//! (смещение загрузки — по строке `anchor`). На одном ядре профиля нет.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Глубина цепочки: адрес прерванной инструкции и адреса возврата.
pub const DEPTH: usize = 8;
/// Выборок не больше (16 с при 1 кГц на одном ядре).
const SAMPLES: usize = 16_384;
/// Начало верхней половины адресов (код ядра).
const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
/// Период выборок, мкс.
pub const PERIOD_US: u64 = 1_000;
/// Самый долгий профиль, с.
pub const MAX_SECONDS: u64 = 16;
/// Цепочек в выводе не больше.
const MAX_STACKS: usize = 1500;
/// Отметка выборки в программе (кольцо 3) вместо адреса.
const USER: u64 = 1;
/// Отметка простоя: прервана инструкция сразу после `hlt`.
const IDLE: u64 = 2;
/// Код операции `hlt`.
const HLT: u8 = 0xF4;

static RING: [[AtomicU64; DEPTH]; SAMPLES] =
    [const { [const { AtomicU64::new(0) }; DEPTH] }; SAMPLES];
static NEXT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Локальный APIC CPU 0 (куда слать NMI).
static BSP_APIC: AtomicU32 = AtomicU32::new(0);
/// Ядро и программа (кольцо 3) каждой выборки: `ядро << 32 | pid`.
static WHERE: [AtomicU64; SAMPLES] = [const { AtomicU64::new(0) }; SAMPLES];
/// Выборки со всех ядер, а не только с CPU 0.
static ALL: AtomicBool = AtomicBool::new(false);
/// Отправлено NMI за профиль (выборок может быть меньше: NMI не вкладываются).
static SENT: AtomicU64 = AtomicU64::new(0);
/// Номер ядра-сборщика в `smp` (`usize::MAX` — нет).
static SAMPLER: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Профиль уже идёт (вторая команда — отказ).
static BUSY: AtomicBool = AtomicBool::new(false);

/// Снимает профиль при выходе из [`run`], в том числе при отмене команды.
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
        BUSY.store(false, Ordering::Release);
    }
}

/// Вызывается на CPU 0 при старте.
pub fn init() {
    BSP_APIC.store(crate::apic::id(), Ordering::Relaxed);
}

/// Идёт ли профиль.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Ядро `index` (в `smp`) — сборщик: заданий не получает, пока идёт профиль.
pub fn is_sampler(index: usize) -> bool {
    active() && SAMPLER.load(Ordering::Relaxed) == index
}

/// Цикл сборщика на другом ядре: пока идёт профиль, раз в [`PERIOD_US`] — NMI
/// на CPU 0. Прерывания на ядре выключены.
pub fn sampler_loop() {
    let mut next = crate::time::uptime_us();
    while active() {
        let now = crate::time::uptime_us();
        if now < next {
            core::hint::spin_loop();
            continue;
        }
        next = now + PERIOD_US;
        crate::apic::send_nmi(BSP_APIC.load(Ordering::Relaxed));
        SENT.fetch_add(1, Ordering::Relaxed);
        if ALL.load(Ordering::Relaxed) {
            SENT.fetch_add(crate::smp::sample_others(), Ordering::Relaxed);
        }
    }
}

/// `cpu` — номер ядра, `pid` — программа, если выборка в ней.
fn record(chain: &[u64; DEPTH], cpu: u64, pid: u32) {
    let i = NEXT.fetch_add(1, Ordering::Relaxed);
    if i >= SAMPLES {
        return;
    }
    WHERE[i].store(cpu << 32 | u64::from(pid), Ordering::Relaxed);
    for (slot, &v) in RING[i].iter().zip(chain) {
        slot.store(v, Ordering::Relaxed);
    }
}

/// NMI в кольце 0. `rbp` — регистр прерванного кода, `stacks` — стеки ядра
/// этого CPU: цепочка читается только внутри них. Без блокировок и без
/// выделения памяти.
pub fn sample_kernel(rip: u64, rbp: u64, cpu: u64, stacks: [(u64, u64); 2]) {
    if !active() {
        return;
    }
    let mut chain = [0u64; DEPTH];
    // Простой: ядро стоит в `hlt` (NMI будит его, rip — следующая
    // инструкция). Код ядра — в его образе, байт перед rip читается.
    // SAFETY: rip — адрес в коде ядра (кольцо 0), байт перед ним — тоже.
    if rip >= KERNEL_HALF && unsafe { ((rip - 1) as *const u8).read_volatile() } == HLT {
        chain[0] = IDLE;
        record(&chain, cpu, 0);
        return;
    }
    chain[0] = rip;
    let mut fp = rbp;
    for slot in chain.iter_mut().skip(1) {
        // `top - fp`, а не `fp + 16`: в окне входа в ядро rbp — ещё
        // программы, и rbp у самого конца адресного пространства
        // переполнил бы сумму и прошёл бы проверку (FAILURES Я2, как в
        // `smp`; аудит 2026-12-17, P2-C1).
        let inside = stacks
            .iter()
            .any(|&(low, top)| fp >= low && fp < top && top - fp >= 16);
        if !inside || fp % 8 != 0 {
            break;
        }
        // SAFETY: fp и fp + 8 внутри стека ядра этого CPU (проверено выше).
        let (next, ret) = unsafe {
            (
                (fp as *const u64).read_volatile(),
                ((fp + 8) as *const u64).read_volatile(),
            )
        };
        if ret == 0 {
            break;
        }
        *slot = ret;
        if next <= fp {
            break;
        }
        fp = next;
    }
    record(&chain, cpu, 0);
}

/// NMI на ядре `cpu` в программе `pid` на инструкции `rip`.
pub fn sample_user(cpu: u64, pid: u32, rip: u64) {
    if active() {
        let mut chain = [0u64; DEPTH];
        chain[0] = USER;
        chain[1] = rip;
        record(&chain, cpu, pid);
    }
}

/// Собирает профиль `seconds` секунд и возвращает текст: строка `anchor`,
/// итоги, затем цепочки по убыванию числа выборок (`число адрес адрес ...`).
/// `all` — со всех ядер: ещё строки `cpu` с долями и `user` с местами в
/// программах.
pub async fn run(seconds: u64, all: bool) -> Result<String, String> {
    let Some(sampler) = crate::smp::sampler_index() else {
        return Err(String::from("profile needs at least 2 CPUs"));
    };
    if BUSY.swap(true, Ordering::AcqRel) {
        return Err(String::from("profile is already running"));
    }
    // Команду могут отменить посреди ожидания (обрыв SSH, Ctrl-C): тогда
    // страж снимает профиль, и ядро-сборщик возвращается к заданиям, а не
    // шлёт NMI до перезагрузки (аудит 2026-12-17, P2-H2).
    let guard = Guard;
    let seconds = seconds.clamp(1, MAX_SECONDS);
    NEXT.store(0, Ordering::Relaxed);
    SENT.store(0, Ordering::Relaxed);
    SAMPLER.store(sampler, Ordering::Relaxed);
    ALL.store(all, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
    crate::smp::wake(sampler);
    crate::timer::sleep_ms(seconds * 1000).await;
    ACTIVE.store(false, Ordering::Release);
    // Последний NMI мог ещё писать: подождать, пока он закончится.
    crate::timer::sleep_ms(5).await;
    let n = NEXT.load(Ordering::Relaxed).min(SAMPLES);
    let mut stacks: BTreeMap<[u64; DEPTH], u32> = BTreeMap::new();
    let (mut user, mut idle) = (0u32, 0u32);
    let mut cpus: BTreeMap<u64, [u32; 3]> = BTreeMap::new();
    let mut places: BTreeMap<(u32, u64), u32> = BTreeMap::new();
    for (row, place) in RING[..n].iter().zip(&WHERE) {
        let place = place.load(Ordering::Relaxed);
        let cpu = cpus.entry(place >> 32).or_default();
        let chain: [u64; DEPTH] = core::array::from_fn(|k| row[k].load(Ordering::Relaxed));
        if chain[0] == USER {
            user += 1;
            cpu[0] += 1;
            *places.entry((place as u32, chain[1])).or_insert(0) += 1;
        } else if chain[0] == IDLE {
            idle += 1;
            cpu[1] += 1;
        } else {
            cpu[2] += 1;
            *stacks.entry(chain).or_insert(0) += 1;
        }
    }
    drop(guard);
    let mut sorted: alloc::vec::Vec<_> = stacks.into_iter().collect();
    sorted.sort_by_key(|s| core::cmp::Reverse(s.1));
    let mut text = String::new();
    let _ = writeln!(
        text,
        "anchor {:#x}",
        sample_kernel as fn(u64, u64, u64, [(u64, u64); 2]) as usize
    );
    let _ = writeln!(
        text,
        "seconds {seconds} sent {} samples {n} user {user} idle {idle} stacks {}",
        SENT.load(Ordering::Relaxed),
        sorted.len()
    );
    if all {
        for (cpu, [user, idle, kernel]) in cpus {
            let _ = writeln!(text, "cpu {cpu} user {user} idle {idle} kernel {kernel}");
        }
        let mut places: alloc::vec::Vec<_> = places.into_iter().collect();
        places.sort_by_key(|p| core::cmp::Reverse(p.1));
        for ((pid, rip), count) in places.into_iter().take(MAX_STACKS) {
            let _ = writeln!(text, "user {pid} {count} {rip:x}");
        }
    }
    // Вывод консоли ограничен: редкие цепочки — одной строкой (адрес 0).
    let rare: u32 = sorted.iter().skip(MAX_STACKS).map(|s| s.1).sum();
    sorted.truncate(MAX_STACKS);
    if rare > 0 {
        let _ = writeln!(text, "{rare} 0");
    }
    for (chain, count) in sorted {
        let _ = write!(text, "{count}");
        for &a in chain.iter().take_while(|&&a| a != 0) {
            let _ = write!(text, " {a:x}");
        }
        text.push('\n');
    }
    Ok(text)
}
