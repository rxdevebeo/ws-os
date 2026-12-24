//! Сторож исполнителя CPU 0 (FAILURES Я1): весь код ядра — на CPU 0, и
//! задача, которая крутится без уступки, или ожидание под блокировкой с
//! выключенными прерываниями останавливают сеть, SSH и программы. Без
//! сторожа машина висит, пока её не перезагрузит человек.
//!
//! Исполнитель отмечает начало каждого круга ([`beat`]); прерывание таймера
//! любого ядра проверяет отметку ([`check`]). Круг дольше [`LIMIT_US`] —
//! сброс машины: на CPU 0 (задача крутится с включёнными прерываниями) — с
//! сообщением в лог и паузой, как паника; на другом ядре (CPU 0 стоит с
//! выключенными прерываниями) — строка в COM1 без блокировок и сброс.
//! Загрузка после такого сброса считается аварийной (`boot.rs`).
//!
//! Предел больше самого долгого законного ожидания на CPU 0 — синхронного
//! запроса к диску со сроком 30 с (`blk::ON_THE_SPOT_US`). До запуска исполнителя
//! (загрузка, монтирование тома) сторож не взведён. Остановка всей машины
//! (пауза, снимок, миграция) — не зависание: в ней молчал и таймер
//! (`wsos_clock::stall`). На одном ядре зависание
//! с выключенными прерываниями сторож не видит.

use crate::smp::MAX_CPUS;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use wsos_clock::stall::{self, Beat};

/// Наибольшая длина круга исполнителя, мкс (в сборке проверки — 5 с).
pub const LIMIT_US: u64 = if cfg!(any(
    feature = "watchdog-test",
    feature = "watchdog-test-irqoff"
)) {
    5_000_000
} else {
    45_000_000
};

/// Начало последнего круга исполнителя, мкс с загрузки; 0 — не взведён.
static BEAT_US: AtomicU64 = AtomicU64::new(0);
static FIRED: AtomicBool = AtomicBool::new(false);
/// Отметка, которую после остановки машины поставил сторож, а не исполнитель.
static FORGIVEN_US: AtomicU64 = AtomicU64::new(0);
/// Прошлая проверка на каждом ядре, мкс с загрузки.
static TICK_US: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Начало круга исполнителя; заодно перезаряжает аппаратный сторож
/// (`itco.rs`).
pub fn beat(now_us: u64) {
    BEAT_US.store(now_us.max(1), Ordering::Relaxed);
    crate::itco::feed(now_us);
}

/// Ядро останавливается само (`boot::power_off_clean`): исполнитель больше
/// не отметится, и это не сбой.
pub fn disarm() {
    BEAT_US.store(0, Ordering::Relaxed);
    crate::itco::stop();
}

/// Проверка из прерывания таймера (любое ядро).
pub fn check() {
    let beat = BEAT_US.load(Ordering::Relaxed);
    if beat == 0 {
        return;
    }
    let now = crate::time::uptime_us();
    let cpu = crate::user::trap::cpu_index() as usize;
    let tick = TICK_US
        .get(cpu)
        .map_or(0, |tick| tick.swap(now, Ordering::Relaxed));
    let forgiven = beat == FORGIVEN_US.load(Ordering::Relaxed);
    let verdict = stall::beat(now, beat, tick, forgiven, LIMIT_US);
    match verdict {
        Beat::Alive => return,
        Beat::Resumed => {
            // Исполнитель успел отметиться сам — прощать нечего.
            FORGIVEN_US.store(now, Ordering::Relaxed);
            if BEAT_US
                .compare_exchange(beat, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                crate::metrics::WATCHDOG_RESUMED.inc();
            }
            return;
        }
        Beat::Stuck(_) | Beat::Backwards => {}
    }
    if FIRED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::metrics::WATCHDOG_FIRED.inc();
    if verdict == Beat::Backwards {
        // Ни один срок ядра больше не наступит, пока счётчик не догонит.
        log_raw!(
            "watchdog",
            "TSC went back by {} s (snapshot or migration): rebooting",
            (beat - now) / 1_000_000
        );
        crate::reboot()
    }
    if cpu == 0 {
        log_raw!(
            "watchdog",
            "CPU 0 executor stuck for {} s: rebooting",
            now.saturating_sub(beat) / 1_000_000
        );
        crate::reboot()
    }
    // CPU 0 стоит с выключенными прерываниями и, возможно, держит блокировку
    // лога: `log_raw` ждёт её недолго (занята — прямой вывод в порт). Отчёт о
    // сбое пишет сам CPU 0 по NMI (`crash::save`).
    log_raw!(
        "watchdog",
        "CPU 0 executor stuck with interrupts off (seen from another CPU): resetting"
    );
    crate::crash::save();
    crate::arch::reset()
}

/// Проверка сторожа: через 3 с после запуска задача исполнителя крутится
/// без уступки — с включёнными прерываниями (сброс с CPU 0) или с
/// выключенными (сброс с другого ядра).
pub fn spawn_test() {
    #[cfg(feature = "tsc-jump-test")]
    crate::executor::spawn(jump_test());
    if !cfg!(any(
        feature = "watchdog-test",
        feature = "watchdog-test-irqoff"
    )) {
        return;
    }
    crate::executor::spawn(async {
        crate::timer::sleep_ms(3000).await;
        let irqoff = cfg!(feature = "watchdog-test-irqoff");
        log!(
            "test",
            "watchdog-test: executor task spins forever (interrupts {})",
            if irqoff { "off" } else { "on" }
        );
        crate::serial::flush();
        if irqoff {
            x86_64::instructions::interrupts::disable();
        }
        loop {
            core::hint::spin_loop();
        }
    });
}

/// Счётчик тактов прыгает вперёд дальше срока сторожа, потом назад. После
/// прыжка задача держит ядро: первым его видит таймер, а не исполнитель.
#[cfg(feature = "tsc-jump-test")]
async fn jump_test() {
    const FORWARD_S: i64 = 60;
    const BACK_S: i64 = -65;
    crate::timer::sleep_ms(5_000).await;
    for seconds in [FORWARD_S, BACK_S] {
        log!("test", "tsc-jump-test: {seconds} s");
        crate::serial::flush();
        crate::time::jump(seconds);
        crate::time::spin_us(500_000);
        crate::timer::sleep_ms(5_000).await;
        log!(
            "test",
            "tsc-jump-test: running after {seconds} s, resumed {}, fired {}",
            crate::metrics::WATCHDOG_RESUMED.get(),
            crate::metrics::WATCHDOG_FIRED.get()
        );
    }
}
