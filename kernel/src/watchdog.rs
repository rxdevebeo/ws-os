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
//! запроса к диску со сроком 30 с (`blk.rs`). До запуска исполнителя
//! (загрузка, монтирование тома) сторож не взведён. На одном ядре зависание
//! с выключенными прерываниями сторож не видит.
//!
//! Машину могут приостановить снаружи (снимок, перенос, перегруженный хост):
//! тогда молчат таймеры всех ядер сразу. Такой провал — не зависание, один раз
//! за круг он не считается.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

/// Все ядра молчали дольше — машина стояла целиком, мкс.
const PAUSE_US: u64 = 5_000_000;
/// Последняя проверка на любом ядре, с точностью [`SEEN_STEP_US`].
static SEEN_US: AtomicU64 = AtomicU64::new(0);
const SEEN_STEP_US: u64 = 100_000;
/// Начало круга, которому пауза уже прощена.
static FORGIVEN_US: AtomicU64 = AtomicU64::new(0);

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
    let now = crate::time::uptime_us();
    // Раньше `BEAT_US`: новая отметка здесь значит, что круг уже сдвинут.
    let silent = now.saturating_sub(SEEN_US.load(Ordering::Acquire));
    let beat = BEAT_US.load(Ordering::Acquire);
    if beat == 0 {
        SEEN_US.store(now, Ordering::Release);
        return;
    }
    if silent > PAUSE_US && FORGIVEN_US.load(Ordering::Acquire) != beat {
        // Исполнитель мог начать новый круг сам — тогда сдвигать нечего.
        if BEAT_US
            .compare_exchange(beat, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            FORGIVEN_US.store(now, Ordering::Release);
        }
        SEEN_US.store(now, Ordering::Release);
        return;
    }
    if silent > SEEN_STEP_US {
        SEEN_US.store(now, Ordering::Release);
    }
    let stuck = now.saturating_sub(beat);
    if stuck < LIMIT_US || FIRED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::metrics::WATCHDOG_FIRED.inc();
    if crate::user::trap::cpu_index() == 0 {
        log_raw!(
            "watchdog",
            "CPU 0 executor stuck for {} s: rebooting",
            stuck / 1_000_000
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
