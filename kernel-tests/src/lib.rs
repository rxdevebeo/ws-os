//! Хостовый стенд для модулей ядра, которые не зависят от инструкций
//! привилегированного режима. Исходники ядра включаются как есть (`#[path]`),
//! а зависимости ядра (`sync`, `time`, `metrics`, `net`, ...) заменены
//! минимальными заглушками с управляемым состоянием. Так фильтр кадров,
//! разбор правил и прочая логика проверяются на хосте без QEMU.
//!
//! Тесты живут в `#[cfg(test)]`-модулях самих файлов ядра: в обычной сборке
//! ядра они не компилируются, а здесь включаются вместе с тестовым крейтом.

#![allow(dead_code)]

extern crate alloc;

macro_rules! log {
    ($subsystem:expr, $($arg:tt)*) => {{
        let _ = ($subsystem, format_args!($($arg)*));
    }};
}

macro_rules! log_quoting {
    ($($arg:tt)*) => { log!($($arg)*) };
}

#[path = "../../kernel/src/aml.rs"]
pub mod aml;
pub mod apps;
pub mod arch;
pub mod audit;
pub mod boot;
pub mod config;
pub mod executor;
pub mod limits;
pub mod memory;
pub mod metrics;
pub mod net;
#[path = "../../kernel/src/out.rs"]
pub mod out;
pub mod rng;
#[path = "../../kernel/src/rtc.rs"]
pub mod rtc;
pub mod scans;
pub mod signals;
pub mod smp;
pub mod steal;
pub mod sync;
pub mod time;
pub mod timer;
pub mod tuning;
pub mod user;

/// Общий замок тестов: заглушки (время, метрики, память, сеть) — глобальные
/// статики, поэтому тесты разных модулей не должны идти параллельно.
/// Под замком все заглушки — как при запуске: порядок тестов случаен, и тест не
/// должен зависеть от того, что оставил предыдущий.
#[cfg(test)]
pub mod testing {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard};

    static SERIAL: Mutex<()> = Mutex::new(());

    std::thread_local! {
        static REFUSE: Cell<bool> = const { Cell::new(false) };
    }

    /// Память хоста, которую тест может «исчерпать» для своего потока.
    struct Host;

    #[global_allocator]
    static HOST: Host = Host;

    // SAFETY: всё, кроме отказа, — у системного распределителя.
    unsafe impl GlobalAlloc for Host {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if REFUSE.try_with(Cell::get).unwrap_or(false) {
                return core::ptr::null_mut();
            }
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Выполняет `f`, а в памяти его потоку отказывает.
    pub fn without_memory<R>(f: impl FnOnce() -> R) -> R {
        REFUSE.set(true);
        let out = f();
        REFUSE.set(false);
        out
    }

    pub fn setup() -> MutexGuard<'static, ()> {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        crate::apps::reset();
        crate::audit::reset();
        crate::boot::reset();
        crate::limits::set_seen(false);
        crate::memory::reset();
        crate::metrics::reset();
        crate::net::reset();
        crate::rng::reset();
        crate::scans::reset();
        crate::signals::reset();
        crate::time::set(0);
        crate::user::signal::reset();
        guard
    }

    #[test]
    fn a_test_does_not_see_the_stubs_of_the_previous_one() {
        let guard = setup();
        crate::apps::set_outbound_names(&["api.example.com"]);
        crate::apps::set_claimed(&[80]);
        crate::limits::set_seen(true);
        crate::memory::set_heap(1, 1, false);
        crate::rng::set_ok(false);
        crate::time::set(5);
        drop(guard);
        let _guard = setup();
        assert!(!crate::apps::outbound_name("api.example.com"));
        assert!(!crate::apps::is_claimed(80));
        assert!(!crate::limits::seen_within([192, 0, 2, 1].into(), 80, 1));
        assert!(crate::memory::heap_allows(1));
        assert!(crate::rng::fill(&mut [0]).is_ok());
        assert_eq!(crate::time::uptime_us(), 0);
    }
}

#[path = "../../kernel/src/blk/lengths.rs"]
pub mod blk_lengths;
#[path = "../../kernel/src/cache.rs"]
pub mod cache;
#[path = "../../kernel/src/daily.rs"]
pub mod daily;
#[path = "../../kernel/src/volume/listed.rs"]
pub mod volume_listed;
/// Части хранилищ, которые не зависят от диска и страниц.
#[path = "../../kernel/src/dbstore/changes.rs"]
pub mod db_changes;
#[path = "../../kernel/src/dbstore/groups.rs"]
pub mod db_groups;
#[allow(clippy::new_without_default)]
#[path = "../../kernel/src/dbstore/owed.rs"]
pub mod db_owed;
#[allow(clippy::result_unit_err)] // API ядра: ошибка без подробностей.
#[path = "../../kernel/src/fs/dirty.rs"]
pub mod fs_dirty;

/// Диск выпусков: то, что не зависит от консоли и подписи.
#[path = "../../kernel/src/release"]
pub mod release {
    pub fn mirror_block(blocks: u64) -> Option<u64> {
        let slot_blocks = blocks.saturating_sub(1) / 2;
        (1 + 2 * slot_blocks < blocks).then(|| blocks - 1)
    }

    pub mod mirror;
}
