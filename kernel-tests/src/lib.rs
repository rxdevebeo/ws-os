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
pub mod sync;
pub mod time;
pub mod user;

/// Общий замок тестов: заглушки (время, метрики, память, сеть) — глобальные
/// статики, поэтому тесты разных модулей не должны идти параллельно.
#[cfg(test)]
pub mod testing {
    use std::sync::{Mutex, MutexGuard};

    static SERIAL: Mutex<()> = Mutex::new(());

    pub fn setup() -> MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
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
