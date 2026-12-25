//! Физическая память ядра на хосте: `kernel/src/memory.rs` целиком поверх
//! области в памяти процесса. Сами проверки — в `kernel/src/memory/tests.rs`:
//! им нужны закрытые функции модуля.

// Признаки сборки ядра (`cfg(feature = …)`) этому крейту неизвестны.
#![allow(dead_code, unexpected_cfgs, unused_imports)]

extern crate alloc;

macro_rules! log {
    ($subsystem:expr, $($arg:tt)*) => {{
        let _ = ($subsystem, format_args!($($arg)*));
    }};
}

#[path = "../../kernel/src/memory.rs"]
mod memory;
#[path = "../../kernel/src/memprof.rs"]
mod memprof;

mod sync {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    pub type IrqGuard<'a, T> = MutexGuard<'a, T>;

    pub struct IrqMutex<T>(Mutex<T>);

    impl<T> IrqMutex<T> {
        pub const fn new(_name: &'static str, value: T) -> Self {
            Self(Mutex::new(value))
        }

        pub fn lock(&self) -> IrqGuard<'_, T> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }
}

mod metrics {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    pub struct Metric(AtomicU64);

    impl Metric {
        pub fn get(&self) -> u64 {
            self.0.load(Relaxed)
        }
        pub fn set(&self, v: u64) {
            self.0.store(v, Relaxed);
        }
        pub fn inc(&self) {
            self.add(1);
        }
        pub fn add(&self, v: u64) {
            self.0.fetch_add(v, Relaxed);
        }
        pub fn add_get(&self, v: u64) -> u64 {
            self.0.fetch_add(v, Relaxed) + v
        }
        pub fn sub(&self, v: u64) {
            self.0.fetch_sub(v, Relaxed);
        }
        pub fn max(&self, v: u64) {
            self.0.fetch_max(v, Relaxed);
        }
    }

    macro_rules! metrics {
        ($($name:ident)*) => { $(pub static $name: Metric = Metric(AtomicU64::new(0));)* };
    }
    metrics! {
        ALLOC_FAULTS FRAMES_FREE FRAMES_FREE_2M FRAMES_RESERVE_REFUSED HEAP_CACHED
        HEAP_GROW_REFUSED HEAP_PEAK HEAP_RECLAIMS HEAP_SIZE HEAP_USED
    }
}

mod config {
    pub const ACCEPT_BACKLOG: usize = 0;
    pub const BUILTIN_HTTP: bool = false;
    pub const MAX_CONNECTIONS: usize = 0;
    pub const TCP_TX_BUFFER: usize = 0;
    pub const TX_LAZY: bool = false;
}

mod gateway {
    pub fn conns() -> usize {
        0
    }
}

mod interrupts {
    pub fn heap_in_irq(_what: &str) {}
}

mod rng {
    pub fn has_hardware() -> bool {
        false
    }
    pub fn layout_u64() -> u64 {
        0
    }
}

mod smp {
    pub fn cpu_now() -> usize {
        1
    }
}

mod tripwire {
    pub const MAX_RANGES: usize = 8;
}

mod user {
    pub mod speculation {
        pub fn tables_changed() {}
    }
}
