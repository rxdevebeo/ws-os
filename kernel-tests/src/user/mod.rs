//! Заглушки модуля пользовательских процессов для хостовых тестов ядра.

use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

#[path = "../../../kernel/src/user/budget.rs"]
pub mod budget;
#[path = "../../../kernel/src/user/copied.rs"]
pub mod copied;
#[path = "../../../kernel/src/user/cpu.rs"]
pub mod cpu;
#[allow(clippy::new_without_default)]
#[path = "../../../kernel/src/user/pressure.rs"]
pub mod pressure;
#[path = "../../../kernel/src/user/denials.rs"]
pub mod denials;
#[path = "../../../kernel/src/user/neighbours.rs"]
pub mod neighbours;
#[path = "../../../kernel/src/user/per_minute.rs"]
pub mod per_minute;
#[path = "../../../kernel/src/user/pi.rs"]
pub mod pi;
#[path = "../../../kernel/src/user/io.rs"]
pub mod io;
#[path = "../../../kernel/src/user/ticks.rs"]
pub mod ticks;
#[allow(clippy::new_without_default)]
#[path = "../../../kernel/src/user/itimer.rs"]
pub mod itimer;

pub mod socket {
    pub const EPHEMERAL_START: u16 = 49152;
    pub const CONN_HEAP: u64 = 32 * 1024;
}

pub mod poll {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// Счётчик пробуждений вместо списка waker'ов.
    pub struct Waiters {
        wakes: AtomicU64,
    }

    impl Default for Waiters {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Waiters {
        pub const fn new() -> Self {
            Self {
                wakes: AtomicU64::new(0),
            }
        }

        pub fn wake_all(&self) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }

        pub fn register(&self, _waker: &core::task::Waker) {}

        pub fn wakes(&self) -> u64 {
            self.wakes.load(Ordering::Relaxed)
        }

        pub fn reset(&self) {
            self.wakes.store(0, Ordering::Relaxed);
        }
    }
}

pub mod signal {
    use std::sync::Mutex;

    static POSTED: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());

    pub fn post_kernel(proc: &super::Process, sig: u32) {
        POSTED.lock().unwrap().push((proc.pid, sig));
    }

    pub fn posted() -> Vec<(u32, u32)> {
        POSTED.lock().unwrap().clone()
    }

    pub fn reset() {
        POSTED.lock().unwrap().clear();
    }
}

/// Линейная память процесса для `setitimer`: адрес — смещение в `bytes`.
#[derive(Default)]
pub struct Space {
    pub bytes: Vec<u8>,
}

#[allow(clippy::result_unit_err)] // API ядра: ошибка без подробностей.
impl Space {
    pub fn new(len: usize) -> Self {
        Self {
            bytes: alloc::vec![0; len],
        }
    }

    pub fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), ()> {
        let start = usize::try_from(addr).map_err(|_| ())?;
        let end = start.checked_add(out.len()).ok_or(())?;
        let src = self.bytes.get(start..end).ok_or(())?;
        out.copy_from_slice(src);
        Ok(())
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), ()> {
        let start = usize::try_from(addr).map_err(|_| ())?;
        let end = start.checked_add(data.len()).ok_or(())?;
        let dst = self.bytes.get_mut(start..end).ok_or(())?;
        dst.copy_from_slice(data);
        Ok(())
    }
}

pub struct Process {
    pub pid: u32,
    pub cpu_us: AtomicU64,
    pub prof: itimer::ProfTimer,
    pub space: crate::sync::IrqMutex<Space>,
}

pub struct Thread {
    pub proc: Process,
}
