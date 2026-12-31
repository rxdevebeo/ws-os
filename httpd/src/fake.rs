//! Часы, ядро и счётчики для тестов кэша.

use crate::local::Local;

/// Выпуск программы, которому ядро отдало бы запрос.
pub static GENERATION: Local<u32> = Local::new(0);

pub mod clock {
    use crate::local::Local;

    pub static NOW_US: Local<u64> = Local::new(0);

    pub fn now_us() -> u64 {
        *NOW_US.get()
    }

    /// Срок в тестах не наступает.
    pub fn sleep_until(_: u64) -> core::future::Pending<()> {
        core::future::pending()
    }
}

pub mod sys {
    use wsos_gateway::ring3::Op;

    pub fn call(op: Op, _: u32, _: u64, _: &mut [u8]) -> i64 {
        match op {
            Op::Generation => (*super::GENERATION.get()).into(),
            _ => 0,
        }
    }
}

pub mod counts {
    pub fn count(_: wsos_gateway::Metric) {}
}
