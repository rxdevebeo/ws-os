//! Счётчики для метрик ядра: уходят с итогом ближайшего запроса, а без него —
//! в конце круга ([`flush`]).

use crate::sys;
use wsos_gateway::Metric;
use wsos_gateway::ring3::{Counts, Op};
use wsos_httpd::local::Local;

static COUNTS: Local<Counts> = Local::new(Counts::NONE);

pub fn count(metric: Metric) {
    COUNTS.get().count(metric);
}

pub fn take() -> Counts {
    core::mem::replace(&mut *COUNTS.get(), Counts::NONE)
}

pub fn flush() {
    let mut counts = take();
    if counts != Counts::NONE {
        sys::call(Op::Count, 0, 0, &mut counts.0);
    }
}
