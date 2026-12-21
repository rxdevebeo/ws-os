//! Замер цены памяти (фича `mem-profile`): сколько раз и сколько
//! времени CPU 0 и остальные ядра берут и отдают кучу и кадры, копируют
//! вызовы через временные буферы и выводят потоки из программы. Без фичи
//! таймеры пусты.
//!
//! Каждый вызов считается, время частых — у каждого шестнадцатого: `rdtsc` на
//! каждом стоил бы столько же, сколько сам вызов. Счётчики у каждого ядра
//! свои, иначе замер сам создал бы общую строку кеша. Вывод — строки
//! `memprof_*` в `metrics`.

/// Что замеряется.
#[derive(Clone, Copy)]
pub enum Op {
    /// Выделение и возврат в куче ядра, целиком.
    HeapAlloc,
    HeapFree,
    /// Из них — мимо списков классов, в общей куче.
    HeapSlow,
    /// Ожидание занятого списка класса.
    HeapWait,
    /// Кадр программе: проверка резерва и сам кадр, без обнуления.
    Frame,
    /// Возврат пачки кадров.
    FrameFree,
    /// Страница по обращению, целиком.
    Fault,
    /// Временный буфер вызова на другом ядре: выделение и обнуление.
    Buffer,
    /// Вывод потоков процесса с других ядер: ожидание.
    Evict,
    /// Запрет на возврат потоков: от вывода до конца правки таблиц.
    Hold,
}

#[cfg(not(feature = "mem-profile"))]
mod imp {
    use super::Op;

    pub struct Timer;

    impl Timer {
        #[inline(always)]
        pub fn start(_op: Op) -> Self {
            Self
        }

        #[inline(always)]
        pub fn stop(self) {}
    }

    pub fn render(_out: &mut alloc::string::String) {}
}

#[cfg(feature = "mem-profile")]
mod imp {
    use super::Op;
    use crate::smp::MAX_CPUS;
    use crate::time::{rdtsc, tsc_hz};
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// Имя и доля вызовов со временем (маска номера).
    const OPS: [(&str, u64); 10] = [
        ("heap_alloc", 15),
        ("heap_free", 15),
        ("heap_slow", 0),
        ("heap_wait", 0),
        ("frame", 15),
        ("frame_free", 0),
        ("fault", 0),
        ("buffer", 15),
        ("evict", 0),
        ("hold", 0),
    ];

    /// Вызовов, тактов в измеренных и наибольшее.
    #[repr(align(64))]
    struct Cell {
        calls: AtomicU64,
        timed: AtomicU64,
        ticks: AtomicU64,
        max: AtomicU64,
    }

    static CELLS: [[Cell; OPS.len()]; MAX_CPUS] = [const {
        [const {
            Cell {
                calls: AtomicU64::new(0),
                timed: AtomicU64::new(0),
                ticks: AtomicU64::new(0),
                max: AtomicU64::new(0),
            }
        }; OPS.len()]
    }; MAX_CPUS];

    pub struct Timer {
        op: Op,
        /// 0 — этот вызов только сосчитан.
        from: u64,
    }

    fn cell(op: Op) -> &'static Cell {
        &CELLS[usize::from(crate::smp::cpu_now())][op as usize]
    }

    impl Timer {
        pub fn start(op: Op) -> Self {
            let n = cell(op).calls.fetch_add(1, Relaxed);
            let from = if n & OPS[op as usize].1 == 0 { rdtsc() } else { 0 };
            Self { op, from }
        }

        pub fn stop(self) {
            if self.from == 0 {
                return;
            }
            let ticks = rdtsc().wrapping_sub(self.from);
            let cell = cell(self.op);
            cell.timed.fetch_add(1, Relaxed);
            cell.ticks.fetch_add(ticks, Relaxed);
            cell.max.fetch_max(ticks, Relaxed);
        }
    }

    /// `memprof_ЧТО_{cpu0,ap}_{calls,ns,max_ns}`: `ns` — оценка на все вызовы,
    /// уже без цены самого `rdtsc`.
    pub fn render(out: &mut alloc::string::String) {
        let hz = tsc_hz();
        if hz == 0 {
            return;
        }
        let ns = |ticks: u64| (u128::from(ticks) * 1_000_000_000 / u128::from(hz)) as u64;
        let empty = (0..64)
            .map(|_| {
                let from = rdtsc();
                rdtsc().wrapping_sub(from)
            })
            .min()
            .unwrap_or(0);
        let _ = writeln!(out, "memprof_rdtsc_ns {}", ns(empty));
        for (i, (name, _)) in OPS.iter().enumerate() {
            for (cpus, who) in [(&CELLS[..1], "cpu0"), (&CELLS[1..], "ap")] {
                let sum = |f: fn(&Cell) -> &AtomicU64| -> u64 {
                    cpus.iter().map(|c| f(&c[i]).load(Relaxed)).sum()
                };
                let (calls, timed) = (sum(|c| &c.calls), sum(|c| &c.timed));
                let ticks = sum(|c| &c.ticks).saturating_sub(timed * empty);
                let max = cpus.iter().map(|c| c[i].max.load(Relaxed)).max().unwrap_or(0);
                let all = (u128::from(ticks) * u128::from(calls))
                    .checked_div(u128::from(timed))
                    .unwrap_or(0) as u64;
                let _ = writeln!(out, "memprof_{name}_{who}_calls {calls}");
                let _ = writeln!(out, "memprof_{name}_{who}_ns {}", ns(all));
                let _ = writeln!(out, "memprof_{name}_{who}_max_ns {}", ns(max));
            }
        }
    }
}

pub use imp::{Timer, render};
