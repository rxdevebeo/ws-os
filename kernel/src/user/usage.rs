//! Бюджеты на подходе к пределу: занято и предел по каждому процессу
//! программы — в `ps` и `/metrics`, предупреждение в лог на [`WARN_PCT`].
//! Без этого программа узнаёт о пределе отказом вызова.

use super::{Process, each_process};
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Сколько бюджетов показывает [`Process::usage`].
const BUDGETS: usize = 7;

/// Наибольшее занятое по бюджетам с загрузки — по программе: экземпляры и
/// перезапуски вместе (`budgets` в консоли, `wsos dev report`). Замер — раз
/// в [`PERIOD_MS`]; куча ядра — точный пик процесса, и при его выходе.
struct Peak {
    program: String,
    used: [u64; BUDGETS],
    limit: [u64; BUDGETS],
}

static PEAKS: IrqMutex<Vec<Peak>> = IrqMutex::new("budget peaks", Vec::new());

/// Строка таблицы пиков программы `name` (новая, если её нет).
fn with_peak(peaks: &mut Vec<Peak>, name: &str) -> usize {
    if let Some(i) = peaks.iter().position(|p| p.program == name) {
        return i;
    }
    peaks.push(Peak {
        program: String::from(name),
        used: [0; BUDGETS],
        limit: [0; BUDGETS],
    });
    peaks.len() - 1
}

/// Учесть занятое процессом программы сейчас.
fn note_peak(p: &Process) {
    let usage = p.usage();
    let heap_peak = p.heap.usage().1;
    let mut peaks = PEAKS.lock();
    let i = with_peak(&mut peaks, &p.name);
    let e = &mut peaks[i];
    for (k, u) in usage.iter().enumerate() {
        let used = if u.budget == "kernel_heap_kib" {
            heap_peak
        } else {
            u.used
        };
        e.used[k] = e.used[k].max(used);
        e.limit[k] = u.limit;
    }
}

/// Выход процесса программы: точный пик его кучи ядра.
pub fn note_exit(p: &Process) {
    if p.policy.data.is_none() {
        return;
    }
    let (_, peak) = p.heap.usage();
    let mut peaks = PEAKS.lock();
    let i = with_peak(&mut peaks, &p.name);
    // Порядок бюджетов — как в [`Process::usage`]: куча ядра вторая.
    peaks[i].used[1] = peaks[i].used[1].max(peak);
    peaks[i].limit[1] = p.heap.limit();
}

/// Пики для консоли: `ПРОГРАММА БЮДЖЕТ ПИК ПРЕДЕЛ` в единицах бюджета
/// манифеста; предела нет — `-`.
pub fn peaks_text() -> String {
    // Свежий замер: пик между замерами иначе не виден до следующего.
    programs(note_peak);
    let names = ["memory_mib", "kernel_heap_kib", "threads", "fds", "tmp_mib", "data_mib", "data_files"];
    let units = [256u64, 1024, 1, 1, 1 << 20, 1 << 20, 1];
    let mut out = String::new();
    for p in PEAKS.lock().iter() {
        for k in 0..BUDGETS {
            let _ = write!(
                out,
                "{} {} {} ",
                p.program,
                names[k],
                p.used[k].div_ceil(units[k])
            );
            if p.limit[k] == 0 {
                out.push_str("-\n");
            } else {
                let _ = writeln!(out, "{}", p.limit[k] / units[k]);
            }
        }
    }
    out
}

const WARN_PCT: u64 = 80;
/// Предупреждение повторяется, только если занятое успело упасть ниже.
const REARM_PCT: u64 = 60;
const PERIOD_MS: u64 = 5_000;

/// Один бюджет процесса.
pub struct Usage {
    /// Ключ бюджета в манифесте.
    pub budget: &'static str,
    pub used: u64,
    /// 0 — предела нет.
    pub limit: u64,
    /// Делитель и единица для человека.
    unit: (u64, &'static str),
}

impl Usage {
    pub fn percent(&self) -> Option<u64> {
        (self.limit != 0).then(|| self.used * 100 / self.limit)
    }
}

/// Ступень свободной памяти машины для программ.
const FREE_STEP: u64 = 64 << 20;

impl Process {
    /// Память, которую видит процесс (`sysinfo`, `/proc/meminfo`), байт:
    /// всего и свободно. Предел процесса меньше памяти машины — показан он:
    /// по этим числам рантаймы выбирают размер кучи и собирают мусор, не
    /// дойдя до отказа в странице. Свободное у машины — ступенями: точное число
    /// показывало бы программе, что делают соседи.
    pub fn memory(&self) -> (u64, u64) {
        let (total, free) = crate::memory::usage();
        if self.policy.is_unrestricted() {
            return (total, free);
        }
        let free = free / FREE_STEP * FREE_STEP;
        match self.space.lock().pages() {
            (_, 0) => (total, free),
            (used, limit) => (
                total.min(limit << 12),
                free.min(limit.saturating_sub(used) << 12),
            ),
        }
    }

    /// Занятое и пределы: память, куча ядра, потоки, дескрипторы, `/tmp`.
    pub fn usage(&self) -> [Usage; BUDGETS] {
        let (pages, page_limit) = self.space.lock().pages();
        let (files, file_limit) = {
            let files = self.files.lock();
            (files.open_count(), files.limit)
        };
        let (data, data_limit) = self.policy.data.as_ref().map_or((0, 0), |d| (d.used(), d.limit()));
        let (names, name_limit) = self.policy.data.as_ref().map_or((0, 0), |d| d.names());
        let usage = |budget, used, limit, unit| Usage {
            budget,
            used,
            limit,
            unit,
        };
        [
            usage("memory_mib", pages, page_limit, (256, " MiB")),
            usage(
                "kernel_heap_kib",
                self.heap.usage().0,
                self.heap.limit(),
                (1024, " KiB"),
            ),
            usage(
                "threads",
                u64::from(self.threads()),
                u64::from(super::MAX_THREADS.min(self.policy.budget.threads)),
                (1, ""),
            ),
            usage("fds", files as u64, file_limit as u64, (1, "")),
            // Счёт по имени процесса: переживает перезапуск, пока файлы не
            // удалены.
            usage(
                "tmp_mib",
                self.tmp.used(),
                self.tmp.limit(),
                (1 << 20, " MiB"),
            ),
            // Счёт области: один у всех её процессов.
            usage("data_mib", data, data_limit, (1 << 20, " MiB")),
            usage("data_files", names, name_limit, (1, "")),
        ]
    }
}

/// Процессы программ и заданий манифеста; у процессов ядра (SSH, HTTP) — свои пределы.
fn programs(mut f: impl FnMut(&Process)) {
    each_process(|p| {
        if p.policy.data.is_some() {
            f(p);
        }
    });
}

/// Строки `budget_used_pct{…}` для `/metrics`.
pub fn render(out: &mut String) {
    programs(|p| {
        for u in p.usage() {
            if let Some(pct) = u.percent() {
                let _ = writeln!(
                    out,
                    "budget_used_pct{{program=\"{}\",pid=\"{}\",budget=\"{}\"}} {pct}",
                    p.name, p.pid, u.budget
                );
            }
        }
    });
}

/// Общий предел файлов в памяти: `/data` и `/tmp` всех программ. У
/// единственной программы без `data_mib` своего предела нет, и без этого она
/// узнавала бы о нехватке памяти под файлы только отказом записи.
fn watch_files(told: bool) -> bool {
    let limit = crate::fs::mem_limit();
    let used = limit.saturating_sub(crate::fs::mem_left());
    let pct = used * 100 / limit.max(1);
    if pct >= WARN_PCT && !told {
        log!(
            "user",
            "WARNING: files in memory at {pct}%: {} of {} MiB, /data {} MiB",
            used >> 20,
            limit >> 20,
            crate::fs::kept_bytes() >> 20
        );
    }
    pct >= WARN_PCT || told && pct >= REARM_PCT
}

/// Раз в [`PERIOD_MS`] смотрит бюджеты и пишет предупреждение о почти
/// исчерпанных.
pub async fn watch() {
    let mut files_told = false;
    // О чём уже сказано: (процесс, бюджет).
    let mut told: Vec<(u32, &'static str)> = Vec::new();
    loop {
        crate::timer::sleep_ms(PERIOD_MS).await;
        super::cpu::watch_load();
        let mut seen = Vec::new();
        programs(note_peak);
        programs(|p| {
            for u in p.usage() {
                let Some(pct) = u.percent() else { continue };
                let key = (p.pid, u.budget);
                let known = told.contains(&key);
                if pct >= WARN_PCT && !known {
                    log!(
                        "user",
                        "WARNING: {}[{}]: {} at {pct}%: {} of {}{}",
                        p.name,
                        p.pid,
                        u.budget,
                        u.used / u.unit.0,
                        u.limit / u.unit.0,
                        u.unit.1
                    );
                }
                if pct >= WARN_PCT || known && pct >= REARM_PCT {
                    seen.push(key);
                }
            }
        });
        told = seen;
        files_told = watch_files(files_told);
    }
}
