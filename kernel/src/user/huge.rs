//! Блоки по 2 МиБ в памяти программ: только с фичей `huge-pages`, без неё
//! блоков нет. Bun и MariaDB они не ускорили.
//!
//! Программа с большой памятью (буферы базы, куча JavaScript) теряет время на
//! обходах таблиц: в TLB помещаются тысячи записей, и по 4 КиБ это десятки
//! мегабайт. Задача CPU 0 ищет участки по 2 МиБ, которые программа уже заняла
//! почти целиком, и переносит каждый в непрерывную память под одну запись
//! таблицы ([`super::vm::AddressSpace::collapse_next`]).
//!
//! Сразу при первом обращении блок не выдаётся: перепись Bun показала 15–30
//! участков, занятых меньше чем наполовину, — его память выросла бы в разы.
//!
//! Перенос копирует 2 МиБ под блокировкой пространства, поэтому их не больше
//! одного за [`STEP_MS`], а когда память машины кончается — ни одного.

use alloc::sync::Weak;

/// Перерыв между переносами, мс.
const STEP_MS: u64 = 100;
/// Перерыв после обхода, где переносить было нечего, мс.
const IDLE_MS: u64 = 2000;
/// Таблиц 1-го уровня за один шаг: каждая — чтение 4 КиБ.
const TABLES: usize = 64;

/// Где остановился обход: процесс и адрес в нём. Сам процесс обход держит
/// только на время шага: иначе память завершившейся программы ждала бы его.
struct Place {
    process: Weak<super::Process>,
    at: u64,
    /// Был ли перенос с начала круга по процессам.
    moved: bool,
}

pub async fn watch() {
    if !cfg!(feature = "huge-pages") || !crate::memory::has_blocks() {
        return;
    }
    let mut place = Place {
        process: Weak::new(),
        at: 0,
        moved: false,
    };
    loop {
        let idle = crate::memory::is_tight() || !place.step();
        crate::timer::sleep_ms(if idle { IDLE_MS } else { STEP_MS }).await;
    }
}

impl Place {
    /// Не больше одного переноса и [`TABLES`] таблиц. `false` — за целый круг
    /// переносить было нечего.
    fn step(&mut self) -> bool {
        let mut tables = TABLES;
        while tables > 0 {
            let process = self.process.upgrade();
            let pid = process.as_ref().map_or(0, |p| p.pid);
            if let Some(process) = process {
                let (done, at) = process.space.lock().collapse_next(self.at, &mut tables);
                self.at = at;
                if done {
                    self.moved = true;
                    return true;
                }
                if at < super::vm::USER_END {
                    continue;
                }
            }
            let (next, round) = super::after(pid);
            (self.process, self.at) = (next, 0);
            if round {
                return core::mem::take(&mut self.moved);
            }
        }
        true
    }
}
