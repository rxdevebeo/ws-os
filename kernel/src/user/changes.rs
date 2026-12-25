//! Изменило ли задание данные: «миграция ничего не изменила» — снимок тома
//! перед ней не нужен, а откат кода безопасен.
//!
//! Следят за заданиями, не за программами. Отмечает сам код ядра, который
//! меняет файл или имя, — по тому файлу и тому пути, которые он изменил. Судить
//! по аргументам вызова нельзя: путь в памяти программы другой поток успевает
//! переписать, а у переноса двух имён второе терялось. Любое сомнение —
//! «изменило»: лишний снимок стоит места, забытый — данных.
//!
//! Не в счёт: `/tmp` и своя копия каталога выпуска (они с программой и
//! исчезают); файлы рядом с базой SQLite (`-wal`, `-shm`, `-journal`), пока они
//! пусты, — их заводит и убирает и открытие базы на чтение. Любое соединение —
//! в счёт: что сделала база на другом его конце, ядро не знает.

use super::files::{self, FileKind, OpenFile};
use super::{Thread, syscall};
use core::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
pub struct Changes(AtomicBool);

impl Changes {
    pub fn any(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// За процессом следят, и он ещё ничего не изменил.
pub fn watched(proc: &super::Process) -> bool {
    proc.policy.program.is_none() && !proc.changes.any()
}

/// Процесс изменил данные, которые его переживут.
pub fn note(t: &Thread) {
    if watched(&t.proc) {
        t.proc.changes.0.store(true, Ordering::Release);
    }
}

fn side_file(path: &str) -> bool {
    ["-wal", "-shm", "-journal"].iter().any(|s| path.ends_with(s))
}

/// Имя `path` (канонический путь или путь хранилища) создано или изменено.
pub fn name(t: &Thread, path: &str) {
    if !files::passing(t, path) {
        note(t);
    }
}

/// Пустой файл `path` создан открытием.
pub fn created(t: &Thread, path: &str) {
    if !side_file(path) {
        name(t, path);
    }
}

/// Файл `path` удалён или обрезан до нуля; в нём было `len` байт.
pub fn emptied(t: &Thread, path: &str, len: u64) {
    if !(path.ends_with("-shm") || side_file(path) && len == 0) {
        name(t, path);
    }
}

/// Записано в открытый файл.
pub fn wrote(t: &Thread, f: &OpenFile) {
    let lasting = match &f.kind {
        FileKind::Mem(m) => !m.temporary(),
        FileKind::Draft(_) | FileKind::Db(_) => true,
        _ => false,
    };
    if lasting {
        note(t);
    }
}

/// Файл отображён `MAP_SHARED` с правом записи: дальше ядро записей не видит.
/// Общая память SQLite (`-shm`) строится заново из журнала.
pub fn mapped(t: &Thread, f: &OpenFile) {
    if !f.path.ends_with("-shm") {
        wrote(t, f);
    }
}

/// Вызов `nr` вернул `ret`: удачное соединение или отправка — в счёт.
pub fn connected(t: &Thread, nr: u64, ret: i64) {
    if syscall::connects(nr) && (ret >= 0 || ret == -super::socket::EINPROGRESS) {
        note(t);
    }
}
