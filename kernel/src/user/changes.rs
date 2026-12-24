//! Изменило ли задание данные: «миграция ничего не изменила» — снимок тома
//! перед ней не нужен, а откат кода безопасен.
//!
//! Следят за заданиями, не за программами. Изменением считается запись в
//! файл вне `/tmp`, его укорочение, имена (создать, удалить, переименовать) и
//! любое соединение: что сделала база на другом его конце, ядро не знает.
//! Файлы рядом с базой SQLite (`-wal`, `-shm`, `-journal`) не в счёт, пока в
//! них не пишут: их заводит и открытие базы на чтение.

use super::Thread;
use super::files::{self, FileKind, OpenFile};
use core::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
pub struct Changes(AtomicBool);

impl Changes {
    pub fn any(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn note(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Что сделал вызов, если он удался.
pub enum Act {
    /// Запись в дескриптор.
    Write(u64),
    /// `mmap` с `MAP_SHARED` и `PROT_WRITE`.
    Map(u64),
    /// Имя `(адрес пути)` создано, удалено или изменено.
    Name(u64),
    /// Открыт файл: номер — в ответе вызова. `true` — с `O_TRUNC`.
    Open(bool),
    Connect,
}

fn side_file(path: &str) -> bool {
    ["-wal", "-shm", "-journal"].iter().any(|s| path.ends_with(s))
}

fn lasting(f: &OpenFile) -> bool {
    match &f.kind {
        FileKind::Mem(m) => !m.temporary(),
        FileKind::Draft(_) | FileKind::Db(_) => true,
        _ => false,
    }
}

fn changed(t: &Thread, act: &Act, ret: i64) -> bool {
    let file = |fd| files::get(t, fd);
    match *act {
        Act::Write(fd) => file(fd).is_some_and(|f| lasting(&f)),
        Act::Map(fd) => file(fd).is_some_and(|f| lasting(&f) && !f.path.ends_with("-shm")),
        Act::Name(path) => match files::read_path(t, path) {
            Ok(p) => !(side_file(&p) || p.starts_with("/tmp/") && !p.contains("..")),
            Err(_) => true,
        },
        Act::Open(truncated) => file(ret as u64).is_some_and(|f| {
            let empty = match &f.kind {
                FileKind::Mem(m) => m.len() == 0,
                FileKind::Draft(_) => true,
                _ => false,
            };
            lasting(&f) && (truncated || empty) && !side_file(&f.path)
        }),
        Act::Connect => true,
    }
}

/// Вызов процесса `t` вернул `ret`.
pub fn after(t: &Thread, act: Option<Act>, ret: i64) {
    let Some(act) = act else { return };
    let started = ret == -super::socket::EINPROGRESS;
    if (ret >= 0 || started) && changed(t, &act, ret) {
        t.proc.changes.note();
    }
}

/// За процессом следят, и он ещё ничего не изменил.
pub fn watched(proc: &super::Process) -> bool {
    proc.policy.program.is_none() && !proc.changes.any()
}
