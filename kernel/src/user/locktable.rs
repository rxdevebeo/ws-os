//! Таблица блокировок файлов и тех, кто их ждёт (`locks.rs`): без процессов и
//! исполнителя, поэтому проверяется на хосте (`kernel-tests/tests/locks.rs`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::task::Waker;

const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const EDEADLK: i64 = 35;
const ENOLCK: i64 = 37;

/// Предел записей на всё ядро.
pub const MAX_LOCKS: usize = 4096;
/// Записей одной программы, всех её экземпляров вместе (FAILURES П11): одна
/// программа не отнимает таблицу у других — `ENOLCK` получает только она.
pub const MAX_LOCKS_PER_PROGRAM: usize = MAX_LOCKS / 4;
/// Столько записей программа получает и при полной таблице: четыре соседа,
/// выбравшие свои доли, не оставят без блокировок базу пятой.
pub const KEPT_PER_PROGRAM: usize = 64;
/// Длиннее этого цепочку ожиданий не разбирают (в Linux — 10): поиск идёт с
/// выключенными прерываниями.
const MAX_CHAIN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    /// POSIX: процесс.
    Process(u32),
    /// OFD: открытый файл (`OpenFile::id`).
    Desc(u64),
    /// `flock`: открытый файл.
    Flock(u64),
}

impl Owner {
    fn flock(self) -> bool {
        matches!(self, Owner::Flock(_))
    }
}

/// Файл: адрес `MemFile` (или данных архива) и чья это таблица: файл,
/// который программы не меняют, у каждой свой (`locks::key`), 0 — общий.
pub type File = (usize, u64);

/// Участок файла и чей он.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub file: File,
    pub owner: Owner,
    pub start: u64,
    /// Конец (не включая); `u64::MAX` — до конца файла и дальше.
    pub end: u64,
    /// Программа, поставившая запись (доля таблицы).
    pub by: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lock {
    pub span: Span,
    pub write: bool,
}

struct Wait {
    id: u64,
    want: Lock,
    /// `None` — уже разбужен.
    waker: Option<Waker>,
}

/// Блокировки — по файлам: тысяча чужих записей не удлиняет ни поиска, ни
/// обхода ждущих, а они идут с выключенными прерываниями.
pub struct Table {
    locks: BTreeMap<File, Vec<Lock>>,
    waits: Vec<Wait>,
    /// Файлы, где блокировку сняли или сменили: [`Table::ready`] смотрит
    /// только их ждущих.
    changed: BTreeSet<File>,
}

impl Table {
    pub const fn new() -> Self {
        Self {
            locks: BTreeMap::new(),
            waits: Vec::new(),
            changed: BTreeSet::new(),
        }
    }

    /// Чужие блокировки, мешающие взять `want`.
    fn conflicts(&self, want: Lock) -> impl Iterator<Item = &Lock> {
        let locks = self.locks.get(&want.span.file);
        locks.into_iter().flatten().filter(move |l| {
            let (a, b) = (&l.span, &want.span);
            a.owner != b.owner
                && a.owner.flock() == b.owner.flock()
                && a.start < b.end
                && b.start < a.end
                && (l.write || want.write)
        })
    }

    pub fn conflict(&self, want: Lock) -> Option<Lock> {
        self.conflicts(want).next().copied()
    }

    /// Ставит (или снимает при `write == None`) блокировку владельца: его
    /// прежние записи на участке вырезаются, а такие же рядом сливаются с
    /// новой, иначе повтор по частям тратил бы предел.
    fn set(&mut self, mut span: Span, write: Option<bool>) -> Result<(), i64> {
        // До ~200 КиБ при полной таблице: через запас кучи, без паники
        // (аудит 2026-12-17, проход 3, L3).
        let old = self.locks.get(&span.file).map_or(&[][..], |l| l);
        if old.is_empty() && write.is_none() {
            return Ok(());
        }
        let Some(mut out) = crate::memory::try_with_capacity(old.len() + 2) else {
            return Err(-ENOMEM);
        };
        // Свои записи одного вида не соприкасаются, поэтому хватает соседей
        // самого участка.
        let (start, end) = (span.start, span.end);
        for l in old {
            let s = l.span;
            if s.owner == span.owner
                && s.by == span.by
                && Some(l.write) == write
                && s.start <= end
                && start <= s.end
            {
                span.start = span.start.min(s.start);
                span.end = span.end.max(s.end);
                continue;
            }
            if s.owner != span.owner || s.start >= end || start >= s.end {
                out.push(*l);
                continue;
            }
            let mut keep = |start, end| {
                if start < end {
                    let span = Span { start, end, ..s };
                    out.push(Lock { span, ..*l });
                }
            };
            keep(s.start, start);
            keep(end, s.end);
        }
        out.extend(write.map(|write| Lock { span, write }));
        if out.len() > old.len() {
            let rest = || self.locks.iter().filter(|(f, _)| **f != span.file);
            let own = |l: &Vec<Lock>| l.iter().filter(|l| l.span.by == span.by).count();
            let mine = own(&out) + rest().map(|(_, l)| own(l)).sum::<usize>();
            let all = out.len() + rest().map(|(_, l)| l.len()).sum::<usize>();
            if mine > MAX_LOCKS_PER_PROGRAM || mine > KEPT_PER_PROGRAM && all > MAX_LOCKS {
                return Err(-ENOLCK);
            }
        }
        if self.waits.iter().any(|w| w.want.span.file == span.file) {
            self.changed.insert(span.file);
        }
        match out.is_empty() {
            true => _ = self.locks.remove(&span.file),
            false => _ = self.locks.insert(span.file, out),
        }
        Ok(())
    }

    /// Берёт блокировку или снимает (`write == None`); занято — `EAGAIN`.
    /// После вызова будят [`Table::ready`], и при ошибке тоже.
    pub fn take(&mut self, span: Span, write: Option<bool>) -> Result<(), i64> {
        if let Some(write) = write
            && self.conflict(Lock { span, write }).is_some()
        {
            if span.owner.flock() {
                // Смена вида в Linux — снять прежнюю и взять новую: не взяли —
                // прежней уже нет. Иначе двое с LOCK_SH, которым обоим нужен
                // LOCK_EX, ждали бы друг друга вечно.
                let _ = self.set(span, None);
            }
            return Err(-EAGAIN);
        }
        self.set(span, write)
    }

    /// Встаёт в очередь ожидающих под номером `id` (или обновляет своё место):
    /// `waker` разбудит [`Table::ready`]. `EDEADLK` — тот, кого пришлось бы
    /// ждать, сам ждёт этого процесса.
    pub fn wait(&mut self, id: u64, want: Lock, waker: &Waker) -> Result<(), i64> {
        self.cancel(id);
        if self.deadlock(want) {
            return Err(-EDEADLK);
        }
        self.waits.try_reserve(1).map_err(|_| -ENOLCK)?;
        self.waits.push(Wait {
            id,
            want,
            waker: Some(waker.clone()),
        });
        Ok(())
    }

    pub fn cancel(&mut self, id: u64) {
        self.waits.retain(|w| w.id != id);
    }

    /// Только POSIX-блокировки, как в Linux: у открытого файла владельца,
    /// который чего-то ждёт, нет. Ждёт один поток процесса — считается, что
    /// ждёт весь процесс.
    fn deadlock(&self, want: Lock) -> bool {
        let me = want.span.owner;
        if !matches!(me, Owner::Process(_)) {
            return false;
        }
        let mut chain = [me; MAX_CHAIN];
        let (mut len, mut at) = (1, 0);
        while at < len {
            let owner = chain[at];
            let waits = self.waits.iter().map(|w| w.want);
            let waits = waits.filter(|w| at > 0 && w.span.owner == owner);
            for w in waits.chain((at == 0).then_some(want)) {
                for l in self.conflicts(w) {
                    let holder = l.span.owner;
                    if at > 0 && holder == me {
                        return true;
                    }
                    if !matches!(holder, Owner::Process(_)) || chain[..len].contains(&holder) {
                        continue;
                    }
                    if len == MAX_CHAIN {
                        return false;
                    }
                    chain[len] = holder;
                    len += 1;
                }
            }
            at += 1;
        }
        false
    }

    /// Снимает все блокировки, которые выберет `gone`.
    /// `false` — таких не было, и очередь ждущих можно не смотреть.
    pub fn release(&mut self, gone: impl Fn(&Span) -> bool) -> bool {
        let mut any = false;
        let (waits, changed) = (&self.waits, &mut self.changed);
        self.locks.retain(|file, locks| {
            let before = locks.len();
            locks.retain(|l| !gone(&l.span));
            if locks.len() != before {
                any = true;
                if waits.iter().any(|w| w.want.span.file == *file) {
                    changed.insert(*file);
                }
            }
            !locks.is_empty()
        });
        any
    }

    /// Кого будить: ждущие, которым больше никто не мешает. Будить — после
    /// снятия замка таблицы.
    pub fn ready(&mut self) -> Vec<Waker> {
        let mut out = Vec::new();
        let changed = core::mem::take(&mut self.changed);
        if changed.is_empty() {
            return out;
        }
        for i in 0..self.waits.len() {
            let w = &self.waits[i];
            if w.waker.is_some()
                && changed.contains(&w.want.span.file)
                && self.conflict(w.want).is_none()
            {
                out.extend(self.waits[i].waker.take());
            }
        }
        out
    }
}
