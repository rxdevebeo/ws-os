//! Файлы логов в `/data` (`log_files`, `log_files_mib`): какие имена подходят и
//! что с ними делать. Программа пишет в свой файл сама; ядро следит, чтобы
//! логи не заняли место данных.

use crate::fields;
use alloc::string::String;
use alloc::vec::Vec;

/// Прежняя часть укороченного файла: `app.log.1`.
pub const OLD: &str = ".1";

/// Каталог и образец имени из `/data/log/*.log`; `None` — не то.
pub fn split(pattern: &str) -> Option<(&str, &str)> {
    let (dir, name) = pattern.rsplit_once('/')?;
    let ok = (dir == "/data" || dir.starts_with("/data/"))
        && pattern.len() <= 256
        && wsos_tmpfs::normalize("/", pattern) == pattern
        && pattern.chars().all(|c| !c.is_whitespace() && !c.is_control())
        && !dir.contains('*')
        // `*` одна: по имени ясно, что это логи, а не весь каталог.
        && name.matches('*').count() <= 1
        && name != "*";
    ok.then_some((dir, name))
}

/// Подходит ли имя файла образцу.
pub fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => name == pattern,
        Some((head, tail)) => {
            name.len() >= head.len() + tail.len() && name.starts_with(head) && name.ends_with(tail)
        }
    }
}

/// Лог это по образцу, прежняя часть лога (`true`) или чужой файл (`None`).
pub fn role(pattern: &str, name: &str) -> Option<bool> {
    if matches(pattern, name) {
        return Some(false);
    }
    let base = name.strip_suffix(OLD)?;
    matches(pattern, base).then_some(true)
}

/// Файл длиннее укорачивается: четверть предела — остальное прежней части и
/// другим файлам.
pub fn longest(mib: u32) -> u64 {
    (u64::from(mib) << 20) / 4
}

/// Файл лога для [`excess`].
#[derive(Clone, Copy)]
pub struct Log {
    pub len: u64,
    pub mtime: i64,
    /// Программа отобразила его в память.
    pub mapped: bool,
}

/// Что делать с файлами, которые вместе занимают больше предела.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Excess {
    /// Какие удалить.
    pub delete: Vec<usize>,
    /// Предел всё равно превышен, и мешают отображённые файлы.
    pub mapped: bool,
}

/// Какие файлы удалить, чтобы вместе они занимали не больше `mib`: самые
/// старые. Последний изменённый остаётся: в него пишут. Пустые — тоже: места
/// они не занимают, а открытый программой файл без имени рос бы дальше
/// невидимым. И отображённые: место без имени они занимали бы по-прежнему.
pub fn excess(files: &[Log], mib: u32) -> Excess {
    let limit = u64::from(mib) << 20;
    let mut total: u64 = files.iter().map(|f| f.len).sum();
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by_key(|&i| files[i].mtime);
    order.pop();
    order.retain(|&i| files[i].len > 0);
    let kept = order.iter().any(|&i| files[i].mapped);
    let mut delete = Vec::new();
    for i in order.into_iter().filter(|&i| !files[i].mapped) {
        if total <= limit {
            break;
        }
        total -= files[i].len;
        delete.push(i);
    }
    Excess {
        delete,
        mapped: kept && total > limit,
    }
}

/// Кусок хвоста лога без начала разрезанной строки. `cut` — её конец ещё не
/// встретился: хвост читают с байта перед ним, и строка, которая кончилась ровно
/// там, целой следующей не лишает.
pub fn whole_lines<'a>(piece: &'a [u8], cut: &mut bool) -> &'a [u8] {
    if !*cut {
        return piece;
    }
    match piece.iter().position(|&b| b == b'\n') {
        Some(i) => {
            *cut = false;
            &piece[i + 1..]
        }
        None => &[],
    }
}

/// Разбор списка ключа.
pub(crate) fn list(list: Vec<String>) -> Option<Vec<String>> {
    let unique = list.iter().enumerate().all(|(i, p)| !list[..i].contains(p));
    (unique && list.iter().all(|p| split(p).is_some())).then_some(list)
}

/// Предел без ключа, МиБ.
pub const DEFAULT_MIB: u32 = fields::default("program", "log_files_mib");
