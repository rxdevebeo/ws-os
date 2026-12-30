//! Конфиги приложений с консоли (`config set`): файл выпуска, который
//! программа видит с правкой владельца, без нового выпуска.
//!
//! ```text
//! [program.db]
//! config = ["/app/my.cnf"]          файлы выпуска, которые можно менять
//! config_check = ["/bin/mariadbd", "--defaults-file=/app/my.cnf", "--help"]
//! config_check_error = "[ERROR]"    текст в выводе проверки — тоже ошибка
//! ```
//!
//! Система хранит файл целиком и не разбирает его: формат любой.
//!
//! Правка помнит SHA-256 файла выпуска, от которого сделана, и действует,
//! только пока файл в работающем выпуске тот же. Поэтому откат возвращает
//! и файл, и правку сам, а новый выпуск с другим файлом правку молча не
//! получит и не потеряет: выкатка отказывает, пока владелец не выберет
//! ([`Choice`]). Выбор — такая же запись для нового файла: с текстом
//! (оставить правку) или без него (взять файл выпуска).

use crate::{Manifest, Program, When};
use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Наибольший размер файла, байт.
pub const MAX_FILE: usize = 64 * 1024;
/// Файлов у программы.
pub const MAX_PATHS: usize = crate::fields::most("program", "config");
/// Записей на машине и текста в них, байт.
pub const MAX_ENTRIES: usize = 64;
pub const MAX_TOTAL: usize = 512 * 1024;
/// Записей об одном файле: от разных его версий в выпусках.
const MAX_VERSIONS: usize = 4;
/// Срок проверки, с.
pub const CHECK_TIMEOUT_S: u32 = 60;

/// Раздел контейнера с SHA-256 файлов из `config`: ядро сверяет правки до
/// записи выпуска, не читая его архивов.
pub const SECTION: &str = "configs";
/// Наибольшая длина раздела, байт.
pub const MAX_SECTION: u64 = 256 * 1024;

pub type Sha = [u8; 32];
/// Вместо SHA-256: файла в выпуске нет или менять его нельзя.
pub const GONE: Sha = [0; 32];

/// Запись о файле программы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub program: String,
    pub path: String,
    /// Файл выпуска, к которому запись относится.
    pub base: Sha,
    /// Правка; `None` — решено взять файл выпуска.
    pub text: Option<Text>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub sha: Sha,
    pub data: Arc<str>,
}

impl Edit {
    fn about(&self, program: &str, path: &str) -> bool {
        self.program == program && self.path == path
    }
}

/// Программа, чьи конфиги видит процесс `name`: своя, а у задания
/// `before` — та, перед которой оно идёт.
pub fn owner<'a>(m: &'a Manifest, name: &str) -> Option<&'a Program> {
    let own = m.programs.iter().find(|p| p.process.name == name);
    own.or_else(|| {
        let job = m.jobs.iter().find(|j| j.process.name == name)?;
        match job.when {
            When::Before(i) => m.programs.get(i),
            _ => None,
        }
    })
}

/// Программа и её файл, если его можно менять.
pub fn declared<'a>(
    m: &'a Manifest,
    program: &str,
    path: &str,
) -> Result<&'a Program, &'static str> {
    let p = m
        .programs
        .iter()
        .find(|p| p.process.name == program)
        .ok_or("no such program in the manifest")?;
    if !p.config.iter().any(|c| c == path) {
        return Err("not in config = [...] of the program: only a release changes this file");
    }
    Ok(p)
}

/// Правка файла, который в выпуске — `base`.
pub fn active<'a>(entries: &'a [Edit], program: &str, path: &str, base: &Sha) -> Option<&'a Text> {
    if *base == GONE {
        return None;
    }
    entries
        .iter()
        .find(|e| e.about(program, path) && e.base == *base)
        .and_then(|e| e.text.as_ref())
}

/// Пригоден ли текст: не длиннее предела и без нулевых байтов.
pub fn check_text(text: &str) -> Result<(), &'static str> {
    if text.len() > MAX_FILE {
        return Err("the file is larger than 64 KiB");
    }
    if text.contains('\0') {
        return Err("the file has a zero byte: not a text config");
    }
    Ok(())
}

/// Строки, которые ушли (`-`) и пришли (`+`), с номером места. `cells` —
/// предел таблицы сравнения (по 4 байта): место, которому её не хватило, уходит
/// и приходит целиком.
pub fn diff(old: &str, new: &str, cells: usize) -> String {
    let lines = |t| str::split_terminator(t, '\n').collect::<Vec<&str>>();
    let (a, b) = (lines(old), lines(new));
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (x, y) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    // Длина общей подпоследовательности хвостов.
    let w = y.len() + 1;
    let big = (x.len() + 1).saturating_mul(w) > cells;
    let mut common = alloc::vec![0u32; if big { 0 } else { (x.len() + 1) * w }];
    if !big {
        for i in (0..x.len()).rev() {
            for j in (0..y.len()).rev() {
                common[i * w + j] = if x[i] == y[j] {
                    common[(i + 1) * w + j + 1] + 1
                } else {
                    common[(i + 1) * w + j].max(common[i * w + j + 1])
                };
            }
        }
    }
    let (mut i, mut j, mut out, mut inside) = (0, 0, String::new(), false);
    while i < x.len() || j < y.len() {
        if !big && i < x.len() && j < y.len() && x[i] == y[j] {
            (i, j, inside) = (i + 1, j + 1, false);
            continue;
        }
        if !inside {
            out.push_str(&alloc::format!("@ line {}\n", head + i + 1));
            inside = true;
        }
        let del = j == y.len()
            || i < x.len() && (big || common[(i + 1) * w + j] >= common[i * w + j + 1]);
        if del {
            out.push_str(&alloc::format!("-{}\n", x[i]));
            i += 1;
        } else {
            out.push_str(&alloc::format!("+{}\n", y[j]));
            j += 1;
        }
    }
    if out.is_empty() {
        out.push_str("only the end of the file or line ends differ\n");
    }
    out
}

/// Убирает запись о файле `base`; `false` — её не было.
pub fn remove(entries: &mut Vec<Edit>, program: &str, path: &str, base: &Sha) -> bool {
    let before = entries.len();
    entries.retain(|e| !(e.about(program, path) && e.base == *base));
    entries.len() != before
}

/// Ставит записи вместо прежних о тех же файлах: все или, при ошибке, ни
/// одной. `in_use` — записи выпусков, которые работают или вернутся: место
/// новым они не уступают, каким бы старым ни был их выпуск.
pub fn put(
    entries: &mut Vec<Edit>,
    new: impl IntoIterator<Item = Edit>,
    in_use: impl Fn(&Edit) -> bool,
) -> Result<(), &'static str> {
    let mut next = entries.clone();
    for e in new {
        put_one(&mut next, e, &in_use)?;
    }
    *entries = next;
    Ok(())
}

/// Отменяет [`put`], который из `before` сделал `after`: поставленное уходит,
/// вытесненное возвращается. Изменённое с тех пор остаётся.
pub fn take_back(entries: &mut Vec<Edit>, before: &[Edit], after: &[Edit]) {
    if entries == after {
        *entries = before.to_vec();
        return;
    }
    entries.retain(|e| before.contains(e) || !after.contains(e));
    // Порядок — старшинство записей: вытесненное становится на своё место.
    for (i, old) in before.iter().enumerate() {
        let known = |e: &Edit| e.about(&old.program, &old.path) && e.base == old.base;
        if after.contains(old) || entries.iter().any(known) {
            continue;
        }
        let next = before[i + 1..].iter().find_map(|n| entries.iter().position(|e| e == n));
        let first_new = entries.iter().position(|e| !before.contains(e));
        let at = next.or(first_new).unwrap_or(entries.len());
        entries.insert(at, old.clone());
    }
}

fn put_one(
    next: &mut Vec<Edit>,
    new: Edit,
    in_use: &impl Fn(&Edit) -> bool,
) -> Result<(), &'static str> {
    remove(next, &new.program, &new.path, &new.base);
    // Самые старые записи о нём: их выпусков на машине давно нет.
    while next
        .iter()
        .filter(|e| e.about(&new.program, &new.path))
        .count()
        >= MAX_VERSIONS
    {
        let oldest = next
            .iter()
            .position(|e| e.about(&new.program, &new.path) && !in_use(e))
            .ok_or("this file has edits for 4 releases, and the running ones may need them: release confirm or release cancel first")?;
        next.remove(oldest);
    }
    next.push(new);
    let total: usize = next
        .iter()
        .filter_map(|e| e.text.as_ref())
        .map(|t| t.data.len())
        .sum();
    if next.len() > MAX_ENTRIES || total > MAX_TOTAL {
        return Err(
            "too many config edits on this machine (64 files, 512 KiB): config reset the ones not needed",
        );
    }
    Ok(())
}

/// Правка и новый выпуск не сходятся.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub program: String,
    pub path: String,
    /// Файл в новом выпуске ([`GONE`] — нет или менять нельзя).
    pub base: Sha,
    pub text: Text,
}

/// Что выпуск делает с правками.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outlook {
    pub conflicts: Vec<Conflict>,
    /// Остаются: файл выпуска прежний (`ПРОГРАММА ПУТЬ`).
    pub kept: Vec<String>,
    /// Больше не нужны: в выпуске тот же текст.
    pub same: Vec<String>,
    /// Прежние правки файла нового выпуска, которых сейчас нет: записи,
    /// чтобы они не вернулись.
    pub stale: Vec<Edit>,
}

/// Действующие правки `now` (программа, файл, SHA-256 файла в работающем
/// выпуске) против нового выпуска: `new` — SHA-256 файла в нём.
///
/// Для файла нового выпуска запись уже может быть. Сделанная позже
/// действующей правки — выбор владельца, спрашивать второй раз не о чем
/// (новые записи — в конце, [`put`]). Более ранняя — правка тех времён,
/// когда эта версия файла уже работала: выкатка её не возвращает.
pub fn outlook(
    entries: &[Edit],
    now: &[(String, String, Sha)],
    new: impl Fn(&str, &str) -> Sha,
) -> Outlook {
    let mut out = Outlook::default();
    let find = |program: &str, path: &str, base: &Sha| {
        entries
            .iter()
            .position(|e| e.about(program, path) && e.base == *base)
    };
    for (program, path, base) in now {
        let next = new(program, path);
        let name = alloc::format!("{program} {path}");
        let Some(text) = active(entries, program, path, base) else {
            continue;
        };
        if next == *base {
            out.kept.push(name);
            continue;
        }
        if next == text.sha {
            out.same.push(name);
            continue;
        }
        let settled = find(program, path, &next).is_some_and(|i| {
            Some(i) > find(program, path, base)
                || entries[i].text.as_ref().is_some_and(|t| t.sha == text.sha)
        });
        if !settled {
            out.conflicts.push(Conflict {
                program: program.clone(),
                path: path.clone(),
                base: next,
                text: text.clone(),
            });
        }
    }
    // Без действующей правки (или с той же, что в выпуске) работает файл
    // выпуска, а не правка, которую делали когда-то.
    for e in entries {
        let running = now.iter().find(|(p, f, _)| e.about(p, f));
        let current = running.and_then(|(p, f, base)| active(entries, p, f, base));
        if e.text.is_some()
            && new(&e.program, &e.path) == e.base
            && running.is_none_or(|(_, _, base)| *base != e.base)
            && current.is_none_or(|t| t.sha == e.base)
        {
            out.stale.push(Edit {
                text: None,
                ..e.clone()
            });
        }
    }
    out
}

/// Файлы `now` (как у [`outlook`]) с отпечатком действующей правки.
pub type Seen = Vec<(String, String, Option<Sha>)>;

pub fn seen(entries: &[Edit], now: &[(String, String, Sha)]) -> Seen {
    let sha = |(program, path, base): &(String, String, Sha)| {
        (program.clone(), path.clone(), active(entries, program, path, base).map(|t| t.sha))
    };
    now.iter().map(sha).collect()
}

/// Файл, правка которого с тех пор, как решали по `was`, другая. Выбор
/// относился к прежней. Правка файла, которого в `was` нет, — тоже: о ней не
/// спрашивали.
pub fn moved<'a>(was: &'a Seen, is: &'a Seen) -> Option<(&'a str, &'a str)> {
    let gone = was.iter().find(|w| !is.contains(w));
    let new = || is.iter().find(|i| i.2.is_some() && !was.contains(i));
    gone.or_else(new).map(|(program, path, _)| (program.as_str(), path.as_str()))
}

/// Чему верить, когда разошлись правка и новый выпуск (`--config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Файл из выпуска.
    Release,
    /// Правка с консоли.
    Keep,
}

impl Choice {
    pub fn parse(word: &str) -> Option<Choice> {
        match word {
            "release" => Some(Choice::Release),
            "keep" => Some(Choice::Keep),
            _ => None,
        }
    }
}

/// Записи по выбору владельца; ошибка — какой файл оставить нельзя.
pub fn settle(conflicts: &[Conflict], choice: Choice) -> Result<Vec<Edit>, String> {
    conflicts
        .iter()
        .map(|c| {
            if choice == Choice::Keep && c.base == GONE {
                return Err(alloc::format!(
                    "{} {}: cannot be kept: the new release has no such file in config = [...]",
                    c.program,
                    c.path
                ));
            }
            Ok(Edit {
                program: c.program.clone(),
                path: c.path.clone(),
                base: c.base,
                text: (choice == Choice::Keep).then(|| c.text.clone()),
            })
        })
        .collect()
}

/// Отказ выкатки: имена файлов, без содержимого — его видит и ключ выкатки.
pub fn refusal(conflicts: &[Conflict]) -> String {
    let mut t = String::from("config files edited from the console differ from this release:");
    for c in conflicts {
        let what = if c.base == GONE {
            " (not in the release)"
        } else {
            ""
        };
        t.push_str(&alloc::format!("\n  {} {}{what}", c.program, c.path));
    }
    t.push_str("\nan admin key repeats the command with --config release (take the files of the release) or --config keep (keep the edits), or move the edits into the repository");
    t
}

pub fn hex(sha: &Sha) -> String {
    let mut s = String::with_capacity(64);
    for b in sha {
        s.push_str(&alloc::format!("{b:02x}"));
    }
    s
}

pub fn parse_hex(s: &str) -> Option<Sha> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Раздел [`SECTION`]: `SHA256 ПУТЬ` на строку.
pub fn section(files: &[(String, Sha)]) -> String {
    let lines = files
        .iter()
        .map(|(path, sha)| alloc::format!("{} {path}\n", hex(sha)));
    lines.collect()
}

pub fn parse_section(text: &[u8]) -> Option<Vec<(String, Sha)>> {
    let lines = core::str::from_utf8(text).ok()?.lines();
    lines
        .map(|l| {
            let (sha, path) = l.split_once(' ')?;
            Some((path.to_string(), parse_hex(sha)?))
        })
        .collect()
}

const HEAD: &str = "# WS-OS: program configs set from the console (config set)\n";

/// Служебный файл тома: метка `rules_reset` и записи; у правки за строкой —
/// ровно столько байт текста, сколько в ней названо.
pub fn render(reset: Option<&str>, entries: &[Edit]) -> Vec<u8> {
    let mut out = Vec::from(HEAD);
    if let Some(r) = reset {
        out.extend_from_slice(alloc::format!("# reset {r}\n").as_bytes());
    }
    for e in entries {
        let (word, len) = match &e.text {
            Some(t) => ("edit", t.data.len()),
            None => ("release", 0),
        };
        let line = alloc::format!("{word} {} {} {len} {}\n", e.program, hex(&e.base), e.path);
        out.extend_from_slice(line.as_bytes());
        if let Some(t) = &e.text {
            out.extend_from_slice(t.data.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

/// Файл [`render`]: записи и имена отброшенных новой меткой `reset`.
/// `Err` — файл испорчен.
pub fn replay(
    text: &[u8],
    reset: Option<&str>,
    hash: impl Fn(&[u8]) -> Sha,
) -> Result<(Vec<Edit>, Vec<String>), &'static str> {
    const BAD: &str = "the file of config edits is damaged";
    let mut rest = text;
    let mut saved = None;
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let end = rest.iter().position(|&b| b == b'\n').ok_or(BAD)?;
        let line = core::str::from_utf8(&rest[..end]).map_err(|_| BAD)?;
        rest = &rest[end + 1..];
        if line.starts_with('#') {
            saved = line.strip_prefix("# reset ").or(saved);
            continue;
        }
        let mut w = line.splitn(5, ' ');
        let mut word = || w.next().ok_or(BAD);
        let (kind, program, base, len, path) = (word()?, word()?, word()?, word()?, word()?);
        let len: usize = len.parse().map_err(|_| BAD)?;
        let text = match kind {
            "edit" => {
                if len > MAX_FILE || rest.get(len) != Some(&b'\n') {
                    return Err(BAD);
                }
                let data = core::str::from_utf8(&rest[..len]).map_err(|_| BAD)?;
                rest = &rest[len + 1..];
                Some(Text {
                    sha: hash(data.as_bytes()),
                    data: data.into(),
                })
            }
            "release" => None,
            _ => return Err(BAD),
        };
        entries.push(Edit {
            program: program.to_string(),
            path: path.to_string(),
            base: parse_hex(base).ok_or(BAD)?,
            text,
        });
    }
    if reset.is_some() && saved != reset {
        let mut dropped = Vec::new();
        for e in entries.iter().filter(|e| e.text.is_some()) {
            let name = alloc::format!("{} {}", e.program, e.path);
            if !dropped.contains(&name) {
                dropped.push(name);
            }
        }
        return Ok((Vec::new(), dropped));
    }
    Ok((entries, Vec::new()))
}

/// Вывод проверки: мимо журнала (MariaDB печатает тысячи строк), в
/// ограниченном объёме. Текст ошибки ищется во всех строках.
#[derive(Debug)]
pub struct Report {
    error: Option<String>,
    found: bool,
    /// Строки с текстом ошибки, последние строки stderr и stdout.
    kept: [VecDeque<String>; 3],
}

impl Report {
    const LINES: usize = 20;
    const LINE: usize = 300;

    pub fn new(error: Option<String>) -> Report {
        Report {
            error,
            found: false,
            kept: Default::default(),
        }
    }

    /// Строка вывода.
    pub fn line(&mut self, stderr: bool, line: &[u8]) {
        let line = String::from_utf8_lossy(line);
        let hit = self
            .error
            .as_ref()
            .is_some_and(|e| line.contains(e.as_str()));
        let first = hit && self.kept[0].len() == Self::LINES;
        self.found |= hit;
        // Из ошибок важнее первые, из остального — последние.
        if first {
            return;
        }
        let kept = &mut self.kept[if hit {
            0
        } else if stderr {
            1
        } else {
            2
        }];
        if kept.len() == Self::LINES {
            kept.pop_front();
        }
        kept.push_back(line.trim_end().chars().take(Self::LINE).collect());
    }

    /// Был ли в выводе текст ошибки.
    pub fn found(&self) -> bool {
        self.found
    }

    /// Что показать: ошибки и stderr, а если их нет — конец stdout.
    pub fn text(&self) -> String {
        let [hits, err, out] = &self.kept;
        let lines = if hits.is_empty() && err.is_empty() {
            out.iter().chain(err)
        } else {
            hits.iter().chain(err)
        };
        lines.map(|l| alloc::format!("  {l}\n")).collect()
    }
}
