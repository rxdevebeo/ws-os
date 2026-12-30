//! Конфиги приложений без выпуска: `config`, `config get`, `config set`,
//! `config reset`. Записи, их файл и сверка с новым выпуском —
//! `wsos_manifest::configs` (тесты на хосте); здесь — файлы работающего
//! выпуска, проверка, перезапуск и том.
//!
//! - Программа видит правку на месте файла выпуска и только читает её
//!   (`fs::areas`, `View::fixed`).
//! - Правка сначала проходит `config_check` (отдельный процесс, рабочий
//!   `/data` ему не виден), затем программа перезапускается по одному
//!   экземпляру; не поднялась — возвращается прежний файл, как у `env set`.
//!   На том правка попадает после перезапуска: пропало питание посреди него —
//!   загрузка идёт с прежним файлом, а не с непроверенным.
//! - Служебный файл тома `.wsos/configs`; без тома — до перезагрузки.
//! - В журнале — имя файла и SHA-256, без содержимого: там может быть пароль.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::configs::{self, Choice, Edit, GONE, Outlook, Sha, Text};
use wsos_manifest::{Manifest, Program};

pub const FILE: &str = "configs";

static ENTRIES: IrqMutex<Vec<Edit>> = IrqMutex::new("configs", Vec::new());
/// Записи программы до первого изменения, не проверенного перезапуском.
static BEFORE: IrqMutex<Vec<(String, Vec<Edit>)>> = IrqMutex::new("configs before", Vec::new());
/// Программа, которую перезапускают с новой правкой ([`finish`]): на томе пока
/// её прежние записи.
static TRYING: IrqMutex<Option<String>> = IrqMutex::new("config on trial", None);
/// Меняется одно за раз: проверка идёт до минуты.
static BUSY: AtomicBool = AtomicBool::new(false);

struct Turn;

impl Turn {
    fn take() -> Result<Turn, Refusal> {
        if BUSY.swap(true, Ordering::AcqRel) {
            return Err(Code::Busy.with("another config change is in progress"));
        }
        Ok(Turn)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

fn hash(data: &[u8]) -> Sha {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// SHA-256 текста — словами.
pub fn sha(text: &str) -> String {
    configs::hex(&hash(text.as_bytes()))
}

/// Можно ли поставить такой текст: файл объявлен, текст годится. Остальное —
/// при самой `config set`.
pub fn acceptable(args: &[&str], text: &str) -> Result<(), Refusal> {
    let [program, path, ..] = args else {
        return Err(Code::Usage.with("config set PROGRAM PATH"));
    };
    target(program, path)?;
    configs::check_text(text).map_err(|e| Code::BadInput.with(e))
}

/// Файл выпуска поколения.
fn release_file(generation: u32, path: &str) -> Option<&'static [u8]> {
    if !crate::fs::is_release_path(generation, path, crate::fs::Place::File) {
        return None;
    }
    match crate::fs::lookup(generation, "/", path, true).ok()?.1.kind {
        crate::fs::Kind::File(data) => Some(data),
        _ => None,
    }
}

fn base(generation: u32, path: &str) -> Sha {
    release_file(generation, path).map_or(GONE, hash)
}

fn active(program: &str, path: &str, base: &Sha) -> Option<Text> {
    configs::active(&ENTRIES.lock(), program, path, base).cloned()
}

/// Правки, которые увидит процесс `name` поколения `generation`: путь и текст.
pub fn for_process(m: &Manifest, name: &str, generation: u32) -> Vec<(String, Arc<str>)> {
    let Some(p) = configs::owner(m, name) else {
        return Vec::new();
    };
    let edited = |path: &String| {
        let t = active(&p.process.name, path, &base(generation, path))?;
        Some((path.clone(), t.data))
    };
    p.config.iter().filter_map(edited).collect()
}

/// Файлы программ `m` в поколении: программа, путь, SHA-256.
fn files(m: &Manifest, generation: u32) -> Vec<(String, String, Sha)> {
    let mut out = Vec::new();
    for p in &m.programs {
        for path in &p.config {
            out.push((p.process.name.clone(), path.clone(), base(generation, path)));
        }
    }
    out
}

/// Правки с тома; до запуска программ и снова, когда открылся ключ хранилища.
pub fn init(m: &Manifest) {
    let Some(text) = crate::volume::kernel_file(FILE) else {
        return;
    };
    match configs::replay(&text, m.rules_reset.as_deref(), hash) {
        Ok((entries, dropped)) => {
            *ENTRIES.lock() = entries;
            for name in &dropped {
                log!(
                    "config",
                    "{name}: the edit from the console is dropped: rules_reset of the manifest is new"
                );
                crate::audit::record("config", &alloc::format!("dropped by rules_reset: {name}"));
            }
        }
        Err(e) => log!(
            "config",
            "WARNING: {e}: the files of the release are in effect"
        ),
    }
    for line in notes(m) {
        log!("config", "{line}");
    }
}

/// Правки, о которых владелец должен помнить: действующие и сделанные для
/// другой версии файла.
pub fn notes(m: &Manifest) -> Vec<String> {
    let entries = ENTRIES.lock().clone();
    let mut out = Vec::new();
    for (program, path, base) in files(m, crate::apps::live()) {
        let mine = || {
            entries
                .iter()
                .filter(|e| e.program == program && e.path == path)
        };
        if configs::active(&entries, &program, &path, &base).is_some() {
            out.push(alloc::format!(
                "{program} {path}: edited from the console, the edit is not in the release"
            ));
        } else if mine().any(|e| e.text.is_some()) && !mine().any(|e| e.base == base) {
            out.push(alloc::format!(
                "WARNING: {program} {path}: the file of the release is in effect, the edit from the console was made for another version of it"
            ));
        }
    }
    out
}

/// Перезапуск прошёл: правки проверены.
pub fn settle(program: &str) {
    BEFORE.lock().retain(|(p, _)| p != program);
}

/// Перезапуск не прошёл: файлы программы — как до первого непроверенного
/// изменения. `false` — изменений не было.
pub async fn revert(program: &str) -> bool {
    let before = {
        let mut b = BEFORE.lock();
        let Some(i) = b.iter().position(|(p, _)| p == program) else {
            return false;
        };
        b.swap_remove(i).1
    };
    {
        let mut e = ENTRIES.lock();
        e.retain(|x| x.program != program);
        e.extend(before);
    }
    crate::audit::record("config", &alloc::format!("revert {program}"));
    log!(
        "config",
        "WARNING: {program}: config files reverted to those before the failed restart"
    );
    let saved = save().await;
    log!("config", "{program}: {saved}");
    true
}

/// Меняет записи программы; прежние остаются до проверки перезапуском.
fn change(
    program: &str,
    f: impl FnOnce(&mut Vec<Edit>) -> Result<(), &'static str>,
) -> Result<(), Refusal> {
    let mut entries = ENTRIES.lock();
    let before: Vec<Edit> = entries
        .iter()
        .filter(|e| e.program == program)
        .cloned()
        .collect();
    f(&mut entries).map_err(|e| Code::Failed.with(e))?;
    let mut b = BEFORE.lock();
    if !b.iter().any(|(p, _)| p == program) {
        b.push((program.into(), before));
    }
    Ok(())
}

/// Записи, которым место уступать нельзя: файлов работающего выпуска, а пока
/// идёт проба — всех: какие файлы у действующего выпуска на диске, после
/// перезагрузки в пробу неизвестно.
fn in_use() -> impl Fn(&Edit) -> bool {
    let (trial, now) = (crate::release::trial_running(), now());
    move |e| trial || now.iter().any(|(p, f, b)| (p, f, b) == (&e.program, &e.path, &e.base))
}

fn render() -> Vec<u8> {
    let reset = crate::apps::get().and_then(|m| m.rules_reset.as_deref());
    let mut entries = ENTRIES.lock().clone();
    if let Some(program) = &*TRYING.lock()
        && let Some((_, before)) = BEFORE.lock().iter().find(|(p, _)| p == program)
    {
        entries.retain(|e| e.program != *program);
        entries.extend(before.iter().cloned());
    }
    configs::render(reset, &entries)
}

/// Пока жив, на том идут прежние записи программы ([`TRYING`]).
struct Trying;

impl Trying {
    fn start(program: &str) -> Trying {
        *TRYING.lock() = Some(program.into());
        Trying
    }
}

impl Drop for Trying {
    fn drop(&mut self) {
        *TRYING.lock() = None;
    }
}

pub async fn save() -> &'static str {
    if !crate::volume::mounted() {
        return "in effect until reboot: no data volume";
    }
    match crate::volume::write_kernel_file(FILE, render).await {
        Ok(()) => "saved on the data volume",
        Err(_) => "in effect, but not saved on the volume: lasts until reboot",
    }
}

fn manifest() -> Result<&'static Manifest, Refusal> {
    crate::apps::get().ok_or_else(|| Code::Failed.with("no manifest: no programs"))
}

/// Программа, её файл в работающем выпуске и его SHA-256.
fn target(program: &str, path: &str) -> Result<(&'static Program, &'static [u8], Sha), Refusal> {
    let p = configs::declared(manifest()?, program, path)
        .map_err(|e| Code::NotFound.with(alloc::format!("{program} {path}: {e}")))?;
    let data = release_file(crate::apps::live(), path).ok_or_else(|| {
        Code::NotFound.with(alloc::format!(
            "{path}: no such file in the running release"
        ))
    })?;
    Ok((p, data, hash(data)))
}

/// Строки `have config` файла состояния.
pub fn facts(m: &Manifest) -> Vec<String> {
    let edited = files(m, crate::apps::live())
        .into_iter()
        .filter_map(|(program, path, base)| {
            let t = active(&program, &path, &base)?;
            Some(alloc::format!(
                "have config {program} {path} SHA256:{}",
                configs::hex(&t.sha)
            ))
        });
    edited.collect()
}

/// Команда `config`.
pub fn text() -> Result<String, Refusal> {
    let m = manifest()?;
    let mut t = String::from("program        source   bytes  sha256        file\n");
    let mut any = false;
    for (program, path, base) in files(m, crate::apps::live()) {
        any = true;
        let edit = active(&program, &path, &base);
        let (source, len, sha) = match &edit {
            Some(e) => ("console", e.data.len(), e.sha),
            None => (
                "release",
                release_file(crate::apps::live(), &path).map_or(0, <[u8]>::len),
                base,
            ),
        };
        let short = if sha == GONE {
            String::from("no such file")
        } else {
            configs::hex(&sha)[..12].into()
        };
        let _ = writeln!(t, "{program:<14} {source:<8} {len:<6} {short:<13} {path}");
    }
    if !any {
        return Ok("no program has config = [...] in the manifest: config files change only with a release\n".into());
    }
    for line in notes(m) {
        let _ = writeln!(t, "{line}");
    }
    if !crate::volume::mounted() {
        t.push_str("no data volume: edits last until reboot\n");
    }
    Ok(t)
}

/// Команда `config get`: файл как есть.
pub fn get(program: &str, path: &str, release: bool) -> Result<String, Refusal> {
    let (_, data, base) = target(program, path)?;
    if !release && let Some(t) = active(program, path, &base) {
        return Ok(String::from(&*t.data));
    }
    core::str::from_utf8(data)
        .map(String::from)
        .map_err(|_| Code::Failed.with(alloc::format!("{path}: not UTF-8 text")))
}

/// Команда `config set`. `from` — SHA-256 файла, с которого начинали правку:
/// другой — его тем временем изменили.
pub async fn set(
    program: &str,
    path: &str,
    text: String,
    from: Option<Sha>,
    restart: bool,
) -> Result<String, Refusal> {
    let _turn = Turn::take()?;
    crate::vaultkey::ready()?;
    let (p, _, base) = target(program, path)?;
    configs::check_text(&text).map_err(|e| Code::BadInput.with(e))?;
    let now = active(program, path, &base).map_or(base, |t| t.sha);
    if from.is_some_and(|f| f != now) {
        return Err(Code::Failed.with(alloc::format!(
            "{path} has changed since you took it (now SHA256 {}): get it again and repeat the edit",
            configs::hex(&now)
        )));
    }
    free(program)?;
    let new = Text {
        sha: hash(text.as_bytes()),
        data: text.into(),
    };
    if new.sha == now {
        return Ok(alloc::format!("{program} {path}: already so\n"));
    }
    let mut t = String::new();
    if p.config_check.is_empty() {
        t.push_str("no config_check in the manifest: only the restart checks the file\n");
    } else {
        t.push_str(&check(p, path, &new).await?);
    }
    // Проверка шла до минуты: выпуск мог смениться.
    if target(program, path)?.2 != base {
        return Err(Code::Busy.with("another release started meanwhile: repeat"));
    }
    let what = alloc::format!(
        "set {program} {path} SHA256:{} (was SHA256:{})",
        configs::hex(&new.sha),
        configs::hex(&now)
    );
    let in_use = in_use();
    change(program, |entries| {
        if new.sha == base {
            configs::remove(entries, program, path, &base);
            return Ok(());
        }
        configs::put(
            entries,
            [Edit {
                program: program.into(),
                path: path.into(),
                base,
                text: Some(new.clone()),
            }],
            in_use,
        )
    })?;
    finish(t, program, path, &what, new.sha, restart).await
}

/// Команда `config reset`: снова файл выпуска.
pub async fn reset(program: &str, path: &str, restart: bool) -> Result<String, Refusal> {
    let _turn = Turn::take()?;
    crate::vaultkey::ready()?;
    let (_, _, base) = target(program, path)?;
    free(program)?;
    if active(program, path, &base).is_none() {
        return Err(Code::Already.with(alloc::format!(
            "{program} {path}: already the file of the release"
        )));
    }
    change(program, |entries| {
        configs::remove(entries, program, path, &base);
        Ok(())
    })?;
    finish(
        String::new(),
        program,
        path,
        &alloc::format!("reset {program} {path}"),
        base,
        restart,
    )
    .await
}

/// Перезапуск, который уже идёт, засчитал бы правку проверенной.
fn free(program: &str) -> Result<(), Refusal> {
    if crate::apps::restarting(program) {
        return Err(Code::Busy.with("a restart of this program is in progress"));
    }
    Ok(())
}

/// Том, журнал и перезапуск; `sha` — файл, который должен остаться.
async fn finish(
    mut t: String,
    program: &str,
    path: &str,
    what: &str,
    sha: Sha,
    restart: bool,
) -> Result<String, Refusal> {
    let trying = restart.then(|| Trying::start(program));
    crate::audit::record("config", what);
    log!("config", "{what}");
    if !restart {
        let _ = writeln!(t, "{program} {path}: {}", save().await);
        let _ = writeln!(
            t,
            "the program sees it after restart {program} (if it does not come up, the previous file returns)"
        );
        return Ok(t);
    }
    let started = crate::apps::start_stopped(program);
    if started > 0 {
        drop(trying);
        let _ = writeln!(t, "{program} {path}: {}", save().await);
        let _ = writeln!(t, "{program} was not running: starting; see status and log");
        return Ok(t);
    }
    if let Err(e) = crate::apps::restart(program) {
        drop(trying);
        let _ = writeln!(t, "{program} {path}: {}", save().await);
        let _ = writeln!(
            t,
            "not restarted: {e}; it takes effect at the next start of {program}"
        );
        return Ok(t);
    }
    while crate::apps::restarting(program) {
        crate::timer::sleep_ms(100).await;
    }
    drop(trying);
    let base = base(crate::apps::live(), path);
    if active(program, path, &base).map_or(base, |e| e.sha) != sha {
        return Err(Code::ProgramFailed.with(alloc::format!(
            "{t}{program} did not come up with this file: the previous one is back; see log --program {program}"
        )));
    }
    let _ = writeln!(t, "{program} {path}: {}", save().await);
    let _ = writeln!(t, "{program} restarted with it");
    Ok(t)
}

/// `config_check` с новым файлом; ошибка — с выводом команды.
async fn check(p: &'static Program, path: &str, new: &Text) -> Result<String, Refusal> {
    let mut files = for_process(manifest()?, &p.process.name, crate::apps::live());
    files.retain(|(f, _)| f != path);
    files.push((path.into(), new.data.clone()));
    let (code, report) = crate::apps::check_config(p, files).await.map_err(|e| {
        Code::Failed.with(alloc::format!(
            "config_check cannot start: {e}; nothing is changed"
        ))
    })?;
    let (found, output) = (report.found(), report.text());
    if code == 0 && !found {
        return Ok(String::from("config_check: ok\n"));
    }
    let why = match (code, found) {
        (0, _) => String::from("exit code 0, but its output has the text of config_check_error"),
        (137, _) => alloc::format!("killed (limit {} s)", configs::CHECK_TIMEOUT_S),
        _ => alloc::format!("exit code {code}"),
    };
    Err(Code::ProgramFailed.with(alloc::format!(
        "config_check refused the file: {why}; nothing is changed\n{output}"
    )))
}

/// Что выпуск делает с правками: записи по выбору владельца и строки ответа.
#[derive(Default)]
pub struct Verdict {
    edits: Vec<Edit>,
    /// Правки, по которым решали; `None` — решать было не о чем.
    seen: Option<configs::Seen>,
    pub note: String,
}

impl Verdict {
    /// Строки о выборе, если он был.
    pub fn chosen(self) -> String {
        if self.edits.is_empty() { String::new() } else { self.note }
    }
}

fn verdict(out: &Outlook, choice: Option<Choice>, seen: configs::Seen) -> Result<Verdict, Refusal> {
    let mut note = String::new();
    for name in &out.kept {
        let _ = writeln!(
            note,
            "config {name}: the edit from the console stays, it is not in the release"
        );
    }
    for name in &out.same {
        let _ = writeln!(
            note,
            "config {name}: the release has the same text as the edit"
        );
    }
    let mut edits = match choice {
        _ if out.conflicts.is_empty() => Vec::new(),
        None => return Err(Code::Failed.with(configs::refusal(&out.conflicts))),
        Some(c) => configs::settle(&out.conflicts, c).map_err(|e| Code::Failed.with(e))?,
    };
    for e in &edits {
        let what = if e.text.is_some() {
            "the edit from the console is kept"
        } else {
            "the file of the release is taken"
        };
        let _ = writeln!(note, "config {} {}: {what}", e.program, e.path);
    }
    for e in &out.stale {
        let _ = writeln!(
            note,
            "config {} {}: the file of the release is in effect, not the edit made when this version of it ran before",
            e.program, e.path
        );
    }
    edits.extend(out.stale.iter().cloned());
    Ok(Verdict { edits, seen: Some(seen), note })
}

fn now() -> Vec<(String, String, Sha)> {
    crate::apps::get().map_or_else(Vec::new, |m| files(m, crate::apps::live()))
}

/// `release set`: до записи выпуска, по разделу контейнера.
pub fn accept(
    new: &Manifest,
    section: Option<&[u8]>,
    choice: Option<Choice>,
) -> Result<Verdict, Refusal> {
    let listed = section.map(|s| {
        configs::parse_section(s).ok_or_else(|| {
            Code::BadRelease.with("section configs is damaged: the release is not stored")
        })
    });
    let listed = listed.transpose()?;
    let now = now();
    let entries = ENTRIES.lock().clone();
    let edited = |(program, path, base): &(String, String, Sha)| {
        configs::active(&entries, program, path, base).is_some()
            && configs::declared(new, program, path).is_ok()
    };
    if listed.is_none() && now.iter().any(edited) {
        return Err(Code::BadRelease.with(
            "the release does not say which config files it has, and some are edited from the console: build it with the current wsos: the release is not stored",
        ));
    }
    let listed = listed.unwrap_or_default();
    let sha = |program: &str, path: &str| {
        let there = configs::declared(new, program, path).is_ok();
        let file = listed.iter().find(|(p, _)| there && p == path);
        file.map_or(GONE, |(_, sha)| *sha)
    };
    verdict(&configs::outlook(&entries, &now, sha), choice, configs::seen(&entries, &now))
}

/// Подмена на ходу: то же по самим файлам — после записи выпуска конфиг
/// могли поправить.
pub fn accept_live(
    new: &Manifest,
    generation: u32,
    choice: Option<Choice>,
) -> Result<Verdict, Refusal> {
    let sha = |program: &str, path: &str| {
        let there = configs::declared(new, program, path).is_ok();
        if there { base(generation, path) } else { GONE }
    };
    let (entries, now) = (ENTRIES.lock().clone(), now());
    verdict(&configs::outlook(&entries, &now, sha), choice, configs::seen(&entries, &now))
}

/// Записи и их возврат после неудачного перезапуска ([`BEFORE`]).
type Books = (Vec<Edit>, Vec<(String, Vec<Edit>)>);

/// Записи с выбором. Возврат после неудачного перезапуска его не отменяет.
fn chosen((mut entries, mut back): Books, v: &Verdict) -> Result<Books, Refusal> {
    let in_use = in_use();
    let failed = |e| Code::Failed.with(e);
    configs::put(&mut entries, v.edits.iter().cloned(), &in_use).map_err(failed)?;
    for (program, kept) in &mut back {
        let mine = v.edits.iter().filter(|e| e.program == *program).cloned();
        configs::put(kept, mine, &in_use).map_err(failed)?;
    }
    Ok((entries, back))
}

/// Поместится ли выбор: до записи выпуска, ничего не меняя.
pub fn fits(v: &Verdict) -> Result<(), Refusal> {
    let books = (ENTRIES.lock().clone(), BEFORE.lock().clone());
    chosen(books, v).map(|_| ())
}

/// Сделанное [`adopt`]: выпуск не записался — [`Adopted::undo`].
pub struct Adopted {
    before: Books,
    after: Books,
}

impl Adopted {
    pub async fn undo(self) {
        if self.before == self.after {
            return;
        }
        {
            let mut entries = ENTRIES.lock();
            configs::take_back(&mut entries, &self.before.0, &self.after.0);
            for (program, kept) in BEFORE.lock().iter_mut() {
                let of = |books: &Books| {
                    let own = books.1.iter().find(|(p, _)| p == program);
                    own.map_or_else(Vec::new, |(_, kept)| kept.clone())
                };
                configs::take_back(kept, &of(&self.before), &of(&self.after));
            }
        }
        let saved = save().await;
        log!("config", "the release is not stored, its choice is taken back: {saved}");
    }
}

/// Записывает выбор: он относится к файлам нового выпуска и на работающий
/// не влияет. Всё или, при ошибке, ничего; не записалось на том — в `note`.
/// Пока выпуск заливался, правку могли сменить: выбор был не о ней.
pub async fn adopt(v: &mut Verdict) -> Result<Adopted, Refusal> {
    let files = now();
    let adopted = {
        let mut entries = ENTRIES.lock();
        let is = configs::seen(&entries, &files);
        if let Some((program, path)) = v.seen.as_ref().and_then(|was| configs::moved(was, &is)) {
            return Err(Code::Busy.with(alloc::format!(
                "config {program} {path} was changed while the release was being stored: repeat the command"
            )));
        }
        let mut back = BEFORE.lock();
        let before = (entries.clone(), back.clone());
        let after = chosen(before.clone(), v)?;
        (*entries, *back) = after.clone();
        Adopted { before, after }
    };
    if v.edits.is_empty() {
        return Ok(adopted);
    }
    crate::audit::record("config", v.note.trim_end());
    let saved = save().await;
    log!("config", "choice for the new release: {saved}");
    if crate::volume::unsaved(FILE) || !crate::volume::mounted() {
        let _ = writeln!(v.note, "config: this choice is {saved}");
    }
    Ok(adopted)
}
