//! Выгрузка и загрузка `/db` с консоли (`db export`, `db import`).
//!
//! Выгрузка — один момент времени, как после сбоя питания: контрольная точка
//! закрепляется в хранилище ([`wsos_store::Store::pin`]), и её читают, пока
//! программы пишут дальше. Если им не хватает места, уступает выгрузка.
//!
//! Загрузка складывает файлы в скрытый каталог [`NEW`], а потом, остановив
//! программы, меняет области целиком одной фиксацией и перезагружает машину.

use super::{
    Change, ENOSPC, Node, PAGE, Scope, State, area_of, attempt, commit, fetch, frame, io, mkdir,
    mounted, on_store, open, pages, unseal, walk, with, with_names,
};
use crate::blk::{Frame, Op};
use crate::filestore::archive::Damaged;
use crate::sync::IrqMutex;
use crate::volume::archive::Sink;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_store::{Error, Frozen, Kind, Need, Store};
use wsos_tar as tar;

/// Куда складывается загрузка до подмены. Область с таким именем не создать.
pub(super) const NEW: &str = "#new";
/// Страниц за одно чтение выгрузки.
const READ: u64 = 128;

type Failure = (bool, String);

static BUSY: AtomicBool = AtomicBool::new(false);

/// Имя в закреплённом состоянии; `None` — каталог.
struct Item {
    path: String,
    file: Option<Frozen>,
}

enum Pin {
    Idle,
    /// Следующей полной фиксации — закрепить своё состояние.
    Wanted,
    Ready(Vec<Item>),
    /// Состояние читает выгрузка.
    Held,
    /// Отпущено: программам не хватило места.
    Lost,
}

static PIN: IrqMutex<Pin> = IrqMutex::new("db pin", Pin::Idle);

/// Ждёт ли выгрузка контрольной точки.
pub(super) fn wanted() -> bool {
    matches!(*PIN.lock(), Pin::Wanted)
}

/// Контрольная точка на диске: закрепляет её.
pub(super) fn pin(s: &mut Store) {
    if s.pin().is_err() {
        return;
    }
    let Ok(list) = items(s) else {
        s.unpin();
        return;
    };
    let mut p = PIN.lock();
    if matches!(*p, Pin::Wanted) {
        *p = Pin::Ready(list);
    } else {
        drop(p);
        s.unpin();
    }
}

fn items(s: &Store) -> Result<Vec<Item>, Error> {
    let mut out = Vec::new();
    for (path, id, row) in walk(s)? {
        let file = match row.kind {
            Kind::File => Some(s.freeze(id)?),
            _ => None,
        };
        out.try_reserve(1).map_err(|_| Error::NoMemory)?;
        out.push(Item { path, file });
    }
    Ok(out)
}

/// Отпускает закреплённое; `true` — оно было. `lost` — раньше, чем выгрузка
/// кончилась: нужно место.
pub(super) async fn release(lost: bool) -> bool {
    let was = {
        let mut p = PIN.lock();
        let next = match *p {
            Pin::Idle => Pin::Idle,
            _ if lost => Pin::Lost,
            _ => Pin::Idle,
        };
        core::mem::replace(&mut *p, next)
    };
    if !matches!(was, Pin::Ready(_) | Pin::Held) {
        return false;
    }
    // Отдельной задачей: запись программы, которой не хватило места, бросают
    // вместе с программой, и без `unpin` снимок держал бы место до перезагрузки.
    crate::executor::detached(async {
        let free = on_store(|s| {
            s.unpin();
            s.free()
        });
        if let Ok(free) = free.await {
            let _ = with(|s| s.free = free);
        }
    })
    .await;
    if lost {
        crate::metrics::DB_EXPORTS_CUT.inc();
        log!(
            "db",
            "WARNING: programs need the space of the snapshot being exported: the export is cut short"
        );
    }
    true
}

/// Одна выгрузка или загрузка за раз; убирает за собой и при обрыве сеанса.
struct Turn {
    import: bool,
    /// Каталог загрузки уже убран.
    clean: bool,
}

impl Turn {
    fn take(import: bool) -> Result<Self, String> {
        if !mounted() {
            return Err(String::from("the database store is not mounted"));
        }
        if BUSY.swap(true, Ordering::AcqRel) {
            return Err(String::from("another export or import of /db is running"));
        }
        Ok(Self { import, clean: false })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if self.clean {
            BUSY.store(false, Ordering::Release);
        } else if self.import {
            crate::executor::spawn(async {
                clear_new().await;
                BUSY.store(false, Ordering::Release);
            });
        } else {
            crate::executor::spawn(async {
                release(false).await;
                BUSY.store(false, Ordering::Release);
            });
        }
    }
}

/// Каталог прерванной загрузки не убрался при монтировании: убирает его
/// порциями, загрузка и выгрузка пока ждут.
pub(super) fn clear_later() {
    if !BUSY.swap(true, Ordering::AcqRel) {
        drop(Turn { import: true, clean: false });
    }
}

/// Имён за один раз под замком: прерывания на это время закрыты.
const NAMES: usize = 256;

/// Убирает каталог загрузки, отдавая процессор между порциями.
async fn clear_new() {
    let mut left = 5;
    loop {
        match with_names(|s| s.drop_new(NAMES)).and_then(|r| r) {
            Ok(true) => {}
            Ok(false) => return,
            // Очереди изменений не хватило места: его даст фиксация.
            Err(_) if left > 0 && commit(Scope::All).await.is_ok() => left -= 1,
            Err(e) => {
                log!("db", "WARNING: import: the loaded files stay until the next import or reboot (error {e})");
                return;
            }
        }
        crate::user::yield_now().await;
    }
}

// --- Выгрузка -------------------------------------------------------------------

async fn freeze() -> Result<Vec<Item>, String> {
    *PIN.lock() = Pin::Wanted;
    // Закрепление может сорваться, если в этот миг рос диск.
    for _ in 0..5 {
        commit(Scope::All)
            .await
            .map_err(|e| format!("commit failed (error {e})"))?;
        let mut p = PIN.lock();
        match core::mem::replace(&mut *p, Pin::Wanted) {
            Pin::Ready(list) => {
                *p = Pin::Held;
                return Ok(list);
            }
            Pin::Lost => break,
            _ => {}
        }
    }
    Err(String::from(
        "cannot take a snapshot: no space, or the disk is being grown",
    ))
}

/// Страницы `first..end` закреплённого файла; `None` — нули. Отдельной
/// задачей: оборванный сеанс бросил бы запрос к диску, и его ответа ждало бы
/// на месте всё ядро ([`crate::executor::detached`]).
async fn read(f: &Frozen, first: u64, end: u64) -> Result<Vec<Option<Frame>>, Error> {
    let f = *f;
    crate::executor::detached(async move { read_now(&f, first, end).await }).await
}

async fn read_now(f: &Frozen, first: u64, end: u64) -> Result<Vec<Option<Frame>>, Error> {
    let list: Vec<u32> = (first as u32..end as u32).collect();
    fetch(Need::Frozen(f, &list)).await?;
    let places = attempt(|s, gate| {
        let at = list.iter().map(|&p| s.locate_frozen(gate, f, p));
        at.collect::<Result<Vec<_>, _>>()
    })
    .await?;
    let mut items = Vec::with_capacity(places.len());
    for p in places.iter().flatten() {
        items.push((p.block(), frame().map_err(|_| Error::NoMemory)?));
    }
    io(Op::Read, &mut items).await?;
    unseal(&places, &mut items).await?;
    let mut data = items.into_iter().map(|(_, f)| f);
    let mut out = Vec::with_capacity(places.len());
    for p in places {
        out.push(match p {
            None => None,
            Some(_) => Some(data.next().ok_or(Error::Io)?),
        });
    }
    Ok(out)
}

/// Архив tar всех областей или одной.
pub async fn export(area: Option<&str>, out: &mut impl Sink) -> Result<(), Failure> {
    let gone = |()| (true, String::from("the receiver is gone"));
    let _turn = Turn::take(false).map_err(|e| (false, e))?;
    if let Some(a) = area
        && !with(|s| s.areas.contains_key(a)).unwrap_or(false)
    {
        return Err((false, format!("no area {}", a.escape_debug())));
    }
    let mut names = freeze().await.map_err(|e| (false, e))?;
    names.retain(|n| {
        let own = area_of(&n.path);
        !own.starts_with('#') && area.is_none_or(|a| a == own)
    });
    // Каталог — раньше своего содержимого.
    names.sort_by(|a, b| a.path.cmp(&b.path));
    let seconds = |ns: i64| ns.div_euclid(1_000_000_000).max(0) as u64;
    let now = seconds(crate::fs::now_ns());
    let zero = crate::storage::empty_block();
    let (mut files, mut bytes, mut head) = (0u64, 0u64, Vec::new());
    let mut damaged = Damaged::default();
    for n in names {
        let (mode, kind, mtime) = match &n.file {
            Some(f) if f.row.mtime != 0 => (0o644, tar::Kind::File(f.row.len), seconds(f.row.mtime)),
            Some(f) => (0o644, tar::Kind::File(f.row.len), now),
            None => (0o755, tar::Kind::Dir, now),
        };
        let entry = tar::Entry {
            path: n.path,
            mode,
            mtime,
            kind,
        };
        head.clear();
        tar::header(&mut head, &entry);
        out.send(&head).await.map_err(gone)?;
        let Some(f) = n.file else {
            continue;
        };
        let total = pages(f.row.len);
        let (mut first, mut careful, mut lost) = (0, false, 0u64);
        while first < total {
            let step = if careful { 1 } else { READ };
            let got = match read(&f, first, (first + step).min(total)).await {
                Ok(got) => got,
                Err(_) if matches!(*PIN.lock(), Pin::Lost) => {
                    return Err((true, String::from("programs needed the space of the snapshot")));
                }
                // По одной странице: пропадает только нечитаемая.
                Err(Error::Io | Error::Corrupt(_)) if !careful => {
                    careful = true;
                    continue;
                }
                Err(Error::Io | Error::Corrupt(_)) => {
                    lost += 1;
                    alloc::vec![None]
                }
                Err(e) => return Err((true, format!("{}: {e:?}", entry.path))),
            };
            for (k, page) in got.iter().enumerate() {
                let left = f.row.len - (first + k as u64) * PAGE;
                let data = page.as_ref().map_or(&*zero, |p| p.data());
                let part = &data[..left.min(PAGE) as usize];
                out.send(part).await.map_err(gone)?;
            }
            first += got.len() as u64;
        }
        out.send(&tar::END[..tar::padding(f.row.len)])
            .await
            .map_err(gone)?;
        if lost > 0 {
            log!(
                "db",
                "ERROR: export: {}: {lost} pages cannot be read, zeros in their place",
                entry.path.escape_debug()
            );
            damaged.add(&entry.path);
        }
        files += 1;
        bytes += f.row.len;
    }
    out.send(&tar::END).await.map_err(gone)?;
    if area.is_none() && damaged.is_empty() {
        crate::metrics::DB_EXPORT_TIME.set(now);
    }
    let what = format!("export: {files} files, {} KiB", bytes / 1024);
    log!("db", "{what}");
    crate::audit::record("db", &what);
    damaged.finish(Damaged::ZEROS)
}

// --- Загрузка -------------------------------------------------------------------

impl State {
    /// Удаляет до `most` имён внутри каталога; `true` — остались ещё.
    fn purge(&mut self, dir: &str, most: usize) -> Result<bool, i64> {
        for _ in 0..most {
            match self.names.last(dir).map(|(path, node)| (path, *node)) {
                Some((path, Node::File(ino))) => self.forget(&path, ino)?,
                Some((path, Node::Dir)) => self.rmdir(&path)?,
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Каталог загрузки.
    fn make_new(&mut self) {
        if !self.names.contains(NEW) {
            self.names.insert(NEW, Node::Dir, true);
            self.changes.push(Change::Mkdir(NEW.into()));
        }
        let most = self.capacity();
        self.areas.entry(NEW.into()).or_default().max_pages = most;
    }

    /// Убирает до `most` имён каталога загрузки, а с последним — и его сам;
    /// `true` — остались ещё.
    pub(super) fn drop_new(&mut self, most: usize) -> Result<bool, i64> {
        if !self.names.contains(NEW) {
            return Ok(false);
        }
        if self.purge(NEW, most)? {
            return Ok(true);
        }
        self.names.remove(NEW);
        self.changes.push(Change::Rmdir(NEW.into()));
        self.areas.remove(NEW);
        Ok(false)
    }

    /// Область программы — из загруженного; прежние файлы удаляются.
    fn adopt(&mut self, area: &str) -> Result<(), i64> {
        self.purge(area, usize::MAX)?;
        self.changes.push(Change::Rmdir(area.into()));
        let from = format!("{NEW}/{area}");
        self.names.remove(area);
        let (mut size, mut walk) = (0, self.names.walk(&from, "").map_err(|_| super::ENOMEM)?);
        while walk.step() {
            if let Some(Node::File(ino)) = walk.node() {
                let i = self.inodes.get_mut(ino).ok_or(super::EIO)?;
                i.area = area.into();
                size += pages(i.len);
            }
        }
        if !self.names.rename(&from, area) {
            return Err(super::EIO);
        }
        self.changes.push(Change::Rename(from, area.into()));
        // Сверх загруженного — удалённые файлы, которые программа ещё держит
        // открытыми.
        let u = self.usage(area)?;
        u.pages += size;
        Ok(())
    }

    fn vacant(&self, area: &str) -> Result<(), String> {
        match self.names.has_children(area) {
            false => Ok(()),
            true => Err(format!(
                "{} is not empty: add --replace to put the new files in its place",
                area.escape_debug()
            )),
        }
    }

    /// Страниц у следующих [`NAMES`] имён каталога `dir` после `after`; он
    /// сдвигается. `None` — имён больше нет.
    fn measure(&self, dir: &str, after: &mut String) -> Result<Option<u64>, i64> {
        let mut walk = self.names.walk(dir, after).map_err(|_| super::ENOMEM)?;
        let (mut size, mut some) = (0, false);
        for _ in 0..NAMES {
            if !walk.step() {
                break;
            }
            some = true;
            if let Some(Node::File(ino)) = walk.node() {
                size += self.inodes.get(ino).map_or(0, |i| pages(i.len));
            }
            after.clear();
            after.push_str(walk.path());
        }
        Ok(some.then_some(size))
    }
}

/// Поместится ли загруженное в предел своей области.
async fn allowed(area: &str) -> Result<(), String> {
    let failed = |e| explain(area, e);
    let (mut size, dir, mut after) = (0, format!("{NEW}/{area}"), String::new());
    while let Some(more) = with(|s| s.measure(&dir, &mut after)).and_then(|r| r).map_err(failed)? {
        size += more;
        crate::user::yield_now().await;
    }
    let most = with(|s| s.areas.get(area).map_or(0, |u| u.max_pages)).map_err(failed)?;
    if size > most {
        let mib = |p: u64| (p * PAGE).div_ceil(1 << 20);
        return Err(format!(
            "{area}: {} MiB, over its limit of {} MiB (db_mib)",
            mib(size),
            mib(most)
        ));
    }
    Ok(())
}

fn explain(path: &str, e: i64) -> String {
    let path = path.escape_debug();
    match e {
        ENOSPC => format!("{path}: no space: the old files stay until the new ones are complete"),
        super::EINVAL => format!("{path}: not a plain path: . and .. are not accepted"),
        e => format!("{path}: error {e}"),
    }
}

/// Архив [`export`] — на место прежних файлов его областей (`only` — одной из
/// них). `replace` — они могут быть не пусты. Машина перезагружается.
pub async fn import(
    input: &mut impl crate::release::Source,
    replace: bool,
    only: Option<&str>,
) -> Result<String, String> {
    let mut turn = Turn::take(true)?;
    // Остаток загрузки, который не удалось убрать.
    clear_new().await;
    match receive(input, replace, only).await {
        Ok((areas, what)) => swap(areas, replace, what, turn).await,
        Err(e) => {
            clear_new().await;
            turn.clean = true;
            Err(e)
        }
    }
}

/// Складывает архив в каталог загрузки: какие области в нём и что сказать.
async fn receive(
    input: &mut impl crate::release::Source,
    replace: bool,
    only: Option<&str>,
) -> Result<(BTreeSet<String>, String), String> {
    with(State::make_new).map_err(|e| explain("/db", e))?;
    let mut reader = tar::Reader::new();
    let mut areas: BTreeSet<String> = BTreeSet::new();
    let mut current: Option<(String, super::Handle, u64, u64)> = None;
    // Время файла — из архива: запись ставит нынешнее, поэтому после неё.
    let finish = |file: Option<(String, super::Handle, u64, u64)>| {
        if let Some((.., h, _, mtime)) = file {
            let ns = i64::try_from(mtime).unwrap_or(0).saturating_mul(1_000_000_000);
            h.set_mtime(ns);
        }
    };
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let (mut files, mut bytes) = (0u64, 0u64);
    loop {
        let n = input.chunk(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut piece = &buf[..n];
        loop {
            match reader
                .next(&mut piece)
                .map_err(|e| format!("bad archive: {}", e.0))?
            {
                tar::Event::Entry(entry) => {
                    finish(current.take());
                    let path = entry.path;
                    let area = area_of(&path);
                    if area.is_empty() || only.is_some_and(|o| o != area) {
                        continue;
                    }
                    if !areas.contains(area) {
                        begin(area, replace)?;
                        areas.insert(area.into());
                    }
                    let place = format!("{NEW}/{path}");
                    match entry.kind {
                        tar::Kind::Dir => match mkdir(&place) {
                            Ok(()) => {}
                            Err(super::EEXIST) if taken(&place)? == Some(true) => {}
                            Err(super::EEXIST) => return Err(twice(&path)),
                            Err(e) => return Err(explain(&path, e)),
                        },
                        tar::Kind::File(_) => {
                            // Второй файл молча заменил бы первый.
                            if taken(&place)?.is_some() {
                                return Err(twice(&path));
                            }
                            let h = open(&place, true, true).map_err(|e| explain(&path, e))?;
                            current = Some((path, h, 0, entry.mtime));
                            files += 1;
                        }
                        _ => return Err(format!("{}: not a file", path.escape_debug())),
                    }
                }
                tar::Event::Data(data) => {
                    let Some((path, h, at, _)) = &mut current else {
                        continue;
                    };
                    let n = h.write(*at, data, None).await.map_err(|e| explain(path, e))?;
                    if n != data.len() {
                        return Err(explain(path, ENOSPC));
                    }
                    *at += n as u64;
                    bytes += n as u64;
                }
                tar::Event::More | tar::Event::End => break,
            }
        }
    }
    finish(current);
    if !reader.finished() {
        return Err(String::from("the archive is cut short: nothing is changed"));
    }
    if areas.is_empty() {
        return Err(String::from("no files of programs in the archive"));
    }
    for a in &areas {
        allowed(a).await?;
    }
    commit(Scope::All).await.map_err(|e| explain("commit", e))?;
    let what = format!("import: {files} files, {} KiB", bytes / 1024);
    Ok((areas, what))
}

/// Есть ли уже такое имя и каталог ли это.
fn taken(place: &str) -> Result<Option<bool>, String> {
    with(|s| s.names.get(place).map(|n| *n == Node::Dir)).map_err(|e| explain(place, e))
}

fn twice(path: &str) -> String {
    format!("{}: twice in the archive", path.escape_debug())
}

/// Первое имя области в архиве.
fn begin(area: &str, replace: bool) -> Result<(), String> {
    let name = area.escape_debug();
    with(|s| {
        if area == NEW || !s.areas.contains_key(area) {
            return Err(format!("no program with db = true owns the area {name}"));
        }
        if !replace {
            s.vacant(area)?;
        }
        Ok(())
    })
    .map_err(|e| explain(area, e))??;
    mkdir(&format!("{NEW}/{area}")).map_err(|e| explain(area, e))
}

/// Прежние файлы областей — вон, загруженные — на их место, одной фиксацией.
/// Ошибка оставляет на диске прежнее, кроме [`super::UNSURE`].
async fn put_in_place(areas: &BTreeSet<String>, replace: bool) -> Result<(), String> {
    // Последние записи остановленных программ: подмена может и не состояться.
    commit(Scope::All).await.map_err(|e| explain("commit", e))?;
    if !replace {
        // Пока шла загрузка, программа работала и могла завести свои файлы.
        with(|s| areas.iter().try_for_each(|a| s.vacant(a))).map_err(|e| explain("/db", e))??;
    }
    super::WHOLE.store(true, Ordering::Release);
    // Половина подмены остаётся в памяти: перезагрузка не должна её записать.
    let abandon = |_: &i64| super::ABANDONED.store(true, Ordering::Release);
    let adopted = with(|s| {
        let all = areas.iter().try_for_each(|a| s.adopt(a));
        // Под тем же замком: фиксация, которая уже идёт, берёт изменения из него.
        all.inspect_err(abandon)
    });
    let done = match adopted.and_then(|r| r) {
        Ok(()) => commit(Scope::All).await.inspect_err(abandon),
        Err(e) => Err(e),
    };
    done.map_err(|e| match e {
        _ if super::UNSURE.load(Ordering::Acquire) => format!(
            "the disk did not answer, error {e}: the next boot may find the old files or the new ones, look at them after it"
        ),
        ENOSPC => String::from("no space to change all the names at once: the old files stay, delete some of them first"),
        e => format!("error {e}"),
    })
}

/// Подмена и перезагрузка. Отдельной задачей: сеанс, оборванный посреди
/// подмены, её не прерывает.
async fn swap(
    areas: BTreeSet<String>,
    replace: bool,
    what: String,
    turn: Turn,
) -> Result<String, String> {
    let result = Arc::new(IrqMutex::new("db replace", None));
    let reply = result.clone();
    crate::executor::spawn(async move {
        let _turn = turn;
        log!("db", "import: stopping programs");
        let done = match crate::apps::stop_all().await {
            Ok(()) => put_in_place(&areas, replace).await,
            e => e,
        };
        let done = match done {
            Ok(()) => Ok(format!("{what}\nrebooting\n")),
            Err(e) => Err(format!(
                "{what}, but they are not put in place ({e}); rebooting"
            )),
        };
        let text = match &done {
            Ok(_) => what.clone(),
            Err(why) => format!("WARNING: {why}"),
        };
        log!("db", "{text}");
        crate::audit::record("db", &text);
        crate::boot::leave();
        *reply.lock() = Some(done);
        // Ответ успевает уйти.
        crate::timer::sleep_ms(500).await;
        crate::boot::reboot_clean().await
    });
    loop {
        if let Some(done) = result.lock().take() {
            return done;
        }
        crate::timer::sleep_ms(20).await;
    }
}
