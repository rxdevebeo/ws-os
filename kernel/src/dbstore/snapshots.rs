//! Снимок `/db` на время миграции выпуска (`migrate.rs`): код и базы
//! возвращаются вместе, как и `/data`.
//!
//! Меняет хранилище одна задача фиксации, поэтому снимки делает она же: просьбы
//! ждут в [`QUEUE`]. Удаление идёт по шагу между фиксациями — `fsync` программ
//! его не ждёт.

use super::{
    ABANDONED, Change, NEW, Node, Owed, STEP, State, abandoned, commit, io, on_store, seal, state,
    with, write_changes, write_plan,
};
use crate::blk::Op;
use crate::storage::{self, empty_block};
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_store::{Block, Error, Place, Progress, View};

/// Заменённое возвратом состояние, пока его не удалят. Начало — как у снимка
/// миграции: брошенное сбоем удалят вместе с ним.
const UNDONE: &str = "migrate-undone";

#[derive(Clone)]
enum Job {
    Take(String),
    Rewind(String),
    Drop(String),
}

type Reply = Arc<IrqMutex<Option<Result<(), Error>>>>;

static QUEUE: IrqMutex<VecDeque<(Job, Reply)>> = IrqMutex::new("db snapshots", VecDeque::new());

/// Отдать снимок миграции программам, которым не хватило места: сам он не
/// возвращается, а нужен только владельцу.
static SPARE: AtomicBool = AtomicBool::new(false);

pub fn spare(on: bool) {
    SPARE.store(on, Ordering::Release);
}

/// Снимки на диске, старые впереди.
pub fn list() -> Vec<String> {
    with(|s| s.snapshots.clone()).unwrap_or_default()
}

/// Снимок того, что в `/db` сейчас: как после сбоя питания, если программы
/// пишут.
pub async fn take(name: &str) -> Result<(), String> {
    ask(Job::Take(String::from(name))).await
}

/// `/db` — снова снимок `name`; он остаётся. Программы остановлены. Повторить
/// можно: и после ошибки, и после сбоя питания.
pub async fn rewind(name: &str) -> Result<(), String> {
    ask(Job::Rewind(String::from(name))).await
}

/// Удаляет снимок; пока идёт выгрузка, он остаётся и уйдёт после неё.
pub async fn drop_one(name: &str) -> Result<(), String> {
    ask(Job::Drop(String::from(name))).await
}

/// Файлы в памяти — не те, что на диске: дальше только перезагрузка.
pub fn stuck() -> bool {
    ABANDONED.load(Ordering::Acquire)
}

async fn ask(job: Job) -> Result<(), String> {
    if !super::mounted() {
        return Err(String::from("the database store is not mounted"));
    }
    let reply: Reply = Arc::new(IrqMutex::new("db snapshot", None));
    QUEUE.lock().push_back((job, reply.clone()));
    // Чем кончится сама фиксация, неважно: просьбу она берёт раньше своего.
    let _ = commit(super::Scope::Names).await;
    loop {
        if let Some(r) = reply.lock().take() {
            return r.map_err(storage::unread);
        }
        crate::timer::sleep_ms(20).await;
    }
}

/// Делает, что просили; `true` — удаление не кончено, звать снова скоро.
pub(super) async fn work(owed: &mut Owed) -> bool {
    let waiting = QUEUE.lock().len();
    for _ in 0..waiting {
        let Some((job, reply)) = QUEUE.lock().front().cloned() else {
            break;
        };
        let done = match &job {
            Job::Take(name) => pin(name, owed).await,
            Job::Rewind(name) => back(name, owed).await,
            Job::Drop(name) => match drop_step(name, owed).await {
                Ok(false) => return true,
                // Блоки снимка до следующей фиксации нужны для отката на
                // прежнюю, а без изменений её не будет: запись, которая ждёт
                // это место, получила бы отказ.
                Ok(true) => write_plan(usize::MAX, false, owed).await,
                // Состояние читает выгрузка.
                Err(Error::Busy) => {
                    let mut q = QUEUE.lock();
                    q.rotate_left(1);
                    drop(q);
                    *reply.lock() = Some(Ok(()));
                    continue;
                }
                r => r.map(drop),
            },
        };
        if let Err(e) = done {
            log!("db", "snapshot: {e:?}");
        }
        *reply.lock() = Some(done);
        QUEUE.lock().pop_front();
    }
    false
}

fn now() -> i64 {
    (crate::clock::now_unix_us() / 1_000_000) as i64
}

/// Контрольные точки, пока хранилище не станет ровно последней из них.
async fn rest(owed: &mut Owed) -> Result<(), Error> {
    while !on_store(|s| s.at_checkpoint()).await? {
        write_plan(0, false, owed).await?;
        crate::user::yield_now().await;
    }
    Ok(())
}

async fn pin(name: &str, owed: &mut Owed) -> Result<(), Error> {
    write_changes(true, &BTreeSet::new(), owed).await?;
    let mut tries = 0;
    loop {
        rest(owed).await?;
        match on_store(|s| s.snapshot(name, now())).await? {
            // Диск вырос между ними (`grow`).
            Err(Error::Busy) if tries < 5 => tries += 1,
            r => break r?,
        }
    }
    let r = write_plan(usize::MAX, false, owed).await;
    if r.is_err() {
        // Следующая фиксация записала бы снимок, в котором отказано.
        later(name);
    }
    r
}

/// Удалить, не дожидаясь.
fn later(name: &str) {
    let reply = Arc::new(IrqMutex::new("db snapshot", None));
    QUEUE.lock().push_back((Job::Drop(String::from(name)), reply));
}

async fn look(name: &str) -> Result<View, Error> {
    let mut view = on_store(|s| s.view(name)).await??;
    loop {
        let list = on_store(|s| s.view_next(&mut view, STEP)).await??;
        if list.is_empty() {
            return Ok(view);
        }
        let found = read(&list).await?;
        on_store(|s| {
            for (p, data) in list.into_iter().zip(found) {
                let data = data.ok_or(Error::Corrupt("catalogue page"))?;
                if !s.view_feed(&mut view, p, data)? {
                    return Err(Error::Corrupt("catalogue page"));
                }
            }
            Ok(())
        })
        .await??;
    }
}

/// Блоки, как на диске; `None` — не читается или печать не сошлась.
async fn read(places: &[Place]) -> Result<Vec<Option<Box<Block>>>, Error> {
    let mut items: Vec<_> = places.iter().map(|p| (p.block(), empty_block())).collect();
    let mut bad = BTreeSet::new();
    if io(Op::Read, &mut items).await.is_err() {
        // Один плохой блок не должен прятать остальные.
        for (n, item) in items.iter_mut().enumerate() {
            if io(Op::Read, core::slice::from_mut(item)).await.is_err() {
                bad.insert(n);
            }
        }
    }
    on_store(|s| {
        let all = places.iter().zip(items).enumerate();
        all.map(|(n, (p, (_, data)))| {
            let mut copy = data.clone();
            (!bad.contains(&n) && s.open(p, &mut copy)).then_some(data)
        })
        .collect()
    })
    .await
}

/// Возврат. Блоки снимка уже на диске: пишется суперблок, а состояние в памяти
/// строится заново. Несохранённое отбрасывается: это и есть то, что отменяют.
async fn back(name: &str, owed: &mut Owed) -> Result<(), Error> {
    abandoned()?;
    seal().await?;
    if state(|s| s.inodes.values().any(|i| i.opens > 0))? {
        return Err(Error::Invalid("files in /db are still open"));
    }
    super::archive::release(true).await;
    // Начатое удаление и то, что оставил прошлый возврат.
    while on_store(|s| s.dropping()).await? {
        drop_step(name, owed).await?;
    }
    drop_whole(UNDONE, owed).await?;
    rest(owed).await?;
    let view = look(name).await?;
    on_store(|s| s.rewind(view, UNDONE, now())).await??;
    if let Err(e) = reload().await {
        // В памяти прежние файлы, а хранилище уже у снимка: на диск — ничего.
        ABANDONED.store(true, Ordering::Release);
        return Err(e);
    }
    write_plan(usize::MAX, false, owed).await?;
    log!("db", "back to snapshot {name}");
    if let Err(e) = drop_whole(UNDONE, owed).await {
        log!("db", "WARNING: the replaced files are not removed yet ({e:?}): trying again");
        later(UNDONE);
    }
    Ok(())
}

async fn reload() -> Result<(), Error> {
    let (dev, limit, zero) = state(|s| (s.dev.clone(), s.limit, s.zero.clone()))?;
    let mut new = on_store(|store| State::of(store, dev, limit, zero)).await??;
    new.drop_new(usize::MAX).map_err(|_| Error::Io)?;
    let old = state(|s| {
        new.next_ino = new.next_ino.max(s.next_ino);
        for (area, u) in s.areas.iter().filter(|(a, _)| *a != NEW) {
            if !new.names.contains(area) {
                new.names.insert(area, Node::Dir, true);
                new.changes.push(Change::Mkdir(area.clone()));
            }
            new.areas.entry(area.clone()).or_default().max_pages = u.max_pages;
        }
        core::mem::replace(s, new)
    })?;
    // Память прежних файлов — вне блокировки.
    drop(old);
    Ok(())
}

/// Шаг удаления начатого снимка, а если его нет — снимка `name`; `true` —
/// удалён.
async fn drop_step(name: &str, owed: &mut Owed) -> Result<bool, Error> {
    seal().await?;
    let begun = on_store(|s| if s.dropping() { Ok(()) } else { s.drop_begin(name) });
    match begun.await? {
        Err(Error::NotFound) => return Ok(true),
        r => r?,
    }
    let r = drop_next(owed).await;
    if r.is_err() {
        on_store(|s| s.drop_cancel()).await?;
    }
    r
}

async fn drop_next(owed: &mut Owed) -> Result<bool, Error> {
    match on_store(|s| s.drop_next(STEP)).await?? {
        Progress::Blocks(_) => Ok(false),
        Progress::Read(list) => {
            let found = read(&list).await?;
            on_store(|s| {
                let mut all = list.into_iter().zip(found);
                all.try_for_each(|(p, data)| s.drop_feed(p, data))
            })
            .await??;
            Ok(false)
        }
        Progress::Done => {
            write_plan(0, false, owed).await?;
            Ok(!on_store(|s| s.dropping()).await?)
        }
    }
}

async fn drop_whole(name: &str, owed: &mut Owed) -> Result<(), Error> {
    while !drop_step(name, owed).await? {
        crate::user::yield_now().await;
    }
    Ok(())
}

/// Программам не хватает места: снимок миграции, который сам не вернётся,
/// уступает. `true` — место появилось.
pub(super) async fn give(owed: &mut Owed) -> Result<bool, Error> {
    let names = to_give();
    if names.is_empty() {
        return Ok(false);
    }
    for name in &names {
        while on_store(|s| s.dropping()).await? {
            drop_step(name, owed).await?;
        }
        drop_whole(name, owed).await?;
    }
    given();
    Ok(true)
}

/// То же для записи программы: она ждёт, пока место вернётся.
pub(super) async fn yielded() -> bool {
    let names = to_give();
    for name in &names {
        if let Err(e) = drop_one(name).await {
            log!("db", "WARNING: snapshot {name} not dropped: {e}");
            return false;
        }
    }
    let gone = !names.is_empty() && to_give().len() < names.len();
    if gone {
        given();
    }
    gone
}

/// Снимки, которые можно отдать; новые впереди: от старого идёт оставленный
/// возвратом.
fn to_give() -> Vec<String> {
    if !SPARE.load(Ordering::Acquire) {
        return Vec::new();
    }
    let mut names = list();
    names.retain(|n| n.starts_with(crate::migrate::PREFIX));
    names.reverse();
    names
}

fn given() {
    log!(
        "db",
        "WARNING: programs need the space of the migration snapshot: it is dropped, a rollback with data is not possible any more"
    );
}
