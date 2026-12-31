//! Шифрованный том: служебные файлы ядра лежат в открытой области диска
//! (`wsos_store::open`), а не в хранилище. Среди них — копии ключа хранилища,
//! которым закрыт ключ диска, и запреты, нужные до него.
//!
//! - Загрузка — в два шага. [`super::init`] читает область: с неё служебные
//!   файлы есть, и `vaultkey::init` открывает ключ. [`unlock`] монтирует
//!   хранилище или размечает его на пустом диске — сначала область с копиями
//!   ключа, потом суперблок с ключом диска.
//! - Ключ не открылся — [`Closed`]: данных нет до перезагрузки, но служебные
//!   файлы пишутся: новые копии ключа, отзывы, счётчик загрузок.
//! - Логи — данные программ и посетителей: они в хранилище, под шифром.
//! - Замена данных вместе со служебными файлами (загрузка архива, откат
//!   миграции) — по-прежнему одно состояние: слот области с новыми файлами
//!   действует с поколения, в котором зафиксированы новые данные.

use super::disks::Disks;
use super::{CTL, KERNEL_FILES, MOUNTED, REQUESTS, reply};
use crate::blk::{self, Device};
use crate::fs::MemFile;
use crate::storage::{self, DATA};
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;
use wsos_store::open::{Area, Plan};
use wsos_store::{Disk, Error, Store};

type Files = Vec<(String, Arc<MemFile>)>;

/// Файл, который и у шифрованного тома лежит в хранилище.
pub(super) fn logged(name: &str) -> bool {
    name == crate::logfile::NAME || name == crate::accesslog::NAME
}

fn current() -> Files {
    let files = KERNEL_FILES.lock();
    files.iter().filter(|(name, _)| !logged(name)).cloned().collect()
}

/// Содержимое служебных файлов области: том шифрован, и выгрузка берёт их
/// отсюда.
pub(super) fn contents() -> Vec<(String, Vec<u8>)> {
    if !ENCRYPTED.load(Ordering::Acquire) {
        return Vec::new();
    }
    bytes(&current())
}

fn bytes(files: &Files) -> Vec<(String, Vec<u8>)> {
    let read = |name: &str, m: &MemFile| {
        let len = if super::too_long(name, m.len()) { 0 } else { m.len() };
        let mut data = alloc::vec![0; len as usize];
        let n = m.read_at(0, &mut data);
        data.truncate(n);
        data
    };
    files.iter().map(|(name, m)| (name.clone(), read(name, m))).collect()
}

/// Служебные файлы — в открытой области.
static ENCRYPTED: AtomicBool = AtomicBool::new(false);

pub(super) struct Open {
    area: Area,
    /// Что на диске; `None` — неизвестно.
    saved: Option<Files>,
    /// Записано вместе с заменой данных и ждёт её поколения.
    waiting: Option<(u64, Plan, Files)>,
}

impl Open {
    /// Область диска, на котором хранилище поколения `generation`; её файлы
    /// становятся служебными файлами ядра. `None` — области нет.
    fn read(disk: &mut Device, generation: u64) -> Result<Option<Self>, Error> {
        let Some((area, found)) = Area::read(disk, generation)? else {
            return Ok(None);
        };
        let mut files = Vec::new();
        for (name, data) in found {
            files.push((name, MemFile::new(&data).map_err(|_| Error::NoMemory)?));
        }
        KERNEL_FILES.lock().clone_from(&files);
        Ok(Some(Self { area, saved: Some(files), waiting: None }))
    }

    fn blank() -> Self {
        Self { area: Area::default(), saved: None, waiting: None }
    }

    /// Есть ли что записать.
    pub fn changed(&self) -> bool {
        let same = |saved: &Files| {
            let now = current();
            let mut pairs = saved.iter().zip(&now);
            saved.len() == now.len() && pairs.all(|(a, b)| a.0 == b.0 && Arc::ptr_eq(&a.1, &b.1))
        };
        !self.saved.as_ref().is_some_and(same)
    }

    /// Пишет файлы; `after` — поколение хранилища, с которого они действуют,
    /// 0 — сразу.
    pub async fn save(&mut self, disks: &mut Disks, after: u64) -> Result<(), Error> {
        // Замена, чья фиксация не вышла, больше ничего не ждёт: её слот
        // перезаписывается.
        self.waiting = None;
        let files = current();
        let data = bytes(&files);
        let refs = data.iter().map(|(n, d)| (n.as_str(), d.as_slice()));
        let mut plan = self.area.plan(refs, after)?;
        drop(data);
        let r = match disks.write(&mut plan.writes).await {
            Ok(()) => disks.flush().await,
            e => e,
        };
        plan.writes = Vec::new();
        match (r, after) {
            (Err(e), _) => {
                self.area.failed(&plan);
                self.saved = None;
                return Err(e);
            }
            (Ok(()), 0) => {
                self.area.written(&plan);
                self.saved = Some(files);
            }
            (Ok(()), _) => {
                self.area.failed(&plan);
                self.waiting = Some((after, plan, files));
            }
        }
        Ok(())
    }

    /// Хранилище зафиксировано в поколении `generation`.
    pub fn committed(&mut self, generation: u64) {
        if let Some((_, plan, files)) = self.waiting.take_if(|(after, ..)| *after <= generation) {
            self.area.written(&plan);
            self.saved = Some(files);
        }
    }

    /// Перед любой фиксацией: замена, чья фиксация не вышла, не должна вступить
    /// в силу с этой.
    pub async fn settle(&mut self, disks: &mut Disks) -> Result<(), Error> {
        if !self.area.stray() {
            return Ok(());
        }
        self.waiting = None;
        disks.write(&mut self.area.erase()).await?;
        disks.flush().await?;
        self.area.erased();
        Ok(())
    }

    /// До исполнителя.
    fn save_now(&mut self, disk: &mut Device) -> Result<(), Error> {
        let files = current();
        let data = bytes(&files);
        self.area.write(disk, data.iter().map(|(n, d)| (n.as_str(), d.as_slice())))?;
        self.saved = Some(files);
        Ok(())
    }
}

/// Диск, чей ключ ещё не открыт.
struct Held {
    name: String,
    disk: Device,
    open: Open,
    /// Хранилища на диске ещё нет.
    fresh: bool,
}

static HELD: IrqMutex<Option<Held>> = IrqMutex::new("encrypted volume", None);

/// Диск с шифрованным томом поколения `generation`. Ошибка — диск не трогать.
pub(super) fn hold(name: String, mut disk: Device, generation: u64) -> Result<(), Error> {
    let open = Open::read(&mut disk, generation)?.ok_or(Error::Corrupt("open area is lost"))?;
    take(name, disk, open, false);
    Ok(())
}

/// Пустой диск, который станет шифрованным, или тот, где это оборвал сбой.
pub(super) fn hold_blank(name: String, mut disk: Device) {
    if let Err(why) = crate::tpm::measured() {
        storage::refuse(
            "volume",
            alloc::format!("encrypt = true, but this machine cannot keep the key of the disks: {why}; the blank disk is not formatted"),
        );
        return;
    }
    let open = match Open::read(&mut disk, 0) {
        Ok(open) => open.unwrap_or_else(Open::blank),
        // Оборвана первая же запись: терять ещё нечего.
        Err(Error::Corrupt(_)) => Open::blank(),
        Err(e) => {
            storage::refuse("volume", alloc::format!("{name}: cannot read the blank disk: {e:?}"));
            return;
        }
    };
    take(name, disk, open, true);
}

fn take(name: String, disk: Device, open: Open, fresh: bool) {
    ENCRYPTED.store(true, Ordering::Release);
    MOUNTED.store(true, Ordering::Release);
    *HELD.lock() = Some(Held { name, disk, open, fresh });
}

/// Второй шаг: ключ хранилища открыт, заперт или его нет. Зовётся до
/// исполнителя, сразу после `vaultkey::init`.
pub fn unlock() {
    let Some(mut held) = HELD.lock().take() else {
        return;
    };
    if crate::vaultkey::own().is_none() {
        if !crate::vaultkey::locked() {
            // TPM отказал посреди первой загрузки: на диске ничего нет.
            ENCRYPTED.store(false, Ordering::Release);
            MOUNTED.store(false, Ordering::Release);
            storage::refuse(
                "volume",
                String::from("encrypt = true, but the vault key is not sealed: the disk is not formatted"),
            );
            return;
        }
        return close(held);
    }
    match mount(&mut held) {
        Ok(store) => {
            let Held { name, disk, open, .. } = held;
            super::start(&name, Disks::One(disk), store, Some(open));
        }
        Err(why) => {
            log!("volume", "{}: {why}", held.name);
            close(held);
        }
    }
}

fn mount(held: &mut Held) -> Result<Store, String> {
    let Held { name, disk, open, fresh } = held;
    if !*fresh {
        return match Store::mount_as(disk, DATA, storage::guard(DATA)) {
            Ok(Some(store)) => Ok(store),
            Ok(None) => Err(String::from("the volume is gone")),
            Err(e) => Err(alloc::format!("damaged volume ({}): left alone", storage::unread(e))),
        };
    }
    // Ключ диска без копий ключа хранилища не открыть: они — раньше.
    open.save_now(disk).map_err(|e| alloc::format!("cannot write the keys: {e:?}"))?;
    if cfg!(feature = "seal-cut-test") {
        log!("volume", "test: the keys are on the disk, the volume is not");
        crate::serial::flush();
        crate::time::spin_us(3_000_000);
    }
    let guard = storage::cipher(DATA)?;
    let store = Store::format_as(disk, Box::new(guard), DATA).map_err(|e| alloc::format!("format failed: {e:?}"))?;
    log!("volume", "{name}: blank disk formatted, encrypted");
    Ok(store)
}

/// Данные тома недоступны до перезагрузки.
static CLOSED: AtomicBool = AtomicBool::new(false);
/// `vault reset`: хранилище под потерянным ключом стереть.
static ERASE: AtomicBool = AtomicBool::new(false);
/// На диске есть чем дорожить, хоть оно и заперто.
static KEEPS: AtomicBool = AtomicBool::new(false);

pub fn closed() -> bool {
    CLOSED.load(Ordering::Acquire)
}

/// Пропадут ли с ключом хранилища данные программ.
pub fn keeps_data() -> bool {
    KEEPS.load(Ordering::Acquire)
}

/// Перед первой же записью под новым ключом хранилище стирается: прежнего
/// ключа нет ни у кого.
pub fn erase() {
    ERASE.store(true, Ordering::Release);
}

fn close(held: Held) {
    let why = match held.fresh {
        true => "the blank disk of /data is not formatted: encrypt = true, but the vault key is not open (see vault; vault reset confirm starts with a new key)",
        false => "/data is encrypted and did not open: its data is closed until vault recover and the reboot after it",
    };
    storage::refuse("volume", why.into());
    KEEPS.store(!held.fresh, Ordering::Release);
    CLOSED.store(true, Ordering::Release);
    crate::crash::attach(&mut held.disk.clone());
    blk::activate(held.disk.clone());
    crate::executor::spawn(keeper(held));
}

/// Задача фиксаций запертого тома: пишет только служебные файлы.
async fn keeper(held: Held) {
    let Held { disk, mut open, .. } = held;
    let mut disks = Disks::One(disk);
    loop {
        poll_fn(|cx| {
            let mut c = CTL.lock();
            if c.wanted > c.started || !REQUESTS.lock().is_empty() {
                return Poll::Ready(());
            }
            c.committer = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        loop {
            let next = REQUESTS.lock().pop_front();
            let Some((_, answer)) = next else { break };
            reply(answer, Err(Error::Invalid("the volume is encrypted and not open")));
        }
        let Some(seq) = super::begin() else { continue };
        let r = write(&mut open, &mut disks).await;
        if let Err(e) = r {
            log!("volume", "cannot write the system files: {e:?}");
        }
        super::end(seq, r, false);
    }
}

async fn write(open: &mut Open, disks: &mut Disks) -> Result<(), Error> {
    if ERASE.load(Ordering::Acquire) {
        let mut marks = Store::super_places().map(|at| (at, storage::empty_block()));
        disks.write(&mut marks).await?;
        disks.flush().await?;
        ERASE.store(false, Ordering::Release);
        KEEPS.store(false, Ordering::Release);
        log!("volume", "WARNING: the encrypted volume is erased: its key is lost");
    }
    match open.changed() {
        true => open.save(disks, 0).await,
        false => Ok(()),
    }
}

/// Служебные файлы шифрованного диска до его монтирования.
pub(super) fn early(
    disk: &mut Device,
    generation: u64,
    names: &[&str],
) -> Result<Vec<Option<Vec<u8>>>, Error> {
    debug_assert!(disk.blocks() > 0);
    let (_, found) = Area::read(disk, generation)?.ok_or(Error::Corrupt("open area is lost"))?;
    let find = |name: &&str| {
        let mut data = found.iter().find(|(n, _)| n == name)?.1.clone();
        super::cut_seal(&mut data);
        Some(data)
    };
    Ok(names.iter().map(find).collect())
}
