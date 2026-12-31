//! Файлы программ: дерево в памяти, как initramfs в Linux. При старте оно
//! заполняется из архива cpio newc (раздел `rootfs` ramdisk-контейнера):
//! данные файлов архива не копируются — это срезы памяти ramdisk. Дальше
//! дерево изменяемое (tmpfs): новые файлы и каталоги, запись, переименование,
//! удаление. Файл архива при первой записи копируется в память (`Kind::Mem`).
//! Всё записанное живёт в RAM до перезагрузки; объём ограничен (`mem_limit`).
//!
//! Пути — абсолютные, с `.`, `..` и символьными ссылками (не больше 40 подряд,
//! как в Linux — дальше ELOOP). Каталоги, которых нет в архиве явно,
//! достраиваются по путям файлов.

//! Дерево, пути и разбор архива — крейт `wsos-tmpfs` (собирается и на хосте,
//! там его проверяет фаззер); здесь — файлы в памяти (`MemFile`, кадры
//! физической памяти) и общее дерево под локом.

pub mod buried;
mod dirty;

use crate::sync::{AsyncLock, IrqMutex, SharedMutex};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use dirty::Dirty;
pub use wsos_tmpfs::{
    EBUSY, EEXIST, EFBIG, EINVAL, EISDIR, ELOOP, ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR, S_IFCHR, S_IFDIR,
    S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK, PATH_MAX, Times, has_up, join, normalize, parent_of, wants_dir,
};

/// Узел дерева: файл архива (срез ramdisk), файл в памяти, каталог, ссылка.
pub type Kind = wsos_tmpfs::Kind<'static, MemFile>;
pub type Node = wsos_tmpfs::Node<'static, MemFile>;
pub type Tree = wsos_tmpfs::Tree<'static, MemFile>;
pub type Look<'t> = wsos_tmpfs::Look<'t, 'static, MemFile>;

impl wsos_tmpfs::FileData for MemFile {
    fn len(&self) -> u64 {
        MemFile::len(self)
    }

    fn names(&self) -> Option<&wsos_tmpfs::Names> {
        Some(&self.names)
    }
}

/// Содержимое файла в памяти — страницы по 4 КиБ в кадрах физической памяти,
/// не в куче ядра (она 16 МиБ). Не тронутые записью страницы («дыры») кадров
/// не занимают и читаются нулями. Кадры учитываются в общем объёме
/// (`MEM_USED`), пока жив последний владелец (узел дерева, дескриптор или
/// отображение `mmap`).
///
/// Кадры файла может отображать `MAP_SHARED` (`frame_for_map`): пока такие
/// отображения есть (`maps`), усечение кадры не освобождает: снимает страницы
/// за концом из всех таблиц и обнуляет хвост.
pub struct MemFile {
    /// Очередь записей: вызов из нескольких порций — один, и чужая запись в
    /// его середину не попадает. Порядок: сначала `OpenFile::turn`, затем этот.
    pub turn: AsyncLock,
    pages: IrqMutex<Pages>,
    maps: AtomicU64,
    /// Из них те, через которые можно писать, и сколько таких было всего.
    writers: AtomicU64,
    writers_ever: AtomicU64,
    /// Метки времени, наносекунды Unix: меняются записью и усечением.
    mtime: AtomicI64,
    ctime: AtomicI64,
    /// Номер узла, права и число имён: общие у жёстких ссылок.
    pub names: wsos_tmpfs::Names,
    /// Номер файла в томе; 0 — его там нет.
    id: AtomicU32,
    /// Файл уже в списке изменённых ([`take_changed`]).
    listed: AtomicBool,
    /// Содержимое на диске не прочлось ([`MemFile::set_damaged`]).
    damaged: AtomicBool,
}

/// Файлы тома, изменённые после прошлой фиксации: бит на номер. Место под
/// номер заводит [`MemFile::set_id`], поэтому запись программы память не
/// выделяет.
static CHANGED: IrqMutex<Vec<u64>> = IrqMutex::new("changed files", Vec::new());

/// Номера файлов, изменённых с прошлого вызова. `None` — нет кучи, список
/// остался.
pub fn take_changed() -> Option<Vec<u32>> {
    #[cfg(feature = "save-race-test")]
    if race_test("fault-heap") {
        return None;
    }
    let mut words = CHANGED.lock();
    let n: u32 = words.iter().map(|w| w.count_ones()).sum();
    let mut out = Vec::new();
    if n > 0 && !crate::memory::heap_allows(u64::from(n) * 4) {
        return None;
    }
    out.try_reserve_exact(n as usize).ok()?;
    for (i, w) in words.iter_mut().enumerate() {
        while *w != 0 {
            out.push(i as u32 * 64 + w.trailing_zeros());
            *w &= *w - 1;
        }
    }
    Some(out)
}

/// Просит ли программа race паузу или отказ `what`.
#[cfg(feature = "save-race-test")]
pub fn race_test(what: &str) -> bool {
    let path = alloc::format!("{}/{what}", area_dir("race"));
    with(crate::apps::live(), |t| t.get(&path).is_some()).unwrap_or(false)
}

/// Из номеров `ids` — изменённые с прошлого вызова; остальные ждут
/// [`take_changed`].
pub fn take_changed_of(mut ids: Vec<u32>) -> Vec<u32> {
    let mut words = CHANGED.lock();
    ids.retain(|&id| {
        let Some(w) = words.get_mut(id as usize / 64) else {
            return false;
        };
        let bit = 1 << (id % 64);
        let set = *w & bit != 0;
        *w &= !bit;
        set
    });
    ids
}

/// Время для меток файлов.
pub fn now_ns() -> i64 {
    (crate::clock::now_unix_us() as i64).saturating_mul(1000)
}

/// Страницы файла: номер страницы → физический адрес кадра (0 — дыра).
///
/// Два уровня: каталог в куче — по записи на каждые 2 МиБ файла — и листья
/// по 512 записей в кадрах физической памяти. Куча ядра (16 МиБ) так не растёт
/// со смещением записи, а сами листья учитываются в объёме tmpfs. Смещение
/// ограничено пределом [`mem_limit`]: запись дальше — `EFBIG`.
struct Pages {
    len: u64,
    leaves: Vec<u64>,
    /// Изменённые страницы с последней фиксации тома (этап 10, `volume.rs`).
    /// У файлов `/tmp` не ведутся: на том они не попадут.
    dirty: Dirty,
    /// Карту изменений не удалось вырастить (нет памяти): фиксация пишет
    /// файл целиком.
    mapped: bool,
    /// Чей счёт: `/tmp` процесса или область программы в `/data`.
    owner: Option<Owner>,
    /// Копия, которой ещё не дали имени: фиксация её не запишет, и в
    /// несохранённое области её страницы не входят ([`MemFile::publish`]).
    apart: bool,
    /// Снимок, который копирует фиксация тома ([`MemFile::freeze`]).
    frozen: Option<Box<Frozen>>,
    /// Кадров у файла, вместе с листьями.
    held: u64,
    /// Кто и сколько из них оплатил вместо владельца: дыры, которые заполнило
    /// чтение чужой программы через отображение ([`GUEST`]).
    guests: Vec<(Owner, u64)>,
    /// Усечение ещё не убрало страницы за концом файла до этой (0 — убрало):
    /// в них прежние данные, и вырасти поверх них файл не должен.
    tail: u64,
    /// [`Pages::drop_tail`] не сработал из-за снимка: повторит
    /// [`MemFile::thaw`].
    late: bool,
}

/// Содержимое файла на момент снимка. Страницы копирует фиксация, а программы
/// тем временем пишут: прежнее содержимое страницы, до которой фиксация не
/// дошла, сохраняет сама запись. Записи через MAP_SHARED ядро не видит: на
/// снимок они могут попасть, порядок для них задаёт `msync`.
struct Frozen {
    len: u64,
    dirty: Dirty,
    /// Нужен весь файл.
    whole: bool,
    /// Страницы до этой фиксация уже взяла.
    done: u64,
    /// Прежние кадры изменённых с тех пор страниц (0 — дыра).
    saved: BTreeMap<u64, u64>,
    /// Прежнее содержимое сохранить не удалось: снимок негоден.
    failed: bool,
}

impl Frozen {
    fn pages(&self) -> u64 {
        self.len.div_ceil(PAGE)
    }

    fn is_dirty(&self, index: u64) -> bool {
        self.whole || self.dirty.get(index)
    }

    /// Ждёт ли снимок прежнего содержимого страницы.
    fn wants(&self, index: u64) -> bool {
        index >= self.done
            && index < self.pages()
            && self.is_dirty(index)
            && !self.saved.contains_key(&index)
    }

    /// `false` — нет памяти под запись: снимок негоден, кадр остаётся у
    /// вызывающего.
    fn save(&mut self, index: u64, frame: u64) -> bool {
        // Узел дерева — сотни байт, а при делении их несколько.
        self.failed |= !crate::memory::heap_allows(1024);
        if !self.failed {
            self.saved.insert(index, frame);
        }
        !self.failed
    }

    /// Сколько байт страницы `index` принадлежит файлу.
    fn bytes_in(&self, index: u64) -> usize {
        self.len.saturating_sub(index * PAGE).min(PAGE) as usize
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        for &frame in self.saved.values().filter(|&&f| f != 0) {
            crate::memory::free_frame(frame);
        }
    }
}

/// Право начать файл заново: копия его хвоста готова ([`MemFile::drain_tail`]).
pub struct Restart<'a> {
    file: &'a MemFile,
    writers: u64,
}

impl Restart<'_> {
    /// Отображений на запись за время копирования не было.
    pub fn ready(&self) -> bool {
        self.file.written_by_maps() == Some(self.writers)
    }

    /// Длина — ноль; `false` — за время копирования файл отображали на запись,
    /// и он прежний. Страницы освободит [`MemFile::drain_tail`].
    pub fn begin(self) -> bool {
        // Под замком: страницу за концом отображение уже не получит, а
        // отображённая раньше в счёте есть.
        let mut pages = self.file.pages.lock();
        if !self.ready() {
            return false;
        }
        self.file.touch();
        self.file.resize(&mut pages, 0);
        true
    }
}

/// Что увидел снимок файла ([`MemFile::freeze`]).
pub struct Seen {
    pub len: u64,
    pub times: Times,
    /// Менялись ли страницы с прошлого снимка.
    pub changed: bool,
}

/// Кому, кроме общего объёма, засчитаны кадры файла.
#[derive(Clone)]
enum Owner {
    /// Файл создан под `/tmp`: учитывается и в пределе `/tmp`, и в счёте
    /// создавшего процесса (FAILURES П10).
    Tmp(Arc<TmpOwner>),
    /// Файл области программы в `/data`.
    Data(Arc<DataOwner>),
}

impl Owner {
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Owner::Tmp(a), Owner::Tmp(b)) => Arc::ptr_eq(a, b),
            (Owner::Data(a), Owner::Data(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Счёт программы, которая чужой файл только читает ([`MemFile::reader`]).
#[derive(Clone)]
pub struct Reader(Owner);

const PAGE: u64 = crate::memory::PAGE_SIZE;
const LEAF_ENTRIES: u64 = PAGE / 8;
/// Страниц за один вызов [`MemFile::count_data`]: он держит замок файла.
const COUNT_STEP: u64 = 1024;
/// Страниц, которые усечение и удаление проходят, не уступая: лист.
const PIECE: u64 = LEAF_ENTRIES;
/// Файл с таким числом листьев и меньше освобождается сразу.
const SMALL_LEAVES: usize = 1;

/// Метка в листе и в каталоге листьев: кадр оплатил не владелец файла, а
/// читатель из [`Pages::guests`]. Адреса кадров кратны странице, младший бит
/// свободен. Без неё программа с правом только читать чужие данные съедала бы
/// чужую квоту, проходя по дырам файла.
const GUEST: u64 = 1;

/// Кадр записи листа или каталога, без метки.
fn frame_of(entry: u64) -> u64 {
    entry & !GUEST
}

fn page_ptr(frame: u64) -> *mut u8 {
    crate::memory::phys_to_virt(frame) as *mut u8
}

fn leaf_slot(leaf: u64, i: u64) -> *mut u64 {
    // SAFETY (для вызывающих): лист — кадр файла, i < LEAF_ENTRIES.
    unsafe { (page_ptr(leaf) as *mut u64).add(i as usize) }
}

/// Новый обнулённый кадр, учтённый в объёме tmpfs.
fn zeroed_frame(owner: Option<&Owner>) -> Result<u64, i64> {
    buried::help();
    reserve(PAGE, owner)?;
    let Some(frame) = crate::memory::alloc_frame_user() else {
        release(PAGE, owner);
        return Err(-ENOSPC);
    };
    // SAFETY: кадр только что выделен, доступен через отображение памяти.
    unsafe { core::ptr::write_bytes(page_ptr(frame), 0, PAGE as usize) };
    Ok(frame)
}

/// Кадров в листе вместе с ним самим: `(всего, из них оплатили читатели)`.
fn leaf_frames(leaf: u64) -> (u64, u64) {
    if leaf == 0 {
        return (0, 0);
    }
    let mut count = (1, leaf & GUEST);
    for i in 0..LEAF_ENTRIES {
        // SAFETY: лист принадлежит вызывающему, индекс внутри листа.
        let entry = unsafe { leaf_slot(frame_of(leaf), i).read() };
        count.0 += u64::from(entry != 0);
        count.1 += entry & GUEST;
    }
    count
}

impl Pages {
    /// Перед записью в страницу `index`: снимку, который её ещё не взял, —
    /// копия.
    fn preserve(&mut self, index: u64) {
        if self.frozen.is_none() {
            return;
        }
        let frame = self.get(index);
        let Some(frozen) = self.frozen.as_mut().filter(|f| f.wants(index)) else {
            return;
        };
        if frame == 0 {
            frozen.save(index, 0);
            return;
        }
        let Some(copy) = crate::memory::alloc_frame_user() else {
            frozen.failed = true;
            return;
        };
        // SAFETY: оба кадра целиком наши, разные.
        unsafe { core::ptr::copy_nonoverlapping(page_ptr(frame), page_ptr(copy), PAGE as usize) };
        if !frozen.save(index, copy) {
            crate::memory::free_frame(copy);
        }
    }

    /// Ведётся ли карта изменений: файл `/tmp` фиксация не берёт.
    fn tracked(&self) -> bool {
        !matches!(self.owner, Some(Owner::Tmp(_)))
    }

    fn mark(&mut self, index: u64) {
        if !self.tracked() {
            return;
        }
        match self.dirty.set(index) {
            Ok(true) => {
                if let Some(Owner::Data(o)) = &self.owner
                    && !self.apart
                {
                    o.fresh.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(false) => {}
            // Без памяти под карту — весь файл считается изменённым.
            Err(()) => self.mapped = true,
        }
    }

    /// Кадр страницы `index` или 0 для дыры.
    fn get(&self, index: u64) -> u64 {
        match self.leaves.get((index / LEAF_ENTRIES) as usize) {
            // SAFETY: лист принадлежит файлу, индекс внутри листа.
            Some(&leaf) if leaf != 0 => unsafe {
                frame_of(leaf_slot(frame_of(leaf), index % LEAF_ENTRIES).read())
            },
            _ => 0,
        }
    }

    /// Новый обнулённый кадр файла для записи листа или каталога. Платит
    /// `payer`, а без него — владелец.
    fn new_frame(&mut self, payer: Option<&Owner>) -> Result<u64, i64> {
        let Some(payer) = payer else {
            let frame = zeroed_frame(self.owner.as_ref())?;
            self.held += 1;
            return Ok(frame);
        };
        let at = match self.guests.iter().position(|(o, _)| o.same(payer)) {
            Some(at) => at,
            None => {
                self.guests.try_reserve(1).map_err(|_| -ENOSPC)?;
                self.guests.push((payer.clone(), 0));
                self.guests.len() - 1
            }
        };
        let frame = zeroed_frame(Some(payer))?;
        self.held += 1;
        self.guests[at].1 += 1;
        Ok(frame | GUEST)
    }

    /// Кадр `entry`, оплаченный читателем, понадобился владельцу: платит он.
    fn take_over(&mut self, entry: u64) -> Result<u64, i64> {
        if entry & GUEST != 0 {
            reserve(PAGE, self.owner.as_ref())?;
            self.repay(1);
        }
        Ok(frame_of(entry))
    }

    /// Возвращает читателям `frames` кадров. Чей именно кадр, лист не помнит:
    /// сходится общее число.
    fn repay(&mut self, mut frames: u64) {
        while frames > 0
            && let Some((payer, paid)) = self.guests.last_mut()
        {
            let n = frames.min(*paid);
            *paid -= n;
            frames -= n;
            release(n * PAGE, Some(payer));
            if *paid == 0 {
                self.guests.pop();
            }
        }
    }

    /// Файл отдал `frames` кадров, из них `guests` оплатили читатели.
    fn gave_back(&mut self, frames: u64, guests: u64) {
        self.held -= frames;
        self.repay(guests);
        release((frames - guests) * PAGE, self.owner.as_ref());
    }

    /// Место кадра страницы `index` в листе; листа ещё нет — появится.
    fn slot(&mut self, index: u64, payer: Option<&Owner>) -> Result<*mut u64, i64> {
        if index >= mem_limit() / PAGE {
            return Err(-EFBIG);
        }
        let dir = (index / LEAF_ENTRIES) as usize;
        if dir >= self.leaves.len() {
            if !crate::memory::heap_allows(((dir + 1) * 8) as u64) {
                return Err(-ENOSPC);
            }
            self.leaves
                .try_reserve(dir + 1 - self.leaves.len())
                .map_err(|_| -ENOSPC)?;
            self.leaves.resize(dir + 1, 0);
        }
        if self.leaves[dir] == 0 {
            self.leaves[dir] = self.new_frame(payer)?;
        } else if payer.is_none() {
            self.leaves[dir] = self.take_over(self.leaves[dir])?;
        }
        Ok(leaf_slot(frame_of(self.leaves[dir]), index % LEAF_ENTRIES))
    }

    /// Кадр страницы `index` на запись: страница считается изменённой.
    fn frame_mut(&mut self, index: u64) -> Result<u64, i64> {
        let slot = self.slot(index, None)?;
        self.preserve(index);
        let frame = self.filled(slot, None);
        match frame {
            Ok(_) => self.mark(index),
            Err(_) => self.drop_empty(index),
        }
        frame
    }

    /// Странице `index` не хватило кадра: лист, который появился ради неё и
    /// остался пустым, места не занимает.
    fn drop_empty(&mut self, index: u64) {
        let dir = (index / LEAF_ENTRIES) as usize;
        if self.leaves.get(dir).is_some_and(|&leaf| leaf_frames(leaf).0 == 1) {
            self.free_leaf(dir, 0);
        }
    }

    /// Кадр из места листа; дыра заполняется новым обнулённым кадром.
    fn filled(&mut self, slot: *mut u64, payer: Option<&Owner>) -> Result<u64, i64> {
        // SAFETY: лист принадлежит файлу, индекс внутри листа.
        let old = unsafe { slot.read() };
        let entry = match payer {
            _ if old == 0 => self.new_frame(payer)?,
            None => self.take_over(old)?,
            Some(_) => old,
        };
        if entry != old {
            // SAFETY: как выше.
            unsafe { slot.write(entry) };
        }
        Ok(frame_of(entry))
    }

    /// Освобождает кадры листа `dir` с места `start`; с нулевого — и сам лист.
    fn free_leaf(&mut self, dir: usize, start: u64) {
        let entry = self.leaves[dir];
        if entry == 0 {
            return;
        }
        let leaf = frame_of(entry);
        let (mut freed, mut guests) = (0, 0);
        for i in start..LEAF_ENTRIES {
            let slot = leaf_slot(leaf, i);
            // SAFETY: лист принадлежит файлу, индекс внутри листа.
            let entry = unsafe { slot.read() };
            if entry != 0 {
                let frame = frame_of(entry);
                let index = dir as u64 * LEAF_ENTRIES + i;
                let frozen = self.frozen.as_mut().filter(|f| f.wants(index));
                if !frozen.is_some_and(|f| f.save(index, frame)) {
                    crate::memory::free_frame(frame);
                }
                freed += 1;
                guests += entry & GUEST;
                // SAFETY: как выше.
                unsafe { slot.write(0) };
            }
        }
        if start == 0 {
            crate::memory::free_frame(leaf);
            freed += 1;
            guests += entry & GUEST;
            self.leaves[dir] = 0;
        }
        self.gave_back(freed, guests);
    }

    /// Убирает порцию того, что усечение оставило за концом файла: кадры
    /// отображённого файла (`mapped`) обнуляет, прочие освобождает. `false` —
    /// больше ничего нет.
    fn trim(&mut self, mapped: bool) -> bool {
        let from = self.len.div_ceil(PAGE);
        self.tail = self.tail.min(self.leaves.len() as u64 * LEAF_ENTRIES);
        while self.tail > from {
            let dir = (self.tail - 1) / LEAF_ENTRIES;
            let start = from.max(dir * LEAF_ENTRIES);
            let end = core::mem::replace(&mut self.tail, start);
            if self.leaves[dir as usize] != 0 {
                match mapped {
                    true => self.zero(start * PAGE, end * PAGE),
                    false => self.free_leaf(dir as usize, start % LEAF_ENTRIES),
                }
                return true;
            }
        }
        self.tail = 0;
        if !mapped {
            // Кадры и дальше прежнего конца: их оставило отображение, снятое
            // при снимке. Дыра в каталоге ничего не говорит о листьях до неё:
            // отображение могло появиться и уйти посреди усечения.
            let whole = from.div_ceil(LEAF_ENTRIES) as usize;
            let mut past = self.leaves.iter().skip(whole);
            if past.any(|&leaf| leaf != 0) {
                self.tail = self.leaves.len() as u64 * LEAF_ENTRIES;
                return true;
            }
            self.leaves.truncate(whole);
            self.leaves.shrink_to_fit();
        }
        false
    }

    /// Есть ли листья целиком за концом файла.
    fn past_end(&self) -> bool {
        self.leaves.len() as u64 * LEAF_ENTRIES >= self.len.div_ceil(PAGE) + LEAF_ENTRIES
    }

    /// Освобождает всё за концом неотображённого файла сразу: большое —
    /// через [`buried`]. Пока снимок ждёт страниц, оставляет их до
    /// [`MemFile::thaw`].
    fn drop_tail(&mut self) {
        self.late = self.frozen.is_some();
        if self.late {
            return;
        }
        let from = self.len.div_ceil(PAGE);
        let whole = from.div_ceil(LEAF_ENTRIES) as usize;
        if !from.is_multiple_of(LEAF_ENTRIES) && whole <= self.leaves.len() {
            self.free_leaf(whole - 1, from % LEAF_ENTRIES);
        }
        self.tail = 0;
        if self.leaves.len() > whole + SMALL_LEAVES {
            let gone = match whole {
                0 => core::mem::take(&mut self.leaves),
                _ => self.leaves.split_off(whole),
            };
            let (frames, guests) = match whole {
                0 => (self.held, self.guests.iter().map(|g| g.1).sum()),
                _ => gone.iter().fold((0, 0), |sum, &leaf| {
                    let (all, guests) = leaf_frames(leaf);
                    (sum.0 + all, sum.1 + guests)
                }),
            };
            match buried::put(gone) {
                Ok(()) => self.gave_back(frames, guests),
                Err(mut gone) => self.leaves.append(&mut gone),
            }
        }
        for dir in whole..self.leaves.len() {
            self.free_leaf(dir, 0);
        }
        self.leaves.truncate(whole);
        self.leaves.shrink_to_fit();
    }

    /// Обнуляет остаток последней страницы за концом файла: туда пишут через
    /// отображение, а вырасти файл должен нулями.
    fn clear_tail(&mut self) {
        // Усечение не довели до конца: его поток завершили посреди работы.
        while self.tail != 0 && self.trim(true) {}
        self.zero(self.len, self.len.next_multiple_of(PAGE));
    }

    /// Обнуляет байты `[from, to)` в уже выделенных кадрах.
    fn zero(&mut self, from: u64, to: u64) {
        let mut at = from;
        while at < to {
            let off = at % PAGE;
            let n = (PAGE - off).min(to - at);
            let frame = self.get(at / PAGE);
            if frame != 0 {
                self.preserve(at / PAGE);
                self.mark(at / PAGE);
                // SAFETY: кадр принадлежит файлу, диапазон внутри страницы.
                unsafe { core::ptr::write_bytes(page_ptr(frame).add(off as usize), 0, n as usize) };
            }
            at += n;
        }
    }
}

impl MemFile {
    pub fn new(data: &[u8]) -> Result<Arc<Self>, i64> {
        let file = Arc::new(Self {
            turn: AsyncLock::new("mem file turn"),
            pages: IrqMutex::new(
                "mem file",
                Pages {
                    len: 0,
                    leaves: Vec::new(),
                    dirty: Dirty::new(),
                    mapped: false,
                    owner: None,
                    apart: false,
                    frozen: None,
                    held: 0,
                    guests: Vec::new(),
                    tail: 0,
                    late: false,
                },
            ),
            maps: AtomicU64::new(0),
            writers: AtomicU64::new(0),
            writers_ever: AtomicU64::new(0),
            names: wsos_tmpfs::Names::new(),
            mtime: AtomicI64::new(0),
            ctime: AtomicI64::new(0),
            id: AtomicU32::new(0),
            listed: AtomicBool::new(false),
            damaged: AtomicBool::new(false),
        });
        file.touch();
        // Короткая запись (не хватило памяти на середине) — ошибка: файл
        // создаётся целиком или не создаётся.
        if file.write_at(Some(0), data)? != data.len() as u64 {
            return Err(-ENOSPC);
        }
        Ok(file)
    }

    pub fn len(&self) -> u64 {
        self.pages.lock().len
    }

    /// Блок файла на диске испорчен: в памяти вместо него нули, и отдать их
    /// за содержимое нельзя. Открыть такой файл можно, только начав его
    /// заново (`O_TRUNC`); имя, удаление и переименование работают.
    pub fn set_damaged(&self) {
        self.damaged.store(true, Ordering::Release);
    }

    /// Содержимое осталось на диске: файл длиннее, чем эта машина держит в
    /// памяти. Ведёт себя как испорченный, а длина — настоящая: с другой
    /// фиксация обрезала бы его и на диске.
    pub fn set_unread(&self, len: u64) {
        self.pages.lock().len = len;
        self.set_damaged();
    }

    pub fn damaged(&self) -> bool {
        self.damaged.load(Ordering::Acquire)
    }

    pub fn times(&self) -> Times {
        Times {
            mtime: self.mtime.load(Ordering::Relaxed),
            ctime: self.ctime.load(Ordering::Relaxed),
        }
    }

    pub fn set_times(&self, times: Times) {
        self.mtime.store(times.mtime, Ordering::Relaxed);
        self.ctime.store(times.ctime, Ordering::Relaxed);
        self.list();
    }

    /// Номер файла в томе; 0 — нет.
    pub fn id(&self) -> u32 {
        self.id.load(Ordering::Acquire)
    }

    /// Файл записан в том под номером `id` или (0) убран из него. `false` —
    /// нет кучи под список изменённых.
    pub fn set_id(&self, id: u32) -> bool {
        let word = id as usize / 64;
        let mut words = CHANGED.lock();
        if word >= words.len() {
            // С запасом: номера выдаются подряд.
            let want = (word + 1).next_multiple_of(64);
            let more = want - words.len();
            if !crate::memory::heap_allows(want as u64 * 8) || words.try_reserve(more).is_err() {
                return false;
            }
            words.resize(want, 0);
        }
        self.id.store(id, Ordering::Release);
        true
    }

    /// Файл изменился. Зовётся после изменения, а страниц — под их замком:
    /// снимок либо увидит изменение, либо файл останется в списке.
    fn list(&self) {
        let id = self.id();
        if id != 0
            && !self.listed.swap(true, Ordering::AcqRel)
            && let Some(w) = CHANGED.lock().get_mut(id as usize / 64)
        {
            *w |= 1 << (id % 64);
        }
    }

    /// Менялся ли файл после последнего снимка.
    pub fn is_listed(&self) -> bool {
        self.listed.load(Ordering::Acquire)
    }

    /// Вернуть в список файл, взятый из него [`take_changed`].
    pub fn relist(&self) {
        self.listed.store(false, Ordering::Release);
        self.list();
    }

    /// Содержимое изменилось.
    fn touch(&self) {
        self.set_times(Times::at(now_ns()));
    }

    pub fn read_at(&self, pos: u64, out: &mut [u8]) -> usize {
        let len = out.len();
        self.read_with(pos, len, |part, at| {
            out[at..at + part.len()].copy_from_slice(part);
            true
        })
        .unwrap_or(0)
    }

    /// Отдаёт `f` до `len` байт с позиции `pos` кусками внутри страниц:
    /// `(кусок, его место)`; `None` — `f` отказалась (`false`).
    pub fn read_with(
        &self,
        pos: u64,
        len: usize,
        mut f: impl FnMut(&[u8], usize) -> bool,
    ) -> Option<usize> {
        static HOLE: [u8; PAGE as usize] = [0; PAGE as usize];
        let pages = self.pages.lock();
        let n = pages.len.saturating_sub(pos).min(len as u64) as usize;
        let mut done = 0;
        while done < n {
            let at = pos + done as u64;
            let off = (at % PAGE) as usize;
            let k = (PAGE as usize - off).min(n - done);
            let part = match pages.get(at / PAGE) {
                0 => &HOLE[off..off + k],
                // SAFETY: кадр принадлежит файлу, пока держится замок
                // страниц; диапазон внутри страницы. Программа, отобразившая
                // файл, может менять его и сейчас: байты только копируются.
                frame => unsafe { core::slice::from_raw_parts(page_ptr(frame).add(off), k) },
            };
            if !f(part, done) {
                return None;
            }
            done += k;
        }
        Some(n)
    }

    /// Пишет `bytes` с позиции `pos` (`None` — в конец); дыра читается
    /// нулями. Возвращает позицию после записанного.
    pub fn write_at(&self, pos: Option<u64>, bytes: &[u8]) -> Result<u64, i64> {
        let mut pages = self.pages.lock();
        let start = pos.unwrap_or(pages.len);
        let end = start.checked_add(bytes.len() as u64).ok_or(-EINVAL)?;
        // Пустая запись длину не меняет: иначе `pwrite(fd, buf, 0, огромное)`
        // растит файл за `mem_limit()`, и усечение потом крутит цикл по
        // страницам до 2^52 раз (аудит 2026-12-14, п. 2.1).
        if bytes.is_empty() {
            return Ok(start);
        }
        if start > pages.len {
            pages.clear_tail();
        }
        let mut done = 0;
        while done < bytes.len() {
            let at = start + done as u64;
            let off = (at % PAGE) as usize;
            let k = (PAGE as usize - off).min(bytes.len() - done);
            let frame = match pages.frame_mut(at / PAGE) {
                Ok(f) => f,
                Err(e) => {
                    // Записанное до нехватки места остаётся (как короткая
                    // запись); без записанного длина прежняя.
                    if done == 0 {
                        return Err(e);
                    }
                    pages.len = pages.len.max(at);
                    self.list();
                    return Ok(at);
                }
            };
            // SAFETY: кадр принадлежит файлу, диапазон внутри страницы.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes[done..].as_ptr(), page_ptr(frame).add(off), k)
            };
            // Отказ до первого байта файла не меняет — и его времени тоже.
            if done == 0 {
                self.touch();
            }
            done += k;
        }
        pages.len = pages.len.max(end);
        self.list();
        Ok(end)
    }

    /// Новая длина файла. Снятие страниц с отображений уступает процессор,
    /// поэтому весь вызов — под очередью записей: дописанное посреди него
    /// иначе обнулилось бы.
    pub async fn truncate(&self, len: u64) -> Result<(), i64> {
        let _turn = self.turn.lock().await;
        self.shorten(len).await
    }

    /// Начинает файл заново, оставив последние `keep` байт, с начала строки, в
    /// новом файле того же владельца. Записи программы ждут: между копией и
    /// обрезкой ничего не теряется. Копию принимает `place`: он ставит её под
    /// имя и зовёт [`Restart::begin`] — без уступок между ними, иначе фиксация
    /// тома застала бы одно без другого. Не принял — файл прежний.
    pub async fn drain_tail(
        &self,
        keep: u64,
        place: impl FnOnce(Arc<Self>, Restart) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let _turn = self.turn.lock().await;
        // Через отображение пишут мимо очереди: правка скопированной строки
        // пропала бы.
        let writers = self.written_by_maps().ok_or(-EBUSY)?;
        let copy = self.copy_tail(keep).await?;
        place(copy.clone(), Restart { file: self, writers })?;
        copy.publish();
        self.finish_cut().await;
        Ok(())
    }

    /// Последние `keep` байт целыми строками; одна строка длиннее — её конец.
    async fn copy_tail(&self, keep: u64) -> Result<Arc<Self>, i64> {
        const PIECE: usize = 64 * 1024;
        let owner = self.data_owner();
        let copy = Self::new(&[])?;
        copy.pages.lock().apart = true;
        if let Some(owner) = &owner {
            copy.adopt(owner);
        }
        if keep == 0 {
            return Ok(copy);
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(PIECE).map_err(|_| -ENOSPC)?;
        buf.resize(PIECE, 0);
        let len = self.len();
        let start = len.saturating_sub(keep);
        // Байт перед хвостом скажет, с начала ли строки хвост.
        let (mut at, mut cut) = (start.saturating_sub(1), start > 0);
        for whole in [true, false] {
            while at < len {
                let n = self.read_at(at, &mut buf);
                if n == 0 {
                    break;
                }
                let part = wsos_manifest::logfiles::whole_lines(&buf[..n], &mut cut);
                let end = copy.len() + part.len() as u64;
                if copy.write_at(None, part)? != end {
                    return Err(-ENOSPC);
                }
                at += n as u64;
                #[cfg(feature = "save-race-test")]
                if end <= PIECE as u64 && race_test("pause-copy") {
                    crate::timer::sleep_ms(3000).await;
                }
                crate::user::yield_now().await;
            }
            if copy.len() > 0 || !whole {
                break;
            }
            // Весь хвост — кусок одной строки.
            (at, cut) = (start, false);
        }
        Ok(copy)
    }

    /// Копия получила имя: её страницы ждут фиксации, как и другие.
    fn publish(&self) {
        let mut pages = self.pages.lock();
        if core::mem::take(&mut pages.apart)
            && let Some(Owner::Data(o)) = &pages.owner
        {
            o.fresh.fetch_add(pages.dirty.count(u64::MAX), Ordering::Relaxed);
        }
    }

    async fn shorten(&self, len: u64) -> Result<(), i64> {
        self.finish_cut().await;
        if self.cut(len)? {
            self.finish_cut().await;
        }
        Ok(())
    }

    /// Усечение, поток которого завершили посреди работы, ещё не доделано.
    pub fn cut_short(&self) -> bool {
        self.pages.lock().tail != 0
    }

    /// Доводит до конца усечение, начатое сейчас или брошенное раньше.
    /// Вызывают под очередью записей.
    pub async fn finish_cut(&self) {
        let from = {
            let pages = self.pages.lock();
            if pages.tail == 0 {
                return;
            }
            pages.len.div_ceil(PAGE)
        };
        if self.mapped() {
            // Длина уже новая: снятую страницу обращение не вернёт (`SIGBUS`).
            // Без блокировки страниц: снятие ждёт потоки на других ядрах.
            crate::user::revoke_pages(self, from).await;
        }
        // Порциями: замок файла запрещает прерывания, а страниц — миллионы.
        while self.trim() {
            crate::user::yield_now().await;
        }
    }

    /// Есть ли у файла отображения: их страницы заняты и без имени.
    pub fn mapped(&self) -> bool {
        self.maps.load(Ordering::Acquire) != 0
    }

    fn trim(&self) -> bool {
        let mut pages = self.pages.lock();
        // Под замком: `map_removed` последнего отображения ждёт его.
        let mapped = self.mapped();
        pages.trim(mapped)
    }

    /// Файл не короче `len`.
    pub fn extend(&self, len: u64) -> Result<(), i64> {
        if len > self.len() {
            self.cut(len)?;
        }
        Ok(())
    }

    /// Меняет длину. `true` — файл стал короче, и страницы за новым концом
    /// ещё предстоит убрать ([`Pages::trim`]).
    fn cut(&self, len: u64) -> Result<bool, i64> {
        // Тот же предел, что у записи (`frame_mut`): иначе файл в десятки
        // ГиБ из одних дыр — карта страниц при фиксации тома больше кучи.
        if len > mem_limit() {
            return Err(-EFBIG);
        }
        self.touch();
        Ok(self.resize(&mut self.pages.lock(), len))
    }

    /// [`MemFile::cut`] под замком страниц; длина в пределе.
    fn resize(&self, pages: &mut Pages, len: u64) -> bool {
        let shrunk = len < pages.len;
        if len > pages.len {
            pages.clear_tail();
        }
        if shrunk {
            // Длину за пределом (`frame_mut`) запись не выставляет, но циклы
            // по страницам ниже идут под замком без `await` и не должны от
            // этого зависеть (аудит 2026-12-14, п. 2.1).
            let old = pages.len.min(mem_limit().next_multiple_of(PAGE));
            pages.zero(len, len.next_multiple_of(PAGE));
            pages.tail = pages.tail.max(old.div_ceil(PAGE));
            // Обнулённые и снятые страницы — изменённые: иначе фиксация тома
            // оставит им прежние блоки, и после роста файла (и перезагрузки)
            // вернутся старые данные.
            if pages.tracked() {
                pages.dirty.set_range(len / PAGE, old.div_ceil(PAGE));
            }
        }
        pages.len = len;
        if len == 0 {
            self.damaged.store(false, Ordering::Release);
        }
        self.list();
        shrunk
    }

    /// Копирует страницу `index` (с нулями за концом файла) в `dst`
    /// (отображение MAP_PRIVATE).
    pub fn copy_page(&self, index: u64, dst: &mut [u8]) {
        let n = self.read_at(index * PAGE, &mut dst[..PAGE as usize]);
        dst[n..PAGE as usize].fill(0);
    }

    /// Снимок файла для фиксации: длина, метки и страницы, изменённые с
    /// прошлого снимка; `whole` — все: файла в томе ещё нет. Дальше фиксация
    /// забирает их [`MemFile::take_page`], а программы пишут. До
    /// [`MemFile::thaw`] второго снимка не брать.
    pub fn freeze(&self, whole: bool) -> Seen {
        self.listed.store(false, Ordering::Release);
        let mut pages = self.pages.lock();
        let dirty = core::mem::take(&mut pages.dirty);
        let whole = core::mem::take(&mut pages.mapped) | whole;
        let changed = whole || !dirty.is_empty();
        let len = pages.len;
        pages.frozen = Some(Box::new(Frozen {
            len,
            dirty,
            whole,
            done: 0,
            saved: BTreeMap::new(),
            failed: false,
        }));
        Seen {
            len,
            times: self.times(),
            changed,
        }
    }

    /// Снимок больше не нужен. `committed` — он на диске; иначе его изменения
    /// войдут в следующий.
    pub fn thaw(&self, committed: bool) {
        // Усечение никто не ведёт, а хвост остался: его поток завершили.
        let idle = !self.turn.busy();
        let frozen = {
            let mut pages = self.pages.lock();
            let frozen = pages.frozen.take();
            let late = core::mem::take(&mut pages.late);
            let left = match pages.tail {
                0 => late || pages.past_end(),
                _ => late || idle,
            };
            if !self.mapped() && left {
                pages.drop_tail();
            }
            frozen
        };
        if let Some(mut f) = frozen
            && !committed
        {
            self.restore_dirty(core::mem::take(&mut f.dirty), f.whole);
        }
    }

    /// Первая не раньше `from` страница снимка, изменённая после прошлого.
    pub fn next_changed(&self, from: u64) -> Option<u64> {
        let pages = self.pages.lock();
        let frozen = pages.frozen.as_ref()?;
        if frozen.whole {
            return (from < frozen.pages()).then_some(from);
        }
        // Изменённое за концом файла — усечено: его уберёт сама длина.
        frozen.dirty.next(from).filter(|&i| i < frozen.pages())
    }

    /// Страница снимка (с нулями за концом файла); `Ok(false)` — нули. Брать
    /// по возрастанию номеров. `Err` — снимок негоден: не хватило памяти
    /// сохранить то, что программа переписала.
    pub fn take_page(&self, index: u64, dst: &mut [u8; PAGE as usize]) -> Result<bool, ()> {
        let mut pages = self.pages.lock();
        let live = pages.get(index);
        let frozen = pages.frozen.as_mut().filter(|f| !f.failed).ok_or(())?;
        frozen.done = index + 1;
        let saved = frozen.saved.remove(&index);
        let frame = saved.unwrap_or(live);
        if frame == 0 {
            return Ok(false);
        }
        let n = frozen.bytes_in(index);
        // SAFETY: кадр принадлежит файлу или снимку, n ≤ PAGE.
        unsafe { core::ptr::copy_nonoverlapping(page_ptr(frame), dst.as_mut_ptr(), n) };
        dst[n..].fill(0);
        if saved.is_some() {
            crate::memory::free_frame(frame);
        }
        Ok(dst.as_chunks::<8>().0.iter().any(|w| *w != [0; 8]))
    }

    /// Сколько страниц снимка фиксация может записать, не глядя в них.
    pub fn pages_to_write(&self) -> u64 {
        let pages = self.pages.lock();
        pages.frozen.as_ref().map_or(0, |f| {
            if f.whole {
                return f.pages();
            }
            f.dirty.count(f.pages())
        })
    }

    /// Сколько из первых [`COUNT_STEP`] страниц с `from` фиксация запишет на
    /// самом деле (не дыра и не нули), кроме `skip`, и откуда считать дальше. Без копий: в
    /// ненулевой странице проверка кончается на первом ненулевом слове.
    pub fn count_data(&self, from: u64, skip: impl Fn(u64) -> bool) -> (u64, Option<u64>) {
        let pages = self.pages.lock();
        let Some(f) = &pages.frozen else {
            return (0, None);
        };
        let end = f.pages();
        let stop = (from + COUNT_STEP).min(end);
        let mut count = 0;
        for index in (from..stop).filter(|&i| f.is_dirty(i) && !skip(i)) {
            let frame = match f.saved.get(&index) {
                Some(&frame) => frame,
                None => pages.get(index),
            };
            if frame != 0 {
                // Хвост последней страницы за концом файла фиксация пишет
                // нулями: смотреть только до длины.
                // SAFETY: кадр принадлежит файлу или снимку.
                let bytes = unsafe {
                    core::slice::from_raw_parts(page_ptr(frame), f.bytes_in(index))
                };
                count += u64::from(bytes.iter().any(|&b| b != 0));
            }
        }
        (count, (stop < end).then_some(stop))
    }

    /// Кадр страницы `index` для MAP_SHARED: дыра заполняется. `None` —
    /// страница за концом файла или нет памяти. За новый кадр платит `payer`:
    /// отображение, которое может писать, — счёт владельца (`None`), чужое на
    /// чтение — свой ([`MemFile::reader`]).
    pub fn frame_for_map(&self, index: u64, payer: Option<&Reader>) -> Option<u64> {
        let mut pages = self.pages.lock();
        if index * PAGE >= pages.len {
            return None;
        }
        // Здесь страницу только отображают, без права записи: изменённой её
        // сделает запись (`mark_pages`). Иначе чтение чужого файла заставляло
        // бы записывать его на диск заново.
        let payer = payer.map(|r| &r.0);
        let slot = pages.slot(index, payer).ok()?;
        let frame = pages.filled(slot, payer).ok();
        if frame.is_none() {
            pages.drop_empty(index);
        }
        frame
    }

    /// Кто платит за дыры, которые заполнит отображение только на чтение у
    /// процесса с областью `area` (`None` — вне манифеста) и счётом `tmp`.
    /// Ответ `None` — владелец файла: процесс и есть он. `guest` — чужую
    /// область процесс только читает.
    pub fn reader(&self, area: Option<&str>, guest: bool, tmp: &Arc<TmpOwner>) -> Option<Reader> {
        let own = match &self.pages.lock().owner {
            Some(Owner::Data(o)) => area.is_none_or(|a| o.area == a) && !guest,
            Some(Owner::Tmp(o)) => Arc::ptr_eq(o, tmp),
            None => true,
        };
        (!own).then(|| Reader(Owner::Tmp(tmp.clone())))
    }

    /// Пустой файл под `/tmp` — учитывать в пределе `/tmp` и в счёте
    /// процесса `owner`.
    pub fn new_tmp(owner: Arc<TmpOwner>) -> Result<Arc<Self>, i64> {
        let file = Self::new(&[])?;
        file.pages.lock().owner = Some(Owner::Tmp(owner));
        Ok(file)
    }

    /// Засчитывает файл области `owner`, если он ещё ничей: созданный
    /// программой (пустой) или прочитанный с тома. Объём файла предела не
    /// спрашивает — данные уже есть; в предел упрётся следующая запись.
    pub fn adopt(&self, owner: &Arc<DataOwner>) {
        let mut pages = self.pages.lock();
        if pages.owner.is_some() {
            return;
        }
        let guests: u64 = pages.guests.iter().map(|g| g.1).sum();
        owner.used.fetch_add((pages.held - guests) * PAGE, Ordering::Relaxed);
        pages.owner = Some(Owner::Data(owner.clone()));
    }

    /// Область `/data`, которой засчитан файл.
    pub fn data_owner(&self) -> Option<Arc<DataOwner>> {
        match &self.pages.lock().owner {
            Some(Owner::Data(o)) => Some(o.clone()),
            _ => None,
        }
    }

    /// Файл создан под `/tmp`.
    pub fn temporary(&self) -> bool {
        matches!(&self.pages.lock().owner, Some(Owner::Tmp(_)))
    }

    /// Файл создан под `/tmp` процессом `name`.
    fn tmp_of(&self, name: &str) -> bool {
        matches!(&self.pages.lock().owner, Some(Owner::Tmp(o)) if o.name == name)
    }

    /// Страницы `idx`, изменённые через отображение MAP_SHARED.
    pub fn mark_pages(&self, idx: &[u64]) {
        if !idx.is_empty() {
            self.touch();
        }
        let mut pages = self.pages.lock();
        for &i in idx {
            pages.mark(i);
        }
        self.list();
    }

    /// Вернуть изменения снимка (фиксация не удалась).
    fn restore_dirty(&self, dirty: Dirty, mapped: bool) {
        let mut pages = self.pages.lock();
        let merged = pages.dirty.merge(dirty);
        pages.mapped |= mapped | merged.is_err();
        // Страницы, записанные снова, посчитаны и в снимке, и после него, а
        // [`restore_fresh`] вернёт всё взятое снимком.
        let (Ok(both) | Err(both)) = merged;
        if both > 0
            && let Some(Owner::Data(o)) = &pages.owner
        {
            let less = |n: u64| Some(n.saturating_sub(both));
            let _ = o.fresh.try_update(Ordering::Relaxed, Ordering::Relaxed, less);
        }
        self.list();
    }

    /// Учёт отображений MAP_SHARED (см. `SharedMap` в `user/vm.rs`).
    pub fn map_added(&self, writable: bool) {
        self.maps.fetch_add(1, Ordering::AcqRel);
        if writable {
            self.writers.fetch_add(1, Ordering::AcqRel);
            self.writers_ever.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Сколько отображений на запись было у файла; `None` — есть и сейчас.
    fn written_by_maps(&self) -> Option<u64> {
        let ever = self.writers_ever.load(Ordering::Acquire);
        (self.writers.load(Ordering::Acquire) == 0).then_some(ever)
    }

    /// Страницы снятого отображения в таблицах уже не должны быть: с
    /// последним отображением уходят кадры за концом файла, которые оставило
    /// усечение ([`MemFile::truncate`]).
    pub fn map_removed(&self, writable: bool) {
        let mut pages = self.pages.lock();
        if writable {
            self.writers.fetch_sub(1, Ordering::AcqRel);
        }
        if self.maps.fetch_sub(1, Ordering::AcqRel) == 1 {
            pages.drop_tail();
        }
    }
}

impl Drop for MemFile {
    fn drop(&mut self) {
        let mut pages = self.pages.lock();
        // Снимок держит ссылку на файл: здесь его уже нет.
        (pages.len, pages.frozen) = (0, None);
        pages.drop_tail();
    }
}

static MEM_USED: AtomicU64 = AtomicU64::new(0);

/// Предел объёма файлов в памяти: четверть памяти машины.
pub fn mem_limit() -> u64 {
    crate::memory::usage().0 / 4
}

/// Сколько файлы в памяти ещё могут занять.
pub fn mem_left() -> u64 {
    mem_limit().saturating_sub(MEM_USED.load(Ordering::Relaxed))
}

/// Память файлов вне `/tmp` — почти вся под `/data`.
pub fn kept_bytes() -> u64 {
    let all = MEM_USED.load(Ordering::Relaxed);
    all.saturating_sub(TMP_USED.load(Ordering::Relaxed))
}

fn release(bytes: u64, owner: Option<&Owner>) {
    let used = MEM_USED.fetch_sub(bytes, Ordering::Relaxed) - bytes;
    crate::metrics::TMPFS_BYTES.set(used);
    match owner {
        Some(Owner::Tmp(o)) => {
            TMP_USED.fetch_sub(bytes, Ordering::Relaxed);
            o.used.fetch_sub(bytes, Ordering::Relaxed);
        }
        Some(Owner::Data(o)) => {
            o.used.fetch_sub(bytes, Ordering::Relaxed);
        }
        None => {}
    }
}

/// Счёт области программы в `/data` (`Process::area`): объём — здесь, имена —
/// в дереве (`Tree::set_area`). Один на все процессы и поколения области.
/// Без него одна программа забирала бы место под файлы у всех, а массовой
/// записью держала бы общую фиксацию тома.
pub struct DataOwner {
    pub area: String,
    used: AtomicU64,
    /// `u64::MAX` — предела нет.
    limit: AtomicU64,
    /// Страниц, изменённых после снимка последней фиксации.
    fresh: AtomicU64,
    /// Когда программа области в последний раз просила фиксацию, мкс.
    synced_us: AtomicU64,
    /// До какого времени оплачено занятое время диска
    /// (`wsos_store::pace::paid_until`).
    paid_us: AtomicU64,
    /// Область на томе не одна: место в памяти делится с соседями.
    shared: AtomicBool,
}

/// Сосед, просивший фиксацию не раньше этого срока, ждёт её и сейчас.
const SYNC_ACTIVE_US: u64 = 5_000_000;

impl DataOwner {
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// До скольких байт всех файлов в памяти эта область ещё растёт: та, что
    /// заняла больше четверти, оставляет соседям восьмую часть. `data_mib`
    /// бывает больше всей этой памяти, и без запаса сосед после перезагрузки
    /// не создал бы и служебного файла своей базы.
    fn machine_limit(&self) -> u64 {
        let all = mem_limit();
        if self.shared.load(Ordering::Relaxed) && self.used() > all / 4 {
            all - all / 8
        } else {
            all
        }
    }

    /// Предел в байтах; 0 — нет.
    pub fn limit(&self) -> u64 {
        match self.limit.load(Ordering::Relaxed) {
            u64::MAX => 0,
            l => l,
        }
    }

    /// Имён и их предел (0 — нет).
    pub fn names(&self) -> (u64, u64) {
        let dir = area_dir(&self.area);
        let (used, limit) = with(0, |t| t.area_names(&dir)).ok().flatten().unwrap_or((0, 0));
        (used as u64, if limit == usize::MAX { 0 } else { limit as u64 })
    }

    #[cfg(feature = "save-race-test")]
    pub fn is(&self, area: &str) -> bool {
        self.area == area
    }

    /// Несохранённое: байт в следующей фиксации.
    pub fn fresh(&self) -> u64 {
        self.fresh.load(Ordering::Relaxed) * PAGE
    }

    /// Просьба о фиксации от программы области.
    pub fn note_sync(&self) {
        self.synced_us
            .store(crate::time::uptime_us().max(1), Ordering::Relaxed);
    }

    /// Есть ли у тома другие области, и просили ли они недавно фиксацию.
    pub fn neighbours(&self) -> (bool, bool) {
        let now = crate::time::uptime_us();
        let owners = DATA_OWNERS.lock();
        let mut others = owners.iter().filter(|o| o.area != self.area).peekable();
        let any = others.peek().is_some();
        let waiting = others.any(|o| {
            let at = o.synced_us.load(Ordering::Relaxed);
            at != 0 && now.saturating_sub(at) < SYNC_ACTIVE_US
        });
        (any, waiting)
    }

    /// У скольких областей сейчас массовая запись.
    pub fn writers() -> u64 {
        let owners = DATA_OWNERS.lock();
        owners.iter().filter(|o| o.fresh() > wsos_store::pace::SMALL).count() as u64
    }

    /// Сколько ещё ждать оплаты диска, мкс.
    pub fn unpaid_us(&self) -> u64 {
        self.paid_us
            .load(Ordering::Relaxed)
            .saturating_sub(crate::time::uptime_us())
    }

    /// Данные области заняли диск на `cost_us`.
    pub fn pay(&self, cost_us: u64) {
        let until = self.paid_us.load(Ordering::Relaxed);
        self.paid_us.store(
            wsos_store::pace::paid_until(until, crate::time::uptime_us(), cost_us),
            Ordering::Relaxed,
        );
    }
}

static DATA_OWNERS: IrqMutex<Vec<Arc<DataOwner>>> = IrqMutex::new("data owners", Vec::new());

/// Куча, которую область с большим `data_files` оставляет соседям: их
/// блокировкам, сокетам и новым файлам иначе не осталось бы ничего.
fn names_spare() -> u64 {
    crate::memory::heap_size() / 8
}

/// Столько новых имён есть у области на любой машине: запас кучи соседям
/// ([`names_spare`]) её не касается.
const AREA_NAMES: usize = 2048;

/// Новых имён области без своего `data_files`, когда областей несколько:
/// четверть общего предела ([`max_created_nodes`]) — соседям имена остаются.
fn area_names() -> usize {
    (max_created_nodes() / 4).clamp(AREA_NAMES, 20_000)
}

/// Каталог области на томе.
pub fn area_dir(area: &str) -> String {
    alloc::format!("{}/{AREAS}/{area}", crate::volume::MOUNT)
}

/// Счёт области `area`; новый — без предела.
pub fn data_owner(area: &str) -> Arc<DataOwner> {
    let mut owners = DATA_OWNERS.lock();
    if let Some(o) = owners.iter().find(|o| o.area == area) {
        return o.clone();
    }
    let o = Arc::new(DataOwner {
        area: String::from(area),
        used: AtomicU64::new(0),
        limit: AtomicU64::new(u64::MAX),
        fresh: AtomicU64::new(0),
        synced_us: AtomicU64::new(0),
        paid_us: AtomicU64::new(0),
        shared: AtomicBool::new(false),
    });
    owners.push(o.clone());
    o
}

/// Пределы области `area` из бюджета (0 — по умолчанию). Одной области
/// умолчание предела не даёт — соседей нет. Нескольким — три четверти
/// памяти под файлы (с `/tmp` программы это меньше всего объёма) и не
/// больше 3/8 тома: перезапись всех своих файлов разом требует столько же
/// свободных блоков, и фиксация соседа должна поместиться рядом.
pub fn limit_area(area: &str, mib: u32, files: u32, alone: bool) -> Arc<DataOwner> {
    let owner = data_owner(area);
    let limit = match (mib, alone) {
        (0, true) => u64::MAX,
        (0, false) => {
            let memory = mem_limit() / 4 * 3;
            match crate::metrics::VOL_BLOCKS.get() {
                0 => memory,
                blocks => memory.min(blocks * PAGE / 8 * 3),
            }
        }
        (mib, _) => u64::from(mib) << 20,
    };
    owner.limit.store(limit, Ordering::Relaxed);
    owner.shared.store(!alone, Ordering::Relaxed);
    let dir = area_dir(area);
    let _ = with(0, |t| {
        t.set_area(&dir, area_names(), |base| match (files, alone) {
            (0, true) => usize::MAX,
            (0, false) => base + area_names(),
            (files, _) => files as usize,
        });
    });
    owner
}

/// Засчитывает файлы областям: после загрузки тома или архива.
pub fn adopt_areas(generation: u32) {
    let areas = alloc::format!("{}/{AREAS}", crate::volume::MOUNT);
    let top = alloc::format!("{areas}/");
    let _ = with(generation, |t| {
        let mut last: Option<Arc<DataOwner>> = None;
        for (path, node) in t.inside(&areas) {
            let (Some(rest), Kind::Mem(m)) = (path.strip_prefix(&top), &node.kind) else {
                continue;
            };
            let Some((area, _)) = rest.split_once('/') else {
                continue;
            };
            // Узлы идут по порядку путей: область меняется редко.
            let owner = match last.take() {
                Some(o) if o.area == area => o,
                _ => data_owner(area),
            };
            m.adopt(&owner);
            last = Some(owner);
        }
    });
}

/// Берётся снимок фиксации: несохранённое областей — с нуля. Чьих страниц
/// сколько в этой фиксации — в `taken`; повтор прибавляет новые к прежним.
pub fn take_fresh(taken: &mut Vec<(Arc<DataOwner>, u64)>) {
    for o in DATA_OWNERS.lock().iter() {
        let n = o.fresh.swap(0, Ordering::Relaxed);
        match taken.iter_mut().find(|t| Arc::ptr_eq(&t.0, o)) {
            Some(t) => t.1 += n,
            None if n != 0 => taken.push((o.clone(), n)),
            None => {}
        }
    }
}

/// Вернуть взятое [`take_fresh`]: фиксация не удалась.
pub fn restore_fresh(taken: &[(Arc<DataOwner>, u64)]) {
    for (o, n) in taken {
        o.fresh.fetch_add(*n, Ordering::Relaxed);
    }
}

/// Счёт `/tmp` процесса (по имени процесса: экземпляр — `app.0`): свой
/// предел, чтобы одна программа не забрала `/tmp` у остальных (FAILURES
/// П10). Переживает перезапуски; предел — из бюджета последнего запуска.
pub struct TmpOwner {
    pub name: String,
    used: AtomicU64,
    limit: AtomicU64,
}

impl TmpOwner {
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }
}

static TMP_OWNERS: IrqMutex<Vec<Arc<TmpOwner>>> = IrqMutex::new("tmp owners", Vec::new());

/// Файл из запроса, который пропустила входная точка, программа кладёт в
/// `/tmp`: меньше предела тела умолчание не бывает, если машина столько даёт.
const TMP_DEFAULT_MIN: u64 = crate::config::GATEWAY_MAX_BODY + (1 << 20);

/// Счёт `/tmp` процесса `name` с пределом `mib` МиБ (0 — половина обычного
/// предела `/tmp`, но не меньше [`TMP_DEFAULT_MIN`]).
pub fn tmp_owner(name: &str, mib: u32) -> Arc<TmpOwner> {
    let limit = if mib == 0 {
        (mem_limit() / 8).max(TMP_DEFAULT_MIN).min(tmp_limit())
    } else {
        u64::from(mib) << 20
    };
    let mut owners = TMP_OWNERS.lock();
    if let Some(o) = owners.iter().find(|o| o.name == name) {
        o.limit.store(limit, Ordering::Relaxed);
        return o.clone();
    }
    let o = Arc::new(TmpOwner {
        name: String::from(name),
        used: AtomicU64::new(0),
        limit: AtomicU64::new(limit),
    });
    owners.push(o.clone());
    o
}

/// Порция уборки за один захват дерева: сколько узлов посмотреть и сколько
/// удалить. Под замком дерева запрещены прерывания, и 4096 файлов за раз
/// останавливали машину (в QEMU без KVM — на 3–5 с).
const PRUNE_SEEN: usize = 256;
const PRUNE_GONE: usize = 32;

/// Удаляет содержимое каталога `dir` поколения `generation`, выбранное `pick`,
/// порциями, пока `go`: перед каждой порцией — вопрос, после — уступка
/// исполнителю. Возврат — сколько узлов удалено.
async fn prune(
    generation: u32,
    dir: &str,
    pick: impl Fn(&Node) -> bool,
    go: impl Fn() -> bool,
) -> usize {
    let mut at = None;
    let mut gone = 0;
    while go() {
        let part = with(generation, |t| {
            t.prune(dir, &mut at, PRUNE_SEEN, PRUNE_GONE, &pick)
        });
        let Ok((nodes, more)) = part else { break };
        gone += nodes.len();
        // Кадры файлов освобождаются здесь, уже без замка дерева.
        drop(nodes);
        if !more {
            break;
        }
        crate::user::yield_now().await;
    }
    gone
}

/// Перезапуск процесса `name`: его файлы в `/tmp` поколения `generation`
/// удаляются (как `PrivateTmp` у systemd) — упавшая программа не получает
/// снова `ENOSPC` от своих же остатков. Открытые дескрипторы других
/// процессов держат файл до закрытия, как после `unlink`. Возврат — сколько
/// файлов удалено. Процесса `name` в это время нет.
pub async fn clean_tmp(generation: u32, name: &str) -> usize {
    let own = |n: &Node| matches!(&n.kind, Kind::Mem(m) if m.tmp_of(name));
    let gone = prune(generation, "/tmp", own, || true).await;
    clear_own(generation, name).await;
    gone
}

/// Весь `/tmp` программы `program` поколения `generation`: ни одного её
/// процесса не осталось (`idle`). Каталоги и ссылки хозяина не помнят, и без
/// этого переживали бы перезапуск (аудит 21 декабря 2026, Ф-1, Ф-2).
/// Запустился другой её экземпляр — уборка прекращается: `/tmp` у них общий.
pub async fn clear_tmp(generation: u32, program: &str, idle: impl Fn() -> bool) {
    let top = alloc::format!("/tmp/{AREAS}/{program}");
    prune(generation, &top, |_| true, idle).await;
}

/// Свои копии каталогов выпуска и конфиги процесса `instance`, которого
/// сейчас нет.
pub async fn clear_own(generation: u32, instance: &str) {
    for top in [COPIES, CONFIGS] {
        let own = alloc::format!("{top}/{instance}");
        prune(generation, &own, |_| true, || true).await;
    }
}

/// Байт в файлах, созданных под `/tmp`.
static TMP_USED: AtomicU64 = AtomicU64::new(0);

/// Сумма `tmp_mib` манифеста, байт ([`claim_tmp`]).
static TMP_CLAIMS: AtomicU64 = AtomicU64::new(0);

/// Сколько `/tmp` просят ключи манифеста, байт.
pub fn claim_tmp(bytes: u64) {
    TMP_CLAIMS.store(bytes, Ordering::Relaxed);
}

/// Предел `/tmp`: четверть общего предела (1/16 памяти) — `/tmp` не отнимает
/// место у `/data` (FAILURES П10). Просит больше сам манифест — больше, но
/// половина остаётся `/data`.
pub fn tmp_limit() -> u64 {
    let claims = TMP_CLAIMS.load(Ordering::Relaxed);
    claims.clamp(mem_limit() / 4, mem_limit() / 2)
}

/// До скольких байт всех файлов в `/tmp` растёт процесс, которому нужно ещё
/// `bytes`: место, обещанное остальным, — не ему ([`wsos_store::room`]).
fn tmp_limit_for(owner: &TmpOwner, bytes: u64) -> u64 {
    let used = TMP_USED.load(Ordering::Relaxed);
    let all = tmp_limit();
    // Места много — соседей не обходить и замок не брать.
    if used + bytes <= all / 4 * 3 {
        return all;
    }
    let owners = TMP_OWNERS.lock();
    let others = || {
        let others = owners.iter().filter(|o| o.name != owner.name);
        others.map(|o| (o.used(), o.limit()))
    };
    wsos_store::room::limit(all, used, bytes, others)
}

/// Занимает `bytes` в счёте `used` с пределом `limit`; возвращает занятое.
fn charge(used: &AtomicU64, bytes: u64, limit: u64) -> Result<u64, i64> {
    let add = |u: u64| u.checked_add(bytes).filter(|&n| n <= limit);
    used.try_update(Ordering::Relaxed, Ordering::Relaxed, add)
        .map(|old| old + bytes)
        .map_err(|_| -ENOSPC)
}

/// «Занято из предела»: полный счёт округляется так же, как предел.
pub fn mib_of(used: u64, limit: u64) -> String {
    let mib = |bytes: u64| (bytes + (1 << 19)) >> 20;
    alloc::format!("{} of {} MiB", mib(used), mib(limit))
}

/// Общие пределы машины, из-за которых отказывают всем: что кончилось и
/// сколько занято. `area` и `tmp` — чья программа спрашивает.
pub fn machine_full(area: Option<&DataOwner>, tmp: Option<&TmpOwner>) -> Option<(&'static str, String)> {
    let (used, limit) = (MEM_USED.load(Ordering::Relaxed), mem_limit());
    if used + PAGE > area.map_or(limit, DataOwner::machine_limit) {
        let rest = if used + PAGE > limit { "" } else { ", the rest is left to other programs" };
        return Some(("the memory for files of this machine", mib_of(used, limit) + rest));
    }
    let (used, limit) = (TMP_USED.load(Ordering::Relaxed), tmp_limit());
    let own = tmp.map_or(limit, |o| tmp_limit_for(o, PAGE));
    if used + PAGE > own {
        let rest = if used + PAGE > limit { "" } else { ", the rest is left to other programs" };
        return Some(("/tmp of this machine", mib_of(used, limit) + rest));
    }
    if !crate::memory::heap_allows(PAGE) {
        let used = crate::metrics::HEAP_USED.get();
        let numbers = mib_of(used, crate::memory::heap_size());
        return Some(("the kernel heap of this machine", numbers + ", the rest is reserved"));
    }
    let (nodes, most) = with(0, |t| (t.len(), t.max_nodes())).ok()?;
    (nodes >= most)
        .then(|| ("the number of files of this machine", alloc::format!("{nodes} of {most}")))
}

/// Куча ядра, которой не хватило области с большим числом имён: другим
/// программам она должна оставить долю (`Tree::set_spare`). `lately` — и если
/// сейчас хватает, но впритык: место было отложено под фиксацию новых имён, а
/// она с отказа уже прошла.
pub fn names_heap(p: &crate::user::Process, lately: bool) -> Option<String> {
    let area = &p.policy.data.as_ref()?.area;
    let spare = with(p.policy.generation, |t| t.area_spare(&area_dir(area))).ok()?;
    let short = spare * (1 + u64::from(lately)) + PAGE;
    (spare > 0 && !crate::memory::heap_allows(short)).then(|| {
        let left = spare.div_ceil(1 << 20);
        crate::memory::heap_state() + &alloc::format!("; a program with many files leaves {left} MiB to others")
    })
}

/// Полный счёт имён в `/tmp`, конфигах и копиях `writable` процесса:
/// занято и предел.
pub fn tmp_names(p: &crate::user::Process) -> Option<(usize, usize)> {
    let area = &p.policy.data.as_ref()?.area;
    let dirs = [
        alloc::format!("/tmp/{AREAS}/{area}"),
        alloc::format!("{COPIES}/{}", p.name),
        alloc::format!("{CONFIGS}/{}", p.name),
    ];
    with(p.policy.generation, |t| {
        let mut counts = dirs.iter().filter_map(|d| t.area_names(d));
        counts.find(|(used, limit)| used >= limit)
    })
    .ok()?
}

fn reserve(bytes: u64, owner: Option<&Owner>) -> Result<(), i64> {
    match owner {
        Some(Owner::Tmp(o)) => {
            charge(&o.used, bytes, o.limit())?;
            if let Err(e) = charge(&TMP_USED, bytes, tmp_limit_for(o, bytes)) {
                o.used.fetch_sub(bytes, Ordering::Relaxed);
                return Err(e);
            }
        }
        Some(Owner::Data(o)) => {
            charge(&o.used, bytes, o.limit.load(Ordering::Relaxed))?;
        }
        None => {}
    }
    let all = match owner {
        Some(Owner::Data(o)) => o.machine_limit(),
        _ => mem_limit(),
    };
    match charge(&MEM_USED, bytes, all) {
        Ok(now) => {
            crate::metrics::TMPFS_BYTES.set(now);
            Ok(())
        }
        Err(e) => {
            match owner {
                Some(Owner::Tmp(o)) => {
                    TMP_USED.fetch_sub(bytes, Ordering::Relaxed);
                    o.used.fetch_sub(bytes, Ordering::Relaxed);
                }
                Some(Owner::Data(o)) => {
                    o.used.fetch_sub(bytes, Ordering::Relaxed);
                }
                None => {}
            }
            Err(e)
        }
    }
}

/// Сколько узлов программы могут создать сверх архива (сверх — `ENOSPC`).
/// Имена лежат в куче ядра и ещё раз — в указателе хранилища и в журнале,
/// пока идёт фиксация: узел на 4 КиБ начальной кучи. Кончится она раньше —
/// остановит запас соседям и ядру.
pub fn max_created_nodes() -> usize {
    ((crate::memory::heap_base() / 4096) as usize).clamp(8192, 100_000)
}

static TREE: SharedMutex<Option<Tree>> = SharedMutex::new("rootfs", None);

/// Доступ к дереву глазами поколения `generation` (этап 15: у поколения
/// выпуска свои файлы программ, том `/data` общий; поколение процесса — в
/// его политике, `apps::Policy`). Замыкание не ждёт (дерево под локом).
pub fn with<R>(generation: u32, f: impl FnOnce(&mut Tree) -> R) -> Result<R, i64> {
    TREE.lock()
        .as_mut()
        .map(|t| {
            t.view(generation);
            f(t)
        })
        .ok_or(-ENOENT)
}

/// Узел по пути (см. `Tree::lookup`).
pub fn lookup(generation: u32, cwd: &str, path: &str, follow: bool) -> Result<(String, Node), i64> {
    with(generation, |t| t.lookup(cwd, path, follow))?
}

/// Доступ к дереву глазами процесса: поколение и подмены путей
/// (`apps::Policy::binds`, `Tree::view_bound`).
pub fn with_view<R>(
    generation: u32,
    binds: Option<&wsos_tmpfs::Binds>,
    f: impl FnOnce(&mut Tree) -> R,
) -> Result<R, i64> {
    TREE.lock()
        .as_mut()
        .map(|t| {
            t.view_bound(generation, binds.cloned());
            let r = f(t);
            // Ссылки на подмены не живут дольше вызова.
            t.view(generation);
            r
        })
        .ok_or(-ENOENT)
}

/// Дерево глазами процесса — на ядре программы (`user::fast`), вместе с
/// другими ядрами. `None` — его меняет CPU 0, и ждать дольше, чем стоит переход
/// туда, незачем.
pub fn peek<R>(
    generation: u32,
    binds: Option<&wsos_tmpfs::Binds>,
    f: impl FnOnce(&Look) -> R,
) -> Option<R> {
    const WAIT_US: u64 = 20;
    let tree = TREE.read_within(WAIT_US)?;
    let t = tree.as_ref()?;
    Some(f(&t.seen_by(generation, binds.map(|b| &**b))))
}

/// Каталог областей программ в `/data` и `/tmp`: программа `ИМЯ` видит
/// `/data/.apps/ОБЛАСТЬ` как `/data` и `/tmp/.apps/ИМЯ` как `/tmp`
/// (чужие файлы не видны, свои — не видны чужим).
pub const AREAS: &str = ".apps";

/// Свои копии каталогов выпуска (`writable` манифеста) в `/tmp`: процесс
/// `app.0` видит `/tmp/.rw/app.0/0` как первый каталог своего списка.
const COPIES: &str = "/tmp/.rw";
/// Домашний каталог процесса (`HOME`): сюда библиотеки пишут кэши и настройки.
/// Он лежит рядом с копиями `writable` — свой у каждого экземпляра и пустой при
/// каждом запуске. В `/tmp` или `/data` его увидели бы другие экземпляры или
/// следующий запуск, а в настройках там бывает код (`.bunfig.toml`, пакеты
/// пользователя Python): взломанная программа закреплялась бы.
pub const HOME: &str = "/run/home";
/// Конфиги с консоли (`configs.rs`) процесса и всё своё у проверки конфига:
/// `/tmp/.cfg/app.0/0` — первый файл.
const CONFIGS: &str = "/tmp/.cfg";

/// Что должно лежать по пути манифеста.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Файл или каталог.
    Any,
    Directory,
    File,
}

impl Place {
    pub fn name(self) -> &'static str {
        match self {
            Place::Any => "path",
            Place::Directory => "directory",
            Place::File => "file",
        }
    }
}

/// `path` есть в выпуске, вид у него `place`, и путь к нему не идёт через
/// ссылки: правила `code` и `writable` сравнивают пути после их раскрытия.
pub fn is_release_path(generation: u32, path: &str, place: Place) -> bool {
    lookup(generation, "/", path, true).is_ok_and(|(canon, n)| {
        canon == path
            && match place {
                Place::Any => true,
                Place::Directory => matches!(n.kind, Kind::Dir),
                Place::File => matches!(n.kind, Kind::File(_)),
            }
    })
}

/// Создаёт области процесса `instance` программы `p` (`/data` — если есть сам
/// `/data`) в поколении `generation` и возвращает дерево его глазами.
/// Каталоги `writable` копируются из выпуска заново: правки прошлого запуска
/// не переживают перезапуск, как и `/tmp`. `configs` — файлы выпуска с
/// правкой: путь и текст. `trial` — проверка конфига: `/data` и `/tmp` у неё
/// свои и пустые, уходят с [`end_trial`].
///
/// Копия — порциями по [`COPY`] узлов: каталог магазина из 30 тысяч файлов за
/// один захват дерева останавливал ядро на четверть секунды.
pub async fn areas(
    generation: u32,
    p: &wsos_manifest::Process,
    instance: &str,
    configs: &[(String, Arc<str>)],
    trial: bool,
) -> Result<wsos_tmpfs::Binds, i64> {
    let own = alloc::format!("{CONFIGS}/{instance}");
    let (data, tmp) = if trial {
        (alloc::format!("{own}/data"), alloc::format!("{own}/tmp"))
    } else {
        (area_dir(&p.area), alloc::format!("/tmp/{AREAS}/{}", p.name))
    };
    let mut texts = Vec::new();
    for (_, text) in configs {
        texts.push(MemFile::new(text.as_bytes())?);
    }
    let copies = alloc::format!("{COPIES}/{instance}");
    let home = alloc::format!("{copies}/home");
    let mut mounts = Vec::new();
    clear_own(generation, instance).await;
    with(generation, |t| -> Result<(), i64> {
        let dir = |t: &mut Tree, path: &str, mode: u32| match t.lookup("/", path, false) {
            Ok((_, n)) if matches!(n.kind, Kind::Dir) => Ok(()),
            Ok(_) => Err(-ENOTDIR),
            Err(_) => t.insert(String::from(path), Kind::Dir, S_IFDIR | mode).map(|_| ()),
        };
        if t.lookup("/", crate::volume::MOUNT, false).is_ok() {
            let top = alloc::format!("{}/{AREAS}", crate::volume::MOUNT);
            dir(t, &top, 0o700)?;
            if !trial {
                dir(t, &data, 0o755)?;
            }
        }
        t.remove_dir(&own);
        if trial || !configs.is_empty() {
            dir(t, CONFIGS, 0o700)?;
            dir(t, &own, 0o700)?;
            t.set_area(&own, 0, |_| wsos_tmpfs::TMP_NODES_MAX);
        }
        if trial {
            dir(t, &data, 0o755)?;
        }
        for (i, ((path, _), text)) in configs.iter().zip(texts).enumerate() {
            let to = alloc::format!("{own}/{i}");
            t.insert(to.clone(), Kind::Mem(text), S_IFREG | 0o644)?;
            mounts.push((path.clone(), to));
        }
        dir(t, &alloc::format!("/tmp/{AREAS}"), 0o700)?;
        dir(t, &tmp, 0o1777)?;
        // Свой счёт имён: иначе одна программа занимала бы `/tmp` пустыми
        // каталогами у всех (аудит 21 декабря 2026, Ф-2).
        t.set_area(&tmp, 0, |_| wsos_tmpfs::TMP_NODES_MAX);
        t.remove_dir(&copies);
        dir(t, COPIES, 0o700)?;
        dir(t, &copies, 0o700)?;
        // Сверх скопированного — столько же, сколько в `/tmp`.
        t.set_area(&copies, 0, |_| wsos_tmpfs::TMP_NODES_MAX);
        // Родитель нужен тем, кто проверяет путь по частям (`realpath`).
        dir(t, wsos_tmpfs::parent_of(HOME), 0o755)?;
        dir(t, &home, 0o700)
    })??;
    for (i, from) in p.writable.iter().enumerate() {
        let to = alloc::format!("{copies}/{i}");
        let mut at = None;
        loop {
            match with(generation, |t| t.copy_part(from, &to, &mut at, COPY)).flatten() {
                Ok(true) => crate::user::yield_now().await,
                Ok(false) => break,
                Err(e) => {
                    clear_own(generation, instance).await;
                    return Err(e);
                }
            }
        }
        mounts.push((from.clone(), to));
    }
    mounts.push((String::from(crate::volume::MOUNT), data));
    mounts.push((String::from("/tmp"), tmp));
    mounts.push((String::from(HOME), home));
    Ok(Arc::new(wsos_tmpfs::View {
        mounts,
        fixed: configs.iter().map(|(path, _)| path.clone()).collect(),
        own: p.code.clone(),
        foreign: p.foreign_code.clone(),
    }))
}

/// Узлов каталога `writable` за один захват дерева.
const COPY: usize = 128;

/// Файлы проверки конфига больше не нужны.
pub async fn end_trial(generation: u32, instance: &str) {
    clear_own(generation, instance).await;
    let _ = with(generation, |t| t.remove_dir(&alloc::format!("{CONFIGS}/{instance}")));
}

/// Новое поколение файлов программ из архивов (база, слой приложения).
///
/// Порциями: разбор — без замка дерева, перенос — по [`GRAFT`] узлов за один
/// захват. 85 тысяч файлов сразу останавливали машину на полсекунды.
pub async fn add_generation(
    generation: u32,
    layers: &crate::bundle::Layers,
) -> Result<wsos_tmpfs::CpioStats, i64> {
    let mut g = wsos_tmpfs::Growth::dated(&layers.archives, layers.base_times);
    while g.read(GRAFT) {
        crate::user::yield_now().await;
    }
    while with(generation, |t| t.graft(generation, &mut g, GRAFT))?? {
        crate::user::yield_now().await;
    }
    Ok(g.stats)
}

/// Записей архива и узлов дерева за одну порцию: доли миллисекунды.
const GRAFT: usize = 128;

/// Удаляет файлы программ поколения (его процессы завершились): порциями, а
/// корень и счёт поколения — в конце.
pub async fn remove_generation(generation: u32) -> usize {
    let gone = prune(generation, "/", |_| true, || true).await;
    gone + with(0, |t| t.remove_generation(generation)).unwrap_or(0)
}

/// Разбирает архивы cpio newc: база, затем слой приложения поверх неё.
pub fn init(layers: &crate::bundle::Layers) {
    let g = wsos_tmpfs::Growth::dated(&layers.archives, layers.base_times);
    let (mut tree, stats) = Tree::from_growth(g, max_created_nodes(), crate::memory::heap_allows);
    tree.set_spare(AREA_NAMES, names_spare);
    if let Some(pos) = stats.bad_header {
        log!("fs", "bad cpio header at {pos}");
    }
    log!(
        "fs",
        "rootfs: {} entries, {} files, {} KiB",
        tree.len(),
        stats.files,
        stats.bytes / 1024
    );
    let mut tree = tree;
    tree.set_clock(now_ns);
    // Том — общий у поколений выпуска.
    tree.set_shared(crate::volume::MOUNT);
    *TREE.lock() = Some(tree);
}
