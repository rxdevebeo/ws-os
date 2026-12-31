//! Дерево файлов WS-OS: архив rootfs (cpio newc) и файлы, созданные
//! программами (tmpfs).
//!
//! Ключ узла — номер его каталога и имя: перенос каталога меняет одну запись,
//! сколько бы имён в нём ни было, а список каталога — это соседние записи.
//! Содержимое файла в памяти — тип `F` ядра (страницы в кадрах физической
//! памяти, `kernel/src/fs.rs`); крейт знает о нём только длину ([`FileData`]).
//! Рост дерева спрашивает разрешение у ядра ([`Tree::new`], `heap`): отказ —
//! `ENOSPC`, а не паника кучи.
//!
//! Поколения (этап 15, сине-зелёная подмена): у каждого поколения выпуска
//! своё дерево — база и слой приложения, свой `/tmp`, — а общие поддеревья
//! (том `/data`, [`Tree::set_shared`]) одни на всех. Всё в одной карте: корни
//! поколений и общие поддеревья — записи особого каталога [`TOPS`]. Снаружи
//! ([`Tree::iter`], счёт областей) путь узла поколения `g > 0` — с префиксом
//! `"\x01" + g`, общего узла — без него у любого поколения. Методы смотрят
//! глазами поколения, заданного [`Tree::view`]: процессы старого и нового
//! поколений видят каждый свои файлы программ, а данные — одни и те же.
//!
//! Подмены путей ([`Binds`], как bind mount): программа видит `/data` и
//! `/tmp` как свои подкаталоги (`/data/.apps/ИМЯ`). Подмена применяется в
//! ключе узла, поэтому вся работа с путями — поиск, раскрытие ссылок, `..`,
//! перенос — идёт в путях программы, и выйти из своего подкаталога ей не
//! через что: путь после [`normalize`] без `..`, а цель ссылки тоже путь
//! программы. Там же — чужой код ([`View::foreign`]): его узлов для программы
//! нет, ни по пути, ни по ссылке, ни в списке каталога.

#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "check"))]
pub mod check;

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, btree_map};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use core::ops::Bound;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFSOCK: u32 = 0o140000;
pub const ENOENT: i64 = 2;
pub const EBUSY: i64 = 16;
pub const EEXIST: i64 = 17;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const EFBIG: i64 = 27;
pub const ENOSPC: i64 = 28;
pub const ENOMEM: i64 = 12;
pub const ENAMETOOLONG: i64 = 36;
pub const ENOTEMPTY: i64 = 39;
pub const ELOOP: i64 = 40;

/// Узлов под `/tmp` — не больше (из всех, что могут создать программы).
pub const TMP_NODES_MAX: usize = 4096;
/// Длина пути, после которой — `ENAMETOOLONG` (PATH_MAX).
pub const PATH_MAX: usize = 4096;
/// Длина имени (NAME_MAX).
pub const NAME_MAX: usize = 255;
/// Раскрытий символьных ссылок за один поиск (как в Linux).
pub const MAX_LINKS: u32 = 40;
/// Ссылок подряд, которые ведут к ещё не созданному файлу, не больше: каждая —
/// отдельный поиск.
const MAX_DANGLING: u32 = 8;
/// Байт пути за один поиск вместе с пройденным заново после ссылок, не больше:
/// поиск идёт под замком дерева, а ссылки и их длину выбирает программа.
const MAX_WALK: usize = 4 * PATH_MAX;

/// Содержимое файла в памяти: крейту нужна только длина.
#[allow(clippy::len_without_is_empty)]
pub trait FileData {
    fn len(&self) -> u64;

    /// Общее у имён файла; `None` — не ведётся, у каждого узла своё.
    fn names(&self) -> Option<&Names> {
        None
    }
}

/// Общее у всех имён файла в памяти: номер, права и сколько имён. Меняет
/// дерево, а читают и открытые дескрипторы.
#[derive(Debug)]
pub struct Names {
    ino: AtomicU64,
    mode: AtomicU32,
    links: AtomicU32,
}

impl Names {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Names {
            ino: AtomicU64::new(0),
            mode: AtomicU32::new(0),
            links: AtomicU32::new(0),
        }
    }

    /// Права и тип; `None` — имени у файла не было никогда.
    pub fn mode(&self) -> Option<u32> {
        (self.ino.load(Relaxed) != 0).then(|| self.mode.load(Relaxed))
    }

    pub fn set_mode(&self, mode: u32) {
        self.mode.store(mode, Relaxed);
    }

    /// Имён в дереве (`st_nlink`).
    pub fn links(&self) -> u32 {
        self.links.load(Relaxed)
    }

    /// У файла стало именем больше; `mode` и `ino` — для первого. Ответ —
    /// номер файла.
    pub fn add(&self, mode: u32, ino: u64) -> u64 {
        if self.links.fetch_add(1, Relaxed) == 0 {
            self.mode.store(mode, Relaxed);
            let _ = self.ino.compare_exchange(0, ino, Relaxed, Relaxed);
        }
        self.ino.load(Relaxed)
    }

    /// Имени не стало.
    pub fn remove(&self) {
        self.links.fetch_sub(1, Relaxed);
    }
}

/// Сколько раз каталог перенесли или удалили (во всех деревьях, с единицы).
static DIR_MOVES: AtomicU64 = AtomicU64::new(1);

/// Не изменилось — все каталоги лежат там же, где лежали: путь, который был
/// верен при прежнем значении, верен и теперь. Читать, пока дерево заперто.
pub fn dir_moves() -> u64 {
    DIR_MOVES.load(Relaxed)
}

/// Метки времени узла, наносекунды Unix (у файлов архива — его, 0 — нет). У файла в
/// памяти они свои ([`Kind::Mem`]): их делят жёсткие ссылки и дескрипторы.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Times {
    pub mtime: i64,
    pub ctime: i64,
}

impl Times {
    pub fn at(now: i64) -> Self {
        Times {
            mtime: now,
            ctime: now,
        }
    }
}

pub enum Kind<'d, F> {
    /// Файл архива: срез ramdisk.
    File(&'d [u8]),
    /// Файл в памяти (создан или изменён программой). Общий у жёстких ссылок
    /// и открытых дескрипторов.
    Mem(Arc<F>),
    Dir,
    Symlink(String),
}

impl<F> Clone for Kind<'_, F> {
    fn clone(&self) -> Self {
        match self {
            Kind::File(d) => Kind::File(d),
            Kind::Mem(m) => Kind::Mem(m.clone()),
            Kind::Dir => Kind::Dir,
            Kind::Symlink(t) => Kind::Symlink(t.clone()),
        }
    }
}

pub struct Node<'d, F> {
    pub kind: Kind<'d, F>,
    /// Права и тип; у файла в памяти — в [`Names`], здесь — при создании.
    mode: u32,
    pub ino: u64,
    pub times: Times,
}

impl<F> Clone for Node<'_, F> {
    fn clone(&self) -> Self {
        Node {
            kind: self.kind.clone(),
            mode: self.mode,
            ino: self.ino,
            times: self.times,
        }
    }
}

impl<F: FileData> Node<'_, F> {
    fn names(&self) -> Option<&Names> {
        match &self.kind {
            Kind::Mem(m) => m.names(),
            _ => None,
        }
    }

    /// Права и тип (`st_mode`).
    pub fn mode(&self) -> u32 {
        self.names().and_then(Names::mode).unwrap_or(self.mode)
    }

    /// Только тип (`S_IFMT`). Он не меняется, и к общим данным файла за ним
    /// ходить не нужно: списку каталога это лишнее чтение на каждое имя.
    pub fn file_type(&self) -> u32 {
        self.mode & S_IFMT
    }

    /// У файла в памяти — сразу для всех его имён.
    pub fn set_mode(&mut self, mode: u32) {
        self.mode = mode;
        if let Some(n) = self.names() {
            n.set_mode(mode);
        }
    }

    /// Имён у файла (`st_nlink`); каталоги и файлы выпуска ссылок не считают.
    pub fn links(&self) -> u32 {
        self.names().map_or(1, Names::links)
    }

    /// У содержимого стало именем больше: номер и права — общие с прежними.
    fn named(&mut self) {
        let ino = self.names().map(|n| n.add(self.mode, self.ino));
        self.ino = ino.unwrap_or(self.ino);
    }

    /// Имени не стало.
    fn unnamed(&self) {
        if let Some(n) = self.names() {
            n.remove();
        }
    }

    pub fn size(&self) -> u64 {
        match &self.kind {
            Kind::File(d) => d.len() as u64,
            Kind::Mem(m) => m.len(),
            Kind::Symlink(t) => t.len() as u64,
            Kind::Dir => 4096,
        }
    }
}

/// Итоги разбора архива.
#[derive(Debug, Default, Clone, Copy)]
pub struct CpioStats {
    pub files: usize,
    pub bytes: u64,
    /// Разбор остановлен на испорченном заголовке (смещение).
    pub bad_header: Option<usize>,
}

/// Каталог корней: корень поколения — под именем [`ns`], общее поддерево — под
/// своим путём. Номер узла 0 никому не выдаётся.
const TOPS: u64 = 0;

/// Ключ узла: номер каталога ([`Node::ino`]) и имя в нём.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    dir: u64,
    name: Box<str>,
}

/// Поиск по [`Key`] без копии имени.
trait AsKey {
    fn parts(&self) -> (u64, &str);
}

impl AsKey for Key {
    fn parts(&self) -> (u64, &str) {
        (self.dir, &self.name)
    }
}

impl AsKey for (u64, &str) {
    fn parts(&self) -> (u64, &str) {
        *self
    }
}

impl<'a> Borrow<dyn AsKey + 'a> for Key {
    fn borrow(&self) -> &(dyn AsKey + 'a) {
        self
    }
}

impl PartialEq for dyn AsKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn AsKey + '_ {}

impl PartialOrd for dyn AsKey + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Порядок — как у [`Key`].
impl Ord for dyn AsKey + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        self.parts().cmp(&other.parts())
    }
}

/// Что известно о каталоге без обхода.
#[derive(Debug, Clone)]
struct Dir {
    /// Каталог, в котором он лежит, и имя в нём: путь находится и по номеру.
    up: u64,
    name: Box<str>,
    /// Узлов внутри, на всю глубину.
    count: u32,
    /// Не меньше длины самого длинного пути внутри (от каталога, без первого
    /// `/`). После удалений бывает больше.
    deep: u32,
    /// Сумма длин путей внутри (таких же) и целей ссылок.
    bytes: u64,
}

pub struct Tree<'d, F> {
    nodes: BTreeMap<Key, Node<'d, F>>,
    /// Каталоги по номеру узла.
    dirs: BTreeMap<u64, Dir>,
    next_ino: u64,
    /// Предел числа узлов: архив плюс созданные программами.
    max_nodes: usize,
    /// Можно ли занять ещё столько байт кучи (ключ и узел нового файла).
    heap: fn(u64) -> bool,
    /// [`Tree::set_spare`].
    spare: (usize, fn() -> u64),
    /// Часы для меток времени, наносекунды Unix ([`Tree::set_clock`]).
    clock: fn() -> i64,
    /// Общие поддеревья (пути): одни у всех поколений.
    shared: Vec<String>,
    /// Поколение, глазами которого смотрят методы ([`Tree::view`]).
    generation: u32,
    /// Поколения и сколько узлов архива у каждого (для предела при удалении).
    gens: Vec<(u32, usize)>,
    /// Подмены путей текущего взгляда ([`Tree::view_bound`]).
    binds: Option<Binds>,
    /// Счёт имён в областях программ ([`Tree::set_area`]).
    areas: Vec<Area>,
    /// Изменённые имена поддерева тома ([`Tree::watch`]).
    log: Option<(String, Changes)>,
}

/// Имена, которые менялись: пути узлов, которых не было, не стало или у
/// которых другие свойства. Что там теперь — смотреть в дереве.
#[derive(Debug, Default)]
pub struct Changes {
    pub paths: BTreeSet<String>,
    /// Перенесённые каталоги, прежний путь и новый: под ними менялось всё.
    pub trees: BTreeSet<String>,
    /// Имён в перенесённых каталогах, для оценки кучи.
    pub moved: u64,
    /// Списку не хватило кучи: смотреть всё поддерево.
    pub all: bool,
}

impl Changes {
    /// Сколько имён смотреть; [`Changes::all`] — не сосчитать.
    pub fn count(&self) -> u64 {
        match self.all {
            true => u64::MAX,
            false => self.paths.len() as u64 + self.moved,
        }
    }

    /// Добавляет изменения `other`.
    pub fn merge(&mut self, mut other: Changes) {
        // Меньшее — к большему.
        if self.paths.len() < other.paths.len() {
            core::mem::swap(self, &mut other);
        }
        self.all |= other.all;
        self.paths.extend(other.paths);
        self.trees.extend(other.trees);
        self.moved += other.moved;
    }
}

/// Счёт имён области программы (`/data/.apps/ИМЯ`, `/tmp/.apps/ИМЯ`).
struct Area {
    /// Префикс ключей узлов, с `/` на конце.
    prefix: String,
    used: Load,
    /// Занято, когда область завели: имена с диска.
    base: usize,
    limit: usize,
    /// На сколько область подняла общий предел узлов.
    extra: usize,
}

/// Байт ключа в одной единице счёта имён.
pub const NAME_UNIT: usize = 256;
/// Сколько кучи берёт фиксация тома на новое имя с файлом в страницу
/// (`names::programs` и `commit::room` ядра).
const COMMIT_HEAP: u64 = 1600;

/// Место имён в области. Путь и цель ссылки копируются в кучу ядра при каждой
/// фиксации тома: предел в N имён — это и не больше N × [`NAME_UNIT`] байт
/// путей и целей. Иначе область в пределах числа имён отнимала бы кучу у
/// фиксации всех. Суммы, а не цена каждого пути: перенос каталога
/// пересчитывает их, не обходя имён.
#[derive(Debug, Clone, Copy, Default)]
struct Load {
    names: i64,
    bytes: i64,
}

impl Load {
    /// Одно имя: путь длиной `path` и цель ссылки.
    fn one<F>(path: usize, kind: &Kind<'_, F>) -> Self {
        Load {
            names: 1,
            bytes: (path + target_len(kind)) as i64,
        }
    }

    fn add(&mut self, other: Load) {
        self.names += other.names;
        self.bytes += other.bytes;
    }

    fn sub(&mut self, other: Load) {
        self.names -= other.names;
        self.bytes -= other.bytes;
    }

    /// Занято из предела области.
    fn units(self) -> usize {
        let bytes = self.bytes.max(0) as usize;
        (self.names.max(0) as usize).max(bytes.div_ceil(NAME_UNIT))
    }
}

/// Длина цели ссылки; у остальных узлов — 0.
fn target_len<F>(kind: &Kind<'_, F>) -> usize {
    match kind {
        Kind::Symlink(t) => t.len(),
        _ => 0,
    }
}

/// Дерево глазами одной программы.
#[derive(Debug, Default)]
pub struct View {
    /// Подмены: (путь программы, путь в дереве). Пути канонические, путь
    /// программы не вложен в другой путь программы.
    pub mounts: Vec<(String, String)>,
    /// Подмены, которые программа только читает (конфиги с консоли).
    pub fixed: Vec<String>,
    /// Код этой программы и код только других программ (`code` манифеста).
    /// Решает самый длинный подходящий путь: внутри чужого каталога может
    /// лежать свой, и наоборот.
    pub own: Vec<String>,
    pub foreign: Vec<String>,
}

impl View {
    /// Лежит ли `path` в подмене, куда программа пишет: такие узлы — только
    /// её (или её области).
    pub fn mounted(&self, path: &str) -> bool {
        self.mounts.iter().any(|(user, _)| under(path, user))
            && !self.fixed.iter().any(|f| f == path)
    }

    /// Скрыт ли `path`: чужой код. Каталоги на пути к своему коду видны, но
    /// в их списке чужого нет.
    pub fn hides(&self, path: &str) -> bool {
        hides(&self.own, &self.foreign, path)
    }
}

/// Правило [`View::hides`] для списков `own` и `foreign`.
pub fn hides(own: &[String], foreign: &[String], path: &str) -> bool {
    let longest = |l: &[String]| l.iter().filter(|c| under(path, c)).map(|c| c.len()).max();
    let Some(theirs) = longest(foreign) else {
        return false;
    };
    longest(own).is_none_or(|mine| mine < theirs) && !own.iter().any(|c| under(c, path))
}

/// Взгляд программы ([`Tree::view_bound`]): один на все потоки процесса.
pub type Binds = Arc<View>;

/// Префикс ключей поколения `generation > 0`.
fn ns(generation: u32) -> String {
    alloc::format!("\u{1}{generation:08x}")
}

/// [`ns`] без кучи: имя корня нужно каждому поиску.
struct Top([u8; 9]);

impl Top {
    fn of(generation: u32) -> Self {
        let mut b = [1; 9];
        for (i, b) in b[1..].iter_mut().enumerate() {
            *b = b"0123456789abcdef"[(generation >> (28 - 4 * i) & 15) as usize];
        }
        Self(b)
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

/// `path` — `top` или внутри него.
fn under(path: &str, top: &str) -> bool {
    path == top || (path.starts_with(top) && path.as_bytes().get(top.len()) == Some(&b'/'))
}

pub fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Имя в каталоге: последняя часть пути.
fn name_of(path: &str) -> &str {
    &path[path.rfind('/').map_or(0, |i| i + 1)..]
}

/// Обход каталога в глубину: каталог, затем его содержимое, имена по порядку.
struct Walk<'t, 'd, F> {
    tree: &'t Tree<'d, F>,
    /// Начатые каталоги: остаток записей, номер, длина пути.
    stack: Vec<(btree_map::Range<'t, Key, Node<'d, F>>, u64, usize)>,
    /// Путь последнего узла.
    path: String,
}

impl<'t, 'd, F: FileData> Walk<'t, 'd, F> {
    fn enter(&mut self, dir: u64) {
        let left = self.tree.after(dir, None);
        self.stack.push((left, dir, self.path.len()));
    }

    /// Продолжает после узла с путём `last` (от начала обхода); если его уже
    /// нет — с того, что шло бы за ним.
    fn skip_to(&mut self, last: &str) {
        for name in last.split('/').filter(|c| !c.is_empty()) {
            let Some((left, dir, _)) = self.stack.last_mut() else {
                return;
            };
            *left = self.tree.after(*dir, Some(name));
            match self.tree.at(*dir, name) {
                Some(n) if matches!(n.kind, Kind::Dir) => {
                    self.path.push('/');
                    self.path.push_str(name);
                    self.enter(n.ino);
                }
                _ => return,
            }
        }
    }

    /// Следующий узел; его путь — в [`Walk::path`].
    fn step(&mut self) -> Option<&'t Node<'d, F>> {
        loop {
            let (left, dir, len) = self.stack.last_mut()?;
            self.path.truncate(*len);
            match left.next() {
                Some((k, n)) if k.dir == *dir => {
                    self.path.push('/');
                    self.path.push_str(&k.name);
                    if matches!(n.kind, Kind::Dir) {
                        self.enter(n.ino);
                    }
                    return Some(n);
                }
                _ => _ = self.stack.pop(),
            }
        }
    }
}

/// Дерево глазами программы: поколение и подмены. Только чтение, поэтому
/// смотреть могут несколько ядер сразу; [`Tree::view_bound`] задаёт взгляд
/// самому дереву и требует его целиком.
pub struct Look<'t, 'd, F> {
    tree: &'t Tree<'d, F>,
    generation: u32,
    binds: Option<&'t View>,
}

impl<'t, 'd, F: FileData> Look<'t, 'd, F> {
    /// Каталог и имя узла по пути в дереве (без подмен) глазами текущего
    /// поколения; самого узла может и не быть.
    pub(crate) fn place<'p>(&self, raw: &'p str) -> Option<(u64, Cow<'p, str>)> {
        if let Some(top) = self.tree.shared.iter().find(|s| under(raw, s)) {
            if raw == top {
                return Some((TOPS, Cow::Borrowed(raw)));
            }
            let dir = self.tree.dir_from(TOPS, top, &parent_of(raw)[top.len()..])?;
            return Some((dir, Cow::Borrowed(name_of(raw))));
        }
        let top = Top::of(self.generation);
        if raw == "/" {
            return Some((TOPS, Cow::Owned(top.as_str().to_string())));
        }
        let dir = self.tree.dir_from(TOPS, top.as_str(), parent_of(raw))?;
        Some((dir, Cow::Borrowed(name_of(raw))))
    }

    /// Узел по пути в дереве (без подмен).
    fn raw(&self, raw: &str) -> Option<&'t Node<'d, F>> {
        if raw == "/" {
            return self.tree.at(TOPS, Top::of(self.generation).as_str());
        }
        let (dir, name) = self.place(raw)?;
        self.tree.at(dir, &name)
    }

    /// Путь в дереве для пути программы `path` (подмена, если есть).
    fn bound<'p>(&self, path: &'p str) -> Cow<'p, str> {
        if let Some(binds) = self.binds {
            for (user, inner) in &binds.mounts {
                if under(path, user) {
                    let mut p = inner.clone();
                    p.push_str(&path[user.len()..]);
                    return Cow::Owned(p);
                }
            }
        }
        Cow::Borrowed(path)
    }

    /// Узел по пути программы; чужой код — как будто его нет.
    fn node(&self, path: &str) -> Option<&'t Node<'d, F>> {
        if self.hides(path) {
            return None;
        }
        self.raw(&self.bound(path))
    }

    /// Узел по пути программы `path`, когда его каталог уже найден: `dir`.
    /// Подмена и общее поддерево начинаются не там, где их путь.
    fn step(&self, dir: u64, path: &str) -> Option<&'t Node<'d, F>> {
        if self.hides(path) {
            return None;
        }
        let mounted = |b: &View| b.mounts.iter().any(|(user, _)| user == path);
        if !self.binds.is_some_and(mounted)
            && let Some(n) = self.tree.at(dir, name_of(path))
        {
            return Some(n);
        }
        self.raw(&self.bound(path))
    }

    fn hides(&self, path: &str) -> bool {
        self.binds.is_some_and(|v| v.hides(path))
    }

    /// Нынешний путь каталога номер `ino`, который открыли по пути `was`: его
    /// или каталог над ним могли переименовать, а под прежним путём — создать
    /// другой. `None` — каталога нет или программе он больше не виден.
    pub fn dir_path(&self, ino: u64, was: &str) -> Option<String> {
        let here = |path: &str| {
            let found = self.node(path);
            found.is_some_and(|n| n.ino == ino && matches!(n.kind, Kind::Dir))
        };
        if here(was) {
            return Some(was.to_string());
        }
        let mut names = Vec::new();
        let mut dir = self.tree.dirs.get(&ino)?;
        while dir.up != TOPS {
            names.push(&*dir.name);
            dir = self.tree.dirs.get(&dir.up)?;
        }
        let top = Top::of(self.generation);
        let shared = self.tree.shared.iter().any(|s| **s == *dir.name);
        let mut raw = match shared {
            true => String::from(&*dir.name),
            false if *dir.name == *top.as_str() => String::new(),
            false => return None,
        };
        for name in names.iter().rev() {
            raw.push('/');
            raw.push_str(name);
        }
        if raw.is_empty() {
            raw.push('/');
        }
        // Обратно к пути программы: подмена, если каталог внутри неё.
        let mounts = self.binds.map_or(&[][..], |b| &b.mounts);
        let inside = mounts.iter().filter(|(_, inner)| under(&raw, inner));
        let bound = inside.map(|(user, inner)| alloc::format!("{user}{}", &raw[inner.len()..]));
        bound.chain([raw.clone()]).find(|path| here(path))
    }

    /// [`Tree::lookup`] без копии узла: последнюю ссылку на файл, который
    /// тем временем удалили, отпустил бы тот, кто держит копию.
    pub fn find(
        &self,
        cwd: &str,
        path: &str,
        follow: bool,
    ) -> Result<(String, &'t Node<'d, F>), i64> {
        if path.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        self.find_full(join(cwd, path), wants_dir(path), follow)
    }

    /// [`Look::find`] по полному пути из [`join`]; `dir` — путь требовал
    /// каталога ([`wants_dir`]).
    pub fn find_full(
        &self,
        full: String,
        dir: bool,
        follow: bool,
    ) -> Result<(String, &'t Node<'d, F>), i64> {
        self.find_in(full, dir, follow).map(|(path, node, _)| (path, node))
    }

    /// [`Look::find_full`] вместе с номером каталога, в котором узел лежит (у
    /// корня — 0): по нему файл найдётся и после переноса каталога.
    pub fn find_in(
        &self,
        mut full: String,
        mut dir: bool,
        follow: bool,
    ) -> Result<(String, &'t Node<'d, F>, u64), i64> {
        let mut node = self.node("/").ok_or(-ENOENT)?;
        let mut parent = 0;
        let mut links = 0;
        // Сколько байт `full` уже пройдено: в пройденном ссылок нет.
        let mut done = 0;
        let mut walked = 0;
        while done < full.len() && full != "/" {
            if !matches!(node.kind, Kind::Dir) {
                return Err(-ENOTDIR);
            }
            let end = full[done + 1..]
                .find('/')
                .map_or(full.len(), |i| done + 1 + i);
            let last = end == full.len();
            if &full[done..end] == "/.." {
                // Всё, что раньше, уже пройдено: ссылок там нет.
                walked += end;
                if walked > MAX_WALK {
                    return Err(-ELOOP);
                }
                let up = parent_of(&full[..done]);
                let mut to = String::from(if up == "/" { "" } else { up });
                done = to.len();
                to.push_str(&full[end..]);
                if to.is_empty() {
                    to.push('/');
                }
                full = to;
                let now = if done == 0 { "/" } else { &full[..done] };
                node = self.node(now).ok_or(-ENOENT)?;
                parent = 0;
                if last && done > 0 {
                    parent = self.node(parent_of(now)).ok_or(-ENOENT)?.ino;
                }
                continue;
            }
            let next = self.step(node.ino, &full[..end]).ok_or(-ENOENT)?;
            match &next.kind {
                Kind::Symlink(target) if !last || follow => {
                    dir |= last && wants_dir(target);
                    links += 1;
                    walked += end;
                    if links > MAX_LINKS || walked > MAX_WALK {
                        return Err(-ELOOP);
                    }
                    let mut to = join(parent_of(&full[..end]), target);
                    if to.len() + full.len() - end > PATH_MAX {
                        return Err(-ENAMETOOLONG);
                    }
                    if to == "/" && !last {
                        to.clear();
                    }
                    to.push_str(&full[end..]);
                    full = to;
                    done = 0;
                    node = self.node("/").ok_or(-ENOENT)?;
                }
                _ => {
                    parent = node.ino;
                    node = next;
                    done = end;
                }
            }
        }
        if dir && !matches!(node.kind, Kind::Dir) {
            return Err(-ENOTDIR);
        }
        Ok((full, node, parent))
    }

    /// Путь в поддереве `mount`, узлов которого в дереве нет (`/files`), если
    /// к нему ведут ссылки пути `path`: каталог выпуска может указывать туда.
    /// `None` — путь остаётся в дереве. `follow` — как у [`Tree::lookup`].
    pub fn enters(&self, path: &str, mount: &str, follow: bool) -> Option<String> {
        let mut rest = join("/", path);
        let (mut walked, mut links) = (0, 0);
        while walked <= MAX_WALK && links <= MAX_LINKS && rest.len() <= PATH_MAX {
            if under(&rest, mount) {
                // Ссылок в поддереве нет: `..` там — просто шаг назад.
                return Some(normalize("/", &rest)).filter(|p| under(p, mount));
            }
            // Первая ссылка пути или первый шаг назад.
            let mut node = self.node("/")?;
            let mut done = 0;
            let (end, next) = loop {
                if rest == "/" || done >= rest.len() || !matches!(node.kind, Kind::Dir) {
                    return None;
                }
                let end = rest[done + 1..]
                    .find('/')
                    .map_or(rest.len(), |i| done + 1 + i);
                if &rest[done..end] == "/.." {
                    break (end, String::from(parent_of(&rest[..done])));
                }
                if end == rest.len() && !follow {
                    return None;
                }
                node = self.step(node.ino, &rest[..end])?;
                if let Kind::Symlink(target) = &node.kind {
                    links += 1;
                    break (end, join(parent_of(&rest[..end]), target));
                }
                done = end;
            };
            walked += end;
            rest = join("/", &alloc::format!("{next}{}", &rest[end..]));
        }
        None
    }

    /// Имена и узлы каталога `dir` в порядке [`Tree::list`], без копий; `after`
    /// — только те, что идут после этого имени (есть оно или уже нет). `None`
    /// — порядок здесь другой: в каталоге лежат общие поддеревья.
    pub fn entries(
        &self,
        dir: &str,
        after: Option<&str>,
    ) -> Option<impl Iterator<Item = (&'t str, &'t Node<'d, F>)> + use<'t, 'd, F>> {
        let raw = self.bound(dir);
        if self.tree.shared.iter().any(|s| parent_of(s) == raw) {
            return None;
        }
        let top = if dir == "/" { "" } else { dir };
        let foreign = self.binds.filter(|v| !v.foreign.is_empty());
        let nodes = self.raw(&raw).filter(|n| matches!(n.kind, Kind::Dir));
        let tree = self.tree;
        let all = nodes.map(|n| {
            tree.after(n.ino, after)
                .take_while(move |(k, _)| k.dir == n.ino)
                .map(|(k, n)| (&*k.name, n))
        });
        let all = all.into_iter().flatten();
        let top = top.to_string();
        Some(all.filter(move |(name, _)| {
            foreign.is_none_or(|v| !v.hides(&alloc::format!("{top}/{name}")))
        }))
    }
}

impl<'t, 'd, F: FileData> Iterator for Walk<'t, 'd, F> {
    type Item = (String, &'t Node<'d, F>);

    fn next(&mut self) -> Option<Self::Item> {
        let n = self.step()?;
        Some((self.path.clone(), n))
    }
}

/// Путь требует каталога: в конце `/` или `/.`. [`normalize`] это теряет, а
/// программы на это полагаются: `x.php/` — не файл `x.php` (`ENOTDIR`).
pub fn wants_dir(path: &str) -> bool {
    path == "." || path.ends_with('/') || path.ends_with("/.")
}

/// Полный путь `path` от каталога `cwd` без `.` и лишних `/`. `cwd` — путь без
/// ссылок, и `..` сразу за ним снимает его последнее имя. А `..` после имени из
/// `path` остаётся: это каталог над тем, куда имя ведёт, — оно бывает ссылкой,
/// файлом, или его нет вовсе.
pub fn join(cwd: &str, path: &str) -> String {
    if !has_up(path) {
        return normalize(cwd, path);
    }
    let mut out = String::with_capacity(cwd.len() + path.len() + 2);
    if !path.starts_with('/') {
        out.push_str(cwd.trim_end_matches('/'));
    }
    let mut named = false;
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." if !named => out.truncate(out.rfind('/').unwrap_or(0)),
            c => {
                named = true;
                out.push('/');
                out.push_str(c);
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Есть ли в пути шаг назад (`..`).
pub fn has_up(path: &str) -> bool {
    path.split('/').any(|c| c == "..")
}

/// Абсолютный путь без `.`, `..` и лишних `/`. Ссылки не раскрываются, поэтому
/// для пути программы с `..` нужен [`join`].
pub fn normalize(cwd: &str, path: &str) -> String {
    let full = if path.starts_with('/') { "" } else { cwd };
    let mut out = String::with_capacity(full.len() + path.len() + 2);
    for comp in full.split('/').chain(path.split('/')) {
        match comp {
            "" | "." => {}
            ".." => out.truncate(out.rfind('/').unwrap_or(0)),
            c => {
                out.push('/');
                out.push_str(c);
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Архивы cpio newc по порядку, разобранные в узлы ещё вне дерева: десятки
/// тысяч файлов за один раз останавливали бы ядро на доли секунды.
/// Разбор — [`Growth::read`], перенос в дерево — [`Tree::graft`].
pub struct Growth<'d, F> {
    layers: Vec<&'d [u8]>,
    /// Время записей первого архива, если оно лежит отдельно: по 4 байта на
    /// запись, секунды.
    times: &'d [[u8; 4]],
    /// Очередной архив, место в нём и сколько записей прочитано.
    layer: usize,
    pos: usize,
    entry: usize,
    nodes: BTreeMap<String, Node<'d, F>>,
    ino: u64,
    /// Прибавка к номерам узлов в дереве; есть — перенос начат.
    base: Option<u64>,
    pub stats: CpioStats,
}

impl<'d, F: FileData> Growth<'d, F> {
    pub fn new(layers: &[&'d [u8]]) -> Self {
        Self::dated(layers, &[])
    }

    /// То же; время файлов первого архива — в `times` (раздел `base-times`
    /// выпуска), а не в нём самом. Записи, которой там нет, остаётся своё.
    pub fn dated(layers: &[&'d [u8]], times: &'d [u8]) -> Self {
        let mut g = Growth {
            layers: layers.to_vec(),
            times: times.as_chunks().0,
            layer: 0,
            pos: 0,
            entry: 0,
            nodes: BTreeMap::new(),
            ino: 0,
            base: None,
            stats: CpioStats::default(),
        };
        g.dir("/", 0o755);
        g
    }

    fn dir(&mut self, path: &str, mode: u32) {
        self.ino += 1;
        self.nodes.insert(
            String::from(path),
            Node {
                kind: Kind::Dir,
                mode: S_IFDIR | mode,
                ino: self.ino,
                times: Times::default(),
            },
        );
    }

    /// Разбирает очередные `count` записей; `true` — остались ещё.
    pub fn read(&mut self, count: usize) -> bool {
        let Some(cpio) = self.layers.get(self.layer).copied() else {
            // /tmp для временных файлов программ, если его нет в архиве.
            if !self.nodes.contains_key("/tmp") {
                self.dir("/tmp", 0o1777);
            }
            return false;
        };
        if !self.add_layer(cpio, count) {
            self.layer += 1;
            self.pos = 0;
            self.times = &[];
        }
        true
    }

    /// Архив cpio newc поверх прежних узлов: не больше `count` записей с места
    /// `pos`. `true` — архив не кончился.
    fn add_layer(&mut self, cpio: &'d [u8], count: usize) -> bool {
        let Growth {
            nodes,
            ino,
            stats,
            pos,
            entry,
            times: dates,
            ..
        } = self;
        let hex = |b: &[u8]| -> Option<u32> {
            u32::from_str_radix(core::str::from_utf8(b).ok()?, 16).ok()
        };
        for _ in 0..count {
            let at = *pos;
            if at + 110 > cpio.len() {
                return false;
            }
            let h = &cpio[at..at + 110];
            if &h[..6] != b"070701" {
                stats.bad_header = Some(at);
                return false;
            }
            let field = |i: usize| hex(&h[6 + i * 8..14 + i * 8]).unwrap_or(0);
            let (mode, filesize, namesize) = (field(1), field(6) as usize, field(11) as usize);
            let date = dates.get(*entry).map(|b| u32::from_le_bytes(*b));
            let times = Times::at(i64::from(date.unwrap_or(field(5))) * 1_000_000_000);
            *entry += 1;
            let name_start = at + 110;
            let Some(name) = name_start
                .checked_add(namesize.saturating_sub(1))
                .and_then(|e| cpio.get(name_start..e))
            else {
                return false;
            };
            let name = core::str::from_utf8(name).unwrap_or("");
            let Some(data_start) = (name_start + namesize).checked_next_multiple_of(4) else {
                return false;
            };
            let Some(data) = data_start
                .checked_add(filesize)
                .and_then(|e| cpio.get(data_start..e))
            else {
                return false;
            };
            *pos = (data_start + filesize).next_multiple_of(4);
            if name == "TRAILER!!!" {
                return false;
            }
            let path = normalize("/", name);
            if path == "/" {
                continue; // корень уже есть
            }
            let kind = match mode & S_IFMT {
                S_IFDIR => Kind::Dir,
                S_IFLNK => Kind::Symlink(String::from(core::str::from_utf8(data).unwrap_or(""))),
                S_IFREG => Kind::File(data),
                _ => continue,
            };
            // Недостающие родительские каталоги; родитель-не-каталог
            // (испорченный архив) — запись пропускается.
            let mut parent = parent_of(&path);
            let mut ok = true;
            while parent != "/" {
                match nodes.get(parent) {
                    Some(Node {
                        kind: Kind::Dir, ..
                    }) => {}
                    Some(_) => {
                        ok = false;
                        break;
                    }
                    None => {
                        *ino += 1;
                        nodes.insert(
                            parent.to_string(),
                            Node {
                                kind: Kind::Dir,
                                mode: S_IFDIR | 0o755,
                                ino: *ino,
                                times: Times::default(),
                            },
                        );
                    }
                }
                parent = parent_of(parent);
            }
            // Каталог не заменяет непустой каталог другим типом.
            let replaces_dir = matches!(
                nodes.get(&path),
                Some(Node {
                    kind: Kind::Dir,
                    ..
                })
            ) && !matches!(kind, Kind::Dir);
            if ok && !replaces_dir {
                if let Kind::File(d) = kind {
                    stats.files += 1;
                    stats.bytes += d.len() as u64;
                }
                // Номер — после родителей: свой у каждого узла.
                *ino += 1;
                nodes.insert(
                    path,
                    Node {
                        kind,
                        mode,
                        ino: *ino,
                        times,
                    },
                );
            }
        }
        true
    }
}

impl<'d, F: FileData> Tree<'d, F> {
    /// Дерево из архива cpio newc: недостающие каталоги создаются, `/tmp`
    /// добавляется, если его нет. Программы могут создать ещё `created`
    /// узлов.
    pub fn from_cpio(cpio: &'d [u8], created: usize, heap: fn(u64) -> bool) -> (Self, CpioStats) {
        Self::from_layers(&[cpio], created, heap)
    }

    /// Дерево из нескольких архивов по порядку: следующий слой поверх
    /// предыдущего (база, затем приложение — этап 15). Запись слоя заменяет
    /// запись с тем же путём; каталог не заменяется файлом. Статистика —
    /// по всем слоям (файл, заменённый следующим слоем, тоже считается).
    pub fn from_layers(
        layers: &[&'d [u8]],
        created: usize,
        heap: fn(u64) -> bool,
    ) -> (Self, CpioStats) {
        Self::from_growth(Growth::new(layers), created, heap)
    }

    /// То же из [`Growth`].
    pub fn from_growth(
        mut g: Growth<'d, F>,
        created: usize,
        heap: fn(u64) -> bool,
    ) -> (Self, CpioStats) {
        while g.read(usize::MAX) {}
        let Growth {
            nodes, ino, stats, ..
        } = g;
        let mut tree = Tree {
            max_nodes: nodes.len() + created,
            gens: alloc::vec![(0, nodes.len())],
            nodes: BTreeMap::new(),
            dirs: BTreeMap::new(),
            next_ino: ino + 1,
            heap,
            spare: (usize::MAX, || 0),
            clock: || 0,
            shared: Vec::new(),
            generation: 0,
            binds: None,
            areas: Vec::new(),
            log: None,
        };
        let mut near = None;
        for (path, node) in nodes {
            tree.settle(0, &path, node, &mut near);
        }
        (tree, stats)
    }

    /// Кладёт узел архива `path` в дерево поколения. Архив идёт по порядку
    /// путей: каталог уже есть, и обычно тот же, что в прошлый раз (`near`).
    fn settle(
        &mut self,
        generation: u32,
        path: &str,
        node: Node<'d, F>,
        near: &mut Option<(String, u64)>,
    ) {
        if path == "/" {
            return self.attach(TOPS, &ns(generation), node);
        }
        let parent = parent_of(path);
        let dir = match near {
            Some((p, dir)) if p == parent => *dir,
            _ => {
                let Some(dir) = self.dir_from(TOPS, &ns(generation), parent) else {
                    return;
                };
                *near = Some((String::from(parent), dir));
                dir
            }
        };
        self.attach(dir, name_of(path), node);
    }

    fn at(&self, dir: u64, name: &str) -> Option<&Node<'d, F>> {
        self.nodes.get(&(dir, name) as &dyn AsKey)
    }

    fn at_mut(&mut self, dir: u64, name: &str) -> Option<&mut Node<'d, F>> {
        self.nodes.get_mut(&(dir, name) as &dyn AsKey)
    }

    /// Номер каталога по пути `rest` от узла `name` каталога `dir`.
    fn dir_from(&self, dir: u64, name: &str, rest: &str) -> Option<u64> {
        let id = |n: &Node<'d, F>| matches!(n.kind, Kind::Dir).then_some(n.ino);
        let top = id(self.at(dir, name)?)?;
        rest.split('/')
            .filter(|c| !c.is_empty())
            .try_fold(top, |dir, c| id(self.at(dir, c)?))
    }

    /// Дерево нынешними глазами ([`Tree::view_bound`]).
    pub fn look(&self) -> Look<'_, 'd, F> {
        self.seen_by(self.generation, self.binds.as_deref())
    }

    /// Дерево глазами поколения `generation` с подменами `binds`.
    pub fn seen_by<'t>(&'t self, generation: u32, binds: Option<&'t View>) -> Look<'t, 'd, F> {
        Look {
            tree: self,
            generation,
            binds,
        }
    }

    fn place<'p>(&self, raw: &'p str) -> Option<(u64, Cow<'p, str>)> {
        self.look().place(raw)
    }

    fn raw(&self, raw: &str) -> Option<&Node<'d, F>> {
        self.look().raw(raw)
    }

    fn bound<'p>(&self, path: &'p str) -> Cow<'p, str> {
        self.look().bound(path)
    }

    fn node(&self, path: &str) -> Option<&Node<'d, F>> {
        self.look().node(path)
    }

    /// Дети каталога по порядку имён.
    fn kids(&self, dir: u64) -> impl Iterator<Item = (&str, &Node<'d, F>)> {
        self.after(dir, None)
            .take_while(move |(k, _)| k.dir == dir)
            .map(|(k, n)| (&*k.name, n))
    }

    /// Записи каталога `dir` после имени `name` (и всё, что за ними).
    fn after(&self, dir: u64, name: Option<&str>) -> btree_map::Range<'_, Key, Node<'d, F>> {
        let key = Key {
            dir,
            name: name.unwrap_or("").into(),
        };
        let start = match name {
            Some(_) => Bound::Excluded(key),
            None => Bound::Included(key),
        };
        self.nodes.range((start, Bound::Unbounded))
    }

    /// Прибавляет каталогу и всем над ним `count` узлов: сумма длин путей к ним
    /// от каталога (и целей ссылок) — `bytes`, самый длинный путь — `len`.
    fn grown(&mut self, mut dir: u64, count: u32, mut bytes: u64, mut len: u32) {
        while let Some(d) = self.dirs.get_mut(&dir) {
            d.count += count;
            d.bytes += bytes;
            d.deep = d.deep.max(len);
            bytes += u64::from(count) * (d.name.len() as u64 + 1);
            len = len.saturating_add(d.name.len() as u32 + 1);
            dir = d.up;
        }
    }

    /// Обратное к [`Tree::grown`]; самый длинный путь остаётся.
    fn shrunk(&mut self, mut dir: u64, count: u32, mut bytes: u64) {
        while let Some(d) = self.dirs.get_mut(&dir) {
            d.count -= count;
            d.bytes -= bytes;
            bytes += u64::from(count) * (d.name.len() as u64 + 1);
            dir = d.up;
        }
    }

    /// Узел с именем длиной `name` и всё внутри него — от его каталога: число
    /// узлов, сумма длин путей и целей ссылок, самый длинный путь.
    fn whole(&self, node: &Node<'d, F>, name: usize) -> (u32, u64, u32) {
        let own = (name + target_len(&node.kind)) as u64;
        let dir = matches!(node.kind, Kind::Dir).then(|| self.dirs.get(&node.ino));
        match dir.flatten() {
            Some(d) if d.count > 0 => (
                1 + d.count,
                own + d.bytes + u64::from(d.count) * (name as u64 + 1),
                (name as u32 + 1).saturating_add(d.deep),
            ),
            _ => (1, own, name as u32),
        }
    }

    /// Кладёт узел: счётов областей и списка изменений не касается.
    fn attach(&mut self, dir: u64, name: &str, node: Node<'d, F>) {
        if matches!(node.kind, Kind::Dir) {
            self.dirs.insert(
                node.ino,
                Dir {
                    up: dir,
                    name: name.into(),
                    count: 0,
                    deep: 0,
                    bytes: 0,
                },
            );
        }
        let (count, bytes, len) = self.whole(&node, name.len());
        let key = Key {
            dir,
            name: name.into(),
        };
        if self.nodes.insert(key, node).is_none() {
            self.grown(dir, count, bytes, len);
        }
    }

    /// Снимает узел; каталог — только пустой.
    fn detach(&mut self, dir: u64, name: &str) -> Option<Node<'d, F>> {
        let node = self.nodes.remove(&(dir, name) as &dyn AsKey)?;
        node.unnamed();
        let (count, bytes, _) = self.whole(&node, name.len());
        if matches!(node.kind, Kind::Dir) {
            self.dirs.remove(&node.ino);
            DIR_MOVES.fetch_add(1, Relaxed);
        }
        self.shrunk(dir, count, bytes);
        Some(node)
    }

    /// Переносит узел на свободное место; каталог — вместе с содержимым.
    fn shift(&mut self, from: (u64, &str), to: (u64, &str)) {
        let Some(node) = self.nodes.remove(&from as &dyn AsKey) else {
            return;
        };
        let (count, bytes, _) = self.whole(&node, from.1.len());
        self.shrunk(from.0, count, bytes);
        if matches!(node.kind, Kind::Dir)
            && let Some(d) = self.dirs.get_mut(&node.ino)
        {
            (d.up, d.name) = (to.0, to.1.into());
            DIR_MOVES.fetch_add(1, Relaxed);
        }
        let (count, bytes, len) = self.whole(&node, to.1.len());
        let key = Key {
            dir: to.0,
            name: to.1.into(),
        };
        self.nodes.insert(key, node);
        self.grown(to.0, count, bytes, len);
    }

    /// Обход содержимого каталога `dir`, путь которого — `path`.
    fn walk(&self, dir: u64, path: &str) -> Walk<'_, 'd, F> {
        let mut w = Walk {
            tree: self,
            stack: Vec::new(),
            path: String::from(path.trim_end_matches('/')),
        };
        w.enter(dir);
        w
    }

    /// Обход содержимого каталога по пути в дереве (без подмен).
    fn walk_raw(&self, raw: &str) -> Option<Walk<'_, 'd, F>> {
        let node = self.raw(raw)?;
        matches!(node.kind, Kind::Dir).then(|| self.walk(node.ino, raw))
    }

    /// Всё, что лежит под каталогом `path` (глазами ядра); каталог — раньше
    /// своего содержимого.
    pub fn inside(&self, path: &str) -> impl Iterator<Item = (String, &Node<'d, F>)> {
        self.walk_raw(path).into_iter().flatten()
    }

    /// [`Look::entries`] глазами ядра: каталог `dir` по частям, с имени после
    /// `after`.
    pub fn entries(
        &self,
        dir: &str,
        after: Option<&str>,
    ) -> Option<impl Iterator<Item = (&str, &Node<'d, F>)>> {
        self.look().entries(dir, after)
    }

    /// Поддерево `path` — общее у всех поколений (том). Задаётся до
    /// [`Tree::add_generation`]: узлы под ним в архивах поколений
    /// пропускаются. Одно общее поддерево внутри другого не бывает.
    pub fn set_shared(&mut self, path: &str) {
        if self.shared.iter().any(|s| under(path, s) || under(s, path)) {
            return;
        }
        // Что уже есть под этим путём — под корень, один на всех.
        let old = self.place(path).map(|(dir, name)| (dir, name.into_owned()));
        self.shared.push(String::from(path));
        if let Some((dir, name)) = old {
            self.shift((dir, &name), (TOPS, path));
        }
    }

    fn is_shared(&self, path: &str) -> bool {
        self.shared.iter().any(|s| under(path, s))
    }

    /// Корень ли `path` общего поддерева или подмены: его не удалить и не
    /// перенести.
    fn is_mount(&self, path: &str) -> bool {
        self.shared.iter().any(|s| s == path)
            || self
                .binds
                .as_ref()
                .is_some_and(|b| b.mounts.iter().any(|(user, _)| user == path))
    }

    /// Путь узла с префиксом поколения по пути в дереве (без подмен).
    fn raw_key<'p>(&self, path: Cow<'p, str>) -> Cow<'p, str> {
        if self.generation == 0 || self.is_shared(&path) {
            path
        } else {
            let mut k = ns(self.generation);
            k.push_str(&path);
            Cow::Owned(k)
        }
    }

    /// Дальше методы смотрят глазами поколения `generation`, без подмен.
    pub fn view(&mut self, generation: u32) {
        self.generation = generation;
        self.binds = None;
    }

    /// Дальше методы смотрят глазами поколения `generation` с подменами
    /// путей `binds` (процесс программы).
    pub fn view_bound(&mut self, generation: u32, binds: Option<Binds>) {
        self.generation = generation;
        self.binds = binds;
    }

    /// Поколения в дереве.
    pub fn generations(&self) -> Vec<u32> {
        self.gens.iter().map(|g| g.0).collect()
    }

    /// Новое поколение `generation` из архивов `layers` (как [`Tree::from_layers`]);
    /// общие поддеревья — прежние. Предел узлов растёт на узлы архивов.
    /// За один раз; в ядре, где дерево под замком, — порциями ([`Growth`]).
    pub fn add_generation(
        &mut self,
        generation: u32,
        layers: &[&'d [u8]],
    ) -> Result<CpioStats, i64> {
        let mut g = Growth::new(layers);
        while g.read(usize::MAX) {}
        while self.graft(generation, &mut g, usize::MAX)? {}
        Ok(g.stats)
    }

    /// Переносит в дерево очередные `count` узлов разобранного `g` как
    /// поколение `generation`; `true` — остались ещё. Пока перенос идёт,
    /// поколение уже числится в дереве, и бросить его можно через
    /// [`Tree::remove_generation`]; программ у него ещё нет.
    pub fn graft(
        &mut self,
        generation: u32,
        g: &mut Growth<'d, F>,
        count: usize,
    ) -> Result<bool, i64> {
        let base = match g.base {
            Some(base) => base,
            None => {
                if generation == 0 || self.gens.iter().any(|x| x.0 == generation) {
                    return Err(-EEXIST);
                }
                // Номера и место в пределе — сразу на всё: другие программы
                // создают файлы между порциями.
                let base = self.next_ino;
                self.next_ino += g.ino + 1;
                self.max_nodes += g.nodes.len();
                self.gens.push((generation, g.nodes.len()));
                g.base = Some(base);
                base
            }
        };
        let mut near = None;
        for _ in 0..count {
            let Some((path, mut node)) = g.nodes.pop_first() else {
                return Ok(false);
            };
            if self.is_shared(&path) {
                self.max_nodes -= 1;
                if let Some(x) = self.gens.iter_mut().find(|x| x.0 == generation) {
                    x.1 -= 1;
                }
                continue;
            }
            node.ino += base;
            self.settle(generation, &path, node, &mut near);
        }
        Ok(!g.nodes.is_empty())
    }

    /// Удаляет поколение `generation` (его файлы программ; общие поддеревья
    /// остаются). Число удалённых узлов.
    pub fn remove_generation(&mut self, generation: u32) -> usize {
        let Some(i) = self.gens.iter().position(|g| g.0 == generation) else {
            return 0;
        };
        let (_, count) = self.gens.remove(i);
        let before = self.nodes.len();
        // Области поколения (`/tmp` программ) — вместе с их запасом узлов.
        let shared = core::mem::take(&mut self.shared);
        let max_nodes = &mut self.max_nodes;
        self.areas.retain(|a| {
            let gone = match generation {
                0 => a.prefix.starts_with('/') && !shared.iter().any(|s| under(&a.prefix, s)),
                g => a.prefix.starts_with(&ns(g)),
            };
            if gone {
                *max_nodes = max_nodes.saturating_sub(a.extra);
            }
            !gone
        });
        self.shared = shared;
        let mut left = Vec::new();
        if let Some(root) = self.detach(TOPS, &ns(generation)) {
            left.push(root.ino);
        }
        while let Some(dir) = left.pop() {
            while let Some((k, _)) = self.after(dir, None).next().filter(|(k, _)| k.dir == dir) {
                let k = k.clone();
                let Some(n) = self.nodes.remove(&k) else { break };
                n.unnamed();
                if matches!(n.kind, Kind::Dir) && self.dirs.remove(&n.ino).is_some() {
                    DIR_MOVES.fetch_add(1, Relaxed);
                    left.push(n.ino);
                }
            }
        }
        self.max_nodes = self.max_nodes.saturating_sub(count);
        before - self.nodes.len()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Находит узел по пути относительно `cwd`. `follow` — раскрывать ли
    /// символьную ссылку в последнем компоненте. Возвращает канонический путь.
    /// Не каталог при пути с `/` в конце ([`wants_dir`]) — `ENOTDIR`; ссылка без
    /// `follow` — тоже: `rmdir ссылка/` не трогает каталог, на который она ведёт.
    pub fn lookup(
        &self,
        cwd: &str,
        path: &str,
        follow: bool,
    ) -> Result<(String, Node<'d, F>), i64> {
        let found = self.look().find(cwd, path, follow);
        found.map(|(p, n)| (p, n.clone()))
    }

    /// [`Look::enters`] нынешними глазами.
    pub fn enters(&self, path: &str, mount: &str, follow: bool) -> Option<String> {
        self.look().enters(path, mount, follow)
    }

    /// Путь для нового узла `path` (относительно `cwd`): родитель должен быть
    /// каталогом (символьные ссылки в нём раскрываются), имя — последний
    /// компонент. Возвращает канонический путь нового узла.
    pub fn new_path(&self, cwd: &str, path: &str) -> Result<String, i64> {
        if path.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        let full = join(cwd, path);
        if full == "/" {
            return Err(-EBUSY);
        }
        let name = full.rsplit('/').next().unwrap_or("");
        // Имени нет: путь ведёт к каталогу, который уже есть.
        if name == ".." {
            return self.lookup("/", &full, true).and(Err(-EEXIST));
        }
        if name.len() > NAME_MAX {
            return Err(-ENAMETOOLONG);
        }
        let (parent, node) = self.lookup("/", parent_of(&full), true)?;
        if !matches!(node.kind, Kind::Dir) {
            return Err(-ENOTDIR);
        }
        let out = if parent == "/" {
            alloc::format!("/{name}")
        } else {
            alloc::format!("{parent}/{name}")
        };
        if out.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        Ok(out)
    }

    /// Путь для нового файла: как [`Tree::new_path`], но ссылка на имя, которого
    /// ещё нет, ведёт к нему — `open` с `O_CREAT` создаёт цель, а не заменяет
    /// ссылку (`config.php` выпуска → `/data/config.php`).
    pub fn create_path(&self, cwd: &str, path: &str) -> Result<String, i64> {
        let mut out = self.new_path(cwd, path)?;
        for _ in 0..=MAX_DANGLING {
            let target = match self.node(&out).map(|n| &n.kind) {
                Some(Kind::Symlink(target)) => target,
                _ => return Ok(out),
            };
            if wants_dir(target) {
                return Err(-EISDIR);
            }
            out = self.new_path(parent_of(&out), target)?;
        }
        Err(-ELOOP)
    }

    /// Заводит счёт имён области `dir` (путь глазами ядра) или меняет её
    /// предел. `limit` получает число имён, которые были в области при
    /// заведении, — с диска: предел по умолчанию считается от них и от
    /// перезапусков программы не растёт. `spare` — сколько новых имён
    /// области обещает общий предел дерева; больше — он поднимается.
    ///
    /// Предел действует на программы (взгляд с подменами путей), а не на
    /// ядро: загрузка архива тома от него не зависит.
    pub fn set_area(&mut self, dir: &str, spare: usize, limit: impl FnOnce(usize) -> usize) {
        let prefix = alloc::format!("{}/", self.raw_key(Cow::Borrowed(dir)));
        let i = match self.areas.iter().position(|a| a.prefix == prefix) {
            Some(i) => i,
            None => {
                let dir = self.raw(dir).and_then(|n| self.dirs.get(&n.ino));
                let used = dir.map_or(Load::default(), |d| Load {
                    names: d.count.into(),
                    bytes: d.bytes as i64 + i64::from(d.count) * prefix.len() as i64,
                });
                self.areas.push(Area {
                    prefix,
                    used,
                    base: used.units(),
                    limit: usize::MAX,
                    extra: 0,
                });
                self.areas.len() - 1
            }
        };
        let a = &mut self.areas[i];
        a.limit = limit(a.base);
        // Без предела (область одна) — прежний общий запас.
        let extra = match a.limit {
            usize::MAX => 0,
            l => l.saturating_sub(a.base).saturating_sub(spare),
        };
        self.max_nodes = self.max_nodes.saturating_sub(a.extra).saturating_add(extra);
        a.extra = extra;
    }

    /// Имён в области `dir` (путь глазами ядра) и её предел.
    pub fn area_names(&self, dir: &str) -> Option<(usize, usize)> {
        let key = self.raw_key(Cow::Borrowed(dir));
        self.areas
            .iter()
            .find(|a| a.prefix.strip_suffix('/') == Some(&*key))
            .map(|a| (a.used.units(), a.limit))
    }

    /// Сколько кучи область `dir` (путь глазами ядра) обязана оставить,
    /// создавая имя; 0 — область небольшая.
    pub fn area_spare(&self, dir: &str) -> u64 {
        let key = alloc::format!("{}/", self.raw_key(Cow::Borrowed(dir)));
        self.area_of(&key).map_or(0, |i| self.spare_of(i))
    }

    fn area_of(&self, key: &str) -> Option<usize> {
        self.areas.iter().position(|a| key.starts_with(&a.prefix))
    }

    /// Сколько кучи оставить, создавая имя `key`. Область, где имён не больше
    /// обычного, берёт общий остаток. Большая оставляет долю соседям и место
    /// под фиксацию всего незаписанного: иначе она откажет, и не только ей.
    fn spare_for(&self, key: &str) -> u64 {
        // Ядро и консоль пишут без подмен: запас — не для них.
        let area = self.binds.as_ref().and_then(|_| self.area_of(key));
        area.map_or(0, |i| self.spare_of(i))
    }

    fn spare_of(&self, area: usize) -> u64 {
        let (usual, spare) = self.spare;
        if self.areas[area].used.units() <= usual {
            return 0;
        }
        let waiting = self.log.as_ref().map_or(0, |(_, c)| c.paths.len() as u64 + c.moved);
        spare() + waiting * COMMIT_HEAP
    }

    /// `usual` — столько имён области не ограничены; `spare` — сколько байт
    /// кучи оставляют соседям те, у кого больше.
    pub fn set_spare(&mut self, usual: usize, spare: fn() -> u64) {
        self.spare = (usual, spare);
    }

    /// Помещается ли в область ключа `key` ещё `more`.
    fn area_allows(&self, key: &str, more: Load) -> bool {
        self.binds.is_none()
            || self.area_of(key).is_none_or(|i| {
                let mut used = self.areas[i].used;
                used.add(more);
                used.units() <= self.areas[i].limit
            })
    }

    /// Дальше помнить изменения имён под `path` (общее поддерево): фиксация
    /// тома смотрит только их, а не все имена.
    pub fn watch(&mut self, path: &str) {
        self.log = Some((String::from(path), Changes::default()));
    }

    /// Сколько имён отдаст [`Tree::take_changes`] ([`Changes::count`]).
    pub fn changes(&self) -> u64 {
        self.log.as_ref().map_or(0, |(_, c)| c.count())
    }

    /// Имена, изменённые с прошлого вызова.
    pub fn take_changes(&mut self) -> Changes {
        let log = self.log.as_mut();
        log.map(|l| core::mem::take(&mut l.1)).unwrap_or_default()
    }

    /// Возвращает взятое [`Tree::take_changes`]: записать не удалось.
    pub fn restore_changes(&mut self, old: Changes) {
        if let Some((_, c)) = &mut self.log {
            c.merge(old);
        }
    }

    /// Узел по пути в дереве (без подмен) изменился.
    fn note(&mut self, raw: &str) {
        self.note_moved(raw, 0);
    }

    /// То же для каталога, который перенесли вместе с `count` узлами в нём.
    fn note_moved(&mut self, raw: &str, count: u32) {
        let ours = self.generation == 0 || self.is_shared(raw);
        let Some((top, c)) = &mut self.log else {
            return;
        };
        let known = c.paths.contains(raw) && (count == 0 || c.trees.contains(raw));
        if c.all || !ours || !under(raw, top) || known {
            return;
        }
        if (self.heap)(2 * (raw.len() as u64 + 128)) {
            c.paths.insert(String::from(raw));
            if count > 0 && c.trees.insert(String::from(raw)) {
                c.moved += u64::from(count);
            }
        } else {
            *c = Changes {
                all: true,
                ..Changes::default()
            };
        }
    }

    /// Узел по каноническому пути; ссылки не раскрываются.
    pub fn get(&self, path: &str) -> Option<&Node<'d, F>> {
        self.node(path)
    }

    /// Снимает узел по пути в дереве и ведёт счёт области.
    fn take(&mut self, raw: &str) -> Option<Node<'d, F>> {
        let (dir, name) = self.place(raw)?;
        let node = self.detach(dir, &name)?;
        self.note(raw);
        let key = self.raw_key(Cow::Borrowed(raw));
        if let Some(i) = self.area_of(&key) {
            self.areas[i].used.sub(Load::one(key.len(), &node.kind));
        }
        Some(node)
    }

    /// Сводки каталогов и счёт областей сходятся с обходом.
    #[cfg(any(test, feature = "check"))]
    pub fn assert_sums(&self) {
        let is_dir = |n: &&Node<'d, F>| matches!(n.kind, Kind::Dir);
        assert_eq!(self.dirs.len(), self.nodes.values().filter(is_dir).count());
        for (k, n) in self.nodes.iter().filter(|(_, n)| is_dir(n)) {
            let d = &self.dirs[&n.ino];
            assert_eq!((d.up, &d.name), (k.dir, &k.name));
            let (mut count, mut bytes, mut deep) = (0, 0, 0);
            for (path, n) in self.walk(n.ino, "/") {
                count += 1;
                bytes += (path.len() - 1 + target_len(&n.kind)) as u64;
                deep = deep.max(path.len() as u32 - 1);
            }
            assert_eq!((d.count, d.bytes), (count, bytes));
            assert!(d.deep >= deep);
        }
        for a in &self.areas {
            let mut used = Load::default();
            for (path, n) in self.iter().filter(|(p, _)| p.starts_with(&a.prefix)) {
                used.add(Load::one(path.len(), &n.kind));
            }
            let have = (a.used.names, a.used.bytes);
            assert_eq!(have, (used.names, used.bytes), "area {}", a.prefix);
        }
    }

    /// Поднимает предел узлов на `n`: имена, пришедшие не от программ
    /// (загруженный том `/data`), не съедают запас, оставленный программам.
    pub fn grow_node_limit(&mut self, n: usize) {
        self.max_nodes = self.max_nodes.saturating_add(n);
    }

    /// Часы меток времени; без них метки новых узлов — 0.
    pub fn set_clock(&mut self, clock: fn() -> i64) {
        self.clock = clock;
    }

    /// Узел по пути программы — для правки.
    fn node_mut(&mut self, path: &str) -> Option<&mut Node<'d, F>> {
        let raw = self.bound(path);
        let (dir, name) = self.place(&raw)?;
        self.at_mut(dir, &name)
    }

    /// Метки узла (utimensat, загрузка тома).
    pub fn set_times(&mut self, path: &str, times: Times) {
        if let Some(n) = self.node_mut(path) {
            n.times = times;
            let raw = self.bound(path).into_owned();
            self.note(&raw);
        }
    }

    /// Ссылка `path` — второе имя ссылки с номером `ino`.
    pub fn set_link_ino(&mut self, path: &str, ino: u64) {
        if let Some(n) = self.node_mut(path).filter(|n| matches!(n.kind, Kind::Symlink(_))) {
            n.ino = ino;
        }
    }

    /// Состав каталога, где лежит `path`, изменился.
    fn touch_parent(&mut self, path: &str) {
        let now = (self.clock)();
        self.set_times(parent_of(path), Times::at(now));
    }

    /// Добавляет узел по каноническому пути (родитель проверен `new_path`).
    pub fn insert(
        &mut self,
        path: String,
        kind: Kind<'d, F>,
        mode: u32,
    ) -> Result<Node<'d, F>, i64> {
        // По пути в дереве: свои копии каталогов выпуска (`writable`) тоже
        // лежат в `/tmp` и в том же пределе.
        let user_path = path;
        let raw = self.bound(&user_path).into_owned();
        // Том хранит этот путь, а он длиннее того, что видит программа: на
        // каталог её области. Слишком длинный останавливал фиксацию у всех.
        if raw.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        let in_tmp = raw.starts_with("/tmp/");
        let (dir, name) = self.place(&raw).ok_or(-ENOENT)?;
        if self.at(dir, &name).is_some() {
            return Err(-EEXIST);
        }
        let path = self.raw_key(Cow::Borrowed(&raw));
        let bytes = (path.len() + target_len(&kind)) as u64 + 256 + self.spare_for(&path);
        if self.nodes.len() >= self.max_nodes || !(self.heap)(bytes) {
            return Err(-ENOSPC);
        }
        // `/tmp` — не больше половины узлов, которые могут создать программы:
        // пустые файлы, каталоги и ссылки не расходуют счёт байт `/tmp`, и
        // одна программа забирала бы все узлы, а `/data` соседей не мог бы
        // создать ни файла (аудит 2026-12-16, H10). У программ манифеста
        // `/tmp` у каждой — область со своим счётом.
        if in_tmp && self.area_of(&path).is_none() && self.tmp_nodes() >= TMP_NODES_MAX {
            return Err(-ENOSPC);
        }
        // Область программы в `/data` или `/tmp` — в своём счёте имён.
        let load = Load::one(path.len(), &kind);
        if !self.area_allows(&path, load) {
            return Err(-ENOSPC);
        }
        let area = self.area_of(&path);
        self.next_ino += 1;
        let mut node = Node {
            kind,
            mode,
            ino: self.next_ino,
            times: Times::at((self.clock)()),
        };
        node.named();
        self.attach(dir, &name, node.clone());
        self.note(&raw);
        if let Some(i) = area {
            self.areas[i].used.add(load);
        }
        self.touch_parent(&user_path);
        Ok(node)
    }

    /// Заменяет узел по каноническому пути (запись в файл архива, chmod).
    pub fn replace(&mut self, path: &str, mut node: Node<'d, F>) {
        if let Some(n) = self.node_mut(path) {
            // Каталог остаётся собой: содержимое записано под его номером.
            if matches!(n.kind, Kind::Dir) || matches!(node.kind, Kind::Dir) {
                (n.mode, n.times) = (node.mode, node.times);
            } else {
                let same = matches!((&n.kind, &node.kind), (Kind::Mem(a), Kind::Mem(b)) if Arc::ptr_eq(a, b));
                if !same {
                    n.unnamed();
                    node.named();
                }
                *n = node;
            }
            let raw = self.bound(path).into_owned();
            self.note(&raw);
        }
    }

    /// Удаляет файл или ссылку (`dir == false`) либо пустой каталог.
    pub fn remove(&mut self, path: &str, dir: bool) -> Result<(), i64> {
        let raw = self.bound(path).into_owned();
        let node = self.raw(&raw).ok_or(-ENOENT)?;
        match (&node.kind, dir) {
            (Kind::Dir, false) => return Err(-EISDIR),
            (Kind::Dir, true) => {
                if path == "/" || self.is_mount(path) {
                    return Err(-EBUSY);
                }
                if self.has_children(&raw) {
                    return Err(-ENOTEMPTY);
                }
            }
            (_, true) => return Err(-ENOTDIR),
            _ => {}
        }
        self.take(&raw);
        self.touch_parent(path);
        Ok(())
    }

    /// Переименование (канонические пути; родитель `to` проверен
    /// `new_path`). Существующая цель заменяется, если она того же типа
    /// (каталог — только пустой); каталог переносится вместе с содержимым, и
    /// время от числа имён в нём не зависит. Обходить их приходится, только
    /// когда путь внутри, возможно, выйдет за [`PATH_MAX`].
    pub fn rename(&mut self, from: &str, to: &str, noreplace: bool) -> Result<(), i64> {
        if from == to {
            return match self.node(from) {
                None => Err(-ENOENT),
                Some(_) if noreplace => Err(-EEXIST),
                Some(_) => Ok(()),
            };
        }
        // Корень тома — точка монтирования: перенос забрал бы данные из тома.
        if from == "/" || to == "/" || self.is_mount(from) || self.is_mount(to) {
            return Err(-EBUSY);
        }
        let (rf, rt) = (self.bound(from).into_owned(), self.bound(to).into_owned());
        let node = self.raw(&rf).ok_or(-ENOENT)?.clone();
        let is_dir = matches!(node.kind, Kind::Dir);
        if is_dir && (under(to, from) || under(&rt, &rf)) {
            return Err(-EINVAL); // в собственный подкаталог
        }
        // Перенесённые пути — не длиннее PATH_MAX: до изменения дерева. Иначе
        // путь длиннее предела, которого не создать иначе, навсегда ломал
        // фиксацию тома (аудит 2026-12-16, H8).
        // Длиннее из двух: глазами программы и в дереве, как его видит том.
        let to_len = to.len().max(rt.len());
        if to_len > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        if is_dir && !(self.heap)(to.len() as u64 + 256) {
            return Err(-ENOMEM);
        }
        let (moves, deep) = self.recount(&node, (&rf, &rt), to_len)?;
        let place = |t: &Self, raw: &str| {
            let (dir, name) = t.place(raw)?;
            Some((dir, name.into_owned()))
        };
        let (pf, pt) = (place(self, &rf), place(self, &rt));
        let (Some(pf), Some(pt)) = (pf, pt) else {
            return Err(-ENOENT);
        };
        if let Some(target) = self.at(pt.0, &pt.1) {
            if noreplace {
                return Err(-EEXIST);
            }
            // Два имени одного файла: POSIX велит не менять ничего.
            if let (Kind::Mem(a), Kind::Mem(b)) = (&node.kind, &target.kind)
                && Arc::ptr_eq(a, b)
            {
                return Ok(());
            }
            match (is_dir, matches!(target.kind, Kind::Dir)) {
                (true, false) => return Err(-ENOTDIR),
                (false, true) => return Err(-EISDIR),
                (true, true) if self.has_children(&rt) => return Err(-ENOTEMPTY),
                _ => {}
            }
            self.take(&rt);
        }
        for (a, more) in self.areas.iter_mut().zip(moves) {
            a.used.add(more);
        }
        let mut count = 0;
        if let Some(d) = self.dirs.get_mut(&node.ino).filter(|_| is_dir) {
            d.deep = deep.unwrap_or(d.deep);
            count = d.count;
        }
        self.shift((pf.0, &pf.1), (pt.0, &pt.1));
        self.note_moved(&rf, count);
        self.note_moved(&rt, count);
        self.touch_parent(from);
        self.touch_parent(to);
        Ok(())
    }

    /// Проверка переноса узла `node` по путям в дереве: на сколько изменится
    /// счёт каждой области и, если имена пришлось обойти, точная
    /// [`Dir::deep`]. `to_len` — длина нового пути: глазами программы или
    /// в дереве, какая больше.
    fn recount(
        &self,
        node: &Node<'d, F>,
        (rf, rt): (&str, &str),
        to_len: usize,
    ) -> Result<(Vec<Load>, Option<u32>), i64> {
        let (kf, kt) = (
            self.raw_key(Cow::Borrowed(rf)),
            self.raw_key(Cow::Borrowed(rt)),
        );
        let mut moves = alloc::vec![Load::default(); self.areas.len()];
        let mut shift = |from: Option<usize>, to: Option<usize>, old: Load, new: Load| {
            if let Some(i) = from {
                moves[i].sub(old);
            }
            if let Some(i) = to {
                moves[i].add(new);
            }
        };
        // Каталог области лежит внутри переносимого или на его новом месте:
        // бывает только у ядра.
        let nested = self.areas.iter().any(|a| {
            let top = a.prefix.trim_end_matches('/');
            under(top, &kf) || under(top, &kt)
        });
        let all = |key: &str| {
            let (names, bytes, _) = self.whole(node, key.len());
            Load {
                names: names.into(),
                bytes: bytes as i64,
            }
        };
        if !nested {
            shift(self.area_of(&kf), self.area_of(&kt), all(&kf), all(&kt));
        }
        let inside = self.dirs.get(&node.ino).filter(|d| d.count > 0);
        let long = inside.is_some_and(|d| to_len + 1 + d.deep as usize > PATH_MAX);
        let mut deep = None;
        if nested || long {
            let mut each = |rel: &str, kind: &Kind<'d, F>| {
                let (from, to) = (alloc::format!("{kf}{rel}"), alloc::format!("{kt}{rel}"));
                let (old, new) = (Load::one(from.len(), kind), Load::one(to.len(), kind));
                shift(self.area_of(&from), self.area_of(&to), old, new);
            };
            if nested {
                each("", &node.kind);
            }
            if inside.is_some() {
                let mut longest = 0;
                let mut w = self.walk(node.ino, rf);
                while let Some(n) = w.step() {
                    let rel = &w.path[rf.len()..];
                    if to_len + rel.len() > PATH_MAX {
                        return Err(-ENAMETOOLONG);
                    }
                    longest = longest.max(rel.len() - 1);
                    if nested {
                        each(rel, &n.kind);
                    }
                }
                deep = Some(longest as u32);
            }
        }
        let over = |(a, more): (&Area, &Load)| {
            let mut used = a.used;
            used.add(*more);
            used.units() > a.limit && used.units() > a.used.units()
        };
        if self.binds.is_some() && self.areas.iter().zip(&moves).any(over) {
            return Err(-ENOSPC);
        }
        Ok((moves, deep))
    }

    /// Копирует каталог `from` вместе с содержимым под новый путь `to`
    /// (канонические пути, родитель `to` есть): содержимое файлов архива —
    /// те же срезы. Не хватило места — копии нет вовсе.
    pub fn copy_dir(&mut self, from: &str, to: &str) -> Result<(), i64> {
        let r = self.copy_part(from, to, &mut None, usize::MAX);
        if r.is_err() {
            self.remove_dir(to);
        }
        r.map(|_| ())
    }

    /// Очередная порция [`Tree::copy_dir`], не больше `max` узлов: дерево живёт
    /// под замком. `at` — где остановились (сначала `None`). Возврат — осталось
    /// ли что копировать; начатую копию при ошибке убирает вызывающий.
    ///
    /// Скопированное — сверх предела области, где лежит копия, и общего предела
    /// дерева: иначе каталог в сто тысяч файлов забрал бы имена у остальных.
    pub fn copy_part(
        &mut self,
        from: &str,
        to: &str,
        at: &mut Option<String>,
        max: usize,
    ) -> Result<bool, i64> {
        let top = self.node(from).ok_or(-ENOENT)?.clone();
        if !matches!(top.kind, Kind::Dir) {
            return Err(-ENOTDIR);
        }
        let base = self.bound(from).into_owned();
        let last = at.take();
        if last.is_none() {
            self.insert(String::from(to), Kind::Dir, top.mode())?;
        }
        let mut walk = self.walk(top.ino, &base);
        if let Some(last) = &last {
            walk.skip_to(last);
        }
        let inside: Vec<(String, Node<'d, F>)> = walk
            .take(max)
            .map(|(k, n)| (String::from(&k[base.len()..]), n.clone()))
            .collect();
        if inside.len() == max {
            *at = inside.last().map(|(k, _)| k.clone());
        }
        let target = self.raw_key(self.bound(to)).into_owned();
        if let Some(i) = self.area_of(&target)
            && self.areas[i].limit != usize::MAX
        {
            // Не меньше, чем прибавит каждое имя по отдельности.
            let grown = |k: &str, n: &Node<'d, F>| {
                1 + (k.len() + target.len() + target_len(&n.kind)) / NAME_UNIT
            };
            let more = inside.iter().map(|(k, n)| grown(k, n)).sum::<usize>();
            let a = &mut self.areas[i];
            a.limit = a.limit.saturating_add(more);
            a.extra += more;
            self.max_nodes = self.max_nodes.saturating_add(more);
        }
        for (k, n) in inside {
            let path = alloc::format!("{to}{k}");
            let dir = matches!(n.kind, Kind::Dir);
            {
                let mode = n.mode();
                self.insert(path.clone(), n.kind, mode)?;
            }
            // Файлы — с прежними метками: копия делается при каждом запуске,
            // и `.pyc` рядом с исходником не должен устаревать.
            if !dir {
                self.set_times(&path, n.times);
            }
        }
        Ok(at.is_some())
    }

    /// Удаляет каталог `dir` вместе с содержимым (если он есть).
    pub fn remove_dir(&mut self, dir: &str) {
        let raw = self.bound(dir).into_owned();
        let mut inside: Vec<String> = Vec::new();
        if let Some(w) = self.walk_raw(&raw) {
            inside.extend(w.map(|(path, _)| path));
        }
        // Дети — раньше каталогов.
        for path in inside.iter().rev() {
            self.take(path);
        }
        self.take(&raw);
    }

    /// Узел, который в обходе каталога `top` (номер, путь) идёт перед узлом с
    /// путём `end`, а без него — последний: номер его каталога и путь.
    fn before(&self, top: (u64, &str), end: Option<&str>) -> Option<(u64, String)> {
        let last = |dir: u64, name: Option<&str>| {
            let key = |dir, name: &str| Key {
                dir,
                name: name.into(),
            };
            let end = name.map_or(key(dir + 1, ""), |n| key(dir, n));
            self.nodes.range(key(dir, "")..end).next_back()
        };
        let (mut dir, mut path) = (top.0, String::from(top.1.trim_end_matches('/')));
        let mut up = None;
        let mut next = None;
        for name in end.map_or("", |e| &e[path.len()..]).split('/') {
            if name.is_empty() {
                continue;
            }
            // Прежнее имя — каталог на пути к `end`.
            if let Some(name) = next.replace(name) {
                match self.at(dir, name) {
                    Some(n) if matches!(n.kind, Kind::Dir) => {
                        up = Some(dir);
                        dir = n.ino;
                        path.push('/');
                        path.push_str(name);
                    }
                    // Каталога уже нет: перед его местом.
                    _ => {
                        next = Some(name);
                        break;
                    }
                }
            }
        }
        let Some((k, n)) = last(dir, next) else {
            return up.map(|up| (up, path));
        };
        path.push('/');
        path.push_str(&k.name);
        let mut node = n;
        while matches!(node.kind, Kind::Dir)
            && let Some((k, n)) = last(node.ino, None)
        {
            dir = node.ino;
            path.push('/');
            path.push_str(&k.name);
            node = n;
        }
        Some((dir, path))
    }

    /// Удаляет из каталога `dir` очередную порцию узлов, которые выбрал
    /// `pick`: дерево живёт под замком, и тысячи файлов за один его захват
    /// останавливали бы ядро на секунды. Смотрит не больше `seen` узлов,
    /// удаляет не больше `gone`. `at` — где остановились (сначала `None`).
    ///
    /// Обход — с конца: содержимое каталога уходит раньше него самого, и
    /// между порциями в дереве нет узлов без родителя. Сам `dir` и общие
    /// поддеревья внутри него остаются. Узлы отдаются вызывающему: освобождать их
    /// содержимое лучше уже без замка. Второе значение — осталось ли что
    /// смотреть.
    pub fn prune(
        &mut self,
        dir: &str,
        at: &mut Option<String>,
        seen: usize,
        gone: usize,
        pick: impl Fn(&Node<'d, F>) -> bool,
    ) -> (Vec<Node<'d, F>>, bool) {
        let mut out = Vec::new();
        let Some(top) = self.raw(dir).map(|n| n.ino) else {
            return (out, false);
        };
        let mut parent = String::new();
        let mut more = true;
        for _ in 0..seen {
            if out.len() >= gone {
                break;
            }
            let Some((up, path)) = self.before((top, dir), at.as_deref()) else {
                more = false;
                break;
            };
            let full = |n: &Node<'d, F>| self.dirs.get(&n.ino).is_some_and(|d| d.count > 0);
            let picked = self
                .at(up, name_of(&path))
                .is_some_and(|n| pick(n) && !(matches!(n.kind, Kind::Dir) && full(n)));
            if picked && let Some(n) = self.take(&path) {
                out.push(n);
                if parent_of(&path) != parent {
                    parent = String::from(parent_of(&path));
                    let now = (self.clock)();
                    if let Some((dir, name)) = self.place(&parent)
                        && let Some(p) = self.at_mut(dir, &name)
                    {
                        p.times = Times::at(now);
                    }
                }
            }
            *at = Some(path);
        }
        if !more {
            *at = None;
        }
        (out, more)
    }

    /// Узлов под `/tmp` (глазами текущего поколения) вне областей, не
    /// больше [`TMP_NODES_MAX`] + 1 — дальше не считаются.
    fn tmp_nodes(&self) -> usize {
        let dir = self.raw("/tmp").and_then(|n| self.dirs.get(&n.ino));
        let count = dir.map_or(0, |d| d.count as usize);
        if count < TMP_NODES_MAX || self.areas.is_empty() {
            return count;
        }
        self.walk_raw("/tmp")
            .into_iter()
            .flatten()
            .filter(|(path, _)| self.area_of(&self.raw_key(Cow::Borrowed(path))).is_none())
            .take(TMP_NODES_MAX + 1)
            .count()
    }

    /// Имена и узлы в каталоге `dir` (канонический путь); чужого кода в
    /// списке нет.
    pub fn list(&self, dir: &str) -> Vec<(String, Node<'d, F>)> {
        let top = if dir == "/" { "" } else { dir };
        let raw = self.bound(dir);
        let mut out: Vec<(String, Node<'d, F>)> = self
            .children(&raw)
            .filter(|(name, _)| {
                self.binds.as_ref().is_none_or(|v| {
                    v.foreign.is_empty() || !v.hides(&alloc::format!("{top}/{name}"))
                })
            })
            .map(|(name, n)| (name.to_string(), n.clone()))
            .collect();
        // Общие поддеревья — среди остальных имён.
        if self.shared.iter().any(|s| parent_of(s) == raw) {
            out.sort_by(|a, b| a.0.cmp(&b.0));
        }
        out
    }

    fn has_children(&self, raw: &str) -> bool {
        self.children(raw).next().is_some()
    }

    /// Имена и узлы каталога по пути в дереве (без подмен).
    fn children(&self, raw: &str) -> impl Iterator<Item = (&str, &Node<'d, F>)> {
        let dir = self.raw(raw).filter(|n| matches!(n.kind, Kind::Dir));
        let own = dir.map(|n| self.kids(n.ino)).into_iter().flatten();
        let mounts = self.shared.iter().filter(move |s| parent_of(s) == raw);
        own.chain(mounts.filter_map(|s| Some((name_of(s), self.at(TOPS, s)?))))
    }

    /// Все узлы всех поколений: путь (у поколения 0 и общих поддеревьев) или
    /// путь с префиксом поколения. Каталог — раньше своего содержимого.
    pub fn iter(&self) -> impl Iterator<Item = (String, &Node<'d, F>)> {
        let gens = self.gens.iter().map(|&(g, _)| {
            let base = if g == 0 { String::new() } else { ns(g) };
            (ns(g), base)
        });
        let shared = self.shared.iter().map(|s| (s.clone(), s.clone()));
        gens.chain(shared)
            .filter_map(|(name, base)| Some((self.at(TOPS, &name)?, base)))
            .flat_map(|(top, base)| {
                let path = if base.starts_with('/') {
                    base.clone()
                } else {
                    alloc::format!("{base}/")
                };
                core::iter::once((path, top)).chain(self.walk(top.ino, &base))
            })
    }

    pub fn max_nodes(&self) -> usize {
        self.max_nodes
    }
}
