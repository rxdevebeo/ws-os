//! Дерево файлов WS-OS: архив rootfs (cpio newc) и файлы, созданные
//! программами (tmpfs).
//!
//! Узлы хранятся по каноническому пути (`BTreeMap`), каталог — префикс.
//! Содержимое файла в памяти — тип `F` ядра (страницы в кадрах физической
//! памяти, `kernel/src/fs.rs`); крейт знает о нём только длину ([`FileData`]).
//! Рост дерева спрашивает разрешение у ядра ([`Tree::new`], `heap`): отказ —
//! `ENOSPC`, а не паника кучи.
//!
//! Поколения (этап 15, сине-зелёная подмена): у каждого поколения выпуска
//! своё дерево — база и слой приложения, свой `/tmp`, — а общие поддеревья
//! (том `/data`, [`Tree::set_shared`]) одни на всех. Всё в одной карте: ключ
//! узла поколения 0 — сам путь, поколения `g > 0` — путь с префиксом
//! `"\x01" + g`; ключ общего узла — путь у любого поколения. Методы смотрят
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
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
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

/// Содержимое файла в памяти: крейту нужна только длина.
#[allow(clippy::len_without_is_empty)]
pub trait FileData {
    fn len(&self) -> u64;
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
    /// Права и тип (st_mode).
    pub mode: u32,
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

pub struct Tree<'d, F> {
    nodes: BTreeMap<String, Node<'d, F>>,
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
    /// Списку не хватило кучи: смотреть всё поддерево.
    pub all: bool,
}

/// Счёт имён области программы (`/data/.apps/ИМЯ`, `/tmp/.apps/ИМЯ`).
struct Area {
    /// Префикс ключей узлов, с `/` на конце.
    prefix: String,
    /// Занято, в единицах [`weight`].
    used: usize,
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

/// Сколько единиц счёта занимает имя: путь и цель ссылки копируются в кучу
/// ядра при каждой фиксации тома, и путь в 4 КиБ стоит ей как шестнадцать
/// коротких. Иначе область в пределах числа имён отнимала бы кучу у фиксации
/// всех.
fn weight<F>(key_len: usize, kind: &Kind<'_, F>) -> usize {
    let target = match kind {
        Kind::Symlink(t) => t.len(),
        _ => 0,
    };
    1 + (key_len + target) / NAME_UNIT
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

/// Путь требует каталога: в конце `/` или `/.`. [`normalize`] это теряет, а
/// программы на это полагаются: `x.php/` — не файл `x.php` (`ENOTDIR`).
pub fn wants_dir(path: &str) -> bool {
    path == "." || path.ends_with('/') || path.ends_with("/.")
}

/// Абсолютный путь без `.`, `..` и лишних `/` (символьные ссылки не раскрываются).
pub fn normalize(cwd: &str, path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let full = if path.starts_with('/') { path } else { cwd };
    let rest = if path.starts_with('/') { "" } else { path };
    for comp in full.split('/').chain(rest.split('/')) {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    out
}

/// Архивы cpio newc по порядку, разобранные в узлы ещё вне дерева: десятки
/// тысяч файлов за один раз останавливали бы ядро на доли секунды.
/// Разбор — [`Growth::read`], перенос в дерево — [`Tree::graft`].
pub struct Growth<'d, F> {
    layers: Vec<&'d [u8]>,
    /// Очередной архив и место в нём.
    layer: usize,
    pos: usize,
    nodes: BTreeMap<String, Node<'d, F>>,
    ino: u64,
    /// Прибавка к номерам узлов в дереве; есть — перенос начат.
    base: Option<u64>,
    pub stats: CpioStats,
}

impl<'d, F: FileData> Growth<'d, F> {
    pub fn new(layers: &[&'d [u8]]) -> Self {
        let mut g = Growth {
            layers: layers.to_vec(),
            layer: 0,
            pos: 0,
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
        let (nodes, ino, stats) = (&mut self.nodes, &mut self.ino, &mut self.stats);
        if !Self::add_layer(nodes, ino, stats, cpio, &mut self.pos, count) {
            self.layer += 1;
            self.pos = 0;
        }
        true
    }

    /// Архив cpio newc поверх узлов `nodes`: не больше `count` записей с места
    /// `pos`. `true` — архив не кончился.
    fn add_layer(
        nodes: &mut BTreeMap<String, Node<'d, F>>,
        ino: &mut u64,
        stats: &mut CpioStats,
        cpio: &'d [u8],
        pos: &mut usize,
        count: usize,
    ) -> bool {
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
            let times = Times::at(i64::from(field(5)) * 1_000_000_000);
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
        let mut g = Growth::new(layers);
        while g.read(usize::MAX) {}
        let Growth {
            nodes, ino, stats, ..
        } = g;
        let max_nodes = nodes.len() + created;
        let gens = alloc::vec![(0, nodes.len())];
        (
            Tree {
                nodes,
                next_ino: ino + 1,
                max_nodes,
                heap,
                spare: (usize::MAX, || 0),
                clock: || 0,
                shared: Vec::new(),
                generation: 0,
                gens,
                binds: None,
                areas: Vec::new(),
                log: None,
            },
            stats,
        )
    }

    /// Поддерево `path` — общее у всех поколений (том). Задаётся до
    /// [`Tree::add_generation`]: узлы под ним в архивах поколений
    /// пропускаются.
    pub fn set_shared(&mut self, path: &str) {
        if !self.shared.iter().any(|s| s == path) {
            self.shared.push(String::from(path));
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

    /// Путь в дереве для пути программы `path` (подмена, если есть).
    fn bound<'p>(&self, path: &'p str) -> Cow<'p, str> {
        if let Some(binds) = &self.binds {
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
    fn node(&self, path: &str) -> Option<&Node<'d, F>> {
        if self.hides(path) {
            return None;
        }
        self.nodes.get(&*self.key(path))
    }

    fn hides(&self, path: &str) -> bool {
        self.binds.as_ref().is_some_and(|v| v.hides(path))
    }

    /// Ключ узла по пути в дереве (без подмен) глазами текущего поколения.
    fn raw_key<'p>(&self, path: Cow<'p, str>) -> Cow<'p, str> {
        if self.generation == 0 || self.is_shared(&path) {
            path
        } else {
            let mut k = ns(self.generation);
            k.push_str(&path);
            Cow::Owned(k)
        }
    }

    /// Ключ узла `path` (путь программы) глазами текущего поколения.
    fn key<'p>(&self, path: &'p str) -> Cow<'p, str> {
        self.raw_key(self.bound(path))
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
        let prefix = ns(generation);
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
            let mut k = prefix.clone();
            k.push_str(&path);
            self.nodes.insert(k, node);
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
        if generation == 0 {
            let shared = core::mem::take(&mut self.shared);
            self.nodes
                .retain(|k, _| !k.starts_with('/') || shared.iter().any(|s| under(k, s)));
            self.shared = shared;
        } else {
            let prefix = ns(generation);
            let keys: Vec<String> = self
                .nodes
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                self.nodes.remove(&k);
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
        if path.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        let start = normalize(cwd, path);
        let mut dir = wants_dir(path);
        // Компоненты разбираются по одному, ссылки раскрываются по пути.
        let mut comps: Vec<String> = start
            .split('/')
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect();
        comps.reverse();
        let mut current = String::from("/");
        let mut links = 0;
        while let Some(comp) = comps.pop() {
            let last = comps.is_empty();
            let candidate = normalize(&current, &comp);
            let node = self.node(&candidate).ok_or(-ENOENT)?;
            match &node.kind {
                Kind::Symlink(target) if !last || follow => {
                    dir |= last && wants_dir(target);
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(-ELOOP);
                    }
                    let target_path = normalize(&current, target);
                    if target_path.len() + comps.iter().map(|c| c.len() + 1).sum::<usize>()
                        > PATH_MAX
                    {
                        return Err(-ENAMETOOLONG);
                    }
                    comps.extend(
                        target_path
                            .split('/')
                            .filter(|c| !c.is_empty())
                            .rev()
                            .map(String::from),
                    );
                    current = String::from("/");
                }
                Kind::Dir => current = candidate,
                _ if !last => return Err(-ENOTDIR),
                _ => current = candidate,
            }
        }
        let node = self.node(&current).ok_or(-ENOENT)?.clone();
        if dir && !matches!(node.kind, Kind::Dir) {
            return Err(-ENOTDIR);
        }
        Ok((current, node))
    }

    /// Путь в поддереве `mount`, узлов которого в дереве нет (`/files`), если
    /// к нему ведут ссылки пути `path`: каталог выпуска может указывать туда.
    /// `None` — путь остаётся в дереве. `follow` — как у [`Tree::lookup`].
    pub fn enters(&self, path: &str, mount: &str, follow: bool) -> Option<String> {
        let mut rest = normalize("/", path);
        for _ in 0..=MAX_LINKS {
            if under(&rest, mount) {
                return Some(rest);
            }
            // Первая ссылка пути; без неё путь из дерева не выйдет.
            let ends = rest
                .match_indices('/')
                .map(|(i, _)| i)
                .skip(1)
                .chain([rest.len()]);
            let (end, target) = ends
                .filter(|&end| follow || end < rest.len())
                .map_while(|end| Some((end, self.node(&rest[..end])?)))
                .find_map(|(end, n)| match &n.kind {
                    Kind::Symlink(target) => Some((end, target)),
                    _ => None,
                })?;
            let next = normalize(parent_of(&rest[..end]), target);
            rest = normalize("/", &alloc::format!("{next}{}", &rest[end..]));
            if rest.len() > PATH_MAX {
                return None;
            }
        }
        None
    }

    /// Путь для нового узла `path` (относительно `cwd`): родитель должен быть
    /// каталогом (символьные ссылки в нём раскрываются), имя — последний
    /// компонент. Возвращает канонический путь нового узла.
    pub fn new_path(&self, cwd: &str, path: &str) -> Result<String, i64> {
        if path.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        let full = normalize(cwd, path);
        if full == "/" {
            return Err(-EBUSY);
        }
        let name = full.rsplit('/').next().unwrap_or("");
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
        for _ in 0..=MAX_LINKS {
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
                let used = self
                    .nodes
                    .range(prefix.clone()..)
                    .take_while(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, n)| weight(k.len(), &n.kind))
                    .sum();
                self.areas.push(Area {
                    prefix,
                    used,
                    base: used,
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
            .map(|a| (a.used, a.limit))
    }

    /// Сколько кучи область `dir` (путь глазами ядра) обязана оставить,
    /// создавая имя; 0 — область небольшая.
    pub fn area_spare(&self, dir: &str) -> u64 {
        self.spare_for(&alloc::format!("{}/", self.raw_key(Cow::Borrowed(dir))))
    }

    fn area_of(&self, key: &str) -> Option<usize> {
        self.areas.iter().position(|a| key.starts_with(&a.prefix))
    }

    /// Сколько кучи оставить, создавая имя `key`. Область, где имён не больше
    /// обычного, берёт общий остаток. Большая оставляет долю соседям и место
    /// под фиксацию всего незаписанного: иначе она откажет, и не только ей.
    fn spare_for(&self, key: &str) -> u64 {
        let (usual, spare) = self.spare;
        let area = self.binds.as_ref().and_then(|_| self.area_of(key));
        if area.is_none_or(|i| self.areas[i].used <= usual) {
            return 0;
        }
        let waiting = self.log.as_ref().map_or(0, |(_, c)| c.paths.len() as u64);
        spare() + waiting * COMMIT_HEAP
    }

    /// `usual` — столько имён области не ограничены; `spare` — сколько байт
    /// кучи оставляют соседям те, у кого больше.
    pub fn set_spare(&mut self, usual: usize, spare: fn() -> u64) {
        self.spare = (usual, spare);
    }

    /// Помещаются ли в область ключа `key` ещё `more` единиц имён.
    fn area_allows(&self, key: &str, more: usize) -> bool {
        self.binds.is_none()
            || self
                .area_of(key)
                .is_none_or(|i| self.areas[i].used.saturating_add(more) <= self.areas[i].limit)
    }

    /// Дальше помнить изменения имён под `path` (общее поддерево): фиксация
    /// тома смотрит только их, а не все имена.
    pub fn watch(&mut self, path: &str) {
        self.log = Some((String::from(path), Changes::default()));
    }

    /// Имена, изменённые с прошлого вызова.
    pub fn take_changes(&mut self) -> Changes {
        let log = self.log.as_mut();
        log.map(|l| core::mem::take(&mut l.1)).unwrap_or_default()
    }

    /// Возвращает взятое [`Tree::take_changes`]: записать не удалось.
    pub fn restore_changes(&mut self, old: Changes) {
        if let Some((_, c)) = &mut self.log {
            c.all |= old.all;
            c.paths.extend(old.paths);
        }
    }

    fn note(&mut self, key: &str) {
        let Some((top, c)) = &mut self.log else {
            return;
        };
        if c.all || !under(key, top) || c.paths.contains(key) {
            return;
        }
        if (self.heap)(key.len() as u64 + 128) {
            c.paths.insert(String::from(key));
        } else {
            c.all = true;
            c.paths.clear();
        }
    }

    /// Узел по каноническому пути; ссылки не раскрываются.
    pub fn get(&self, path: &str) -> Option<&Node<'d, F>> {
        self.node(path)
    }

    /// Кладёт узел по ключу и ведёт счёт области.
    fn put(&mut self, key: String, node: Node<'d, F>) {
        self.note(&key);
        let area = self
            .area_of(&key)
            .map(|i| (i, weight(key.len(), &node.kind)));
        if self.nodes.insert(key, node).is_none()
            && let Some((i, w)) = area
        {
            self.areas[i].used += w;
        }
    }

    /// Снимает узел по ключу и ведёт счёт области.
    fn take(&mut self, key: &str) -> Option<Node<'d, F>> {
        let node = self.nodes.remove(key)?;
        self.note(key);
        if let Some(i) = self.area_of(key) {
            self.areas[i].used -= weight(key.len(), &node.kind);
        }
        Some(node)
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

    /// Метки узла (utimensat, загрузка тома).
    pub fn set_times(&mut self, path: &str, times: Times) {
        let key = self.key(path).into_owned();
        if let Some(n) = self.nodes.get_mut(&key) {
            n.times = times;
            self.note(&key);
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
        let in_tmp = self.bound(&path).starts_with("/tmp/");
        let user_path = path;
        let path = self.key(&user_path).into_owned();
        if self.nodes.contains_key(&path) {
            return Err(-EEXIST);
        }
        let target = match &kind {
            Kind::Symlink(t) => t.len(),
            _ => 0,
        };
        let bytes = (path.len() + target) as u64 + 256 + self.spare_for(&path);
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
        if !self.area_allows(&path, weight(path.len(), &kind)) {
            return Err(-ENOSPC);
        }
        self.next_ino += 1;
        let node = Node {
            kind,
            mode,
            ino: self.next_ino,
            times: Times::at((self.clock)()),
        };
        self.put(path, node.clone());
        self.touch_parent(&user_path);
        Ok(node)
    }

    /// Заменяет узел по каноническому пути (запись в файл архива, chmod).
    pub fn replace(&mut self, path: &str, node: Node<'d, F>) {
        let key = self.key(path).into_owned();
        if let Some(n) = self.nodes.get_mut(&key) {
            *n = node;
            self.note(&key);
        }
    }

    /// Удаляет файл или ссылку (`dir == false`) либо пустой каталог.
    pub fn remove(&mut self, path: &str, dir: bool) -> Result<(), i64> {
        let key = self.key(path).into_owned();
        let node = self.nodes.get(&key).ok_or(-ENOENT)?;
        match (&node.kind, dir) {
            (Kind::Dir, false) => return Err(-EISDIR),
            (Kind::Dir, true) => {
                if path == "/" || self.is_mount(path) {
                    return Err(-EBUSY);
                }
                if self.has_children(path) {
                    return Err(-ENOTEMPTY);
                }
            }
            (_, true) => return Err(-ENOTDIR),
            _ => {}
        }
        self.take(&key);
        self.touch_parent(path);
        Ok(())
    }

    /// Переименование (канонические пути; родитель `to` проверен
    /// `new_path`). Существующая цель заменяется, если она того же типа
    /// (каталог — только пустой); каталог переносится вместе с содержимым.
    pub fn rename(&mut self, from: &str, to: &str, noreplace: bool) -> Result<(), i64> {
        if from == to {
            return Ok(());
        }
        // Корень тома — точка монтирования: перенос забрал бы данные из тома.
        if from == "/" || to == "/" || self.is_mount(from) || self.is_mount(to) {
            return Err(-EBUSY);
        }
        let (kf, kt) = (self.key(from).into_owned(), self.key(to).into_owned());
        let node = self.nodes.get(&kf).ok_or(-ENOENT)?.clone();
        let is_dir = matches!(node.kind, Kind::Dir);
        if is_dir && to.starts_with(from) && to.as_bytes().get(from.len()) == Some(&b'/') {
            return Err(-EINVAL); // в собственный подкаталог
        }
        // Перенесённые пути — не длиннее PATH_MAX, и куча под новые ключи
        // есть: до изменения дерева. Иначе путь длиннее предела, которого
        // не создать иначе, навсегда ломал фиксацию тома (аудит 2026-12-16,
        // H8).
        if to.len() > PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        let mut moved_keys: Vec<String> = Vec::new();
        // Насколько длиннее станут имена в счёте области: перенос каталога
        // под длинное имя удлиняет все пути в нём.
        let mut grown = weight(kt.len(), &node.kind).saturating_sub(weight(kf.len(), &node.kind));
        if is_dir {
            let prefix = alloc::format!("{kf}/");
            let mut bytes = 0u64;
            for (k, n) in self
                .nodes
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                if to.len() + (k.len() - kf.len()) > PATH_MAX {
                    return Err(-ENAMETOOLONG);
                }
                bytes += (to.len() + k.len() + 64) as u64;
                let new = kt.len() + (k.len() - kf.len());
                grown += weight(new, &n.kind).saturating_sub(weight(k.len(), &n.kind));
                moved_keys.push(k.clone());
            }
            if !(self.heap)(bytes) {
                return Err(-ENOMEM);
            }
        }
        if grown > 0 && !self.area_allows(&kt, grown) {
            return Err(-ENOSPC);
        }
        if let Some(target) = self.nodes.get(&kt) {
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
                (true, true) if self.has_children(to) => return Err(-ENOTEMPTY),
                _ => {}
            }
            self.take(&kt);
        }
        if is_dir {
            // Ключи содержимого — глазами поколения: перенос между общим
            // поддеревом и файлами поколения меняет и префикс ключа.
            for k in moved_keys {
                if let Some(n) = self.take(&k) {
                    let path = alloc::format!("{to}{}", &k[kf.len()..]);
                    let key = self.key(&path).into_owned();
                    self.put(key, n);
                }
            }
        }
        self.take(&kf);
        self.put(kt, node);
        self.touch_parent(from);
        self.touch_parent(to);
        Ok(())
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
        let key = self.key(from).into_owned();
        let prefix = alloc::format!("{key}/");
        let start = match at.take() {
            Some(last) => Bound::Excluded(last),
            None => {
                self.insert(String::from(to), Kind::Dir, top.mode)?;
                Bound::Included(prefix.clone())
            }
        };
        let inside: Vec<(String, Node<'d, F>)> = self
            .nodes
            .range((start, Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&prefix))
            .take(max)
            .map(|(k, n)| (k.clone(), n.clone()))
            .collect();
        if inside.len() == max {
            *at = inside.last().map(|(k, _)| k.clone());
        }
        let target = self.key(to).into_owned();
        if let Some(i) = self.area_of(&target)
            && self.areas[i].limit != usize::MAX
        {
            let grown = |k: &str, n: &Node<'d, F>| {
                weight(k.len() - key.len() + target.len(), &n.kind)
            };
            let more = inside.iter().map(|(k, n)| grown(k, n)).sum::<usize>();
            let a = &mut self.areas[i];
            a.limit = a.limit.saturating_add(more);
            a.extra += more;
            self.max_nodes = self.max_nodes.saturating_add(more);
        }
        for (k, n) in inside {
            let path = alloc::format!("{to}{}", &k[key.len()..]);
            let dir = matches!(n.kind, Kind::Dir);
            self.insert(path.clone(), n.kind, n.mode)?;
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
        let key = self.key(dir).into_owned();
        let prefix = alloc::format!("{key}/");
        let inside: Vec<String> = self
            .nodes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in inside {
            self.take(&k);
        }
        self.take(&key);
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
        let key = self.raw_key(Cow::Borrowed(dir)).into_owned();
        let prefix = if key.ends_with('/') {
            key
        } else {
            alloc::format!("{key}/")
        };
        // Первый ключ после всех `prefix…`: `0` в ASCII идёт сразу за `/`.
        let mut end = at
            .take()
            .unwrap_or_else(|| alloc::format!("{}0", &prefix[..prefix.len() - 1]));
        let mut out = Vec::new();
        let mut parent = String::new();
        let mut more = true;
        for _ in 0..seen {
            if out.len() >= gone {
                break;
            }
            let from = Bound::Excluded(prefix.as_str());
            let Some((k, n)) = self
                .nodes
                .range::<str, _>((from, Bound::Excluded(end.as_str())))
                .next_back()
            else {
                more = false;
                break;
            };
            let mut inner = self.shared.iter().filter(|s| s.starts_with(&prefix));
            if let Some(top) = inner.find(|s| under(k, s)) {
                // Общее поддерево — целиком мимо: в `/data` много имён.
                end = if k == top {
                    k.clone()
                } else {
                    alloc::format!("{top}/")
                };
                continue;
            }
            let picked = pick(n);
            end = k.clone();
            if picked && let Some(n) = self.take(&end) {
                out.push(n);
                if parent_of(&end) != parent {
                    parent = String::from(parent_of(&end));
                    let now = (self.clock)();
                    if let Some(p) = self.nodes.get_mut(&parent) {
                        p.times = Times::at(now);
                    }
                }
            }
        }
        *at = more.then_some(end);
        (out, more)
    }

    /// Узлов под `/tmp` (глазами текущего поколения) вне областей, не
    /// больше [`TMP_NODES_MAX`] + 1 — дальше не считаются.
    fn tmp_nodes(&self) -> usize {
        let prefix = alloc::format!("{}/", self.raw_key(Cow::Borrowed("/tmp")));
        self.nodes
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(k, _)| self.area_of(k).is_none())
            .take(TMP_NODES_MAX + 1)
            .count()
    }

    /// Имена и узлы в каталоге `dir` (канонический путь); чужого кода в
    /// списке нет.
    pub fn list(&self, dir: &str) -> Vec<(String, Node<'d, F>)> {
        let top = if dir == "/" { "" } else { dir };
        self.children(dir)
            .filter(|(name, _)| {
                self.binds.as_ref().is_none_or(|v| {
                    v.foreign.is_empty() || !v.hides(&alloc::format!("{top}/{name}"))
                })
            })
            .map(|(name, n)| (name.to_string(), n.clone()))
            .collect()
    }

    fn has_children(&self, dir: &str) -> bool {
        self.children(dir).next().is_some()
    }

    fn children<'a>(&'a self, dir: &str) -> impl Iterator<Item = (&'a str, &'a Node<'d, F>)> + 'a
    where
        'd: 'a,
    {
        let key = self.key(dir);
        let prefix = if key.ends_with('/') {
            key.into_owned()
        } else {
            alloc::format!("{key}/")
        };
        let n = prefix.len();
        let own = self
            .nodes
            .range(prefix.clone()..)
            .take_while(move |(k, _)| k.starts_with(&prefix))
            .filter(move |(k, _)| k.len() > n && !k[n..].contains('/'))
            .map(move |(k, node)| (&k[n..], node));
        // Общие поддеревья прямо в `dir` у поколения `g > 0` (у поколения 0
        // их ключи и так в `own`).
        let dir = String::from(dir);
        let mounts = self
            .shared
            .iter()
            .filter(move |s| self.generation != 0 && parent_of(s) == dir && *s != "/")
            .filter_map(move |s| {
                let node = self.nodes.get(&*self.key(s))?;
                Some((s.rsplit('/').next().unwrap_or(""), node))
            });
        own.chain(mounts)
    }

    /// Все узлы всех поколений: ключ — путь (у поколения 0 и общих
    /// поддеревьев) или путь с префиксом поколения.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Node<'d, F>)> {
        self.nodes.iter().map(|(k, n)| (k.as_str(), n))
    }

    pub fn max_nodes(&self) -> usize {
        self.max_nodes
    }
}
