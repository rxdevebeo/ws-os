//! Файловые дескрипторы процесса и файловые системные вызовы.
//!
//! Файлы — из дерева в памяти (`fs.rs`: архив rootfs и всё, что записали
//! программы; файл в памяти открывается как `FileKind::Mem`) и синтетические:
//! `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/proc/self/maps`,
//! `/proc/self/statm`, `/proc/self/stat`, `/proc/self/io`, `/proc/self/cgroup`, `/proc/self/exe` и
//! `/proc/self/fd/N` (ссылки),
//! `/proc/sys/vm/overcommit_memory`, `/sys/kernel/mm/transparent_hugepage/enabled`,
//! `/proc/cpuinfo`, `/proc/meminfo`; `/etc/resolv.conf` (DNS-серверы из DHCP),
//! `/etc/hosts`, `/etc/passwd` и `/etc/group`, если их нет в rootfs. Их содержимое строится при открытии.
//! Дескрипторы 0, 1, 2: stdin пуст (EOF), stdout и stderr — в лог ядра.

use super::copied::Copied;
use super::socket::Fifo;
use super::{Stream, Thread, changes, stored};
use crate::fs::{self, Kind, Node, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK};
use crate::memory::try_zeroed as buffer;
use crate::sync::{AsyncGuard, AsyncLock, IrqMutex};
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

pub const EBADF: i64 = 9;
pub const EFAULT: i64 = 14;
pub const EINVAL: i64 = 22;
pub const EIO: i64 = 5;
pub const EMFILE: i64 = 24;
pub const ENOTTY: i64 = 25;
pub const ESPIPE: i64 = 29;
pub const EACCES: i64 = 13;
/// Ссылка между устройствами: `/tmp` — отдельная «файловая система».
const EXDEV: i64 = 18;
const ENOMEM: i64 = 12;
const EPERM: i64 = 1;
pub const ENODEV: i64 = 19;
pub const EAGAIN: i64 = 11;
pub const O_NONBLOCK: u32 = 0o4000;

/// Содержимое файла: срез ramdisk или построенные данные.
#[derive(Clone)]
pub enum Data {
    Static(&'static [u8]),
    /// Текст, который ядро составило при открытии.
    Owned(Arc<Held<Vec<u8>>>),
    Secret(Arc<SecretData>),
    /// Ключи TLS для терминатора: затираются при закрытии, в журнал чтения
    /// секретов не идут.
    Keys(Arc<Held<wsos_vault::Zeroizing<String>>>),
    /// Файл выпуска, который шлёт процесс HTTP: держит поколение.
    Asset(Arc<crate::assets::Body>),
}

/// Копия в куче ядра, записанная на процесс, который открыл файл. Её держит и
/// отображение (`mmap`) после `close`, поэтому предел дескрипторов её не
/// ограничивает: без записи программа забирала бы всю кучу ядра.
pub struct Held<T> {
    value: T,
    _heap: super::budget::Charge,
}

impl<T> Held<T> {
    /// `bytes` — сколько кучи занимает `value`; `ENOMEM` — не помещается в
    /// предел процесса.
    fn new(t: &Thread, value: T, bytes: usize) -> Result<Arc<Self>, i64> {
        let heap = charge(t, bytes)?;
        Ok(Arc::new(Self { value, _heap: heap }))
    }
}

/// `OpenFile`, `Held` и короткий путь.
const FILE_HEAP: usize = 512;

/// Запись `bytes` и самого открытого файла на процесс.
fn charge(t: &Thread, bytes: usize) -> Result<super::budget::Charge, i64> {
    t.proc
        .heap
        .charge((bytes + FILE_HEAP) as u64)
        .ok_or(-ENOMEM)
}

fn owned(t: &Thread, bytes: Vec<u8>) -> Result<FileKind, i64> {
    let size = bytes.capacity();
    Ok(FileKind::Data(Data::Owned(Held::new(t, bytes, size)?)))
}

pub struct SecretData {
    /// Затирается при закрытии последнего дескриптора (аудит 2026-12-14,
    /// п. 3.5): копия секрета не остаётся в куче ядра.
    value: wsos_vault::Zeroizing<Vec<u8>>,
    /// Общий флаг для dup и для разных способов передачи из одного открытия.
    read_reported: AtomicBool,
    _heap: super::budget::Charge,
}

impl Data {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Data::Static(s) => s,
            Data::Owned(v) => &v.value,
            Data::Secret(s) => &s.value,
            Data::Keys(s) => s.value.as_bytes(),
            Data::Asset(a) => (**a).as_ref(),
        }
    }
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return e,
        }
    };
}

// Значение живёт только внутри `Arc<OpenFile>` и не копируется: отдельная
// память под сокет стоила бы ещё одного обращения на каждый вызов.
#[allow(clippy::large_enum_variant)]
pub enum FileKind {
    Stdin,
    /// stdout или stderr: вывод в лог.
    Log(Stream),
    Null,
    Zero,
    Random,
    Data(Data),
    /// Файл в памяти (tmpfs), открытый на чтение или запись.
    Mem(Arc<fs::MemFile>),
    Dir(Seen),
    EventFd(super::poll::EventFd),
    TimerFd(super::timerfd::TimerFd),
    Inotify(super::inotify::Inotify),
    Epoll(super::poll::Epoll),
    Socket(super::socket::Socket),
    /// Запись управляющего процесса в `/sys/wsos` (этап 8, `tuning.rs`).
    Sys(SysFile),
    /// Файл хранилища `/files` (`stored.rs`): на чтение, недописанный, каталог.
    Stored(crate::filestore::Reader),
    Draft(Arc<crate::filestore::Writer>),
    StoreDir(stored::Dir),
    /// Каталог `/proc/self/fd`: свои открытые дескрипторы.
    Fds,
    /// Файл базы в `/db` (`dbfile.rs`).
    Db(crate::dbstore::Handle),
    /// События ядра процессу HTTP (`gateway::ring3`).
    Http(usize),
}

/// Последнее имя, отданное `getdents64`, и место после него. Следующая порция
/// начинается за этим именем: по одному номеру записи она повторила бы имена
/// или пропустила их, если в каталоге тем временем создали или удалили файл.
///
/// `moves` — при каком [`wsos_tmpfs::dir_moves`] каталог лежал по пути
/// дескриптора: пока оно то же, искать его заново не нужно. 0 — не проверяли.
///
/// `meta` — права и метки, общие для всех, кто каталог открыл: удалённого в
/// дереве нет, а дескрипторы показывают их и меняют.
pub struct Seen {
    name: IrqMutex<Option<(u64, Box<str>)>>,
    moves: AtomicU64,
    meta: Arc<DirMeta>,
}

impl Seen {
    /// Каталог `node`, найденный в дереве.
    pub fn new(node: &Node) -> Self {
        Self::of(DirMeta::of(node.ino, node.mode(), node.times))
    }

    fn of(meta: Arc<DirMeta>) -> Self {
        Self {
            name: IrqMutex::new("dir place", None),
            moves: AtomicU64::new(0),
            meta,
        }
    }

    /// То же, пока дерево ещё заперто.
    pub fn found(node: &Node) -> Self {
        let seen = Self::new(node);
        seen.moves.store(wsos_tmpfs::dir_moves(), Ordering::Relaxed);
        seen
    }

    /// Тот же каталог для другого открытия.
    fn again(&self) -> Self {
        let seen = Self::of(self.meta.clone());
        seen.moves.store(self.moves.load(Ordering::Relaxed), Ordering::Relaxed);
        seen
    }

    /// Права и метки каталога; `now` — его узел, `None` — его уже удалили.
    pub fn meta(&self, now: Option<&Node>) -> (u32, fs::Times) {
        if let Some(node) = now {
            self.meta.set(node.mode(), node.times);
        }
        self.meta.get()
    }

    fn at(&self, pos: u64) -> Option<Box<str>> {
        let seen = self.name.lock();
        seen.as_ref().filter(|s| s.0 == pos).map(|s| s.1.clone())
    }

    pub fn set(&self, pos: u64, name: Option<Box<str>>) {
        *self.name.lock() = name.map(|n| (pos, n));
    }
}

/// Права и метки открытого каталога, последние известные.
struct DirMeta {
    ino: u64,
    mode: AtomicU32,
    times: [AtomicI64; 2],
}

/// Открытые каталоги по номеру узла.
static DIRS: IrqMutex<BTreeMap<u64, Weak<DirMeta>>> = IrqMutex::new("open dirs", BTreeMap::new());

impl DirMeta {
    /// Одни на все открытия каталога.
    fn of(ino: u64, mode: u32, times: fs::Times) -> Arc<Self> {
        let mut dirs = DIRS.lock();
        if let Some(meta) = dirs.get(&ino).and_then(Weak::upgrade) {
            return meta;
        }
        let meta = Arc::new(Self {
            ino,
            mode: AtomicU32::new(mode),
            times: [times.mtime, times.ctime].map(AtomicI64::new),
        });
        dirs.insert(ino, Arc::downgrade(&meta));
        meta
    }

    fn set(&self, mode: u32, times: fs::Times) {
        self.mode.store(mode, Ordering::Relaxed);
        self.times[0].store(times.mtime, Ordering::Relaxed);
        self.times[1].store(times.ctime, Ordering::Relaxed);
    }

    fn get(&self) -> (u32, fs::Times) {
        let [mtime, ctime] = self.times.each_ref().map(|t| t.load(Ordering::Relaxed));
        (self.mode.load(Ordering::Relaxed), fs::Times { mtime, ctime })
    }
}

impl Drop for DirMeta {
    fn drop(&mut self) {
        let mut dirs = DIRS.lock();
        // Каталог уже могли открыть снова: запись тогда не наша.
        if dirs.get(&self.ino).is_some_and(|w| core::ptr::eq(w.as_ptr(), self)) {
            dirs.remove(&self.ino);
        }
    }
}

/// Каталог `node` удалён: кто его ещё держит, увидит последние права и метки.
fn dir_removed(node: &Node) {
    let open = DIRS.lock().get(&node.ino).and_then(Weak::upgrade);
    if let Some(meta) = open {
        meta.set(node.mode(), node.times);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SysFile {
    Params,
    Forecast,
    Heartbeat,
    /// Инвалидация кэша ответов (этап 9, `respcache.rs`).
    Cache,
    /// Решения по адресам (этап 5, `net/filter.rs`).
    Bans,
    /// Пакет от клиента ACME (этап 14, `acme.rs`).
    Acme,
    /// Что шлюз исходящего HTTP уже отправил из лога (`notify.rs`).
    Notify,
    /// Ответы и предупреждения шлюза (`out.rs`).
    Out,
}

pub struct OpenFile {
    /// Номер открытия, не повторяется: владелец `flock` и OFD-блокировок.
    /// Адрес не годится — перед закрытием файл вынимают из `Arc`
    /// (`fast::release`), и блокировка осталась бы навсегда.
    pub id: u64,
    pub kind: FileKind,
    /// Позиция: общая для дескрипторов, полученных dup (как в Linux).
    pub pos: IrqMutex<u64>,
    /// Очередь вызовов с общей позицией: у вызова из нескольких порций между
    /// ними позицию не двигает никто (`syscall::write_file`, `read_file`).
    pub turn: AsyncLock,
    /// Канонический путь при открытии (для fstat, getdents64, /proc/self/fd).
    pub path: String,
    /// Номер каталога, в котором файл лежал: каталог могли перенести. 0 — не
    /// известен.
    pub dir: u64,
    /// Вид и права при открытии.
    mode: u32,
    pub ino: u64,
    /// Флаги open (O_NONBLOCK и O_APPEND меняет fcntl F_SETFL, O_NONBLOCK — и
    /// ioctl FIONBIO).
    pub flags: AtomicU32,
    /// Сколько дескрипторов на него указывает: с последним из них снимаются
    /// подписки epoll ([`forget_in_epoll`]).
    fds: AtomicU32,
}

fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        super::locks::released(self.id);
        if let FileKind::Draft(w) = &self.kind {
            stored::released(w);
        }
    }
}

impl OpenFile {
    /// Дескрипторов на файл больше нет: новых вызовов с ним не будет.
    pub fn unreferenced(&self) -> bool {
        self.fds.load(Ordering::Relaxed) == 0
    }

    pub fn nonblocking(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & O_NONBLOCK != 0
    }

    /// Можно ли через этот дескриптор читать или (`write`) писать; `at` —
    /// с заданной позиции. Ошибки — как в Linux.
    pub fn check_access(&self, write: bool, at: bool) -> Result<(), i64> {
        let flags = self.flags.load(Ordering::Relaxed);
        if flags & O_PATH != 0 {
            return Err(-EBADF);
        }
        match &self.kind {
            FileKind::Mem(_)
            | FileKind::Data(_)
            | FileKind::Dir(_)
            | FileKind::Stored(_)
            | FileKind::Draft(_)
            | FileKind::StoreDir(_)
            | FileKind::Db(_) => {
                let denied = if write { 0 } else { 1 };
                if flags & O_ACCMODE as u32 == denied {
                    return Err(-EBADF);
                }
            }
            FileKind::Socket(_) if at => return Err(-ESPIPE),
            FileKind::Socket(s) => {
                let wrong = if write { Fifo::Read } else { Fifo::Write };
                if s.fifo() == wrong {
                    return Err(-EBADF);
                }
            }
            FileKind::EventFd(_) | FileKind::TimerFd(_) | FileKind::Inotify(_) | FileKind::Epoll(_) if at => {
                return Err(-ESPIPE);
            }
            _ => {}
        }
        Ok(())
    }

    pub fn mode(&self) -> u32 {
        match &self.kind {
            FileKind::Dir(seen) => seen.meta(None).0,
            _ => self.mode,
        }
    }

    /// Права файла в памяти; `None` — имени у него не было.
    fn mode_now(&self) -> Option<u32> {
        match &self.kind {
            FileKind::Mem(m) => m.names.mode(),
            _ => None,
        }
    }

    /// Имён у файла (`st_nlink`); без имён бывает только файл в памяти.
    pub fn links(&self) -> u32 {
        match &self.kind {
            FileKind::Mem(m) => m.names.links(),
            _ => 1,
        }
    }

    /// Файл дерева: каталог, файл выпуска или файл в памяти.
    pub fn is_plain(&self) -> bool {
        matches!(
            self.kind,
            FileKind::Mem(_) | FileKind::Dir(_) | FileKind::Data(Data::Static(_))
        )
    }

    /// Можно ли закрыть файл на ядре программы: закрывать нечего, кроме
    /// страниц, а их держит и дерево. Удалённый файл освобождает CPU 0.
    pub fn is_light(&self) -> bool {
        match &self.kind {
            FileKind::Mem(m) => Arc::strong_count(m) > 1,
            _ => self.is_plain(),
        }
    }

    /// `node`, найденный по пути файла без перехода по ссылке, — всё ещё он.
    pub fn is_node(&self, node: &Node) -> bool {
        match (&node.kind, &self.kind) {
            (Kind::Mem(now), FileKind::Mem(open)) => Arc::ptr_eq(now, open),
            (Kind::Symlink(_), _) | (Kind::Mem(_), _) | (_, FileKind::Mem(_)) => false,
            _ => true,
        }
    }

    fn secret_name(&self) -> Option<&str> {
        if matches!(self.kind, FileKind::Data(Data::Secret(_))) {
            self.path.strip_prefix("/run/secrets/")
        } else {
            None
        }
    }

    pub fn audit_secret_read(&self, proc: &super::Process, bytes: usize) {
        if bytes != 0
            && let FileKind::Data(Data::Secret(s)) = &self.kind
            && !s.read_reported.swap(true, Ordering::Relaxed)
        {
            crate::audit::vault_access(proc, "read", "ok", self.secret_name());
        }
    }

    pub fn audit_secret_mapping(&self, proc: &super::Process) {
        crate::audit::vault_access(proc, "map", "ok", self.secret_name());
    }
}

#[derive(Clone)]
struct Fd {
    file: Arc<OpenFile>,
    cloexec: bool,
}

pub struct FdTable {
    fds: Vec<Option<Fd>>,
    /// Номера дескрипторов с объектами epoll: `close` снимает подписки
    /// только в них, без обхода всей таблицы (закрытие соединения — на
    /// каждый запрос, и обход был заметной долей CPU 0). Меняется только в
    /// [`FdTable::set`].
    epolls: Vec<u32>,
    /// Куча процесса и записи на неё за дескрипторы, по их номерам
    /// ([`FdTable::cost`]).
    /// `None` — процесс HTTP: его таблицу ядро рассчитало само.
    heap: Option<Arc<super::budget::HeapBudget>>,
    charges: Vec<Option<super::budget::Charge>>,
    /// Номера, занятые под файлы, которые ещё открываются ([`Slot`]).
    claimed: Vec<u32>,
    /// Текущий каталог. Не строка: его могут перенести, а под прежним именем
    /// — создать другой.
    pub cwd: Arc<OpenFile>,
    /// Предел дескрипторов процесса (бюджет `fds` манифеста).
    pub limit: usize,
}

/// Неблокирующий сокет, который процессу открывает ядро.
pub fn nonblocking_socket(socket: super::socket::Socket) -> Arc<OpenFile> {
    let file = special(FileKind::Socket(socket), "socket:", S_IFSOCK | 0o777);
    file.flags.store(O_NONBLOCK, Ordering::Relaxed);
    file
}

/// Файл для процесса HTTP, открытый ядром.
pub fn served(kind: FileKind) -> Arc<OpenFile> {
    special(kind, "http:", S_IFREG | 0o400)
}

/// `close` на том ядре, где идёт поток: только для файлов, чьё закрытие не
/// трогает сеть (каналы и клиенты процесса HTTP). Блокировки файлов снимает
/// вызвавший.
pub fn close_now(proc: &super::Process, fd: u64) -> i64 {
    let (mut file, epolls) = {
        let mut files = proc.files.lock();
        let Some(file) = files.get(fd) else {
            return -EBADF;
        };
        files.close(fd);
        (file, files.epoll_files())
    };
    forget_in_epoll(&epolls, core::slice::from_mut(&mut file));
    0
}

/// `close` обычного файла ([`OpenFile::is_plain`]) на ядре программы: ссылки на
/// него и на объекты epoll отпускает вызвавший. `None` — закроет CPU 0.
pub fn close_plain(
    proc: &super::Process,
    fd: u64,
) -> Option<(Arc<OpenFile>, Vec<Arc<OpenFile>>)> {
    let (mut file, epolls) = {
        let mut files = proc.files.lock();
        let file = files.get(fd).filter(|f| f.is_plain())?;
        files.close(fd);
        (file, files.epoll_files())
    };
    // POSIX: закрытие любого дескриптора файла снимает блокировки процесса на нём.
    super::locks::closed(proc, &file);
    forget_in_epoll(&epolls, core::slice::from_mut(&mut file));
    Some((file, epolls))
}

/// Наибольший номер дескриптора + 1 (RLIMIT_NOFILE): граница ключа `fds`.
pub const MAX_FDS: usize = 4096;
/// Столько дескрипторов у процесса без записи на его кучу ядра: открытый файл
/// (кроме его данных) — расход ядра, ограниченный их числом. Остальные
/// записываются ([`FdTable::reserve`]), иначе `fds = 4096` вчетверо увеличил
/// бы то, что программа берёт у ядра сверх бюджета.
const FREE_FDS: usize = 1024;
/// Путь длиннее записывается и у них: до 4 КиБ на дескриптор.
const FREE_PATH: usize = 256;

fn special(kind: FileKind, path: &str, mode: u32) -> Arc<OpenFile> {
    opened(kind, path.to_string(), mode, 0, 0, 0)
}

/// Открытый файл: `ino` — его номер, `dir` — каталога, в котором он лежит.
fn opened(kind: FileKind, path: String, mode: u32, ino: u64, dir: u64, flags: u64) -> Arc<OpenFile> {
    Arc::new(OpenFile {
        id: next_id(),
        fds: AtomicU32::new(0),
        kind,
        pos: IrqMutex::new("file pos", 0),
        turn: AsyncLock::new("file position"),
        path,
        dir,
        mode,
        ino,
        flags: AtomicU32::new(flags as u32),
    })
}

/// Каталог, в котором программа начинает; `None` — такого нет.
pub fn first_dir(policy: &crate::apps::Policy) -> Option<Arc<OpenFile>> {
    // Процессы самого ядра (HTTP, SSH) — вне выпусков: файлов у них нет, и
    // каталог их — как удалённый.
    if policy.generation == u32::MAX {
        const MODE: u32 = S_IFDIR | 0o555;
        let seen = Seen::of(DirMeta::of(0, MODE, fs::Times::default()));
        return Some(opened(FileKind::Dir(seen), "/".into(), MODE, 0, 0, 0));
    }
    let found = fs::with_view(policy.generation, policy.binds.as_ref(), |tree| {
        tree.lookup("/", &policy.cwd, true)
    });
    let (path, node) = found.ok()?.ok()?;
    matches!(node.kind, Kind::Dir)
        .then(|| opened(FileKind::Dir(Seen::new(&node)), path, node.mode(), node.ino, 0, 0))
}

/// Номер дескриптора, занятый под файл до того, как `open` что-нибудь изменит:
/// отказ в номере уже после создания или усечения оставил бы программе
/// испорченный файл. Невыданный номер возвращается.
pub struct Slot {
    proc: Arc<super::Process>,
    fd: usize,
    cloexec: bool,
    path: Option<String>,
}

impl Slot {
    pub fn take(proc: &Arc<super::Process>, cloexec: bool) -> Result<Self, i64> {
        let mut files = proc.files.lock();
        let fd = files.free(0).ok_or(-EMFILE)?;
        files.claimed.try_reserve(1).map_err(|_| -ENOMEM)?;
        files.reserve(fd, 0)?;
        files.claimed.push(fd as u32);
        Ok(Self { proc: proc.clone(), fd, cloexec, path: None })
    }

    /// Путь файла: место под него тоже занимается заранее.
    pub fn name(&mut self, path: String) -> Result<(), i64> {
        if self.path.as_ref() != Some(&path) {
            self.proc.files.lock().reserve(self.fd, path.capacity())?;
            self.path = Some(path);
        }
        Ok(())
    }

    /// Файл — под занятый номер.
    pub fn fill(mut self, kind: FileKind, mode: u32, ino: u64, dir: u64, flags: u64) -> i64 {
        let path = self.path.take().unwrap_or_default();
        self.put(opened(kind, path, mode, ino, dir, flags))
    }

    /// Принятое соединение — под занятый номер.
    pub fn socket(self, s: super::socket::Socket, nonblock: bool) -> i64 {
        let file = special(FileKind::Socket(s), "socket:", S_IFSOCK | 0o777);
        if nonblock {
            file.flags.store(O_NONBLOCK, Ordering::Relaxed);
        }
        self.put(file)
    }

    fn put(self, file: Arc<OpenFile>) -> i64 {
        let mut files = self.proc.files.lock();
        // Таблицу уже закрыли: процесс кончился.
        if !files.unclaim(self.fd) {
            drop(files);
            return -EBADF;
        }
        files.set(self.fd, Some(Fd { file, cloexec: self.cloexec }));
        self.fd as i64
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut files = self.proc.files.lock();
        if files.unclaim(self.fd) {
            files.set(self.fd, None);
        }
    }
}

impl FdTable {
    /// Таблица с пределом `limit` дескрипторов (из манифеста, не больше `MAX_FDS`).
    pub fn new(limit: usize, heap: Arc<super::budget::HeapBudget>, cwd: Arc<OpenFile>) -> Self {
        let mut t = Self {
            fds: Vec::new(),
            epolls: Vec::new(),
            heap: Some(heap),
            charges: Vec::new(),
            claimed: Vec::new(),
            cwd,
            limit: limit.clamp(3, MAX_FDS),
        };
        t.install(special(FileKind::Stdin, "/dev/stdin", S_IFCHR | 0o600), false);
        t.install(special(FileKind::Log(Stream::Out), "/dev/stdout", S_IFCHR | 0o600), false);
        t.install(special(FileKind::Log(Stream::Err), "/dev/stderr", S_IFCHR | 0o600), false);
        t
    }

    /// Все дескрипторы завершившегося процесса: закроет их вызывающий, уже без
    /// замка таблицы.
    pub fn take(&mut self) -> Self {
        Self {
            fds: core::mem::take(&mut self.fds),
            epolls: core::mem::take(&mut self.epolls),
            heap: self.heap.clone(),
            charges: core::mem::take(&mut self.charges),
            claimed: core::mem::take(&mut self.claimed),
            cwd: self.cwd.clone(),
            limit: self.limit,
        }
    }

    /// Сколько дескрипторов открыто.
    pub fn open_count(&self) -> usize {
        self.fds.iter().flatten().count()
    }

    /// Первый открытый дескриптор с номером не меньше `from`.
    fn open_from(&self, from: usize) -> Option<usize> {
        (from..self.fds.len()).find(|&i| self.fds[i].is_some())
    }

    /// Сокет `socket` под номером `fd`: дескрипторы, которые ядро открывает
    /// программе до её старта.
    pub fn preopen(&mut self, fd: usize, socket: super::socket::Socket, nonblocking: bool) {
        let file = special(FileKind::Socket(socket), "socket:", S_IFSOCK | 0o777);
        if nonblocking {
            file.flags.store(O_NONBLOCK, Ordering::Relaxed);
        }
        self.place(fd, file);
    }

    /// Дескрипторы процесса HTTP: события ядра и epoll, который на них уже
    /// подписан. Соединений у него больше, чем дескрипторов у программ.
    pub fn open_http(&mut self, proc: &super::Process, limit: usize) {
        use super::poll::{EPOLLIN, Epoll, watch};
        use wsos_gateway::ring3::{EPOLL_FD, HOST_FD};
        self.limit = limit;
        self.heap = None;
        let host = special(FileKind::Http(proc.http_slot()), "wsos:events", S_IFCHR | 0o600);
        let epoll = special(
            FileKind::Epoll(Epoll::new()),
            "anon_inode:[eventpoll]",
            0o600,
        );
        watch(proc, &epoll, HOST_FD.into(), host.clone(), EPOLLIN);
        self.place(HOST_FD as usize, host);
        self.place(EPOLL_FD as usize, epoll);
    }

    /// Предел работающего процесса вырос; прежний и новый.
    pub fn raise_limit(&mut self, limit: usize) -> (usize, usize) {
        let was = self.limit;
        self.limit = was.max(limit);
        (was, self.limit)
    }

    fn place(&mut self, fd: usize, file: Arc<OpenFile>) {
        if fd >= self.fds.len() {
            self.fds.resize(fd + 1, None);
        }
        self.set(
            fd,
            Some(Fd {
                file,
                cloexec: false,
            }),
        );
    }

    pub fn get(&self, fd: u64) -> Option<Arc<OpenFile>> {
        // `unsigned int`: старшие 32 бита регистра не значат ничего.
        self.fds
            .get(fd as u32 as usize)?
            .as_ref()
            .map(|f| f.file.clone())
    }

    /// Флаг `FD_CLOEXEC` дескриптора.
    pub fn cloexec(&self, fd: u64) -> Option<bool> {
        Some(self.fds.get(fd as u32 as usize)?.as_ref()?.cloexec)
    }

    /// Имя программы на другом конце принятого соединения с порта `port`
    /// этой машины. Порт за соединением, пока процесс его не закрыл
    /// (`neighbours::is_held`), поэтому такое одно.
    fn peer_program(&self, port: u16) -> Option<Arc<str>> {
        self.fds.iter().flatten().find_map(|f| match &f.file.kind {
            FileKind::Socket(s) => s.accepted_from(port),
            _ => None,
        })
    }

    /// Слот `i` (уже в пределах `fds`) — единственное место записи в
    /// таблицу: заодно ведёт список [`FdTable::epolls`].
    fn set(&mut self, i: usize, fd: Option<Fd>) {
        let was = self.fds[i]
            .as_ref()
            .is_some_and(|f| matches!(f.file.kind, FileKind::Epoll(_)));
        let is = fd
            .as_ref()
            .is_some_and(|f| matches!(f.file.kind, FileKind::Epoll(_)));
        if let Some(new) = &fd {
            new.file.fds.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(old) = core::mem::replace(&mut self.fds[i], fd) {
            old.file.fds.fetch_sub(1, Ordering::Relaxed);
        }
        if was && !is {
            self.epolls.retain(|&e| e as usize != i);
        } else if is && !was {
            // Не длиннее предела дескрипторов (`MAX_FDS`, 16 КиБ).
            self.epolls.push(i as u32);
        }
        if self.fds[i].is_none()
            && let Some(c) = self.charges.get_mut(i)
        {
            *c = None;
        }
    }

    /// Сколько кучи процесса стоит файл с путём в `path` байт в слоте `i`.
    fn cost(i: usize, path: usize) -> usize {
        match path {
            path if i >= FREE_FDS => FILE_HEAP + path,
            path if path > FREE_PATH => path,
            _ => 0,
        }
    }

    /// Готовит слот `i` под файл с путём в `path` байт: место в таблице и запись на кучу процесса
    /// вместо записи за прежний файл слота. После успеха слот занимают.
    fn reserve(&mut self, i: usize, path: usize) -> Result<(), i64> {
        if i >= self.fds.len() {
            let extra = i + 1 - self.fds.len();
            if !crate::memory::try_grow(&mut self.fds, extra) {
                return Err(-ENOMEM);
            }
            self.fds.resize(i + 1, None);
        }
        let bytes = Self::cost(i, path);
        let Some(heap) = self.heap.as_ref().filter(|_| bytes > 0) else {
            if let Some(c) = self.charges.get_mut(i) {
                *c = None;
            }
            return Ok(());
        };
        let charge = heap.charge(bytes as u64).ok_or(-ENOMEM)?;
        if i >= self.charges.len() {
            let extra = i + 1 - self.charges.len();
            if !crate::memory::try_grow(&mut self.charges, extra) {
                return Err(-ENOMEM);
            }
            self.charges.resize_with(i + 1, || None);
        }
        self.charges[i] = Some(charge);
        Ok(())
    }

    /// Первый свободный номер не меньше `min`.
    fn free(&self, min: usize) -> Option<usize> {
        let free = |i: usize| self.fds.get(i).is_none_or(|f| f.is_none());
        (min..self.limit).find(|&i| free(i) && !self.claimed.contains(&(i as u32)))
    }

    /// Номер `fd` больше не занят под открытие; `false` — и не был.
    fn unclaim(&mut self, fd: usize) -> bool {
        let at = self.claimed.iter().position(|&c| c as usize == fd);
        at.map(|at| self.claimed.swap_remove(at)).is_some()
    }

    fn install_at(&mut self, min: usize, file: Arc<OpenFile>, cloexec: bool) -> i64 {
        let Some(i) = self.free(min) else { return -EMFILE };
        if let Err(e) = self.reserve(i, file.path.capacity()) {
            return e;
        }
        self.set(i, Some(Fd { file, cloexec }));
        i as i64
    }

    pub fn install(&mut self, file: Arc<OpenFile>, cloexec: bool) -> i64 {
        self.install_at(0, file, cloexec)
    }

    pub fn close(&mut self, fd: u64) -> i64 {
        // Как в `get`: старшие 32 бита регистра не значат ничего.
        let fd = fd as u32 as usize;
        match self.fds.get(fd) {
            Some(Some(_)) => {
                self.set(fd, None);
                0
            }
            _ => -EBADF,
        }
    }

    /// Объекты epoll процесса: при закрытии дескриптора подписка на него снимается.
    /// Каждый один раз, сколько бы дескрипторов (`dup`) на него ни указывало:
    /// список подписок каждого просматривается целиком.
    fn epoll_files(&self) -> Vec<Arc<OpenFile>> {
        let mut eps: Vec<_> = self
            .epolls
            .iter()
            .filter_map(|&e| self.get(u64::from(e)))
            .collect();
        eps.sort_unstable_by_key(Arc::as_ptr);
        eps.dedup_by(|a, b| Arc::ptr_eq(a, b));
        eps
    }
}

// --- Синтетические файлы -------------------------------------------------

/// Областей до `vm::MAX_VMAS`, текст — до 786 КиБ: место под него
/// записывается на процесс и выделяется до составления, без паники.
fn proc_maps(t: &Thread) -> Result<FileKind, i64> {
    /// Строка области: адреса нижней половины — ровно 12 цифр.
    const LINE: usize = "000000000000-000000000000 rwxp 00000000 00:00 0\n".len();
    let space = t.proc.space.lock();
    let size = space.vmas().count() * LINE;
    let heap = charge(t, size)?;
    let mut s = Text(crate::memory::try_with_capacity(size).ok_or(-ENOMEM)?);
    for v in space.vmas() {
        let _ = writeln!(
            s,
            "{:012x}-{:012x} {}{}{}{} 00000000 00:00 0",
            v.start,
            v.end,
            if v.prot.read { 'r' } else { '-' },
            if v.prot.write { 'w' } else { '-' },
            if v.prot.exec { 'x' } else { '-' },
            if matches!(v.file, Some((super::vm::Backing::Shared(_), _))) {
                's'
            } else {
                'p'
            },
        );
    }
    let text = Held {
        value: s.0,
        _heap: heap,
    };
    Ok(FileKind::Data(Data::Owned(Arc::new(text))))
}

/// Запись текста в выделенный буфер; сверх него — ошибка, а не рост.
struct Text(Vec<u8>);

impl core::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.0.capacity() - self.0.len() < s.len() {
            return Err(core::fmt::Error);
        }
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Программа с `acme = true` в манифесте.
fn is_acme_client(t: &Thread) -> bool {
    t.proc
        .policy
        .spec()
        .is_some_and(|p| p.acme)
}

/// `/sys/wsos/peer/АДРЕС:ПОРТ`: имя программы, которая пришла с этого адреса.
const PEER: &str = "/sys/wsos/peer/";

/// Программа с `notify = true` в манифесте.
fn is_notifier(t: &Thread) -> bool {
    t.proc
        .policy
        .spec()
        .is_some_and(|p| p.notify)
}

/// Синтетический файл по пути с `/` в конце (`/dev/null/`) — `ENOTDIR`.
fn as_asked(path: &str, f: &OpenFile) -> Result<(), i64> {
    if fs::wants_dir(path) && f.mode() & S_IFMT != S_IFDIR {
        return Err(-fs::ENOTDIR);
    }
    Ok(())
}

/// Синтетический файл для `stat`, `statfs`, `access`: размер секрета в
/// `/run/secrets/` — тоже сведение о нём, и оно идёт в журнал аудита, как
/// открытие (аудит 2026-12-16, M11).
fn synthetic_meta(t: &Thread, path: &str) -> Result<Option<Arc<OpenFile>>, i64> {
    let f = synthetic(t, path)?;
    if let Some(name) = f.as_ref().and_then(|f| f.secret_name()) {
        crate::audit::vault_access(&t.proc, "stat", "ok", Some(name));
    }
    Ok(f)
}

/// Может ли `path` быть синтетическим файлом: других [`synthetic`] не ищет, и
/// ядро программы (`fast::files`) отвечает о них по дереву.
pub fn may_be_synthetic(path: &str) -> bool {
    ["/dev/", "/proc/", "/sys/", "/run/"]
        .iter()
        .any(|p| path.starts_with(p))
        || matches!(
            path,
            "/etc/resolv.conf" | "/etc/hosts" | "/etc/passwd" | "/etc/group"
        )
}

/// Путь `/proc/<свой номер>/…` — то же, что `/proc/self/…`: так ищут себя
/// sysinfo (Rust), psutil и procfs (Go). Reth без ответа завершался на старте.
/// Номера соседей остаются несуществующими.
fn own_proc<'a>(t: &Thread, path: &'a str) -> Cow<'a, str> {
    match path.strip_prefix("/proc/").and_then(|p| p.split_once('/')) {
        Some((id, rest)) if id.parse() == Ok(t.proc.pid) => {
            Cow::Owned(alloc::format!("/proc/self/{rest}"))
        }
        _ => Cow::Borrowed(path),
    }
}

/// `None` — такого синтетического файла нет; ошибка — его текст не помещается
/// в кучу ядра процесса.
fn synthetic(t: &Thread, path: &str) -> Result<Option<Arc<OpenFile>>, i64> {
    if !may_be_synthetic(path) {
        return Ok(None);
    }
    let path = &*own_proc(t, path);
    let text = |s: String| {
        let kind = owned(t, s.into_bytes())?;
        Ok(Some(special(kind, path, S_IFREG | 0o444)))
    };
    // Кто на другом конце соединения, которое процесс принял от соседа: в
    // адресе — только 127.0.0.1 и случайный порт. Нет такого — `ENOENT`.
    if let Some(peer) = path.strip_prefix(PEER) {
        let from = peer.rsplit_once(':').and_then(|(ip, port)| {
            let ip = ip.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(ip);
            let ip: core::net::IpAddr = ip.parse().ok()?;
            crate::net::own::is_own(ip).then_some(port.parse().ok()?)
        });
        let name = from.and_then(|port| t.proc.files.lock().peer_program(port));
        return name.map_or(Ok(None), |n| text(alloc::format!("{n}\n")));
    }
    // Интерфейс управления (этап 8) — сведения о всей машине: нагрузка и
    // расход соседей, журнал настроек, адреса посетителей. Читает
    // управляющий процесс и программа с `machine_stats`; остальным файлов
    // нет, а из кэша ответов программа с портом видит своё.
    if path.starts_with("/sys/wsos/") && !t.proc.policy.sees_machine() {
        return match (path, t.proc.policy.app_port()) {
            ("/sys/wsos/cache", Some(port)) => text(crate::respcache::own_text(port)),
            _ => Ok(None),
        };
    }
    match path {
        "/dev/null" => Ok(Some(special(FileKind::Null, path, S_IFCHR | 0o666))),
        "/sys/wsos/metrics" => {
            use wsos_web::Metrics;
            let mut s = String::new();
            crate::metrics::KernelMetrics.render(&mut s);
            text(s)
        }
        "/sys/wsos/params" => text(crate::tuning::params_text()),
        "/sys/wsos/journal" => text(crate::tuning::journal_text()),
        "/sys/wsos/forecast" => text(crate::tuning::forecast_text()),
        "/sys/wsos/history" => text(crate::tuning::history_csv(usize::MAX)),
        "/sys/wsos/heartbeat" => text(String::new()),
        "/sys/wsos/cache" => text(crate::respcache::text()),
        "/sys/wsos/bans" => text(crate::net::filter::text()),
        // Набор сертификатов TLS и ключи билетов сессий (`tls.rs`): только
        // терминатору.
        "/run/wsos/tls" | "/run/wsos/tls-tickets" => {
            let terminator = t
                .proc
                .policy
                .spec()
                .is_some_and(|p| p.tls);
            if !terminator {
                return Ok(None);
            }
            let keys = if path == "/run/wsos/tls" {
                crate::tls::set_file()
            } else {
                crate::tls::tickets_file()
            };
            let size = keys.capacity();
            let data = Data::Keys(Held::new(t, keys, size)?);
            Ok(Some(special(FileKind::Data(data), path, S_IFREG | 0o400)))
        }
        // Состояние ACME (`acme.rs`): только клиенту ACME.
        "/run/wsos/acme" => {
            if !is_acme_client(t) {
                return Ok(None);
            }
            let kind = owned(t, crate::acme::status_text().into_bytes())?;
            Ok(Some(special(kind, path, S_IFREG | 0o400)))
        }
        // Решения владельца (`out.rs`) и записи лога (`notify.rs`): только
        // программе с `notify = true`.
        crate::out::PATH if is_notifier(t) => {
            let kind = owned(t, crate::out::read().into_bytes())?;
            Ok(Some(special(kind, path, S_IFREG | 0o600)))
        }
        p if p == crate::notify::PATH || p.starts_with(crate::notify::FROM) => {
            if !is_notifier(t) {
                return Ok(None);
            }
            let from = match p.strip_prefix(crate::notify::FROM) {
                Some(n) => match n.parse() {
                    Ok(n) => Some(n),
                    Err(_) => return Ok(None),
                },
                None => None,
            };
            let kind = owned(t, crate::notify::read(from))?;
            Ok(Some(special(kind, path, S_IFREG | 0o400)))
        }
        // Секреты процесса (`vault.rs`): только объявленные в манифесте для
        // этой программы или задания, значение — на момент открытия.
        p if p.starts_with("/run/secrets/") => {
            let name = &p["/run/secrets/".len()..];
            let value = t
                .proc
                .policy
                .declared()
                .and_then(|p| crate::vault::get(p, name));
            let Some(value) = value else {
                return Ok(None);
            };
            // Копия затирается и при отказе.
            let value = wsos_vault::Zeroizing::new(value);
            let heap = charge(t, value.capacity())?;
            let data = Data::Secret(Arc::new(SecretData {
                value,
                read_reported: AtomicBool::new(false),
                _heap: heap,
            }));
            Ok(Some(special(FileKind::Data(data), path, S_IFREG | 0o400)))
        }
        "/dev/zero" => Ok(Some(special(FileKind::Zero, path, S_IFCHR | 0o666))),
        "/dev/urandom" | "/dev/random" => Ok(Some(special(FileKind::Random, path, S_IFCHR | 0o666))),
        // Программы считают по нему свои открытые файлы: Stellar без него
        // завершался, psutil отвечал ошибкой. Куда ведёт номер — [`fd_link`].
        "/proc/self/fd" | "/dev/fd" => {
            Ok(Some(special(FileKind::Fds, "/proc/self/fd", S_IFDIR | 0o500)))
        }
        "/proc/self/maps" => Ok(Some(special(proc_maps(t)?, path, S_IFREG | 0o444))),
        "/proc/self/statm" => {
            // Как в Linux: общие страницы файлов — в `resident` и `shared`.
            let (own, shared) = {
                let space = t.proc.space.lock();
                (space.pages().0, space.image_pages())
            };
            let all = own + shared;
            text(alloc::format!("{all} {all} {shared} 0 0 {all} 0\n"))
        }
        "/proc/self/io" => text(t.proc.io.text(|nr| t.proc.syscalls.get(nr))),
        // 52 поля proc(5); заполнены pid, имя, состояние, число потоков,
        // vsize и rss (Bun берёт отсюда process.memoryUsage().rss).
        "/proc/self/stat" => {
            let pages = {
                let space = t.proc.space.lock();
                space.pages().0 + space.image_pages()
            };
            let threads = t.proc.state.lock().threads;
            let mut line = alloc::format!(
                "{} ({}) R 0 {} {} 0 -1",
                t.proc.pid,
                t.proc.name,
                t.proc.pid,
                t.proc.pid
            );
            for field in 9..=52 {
                let v = match field {
                    20 => u64::from(threads),
                    23 => pages * 4096,
                    24 => pages,
                    _ => 0,
                };
                let _ = write!(line, " {v}");
            }
            line.push('\n');
            text(line)
        }
        // Резолверу libc: DNS-серверы из DHCP и localhost, если в rootfs своих
        // файлов нет.
        "/etc/resolv.conf" if resolve(t, path, true).is_err() => {
            let mut conf = String::new();
            for server in crate::net::dns_servers() {
                let _ = writeln!(conf, "nameserver {server}");
            }
            text(conf)
        }
        "/etc/hosts" if resolve(t, path, true).is_err() => text(String::from(
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n",
        )),
        // `getpwuid` и `getgrgid` (`os.userInfo()` в Node и Bun, `pwd` в
        // Python): программы работают с uid и gid 0 (`getuid`), домашний
        // каталог — `/`, как `HOME` в окружении программы.
        "/etc/passwd" if resolve(t, path, true).is_err() => {
            text(String::from("root:x:0:0:root:/:/bin/false\n"))
        }
        "/etc/group" if resolve(t, path, true).is_err() => {
            text(String::from("root:x:0:\n"))
        }
        "/proc/sys/vm/mmap_min_addr" => text(String::from("65536\n")),
        "/proc/self/cgroup" => text(String::from("0::/\n")),
        "/proc/sys/vm/overcommit_memory" => text(String::from("1\n")),
        "/sys/kernel/mm/transparent_hugepage/enabled" => {
            text(String::from("always madvise [never]\n"))
        }
        "/proc/cpuinfo" => {
            let mut info = String::new();
            for i in 0..crate::smp::count() {
                let _ = write!(
                    info,
                    "processor\t: {i}\nvendor_id\t: WS-OS\nmodel name\t: WS-OS virtual CPU\nflags\t\t: fpu sse sse2\n\n"
                );
            }
            text(info)
        }
        // glibc (get_nprocs, sysconf(_SC_NPROCESSORS_ONLN)) читает число ядер отсюда.
        "/sys/devices/system/cpu/online"
        | "/sys/devices/system/cpu/possible"
        | "/sys/devices/system/cpu/present" => text(match crate::smp::count() {
            1 => String::from("0\n"),
            n => alloc::format!("0-{}\n", n - 1),
        }),
        "/proc/meminfo" => {
            let (total, free) = t.proc.memory();
            let (total_kb, free_kb) = (total / 1024, free / 1024);
            text(alloc::format!(
                "MemTotal:       {total_kb} kB\nMemFree:        {free_kb} kB\nMemAvailable:   {free_kb} kB\n"
            ))
        }
        _ => Ok(None),
    }
}

/// Имя исполняемого файла процесса (для /proc/self/exe).
fn exe_path(t: &Thread) -> String {
    t.proc.exe.clone()
}

// --- Системные вызовы ------------------------------------------------------

const AT_FDCWD: i64 = -100;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
pub const O_APPEND: u32 = 0o2000;
const O_TMPFILE: u64 = 0o20200000;
pub const EOPNOTSUPP: i64 = 95;
const FICLONE: u64 = 0x4004_9409;
const FICLONERANGE: u64 = 0x4020_940d;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;
const O_NOFOLLOW: u64 = 0o400000;
const O_CLOEXEC: u64 = 0o2000000;
pub const O_PATH: u32 = 0o10000000;

pub fn read_path(t: &Thread, addr: u64) -> Result<String, i64> {
    let mut buf = Vec::new();
    let mut space = t.proc.space.lock();
    let mut chunk = [0u8; 64];
    loop {
        // Читаем по 64 байта, не выходя за конец страницы (там может не быть памяти).
        let a = addr + buf.len() as u64;
        let n = (4096 - (a % 4096) as usize).min(64);
        space.read(a, &mut chunk[..n]).map_err(|_| -EFAULT)?;
        if let Some(z) = chunk[..n].iter().position(|&b| b == 0) {
            buf.extend_from_slice(&chunk[..z]);
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 4096 {
            return Err(-fs::ENAMETOOLONG);
        }
    }
    if buf.split(|&b| b == b'/').any(|name| name.len() > 255) {
        return Err(-fs::ENAMETOOLONG);
    }
    String::from_utf8(buf).map_err(|_| -fs::ENOENT)
}

/// Нынешний путь открытого каталога `f`, где бы он теперь ни лежал; `None` —
/// его удалили.
pub fn dir_now(tree: &fs::Look, f: &OpenFile) -> Option<String> {
    match dir_stands(tree, f) {
        true => Some(f.path.clone()),
        false => tree.dir_path(f.ino, &f.path),
    }
}

/// Нынешний путь и узел открытого файла дерева; `None` — его удалили или
/// заменили. Каталог находится по номеру, файл — под именем, с которым открыт,
/// в том же каталоге, куда бы тот ни перенесли. Путь — без перехода по ссылке:
/// файл заменили ссылкой — это уже не он (аудит 2026-12-16, M11).
pub fn node_now<'t>(tree: &fs::Look<'t>, f: &OpenFile) -> Option<(String, &'t Node)> {
    let at = |path: String| {
        let found = tree.find_full(path, false, false).ok();
        found.filter(|(_, node)| f.is_node(node))
    };
    if let FileKind::Dir(_) = f.kind {
        return at(dir_now(tree, f)?);
    }
    at(f.path.clone()).or_else(|| {
        let (was, name) = f.path.rsplit_once('/')?;
        let dir = tree.dir_path(f.dir, if was.is_empty() { "/" } else { was })?;
        at(alloc::format!("{}/{name}", dir.trim_end_matches('/')))
    })
}

/// Лежит ли каталог `f` там же, где его открыли. Дерево ищет его заново, только
/// если с прошлой проверки какой-нибудь каталог перенесли или удалили.
pub fn dir_stands(tree: &fs::Look, f: &OpenFile) -> bool {
    let FileKind::Dir(seen) = &f.kind else {
        return false;
    };
    let moves = wsos_tmpfs::dir_moves();
    if seen.moves.load(Ordering::Relaxed) == moves {
        return true;
    }
    let stands = tree.dir_path(f.ino, &f.path).is_some_and(|now| now == f.path);
    if stands {
        seen.moves.store(moves, Ordering::Relaxed);
    }
    stands
}

/// Каталог, от которого считается относительный путь: текущий или `dirfd`.
fn base_dir(t: &Thread, dirfd: i64) -> Result<String, i64> {
    let file = {
        let files = t.proc.files.lock();
        match dirfd {
            AT_FDCWD => files.cwd.clone(),
            _ => files.get(dirfd as u64).ok_or(-EBADF)?,
        }
    };
    match &file.kind {
        FileKind::Dir(_) => {
            let policy = &t.proc.policy;
            let now = |tree: &mut fs::Tree| {
                dir_now(&tree.seen_by(policy.generation, policy.binds.as_deref()), &file)
            };
            fs_with(t, now)?.ok_or(-fs::ENOENT)
        }
        FileKind::StoreDir(d) => d.now().map(|p| p.name()).ok_or(-fs::ENOENT),
        FileKind::Fds => Ok(file.path.clone()),
        _ => Err(-fs::ENOTDIR),
    }
}

/// Полный путь программы без `.` и `..`; `/` в конце — путь требовал каталога
/// ([`fs::wants_dir`]). `..` — каталог над тем, куда привела часть пути перед
/// ним: она бывает ссылкой, файлом, или её нет.
pub fn absolute(t: &Thread, dirfd: i64, path: &str) -> Result<String, i64> {
    /// Байт пути, пройденных ради `..`, не больше: их число выбирает программа.
    const MOST: usize = 16 * fs::PATH_MAX;
    // Пустой путь — не «текущий каталог», кроме вызовов с AT_EMPTY_PATH.
    if path.is_empty() {
        return Err(-fs::ENOENT);
    }
    let mut full = match path.starts_with('/') {
        true => fs::join("/", path),
        false => fs::join(&base_dir(t, dirfd)?, path),
    };
    let mut walked = 0;
    while fs::has_up(&full) {
        let end = full.find("/../").unwrap_or(full.len() - 3);
        walked += end;
        if walked > MOST {
            return Err(-fs::ELOOP);
        }
        let dir = dir_at(t, if end == 0 { "/" } else { &full[..end] })?;
        full = fs::join(fs::parent_of(&dir), full[end + 3..].trim_start_matches('/'));
    }
    if fs::wants_dir(path) && full != "/" {
        full.push('/');
    }
    Ok(full)
}

/// Канонический путь каталога по полному пути `path`: дерева, хранилища или
/// самого ядра.
fn dir_at(t: &Thread, path: &str) -> Result<String, i64> {
    if let Some(f) = synthetic(t, path)? {
        return match f.mode() & S_IFMT {
            S_IFDIR => Ok(path.into()),
            _ => Err(-fs::ENOTDIR),
        };
    }
    if let Some(p) = stored::place(t, path, true)? {
        return match stored::stat(&p)?.0 {
            stored::DIR_MODE => Ok(p.name()),
            _ => Err(-fs::ENOTDIR),
        };
    }
    match resolve(t, path, true) {
        Ok((canon, node)) if matches!(node.kind, Kind::Dir) => Ok(canon),
        Ok(_) => Err(-fs::ENOTDIR),
        // Каталогов ядра в дереве нет, а файлы в них есть.
        Err(e) if e == -fs::ENOENT && is_synthetic_area(path) => Ok(path.into()),
        Err(e) => Err(e),
    }
}

/// Путь имени, которое вызов создаёт, удаляет или переносит. `odd` — что
/// ответить, если последняя часть пути — не имя: `.`, `..` или корень.
fn name_arg(t: &Thread, dirfd: i64, addr: u64, odd: [i64; 3]) -> Result<String, i64> {
    let path = read_path(t, addr)?;
    let names = path.trim_end_matches('/');
    let last = names.rsplit('/').next().unwrap_or("");
    let code = match last {
        "." => odd[0],
        ".." => odd[1],
        "" if !path.is_empty() => odd[2],
        _ => return absolute(t, dirfd, &path),
    };
    // Сначала — ошибки пути до неё.
    match &names[..names.len() - last.len()] {
        "" => base_dir(t, dirfd)?,
        head => dir_at(t, &absolute(t, dirfd, head)?)?,
    };
    Err(-code)
}

/// Дерево глазами процесса: его поколение и подмены `/data` и `/tmp`.
pub fn fs_with<R>(t: &Thread, f: impl FnOnce(&mut fs::Tree) -> R) -> Result<R, i64> {
    fs::with_view(t.proc.policy.generation, t.proc.policy.binds.as_ref(), f)
}

/// Узел по полному пути ([`absolute`]).
fn resolve(t: &Thread, path: &str, follow: bool) -> Result<(String, Node), i64> {
    fs_with(t, |tree| tree.lookup("/", path, follow))?
}

/// Канонический путь того, что лежит по полному пути `path`, и каталог ли это.
pub fn whereabouts(t: &Thread, path: &str, follow: bool) -> Result<(String, bool), i64> {
    let (full, node) = resolve(t, path, follow)?;
    Ok((full, matches!(node.kind, Kind::Dir)))
}

/// Канонический путь для нового узла `path` (родитель — существующий каталог).
fn new_path(t: &Thread, path: &str) -> Result<String, i64> {
    fs_with(t, |tree| tree.new_path("/", path))?
}

/// Номер каталога, в котором лежит узел `canon`; 0 — у корня.
fn parent_ino(t: &Thread, canon: &str) -> u64 {
    let found = fs_with(t, |tree| {
        let found = tree.look().find_full(fs::parent_of(canon).into(), true, false);
        found.map_or(0, |(_, node)| node.ino)
    });
    found.unwrap_or(0)
}

/// Новый пустой файл по пути процесса `canon`, на его счёт: `/tmp` — свой
/// предел (и у своей копии каталога выпуска), `/data` — предел области.
fn new_file(t: &Thread, canon: &str) -> Result<Arc<fs::MemFile>, i64> {
    if in_tmp(canon) || in_own_copy(t, canon) {
        return fs::MemFile::new_tmp(t.proc.tmp.clone());
    }
    let m = fs::MemFile::new(&[])?;
    if in_data(canon)
        && let Some(owner) = &t.proc.policy.data
    {
        m.adopt(owner);
    }
    Ok(m)
}

/// Байт файла выпуска, которые копируются в память за один захват.
const COPY_PART: usize = 256 << 10;

/// Файл в памяти для узла: файл архива копируется в память (первая запись).
async fn mem_of(t: &Thread, path: &str, node: &Node) -> Result<Arc<fs::MemFile>, i64> {
    match &node.kind {
        Kind::Mem(m) if m.damaged() => Err(-EIO),
        Kind::Mem(m) => Ok(m.clone()),
        Kind::File(data) => {
            let m = if in_own_copy(t, path) {
                fs::MemFile::new_tmp(t.proc.tmp.clone())?
            } else {
                fs::MemFile::new(&[])?
            };
            // Порциями: файл выпуска бывает в сотни МиБ, а запись держит замок.
            let mut end = 0;
            for part in data.chunks(COPY_PART) {
                end = m.write_at(Some(end), part)?;
                if end % COPY_PART as u64 != 0 && end < data.len() as u64 {
                    return Err(-fs::ENOSPC);
                }
                super::yield_now().await;
            }
            // Открытие на запись ещё не запись: метки — прежние.
            m.set_times(node.times);
            let mut copy = node.clone();
            copy.kind = Kind::Mem(m.clone());
            fs_with(t, |tree| match tree.get(path).map(|n| &n.kind) {
                // Пока копировали, файл скопировал и другой поток: пишут оба в
                // один.
                Some(Kind::Mem(m)) => Ok(m.clone()),
                Some(Kind::File(now)) if core::ptr::eq(*now, *data) => {
                    tree.replace(path, copy);
                    Ok(m)
                }
                _ => Err(-fs::ENOENT),
            })?
        }
        Kind::Dir => Err(-fs::EISDIR),
        Kind::Symlink(_) => Err(-fs::ELOOP),
    }
}

pub async fn openat(t: &mut Thread, dirfd: i64, path_addr: u64, flags: u64, mode: u64) -> i64 {
    let path = match read_path(t, path_addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let writing = flags & O_ACCMODE != 0;
    if flags & O_TMPFILE == O_TMPFILE {
        return -EOPNOTSUPP;
    }
    // Как в Linux: файл с `/` в конце имени не создают, есть он или нет.
    if flags & O_CREAT != 0 && fs::wants_dir(&path) {
        return -fs::EISDIR;
    }
    let cloexec = flags & O_CLOEXEC != 0;
    let path = tri!(absolute(t, dirfd, &path));
    let full = fs::normalize("/", &path);
    // Запись в /sys/wsos — только управляющему процессу из манифеста.
    let sys = match full.as_str() {
        "/sys/wsos/params" => Some(SysFile::Params),
        "/sys/wsos/forecast" => Some(SysFile::Forecast),
        "/sys/wsos/heartbeat" => Some(SysFile::Heartbeat),
        "/sys/wsos/cache" => Some(SysFile::Cache),
        "/sys/wsos/bans" => Some(SysFile::Bans),
        "/run/wsos/acme" if writing && is_acme_client(t) => Some(SysFile::Acme),
        crate::notify::PATH if writing && is_notifier(t) => Some(SysFile::Notify),
        crate::out::PATH if writing && is_notifier(t) => Some(SysFile::Out),
        _ => None,
    };
    if let Some(sys) = sys
        && writing
    {
        // Кэш инвалидирует приложение (программа с портом входной точки),
        // остальное — управляющий процесс.
        let policy = &t.proc.policy;
        let app = policy.is_unrestricted() || policy.app_port().is_some();
        // Сигнал «неудачный вход» шлёт приложение, решения принимает
        // управляющий процесс (проверка — при записи).
        let allowed = match sys {
            // Чей файл, проверено выше.
            SysFile::Acme | SysFile::Notify | SysFile::Out => true,
            SysFile::Cache | SysFile::Bans => app || policy.control.is_some(),
            _ => policy.control.is_some(),
        };
        if !allowed {
            return -EACCES;
        }
        if !matches!(
            sys,
            SysFile::Cache | SysFile::Bans | SysFile::Acme | SysFile::Notify
        ) {
            crate::tuning::heartbeat();
        }
        return t
            .proc
            .files
            .lock()
            .install(special(FileKind::Sys(sys), &full, S_IFREG | 0o600), cloexec);
    }
    if let Some(file) = tri!(synthetic(t, &full)) {
        tri!(as_asked(&path, &file));
        if flags & O_DIRECTORY != 0 && file.mode() & S_IFMT != S_IFDIR {
            return -fs::ENOTDIR;
        }
        let secret = file.secret_name().and(full.strip_prefix("/run/secrets/"));
        // Синтетические файлы только для чтения; /dev/null — и на запись.
        if (writing || flags & (O_CREAT | O_TRUNC) != 0) && !matches!(file.kind, FileKind::Null) {
            if let Some(name) = secret {
                crate::audit::vault_access(&t.proc, "open", "denied", Some(name));
            }
            return -EACCES;
        }
        let fd = t.proc.files.lock().install(file, cloexec);
        if let Some(name) = secret {
            crate::audit::vault_access(
                &t.proc,
                "open",
                if fd >= 0 { "ok" } else { "fd_limit" },
                Some(name),
            );
        }
        return fd;
    }
    if let Some(name) = full.strip_prefix("/run/secrets/") {
        let declared = t
            .proc
            .policy
            .declared()
            .is_some_and(|p| p.secrets.iter().any(|s| s == name));
        crate::audit::vault_access(
            &t.proc,
            "open",
            if declared { "missing" } else { "denied" },
            declared.then_some(name),
        );
        // Открытого имени нет ни у кого — опечатка, а не чужой секрет.
        if !declared && crate::vault::declared_by_anyone(name) {
            crate::breach::report(&t.proc, crate::breach::Act::Secret, name);
        }
    }
    // С `O_CREAT | O_EXCL` ссылка — уже занятое имя, куда бы она ни вела.
    let exclusive = flags & O_CREAT != 0 && flags & O_EXCL != 0;
    let follow = flags & O_NOFOLLOW == 0 && !exclusive || fs::wants_dir(&path);
    // `O_CREAT` на готовый файл — ещё не запись: дальше его только читают.
    let modifies = writing || flags & (O_CREAT | O_TRUNC) != 0;
    let mut slot = tri!(Slot::take(&t.proc, cloexec));
    if let Some(p) = tri!(stored::place(t, &path, follow)) {
        let reads = !writing && flags & O_TRUNC == 0 && stored::stat(&p).is_ok();
        if modifies && !reads && t.proc.policy.data_read_only {
            data_refused(t, &full);
            return -EACCES;
        }
        return stored::open(t, p, flags, slot).await;
    }
    // Запись судится по настоящему месту файла: ссылка из выпуска в `/data`
    // (`wp-content/uploads` → `/data/uploads`) пишет в `/data`. FrankenPHP
    // открывает файл по пути со ссылкой, `php -S` — по `realpath`.
    let found = resolve(t, &path, follow);
    let (canon, node) = match found {
        Ok(_) if exclusive => return -fs::EEXIST,
        Ok(r) => r,
        Err(e) if e == -fs::ENOENT && flags & O_CREAT != 0 => {
            if flags & O_DIRECTORY != 0 {
                return -EINVAL;
            }
            let umask = t.proc.umask.load(Ordering::Relaxed);
            let place = fs_with(t, |tree| tree.create_path("/", &path)).flatten();
            let created = place.and_then(|canon| {
                // До вставки: иначе после отказа в дереве остался бы пустой
                // файл.
                if write_denied(t, &canon) {
                    return Err(-EACCES);
                }
                slot.name(canon.clone())?;
                let m = new_file(t, &canon)?;
                let node = fs_with(t, |tree| {
                    tree.insert(
                        canon.clone(),
                        Kind::Mem(m),
                        S_IFREG | (mode as u32 & 0o7777 & !umask),
                    )
                })??;
                changes::created(t, &canon);
                Ok((canon, node))
            });
            match created {
                Ok(r) => r,
                Err(e) => return e,
            }
        }
        Err(e) => return e,
    };
    if matches!(node.kind, Kind::Dir) && (writing || flags & O_CREAT != 0) {
        return -fs::EISDIR;
    }
    let probe = flags & O_ACCMODE == 2 && flags & (O_CREAT | O_TRUNC | O_APPEND as u64) == 0;
    if modifies && write_refused(t, &canon, probe) {
        return -EACCES;
    }
    tri!(slot.name(canon.clone()));
    let dir = parent_ino(t, &canon);
    let kind = match &node.kind {
        Kind::Dir => FileKind::Dir(Seen::new(&node)),
        _ if flags & O_DIRECTORY != 0 => return -fs::ENOTDIR,
        Kind::Symlink(_) => return -fs::ELOOP,
        Kind::File(data) if !writing && flags & O_TRUNC == 0 => FileKind::Data(Data::Static(data)),
        _ => {
            let m = match &node.kind {
                // Испорченный на диске файл можно начать заново.
                Kind::Mem(m) if flags & O_TRUNC != 0 && writing => m.clone(),
                _ => tri!(mem_of(t, &canon, &node).await),
            };
            if flags & O_TRUNC != 0 && writing {
                // Испорченный файл тоже «пуст»: обрезка это меняет.
                if m.len() != 0 || m.damaged() {
                    changes::emptied(t, &canon, m.len().max(1));
                }
                if let Err(e) = m.truncate(0).await {
                    return e;
                }
            }
            FileKind::Mem(m)
        }
    };
    slot.fill(kind, node.mode(), node.ino, dir, flags)
}

/// Открытый файл дерева `node` из каталога номер `dir` — в таблицу
/// дескрипторов.
pub fn install_file(
    proc: &super::Process,
    kind: FileKind,
    path: String,
    (mode, ino, dir): (u32, u64, u64),
    flags: u64,
) -> i64 {
    let file = opened(kind, path, mode, ino, dir, flags);
    proc.files.lock().install(file, flags & O_CLOEXEC != 0)
}

pub fn close(t: &mut Thread, fd: u64) -> i64 {
    let (eps, f, r) = {
        let mut files = t.proc.files.lock();
        (files.epoll_files(), files.get(fd), files.close(fd))
    };
    // POSIX: закрытие любого дескриптора файла снимает блокировки процесса на нём.
    if let Some(f) = f {
        super::locks::closed(&t.proc, &f);
        forget_in_epoll(&eps, &mut [f]);
    }
    r
}

/// Снимает из epoll подписки на закрытые файлы `closed`. Как в Linux: пока
/// открыта копия дескриптора (`dup`), подписка живёт, под прежним номером.
fn forget_in_epoll(eps: &[Arc<OpenFile>], closed: &mut [Arc<OpenFile>]) {
    // По порядку адресов: `close_range` закрывает тысячи дескрипторов сразу.
    closed.sort_unstable_by_key(Arc::as_ptr);
    let gone = |file: &Arc<OpenFile>| {
        file.unreferenced()
            && closed.binary_search_by_key(&Arc::as_ptr(file), Arc::as_ptr).is_ok()
    };
    for ep in eps {
        let FileKind::Epoll(e) = &ep.kind else {
            continue;
        };
        let mut list = e.interests.lock();
        let n = list.len();
        list.retain(|i| !gone(&i.file));
        let changed = list.len() != n;
        drop(list);
        if changed {
            e.waiters.wake_all();
        }
    }
}

/// close_range(first, last, flags): закрыть дескрипторы в диапазоне.
/// `first > last` — `EINVAL` (диапазон Rust `first..=end` иначе паникует и
/// перезагружает машину). Номер выше таблицы — пустой диапазон, как в Linux: 0.
/// Флаги: CLOSE_RANGE_UNSHARE (2) — своя таблица потоку; она общая у потоков
/// процесса, поэтому только пока поток один, иначе `EINVAL`;
/// CLOSE_RANGE_CLOEXEC (4) — не закрывать, а пометить close-on-exec (раньше
/// флаг не смотрелся, и такой вызов закрывал все дескрипторы процесса).
/// Закрытые файлы — вызывающему: недописанные из `/files` он допишет
/// ([`stored::closed`]).
pub fn close_range(
    t: &mut Thread,
    first: u64,
    last: u64,
    flags: u64,
) -> Result<Vec<Arc<OpenFile>>, i64> {
    const UNSHARE: u64 = 2;
    const CLOEXEC: u64 = 4;
    if first > last || flags & !(UNSHARE | CLOEXEC) != 0 {
        return Err(-EINVAL);
    }
    if flags & UNSHARE != 0 && t.proc.threads() > 1 {
        return Err(-EINVAL);
    }
    let end = last.min(MAX_FDS as u64 - 1);
    if first > end {
        return Ok(Vec::new());
    }
    if flags & CLOEXEC != 0 {
        let mut files = t.proc.files.lock();
        for slot in files
            .fds
            .iter_mut()
            .take(end as usize + 1)
            .skip(first as usize)
            .flatten()
        {
            slot.cloexec = true;
        }
        return Ok(Vec::new());
    }
    let eps = t.proc.files.lock().epoll_files();
    let mut files = t.proc.files.lock();
    // Место — до первого закрытия: на полпути отказать уже нельзя.
    let open = (first..=end).filter(|&fd| files.get(fd).is_some()).count();
    let Some(mut closed) = crate::memory::try_with_capacity(open) else {
        return Err(-ENOMEM);
    };
    for fd in first..=end {
        if let Some(f) = files.get(fd) {
            super::locks::closed(&t.proc, &f);
            files.close(fd);
            closed.push(f);
        }
    }
    drop(files);
    forget_in_epoll(&eps, &mut closed);
    Ok(closed)
}

/// Путь открытого файла (`mmap` запоминает его для отчёта о падении).
pub fn path_of(t: &Thread, fd: u64) -> Option<String> {
    file(t, fd).ok().map(|f| f.path.clone())
}

/// Файлы, с которыми начат вызов ([`Thread::pinned`]): у передачи между
/// дескрипторами их два.
#[derive(Default)]
pub struct Pinned([Option<(u64, Arc<OpenFile>)>; 2]);

impl Pinned {
    fn get(&self, fd: u64) -> Option<&Arc<OpenFile>> {
        self.0.iter().flatten().find(|p| p.0 == fd).map(|p| &p.1)
    }

    /// `true` — добавлен сейчас, а не раньше.
    pub fn add(&mut self, fd: u64, file: &Arc<OpenFile>) -> bool {
        if self.get(fd).is_some() {
            return false;
        }
        let Some(free) = self.0.iter_mut().find(|p| p.is_none()) else {
            return false;
        };
        *free = Some((fd, file.clone()));
        true
    }

    pub fn remove(&mut self, fd: u64) {
        for p in self.0.iter_mut().filter(|p| p.as_ref().is_some_and(|p| p.0 == fd)) {
            *p = None;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    pub fn clear(&mut self) {
        self.0 = [None, None];
    }
}

/// До конца вызова под номером `fd` — тот файл, что под ним сейчас.
pub fn pin(t: &mut Thread, fd: u64) {
    if let Some(f) = get(t, fd) {
        t.pinned.add(fd, &f);
    }
}

/// Общая позиция файла `f`, если смещение не задано: прочесть её и сдвинуть
/// надо одним шагом. [`stored::MOVING`] — её ведёт другой вызов.
fn cursor(f: &OpenFile, offset: Option<u64>) -> Result<Option<AsyncGuard<'_>>, i64> {
    match offset {
        Some(_) => Ok(None),
        None => f.turn.try_lock().map(Some).ok_or(stored::MOVING),
    }
}

fn file(t: &Thread, fd: u64) -> Result<Arc<OpenFile>, i64> {
    get(t, fd).ok_or(-EBADF)
}

/// Буфер под чтение из `from`: копию секрета или ключа TLS затирает.
pub fn copied<T: core::ops::DerefMut<Target = [u8]>>(from: &OpenFile, data: T) -> Copied<T> {
    let secret = matches!(from.kind, FileKind::Data(Data::Secret(_) | Data::Keys(_)));
    Copied::new(data, secret)
}

/// Читает из файла в `out` с позиции `at` (или текущей), возвращает число байт.
pub fn read_into(f: &OpenFile, out: &mut [u8], at: Option<u64>) -> Result<usize, i64> {
    f.check_access(false, at.is_some())?;
    match &f.kind {
        FileKind::Stdin | FileKind::Null | FileKind::Sys(_) => Ok(0),
        FileKind::Log(_) => Err(-EBADF),
        FileKind::Zero => {
            out.fill(0);
            Ok(out.len())
        }
        FileKind::Random => {
            crate::rng::fill(out).map_err(|()| -EINVAL)?;
            Ok(out.len())
        }
        FileKind::Dir(_) | FileKind::StoreDir(_) | FileKind::Fds => Err(-fs::EISDIR),
        // Файл `/db` читает `dbfile.rs`.
        FileKind::Epoll(_) | FileKind::Db(_) | FileKind::Http(_) => Err(-EINVAL),
        // Прочесть недописанное нельзя: часть его уже на диске.
        FileKind::Draft(_) => Err(-EPERM),
        FileKind::Stored(r) => {
            let mut pos = f.pos.lock();
            let from = at.unwrap_or(*pos);
            let n = crate::filestore::cached(&r.file, from, out);
            if n == 0 && !out.is_empty() && from < r.file.size {
                return Err(stored::NOT_HELD);
            }
            if at.is_none() {
                *pos = from + n as u64;
            }
            Ok(n)
        }
        FileKind::Socket(s) => s.recv(out, false),
        FileKind::Mem(m) => {
            let mut pos = f.pos.lock();
            let n = m.read_at(at.unwrap_or(*pos), out);
            if at.is_none() {
                *pos += n as u64;
            }
            Ok(n)
        }
        FileKind::EventFd(e) => {
            if out.len() < 8 {
                return Err(-EINVAL);
            }
            let v = e.take().ok_or(-EAGAIN)?;
            out[..8].copy_from_slice(&v.to_le_bytes());
            Ok(8)
        }
        FileKind::Inotify(i) => match i.read(out)? {
            0 => Err(-EAGAIN),
            n => Ok(n),
        },
        FileKind::TimerFd(t) => {
            if out.len() < 8 {
                return Err(-EINVAL);
            }
            let n = t.take()?.ok_or(-EAGAIN)?;
            out[..8].copy_from_slice(&n.to_le_bytes());
            Ok(8)
        }
        FileKind::Data(d) => {
            let bytes = d.bytes();
            let mut pos = f.pos.lock();
            let start = at.unwrap_or(*pos) as usize;
            let n = bytes.len().saturating_sub(start).min(out.len());
            out[..n].copy_from_slice(&bytes[start.min(bytes.len())..start.min(bytes.len()) + n]);
            if at.is_none() {
                *pos += n as u64;
            }
            Ok(n)
        }
    }
}

pub fn read(t: &mut Thread, fd: u64, buf: u64, len: u64, at: Option<u64>) -> i64 {
    if at.is_some_and(|at| at > i64::MAX as u64) {
        return -EINVAL;
    }
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let size = match &f.kind {
        FileKind::Socket(s) => s.read_size(len),
        // Как getrandom: поток ChaCha20 считается на исполнителе CPU 0.
        // Короткое чтение устройства допустимо, программы повторяют.
        FileKind::Random => (len as usize).min(1 << 16),
        _ => (len as usize).min(1 << 20),
    };
    // Что чтение снимает со входа, должно войти в буфер целиком: обратно не
    // вернуть. О сокете — [`Socket::recv_to`](super::socket::Socket::recv_to).
    let taken = match &f.kind {
        FileKind::EventFd(_) | FileKind::TimerFd(_) => size.min(8),
        FileKind::Inotify(i) => size.min(i.pending()),
        _ => 0,
    };
    // Начало буфера недоступно на запись — EFAULT сразу: иначе ядро сначала
    // готовит мегабайт (из /dev/urandom в отладочной сборке — секунды круга
    // исполнителя, tools/test-sysfuzz-glibc.sh) и выбрасывает его. Хвост буфера
    // проверяет запись: короткое чтение в частично отображённый буфер
    // законно, как в Linux.
    let ready = {
        let mut space = t.proc.space.lock();
        let ready = matches!(f.kind, FileKind::Socket(_)) && space.ready(buf, size);
        if size > 0 && !ready && !space.vma_at(buf).is_some_and(|v| v.prot.write) {
            return -EFAULT;
        }
        if taken > 0 && space.check_write(buf, taken).is_err() {
            return -EFAULT;
        }
        ready
    };
    let Some(data) = buffer(size) else {
        return -ENOMEM;
    };
    let mut data = copied(&f, data);
    if let FileKind::Socket(s) = &f.kind {
        if let Err(e) = f.check_access(false, at.is_some()) {
            return e;
        }
        let got = s.recv_to(&mut data, false, ready, |data, _| {
            t.proc.space.lock().write(buf, data).map_err(|_| -EFAULT)
        });
        return got.map_or_else(|e| e, |n| n as i64);
    }
    // Программе не досталось ни байта — и позиция прежняя. Очередь занята —
    // её держит этот же вызов: он из нескольких порций.
    let place = at.is_none() && transfer_source(&f).is_ok();
    let _cursor = place.then(|| f.turn.try_lock());
    let before = place.then(|| *f.pos.lock());
    match read_into(&f, &mut data, at) {
        Ok(n) => {
            if t.proc.space.lock().write(buf, &data[..n]).is_err() {
                if let Some(before) = before {
                    *f.pos.lock() = before;
                }
                return -EFAULT;
            }
            f.audit_secret_read(&t.proc, n);
            n as i64
        }
        Err(e) => e,
    }
}

pub fn write(t: &mut Thread, fd: u64, buf: u64, len: u64) -> i64 {
    write_at(t, fd, buf, len, None)
}

/// Чьей области `/data` принадлежит файл, открытый под `fd`: запись в него
/// идёт порциями (`volume::admit`).
pub fn data_owner(t: &Thread, fd: u64) -> Option<Arc<fs::DataOwner>> {
    match &get(t, fd)?.kind {
        FileKind::Mem(m) => m.data_owner(),
        _ => None,
    }
}

/// Переживает ли записанное в `fd` перезапуск: файл `/data`, `/files` или `/db`.
pub fn lasting(t: &Thread, fd: u64) -> bool {
    matches!(t.proc.files.lock().fds.get(fd as usize), Some(Some(f)) if match &f.file.kind {
        FileKind::Mem(m) => m.data_owner().is_some(),
        kind => matches!(kind, FileKind::Draft(_) | FileKind::Db(_)),
    })
}

/// Вызов записал в открытый файл. Файл `/data`, открытый с `O_DSYNC` или
/// `O_SYNC`, — вызов вернётся, когда данные на диске ([`Thread::durable`]).
/// Решает сам файл: под номером дескриптора к концу вызова бывает уже другой.
fn wrote(t: &Thread, f: &OpenFile) {
    const O_DSYNC: u32 = 0o10000;
    if f.flags.load(Ordering::Relaxed) & O_DSYNC != 0
        && matches!(&f.kind, FileKind::Mem(m) if m.data_owner().is_some())
    {
        t.durable.store(true, Ordering::Relaxed);
    }
    changes::wrote(t, f);
}

/// Есть ли у дескриптора что сохранять на томе. У `/tmp`, сокетов и файлов
/// ядра нет: их `fsync` не занимает диск и не считается за областью `/data`
/// (аудит 2026-12-28, P-4).
pub fn on_volume(t: &Thread, fd: u64) -> bool {
    get(t, fd).is_none_or(|f| match &f.kind {
        FileKind::Mem(m) => m.data_owner().is_some() || m.id() != 0,
        FileKind::Dir(_)
        | FileKind::Stored(_)
        | FileKind::Draft(_)
        | FileKind::StoreDir(_)
        | FileKind::Db(_) => true,
        _ => false,
    })
}

/// Файл в памяти: tmpfs, `/data`, memfd.
pub fn in_memory(t: &Thread, fd: u64) -> bool {
    get(t, fd).is_some_and(|f| matches!(f.kind, FileKind::Mem(_)))
}

/// Обычный файл, открытый на чтение.
pub fn regular(t: &Thread, fd: u64) -> bool {
    get(t, fd).is_some_and(|f| transfer_source(&f).is_ok())
}

/// write (`at == None`) и pwrite64 (запись с позиции, позиция файла не меняется).
pub fn write_at(t: &mut Thread, fd: u64, buf: u64, len: u64, at: Option<u64>) -> i64 {
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let size = match &f.kind {
        FileKind::Socket(s) => s.write_size(len),
        _ => (len as usize).min(1 << 20),
    };
    let Some(mut data) = buffer(size) else {
        return -ENOMEM;
    };
    if t.proc.space.lock().read(buf, &mut data).is_err() {
        return -EFAULT;
    }
    write_bytes(t, &f, &data, at)
}

/// Запись `data` из памяти ядра в открытый файл (write, sendfile).
fn write_bytes(t: &Thread, f: &OpenFile, data: &[u8], at: Option<u64>) -> i64 {
    let len = data.len();
    if let Err(e) = f.check_access(true, at.is_some()) {
        return e;
    }
    match f.kind {
        FileKind::Mem(ref m) => {
            let flags = f.flags.load(Ordering::Relaxed);
            let mut pos = f.pos.lock();
            let start = match at {
                // И у pwrite, как в Linux: O_APPEND пишет в конец.
                _ if flags & O_APPEND != 0 => None,
                Some(a) => Some(a),
                None => Some(*pos),
            };
            // Начало записи в конец — длина до неё (между этим и записью
            // файл никто не меняет: ядро однопроцессорное, без ожидания).
            let begin = start.unwrap_or_else(|| m.len());
            match m.write_at(start, data) {
                Ok(end) => {
                    if len > 0 {
                        wrote(t, f);
                    }
                    // Пустая запись в конец файла позицию не двигает.
                    if at.is_none() && len > 0 {
                        *pos = end;
                    }
                    // Короткая запись при нехватке места: end ближе конца данных.
                    end.saturating_sub(begin).min(len as u64) as i64
                }
                Err(e) => e,
            }
        }
        FileKind::Log(stream) => {
            t.proc.output(stream, data);
            len as i64
        }
        FileKind::Sys(sys) => {
            // Параметры и прогноз — десятки строк: большее — отказ, а не
            // копия в куче ядра и строка лога на каждую строку (аудит
            // 2026-12-17, P2-M4). Решения по адресам — тоже: каждая строка —
            // несколько блокировок на CPU 0, и мегабайт строк останавливал
            // машину (аудит 2026-12-23, С-3).
            if matches!(sys, SysFile::Params | SysFile::Forecast | SysFile::Bans)
                && data.len() > crate::tuning::WRITE_MAX
            {
                return -EINVAL;
            }
            let text = String::from_utf8_lossy(data);
            match sys {
                SysFile::Params => {
                    crate::tuning::write_params(&text);
                }
                SysFile::Forecast => crate::tuning::write_forecast(&text),
                SysFile::Acme => {
                    if crate::acme::submit(&text).is_err() {
                        return -EINVAL;
                    }
                }
                SysFile::Notify => {
                    if crate::notify::sent(&text).is_err() {
                        return -EINVAL;
                    }
                }
                SysFile::Out => {
                    if !crate::out::write(&text) {
                        return -EINVAL;
                    }
                }
                SysFile::Heartbeat => crate::tuning::heartbeat(),
                SysFile::Cache => {
                    // Программа сбрасывает только свои ответы: иначе
                    // захваченная в цикле оставляла бы соседей без кэша.
                    let policy = &t.proc.policy;
                    let all = policy.control.is_some() || policy.is_unrestricted();
                    let owner = if all { None } else { policy.app_port() };
                    if !all && owner.is_none() {
                        return -EACCES;
                    }
                    if crate::respcache::command(&text, owner).is_err() {
                        return -EINVAL;
                    }
                }
                SysFile::Bans => {
                    let may_decide =
                        t.proc.policy.control.is_some() || t.proc.policy.is_unrestricted();
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        match crate::net::filter::command(
                            line,
                            may_decide,
                            Some((&t.proc.policy.name, t.proc.policy.app_port())),
                        ) {
                            Ok(()) => {}
                            Err("decisions: control process and console only") => return -EACCES,
                            Err(_) => return -EINVAL,
                        }
                    }
                }
            }
            len as i64
        }
        FileKind::Null | FileKind::Zero | FileKind::Random => len as i64,
        FileKind::Socket(ref s) => match s.send(data) {
            Ok(n) => n as i64,
            Err(e) => e,
        },
        FileKind::EventFd(ref e) => {
            if len < 8 {
                return -EINVAL;
            }
            let v = u64::from_le_bytes(data[..8].try_into().unwrap());
            if v == u64::MAX {
                return -EINVAL;
            }
            if e.add(v) { 8 } else { -EAGAIN }
        }
        FileKind::TimerFd(_) | FileKind::Epoll(_) => -EINVAL,
        _ => -EBADF,
    }
}

// --- Передача между дескрипторами внутри ядра ------------------------------

/// Больше этого за один sendfile/copy_file_range не передаётся (как у read):
/// вызов не должен надолго занимать исполнитель. Программы повторяют вызов.
const MAX_TRANSFER: usize = 1 << 20;

/// Источник sendfile и copy_file_range — обычный файл, открытый на чтение.
pub fn transfer_source(f: &OpenFile) -> Result<(), i64> {
    if !matches!(
        f.kind,
        FileKind::Mem(_) | FileKind::Data(_) | FileKind::Stored(_)
    ) {
        return Err(-EINVAL);
    }
    if f.flags.load(Ordering::Relaxed) & O_ACCMODE as u32 == 1 {
        return Err(-EBADF);
    }
    Ok(())
}

/// Длина источника ([`transfer_source`]).
fn length(f: &OpenFile) -> u64 {
    match &f.kind {
        FileKind::Mem(m) => m.len(),
        FileKind::Data(d) => d.bytes().len() as u64,
        _ => stored::open_stat(f).map_or(0, |(size, _)| size),
    }
}

/// Смещение по указателю `ptr`; `None` — его нет. Новое запишется туда же,
/// поэтому место проверяется и на запись: после передачи отказывать поздно.
pub fn read_offset(t: &Thread, ptr: u64) -> Result<Option<u64>, i64> {
    if ptr == 0 {
        return Ok(None);
    }
    let mut b = [0u8; 8];
    {
        let mut space = t.proc.space.lock();
        space.read(ptr, &mut b).map_err(|_| -EFAULT)?;
        space.check_write(ptr, b.len()).map_err(|_| -EFAULT)?;
    }
    let v = i64::from_le_bytes(b);
    if v < 0 {
        Err(-EINVAL)
    } else {
        Ok(Some(v as u64))
    }
}

/// Сдвигает позицию после передачи `n` байт: смещение по указателю `ptr`
/// (позиция файла не меняется) или позицию файла.
pub fn advance(t: &Thread, f: &OpenFile, ptr: u64, offset: Option<u64>, n: u64) -> Result<(), i64> {
    match offset {
        Some(o) => t
            .proc
            .space
            .lock()
            .write(ptr, &(o + n).to_le_bytes())
            .map_err(|_| -EFAULT),
        None => {
            *f.pos.lock() += n;
            Ok(())
        }
    }
}

/// sendfile: из файла в сокет (или другой файл). В TCP-сокет данные
/// пишутся прямо в буфер отправки smoltcp, без буфера ядра и без копии в
/// памяти программы.
pub fn sendfile(t: &mut Thread, out_fd: u64, in_fd: u64, off_ptr: u64, count: u64) -> i64 {
    let r = (|| -> Result<i64, i64> {
        let out = file(t, out_fd)?;
        let input = file(t, in_fd)?;
        transfer_source(&input)?;
        out.check_access(true, false)?;
        let offset = read_offset(t, off_ptr)?;
        let _cursor = cursor(&input, offset)?;
        let start = offset.unwrap_or_else(|| *input.pos.lock());
        // Передавать нечего — и места в сокете ждать не для чего.
        if start >= length(&input) {
            return Ok(0);
        }
        let count = (count as usize).min(MAX_TRANSFER);
        let n = match &out.kind {
            FileKind::Socket(s) => s.send_from(count, |buf, done| {
                read_into(&input, buf, Some(start + done as u64))
            })?,
            _ => {
                let mut buf = copied(&input, buffer(count).ok_or(-ENOMEM)?);
                let k = read_into(&input, &mut buf, Some(start))?;
                let w = write_bytes(t, &out, &buf[..k], None);
                if w < 0 {
                    return Err(w);
                }
                w as usize
            }
        };
        input.audit_secret_read(&t.proc, n);
        advance(t, &input, off_ptr, offset, n as u64)?;
        Ok(n as i64)
    })();
    r.unwrap_or_else(|e| e)
}

/// Ответ [`splice`]: вход пуст — ждать его, а не выхода.
pub const SPLICE_EMPTY: i64 = i64::MIN;

/// Есть ли что взять из входа `splice`: EAGAIN — ещё нет.
pub fn splice_ready(t: &Thread, fd: u64) -> i64 {
    match file(t, fd) {
        Ok(f) => match &f.kind {
            FileKind::Socket(s) => s.recv(&mut [0u8; 1], true).err().unwrap_or(0),
            _ => 0,
        },
        Err(e) => e,
    }
}

/// splice: между каналом (`pipe2`) и сокетом, файлом или другим каналом,
/// через буфер ядра. EAGAIN — некуда писать, [`SPLICE_EMPTY`] — нечего
/// читать. Со входа снимается столько, сколько принял выход.
pub fn splice(
    t: &mut Thread,
    in_fd: u64,
    in_ptr: u64,
    out_fd: u64,
    out_ptr: u64,
    len: u64,
    flags: u64,
) -> i64 {
    use super::socket::Fifo;
    let r = (|| -> Result<i64, i64> {
        // SPLICE_F_MOVE, _NONBLOCK, _MORE, _GIFT.
        if flags & !0xf != 0 {
            return Err(-EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let input = file(t, in_fd)?;
        let out = file(t, out_fd)?;
        let fifo = |f: &OpenFile| match &f.kind {
            FileKind::Socket(s) => s.fifo(),
            _ => Fifo::None,
        };
        let (from, to) = (fifo(&input), fifo(&out));
        if from == Fifo::Write || to == Fifo::Read {
            return Err(-EBADF);
        }
        if from == Fifo::None && to == Fifo::None {
            return Err(-EINVAL);
        }
        if from != Fifo::None && in_ptr != 0 || to != Fifo::None && out_ptr != 0 {
            return Err(-ESPIPE);
        }
        let count = (len as usize).min(MAX_TRANSFER);
        if from == Fifo::None && !matches!(input.kind, FileKind::Socket(_)) {
            transfer_source(&input)?;
            let FileKind::Socket(s) = &out.kind else {
                return Err(-EINVAL);
            };
            let offset = read_offset(t, in_ptr)?;
            let _cursor = cursor(&input, offset)?;
            let start = offset.unwrap_or_else(|| *input.pos.lock());
            let n = s.send_from(count, |buf, done| {
                read_into(&input, buf, Some(start + done as u64))
            })?;
            input.audit_secret_read(&t.proc, n);
            advance(t, &input, in_ptr, offset, n as u64)?;
            return Ok(n as i64);
        }
        let FileKind::Socket(source) = &input.kind else {
            return Err(-EINVAL);
        };
        // Между концами одного канала байты только поменялись бы местами.
        if let FileKind::Socket(to) = &out.kind
            && source.one_pipe(to)
        {
            return Err(-EINVAL);
        }
        // У сокета своего смещения нет.
        if in_ptr != 0 {
            return Err(-ESPIPE);
        }
        let (room, offset) = match &out.kind {
            FileKind::Socket(_) if out_ptr != 0 => return Err(-ESPIPE),
            FileKind::Socket(s) => (s.write_size(count as u64), None),
            FileKind::Mem(_) => {
                let mode = out.flags.load(Ordering::Relaxed);
                if mode & O_ACCMODE as u32 == 0 {
                    return Err(-EBADF);
                }
                if mode & O_APPEND != 0 {
                    return Err(-EINVAL);
                }
                (count, read_offset(t, out_ptr)?)
            }
            _ => return Err(-EINVAL),
        };
        let dgram = source.is_dgram();
        let size = match dgram {
            true => source.pending().min(count),
            false => source.read_size(room as u64),
        };
        let mut buf = buffer(size).ok_or(-ENOMEM)?;
        let mut came = false;
        let moved = source.recv_given(&mut buf, |data, _| {
            came = true;
            if data.is_empty() {
                return Ok(0);
            }
            match &out.kind {
                // Часть датаграммы не передать: остаток снялся бы вместе с ней.
                FileKind::Socket(to) if dgram => to.send_whole(data),
                _ => match write_bytes(t, &out, data, offset) {
                    w if w < 0 => Err(w),
                    w => Ok(w as usize),
                },
            }
        });
        let w = match moved {
            Err(e) if e == -EAGAIN && !came => return Ok(SPLICE_EMPTY),
            r => r?.0 as u64,
        };
        if let Some(o) = offset {
            advance(t, &out, out_ptr, Some(o), w)?;
        }
        Ok(w as i64)
    })();
    r.unwrap_or_else(|e| e)
}

/// copy_file_range: из файла в файл в памяти, через буфер ядра.
pub fn copy_file_range(
    t: &mut Thread,
    in_fd: u64,
    in_ptr: u64,
    out_fd: u64,
    out_ptr: u64,
    len: u64,
    flags: u64,
) -> i64 {
    let r = (|| -> Result<i64, i64> {
        if flags != 0 {
            return Err(-EINVAL);
        }
        let input = file(t, in_fd)?;
        let out = file(t, out_fd)?;
        transfer_source(&input)?;
        let FileKind::Mem(ref dst) = out.kind else {
            return Err(-EINVAL);
        };
        let out_flags = out.flags.load(Ordering::Relaxed);
        if out_flags & O_ACCMODE as u32 == 0 || out_flags & O_APPEND != 0 {
            return Err(-EBADF);
        }
        let in_off = read_offset(t, in_ptr)?;
        let out_off = read_offset(t, out_ptr)?;
        let _from = cursor(&input, in_off)?;
        // Один открытый файл с обеих сторон: позиция у них общая.
        let _to = match in_off {
            None if Arc::ptr_eq(&input, &out) => None,
            _ => cursor(&out, out_off)?,
        };
        let from = in_off.unwrap_or_else(|| *input.pos.lock());
        let to = out_off.unwrap_or_else(|| *out.pos.lock());
        let len = (len as usize).min(MAX_TRANSFER);
        // Пересечение диапазонов в одном файле — EINVAL, как в Linux.
        if let FileKind::Mem(ref src) = input.kind
            && Arc::ptr_eq(src, dst)
            && from < to.saturating_add(len as u64)
            && to < from.saturating_add(len as u64)
        {
            return Err(-EINVAL);
        }
        let mut buf = copied(&input, buffer(len).ok_or(-ENOMEM)?);
        let k = read_into(&input, &mut buf, Some(from))?;
        if k == 0 {
            return Ok(0);
        }
        let end = dst.write_at(Some(to), &buf[..k])?;
        wrote(t, &out);
        let n = end - to;
        input.audit_secret_read(&t.proc, n as usize);
        advance(t, &input, in_ptr, in_off, n)?;
        advance(t, &out, out_ptr, out_off, n)?;
        Ok(n as i64)
    })();
    r.unwrap_or_else(|e| e)
}

/// Открытый файл по дескриптору (для epoll и ожидания готовности).
/// Для дескриптора вызова, который уже ждал, — файл, с которым он начат
/// ([`Thread::pinned`]).
pub fn get(t: &Thread, fd: u64) -> Option<Arc<OpenFile>> {
    if let Some(file) = t.pinned.get(fd) {
        return Some(file.clone());
    }
    t.proc.files.lock().get(fd)
}

/// Новый объект ядра (eventfd, timerfd, inotify, epoll, сокет) в таблице дескрипторов.
pub fn install_object(t: &Thread, kind: FileKind, flags: u32) -> i64 {
    let (path, mode) = match kind {
        FileKind::Socket(_) => ("socket:", S_IFSOCK | 0o777),
        _ => ("anon_inode", 0o600),
    };
    let file = opened(kind, path.into(), mode, 0, 0, u64::from(flags) & !O_CLOEXEC);
    t.proc
        .files
        .lock()
        .install(file, flags & O_CLOEXEC as u32 != 0)
}

/// readv/writev: массив struct iovec { base, len }. `at` — позиция
/// (preadv, pwritev и их варианты с флагами): позиция файла не меняется.
pub fn readv_writev(
    t: &mut Thread,
    fd: u64,
    iov: u64,
    count: u64,
    write_op: bool,
    mut at: Option<u64>,
) -> i64 {
    if count > 1024 {
        return -EINVAL;
    }
    let Some(mut raw) = buffer(count as usize * 16) else {
        return -ENOMEM;
    };
    if t.proc.space.lock().read(iov, &mut raw).is_err() {
        return -EFAULT;
    }
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if let Err(e) = f.check_access(write_op, at.is_some()) {
        return e;
    }
    // Длины знаковые: отрицательная или сумма сверх ssize_t — EINVAL до того,
    // как что-нибудь передано.
    let lengths = raw.as_chunks::<16>().0.iter();
    if lengths
        .map(|c| i64::from_le_bytes(c[8..].try_into().unwrap()))
        .try_fold(0i64, |sum, n| sum.checked_add(n).filter(|_| n >= 0))
        .is_none()
        || at.is_some_and(|at| at > i64::MAX as u64)
    {
        return -EINVAL;
    }
    let mut total = 0i64;
    for chunk in raw.as_chunks::<16>().0 {
        let base = u64::from_le_bytes(chunk[..8].try_into().unwrap());
        // Весь вызов — не больше MAX_TRANSFER, как один read: 1024 элемента
        // по 1 МиБ — гигабайт через ядро за один круг исполнителя (из
        // /dev/urandom — секунды, tools/test-sysfuzz-glibc.sh). Обычные файлы
        // сюда за большим не приходят: их вызов идёт порциями (`syscall.rs`).
        let budget = (MAX_TRANSFER as u64).saturating_sub(total as u64);
        if budget == 0 {
            break;
        }
        let len = u64::from_le_bytes(chunk[8..].try_into().unwrap()).min(budget);
        if len == 0 {
            continue;
        }
        let r = match (write_op, at) {
            (true, None) => write(t, fd, base, len),
            (true, Some(_)) => write_at(t, fd, base, len, at),
            (false, _) => read(t, fd, base, len, at),
        };
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        // `/dev/zero` и `/dev/null` не смотрят на смещение и отвечают успехом.
        // Сложение в dev — паника и перезагрузка; в release байты легли бы с нуля.
        at = match at {
            Some(pos) => match pos.checked_add(r as u64) {
                Some(next) => Some(next),
                None => return if total == r { -EINVAL } else { total - r },
            },
            None => None,
        };
        if (r as u64) < len {
            break;
        }
    }
    total
}

pub fn lseek(t: &mut Thread, fd: u64, off: i64, whence: u64) -> i64 {
    file(t, fd).map_or_else(|e| e, |f| seek(&f, off, whence))
}

pub fn seek(f: &OpenFile, off: i64, whence: u64) -> i64 {
    seek_in(f, &mut f.pos.lock(), off, whence)
}

/// [`seek`], когда позиция `f` уже занята вызывающим.
pub fn seek_in(f: &OpenFile, pos: &mut u64, off: i64, whence: u64) -> i64 {
    let size = match &f.kind {
        FileKind::Data(d) => d.bytes().len() as i64,
        FileKind::Mem(m) => m.len() as i64,
        FileKind::Dir(_) | FileKind::Fds => 0,
        _ => match stored::open_stat(f) {
            Some((size, _)) => size as i64,
            None => return -ESPIPE,
        },
    };
    let new = match whence {
        0 => Some(off),
        1 => i64::try_from(*pos).ok().and_then(|p| p.checked_add(off)),
        2 if matches!(f.kind, FileKind::Dir(_) | FileKind::Fds) => return -EINVAL,
        2 => size.checked_add(off),
        _ => return -EINVAL,
    };
    let Some(new) = new.filter(|n| *n >= 0) else {
        return -EINVAL;
    };
    *pos = new as u64;
    new
}

/// struct stat для x86-64 (144 байта).
/// Секунды и наносекунды метки времени.
fn split_ns(ns: i64) -> (i64, i64) {
    (ns.div_euclid(1_000_000_000), ns.rem_euclid(1_000_000_000))
}

/// Метки узла: у файла в памяти — свои, общие для всех его имён.
pub fn node_times(node: &Node) -> fs::Times {
    match &node.kind {
        Kind::Mem(m) => m.times(),
        _ => node.times,
    }
}

/// `struct stat`. Время чтения не хранится (как `noatime`): `st_atime` — время
/// изменения.
pub fn stat_bytes(mode: u32, ino: u64, size: u64, times: fs::Times, links: u32) -> [u8; 144] {
    let mut b = [0u8; 144];
    let put = |b: &mut [u8; 144], o: usize, v: &[u8]| b[o..o + v.len()].copy_from_slice(v);
    put(&mut b, 0, &1u64.to_le_bytes()); // st_dev
    put(&mut b, 8, &ino.to_le_bytes());
    put(&mut b, 16, &u64::from(links).to_le_bytes()); // st_nlink
    put(&mut b, 24, &mode.to_le_bytes());
    put(&mut b, 48, &size.to_le_bytes());
    put(&mut b, 56, &4096u64.to_le_bytes()); // st_blksize
    put(&mut b, 64, &size.div_ceil(512).to_le_bytes()); // st_blocks
    for (at, ns) in [(72, times.mtime), (88, times.mtime), (104, times.ctime)] {
        let (sec, nsec) = split_ns(ns);
        put(&mut b, at, &sec.to_le_bytes());
        put(&mut b, at + 8, &nsec.to_le_bytes());
    }
    b
}

/// [`node_now`] глазами процесса.
fn current_node(t: &Thread, f: &OpenFile) -> Option<(String, Node)> {
    let policy = &t.proc.policy;
    fs_with(t, |tree| {
        let look = tree.seen_by(policy.generation, policy.binds.as_deref());
        node_now(&look, f).map(|(path, node)| (path, node.clone()))
    })
    .ok()?
}

fn file_stat(t: &Thread, f: &OpenFile) -> [u8; 144] {
    if let Some((size, times)) = stored::open_stat(f) {
        return stat_bytes(f.mode(), f.ino, size, times, stored::links(f));
    }
    // Права и метки могли смениться после открытия.
    let now = match f.kind {
        FileKind::Dir(_) | FileKind::Data(_) => current_node(t, f).map(|(_, node)| node),
        _ => None,
    };
    let times = match &f.kind {
        // Файл мог остаться без имени.
        FileKind::Mem(m) => m.times(),
        FileKind::Dir(seen) => seen.meta(now.as_ref()).1,
        _ => now.as_ref().map(node_times).unwrap_or_default(),
    };
    let size = match &f.kind {
        FileKind::Data(d) => d.bytes().len() as u64,
        FileKind::Mem(m) => m.len(),
        FileKind::Dir(_) => 4096,
        _ => 0,
    };
    let mode = match &f.kind {
        FileKind::Mem(m) => m.names.mode(),
        _ => now.map(|n| n.mode()),
    };
    stat_bytes(mode.unwrap_or(f.mode()), f.ino, size, times, f.links())
}

pub fn fstat(t: &mut Thread, fd: u64, out: u64) -> i64 {
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let b = file_stat(t, &f);
    if t.proc.space.lock().write(out, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// struct statfs (120 байт) для пути `full`: под томом — его блоки, иначе —
/// tmpfs по свободной памяти. У области с пределом — её предел и остаток:
/// программа, сверяющаяся со свободным местом, видит своё. Тип: том — «WS-OS», остальное — TMPFS_MAGIC.
fn statfs_bytes(t: &Thread, full: &str) -> [u8; 120] {
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const WSOS_MAGIC: i64 = 0x5753_4f53;
    let on_volume =
        crate::volume::mounted() && (full == crate::volume::MOUNT || full.starts_with("/data/"));
    let (kind, blocks, free) = if on_volume {
        let total = crate::metrics::VOL_BLOCKS.get();
        (
            WSOS_MAGIC,
            total,
            total.saturating_sub(crate::metrics::VOL_USED_BLOCKS.get()),
        )
    } else {
        // Как `sysinfo`: свободная память машины с точностью до страницы
        // показывала бы программе, что делают соседи (аудит 25 декабря 2026,
        // UFS-4).
        let (total, free) = t.proc.memory();
        (TMPFS_MAGIC, total / 4096, free / 4096)
    };
    let quota = t.proc.policy.data.as_ref().filter(|_| in_data(full));
    let (blocks, free) = match quota.map(|d| (d.used(), d.limit())) {
        Some((used, limit)) if limit != 0 => (
            blocks.min(limit / 4096),
            free.min(limit.saturating_sub(used) / 4096),
        ),
        _ => (blocks, free),
    };
    statfs_fields(kind, blocks, free)
}

/// `struct statfs` хранилища `/files` или `/db`: место области программы.
fn stored_statfs((blocks, free): (u64, u64)) -> [u8; 120] {
    const WSOS_FILES_MAGIC: i64 = 0x5753_4649;
    statfs_fields(WSOS_FILES_MAGIC, blocks, free)
}

fn statfs_fields(kind: i64, blocks: u64, free: u64) -> [u8; 120] {
    let mut b = [0u8; 120];
    let fields: [u64; 9] = [kind as u64, 4096, blocks, free, free, 0, 0, 0, 255];
    for (i, v) in fields.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    // f_frsize
    b[72..80].copy_from_slice(&4096u64.to_le_bytes());
    b
}

/// statfs(path, buf): `ENOENT`, если пути нет (этап 12: Go, fontconfig).
pub fn statfs(t: &mut Thread, path_addr: u64, out: u64) -> i64 {
    let path = match read_path(t, path_addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = tri!(absolute(t, AT_FDCWD, &path));
    if let Some(p) = tri!(stored::place(t, &path, true)) {
        tri!(stored::stat(&p));
        let b = stored_statfs(stored::space_at(t, &p));
        let copied = t.proc.space.lock().write(out, &b);
        return if copied.is_ok() { 0 } else { -EFAULT };
    }
    let full = match resolve(t, &path, true) {
        Ok((full, _)) => full,
        Err(e) => {
            let full = fs::normalize("/", &path);
            if tri!(synthetic_meta(t, &full)).is_none() {
                return e;
            }
            full
        }
    };
    let b = statfs_bytes(t, &full);
    if t.proc.space.lock().write(out, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// fstatfs(fd, buf): по пути открытого файла.
pub fn fstatfs(t: &mut Thread, fd: u64, out: u64) -> i64 {
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let b = match stored::space_of(t, &f) {
        Some(space) => stored_statfs(space),
        None => statfs_bytes(t, &f.path),
    };
    if t.proc.space.lock().write(out, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// stat, lstat, newfstatat (в том числе AT_EMPTY_PATH — как fstat).
pub fn fstatat(t: &mut Thread, dirfd: i64, path_addr: u64, out: u64, flags: u64) -> i64 {
    let path = match read_path(t, path_addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        return fstat(t, dirfd as u64, out);
    }
    let path = tri!(absolute(t, dirfd, &path));
    let full = fs::normalize("/", &path);
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0 || fs::wants_dir(&path);
    let b = if let Some(f) = tri!(synthetic_meta(t, &full)) {
        tri!(as_asked(&path, &f));
        file_stat(t, &f)
    } else if let Some(p) = tri!(stored::place(t, &path, follow)) {
        let (mode, ino, size, times) = tri!(stored::stat(&p));
        stat_bytes(mode, ino, size, times, 1)
    } else {
        match resolve(t, &path, follow) {
            Ok((_, n)) => stat_bytes(n.mode(), n.ino, n.size(), node_times(&n), n.links()),
            Err(e) => return e,
        }
    };
    if t.proc.space.lock().write(out, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// statx: основные поля struct statx (256 байт).
pub fn statx(
    t: &mut Thread,
    dirfd: i64,
    path_addr: u64,
    flags: u64,
    mask: u64,
    out: u64,
) -> i64 {
    /// AT_NO_AUTOMOUNT и AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC.
    const IGNORED: u64 = 0x800 | 0x6000;
    const STATX_RESERVED: u64 = 0x8000_0000;
    if flags & 0xffff_ffff & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | IGNORED) != 0
        || flags & 0x6000 == 0x6000
        || mask & STATX_RESERVED != 0
    {
        return -EINVAL;
    }
    let path = match read_path(t, path_addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let st = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        match file(t, dirfd as u64) {
            Ok(f) => file_stat(t, &f),
            Err(e) => return e,
        }
    } else {
        let path = tri!(absolute(t, dirfd, &path));
        let full = fs::normalize("/", &path);
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0 || fs::wants_dir(&path);
        if let Some(f) = tri!(synthetic_meta(t, &full)) {
            tri!(as_asked(&path, &f));
            file_stat(t, &f)
        } else if let Some(p) = tri!(stored::place(t, &path, follow)) {
            let (mode, ino, size, times) = tri!(stored::stat(&p));
            stat_bytes(mode, ino, size, times, 1)
        } else {
            match resolve(t, &path, follow) {
                Ok((_, n)) => stat_bytes(n.mode(), n.ino, n.size(), node_times(&n), n.links()),
                Err(e) => return e,
            }
        }
    };
    if t.proc.space.lock().write(out, &statx_bytes(&st)).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// `struct statx` из `struct stat`.
pub fn statx_bytes(st: &[u8; 144]) -> [u8; 256] {
    let word = |at: usize| u64::from_le_bytes(st[at..at + 8].try_into().unwrap());
    let (mode, ino, size) = (word(24) as u32, word(8), word(48));
    let mut b = [0u8; 256];
    let put = |b: &mut [u8; 256], o: usize, v: &[u8]| b[o..o + v.len()].copy_from_slice(v);
    put(&mut b, 0, &0x7ffu32.to_le_bytes()); // stx_mask: базовые поля
    put(&mut b, 4, &4096u32.to_le_bytes()); // stx_blksize
    put(&mut b, 16, &(word(16) as u32).to_le_bytes()); // stx_nlink
    put(&mut b, 28, &(mode as u16).to_le_bytes()); // stx_mode
    put(&mut b, 32, &ino.to_le_bytes());
    put(&mut b, 40, &size.to_le_bytes());
    put(&mut b, 48, &size.div_ceil(512).to_le_bytes());
    // struct statx_timestamp { tv_sec, tv_nsec (u32), reserved }: atime,
    // ctime, mtime; времени создания нет (STATX_BTIME не в маске).
    for (to, from) in [(64, 72), (96, 104), (112, 88)] {
        put(&mut b, to, &st[from..from + 8]);
        put(&mut b, to + 8, &st[from + 8..from + 12]);
    }
    b
}

pub fn faccessat(t: &mut Thread, dirfd: i64, path_addr: u64, mode: u64) -> i64 {
    access(t, dirfd, path_addr, mode, true)
}

/// listxattr, llistxattr: расширенных свойств у файлов нет, список пуст — как
/// на ext4 без них. Python спрашивает его в `shutil.copy2` и `copytree`.
pub fn listxattr(t: &mut Thread, path_addr: u64, follow: bool) -> i64 {
    access(t, AT_FDCWD, path_addr, 0, follow)
}

pub fn flistxattr(t: &mut Thread, fd: u64) -> i64 {
    file(t, fd).map_or_else(|e| e, |_| 0)
}

fn access(t: &mut Thread, dirfd: i64, path_addr: u64, mode: u64, follow: bool) -> i64 {
    match read_path(t, path_addr) {
        Ok(path) => access_path(t, dirfd, &path, mode, follow),
        Err(e) => e,
    }
}

/// Есть ли файл `path`: 0 или ошибка.
pub fn exists(t: &mut Thread, path: &str) -> i64 {
    access_path(t, AT_FDCWD, path, 0, true)
}

fn access_path(t: &mut Thread, dirfd: i64, path: &str, mode: u64, follow: bool) -> i64 {
    let path = &*tri!(absolute(t, dirfd, path));
    let full = fs::normalize("/", path);
    if let Some(f) = tri!(synthetic_meta(t, &full)) {
        tri!(as_asked(path, &f));
        // Синтетические файлы — только для чтения (W_OK = 2), кроме /dev/null.
        // Исполняемых среди них нет (X_OK = 1).
        let runs = f.mode() & 0o111 != 0 || f.mode() & S_IFMT == S_IFDIR;
        return if mode & 2 != 0 && full != "/dev/null" || mode & 1 != 0 && !runs {
            -EACCES
        } else {
            0
        };
    }
    if let Some(p) = tri!(stored::place(t, path, follow)) {
        if mode & 2 != 0 && t.proc.policy.data_read_only {
            return -EACCES;
        }
        return stored::access(&p, mode);
    }
    match resolve(t, path, follow) {
        Ok((_, n)) if mode & 1 != 0 && n.mode() & 0o111 == 0 && n.mode() & S_IFMT != S_IFDIR => -EACCES,
        // W_OK — по правилам записи, как потом у openat: проверка не обещает
        // записи, в которой откажут, и не отрицает той, что удастся, — по
        // ссылке из выпуска в `/data`. Без строки в логе и счётчика: это
        // вопрос, а не попытка записи.
        Ok((canon, _)) if mode & 2 != 0 && read_only(&t.proc, &canon) => -EACCES,
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// Ссылка `/proc/self/fd/N`: путь открытого файла. По ней Bun отвечает на
/// `realpathSync`. `None` — путь не такой.
fn fd_link(t: &Thread, path: &str) -> Option<Result<String, i64>> {
    let fd = path.strip_prefix("/proc/self/fd/").or_else(|| path.strip_prefix("/dev/fd/"))?;
    let file = fd.parse::<u32>().ok().and_then(|n| get(t, n.into()));
    let Some(f) = file else { return Some(Err(-fs::ENOENT)) };
    let now = match f.kind {
        _ if stored::open_stat(&f).is_some() || super::dbfile::is_shm(&f) => stored::name_now(t, &f),
        FileKind::Mem(_) | FileKind::Dir(_) => current_node(t, &f).map(|n| n.0),
        _ => Some(f.path.clone()),
    };
    Some(Ok(match f.kind {
        // Имя файла уже ведёт не к нему — как в Linux.
        _ if now.is_none() => alloc::format!("{} (deleted)", f.path),
        FileKind::Socket(_) => alloc::format!("socket:[{}]", f.ino),
        FileKind::EventFd(_) => String::from("anon_inode:[eventfd]"),
        FileKind::TimerFd(_) => String::from("anon_inode:[timerfd]"),
        FileKind::Inotify(_) => String::from("anon_inode:inotify"),
        FileKind::Epoll(_) => String::from("anon_inode:[eventpoll]"),
        _ => now.unwrap_or_default(),
    }))
}

pub fn readlinkat(t: &mut Thread, dirfd: i64, path_addr: u64, buf: u64, size: u64) -> i64 {
    if size as i32 <= 0 {
        return -EINVAL;
    }
    let path = match read_path(t, path_addr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = tri!(absolute(t, dirfd, &path));
    let full = fs::normalize("/", &path);
    let full = own_proc(t, &full);
    let target = if full == "/proc/self/exe" {
        exe_path(t)
    } else if let Some(f) = fd_link(t, &full) {
        tri!(f)
    } else if let Some(p) = tri!(stored::place(t, &path, false)) {
        return stored::readlink(&p);
    } else {
        match resolve(t, &path, false) {
            Ok((
                _,
                Node {
                    kind: Kind::Symlink(target),
                    ..
                },
            )) => target,
            Ok(_) => return -EINVAL,
            Err(e) => return e,
        }
    };
    let n = target.len().min(size as usize);
    if t.proc
        .space
        .lock()
        .write(buf, &target.as_bytes()[..n])
        .is_ok()
    {
        n as i64
    } else {
        -EFAULT
    }
}

/// Запись каталога в ответ `getdents64`; `false` — не помещается.
pub fn put_dirent(out: &mut Vec<u8>, size: u64, name: &str, kind: u32, ino: u64, next: i64) -> bool {
    let reclen = (19 + name.len() + 1).next_multiple_of(8);
    if out.len() + reclen > size as usize {
        return false;
    }
    let dtype: u8 = match kind {
        S_IFDIR => 4,
        S_IFREG => 8,
        S_IFLNK => 10,
        _ => 0,
    };
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&next.to_le_bytes());
    out.extend_from_slice(&(reclen as u16).to_le_bytes());
    out.push(dtype);
    out.extend_from_slice(name.as_bytes());
    out.resize(out.len() + reclen - 19 - name.len(), 0);
    true
}

/// getdents64 каталога хранилища: имена берутся по одному, после последнего
/// отданного, и список любой длины кучу не занимает.
fn stored_dents(t: &Thread, f: &OpenFile, d: &stored::Dir, buf: u64, size: u64) -> i64 {
    let size = size.min(1 << 16);
    let Some(dir) = d.now() else {
        return -fs::ENOENT;
    };
    let mut pos = f.pos.lock();
    let (mut index, mut out) = (*pos, Vec::new());
    let mut last = d.last.lock().clone().filter(|l| l.0 == index).map(|l| l.1);
    // Место задала программа (`seekdir`): остаётся номер.
    if last.is_none() && index > 2 {
        last = stored::nth(&dir, index - 3);
        if last.is_none() {
            return 0;
        }
    }
    while let Some((name, is_dir, ino)) = stored::next_entry(f, &dir, index, last.as_deref()) {
        let kind = if is_dir { S_IFDIR } else { S_IFREG };
        if !put_dirent(&mut out, size, &name, kind, ino, index as i64 + 1) {
            if out.is_empty() {
                return -EINVAL;
            }
            break;
        }
        if index >= 2 {
            last = Some(name);
        }
        index += 1;
    }
    if t.proc.space.lock().write(buf, &out).is_err() {
        return -EFAULT;
    }
    *pos = index;
    *d.last.lock() = last.map(|name| (index, name));
    out.len() as i64
}

/// getdents64 каталога `/proc/self/fd`. Место в нём — номер дескриптора плюс
/// 2: программа закрывает файлы, пока читает список, и ни один не пропадает.
fn fd_dents(t: &Thread, f: &OpenFile, buf: u64, size: u64) -> i64 {
    let size = size.min(1 << 16);
    let mut pos = f.pos.lock();
    let (mut next, mut out) = (*pos, Vec::new());
    loop {
        let (name, kind, place) = match next {
            0 => (String::from("."), S_IFDIR, 0),
            1 => (String::from(".."), S_IFDIR, 1),
            n => {
                let from = usize::try_from(n - 2).unwrap_or(usize::MAX);
                let Some(fd) = t.proc.files.lock().open_from(from) else { break };
                (fd.to_string(), S_IFLNK, fd as u64 + 2)
            }
        };
        if !put_dirent(&mut out, size, &name, kind, place + 1, place as i64 + 1) {
            if out.is_empty() {
                return -EINVAL;
            }
            break;
        }
        next = place + 1;
    }
    if t.proc.space.lock().write(buf, &out).is_err() {
        return -EFAULT;
    }
    *pos = next;
    out.len() as i64
}

/// getdents64: struct linux_dirent64 { ino u64, off i64, reclen u16, type u8, name }.
pub fn getdents64(t: &mut Thread, fd: u64, buf: u64, size: u64) -> i64 {
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if let FileKind::StoreDir(d) = &f.kind {
        return stored_dents(t, &f, d, buf, size);
    }
    if matches!(f.kind, FileKind::Fds) {
        return fd_dents(t, &f, buf, size);
    }
    let FileKind::Dir(seen) = &f.kind else {
        return -fs::ENOTDIR;
    };
    let mut pos = f.pos.lock();
    let mut out = Vec::new();
    // Ответ — в куче по запросу программы: вне запаса ядра (аудит
    // 2026-12-16, H7).
    let room = size.min(1 << 20);
    if !crate::memory::heap_allows(room) {
        return -ENOMEM;
    }
    let listed = fs_with(t, |tree| {
        let policy = &t.proc.policy;
        let look = tree.seen_by(policy.generation, policy.binds.as_deref());
        let _ = dir_now(&look, &f).ok_or(-fs::ENOENT)?;
        Ok(list_dir(&look, &f, seen, *pos, room, &mut out))
    });
    let (next, last, more) = match listed.flatten() {
        Ok(Some(l)) => l,
        // Корень: общие каталоги вперемешку с остальными. Его имён программа
        // не меняет, и места по номеру хватает.
        Ok(None) => {
            let names = match fs_with(t, |tree| tree.list(&f.path)) {
                Ok(l) => l,
                Err(e) => return e,
            };
            let extra = [
                ("files", t.proc.policy.files.is_some()),
                ("db", t.proc.policy.db.is_some()),
            ];
            let extra = extra.iter().filter(|e| f.path == "/" && e.1);
            let all = [(".", S_IFDIR, f.ino), ("..", S_IFDIR, 0)]
                .into_iter()
                .chain(names.iter().map(|(n, x)| (&**n, x.file_type(), x.ino)))
                .chain(extra.map(|e| (e.0, S_IFDIR, 0)));
            let mut next = *pos;
            let mut more = false;
            for (name, kind, ino) in all.skip(*pos as usize) {
                if !put_dirent(&mut out, room, name, kind, ino, next as i64 + 1) {
                    more = true;
                    break;
                }
                next += 1;
            }
            (next, None, more)
        }
        Err(e) => return e,
    };
    if out.is_empty() && more {
        return -EINVAL;
    }
    let before = core::mem::replace(&mut *pos, next);
    let name = seen.at(before);
    seen.set(next, last);
    // Место ждут и потоки на других ядрах: на время копии оно свободно.
    drop(pos);
    if t.proc.space.lock().write(buf, &out).is_err() {
        // Имён программа не получила: следующий вызов начнёт с них же, если
        // место никто не сдвинул.
        let mut pos = f.pos.lock();
        if *pos == next {
            *pos = before;
            seen.set(before, name);
        }
        return -EFAULT;
    }
    out.len() as i64
}

/// Записи каталога `f` с места `pos` — в `out`, до `room` байт: новое место,
/// последнее отданное имя и остались ли ещё. `None` — в этом каталоге лежат
/// общие поддеревья или его самого уже нет.
pub fn list_dir(
    tree: &fs::Look,
    f: &OpenFile,
    seen: &Seen,
    pos: u64,
    room: u64,
    out: &mut Vec<u8>,
) -> Option<(u64, Option<Box<str>>, bool)> {
    let mut next = pos;
    for (i, (name, ino)) in [(".", f.ino), ("..", 0)].into_iter().enumerate() {
        if i as u64 == next {
            if !put_dirent(out, room, name, S_IFDIR, ino, next as i64 + 1) {
                return Some((next, None, true));
            }
            next += 1;
        }
    }
    let from = seen.at(pos);
    // Место задала программа (`seekdir`): имени за ним нет, остаётся номер.
    let skip = if from.is_some() { 0 } else { next.saturating_sub(2) };
    let mut last: Option<&str> = None;
    let names = tree.entries(&dir_now(tree, f)?, from.as_deref())?;
    let mut more = false;
    for (name, n) in names.skip(skip as usize) {
        if !put_dirent(out, room, name, n.file_type(), n.ino, next as i64 + 1) {
            more = true;
            break;
        }
        next += 1;
        last = Some(name);
    }
    let last = last.map(Box::from).or(from);
    Some((next, last, more))
}

pub fn getcwd(t: &mut Thread, buf: u64, size: u64) -> i64 {
    let mut b = tri!(base_dir(t, AT_FDCWD)).into_bytes();
    if b.len() + 1 > size as usize {
        return -34; // ERANGE
    }
    b.push(0);
    if t.proc.space.lock().write(buf, &b).is_ok() {
        b.len() as i64
    } else {
        -EFAULT
    }
}

pub fn chdir(t: &mut Thread, path_addr: u64) -> i64 {
    let path = tri!(read_path(t, path_addr));
    let path = tri!(absolute(t, AT_FDCWD, &path));
    let dir = if let Some(p) = tri!(stored::place(t, &path, true)) {
        let (dir, ino) = tri!(stored::dir(&p));
        opened(FileKind::StoreDir(dir), p.name(), stored::DIR_MODE, ino, 0, 0)
    } else {
        let (canon, node) = tri!(resolve(t, &path, true));
        if !matches!(node.kind, Kind::Dir) {
            return -fs::ENOTDIR;
        }
        opened(FileKind::Dir(Seen::new(&node)), canon, node.mode(), node.ino, 0, 0)
    };
    set_cwd(t, dir)
}

/// Прежний каталог отпускается уже без замка таблицы.
fn set_cwd(t: &Thread, dir: Arc<OpenFile>) -> i64 {
    let old = core::mem::replace(&mut t.proc.files.lock().cwd, dir);
    drop(old);
    0
}

/// `fchdir`: текущим становится открытый каталог.
pub fn fchdir(t: &mut Thread, fd: u64) -> i64 {
    let f = tri!(file(t, fd));
    // Своё открытие, а не то же самое: блокировка `flock` кончается с
    // дескриптором, текущий каталог её не продлевает.
    let kind = match &f.kind {
        FileKind::Dir(seen) => FileKind::Dir(seen.again()),
        FileKind::StoreDir(d) => FileKind::StoreDir(d.again()),
        FileKind::Fds => FileKind::Fds,
        _ => return -fs::ENOTDIR,
    };
    set_cwd(t, opened(kind, f.path.clone(), f.mode(), f.ino, f.dir, 0))
}

/// Второй номер файла `fd`: первый свободный.
pub fn dup(t: &mut Thread, fd: u64, min: Option<u64>, cloexec: bool) -> i64 {
    let mut files = t.proc.files.lock();
    let Some(f) = files.get(fd) else {
        return -EBADF;
    };
    files.install_at(min.unwrap_or(0) as usize, f, cloexec)
}

/// dup2, dup3: номер `new`; файл, который был под ним, — вызывающему, как у
/// [`close_range`].
pub fn dup_to(
    t: &mut Thread,
    fd: u64,
    new: u64,
    cloexec: bool,
) -> Result<Option<Arc<OpenFile>>, i64> {
    let mut files = t.proc.files.lock();
    let Some(f) = files.get(fd) else {
        return Err(-EBADF);
    };
    if new as usize >= files.limit {
        return Err(-EBADF);
    }
    // `dup2(fd, fd)` ничего не закрывает: блокировки файла остаются
    // (POSIX; аудит 2026-12-16, M11).
    if new == fd {
        return Ok(None);
    }
    // Под этим номером другой поток сейчас открывает файл.
    if files.claimed.contains(&(new as u32)) {
        return Err(-fs::EBUSY);
    }
    files.reserve(new as usize, f.path.capacity())?;
    let replaced = files.get(new);
    let eps = if replaced.is_some() {
        files.epoll_files()
    } else {
        Vec::new()
    };
    files.set(new as usize, Some(Fd { file: f, cloexec }));
    drop(files);
    // Заменённый дескриптор закрыт: его блокировки и подписки epoll
    // снимаются, как у `close`.
    if let Some(old) = &replaced {
        super::locks::closed(&t.proc, old);
        forget_in_epoll(&eps, &mut [old.clone()]);
    }
    Ok(replaced)
}

const F_DUPFD: u64 = 0;
pub(super) const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
pub(super) const F_GETFL: u64 = 3;
pub(super) const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;

/// Режим доступа (`O_ACCMODE`) объектов, которые открыл не `open`: в их
/// `flags` его нет. Ruby сверяет по нему концы `IO.pipe`.
fn access_mode(kind: &FileKind) -> u32 {
    const O_WRONLY: u32 = 1;
    const O_RDWR: u32 = 2;
    match kind {
        FileKind::Log(_) => O_WRONLY,
        FileKind::Socket(s) => match s.fifo() {
            Fifo::Read => 0,
            Fifo::Write => O_WRONLY,
            Fifo::None => O_RDWR,
        },
        FileKind::EventFd(_) | FileKind::TimerFd(_) | FileKind::Epoll(_) => O_RDWR,
        _ => 0,
    }
}

/// Ответ `F_GETFL`.
pub(super) fn status_flags(f: &OpenFile) -> i64 {
    i64::from(f.flags.load(Ordering::Relaxed) | access_mode(&f.kind))
}

/// `F_SETFL`: другие флаги файла в это время могут менять и другое ядро
/// (`user::fast`), и CPU 0.
pub(super) fn set_status_flags(f: &OpenFile, arg: u64) -> i64 {
    const CHANGED: u32 = O_NONBLOCK | O_APPEND;
    let new = arg as u32 & CHANGED;
    f.flags
        .update(Ordering::Relaxed, Ordering::Relaxed, |v| v & !CHANGED | new);
    0
}

pub fn fcntl(t: &mut Thread, fd: u64, cmd: u64, arg: u64) -> i64 {
    match cmd {
        F_DUPFD => dup(t, fd, Some(arg), false),
        F_DUPFD_CLOEXEC => dup(t, fd, Some(arg), true),
        F_GETFD => t.proc.files.lock().cloexec(fd).map_or(-EBADF, i64::from),
        F_SETFD => match t.proc.files.lock().fds.get_mut(fd as usize) {
            Some(Some(f)) => {
                f.cloexec = arg & 1 != 0;
                0
            }
            _ => -EBADF,
        },
        F_GETFL => match file(t, fd) {
            Ok(f) => status_flags(&f),
            Err(e) => e,
        },
        // Меняются O_NONBLOCK и O_APPEND, остальные флаги Linux здесь молча
        // пропускает или ядро их не различает. Потерянный O_APPEND портит
        // данные: программа пишет «в конец», а запись идёт поверх начала.
        F_SETFL => match file(t, fd) {
            Ok(f) => {
                // Дописать закрытый файл хранилища нельзя, как и в open.
                if arg as u32 & O_APPEND != 0
                    && let FileKind::Draft(w) = &f.kind
                    && w.replaces()
                {
                    return -EPERM;
                }
                set_status_flags(&f, arg)
            }
            Err(e) => e,
        },
        _ => -EINVAL,
    }
}

const FIONREAD: u64 = 0x541b;
const FIONBIO: u64 = 0x5421;

/// ioctl: FIONBIO (O_NONBLOCK), FIONREAD (байт к чтению у сокета); терминала
/// нет (TCGETS, TIOCGWINSZ — ENOTTY).
pub fn ioctl(t: &mut Thread, fd: u64, cmd: u64, arg: u64) -> i64 {
    let f = match file(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    match cmd {
        FIONBIO => {
            let mut b = [0u8; 4];
            if t.proc.space.lock().read(arg, &mut b).is_err() {
                return -EFAULT;
            }
            if u32::from_le_bytes(b) != 0 {
                f.flags.fetch_or(O_NONBLOCK, Ordering::Relaxed);
            } else {
                f.flags.fetch_and(!O_NONBLOCK, Ordering::Relaxed);
            }
            0
        }
        // Клонирование экстентов (Bun пробует его перед copy_file_range):
        // у файлов в памяти его нет.
        FICLONE | FICLONERANGE => -EOPNOTSUPP,
        FIONREAD => {
            let n = match &f.kind {
                FileKind::Socket(s) => s.pending() as u32,
                FileKind::Inotify(i) => i.pending() as u32,
                _ => return -ENOTTY,
            };
            if t.proc.space.lock().write(arg, &n.to_le_bytes()).is_ok() {
                0
            } else {
                -EFAULT
            }
        }
        _ => -ENOTTY,
    }
}

/// Запись за файл, который будет держать новое отображение.
fn map_charge(t: &Thread) -> Result<super::vm::FileCharge, i64> {
    let due = t.proc.space.lock().charges_files();
    due.then(|| charge(t, 0).map(Arc::new)).transpose()
}

/// Источник страниц для отображения файла в память (mmap). `shared` —
/// MAP_SHARED, `write` — PROT_WRITE.
pub fn mmap_source(
    t: &Thread,
    fd: u64,
    shared: bool,
    write: bool,
) -> Result<(super::vm::Backing, Option<Arc<OpenFile>>), i64> {
    use super::vm::{Backing, SharedMap};
    let f = file(t, fd)?;
    // Отображение всегда читает файл, даже PROT_WRITE.
    if matches!(f.kind, FileKind::Mem(_))
        && f.flags.load(Ordering::Relaxed) & O_ACCMODE as u32 == 1
    {
        return Err(-EACCES);
    }
    let writable = f.flags.load(Ordering::Relaxed) & O_ACCMODE as u32 != 0;
    match &f.kind {
        // Файлы архива и синтетические открываются только на чтение.
        FileKind::Data(_) if shared && write => Err(-EACCES),
        FileKind::Data(d) => Ok((
            Backing::Data(d.clone(), !shared),
            matches!(d, Data::Secret(_)).then(|| f.clone()),
        )),
        FileKind::Mem(_) if shared && write && !writable => Err(-EACCES),
        FileKind::Mem(m) if shared => {
            if write {
                changes::mapped(t, &f);
            }
            let policy = &t.proc.policy;
            let payer = match writable {
                true => None,
                false => {
                    let area = policy.data.as_ref().map(|d| d.area.as_str());
                    m.reader(area, policy.data_read_only, &t.proc.tmp)
                }
            };
            let map = SharedMap::new(m.clone(), writable, payer, map_charge(t)?);
            Ok((Backing::Shared(map), None))
        }
        FileKind::Mem(m) => Ok((Backing::Private(m.clone(), map_charge(t)?), None)),
        _ => Err(-ENODEV),
    }
}

// --- Изменение дерева (tmpfs) -----------------------------------------------

fn path_arg(t: &Thread, addr: u64) -> Result<String, i64> {
    read_path(t, addr)
}

/// Файлы выпуска — только чтение: программы делят `/bin`, библиотеки и
/// `/app`, и переписанный код соседа выполнился бы после его перезапуска с
/// его секретами. Процесс пишет в свои `/data`, `/tmp` и каталоги `writable`
/// с первой инструкции, запечатан он или нет; остальное — `EACCES`, счётчик
/// и строка в логе.
fn write_denied(t: &Thread, path: &str) -> bool {
    write_refused(t, path, false)
}

/// [`write_denied`]; `probe` — открытие `r+` готового файла: так берут замок
/// (Symfony), получив отказ — открывают на чтение. Не признак взлома.
fn write_refused(t: &Thread, path: &str, probe: bool) -> bool {
    if !read_only(&t.proc, path) {
        return false;
    }
    if t.proc.policy.data_read_only && in_data(path) {
        data_refused(t, path);
        return true;
    }
    let why = if t.proc.is_sealed() {
        crate::metrics::USER_SEAL_DENIED.inc();
        if !probe {
            crate::breach::write(&t.proc, path);
        }
        "sealed"
    } else {
        crate::metrics::USER_CODE_DENIED.inc();
        "read-only release files"
    };
    if super::denials::count(&t.proc.policy.name, super::denials::Kind::Write, None) {
        log_quoting!(
            "user",
            "{}[{}]: {why}: write to {path} refused (EACCES)",
            t.proc.name,
            t.proc.pid
        );
    }
    true
}

/// Попытка изменить чужие данные, открытые программе на чтение
/// (`data_read_only`): счётчик и строка в логе. Не признак взлома: базы
/// данных пробуют открыть файл на запись и сами переходят к чтению.
fn data_refused(t: &Thread, path: &str) {
    crate::metrics::USER_CODE_DENIED.inc();
    if super::denials::count(&t.proc.policy.name, super::denials::Kind::Write, None) {
        log_quoting!(
            "user",
            "{}[{}]: data_read_only: write to {path} refused (EACCES)",
            t.proc.name,
            t.proc.pid
        );
    }
}

/// [`stored::place`] для вызова, который меняет хранилище: чужое, открытое
/// на чтение, — `EACCES`.
fn place_to_change(
    t: &Thread,
    path: &str,
    follow: bool,
) -> Result<Option<stored::Place>, i64> {
    let place = stored::place(t, path, follow)?;
    if place.is_some() && t.proc.policy.data_read_only {
        data_refused(t, path);
        return Err(-EACCES);
    }
    Ok(place)
}

/// Закрыт ли `path` для записи (без последствий: строки и счётчика). Профиль
/// `unrestricted` — сборки тестов: пишет куда угодно.
pub fn read_only(proc: &super::Process, path: &str) -> bool {
    let policy = &proc.policy;
    if policy.is_unrestricted() || path == "/dev/null" {
        return false;
    }
    policy.data_read_only && in_data(path)
        || !policy.binds.as_ref().is_some_and(|v| v.mounted(path))
}

/// Путь в своей копии каталога выпуска (`writable`).
fn in_own_copy(t: &Thread, path: &str) -> bool {
    let view = t.proc.policy.binds.as_ref();
    !in_tmp(path) && !in_data(path) && view.is_some_and(|v| v.mounted(path))
}

/// Пути /proc, /dev, /sys — синтетические: менять их нельзя.
fn is_synthetic_area(path: &str) -> bool {
    ["/proc", "/dev", "/sys"]
        .iter()
        .any(|p| path == *p || path.starts_with(&alloc::format!("{p}/")))
}

pub fn mkdirat(t: &mut Thread, dirfd: i64, path_addr: u64, mode: u64) -> i64 {
    let path = tri!(name_arg(t, dirfd, path_addr, [fs::EEXIST; 3]));
    if let Some(p) = tri!(stored::place(t, &path, false)) {
        if t.proc.policy.data_read_only {
            // Как ниже: готовый каталог — `EEXIST`.
            if stored::stat(&p).is_ok() {
                return -fs::EEXIST;
            }
            data_refused(t, &path);
            return -EACCES;
        }
        return stored::mkdir(t, &p);
    }
    let canon = tri!(new_path(t, &path));
    // Каталог уже есть — EEXIST и на закрытом для записи месте, как в Linux:
    // `mkdir -p` по нему судит, что создавать нечего.
    if resolve(t, &canon, false).is_ok() {
        return -fs::EEXIST;
    }
    if is_synthetic_area(&canon) || write_denied(t, &canon) {
        return -EACCES;
    }
    let umask = t.proc.umask.load(Ordering::Relaxed);
    match fs_with(t, |tree| {
        tree.insert(canon.clone(), Kind::Dir, S_IFDIR | (mode as u32 & 0o7777 & !umask))
    }) {
        Ok(Ok(_)) => {
            changes::name(t, &canon);
            0
        }
        Ok(Err(e)) | Err(e) => e,
    }
}

const AT_REMOVEDIR: u64 = 0x200;

/// unlink, unlinkat, rmdir. Открытые дескрипторы удалённого файла продолжают
/// работать: данные живут, пока жив последний владелец.
pub fn unlinkat(t: &mut Thread, dirfd: i64, path_addr: u64, flags: u64) -> i64 {
    if flags & !AT_REMOVEDIR != 0 {
        return -EINVAL;
    }
    let odd = match flags & AT_REMOVEDIR {
        0 => [fs::EISDIR; 3],
        _ => [EINVAL, wsos_tmpfs::ENOTEMPTY, fs::EBUSY],
    };
    let path = tri!(name_arg(t, dirfd, path_addr, odd));
    if let Some(p) = tri!(place_to_change(t, &path, false)) {
        return stored::unlink(t, &p, flags & AT_REMOVEDIR != 0);
    }
    // Ссылка в последнем компоненте не раскрывается: удаляется сама ссылка.
    let (canon, node) = tri!(resolve(t, &path, false));
    if is_synthetic_area(&canon) || write_denied(t, &canon) {
        return -EACCES;
    }
    let len = match &node.kind {
        Kind::Mem(m) => m.len(),
        _ => 1,
    };
    match fs_with(t, |tree| {
        tree.remove(&canon, flags & AT_REMOVEDIR != 0)
    }) {
        Ok(Ok(())) => {
            if let Kind::Dir = node.kind {
                dir_removed(&node);
            }
            changes::emptied(t, &canon, len);
            0
        }
        Ok(Err(e)) | Err(e) => e,
    }
}

const RENAME_NOREPLACE: u64 = 1;

/// Путь под `/tmp`: там свой учёт объёма (`fs::TmpOwner`), привязанный к
/// файлу при создании.
fn in_tmp(path: &str) -> bool {
    path == "/tmp" || path.starts_with("/tmp/")
}

/// Место, которое исчезает вместе с программой.
pub fn passing(t: &Thread, path: &str) -> bool {
    in_tmp(path) || path.starts_with('/') && in_own_copy(t, path)
}

/// Путь под `/data`: счёт области (`fs::DataOwner`).
pub fn in_data(path: &str) -> bool {
    path.strip_prefix(crate::volume::MOUNT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `rename`/`link` через границу `/tmp` или `/data` — `EXDEV`, как между
/// tmpfs, диском и корнем в Linux: иначе файл из `/data` писался бы через
/// `/tmp` мимо предела `/tmp`, файл из `/tmp` в `/data` держал бы чужой счёт
/// и не убирался бы при перезапуске (аудит 2026-12-14, п. 2.3), а файл,
/// созданный рядом с программой, попадал бы на том мимо предела области.
fn crosses_mounts(from: &str, to: &str) -> bool {
    in_tmp(from) != in_tmp(to) || in_data(from) != in_data(to)
}

pub fn renameat(
    t: &mut Thread,
    olddir: i64,
    old_addr: u64,
    newdir: i64,
    new_addr: u64,
    flags: u64,
) -> i64 {
    if flags & !RENAME_NOREPLACE != 0 {
        return -EINVAL; // RENAME_EXCHANGE, RENAME_WHITEOUT
    }
    let old = tri!(name_arg(t, olddir, old_addr, [fs::EBUSY; 3]));
    let new = tri!(name_arg(t, newdir, new_addr, [fs::EBUSY; 3]));
    let from = tri!(place_to_change(t, &old, false));
    let to = tri!(place_to_change(t, &new, false));
    if from.is_some() || to.is_some() {
        if let Some(from) = from.as_ref().filter(|_| fs::wants_dir(&new))
            && tri!(stored::stat(from)).0 != stored::DIR_MODE
        {
            return -fs::ENOTDIR;
        }
        return stored::rename(t, from, to, flags & RENAME_NOREPLACE != 0);
    }
    let (from, node) = tri!(resolve(t, &old, false));
    if fs::wants_dir(&new) && !matches!(node.kind, Kind::Dir) {
        return -fs::ENOTDIR;
    }
    let to = tri!(new_path(t, &new));
    if is_synthetic_area(&from)
        || is_synthetic_area(&to)
        || write_denied(t, &from)
        || write_denied(t, &to)
    {
        return -EACCES;
    }
    if crosses_mounts(&from, &to) {
        return -EXDEV;
    }
    // На место каталога, в котором лежит сам: он заведомо не пуст.
    if from.strip_prefix(to.as_str()).is_some_and(|rest| rest.starts_with('/')) {
        return -wsos_tmpfs::ENOTEMPTY;
    }
    let replaced = resolve(t, &to, false).ok().map(|r| r.1);
    match fs_with(t, |tree| {
        tree.rename(&from, &to, flags & RENAME_NOREPLACE != 0)
    }) {
        Ok(Ok(())) => {
            if let Some(dir) = replaced.filter(|n| matches!(n.kind, Kind::Dir) && n.ino != node.ino) {
                dir_removed(&dir);
            }
            changes::name(t, &from);
            changes::name(t, &to);
            0
        }
        Ok(Err(e)) | Err(e) => e,
    }
}

pub fn symlinkat(t: &mut Thread, target_addr: u64, dirfd: i64, path_addr: u64) -> i64 {
    let target = tri!(path_arg(t, target_addr));
    let path = tri!(name_arg(t, dirfd, path_addr, [fs::EEXIST; 3]));
    if tri!(stored::place(t, &path, false)).is_some() {
        return -EPERM; // ссылок в хранилище нет
    }
    let canon = tri!(new_path(t, &path));
    if target.is_empty() || fs::wants_dir(&path) {
        return -fs::ENOENT;
    }
    if write_denied(t, &canon) {
        return -EACCES;
    }
    match fs_with(t, |tree| {
        tree.insert(canon.clone(), Kind::Symlink(target), S_IFLNK | 0o777)
    }) {
        Ok(Ok(_)) => {
            changes::name(t, &canon);
            0
        }
        Ok(Err(e)) | Err(e) => e,
    }
}

/// Жёсткая ссылка: новый узел с тем же содержимым (файл архива сначала
/// копируется в память, чтобы запись через любое имя была видна всем).
/// Право записи проверяется у обоих имён: второе имя файла выпуска в `/tmp`
/// открывалось бы на запись в обход него.
pub async fn linkat(
    t: &mut Thread,
    (olddir, old_addr): (i64, u64),
    (newdir, new_addr): (i64, u64),
    flags: u64,
) -> i64 {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    // Второе имя файла без имени (AT_EMPTY_PATH) Linux даёт только root:
    // остальным — ENOENT, как на пустой путь.
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    let follow = flags & AT_SYMLINK_FOLLOW != 0;
    let old = tri!(path_arg(t, old_addr));
    let old = tri!(absolute(t, olddir, &old));
    let new = tri!(name_arg(t, newdir, new_addr, [fs::EEXIST; 3]));
    let from = tri!(stored::place(t, &old, follow));
    if from.is_some() || tri!(stored::place(t, &new, false)).is_some() {
        return -EPERM;
    }
    let (from, node) = tri!(resolve(t, &old, follow));
    let to = tri!(new_path(t, &new));
    if matches!(node.kind, Kind::Dir) {
        return match resolve(t, &new, false) {
            Ok(_) => -fs::EEXIST,
            Err(_) => -EPERM,
        };
    }
    if fs::wants_dir(&new) {
        return -fs::ENOENT;
    }
    if write_denied(t, &from) || write_denied(t, &to) {
        return -EACCES;
    }
    if crosses_mounts(&from, &to) {
        return -EXDEV;
    }
    let kind = match node.kind {
        Kind::Symlink(_) => node.kind.clone(),
        _ => Kind::Mem(tri!(mem_of(t, &from, &node).await)),
    };
    let link = matches!(kind, Kind::Symlink(_)).then_some(node.ino);
    match fs_with(t, |tree| {
        let new = tree.insert(to.clone(), kind, node.mode());
        // Второе имя самой ссылки — тот же узел.
        if let (Ok(_), Some(ino)) = (&new, link) {
            tree.set_link_ino(&to, ino);
        }
        new
    }) {
        Ok(Ok(_)) => {
            changes::name(t, &to);
            0
        }
        Ok(Err(e)) | Err(e) => e,
    }
}

pub async fn ftruncate(t: &mut Thread, fd: u64, len: u64) -> i64 {
    let f = tri!(file(t, fd));
    if (len as i64) < 0 {
        return -EINVAL;
    }
    match &f.kind {
        FileKind::Mem(m) if f.flags.load(Ordering::Relaxed) & O_ACCMODE as u32 != 0 => {
            if m.len() != len {
                changes::wrote(t, &f);
            }
            match m.truncate(len).await {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        _ => stored::truncate(t, &f, len).await,
    }
}

/// fadvise64: подсказка о порядке чтения и о кэше. Своих страниц у читателя
/// файла нет, следовать ей нечему, но отказ программа принимает за сбой диска
/// (`VictoriaMetrics` на нём завершается). Ошибки — как у Linux.
pub fn fadvise(t: &mut Thread, fd: u64, len: u64, advice: u64) -> i64 {
    const NOREUSE: u64 = 5;
    let f = tri!(file(t, fd));
    if matches!(&f.kind, FileKind::Socket(s) if s.fifo() != Fifo::None) {
        return -ESPIPE;
    }
    if (len as i64) < 0 || advice & 0xffff_ffff > NOREUSE {
        return -EINVAL;
    }
    0
}

/// readahead: та же подсказка, что и [`fadvise`], но только для файла, открытого
/// на чтение. Ошибки — как у Linux.
pub fn readahead(t: &mut Thread, fd: u64) -> i64 {
    let f = tri!(file(t, fd));
    tri!(f.check_access(false, false));
    match f.kind {
        FileKind::Mem(_) | FileKind::Data(_) | FileKind::Stored(_) | FileKind::Db(_) => 0,
        _ => -EINVAL,
    }
}

/// fallocate: место выделяется при записи, поэтому остаётся только размер.
/// Вырезать и сдвигать куски файла нельзя: программа решила бы, что данных
/// уже нет.
pub fn fallocate(t: &mut Thread, fd: u64, mode: u64, off: u64, len: u64) -> i64 {
    const KEEP_SIZE: u64 = 1;
    let f = tri!(file(t, fd));
    if (off as i64) < 0 || (len as i64) <= 0 {
        return -EINVAL;
    }
    if mode & !KEEP_SIZE != 0 {
        return -EOPNOTSUPP;
    }
    tri!(f.check_access(true, true));
    // Место под файл хранилища занимает сама запись. Длину он растит только ею:
    // успех без нулей на месте обещанного обманул бы программу.
    if let FileKind::Draft(w) = &f.kind {
        let kept = mode != 0 || off.checked_add(len).is_some_and(|end| end <= w.size());
        return if kept { 0 } else { -EOPNOTSUPP };
    }
    if !matches!(f.kind, FileKind::Mem(_) | FileKind::Db(_)) {
        return -ENODEV;
    }
    let Some(end) = off.checked_add(len).filter(|&end| end <= i64::MAX as u64) else {
        return -fs::EFBIG;
    };
    if let FileKind::Db(h) = &f.kind {
        if mode == 0 {
            changes::wrote(t, &f);
        }
        return super::dbfile::allocate(h, mode != 0, end);
    }
    let FileKind::Mem(m) = &f.kind else {
        return -ENODEV;
    };
    if mode == 0 {
        if m.len() < end {
            changes::wrote(t, &f);
        }
        tri!(m.extend(end));
    }
    0
}

pub async fn truncate(t: &mut Thread, path_addr: u64, len: u64) -> i64 {
    let path = tri!(path_arg(t, path_addr));
    if (len as i64) < 0 {
        return -EINVAL;
    }
    let path = tri!(absolute(t, AT_FDCWD, &path));
    if let Some(p) = tri!(place_to_change(t, &path, true)) {
        return stored::truncate_path(t, &p, len).await;
    }
    let (canon, node) = tri!(resolve(t, &path, true));
    if write_denied(t, &canon) {
        return -EACCES;
    }
    let m = tri!(mem_of(t, &canon, &node).await);
    if m.len() != len {
        changes::name(t, &canon);
    }
    match m.truncate(len).await {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// chmod, fchmodat: права узла (тип сохраняется).
/// `flags` — только у `fchmodat2`.
pub fn fchmodat(t: &mut Thread, dirfd: i64, path_addr: u64, mode: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    let path = tri!(path_arg(t, path_addr));
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        return fchmod(t, dirfd as u64, mode);
    }
    let path = tri!(absolute(t, dirfd, &path));
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    if let Some(p) = tri!(stored::place(t, &path, follow)) {
        return stored::chmod(&p);
    }
    let (canon, mut node) = tri!(resolve(t, &path, follow));
    if matches!(node.kind, Kind::Symlink(_)) {
        return -EOPNOTSUPP;
    }
    if write_denied(t, &canon) {
        return -EACCES;
    }
    changes::name(t, &canon);
    node.set_mode((node.mode() & S_IFMT) | (mode as u32 & 0o7777));
    let times = fs::Times {
        ctime: fs::now_ns(),
        ..node_times(&node)
    };
    match &node.kind {
        Kind::Mem(m) => m.set_times(times),
        _ => node.times = times,
    }
    match fs_with(t, |tree| tree.replace(&canon, node)) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Новое время изменения из вызова: задать, «сейчас» или не трогать.
#[derive(Clone, Copy)]
enum NewTime {
    Now,
    Keep,
    At(i64),
}

/// Чем времена заданы в памяти программы.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TimeFormat {
    /// `struct timespec[2]` с `UTIME_NOW` и `UTIME_OMIT` (utimensat).
    Timespec,
    /// `struct timeval[2]` (utimes).
    Timeval,
    /// `struct utimbuf` — секунды (utime).
    Seconds,
}

fn read_times(t: &Thread, addr: u64, format: TimeFormat) -> Result<[NewTime; 2], i64> {
    const UTIME_NOW: i64 = 0x3fff_ffff;
    const UTIME_OMIT: i64 = 0x3fff_fffe;
    if addr == 0 {
        return Ok([NewTime::Now; 2]);
    }
    let mut b = [0u8; 32];
    let len = if format == TimeFormat::Seconds { 16 } else { 32 };
    if t.proc.space.lock().read(addr, &mut b[..len]).is_err() {
        return Err(-EFAULT);
    }
    let word = |i: usize| i64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    if format == TimeFormat::Seconds {
        return Ok([0, 1].map(|i| NewTime::At(word(i).saturating_mul(1_000_000_000))));
    }
    let mut out = [NewTime::Keep; 2];
    for (i, o) in out.iter_mut().enumerate() {
        let (sec, part) = (word(i * 2), word(i * 2 + 1));
        let (scale, limit) = match format {
            TimeFormat::Timeval => (1000, 1_000_000),
            _ => (1, 1_000_000_000),
        };
        *o = match part {
            UTIME_NOW if format == TimeFormat::Timespec => NewTime::Now,
            UTIME_OMIT if format == TimeFormat::Timespec => NewTime::Keep,
            p if (0..limit).contains(&p) => NewTime::At(
                sec.saturating_mul(1_000_000_000)
                    .saturating_add(p * scale),
            ),
            _ => return Err(-EINVAL),
        };
    }
    Ok(out)
}

/// utimensat, utimes, utime: время изменения файла, каталога или ссылки.
/// Время чтения проверяется, но не хранится. Нулевой путь у utimensat — сам
/// дескриптор (futimens).
pub fn utimens(
    t: &mut Thread,
    dirfd: i64,
    path_addr: u64,
    times: u64,
    flags: u64,
    format: TimeFormat,
) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    let [atime, mtime] = tri!(read_times(t, times, format));
    if matches!((atime, mtime), (NewTime::Keep, NewTime::Keep)) {
        return 0;
    }
    let path = if path_addr == 0 && format == TimeFormat::Timespec && dirfd != AT_FDCWD {
        None
    } else {
        Some(tri!(path_arg(t, path_addr)))
            .filter(|p| !(p.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd != AT_FDCWD))
    };
    let (canon, node) = match path {
        Some(path) => {
            let path = tri!(absolute(t, dirfd, &path));
            let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
            if let Some(p) = tri!(place_to_change(t, &path, follow)) {
                changes::note(t);
                return stored::set_times_path(&p, |old| changed_times(old, mtime).mtime);
            }
            tri!(resolve(t, &path, follow))
        }
        None => {
            let f = tri!(file(t, dirfd as u64));
            if f.flags.load(Ordering::Relaxed) & O_PATH != 0 {
                return -EBADF;
            }
            if let Some((_, old)) = stored::open_stat(&f) {
                if t.proc.policy.data_read_only {
                    data_refused(t, &f.path);
                    return -EACCES;
                }
                if let FileKind::Draft(w) = &f.kind {
                    match mtime {
                        NewTime::Keep => return 0,
                        // Прежний файл останется как есть, и его время тоже: по
                        // имени ответ такой же. `touch` (время «сейчас») проходит.
                        NewTime::At(_) if w.untouched() => return -EPERM,
                        _ => {}
                    }
                }
                changes::wrote(t, &f);
                return stored::set_times(&f, changed_times(old, mtime).mtime);
            }
            match (current_node(t, &f), &f.kind) {
                (Some(found), _) => found,
                // Имени уже нет, файл ещё открыт.
                (None, FileKind::Mem(m)) => {
                    if write_denied(t, &f.path) {
                        return -EACCES;
                    }
                    changes::wrote(t, &f);
                    m.set_times(changed_times(m.times(), mtime));
                    return 0;
                }
                (None, FileKind::Dir(seen)) => {
                    let (mode, times) = seen.meta(None);
                    seen.meta.set(mode, changed_times(times, mtime));
                    return 0;
                }
                _ => return -fs::ENOENT,
            }
        }
    };
    if write_denied(t, &canon) {
        return -EACCES;
    }
    changes::name(t, &canon);
    let times = changed_times(node_times(&node), mtime);
    match &node.kind {
        Kind::Mem(m) => {
            m.set_times(times);
            0
        }
        _ => match fs_with(t, |tree| tree.set_times(&canon, times)) {
            Ok(()) => 0,
            Err(e) => e,
        },
    }
}

fn changed_times(old: fs::Times, mtime: NewTime) -> fs::Times {
    let now = fs::now_ns();
    fs::Times {
        mtime: match mtime {
            NewTime::Now => now,
            NewTime::Keep => old.mtime,
            NewTime::At(ns) => ns,
        },
        ctime: now,
    }
}

/// Владелец у всех файлов один; ошибка — только о дескрипторе.
pub fn fchown(t: &Thread, fd: u64) -> i64 {
    let f = tri!(file(t, fd));
    if f.flags.load(Ordering::Relaxed) & O_PATH != 0 {
        return -EBADF;
    }
    0
}

/// fchmod: по дескриптору (путь открытого файла).
pub fn fchmod(t: &mut Thread, fd: u64, mode: u64) -> i64 {
    let f = tri!(file(t, fd));
    if f.flags.load(Ordering::Relaxed) & O_PATH != 0 {
        return -EBADF;
    }
    // Прав у файлов хранилищ нет.
    if stored::open_stat(&f).is_some() || super::dbfile::is_shm(&f) {
        return 0;
    }
    // Файл переименован или удалён после открытия: путь дескриптора уже
    // не его, менять права по нему нельзя (аудит 2026-12-14, п. 2.7). У файла в
    // памяти права — свои, имя для них не нужно.
    let Some((canon, mut node)) = current_node(t, &f) else {
        // Удалённый каталог виден только через дескриптор.
        if let FileKind::Dir(seen) = &f.kind {
            let (old, times) = seen.meta(None);
            let mode = (old & S_IFMT) | (mode as u32 & 0o7777);
            seen.meta.set(mode, changed_times(times, NewTime::Keep));
            return 0;
        }
        let (FileKind::Mem(m), Some(old)) = (&f.kind, f.mode_now()) else {
            return -fs::ENOENT;
        };
        if write_denied(t, &f.path) {
            return -EACCES;
        }
        changes::wrote(t, &f);
        m.names.set_mode((old & S_IFMT) | (mode as u32 & 0o7777));
        m.set_times(fs::Times { ctime: fs::now_ns(), ..m.times() });
        return 0;
    };
    if write_denied(t, &canon) {
        return -EACCES;
    }
    changes::name(t, &canon);
    node.set_mode((node.mode() & S_IFMT) | (mode as u32 & 0o7777));
    let times = fs::Times {
        ctime: fs::now_ns(),
        ..node_times(&node)
    };
    match &node.kind {
        Kind::Mem(m) => m.set_times(times),
        _ => node.times = times,
    }
    match fs_with(t, |tree| tree.replace(&canon, node)) {
        Ok(()) => 0,
        Err(e) => e,
    }
}
