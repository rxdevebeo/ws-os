//! Файлы сборки в каталоге, который мог подготовить кто-то другой (чужой
//! проект): запись, которую подставленная ссылка не уводит в свою цель, и
//! обход дерева, из которого подменой пути не выйти наружу.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Новый пустой файл на месте `path`: прежний файл или ссылка удаляется, а не
/// открывается. `private` — доступ только владельцу с самого создания.
pub fn fresh(path: &Path, private: bool) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    #[cfg(windows)]
    if private {
        return crate::windows::private_file(path, crate::windows::PrivateFile::New);
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Имя рядом с `out` для незаконченного файла: `out.ЧИСЛА.end`. Своё у каждого
/// вызова: общий файл второй запуск подменил бы первому перед переименованием.
/// Брошенные оборванными запусками удаляются через сутки: идущий запуск свой
/// файл пишет, и время у него свежее.
pub fn beside(out: &Path, end: &str) -> PathBuf {
    sweep(out, end);
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    crate::bundle::suffixed(out, &format!(".{}-{now}-{n}.{end}", std::process::id()))
}

const ABANDONED: Duration = Duration::from_secs(24 * 3600);

fn sweep(out: &Path, end: &str) {
    let Some(name) = out.file_name().and_then(|n| n.to_str()) else { return };
    let dir = out.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let (head, tail) = (format!("{name}."), format!(".{end}"));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let found = entry.file_name();
        let numbers = found.to_str().and_then(|n| n.strip_prefix(&head)?.strip_suffix(&tail));
        let ours = numbers.is_some_and(|n| {
            n.split('-').count() == 3 && n.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        });
        let old = || {
            let time = entry.metadata().and_then(|m| m.modified()).ok()?;
            Some(SystemTime::now().duration_since(time).ok()? > ABANDONED)
        };
        if ours && old() == Some(true) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Файл `out` из частей целиком или никак: через файл рядом ([`beside`]) и
/// переименование. Прежний `out` с его правами заменяется.
pub fn place(out: &Path, parts: &[&[u8]], private: bool) -> io::Result<()> {
    let tmp = beside(out, "tmp");
    let mut file = fresh(&tmp, private)?;
    let written = parts.iter().try_for_each(|part| file.write_all(part));
    drop(file);
    written
        .and_then(|()| fs::rename(&tmp, out))
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Dir,
    File,
    Link,
    /// FIFO, сокет, устройство.
    Other,
}

/// Запись каталога; ссылка описана сама, а не её цель.
pub struct Item {
    pub name: OsString,
    pub kind: Kind,
    /// Время изменения, с.
    pub time: i64,
}

/// Время изменения, с.
pub fn seconds(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Открытый каталог. Содержимое открывается относительно него: подмена части
/// пути ссылкой уже открытого не меняет, а сама ссылка — отказ.
pub struct Dir {
    file: File,
    #[cfg(windows)]
    path: PathBuf,
    /// Где каталог на самом деле: путь тома, без ссылок.
    #[cfg(windows)]
    real: Vec<u16>,
}

/// Обычный файл или отказ: тип — у открытого, а не у имени.
fn regular(file: File) -> io::Result<File> {
    if file.metadata()?.is_file() {
        return Ok(file);
    }
    Err(io::Error::new(
        ErrorKind::InvalidInput,
        "not a regular file",
    ))
}

impl Dir {
    /// Корень обхода: путь назвал владелец, он может быть ссылкой.
    pub fn open(path: &Path) -> io::Result<Dir> {
        Dir::root(path)
    }

    pub fn time(&self) -> io::Result<i64> {
        Ok(seconds(&self.file.metadata()?))
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::ffi::{CStr, CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::OpenOptionsExt;

    /// Обнулить `errno`: конец каталога `readdir` от ошибки отличает только он.
    fn clear_errno() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: указатель на переменную этого потока.
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        // SAFETY: то же (macOS и FreeBSD).
        unsafe {
            *libc::__error() = 0;
        }
    }

    impl Dir {
        pub(super) fn root(path: &Path) -> io::Result<Dir> {
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                .open(path)?;
            Ok(Dir { file })
        }

        fn open_at(&self, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
            let name = CString::new(name.as_bytes())?;
            // O_NONBLOCK: FIFO на месте файла не остановит сборку.
            let flags = flags | libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK;
            // SAFETY: дескриптор каталога открыт, имя — строка с нулём.
            let fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: дескриптор только что получен и больше ничей.
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        pub fn dir(&self, name: &OsStr) -> io::Result<Dir> {
            let file = self.open_at(name, libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
            Ok(Dir { file })
        }

        /// `follow` — ссылка ведёт к своему файлу.
        pub fn file(&self, name: &OsStr, follow: bool) -> io::Result<File> {
            regular(self.open_at(name, if follow { 0 } else { libc::O_NOFOLLOW })?)
        }

        pub fn link(&self, name: &OsStr) -> io::Result<OsString> {
            let name = CString::new(name.as_bytes())?;
            let mut to = vec![0u8; libc::PATH_MAX as usize];
            // SAFETY: буфер той длины, что передана.
            let n = unsafe {
                let to = to.as_mut_ptr().cast();
                libc::readlinkat(
                    self.file.as_raw_fd(),
                    name.as_ptr(),
                    to,
                    libc::PATH_MAX as usize,
                )
            };
            let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
            to.truncate(n);
            Ok(OsString::from_vec(to))
        }

        pub fn items(&self) -> io::Result<Vec<Item>> {
            // Своё открытие: у него своё место чтения.
            let fd = self
                .open_at(OsStr::new("."), libc::O_DIRECTORY)?
                .into_raw_fd();
            // SAFETY: дескриптор каталога; при успехе им владеет поток.
            let stream = unsafe { libc::fdopendir(fd) };
            if stream.is_null() {
                let e = io::Error::last_os_error();
                // SAFETY: поток не создан, дескриптор остался здесь.
                drop(unsafe { File::from_raw_fd(fd) });
                return Err(e);
            }
            let mut items = Vec::new();
            let read = loop {
                clear_errno();
                // SAFETY: поток открыт; запись верна до следующего чтения.
                let entry = unsafe { libc::readdir(stream) };
                if entry.is_null() {
                    let e = io::Error::last_os_error();
                    break if e.raw_os_error() == Some(0) {
                        Ok(())
                    } else {
                        Err(e)
                    };
                }
                // SAFETY: имя в записи кончается нулём.
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                match self.item(name) {
                    Ok(item) => items.push(item),
                    Err(e) => break Err(e),
                }
            };
            // SAFETY: поток открыт выше и больше не нужен.
            unsafe { libc::closedir(stream) };
            read.map(|()| items)
        }

        fn item(&self, name: &CStr) -> io::Result<Item> {
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            let (fd, flags) = (self.file.as_raw_fd(), libc::AT_SYMLINK_NOFOLLOW);
            // SAFETY: имя — строка с нулём, место под ответ — нужного размера.
            if unsafe { libc::fstatat(fd, name.as_ptr(), st.as_mut_ptr(), flags) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fstatat заполнил структуру.
            let st = unsafe { st.assume_init() };
            Ok(Item {
                name: OsString::from_vec(name.to_bytes().to_vec()),
                kind: match st.st_mode & libc::S_IFMT {
                    libc::S_IFDIR => Kind::Dir,
                    libc::S_IFREG => Kind::File,
                    libc::S_IFLNK => Kind::Link,
                    _ => Kind::Other,
                },
                time: st.st_mtime.max(0),
            })
        }
    }
}

/// Windows: каталог открыт без FILE_SHARE_DELETE, и пока он открыт, ни его, ни
/// каталоги над ним не переименовать и не заменить — путь к ним прежний.
/// Опустошить его и сделать точкой соединения всё же можно, и путь поведёт
/// наружу: поэтому у открытого по пути сверяется настоящее место.
#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFinalPathNameByHandleW, VOLUME_NAME_NT,
    };

    /// Настоящее место открытого файла. С томом, а не с буквой диска: букв у
    /// тома бывает несколько или ни одной.
    fn real(file: &File) -> io::Result<Vec<u16>> {
        let mut path = vec![0u16; 512];
        loop {
            let room = path.len() as u32;
            // SAFETY: дескриптор открыт, буфер — той длины, что передана.
            let n = unsafe {
                GetFinalPathNameByHandleW(file.as_raw_handle(), path.as_mut_ptr(), room, VOLUME_NAME_NT)
            };
            match n {
                0 => return Err(io::Error::last_os_error()),
                // Не поместилось: `n` — сколько нужно.
                n if n >= room => path.resize(n as usize + 1, 0),
                n => {
                    path.truncate(n as usize);
                    return Ok(path);
                }
            }
        }
    }

    fn pinned(path: &Path, flags: u32) -> io::Result<Dir> {
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags)
            .open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
        }
        let mut real = real(&file)?;
        // У корня тома косая черта на конце.
        real.pop_if(|c| *c == u16::from(b'\\'));
        Ok(Dir {
            file,
            path: path.into(),
            real,
        })
    }

    fn moved() -> io::Error {
        io::Error::new(ErrorKind::PermissionDenied, "the directory was replaced while it was read")
    }

    impl Dir {
        pub(super) fn root(path: &Path) -> io::Result<Dir> {
            pinned(path, 0)
        }

        pub fn dir(&self, name: &OsStr) -> io::Result<Dir> {
            let dir = pinned(&self.path.join(name), FILE_FLAG_OPEN_REPARSE_POINT)?;
            if !self.holds(&dir.real) {
                return Err(moved());
            }
            Ok(dir)
        }

        /// Лежит ли `real` прямо в этом каталоге.
        fn holds(&self, real: &[u16]) -> bool {
            let end = real.iter().rposition(|c| *c == u16::from(b'\\'));
            end.is_some_and(|end| real[..end] == self.real)
        }

        /// Каталог — всё ещё каталог, а не ссылка: прочитанное по пути — его.
        fn check(&self) -> io::Result<()> {
            if self.file.metadata()?.is_dir() { Ok(()) } else { Err(moved()) }
        }

        /// `follow` — ссылка ведёт к своему файлу.
        pub fn file(&self, name: &OsStr, follow: bool) -> io::Result<File> {
            let open = |flags| {
                let mut opts = fs::OpenOptions::new();
                opts.read(true).custom_flags(flags).open(self.path.join(name))
            };
            if follow {
                // Цель ссылки может быть где угодно; своей должна быть она сама.
                let file = open(0)?;
                self.check()?;
                return regular(file);
            }
            let file = open(FILE_FLAG_OPEN_REPARSE_POINT)?;
            if !self.holds(&real(&file)?) {
                return Err(moved());
            }
            regular(file)
        }

        pub fn link(&self, name: &OsStr) -> io::Result<OsString> {
            let to = fs::read_link(self.path.join(name))?;
            self.check()?;
            Ok(to.into_os_string())
        }

        pub fn items(&self) -> io::Result<Vec<Item>> {
            let mut items = Vec::new();
            for item in fs::read_dir(&self.path)? {
                let item = item?;
                let meta = fs::symlink_metadata(item.path())?;
                let kind = match meta.file_type() {
                    t if t.is_symlink() => Kind::Link,
                    t if t.is_dir() => Kind::Dir,
                    t if t.is_file() => Kind::File,
                    _ => Kind::Other,
                };
                items.push(Item {
                    name: item.file_name(),
                    kind,
                    time: seconds(&meta),
                });
            }
            self.check()?;
            Ok(items)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wsos-safefs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Второй запуск с тем же файлом незаконченного первого не трогает.
    #[test]
    fn two_runs_do_not_share_an_unfinished_file() {
        let d = scratch("beside");
        let out = d.join("out");
        let (a, b) = (beside(&out, "part"), beside(&out, "part"));
        assert_ne!(a, b);
        fs::write(&a, "first").unwrap();
        fs::write(&b, "second").unwrap();
        for foreign in ["out.part", "out.1-2.part", "other.1-2-3.part"] {
            fs::write(d.join(foreign), "not ours").unwrap();
        }
        place(&out, &[b"third"], false).unwrap();
        beside(&out, "part");
        assert_eq!(fs::read(&a).unwrap(), b"first");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 6);
        let _ = fs::remove_dir_all(&d);
    }

    /// Прежний файл заменяется вместе с правами, временного не остаётся.
    #[test]
    fn a_file_is_replaced_whole() {
        let d = scratch("place");
        let out = d.join("out");
        fs::write(&out, "old and longer").unwrap();
        let left = d.join("out.1-2-3.tmp");
        fs::write(&left, "left by a crash").unwrap();
        let old = SystemTime::now() - 2 * ABANDONED;
        fs::File::options().write(true).open(&left).unwrap().set_modified(old).unwrap();
        place(&out, &[b"ne", b"w"], true).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"new");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        #[cfg(windows)]
        {
            // Унаследованных от каталога прав нет.
            let acl = std::process::Command::new("icacls")
                .arg(&out)
                .output()
                .unwrap();
            let acl = String::from_utf8_lossy(&acl.stdout).into_owned();
            assert!(acl.contains(":(") && !acl.contains("(I)"), "{acl}");
        }
        fs::create_dir(d.join("dir")).unwrap();
        assert!(place(&d.join("dir"), &[b"x"], false).is_err());
        assert!(!fs::read_dir(&d).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_does_not_lead_the_write_away() {
        use std::os::unix::fs::symlink;
        let d = scratch("link");
        fs::write(d.join("victim"), "mine").unwrap();
        for private in [false, true] {
            // Имя временного файла не угадать, но и занятое ссылка не отдаёт.
            symlink("victim", d.join("busy")).unwrap();
            drop(fresh(&d.join("busy"), private).unwrap());
            assert_eq!(fs::read(d.join("victim")).unwrap(), b"mine");
            fs::remove_file(d.join("busy")).unwrap();
            {
                symlink("victim", d.join("out")).unwrap();
                place(&d.join("out"), &[b"image"], private).unwrap();
                assert_eq!(fs::read(d.join("victim")).unwrap(), b"mine");
                assert!(fs::symlink_metadata(d.join("out")).unwrap().is_file());
                fs::remove_file(d.join("out")).unwrap();
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// Подмена после перечисления: путь, ставший ссылкой, не открывается, а
    /// открытый каталог остаётся прежним.
    #[cfg(unix)]
    #[test]
    fn a_swapped_path_does_not_lead_outside() {
        use std::os::unix::fs::symlink;
        let d = scratch("swap");
        for p in ["tree/sub", "outside"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("tree/sub/a"), "own").unwrap();
        fs::write(d.join("tree/b"), "own").unwrap();
        fs::write(d.join("outside/a"), "secret").unwrap();
        let tree = Dir::open(&d.join("tree")).unwrap();
        assert_eq!(tree.items().unwrap().len(), 2);
        let sub = tree.dir("sub".as_ref()).unwrap();
        fs::rename(d.join("tree/sub"), d.join("tree/moved")).unwrap();
        symlink("../outside", d.join("tree/sub")).unwrap();
        fs::remove_file(d.join("tree/b")).unwrap();
        symlink("../outside/a", d.join("tree/b")).unwrap();
        assert!(tree.dir("sub".as_ref()).is_err());
        assert!(tree.file("b".as_ref(), false).is_err());
        assert!(tree.file("b".as_ref(), true).is_ok());
        let mut text = String::new();
        io::Read::read_to_string(&mut sub.file("a".as_ref(), false).unwrap(), &mut text).unwrap();
        assert_eq!(text, "own");
        let _ = fs::remove_dir_all(&d);
    }

    /// Каталог, который обходят, не подменить.
    #[cfg(windows)]
    #[test]
    fn an_open_directory_stays_in_place() {
        let d = scratch("pin");
        fs::create_dir_all(d.join("tree/sub")).unwrap();
        let tree = Dir::open(&d.join("tree")).unwrap();
        let sub = tree.dir("sub".as_ref()).unwrap();
        assert!(fs::rename(d.join("tree"), d.join("moved")).is_err());
        assert!(fs::rename(d.join("tree/sub"), d.join("tree/moved")).is_err());
        drop((sub, tree));
        fs::rename(d.join("tree"), d.join("moved")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    /// Делает пустой каталог `at` точкой соединения с `to`, не открывая его
    /// заново: `mklink` создал бы новый, а открытому каталогу хватает и этого.
    #[cfg(windows)]
    fn become_junction(at: &Path, to: &Path) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
        let to: Vec<u16> = std::ffi::OsStr::new(r"\??\").encode_wide().chain(to.as_os_str().encode_wide()).collect();
        let len = 2 * to.len() as u16;
        // Метка, длина, запас; место и длина цели, место и длина имени.
        let head = [0x0003, 0xa000, len + 12, 0, 0, len, len + 2, 0];
        let data: Vec<u16> = head.into_iter().chain(to).chain([0, 0]).collect();
        let dir = fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(at)?;
        let mut n = 0;
        // SAFETY: дескриптор открыт, длина — данных, ответа у вызова нет.
        let ok = unsafe {
            DeviceIoControl(
                dir.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr().cast(),
                2 * data.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut n,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Открытый каталог опустошили и сделали точкой соединения: путь к нему
    /// прежний, а ведёт наружу.
    #[cfg(windows)]
    #[test]
    fn an_open_directory_turned_into_a_junction_does_not_lead_outside() {
        let d = scratch("turned");
        for p in ["tree/sub/deep", "outside/deep"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("tree/sub/a"), "own").unwrap();
        fs::write(d.join("outside/a"), "secret").unwrap();
        let tree = Dir::open(&d.join("tree")).unwrap();
        let sub = tree.dir("sub".as_ref()).unwrap();
        assert_eq!(sub.items().unwrap().len(), 2);
        assert!(sub.file("a".as_ref(), false).is_ok() && sub.dir("deep".as_ref()).is_ok());
        fs::remove_file(d.join("tree/sub/a")).unwrap();
        fs::remove_dir(d.join("tree/sub/deep")).unwrap();
        become_junction(&d.join("tree/sub"), &d.join("outside")).unwrap();
        assert_eq!(fs::read(d.join("tree/sub/a")).unwrap(), b"secret");
        assert!(sub.file("a".as_ref(), false).is_err(), "file");
        assert!(sub.file("a".as_ref(), true).is_err(), "file of a link");
        assert!(sub.dir("deep".as_ref()).is_err(), "directory");
        assert!(sub.items().is_err(), "names");
        drop((sub, tree));
        fs::remove_dir(d.join("tree/sub")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    /// Настоящее место сверяется и там, где у файла второе имя (так кладёт
    /// зависимости pnpm), а к каталогу ведёт точка соединения или другой
    /// регистр букв.
    #[cfg(windows)]
    #[test]
    fn files_with_two_names_and_directories_behind_a_link_are_read() {
        let d = scratch("names");
        for p in ["Tree/Sub", "store"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("store/one"), "own").unwrap();
        for n in ["a", "b"] {
            fs::hard_link(d.join("store/one"), d.join("Tree/Sub").join(n)).unwrap();
        }
        fs::create_dir(d.join("link")).unwrap();
        become_junction(&d.join("link"), &d.join("Tree")).unwrap();
        for root in ["Tree", "tree", "link"] {
            let tree = Dir::open(&d.join(root)).unwrap();
            let sub = tree.dir("sub".as_ref()).unwrap();
            assert_eq!(sub.items().unwrap().len(), 2);
            for n in ["a", "B"] {
                assert!(sub.file(n.as_ref(), false).is_ok(), "{root} {n}");
            }
        }
        fs::remove_dir(d.join("link")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    /// Точка соединения (junction) — тоже ссылка: наружу обход по ней не идёт.
    #[cfg(windows)]
    #[test]
    fn a_junction_is_a_link_and_not_a_directory() {
        let d = scratch("junction");
        for p in ["tree", "outside"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("outside/secret"), "secret").unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([d.join("tree").join("j"), d.join("outside")])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let tree = Dir::open(&d.join("tree")).unwrap();
        assert!(matches!(tree.items().unwrap()[0].kind, Kind::Link));
        assert!(tree.dir("j".as_ref()).is_err());
        drop(tree);
        fs::remove_dir(d.join("tree/j")).unwrap();
        let _ = fs::remove_dir_all(&d);
    }
}
