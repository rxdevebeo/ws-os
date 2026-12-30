//! Ramdisk-контейнер WS-OS (`wsos bundle`): образ сайта (FAT) и файлы
//! программ (cpio). Перенос `tools/bundle.py`; вывод побайтно тот же
//! (`cli/tests/bundle.rs` сверяет), чтобы база, собранная скриптом образа и
//! командой, имела один SHA-256 и второй раз на сервер не заливалась.
//!
//! Формат (`kernel/src/bundle.rs`, `manifest/src/bundle.rs`): заголовок
//! 4 КиБ — магия `WSOSBNDL`, версия (u32 = 1), число разделов (u32), затем
//! записи по 32 байта: имя (16 байт с нулями), смещение (u64), длина (u64).
//! Разделы выровнены по 4 КиБ. Разделы: `site` — образ FAT32 сайта,
//! `rootfs` — архив cpio newc, `secrets` — cpio секретов развёртывания,
//! `manifest` — манифест, `base` — ссылка «SHA256-HEX ДЛИНА» на архив базы,
//! `id` — SHA-256 остальных разделов (hex).
//!
//! Владелец файлов в архиве — 0, время — как на диске: по нему программы
//! узнают новое содержимое (`ETag` и `Last-Modified`, кэш страниц Next.js,
//! OPcache, `.pyc`). У базы время 0: сервер узнаёт её по SHA-256. Для
//! воспроизводимой сборки — `SOURCE_DATE_EPOCH`: время позже него
//! заменяется им.

use crate::packed;
use crate::safefs::{self, Dir, Kind};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use wsos_manifest::bundle::BASE_TIMES;
use wsos_manifest::{Manifest, components};
use wsos_manifest::server::folders;

pub const ALIGN: usize = 4096;
const MAGIC: &[u8; 8] = b"WSOSBNDL";
/// Ядро без отладочных данных — около 4 МиБ, с ними — десятки.
const MAX_KERNEL: usize = 16 << 20;

/// Глубже каталоги не вкладывают, а каждый уровень — открытый каталог и кадр
/// стека.
const MAX_DEPTH: usize = 200;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// Архив cpio newc, как его пишет `tools/bundle.py`.
struct Cpio {
    out: Vec<u8>,
    ino: u32,
    /// Ссылка — содержимым файла ([`cpio_secrets`]).
    follow: bool,
    /// Без закрытых секретов ([`cpio_secrets`]).
    sealed: bool,
    /// Наибольшее время файла, с; 0 — без времени.
    newest: u32,
    /// Время записей — сюда, а в архиве 0 ([`BASE_TIMES`]).
    apart: Option<Vec<u8>>,
    /// Файлы с секретами ([`secret_file`]), которые в архив не пошли.
    left: Vec<String>,
    /// Каталоги, файлам которых нужны сжатые копии ([`packed`]).
    pack: Vec<String>,
    /// Файлы этих каталогов: имя, время и место содержимого в `out`.
    packable: Vec<(Vec<u8>, u32, std::ops::Range<usize>)>,
}

/// `SOURCE_DATE_EPOCH`, если задано число.
fn newest() -> u32 {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(u32::MAX)
}

impl Cpio {
    fn new() -> Self {
        Cpio {
            out: Vec::new(),
            ino: 1,
            follow: false,
            sealed: false,
            newest: 0,
            apart: None,
            left: Vec::new(),
            pack: Vec::new(),
            packable: Vec::new(),
        }
    }

    /// Время изменения для архива, с.
    fn time(&self, seconds: i64) -> u32 {
        u32::try_from(seconds).unwrap_or(u32::MAX).min(self.newest)
    }

    fn entry(&mut self, name: &[u8], mode: u32, data: &[u8]) {
        self.entry_at(name, mode, 0, data);
    }

    fn entry_at(&mut self, name: &[u8], mode: u32, mut time: u32, data: &[u8]) {
        if let Some(apart) = &mut self.apart {
            apart.extend_from_slice(&time.to_le_bytes());
            time = 0;
        }
        let namesize = name.len() + 1;
        let fields = [
            self.ino,
            mode,
            0,
            0,
            1,
            time,
            data.len() as u32,
            0,
            0,
            0,
            0,
            namesize as u32,
            0,
        ];
        self.ino += 1;
        self.out.extend_from_slice(b"070701");
        for v in fields {
            self.out.extend_from_slice(format!("{v:08x}").as_bytes());
        }
        self.out.extend_from_slice(name);
        self.out.push(0);
        self.pad();
        self.out.extend_from_slice(data);
        self.pad();
    }

    /// Данные следующей записи с именем длиной `name` — с границы страницы
    /// (файлы ELF, как в bundle.py): ядро отображает их страницы процессам
    /// прямо из архива. Сдвиг — записью каталога «.» с нулями: корень уже
    /// есть, и разбор её пропускает.
    fn align(&mut self, name: usize) {
        let head = (110 + name + 1).next_multiple_of(4);
        if !(self.out.len() + head).is_multiple_of(ALIGN) {
            let at = self.out.len() + 112 + head;
            self.entry(b".", S_IFDIR | 0o755, &vec![0; at.next_multiple_of(ALIGN) - at]);
        }
    }

    fn pad(&mut self) {
        let n = self.out.len().next_multiple_of(4) - self.out.len();
        self.out.resize(self.out.len() + n, 0);
    }

    /// Дерево `dir` под именем `prefix` (пустое — корень архива), в порядке
    /// `os.walk` у bundle.py: каталог, его файлы и ссылки по имени, затем
    /// подкаталоги по имени.
    fn tree(&mut self, dir: &Path, prefix: &[u8], skip: fn(&[u8]) -> bool) -> Result<(), String> {
        let root = Dir::open(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        self.walk(&root, dir, prefix, skip, 0)
    }

    /// Каталог `dir` (`shown` — путь для ошибок) открыт, и всё в нём
    /// открывается относительно него: подмена пути на ходу не приведёт в
    /// выпуск файл извне (аудит 2026-12-24, С-7).
    fn walk(
        &mut self,
        dir: &Dir,
        shown: &Path,
        prefix: &[u8],
        skip: fn(&[u8]) -> bool,
        depth: usize,
    ) -> Result<(), String> {
        let err = |e| format!("{}: {e}", shown.display());
        if depth > MAX_DEPTH {
            return Err(format!("{}: directories nested deeper than {MAX_DEPTH}", shown.display()));
        }
        if !prefix.is_empty() {
            let time = self.time(dir.time().map_err(err)?);
            self.entry_at(prefix, S_IFDIR | 0o755, time, &[]);
        }
        let mut leaves = Vec::new();
        let mut dirs = Vec::new();
        let left = self.left.len();
        for item in dir.items().map_err(err)? {
            let name = name_bytes(&item.name)?;
            if skip(&name) {
                if secret_file(&name) {
                    let rel = join(prefix, &name);
                    self.left.push(String::from_utf8_lossy(&rel).into_owned());
                }
                continue;
            }
            if self.sealed {
                let mut rel = String::from_utf8_lossy(&join(prefix, &name)).into_owned();
                if item.kind == Kind::Dir {
                    rel.push('/');
                }
                if wsos_manifest::bundle::private_secret(&rel) {
                    continue;
                }
            }
            if item.kind == Kind::Dir {
                dirs.push((name, item));
            } else {
                leaves.push((name, item));
            }
        }
        // Каталог отдаёт имена в любом порядке, а сообщение и выпуск от него не зависят.
        self.left[left..].sort();
        // Имена — байты UTF-8: их порядок тот же, что у строк Python.
        leaves.sort_by(|a, b| a.0.cmp(&b.0));
        dirs.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, item) in leaves {
            let rel = join(prefix, &name);
            let path = shown.join(&item.name);
            let err = |e| format!("{}: {e}", path.display());
            let link = item.kind == Kind::Link;
            if link && !self.follow {
                let target = dir.link(&item.name).map_err(err)?;
                let time = self.time(item.time);
                self.entry_at(&rel, S_IFLNK | 0o777, time, &name_bytes(&target)?);
            } else if link || item.kind == Kind::File {
                let mut file = dir.file(&item.name, link).map_err(|e| {
                    if link {
                        format!("{}: link does not lead to a file", path.display())
                    } else {
                        err(e)
                    }
                })?;
                let meta = file.metadata().map_err(err)?;
                let too_large = || format!("{}: file larger than 4 GiB", path.display());
                if meta.len() > u64::from(u32::MAX) {
                    return Err(too_large());
                }
                let mut data = Vec::new();
                data.try_reserve_exact(meta.len() as usize)
                    .map_err(|_| format!("{}: no memory for {} MiB", path.display(), meta.len() >> 20))?;
                // Файл мог вырасти после проверки.
                (&mut file).take(1 << 32).read_to_end(&mut data).map_err(err)?;
                let perm = if executable(&meta, &data) {
                    0o755
                } else {
                    0o644
                };
                if data.len() > u32::MAX as usize {
                    return Err(too_large());
                }
                if data.starts_with(b"\x7fELF") {
                    self.align(rel.len());
                }
                let time = self.time(safefs::seconds(&meta));
                self.entry_at(&rel, S_IFREG | perm, time, &data);
                if self.pack.iter().any(|dir| under(&rel, dir)) {
                    let end = self.out.len() - (data.len().next_multiple_of(4) - data.len());
                    self.packable.push((rel, time, end - data.len()..end));
                }
            }
            // Прочие (FIFO, сокеты, устройства) bundle.py пропускает.
        }
        for (name, item) in dirs {
            let path = shown.join(&item.name);
            let sub = dir.dir(&item.name).map_err(|e| format!("{}: {e}", path.display()))?;
            if skip(SESSION) && holds_session(&sub) {
                eprintln!("wsos: not in the release: {} (keys of wsos)", path.display());
                continue;
            }
            self.walk(&sub, &path, &join(prefix, &name), skip, depth + 1)?;
        }
        Ok(())
    }

    /// Сжатые копии — в конец архива: файлы ELF остаются на своих границах.
    /// Копия, которую положил автор, не заменяется.
    fn pack(&mut self) {
        let packable = std::mem::take(&mut self.packable);
        let names: std::collections::BTreeSet<&[u8]> = packable.iter().map(|(name, ..)| &name[..]).collect();
        let files: Vec<_> = packable.iter().filter(|(name, _, at)| packed::wanted(name, at.len())).collect();
        let data: Vec<&[u8]> = files.iter().map(|(_, _, at)| &self.out[at.clone()]).collect();
        let copies = packed::pack(&data);
        for ((name, time, _), copies) in files.into_iter().zip(copies) {
            for (end, copy) in [".br", ".gz"].into_iter().zip(copies) {
                let name = [name, end.as_bytes()].concat();
                if let Some(copy) = copy.filter(|_| !names.contains(&name[..])) {
                    self.entry_at(&name, S_IFREG | 0o644, *time, &copy);
                }
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.pack();
        self.apart = None;
        self.entry(b"TRAILER!!!", 0, &[]);
        self.out
    }
}

/// Файл `rel` архива — в каталоге `/dir` выпуска.
fn under(rel: &[u8], dir: &str) -> bool {
    let dir = dir.trim_start_matches('/').as_bytes();
    rel.strip_prefix(dir).is_some_and(|rest| rest.starts_with(b"/"))
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        return name.to_vec();
    }
    let mut out = prefix.to_vec();
    out.push(b'/');
    out.extend_from_slice(name);
    out
}

#[cfg(unix)]
fn name_bytes(name: &std::ffi::OsStr) -> Result<Vec<u8>, String> {
    use std::os::unix::ffi::OsStrExt;
    Ok(name.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn name_bytes(name: &std::ffi::OsStr) -> Result<Vec<u8>, String> {
    // Цель ссылки в Windows — с обратными косыми; в образе путь Unix.
    name.to_str()
        .map(|s| s.replace('\\', "/").into_bytes())
        .ok_or_else(|| format!("{}: name is not UTF-8", name.to_string_lossy()))
}

#[cfg(unix)]
fn executable(meta: &fs::Metadata, _data: &[u8]) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

/// В Windows бита исполнения нет: исполняемый — по первым байтам (ELF или
/// `#!`). Архив тогда может отличаться от собранного в Linux, и база
/// зальётся заново — не ошибка, только лишние байты.
#[cfg(not(unix))]
fn executable(_meta: &fs::Metadata, data: &[u8]) -> bool {
    data.starts_with(b"\x7fELF") || data.starts_with(b"#!")
}

/// Архив cpio каталога `dir` без времени файлов: файлы — от корня архива.
#[cfg(test)]
pub fn cpio(dir: &Path) -> Result<Vec<u8>, String> {
    Ok(archive(dir, b"", 0, |_| false, Vec::new())?.0)
}

/// Архив `dir` со временем файлов (`--rootfs`).
pub fn cpio_dated(dir: &Path) -> Result<Vec<u8>, String> {
    Ok(archive(dir, b"", newest(), |_| false, Vec::new())?.0)
}

/// Файл или ссылка в [`Tree`].
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq)]
pub enum Leaf {
    File { exec: bool, data: Vec<u8> },
    Link(String),
}

/// Дерево базы в памяти: в Windows ссылок и бита исполнения на диске нет.
#[cfg(windows)]
#[derive(Debug, Clone, Default)]
pub struct Tree {
    dirs: std::collections::BTreeMap<String, Tree>,
    leaves: std::collections::BTreeMap<String, Leaf>,
}

#[cfg(windows)]
impl Tree {
    /// Каталог `path`, созданный по дороге.
    pub fn dir(&mut self, path: &str) -> Result<&mut Tree, String> {
        let mut at = self;
        for name in path.split('/').filter(|n| !n.is_empty()) {
            if matches!(name, "." | "..") || name.contains(['\\', ':']) || at.leaves.contains_key(name) {
                return Err(format!("{path}: not a directory of the base"));
            }
            at = at.dirs.entry(name.into()).or_default();
        }
        Ok(at)
    }

    pub fn put(&mut self, path: &str, leaf: Leaf) -> Result<(), String> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self.dir(dir)?;
        if matches!(name, "" | "." | "..") || name.contains(['\\', ':']) || dir.dirs.contains_key(name) {
            return Err(format!("{path}: not a file of the base"));
        }
        dir.leaves.insert(name.into(), leaf);
        Ok(())
    }

    pub fn sub(&self, path: &str) -> Option<&Tree> {
        path.split('/').try_fold(self, |t, name| t.dirs.get(name))
    }

    pub fn get(&self, path: &str) -> Option<&Leaf> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        if dir.is_empty() { self } else { self.sub(dir)? }.leaves.get(name)
    }

    pub fn take(&mut self, path: &str) -> Option<Leaf> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.sub(dir)?;
        self.dir(dir).ok()?.leaves.remove(name)
    }

    /// Кладёт `other` в каталог `path` поверх того, что там есть.
    pub fn merge(&mut self, path: &str, other: Tree) -> Result<(), String> {
        for (name, leaf) in other.leaves {
            self.put(&format!("{path}/{name}"), leaf)?;
        }
        for (name, dir) in other.dirs {
            self.merge(&format!("{path}/{name}"), dir)?;
        }
        Ok(())
    }

    /// На диск, без ссылок.
    pub fn write(&self, to: &Path) -> Result<(), String> {
        let err = |e| format!("{}: {e}", to.display());
        fs::create_dir_all(to).map_err(err)?;
        for (name, leaf) in &self.leaves {
            if let Leaf::File { data, .. } = leaf {
                fs::write(to.join(name), data).map_err(err)?;
            }
        }
        self.dirs.iter().try_for_each(|(name, dir)| dir.write(&to.join(name)))
    }

    /// Архив в том же порядке и с тем же выравниванием, что у каталога.
    pub fn cpio(&self) -> Vec<u8> {
        fn walk(c: &mut Cpio, tree: &Tree, prefix: &[u8]) {
            if !prefix.is_empty() {
                c.entry(prefix, S_IFDIR | 0o755, &[]);
            }
            for (name, leaf) in &tree.leaves {
                let rel = join(prefix, name.as_bytes());
                match leaf {
                    Leaf::Link(to) => c.entry(&rel, S_IFLNK | 0o777, to.as_bytes()),
                    Leaf::File { exec, data } => {
                        if data.starts_with(b"\x7fELF") {
                            c.align(rel.len());
                        }
                        c.entry(&rel, S_IFREG | if *exec { 0o755 } else { 0o644 }, data);
                    }
                }
            }
            for (name, dir) in &tree.dirs {
                walk(c, dir, &join(prefix, name.as_bytes()));
            }
        }
        let mut c = Cpio::new();
        walk(&mut c, self, b"");
        c.finish()
    }
}

/// Архив и файлы `.env*`, которые в него не пошли.
fn archive(
    dir: &Path,
    prefix: &[u8],
    newest: u32,
    skip: fn(&[u8]) -> bool,
    pack: Vec<String>,
) -> Result<(Vec<u8>, Vec<String>), String> {
    if !dir.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    let mut c = Cpio::new();
    c.newest = newest;
    c.pack = pack;
    c.tree(dir, prefix, skip)?;
    let left = std::mem::take(&mut c.left);
    Ok((c.finish(), left))
}

/// Архив секретов: вместо ссылки — файл, на который она ведёт. Ядро ссылок в
/// этом разделе не разбирает, и вместо ключа программа получила бы путь
/// (certbot кладёт в `live/` именно ссылки). `sealed` — без закрытых секретов
/// ([`wsos_manifest::bundle::private_secret`]): машина с TPM держит свои на
/// томе, владелец передаёт их по SSH.
pub fn cpio_secrets(dir: &Path, sealed: bool) -> Result<Vec<u8>, String> {
    if !dir.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    let mut c = Cpio::new();
    c.follow = true;
    c.sealed = sealed;
    c.tree(dir, b"", |_| false)?;
    Ok(c.finish())
}

/// Каталог сеанса `wsos` под своим обычным именем.
const SESSION: &[u8] = b".wsos";

/// Что из корня каталога приложения не идёт в выпуск: `.wsos` — ключи
/// разработки и секреты (`wsos deploy --app .` уложил бы их в выпуск),
/// остальное — история репозитория.
pub const APP_SKIP: [&[u8]; 4] = [SESSION, b".git", b".hg", b".svn"];

/// Каталог сеанса узнаётся по ключам внутри: `--dir` даёт ему любое имя.
fn holds_session(dir: &Dir) -> bool {
    dir.dir(OsStr::new("keys"))
        .is_ok_and(|keys| keys.file(OsStr::new("console_ed25519"), false).is_ok())
}

/// То же по пути.
pub fn is_session(dir: &Path) -> bool {
    dir.join("keys/console_ed25519").is_file()
}

/// Рабочий каталог `work` внутри приложения уходил бы в выпуск вместе с
/// прошлым выпуском; под именем `.wsos` — нет.
pub fn outside(work: &Path, app: &Path) -> Result<(), String> {
    let (Ok(full), Ok(app)) = (work.canonicalize(), app.canonicalize()) else {
        return Ok(());
    };
    match full.strip_prefix(&app) {
        Ok(inside) if !inside.iter().any(|n| n.as_encoded_bytes() == SESSION) => Err(format!(
            "{}: this directory is inside --app, so its files would go into the release. Name one outside it, or call it .wsos",
            work.display()
        )),
        _ => Ok(()),
    }
}

/// Что не идёт в выпуск на любой глубине: [`APP_SKIP`] и файлы
/// окружения `.env`, `.env.*` — в них обычно ключи API, а выпуск читают
/// все, кому его отдали (аудит 2026-12-16, M15). `packages/api/.env` и
/// `.git` подмодуля — так же, как в корне.
pub fn app_skipped(name: &[u8]) -> bool {
    APP_SKIP.contains(&name) || secret_file(name)
}

/// Файлы, которые работающей программе не нужны, а внутри — ключи доступа.
/// `master.key` открывает зашифрованные настройки Rails.
const SECRET_FILES: [&[u8]; 14] = [
    b".env",
    b".envrc",
    b"master.key",
    b".npmrc",
    b".yarnrc.yml",
    b".pypirc",
    b".netrc",
    b".git-credentials",
    b".aws",
    b".ssh",
    b"id_rsa",
    b"id_ecdsa",
    b"id_ed25519",
    b"id_dsa",
];

fn secret_file(name: &[u8]) -> bool {
    SECRET_FILES.contains(&name) || name.starts_with(b".env.")
}

/// Похоже ли содержимое файла `path` слоя на закрытый ключ. Такие файлы
/// остаются в выпуске: ключ программе иногда и нужен, а имя ничего не говорит.
fn holds_key(path: &str, data: &[u8]) -> bool {
    let has = |text: &[u8]| data.windows(text.len()).any(|w| w == text);
    let rails = path.contains("config/credentials/") && path.ends_with(".key");
    let composer = path.ends_with("/auth.json") && (has(b"http-basic") || has(b"github-oauth"));
    rails || composer || has(b"-----BEGIN ") && has(b"PRIVATE KEY-----")
}

/// Предупреждение о закрытых ключах в слое; чужие пакеты держат ключи своих
/// тестов: о них — молча.
fn keys_inside(layer: &[u8]) -> Option<String> {
    let files = entries(layer).ok()?;
    let found: Vec<String> = files
        .iter()
        // Ключ — короткий файл; длинные просматривать незачем.
        .filter(|(_, data)| data.len() < 64 << 10)
        .map(|(name, data)| (String::from_utf8_lossy(name).into_owned(), data))
        .filter(|(name, _)| !name.split('/').any(|d| matches!(d, "node_modules" | "vendor" | "site-packages")))
        .filter(|(name, data)| holds_key(name, data))
        .map(|(name, _)| name)
        .collect();
    let first = found.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    let more = match found.len().saturating_sub(3) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    (!found.is_empty()).then(|| {
        format!("WARNING: private keys go into the release: {first}{more}. Everyone who gets the release reads them: use secrets of the manifest")
    })
}

/// Слой приложения: каталог `app` в `/app` выпуска, без [`app_skipped`].
/// О пропущенных `.env*` говорит: программа, которой нужен сам файл, на
/// машине ищет его и не находит. `m` называет каталоги сайта: их файлам нужны
/// сжатые копии.
pub fn app_layer(app: &Path, m: &Manifest) -> Result<Vec<u8>, String> {
    // Готовый слой из файла выпуска (`wsos update`).
    if app.is_file() {
        let data = fs::read(app).map_err(|e| format!("--app {}: {e}", app.display()))?;
        entries(&data).map_err(|_| format!("--app {}: not a directory", app.display()))?;
        return Ok(data);
    }
    let pack = match m.precompress {
        true => folders(&m.servers).into_iter().map(String::from).collect(),
        false => Vec::new(),
    };
    let (layer, left) = archive(app, b"app", newest(), app_skipped, pack)?;
    if let Some(note) = left_out(&left) {
        eprintln!("wsos: {note}");
    }
    if let Some(note) = keys_inside(&layer) {
        eprintln!("wsos: {note}");
    }
    Ok(layer)
}

/// Строка о файлах `.env*`, не попавших в выпуск. Чужие пакеты держат свои
/// образцы таких файлов: о них — молча.
fn left_out(left: &[String]) -> Option<String> {
    let own: Vec<&str> = left
        .iter()
        .map(String::as_str)
        .filter(|p| !p.split('/').any(|d| d == "node_modules" || d == "vendor"))
        .collect();
    let (first, rest) = own.split_at(own.len().min(3));
    let more = match rest.len() {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    (!first.is_empty()).then(|| {
        format!(
            "not in the release: {}{more} (such files usually hold secrets). Give the values with env or secrets of the manifest; a file the program reads itself needs another name",
            first.join(", ")
        )
    })
}

/// Архив базы: каталог — укладывается, файл — готовый архив (`OUT.base`).
/// Готовый на любой системе тот же до байта, поэтому сервер его узнаёт; у
/// каталога вне Unix нет ни ссылок, ни бита исполнения.
/// Время файлов — только у каталога.
pub fn base_archive(base: &Path) -> Result<Base, String> {
    if base.is_dir() {
        let mut c = Cpio::new();
        c.newest = newest();
        c.apart = Some(Vec::new());
        c.tree(base, b"", |_| false)?;
        let times = c.apart.take().unwrap_or_default();
        let archive = c.finish();
        return Ok(Base { archive, times, components: listed(base)? });
    }
    let data = fs::read(base).map_err(|e| format!("--base {}: {e}", base.display()))?;
    names(&data).map_err(|e| format!("--base {}: {e}", base.display()))?;
    Ok(Base {
        archive: data,
        times: Vec::new(),
        components: listed(base)?,
    })
}

/// Состав базы — файл `БАЗА.components` рядом с каталогом или архивом
/// (`tools/components.py`).
fn listed(base: &Path) -> Result<Option<String>, String> {
    // `база/` и `база` — один каталог.
    let path = suffixed(&base.components().collect::<PathBuf>(), ".components");
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    components::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(text))
}

/// Слой базы.
pub struct Base {
    /// Архив cpio без времени файлов: по его SHA-256 сервер узнаёт базу.
    pub archive: Vec<u8>,
    /// Раздел [`BASE_TIMES`]; пусто или нули — времени нет.
    pub times: Vec<u8>,
    /// Состав базы; `None` — сборка его не записала.
    pub components: Option<String>,
}

impl Base {
    /// Разделы выпуска с этой базой.
    pub fn sections(&self) -> Vec<(&'static str, Vec<u8>)> {
        let mut out = vec![("base", base_ref(&self.archive))];
        if self.times.iter().any(|&b| b != 0) {
            out.push((BASE_TIMES, self.times.clone()));
        }
        if let Some(text) = &self.components {
            out.push((components::SECTION, text.clone().into_bytes()));
        }
        out
    }
}

/// Имена записей архива; оборванный или чужой файл — ошибка.
pub fn names(data: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    Ok(entries(data)?.into_iter().map(|(name, _)| name).collect())
}

/// Запись архива: имя и данные.
pub type Entry<'a> = (&'a [u8], &'a [u8]);

/// Записи архива; оборванный или чужой файл — ошибка.
pub fn entries(data: &[u8]) -> Result<Vec<Entry<'_>>, &'static str> {
    const HEAD: usize = 110;
    const CUT: &str = "the base archive is cut off or damaged";
    if !data.starts_with(b"070701") {
        return Err("not a base archive (a directory or the .base file of wsos bundle)");
    }
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let head = data.get(at..at + HEAD).ok_or(CUT)?;
        if !head.starts_with(b"070701") {
            return Err(CUT);
        }
        let field = |i: usize| {
            std::str::from_utf8(&head[6 + i * 8..14 + i * 8])
                .ok()
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .map(|n| n as usize)
                .ok_or(CUT)
        };
        let (size, name_len) = (field(6)?, field(11)?);
        let body = (at + HEAD + name_len).next_multiple_of(4);
        let name = data.get(at + HEAD..at + HEAD + name_len).ok_or(CUT)?;
        let name = name.strip_suffix(b"\0").ok_or(CUT)?;
        at = (body + size).next_multiple_of(4);
        if at > data.len() {
            return Err(CUT);
        }
        if name == b"TRAILER!!!" {
            return if at == data.len() { Ok(out) } else { Err(CUT) };
        }
        out.push((name, &data[body..body + size]));
    }
}

/// SHA-256 архива без времени файлов: та же сборка в другом каталоге (или в
/// другой раз) — то же приложение.
pub fn undated_digest(archive: &[u8]) -> [u8; 32] {
    const HEAD: usize = 110;
    let mut h = Sha256::new();
    let mut done = 0;
    for (name, _) in entries(archive).unwrap_or_default() {
        // Имя идёт сразу за заголовком; время — шестое поле.
        let head = name.as_ptr() as usize - archive.as_ptr() as usize - HEAD;
        h.update(&archive[done..head + 46]);
        done = head + 54;
    }
    h.update(&archive[done..]);
    h.finalize().into()
}

/// Раздел с SHA-256 файлов из `config` манифеста: сервер сверяет с ними
/// правки с консоли до записи выпуска. `None` — менять нечего или базы нет
/// под рукой, а файл может быть в ней.
fn config_section(spec: &Spec) -> Result<Option<String>, String> {
    let section = |name| spec.sections.iter().find(|(n, _)| *n == name).map(|(_, d)| d);
    let manifest = section("manifest")
        .and_then(|d| std::str::from_utf8(d).ok())
        .and_then(|t| wsos_manifest::Manifest::parse(t).ok());
    let mut files: Vec<(String, [u8; 32])> = Vec::new();
    let layers: Vec<Vec<Entry<'_>>> = [section("rootfs"), spec.base.as_ref()]
        .into_iter()
        .flatten()
        .map(|l| entries(l))
        .collect::<Result<_, _>>()?;
    for path in manifest.iter().flat_map(|m| &m.programs).flat_map(|p| &p.config) {
        if files.iter().any(|(p, _)| p == path) {
            continue;
        }
        let name = path.trim_start_matches('/').as_bytes();
        let found = layers.iter().find_map(|l| l.iter().rev().find(|(n, _)| *n == name));
        match found {
            Some((_, data)) => files.push((path.clone(), Sha256::digest(data).into())),
            None if spec.base.is_none() && section("base").is_some() => return Ok(None),
            None => return Err(format!("config: {path} is not in the release")),
        }
    }
    Ok((!files.is_empty()).then(|| wsos_manifest::configs::section(&files)))
}

/// Файлы в памяти программ: в выпуске их нет.
struct NoMem;

impl wsos_tmpfs::FileData for NoMem {
    fn len(&self) -> u64 {
        0
    }
}

/// Файлы шлюза `wsos-out` ([`wsos_manifest::gateway::paths`]) и их содержимое,
/// как их увидит программа: слои по порядку, ссылки раскрыты. `None` — файла в
/// выпуске нет.
pub fn gateway_files<'a>(m: &Manifest, layers: &[&'a [u8]]) -> Vec<(String, Option<&'a [u8]>)> {
    let paths = wsos_manifest::gateway::paths(m);
    if paths.is_empty() {
        return Vec::new();
    }
    let (tree, _) = wsos_tmpfs::Tree::<NoMem>::from_layers(layers, 0, |_| true);
    let read = |path: &str| match tree.lookup("/", path, true) {
        Ok((_, node)) => match node.kind {
            wsos_tmpfs::Kind::File(data) => Some(data),
            _ => None,
        },
        Err(_) => None,
    };
    paths.into_iter().map(|p| (p.to_string(), read(p))).collect()
}

/// Суммы [`gateway_files`].
pub fn gateway_sums(files: &[(String, Option<&[u8]>)]) -> Vec<(String, [u8; 32])> {
    let sum = |data: &Option<&[u8]>| data.map_or(wsos_manifest::configs::GONE, |d| Sha256::digest(d).into());
    files.iter().map(|(p, d)| (p.clone(), sum(d))).collect()
}

/// Раздел с суммами файлов шлюза: без него сервер не примет выпуск ключа
/// только для кода. `None` — шлюза нет или базы нет под рукой.
fn gateway_section(spec: &Spec) -> Option<String> {
    let section = |name| spec.sections.iter().find(|(n, _)| *n == name).map(|(_, d)| d.as_slice());
    let m = Manifest::parse(std::str::from_utf8(section("manifest")?).ok()?).ok()?;
    if spec.base.is_none() && section("base").is_some() {
        return None;
    }
    let layers: Vec<&[u8]> = spec.base.as_deref().into_iter().chain(section("rootfs")).collect();
    let files = gateway_files(&m, &layers);
    (!files.is_empty()).then(|| wsos_manifest::configs::section(&gateway_sums(&files)))
}

/// Ссылка на архив базы — текст раздела `base`.
pub fn base_ref(archive: &[u8]) -> Vec<u8> {
    format!("{} {}", hex(&Sha256::digest(archive)), archive.len()).into_bytes()
}

/// Что положить в контейнер.
#[derive(Default)]
pub struct Spec {
    /// Разделы по порядку, без `id`.
    pub sections: Vec<(&'static str, Vec<u8>)>,
    /// Архив базы: в `OUT.base` или (с `append_base`) в конец OUT.
    pub base: Option<Vec<u8>>,
    pub append_base: bool,
    /// Эпоха безопасности ядра выпуска, если он его несёт.
    pub epoch: Option<u32>,
    /// Ядро выпуска собрано для тестов.
    pub test_kernel: bool,
    /// Ядро выпуска знает политику TPM с драйверами UEFI.
    pub seals_drivers: bool,
}

impl Spec {
    pub fn add(&mut self, name: &'static str, data: Vec<u8>) {
        self.sections.push((name, data));
    }

    /// Ядро выпуска: ELF (без отладочных данных) и ссылка на него.
    pub fn set_kernel(&mut self, file: &Path) -> Result<(), String> {
        let name = file.display();
        let elf = fs::read(file).map_err(|e| format!("{name}: {e}"))?;
        if elf.len() > MAX_KERNEL {
            return Err(format!(
                "{name}: {} MiB, a debug build or debug data is still in it: take the .kernel file that tools/build.sh writes next to the image with PROFILE=release",
                elf.len() >> 20
            ));
        }
        let (abi, epoch) = wsos_elf::image::chain_marker(&elf)
            .map_err(|e| format!("{name} is not a WS-OS kernel for a release: {e:?}"))?;
        self.add(
            "kernel.ref",
            format!("{abi} {}", hex(&Sha256::digest(&elf))).into_bytes(),
        );
        self.test_kernel = wsos_elf::image::is_test_build(&elf);
        self.seals_drivers = wsos_elf::image::seals_drivers(&elf);
        // Тестовое ядро рабочая машина не примет, а у стендов ключ свой.
        if !self.test_kernel && wsos_elf::image::holds_host_key(&elf) {
            return Err(format!(
                "{name}: the private SSH host key of your computer is inside, and a release would carry it: build the kernel with WSOS_SSH_EMBED_HOST_KEY=0"
            ));
        }
        if self.test_kernel {
            eprintln!(
                "wsos: WARNING: {name} is a test build (test routes, no limits for the gateway address): a production machine refuses it. Build it with PROFILE=release"
            );
        }
        self.add("kernel", elf);
        self.epoch = Some(epoch);
        Ok(())
    }

    /// Раздел `needs` по манифесту `text`; ядро и база — раньше.
    pub fn add_needs(&mut self, text: &str) -> Result<(), String> {
        let mut needs = wsos_manifest::needs::of(text)
            .map_err(|e| format!("manifest:{}: {}", e.line, e.msg))?;
        needs.epoch = self.epoch;
        needs.test_kernel = self.test_kernel;
        needs.seals_drivers = self.seals_drivers;
        // База, собранная раньше или позже этой программы, говорит о себе сама.
        let files = entries(self.base.as_deref().unwrap_or_default()).unwrap_or_default();
        let path = wsos_manifest::base::FILE.trim_start_matches('/').as_bytes();
        let id = files.iter().find(|(name, _)| *name == path);
        if let Some(profiles) = id.and_then(|(_, text)| wsos_manifest::base::parse(text).profiles) {
            needs.set_profiles(profiles);
        }
        self.add(wsos_manifest::needs::SECTION, needs.text().into_bytes());
        Ok(())
    }

    /// Состав приложения — к составу базы. После [`set_base`](Self::set_base).
    pub fn add_components(&mut self, app: &[String]) {
        let at = self.sections.iter().position(|(n, _)| *n == components::SECTION);
        let mut text = match at {
            Some(i) => String::from_utf8_lossy(&self.sections.remove(i).1).into_owned(),
            None => format!("{}\nbase ? base-without-a-list -\n", components::HEADER),
        };
        let base = text.len();
        for line in app {
            text.push_str(line);
            text.push('\n');
        }
        if text.len() as u64 > components::MAX_SECTION {
            // Молча обрезанный список сошёл бы за полный.
            text.truncate(base);
            text.push_str("app ? list-of-packages-is-too-long -\n");
        }
        self.add(components::SECTION, text.into_bytes());
    }

    /// Слой базы: архив, ссылка на него и время его файлов.
    pub fn set_base(&mut self, base: Base) {
        self.sections.extend(base.sections());
        self.base = Some(base.archive);
    }
}

/// Имя ядра, каким его показывает `release --json`.
pub fn kernel_short(file: &Path) -> Result<String, String> {
    let elf = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(wsos_manifest::release::sha_short(&Sha256::digest(&elf).into()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Сводка, как у bundle.py.
pub struct Written {
    pub summary: String,
    pub base_path: Option<PathBuf>,
    /// Первые 12 знаков SHA-256 базы: так её называет `release` на сервере.
    pub base_short: Option<String>,
}

/// Байты контейнера (без базы) по разделам; к разделам дописывается `id`.
pub fn container(sections: &mut Vec<(&'static str, Vec<u8>)>) -> Result<Vec<u8>, String> {
    let mut digest = Sha256::new();
    for (name, data) in sections.iter() {
        digest.update(name.as_bytes());
        digest.update([0]);
        digest.update((data.len() as u64).to_le_bytes());
        digest.update(data);
    }
    sections.push(("id", hex(&digest.finalize()).into_bytes()));
    let mut header = Vec::with_capacity(ALIGN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&1u32.to_le_bytes());
    header.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    let mut offset = ALIGN;
    for (name, data) in sections.iter() {
        let mut field = [0u8; 16];
        if name.len() > 16 {
            return Err(format!("section name {name} is longer than 16 bytes"));
        }
        field[..name.len()].copy_from_slice(name.as_bytes());
        header.extend_from_slice(&field);
        header.extend_from_slice(&(offset as u64).to_le_bytes());
        header.extend_from_slice(&(data.len() as u64).to_le_bytes());
        offset += data.len().next_multiple_of(ALIGN);
    }
    if header.len() > ALIGN {
        return Err("too many sections for a 4 KiB header".into());
    }
    let mut out = header;
    out.resize(ALIGN, 0);
    for (_, data) in sections.iter() {
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(ALIGN), 0);
    }
    debug_assert_eq!(out.len(), offset);
    Ok(out)
}

/// Пишет контейнер в `out` (через `.tmp` и переименование), базу — в
/// `out.base` или в конец `out`.
pub fn write(out: &Path, mut spec: Spec) -> Result<Written, String> {
    if let Some(text) = config_section(&spec)? {
        spec.add(wsos_manifest::configs::SECTION, text.into_bytes());
    }
    if let Some(text) = gateway_section(&spec) {
        spec.add(wsos_manifest::gateway::SECTION, text.into_bytes());
    }
    // Секреты в контейнере — файл только для владельца (аудит 2026-12-17,
    // P2-H7); база секретов не несёт.
    let private = spec.sections.iter().any(|(n, _)| *n == "secrets");
    let img = container(&mut spec.sections)?;
    let base_path = suffixed(out, ".base");
    let mut written_base = None;
    let mut note = String::new();
    if let Some(base) = &spec.base {
        let short = hex(&Sha256::digest(base))[..12].to_string();
        let where_ = if spec.append_base {
            "appended".to_string()
        } else {
            format!("in {}", base_path.display())
        };
        note = format!("; base {short} {} KiB {where_}", base.len() / 1024);
        written_base = Some(short);
    }
    let place = |out: &Path, parts: &[&[u8]], private| {
        safefs::place(out, parts, private).map_err(|e| format!("{}: {e}", out.display()))
    };
    match &spec.base {
        Some(base) if spec.append_base => place(out, &[&img, base], private)?,
        base => {
            if let Some(base) = base {
                place(&base_path, &[base], false)?;
                // Готовый архив — тоже база для `--base`: её состав идёт с ней.
                let list = suffixed(&base_path, ".components");
                let of_base = spec.sections.iter().find(|(n, _)| *n == components::SECTION).map(|(_, d)| {
                    let text = String::from_utf8_lossy(d);
                    text.split_inclusive('\n').filter(|l| !l.starts_with("app ")).collect::<String>()
                });
                match of_base {
                    Some(text) => place(&list, &[text.as_bytes()], false)?,
                    None => drop(fs::remove_file(&list)),
                }
            }
            place(out, &[&img], private)?;
        }
    }
    let parts: Vec<String> = spec
        .sections
        .iter()
        .map(|(n, d)| format!("{n} {} KiB", d.len() / 1024))
        .collect();
    Ok(Written {
        summary: format!("bundle {}: {}{note}", out.display(), parts.join(", ")),
        base_path: (spec.base.is_some() && !spec.append_base).then_some(base_path),
        base_short: written_base,
    })
}

pub fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_layout() {
        let mut s = vec![("manifest", b"x = 1\n".to_vec())];
        let img = container(&mut s).unwrap();
        assert_eq!(img.len(), 3 * ALIGN);
        let parsed = wsos_manifest::bundle::sections(&img[..ALIGN]).unwrap();
        let names: Vec<_> = parsed.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["manifest", "id"]);
        assert_eq!(parsed[0].offset, ALIGN as u64);
        assert_eq!(parsed[0].len, 6);
        // Каждый раздел — с границы 4 КиБ.
        assert_eq!(parsed[1].offset, 2 * ALIGN as u64);
        assert_eq!(parsed[1].len, 64);
    }

    #[test]
    fn config_files_are_named_with_their_hashes() {
        let manifest = b"[program.a]\ncommand = [\"/bin/a\"]\nprofile = \"go\"\nconfig = [\"/app/a.conf\", \"/etc/b.conf\"]\n";
        let cpio = |files: &[(&str, &str)]| {
            let mut c = Cpio::new();
            for (name, data) in files {
                c.entry(name.as_bytes(), 0o100_644, data.as_bytes());
            }
            c.finish()
        };
        let mut spec = Spec::default();
        spec.add("rootfs", cpio(&[("app/a.conf", "new")]));
        spec.add("manifest", manifest.to_vec());
        assert!(config_section(&spec).is_err());
        spec.set_base(Base {
            archive: cpio(&[("app/a.conf", "old"), ("etc/b.conf", "b")]),
            times: Vec::new(),
            components: None,
        });
        let text = config_section(&spec).unwrap().unwrap();
        let files = wsos_manifest::configs::parse_section(text.as_bytes()).unwrap();
        let sha = |d: &str| -> [u8; 32] { Sha256::digest(d.as_bytes()).into() };
        let want = [("/app/a.conf".to_string(), sha("new")), ("/etc/b.conf".to_string(), sha("b"))];
        assert_eq!(files, want);
        // База известна только ссылкой.
        spec.base = None;
        assert_eq!(config_section(&spec).unwrap(), None);
    }

    #[test]
    fn files_of_the_gateway_are_summed_as_the_program_sees_them() {
        let manifest = b"[program.out]\ncommand = [\"/bin/wsos-out\", \"/app/out.toml\"]\nprofile = \"wsos\"\nlisten = [\"7001\"]\nenv = [\"OUT_CA_FILE=/run/secrets/ca\"]\n";
        let cpio = |files: &[(&str, u32, &str)]| {
            let mut c = Cpio::new();
            for (name, mode, data) in files {
                c.entry(name.as_bytes(), *mode, data.as_bytes());
            }
            c.finish()
        };
        let (file, link) = (0o100_644, 0o120_777);
        let base = Base {
            archive: cpio(&[("bin", link, "usr/bin"), ("usr/bin/wsos-out", file, "elf"), ("app/out.toml", file, "old")]),
            times: Vec::new(),
            components: None,
        };
        let of = |layer: Vec<u8>, base: Option<&Base>| {
            let mut spec = Spec::default();
            spec.add("manifest", manifest.to_vec());
            spec.add("rootfs", layer);
            if let Some(b) = base {
                spec.set_base(Base { archive: b.archive.clone(), times: Vec::new(), components: None });
            }
            wsos_manifest::configs::parse_section(gateway_section(&spec).unwrap().as_bytes()).unwrap()
        };
        let sha = |d: &str| -> [u8; 32] { Sha256::digest(d.as_bytes()).into() };
        let want = |rules: [u8; 32]| {
            vec![
                ("/bin/wsos-out".to_string(), sha("elf")),
                ("/app/out.toml".to_string(), rules),
                ("/run/secrets/ca".to_string(), [0; 32]),
            ]
        };
        assert_eq!(of(cpio(&[("app/out.toml", file, "new")]), Some(&base)), want(sha("new")));
        assert_eq!(of(cpio(&[("app/x", file, "")]), Some(&base)), want(sha("old")));
        // Правила за ссылкой на том — уже не файл выпуска.
        assert_eq!(of(cpio(&[("app/out.toml", link, "/data/out.toml")]), Some(&base)), want([0; 32]));
        // База известна только ссылкой, или шлюза нет.
        let mut spec = Spec::default();
        spec.add("manifest", manifest.to_vec());
        spec.add("base", b"x".to_vec());
        assert_eq!(gateway_section(&spec), None);
        let mut spec = Spec::default();
        spec.add("manifest", b"[program.a]\ncommand = [\"/bin/a\"]\nprofile = \"go\"\n".to_vec());
        assert_eq!(gateway_section(&spec), None);
    }

    #[test]
    fn cpio_trailer_and_padding() {
        let c = Cpio::new().finish();
        assert!(c.starts_with(b"070701"));
        assert_eq!(c.len() % 4, 0);
        assert_eq!(&c[110..120], b"TRAILER!!!");
    }
}

#[cfg(all(test, unix))]
mod tree_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wsos-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn components_of_the_base_and_the_app_make_one_section() {
        let d = scratch("parts");
        let base = d.join("base");
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("x"), "1").unwrap();
        let section = |spec: &Spec| {
            let all: Vec<_> = spec.sections.iter().filter(|(n, _)| *n == components::SECTION).collect();
            assert_eq!(all.len(), 1);
            String::from_utf8(all[0].1.clone()).unwrap()
        };
        let mut spec = Spec::default();
        spec.set_base(base_archive(&base).unwrap());
        spec.add_components(&["app npm a 1".into()]);
        assert_eq!(section(&spec), "components 1\nbase ? base-without-a-list -\napp npm a 1\n");
        fs::write(d.join("base.components"), "components 1\nbase npm bun 1.0.0\n").unwrap();
        // `база/` — тот же каталог.
        let slash = PathBuf::from(format!("{}/", base.display()));
        let mut spec = Spec::default();
        spec.set_base(base_archive(&slash).unwrap());
        spec.add_components(&["app npm a 1".into()]);
        assert_eq!(section(&spec), "components 1\nbase npm bun 1.0.0\napp npm a 1\n");
        spec.add_components(&vec!["app npm abcdefghij 1".to_string(); 20_000]);
        assert!(section(&spec).ends_with("app npm a 1\napp ? list-of-packages-is-too-long -\n"));
        // Архив базы несёт свой состав дальше, без приложения.
        spec.add_components(&[]);
        write(&d.join("r"), spec).unwrap();
        let again = base_archive(&d.join("r.base")).unwrap();
        assert_eq!(again.components.as_deref(), Some("components 1\nbase npm bun 1.0.0\n"));
        fs::write(d.join("base.components"), "broken").unwrap();
        assert!(base_archive(&base).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    /// Слой приложения без копии: `archive(app, "app")` — тот же архив,
    /// что у каталога с одним `app/` (так его собирал tools/wsos deploy).
    #[test]
    fn app_layer_without_copy() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let d = scratch("layer");
        let app = d.join("layer/app");
        fs::create_dir_all(app.join("lib/sub")).unwrap();
        fs::write(app.join("server.js"), "x").unwrap();
        fs::write(app.join("lib/run"), "#!").unwrap();
        fs::set_permissions(app.join("lib/run"), fs::Permissions::from_mode(0o700)).unwrap();
        symlink("lib", app.join("l")).unwrap();
        assert_eq!(
            cpio_dated(&d.join("layer")).unwrap(),
            archive(&app, b"app", newest(), |_| false, Vec::new()).unwrap().0
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// Сжатые копии — только у текстов сайта, без замены своих и по ключу.
    #[test]
    fn site_files_get_compressed_copies() {
        let d = scratch("packed");
        let text = "body { color: red }\n".repeat(200);
        for (name, data) in [
            ("public/css/a.css", &text[..]),
            ("public/own.js", &text),
            ("public/own.js.gz", "mine"),
            ("public/short.js", "x"),
            ("public/a.png", &text),
            ("server.js", &text),
            ("public2/b.js", &text),
        ] {
            let file = d.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, data).unwrap();
        }
        let site = "[server.a]\ndefault_server = true\nroot = \"/app/public\"\n";
        let copies = |text: &str| {
            let layer = app_layer(&d, &Manifest::parse(text).unwrap()).unwrap();
            assert_eq!(layer, app_layer(&d, &Manifest::parse(text).unwrap()).unwrap());
            let mut out: Vec<(String, usize)> = entries(&layer)
                .unwrap()
                .iter()
                .map(|(name, data)| (String::from_utf8_lossy(name).into_owned(), data.len()))
                .filter(|(name, _)| name.ends_with(".br") || name.ends_with(".gz"))
                .collect();
            out.sort();
            out
        };
        let got = copies(site);
        let names: Vec<&str> = got.iter().map(|(name, _)| &name[..]).collect();
        assert_eq!(names, ["app/public/css/a.css.br", "app/public/css/a.css.gz", "app/public/own.js.br", "app/public/own.js.gz"]);
        assert_eq!(got[3].1, 4, "the copy of the author stays");
        assert_eq!(copies(&format!("precompress = false\n{site}")).len(), 1);
        assert_eq!(copies("").len(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    /// Чужой каталог любой глубины — ошибка, а не переполнение стека.
    #[test]
    fn a_deep_tree_is_refused() {
        let d = scratch("deep");
        let name = |n: usize| ["d"; 300][..n].join("/");
        fs::create_dir_all(d.join(name(MAX_DEPTH))).unwrap();
        assert!(cpio(&d).is_ok());
        fs::create_dir_all(d.join(name(MAX_DEPTH + 1))).unwrap();
        assert!(cpio(&d).unwrap_err().contains("nested deeper"));
        let _ = fs::remove_dir_all(&d);
    }

    /// Время файлов — в слое приложения, но не в базе и не в хеше «то же
    /// приложение».
    #[test]
    fn layers_keep_file_times() {
        let d = scratch("times");
        let file = d.join("a.js");
        fs::write(&file, "x").unwrap();
        let at = |s: u64| {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
            for p in [&file, &d] {
                fs::File::open(p).unwrap().set_modified(t).unwrap();
            }
            (app_layer(&d, &Manifest::parse("").unwrap()).unwrap(), base_archive(&d).unwrap())
        };
        let ((one, base), (two, same)) = (at(0x6543_2100), at(0x6543_2101));
        assert!(one.windows(8).any(|w| w == b"65432100"));
        assert!(two.windows(8).any(|w| w == b"65432101"));
        assert_eq!(base.archive, same.archive);
        assert_eq!(base.archive, cpio(&d).unwrap());
        // Одна запись — один файл.
        assert_eq!(base.times, 0x6543_2100u32.to_le_bytes());
        assert_eq!(same.times, 0x6543_2101u32.to_le_bytes());
        assert_eq!(base.sections()[0], same.sections()[0]);
        assert_eq!(same.sections()[1], (BASE_TIMES, same.times.clone()));
        assert_eq!(undated_digest(&one), undated_digest(&two));
        fs::write(&file, "y").unwrap();
        assert_ne!(undated_digest(&at(0x6543_2100).0), undated_digest(&one));
        let _ = fs::remove_dir_all(&d);
    }

    /// Файлы ELF — с границы страницы, каким бы ни было имя.
    #[test]
    fn programs_are_page_aligned() {
        let d = scratch("align");
        for n in 1..9 {
            fs::write(d.join("p".repeat(n)), format!("\x7fELF{n}").repeat(n * 700)).unwrap();
            fs::write(d.join(format!("{}.js", "p".repeat(n))), "x".repeat(n)).unwrap();
        }
        let archive = cpio(&d).unwrap();
        for n in 1..9 {
            let data = format!("\x7fELF{n}").repeat(n * 700);
            let at = archive.windows(data.len()).position(|w| w == data.as_bytes());
            assert_eq!(at.unwrap() % ALIGN, 0, "{n}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn private_keys_in_a_layer_are_named() {
        let d = scratch("keys");
        fs::create_dir_all(d.join("node_modules/x")).unwrap();
        fs::create_dir_all(d.join(".ssh")).unwrap();
        fs::write(d.join("cert.pem"), "-----BEGIN CERTIFICATE-----").unwrap();
        fs::write(d.join("node_modules/x/test.pem"), "-----BEGIN PRIVATE KEY-----").unwrap();
        let (layer, left) = archive(&d, b"app", 0, app_skipped, Vec::new()).unwrap();
        assert_eq!((left, keys_inside(&layer)), (vec!["app/.ssh".to_string()], None));
        fs::write(d.join("tls.pem"), "-----BEGIN RSA PRIVATE KEY-----").unwrap();
        let (layer, _) = archive(&d, b"app", 0, app_skipped, Vec::new()).unwrap();
        assert!(keys_inside(&layer).unwrap().contains("release: app/tls.pem. "));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn left_out_names_own_env_files() {
        let of = |l: &[&str]| left_out(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(of(&[]), None);
        assert_eq!(of(&["app/node_modules/x/.env", "app/vendor/y/.env.dist"]), None);
        assert!(of(&["app/.env"]).unwrap().starts_with("not in the release: app/.env (such"));
        let many = of(&["app/.env", "app/vendor/.env", "app/b/.env", "app/c/.env", "app/d/.env.x"]);
        assert!(many.unwrap().contains("app/.env, app/b/.env, app/c/.env and 1 more ("));
        let d = scratch("left");
        fs::create_dir_all(d.join("api")).unwrap();
        fs::write(d.join("api/.env"), "SECRET=1").unwrap();
        fs::write(d.join("api/master.key"), "1").unwrap();
        assert_eq!(archive(&d, b"app", 0, app_skipped, Vec::new()).unwrap().1, ["app/api/.env", "app/api/master.key"]);
        assert_eq!(archive(&d, b"", 0, |_| false, Vec::new()).unwrap().1, [""; 0]);
        let _ = fs::remove_dir_all(&d);
    }

    /// `.env`, `.env.*`, `.git` и `.wsos` — не в выпуске на любой глубине.
    #[test]
    fn app_layer_skips_secrets_everywhere() {
        let d = scratch("skip");
        for f in [
            ".env",
            ".env.production",
            "api/.env",
            "api/.env.local",
            "api/.git/config",
            "api/.wsos/key",
            "api/.svn/entries",
            "api/.hg/store",
            "state/keys/console_ed25519",
            "state/deploy/release.img",
            "api/server.js",
            "api/env.example",
            "api/.environment",
        ] {
            let p = d.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "SECRET=1").unwrap();
        }
        let layer = app_layer(&d, &Manifest::parse("").unwrap()).unwrap();
        let has = |n: &str| layer.windows(n.len()).any(|w| w == n.as_bytes());
        for kept in [
            "app/api/server.js",
            "app/api/env.example",
            "app/api/.environment",
        ] {
            assert!(has(kept), "{kept}");
        }
        for gone in [".env\0", ".env.", "/.git", "/.wsos", "/.svn", "/.hg", "app/state"] {
            assert!(!has(gone), "{gone:?}");
        }
        assert!(outside(&d.join("state/deploy"), &d).is_err() && outside(&d, &d).is_err());
        assert_eq!(outside(&d.join("api/.wsos"), &d), Ok(()));
        assert_eq!(outside(&d, &d.join("api")), Ok(()));
        let _ = fs::remove_dir_all(&d);
    }
}
