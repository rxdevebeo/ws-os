//! `wsos drill` — учебное восстановление: копия данных поднимается с тем же
//! приложением на новой машине в QEMU, и приложение должно ответить.
//!
//! Сверка сумм и баз (`wsos backups verify`) говорит, что копия цела, но
//! не то, что сервис из неё запустится. Рабочий сервер здесь не участвует: у
//! команды нет его адреса. Ключи и правила из копии не берутся (они остались
//! бы от сервера), а хода наружу у машины нет: приложение с настоящими данными
//! не должно разослать письма или списать деньги.
//!
//! Копий до трёх (`/data`, `/db` и `/files`). Пока на месте не все, программы
//! стоят в карантине: иначе они работали бы на половине данных и могли бы их
//! испортить. `/files` загружается без перезагрузки, поэтому карантин нужен и
//! для неё одной.

use crate::dev::{self, Dev};
use crate::devtest::{self, Machine};
use crate::json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use wsos_manifest::Manifest;
use wsos_manifest::server::{Certificate, Name};

macro_rules! note {
    ($($arg:tt)*) => { eprintln!("wsos drill: {}", format!($($arg)*)) };
}

pub struct Options {
    pub dev: dev::Options,
    /// Копия `/data`: архив или каталог `wsos backups`.
    pub data: Option<PathBuf>,
    /// Копия `/db`: то же.
    pub db: Option<PathBuf>,
    /// Копия `/files`: архив `files export`.
    pub files: Option<PathBuf>,
    pub check: Option<String>,
    pub verify: Option<String>,
}

/// Служебные файлы сервера в архиве тома.
const SYSTEM: &str = ".wsos";
const GIB: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Store {
    Data,
    Db,
    Files,
}

impl Store {
    fn place(self) -> &'static str {
        match self {
            Store::Data => "/data",
            Store::Db => "/db",
            Store::Files => "/files",
        }
    }
}

/// Что в копии.
#[derive(Debug, Default, PartialEq, Eq)]
struct Contents {
    /// Область программы → файлов и байт.
    areas: BTreeMap<String, (u64, u64)>,
    /// Служебных файлов сервера.
    system: u64,
}

struct Copy {
    path: PathBuf,
    size: u64,
    contents: Contents,
}

fn at(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}

fn is_system(path: &str) -> bool {
    path.split('/').next() == Some(SYSTEM)
}

/// Область программы, к которой относится `path` архива.
fn area(path: &str, store: Store) -> Option<&str> {
    match store {
        Store::Data => path.strip_prefix(".apps/")?.split('/').next(),
        Store::Db | Store::Files => path.split('/').next(),
    }
    .filter(|a| !a.is_empty())
}

/// Имя копии `wsos backups`: `20261224T010203Z`.
pub fn is_stamp(name: &str) -> bool {
    name.len() == 16
        && name.bytes().enumerate().all(|(i, b)| match i {
            8 => b == b'T',
            15 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
}

/// Архив копии: сам `path` или последняя копия в каталоге. Непригодная
/// последняя — ошибка, а не повод молча взять прежнюю.
fn newest(path: &Path) -> Result<PathBuf, String> {
    if !path.is_dir() {
        return Ok(path.to_path_buf());
    }
    let last = fs::read_dir(path)
        .map_err(|e| at(path, e))?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "tar"))
        .filter(|p| p.file_stem().and_then(|s| s.to_str()).is_some_and(is_stamp))
        .max()
        .ok_or_else(|| at(path, "no copies of wsos backups here (YYYYMMDDTHHMMSSZ.tar)"))?;
    let about = fs::read_to_string(last.with_extension("json")).unwrap_or_default();
    let about = Value::parse(&about).unwrap_or(Value::Null);
    if !about.get("ok").is_true() {
        return Err(at(
            &last,
            "the newest copy did not pass the check of wsos backups (wsos backups verify says why); \
             to try an older one, name its file",
        ));
    }
    Ok(last)
}

fn contents(mut file: impl Read, store: Store) -> Result<Contents, String> {
    let mut reader = wsos_tar::Reader::new();
    let mut out = Contents::default();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the archive is cut short".into());
        }
        let mut input = &buf[..n];
        loop {
            match reader.next(&mut input) {
                Ok(wsos_tar::Event::Entry(e)) => {
                    let size = match e.kind {
                        wsos_tar::Kind::File(size) => Some(size),
                        _ => None,
                    };
                    if store == Store::Data && is_system(&e.path) {
                        out.system += u64::from(size.is_some());
                    } else if let Some(name) = area(&e.path, store) {
                        let (files, bytes) = out.areas.entry(name.into()).or_default();
                        *files += u64::from(size.is_some());
                        *bytes += size.unwrap_or(0);
                    }
                }
                Ok(wsos_tar::Event::Data(_)) => {}
                Ok(wsos_tar::Event::More) => break,
                Ok(wsos_tar::Event::End) => return Ok(out),
                Err(e) => return Err(format!("not a tar archive: {}", e.0)),
            }
        }
    }
}

/// Имя из архива — без управляющих символов терминала.
fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() && c != '\n' { '?' } else { c }).collect()
}

impl Copy {
    fn open(path: &Path, store: Store) -> Result<Copy, String> {
        if store == Store::Files && path.is_dir() {
            return Err(at(
                path,
                "--files takes an archive: tools/files-backup.py tar DIR > files.tar makes it of a directory of copies",
            ));
        }
        let path = newest(path)?;
        let file = fs::File::open(&path).map_err(|e| at(&path, e))?;
        let size = file.metadata().map_err(|e| at(&path, e))?.len();
        let contents = contents(file, store).map_err(|e| at(&path, e))?;
        let copy = Copy { path, size, contents };
        note!("{}", copy.describe(store));
        Ok(copy)
    }

    fn describe(&self, store: Store) -> String {
        let mut parts: Vec<String> = self
            .contents
            .areas
            .iter()
            .map(|(name, (files, bytes))| {
                format!("{} {files} files, {} KiB", clean(name), bytes.div_ceil(1024))
            })
            .collect();
        if parts.is_empty() {
            parts.push("no files of programs".into());
        }
        if self.contents.system > 0 {
            parts.push(format!(
                "{} system files of the server (keys, rules) are left out",
                self.contents.system
            ));
        }
        let place = store.place();
        format!("{place} from {}: {}", self.path.display(), parts.join("; "))
    }

    fn has_files(&self, area: &str) -> bool {
        self.contents.areas.get(area).is_some_and(|(files, _)| *files > 0)
    }
}

/// Архив без служебных файлов: `volume import` берёт их только с `--system`,
/// а с ними на машину пришли бы ключи сервера вместо ключей разработки.
struct Programs<R> {
    file: R,
    reader: wsos_tar::Reader,
    buf: Vec<u8>,
    out: Vec<u8>,
    sent: usize,
    /// Данные идущего файла пропускаются.
    skip: bool,
    /// Дополнение идущего файла до блока.
    padding: usize,
    done: bool,
}

impl<R: Read> Programs<R> {
    fn new(file: R) -> Self {
        Self {
            file,
            reader: wsos_tar::Reader::new(),
            buf: vec![0; 64 * 1024],
            out: Vec::new(),
            sent: 0,
            skip: false,
            padding: 0,
            done: false,
        }
    }

    fn pad(&mut self) {
        self.out.resize(self.out.len() + std::mem::take(&mut self.padding), 0);
    }

    fn more(&mut self) -> std::io::Result<()> {
        let n = self.file.read(&mut self.buf)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let buf = std::mem::take(&mut self.buf);
        let mut input = &buf[..n];
        loop {
            match self.reader.next(&mut input) {
                Ok(wsos_tar::Event::Entry(entry)) => {
                    self.pad();
                    // Корень архива записи не требует.
                    self.skip = is_system(&entry.path) || entry.path.is_empty();
                    if !self.skip {
                        wsos_tar::header(&mut self.out, &entry);
                        if let wsos_tar::Kind::File(size) = entry.kind {
                            self.padding = wsos_tar::padding(size);
                        }
                    }
                }
                Ok(wsos_tar::Event::Data(data)) if !self.skip => self.out.extend_from_slice(data),
                Ok(wsos_tar::Event::Data(_)) => {}
                Ok(wsos_tar::Event::More) => break,
                Ok(wsos_tar::Event::End) => {
                    self.pad();
                    self.out.extend_from_slice(&wsos_tar::END);
                    self.done = true;
                    break;
                }
                Err(e) => return Err(std::io::Error::other(e.0)),
            }
        }
        self.buf = buf;
        Ok(())
    }
}

impl<R: Read> Read for Programs<R> {
    fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
        while self.sent == self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.out.clear();
            self.sent = 0;
            self.more()?;
        }
        let n = to.len().min(self.out.len() - self.sent);
        to[..n].copy_from_slice(&self.out[self.sent..self.sent + n]);
        self.sent += n;
        Ok(n)
    }
}

/// Области программ в `/db` или `/files`: место в них появляется с запуском
/// программы. Копия `/db` обязана содержать каждую.
fn program_areas(m: &Manifest, store: Store) -> Vec<&str> {
    let mut out: Vec<&str> = m
        .programs
        .iter()
        .filter(|p| match store {
            Store::Data => false,
            Store::Db => p.process.db,
            Store::Files => p.process.files,
        })
        .map(|p| p.process.area.as_str())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Копии против манифеста — до сборки образа. Возвращает предупреждения.
fn fits(m: &Manifest, data: Option<&Copy>, db: Option<&Copy>, files: Option<&Copy>) -> Result<Vec<String>, String> {
    let areas = program_areas(m, Store::Db);
    match (m.volume, data) {
        (true, None) => {
            return Err("the manifest keeps data in /data (volume = true): name its copy, COPY.tar or a directory of copies".into());
        }
        (false, Some(_)) => {
            return Err("a copy of /data is given, but the manifest has no volume = true".into());
        }
        _ => {}
    }
    match (areas.is_empty(), db) {
        (false, None) => {
            return Err(format!(
                "{} keeps files in /db: name its copy with --db (ssh HOST db export > db.tar)",
                areas.join(", ")
            ));
        }
        (true, Some(_)) => return Err("--db: no program in the manifest has db = true".into()),
        _ => {}
    }
    if let Some(copy) = db
        && let Some(name) = areas.iter().find(|a| !copy.has_files(a))
    {
        return Err(at(&copy.path, format!("no files of {name}, which keeps its data in /db")));
    }
    let mut notes = Vec::new();
    if let Some(copy) = data {
        if copy.contents.areas.values().all(|(files, _)| *files == 0) {
            return Err(at(&copy.path, "no files of programs in the copy"));
        }
        for name in m.areas().into_iter().filter(|a| !copy.has_files(a)) {
            notes.push(format!("{name} has no files in the copy of /data: it starts empty"));
        }
    }
    let areas = m.files_areas();
    match files {
        // Не отказ: копия `/files` бывает много больше остальных.
        None if !areas.is_empty() => notes.push(
            "/files is empty on this machine: name its copy with --files (ssh HOST files export > files.tar)".into(),
        ),
        None => {}
        Some(_) if areas.is_empty() => return Err("--files: no program in the manifest has files = true".into()),
        Some(copy) => {
            let full = |a: &&String| copy.has_files(a);
            if let Some(other) = copy.contents.areas.keys().filter(full).find(|a| !areas.contains(&a.as_str())) {
                return Err(at(
                    &copy.path,
                    format!("files of {}, but no such program with files = true is in the manifest", clean(other)),
                ));
            }
            if !areas.iter().any(|a| copy.has_files(a)) {
                return Err(at(&copy.path, "no files of programs in the copy"));
            }
            for name in areas.iter().filter(|a| !copy.has_files(a)) {
                notes.push(format!("{name} has no files in the copy of /files: it starts empty"));
            }
        }
    }
    Ok(notes)
}

/// Куда спрашивать и адрес имени сайта. Сайт отвечает на своё имя, а не на
/// 127.0.0.1.
fn target(dev: &Dev, check: Option<&str>) -> Result<(String, Option<String>), String> {
    let site = dev.manifest().servers.iter().find_map(|s| {
        let name = s.names.iter().find_map(|n| match n {
            Name::Exact(name) => Some(name),
            Name::Wildcard(_) => None,
        })?;
        Some((name, s.certificate != Certificate::Off))
    });
    let (Some((name, tls)), false) = (site, check.is_some_and(|c| c.contains("://"))) else {
        return Ok((devtest::check_url(dev, check)?, None));
    };
    let (scheme, guest) = if tls { ("https", dev.manifest().tls_port) } else { ("http", 80) };
    let port = dev.host_port(guest).ok_or_else(|| format!("{name}: port {guest} is not forwarded"))?;
    let path = check.unwrap_or("/").trim_start_matches('/');
    Ok((
        format!("{scheme}://{name}:{port}/{path}"),
        Some(format!("{name}:{port}:127.0.0.1")),
    ))
}

/// Размер дисков: новые данные рядом с прежними.
fn disk_size(copies: &[&Copy]) -> u64 {
    let largest = copies.iter().map(|c| c.size).max().unwrap_or(0);
    (largest.saturating_mul(2) + GIB).next_multiple_of(GIB).max(dev::DISK)
}

/// Программы и задания, которые стоят, пока данные загружены наполовину.
fn held(m: &Manifest) -> Vec<&str> {
    let programs = m.programs.iter().map(|p| p.process.name.as_str());
    let areas: Vec<&str> = m.programs.iter().map(|p| p.process.area.as_str()).collect();
    // Задания в области программы карантин держит вместе с ней.
    let jobs = m.jobs.iter().map(|j| &j.process);
    let jobs = jobs.filter(|p| !areas.contains(&p.area.as_str())).map(|p| p.name.as_str());
    programs.chain(jobs).collect()
}

/// Есть ли в ответе `db` или `files` все области: до запуска своей программы
/// области нет, и загрузка в неё была бы отказом.
fn areas_open(status: &str, areas: &[&str]) -> bool {
    areas.iter().all(|a| status.lines().any(|l| l.trim_start().starts_with(&format!("{a}: "))))
}

struct Drill {
    machine: Machine,
    data: Option<Copy>,
    db: Option<Copy>,
    files: Option<Copy>,
}

impl Drill {
    fn console(&self, args: &[&str]) -> Result<String, String> {
        self.machine.dev.console.output(args)
    }

    /// Загрузить копию и дождаться машины, если загрузка её перезагружает.
    fn load(&mut self, store: Store) -> Result<(), String> {
        let copy = match store {
            Store::Data => &self.data,
            Store::Db => &self.db,
            Store::Files => &self.files,
        };
        let Some(copy) = copy else { return Ok(()) };
        let start = Instant::now();
        let file = fs::File::open(&copy.path).map_err(|e| at(&copy.path, e))?;
        let console = &self.machine.dev.console;
        let what = store.place();
        let answer = match store {
            Store::Data => console.feed(&["volume", "import", "--replace"], &mut Programs::new(file)),
            Store::Db => console.feed(&["db", "import", "--replace"], &mut { file }),
            Store::Files => console.feed(&["files", "import"], &mut { file }),
        };
        answer.map_err(|e| {
            let hint = if e.contains("out of memory") || e.contains("out of kernel memory") {
                " (--memory gives the machine more)"
            } else {
                ""
            };
            format!("{what} does not load: {}{hint}", clean(&e))
        })?;
        if store != Store::Files {
            self.restarted()?;
        }
        note!("{what} is loaded, {} s", start.elapsed().as_secs());
        Ok(())
    }

    fn restarted(&mut self) -> Result<(), String> {
        self.machine.wait_exit(120)?;
        self.machine.boot()
    }

    fn wait_areas(&self, store: Store) -> Result<(), String> {
        let areas = program_areas(self.machine.dev.manifest(), store);
        let place = store.place();
        let start = Instant::now();
        while !areas_open(&self.console(&[&place[1..]])?, &areas) {
            if start.elapsed() >= self.machine.boot_deadline {
                return Err(format!("{} did not start: there is no place in {place} for the copy", areas.join(", ")));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(())
    }

    /// Все копии на место и последняя загрузка. Возвращает место в логе, с
    /// которого она начинается.
    fn restore(&mut self) -> Result<u64, String> {
        self.machine.boot()?;
        if self.db.is_some() {
            self.wait_areas(Store::Db)?;
        }
        if self.files.is_some() {
            self.wait_areas(Store::Files)?;
        } else if self.data.is_none() || self.db.is_none() {
            let mark = self.machine.mark();
            self.load(Store::Db)?;
            self.load(Store::Data)?;
            return Ok(mark);
        }
        let names: Vec<String> =
            held(self.machine.dev.manifest()).into_iter().map(String::from).collect();
        for name in &names {
            self.console(&["quarantine", name])?;
        }
        self.load(Store::Files)?;
        self.load(Store::Db)?;
        self.load(Store::Data)?;
        for name in &names {
            self.console(&["quarantine", "lift", name, "--same-release"])?;
        }
        // Загрузка с начала: с заданиями `before` и порядком запуска.
        let mark = self.machine.mark();
        self.console(&["reboot"])?;
        self.restarted()?;
        Ok(mark)
    }

    fn run(&mut self) -> Result<Vec<String>, String> {
        let mark = self.restore()?;
        note!("the data is in place, waiting for the application");
        self.machine.settled(mark, true, &[]).map_err(|e| {
            let log = devtest::last_lines(&self.machine.log_since(mark), 12);
            format!("{e}\nend of the log:\n{}", clean(&log))
        })
    }
}

/// Файлы машины, где есть данные или секреты.
fn wipe(disks: &[PathBuf], run: &Path) -> Result<(), String> {
    let own = ["wsos.img", "ramdisk", "releases.img"].map(|n| run.join(n));
    for path in disks.iter().chain(&own) {
        match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(at(path, e)),
            _ => {}
        }
    }
    Ok(())
}

pub fn run(mut opts: Options) -> Result<(), String> {
    let start = Instant::now();
    let text = fs::read_to_string(&opts.dev.manifest).map_err(|e| at(&opts.dev.manifest, e))?;
    let manifest = Manifest::parse(&text)
        .map_err(|e| format!("{}:{}: {}", opts.dev.manifest.display(), e.line, e.msg))?;
    let open = |path: Option<PathBuf>, store| path.map(|p| Copy::open(&p, store)).transpose();
    let data = open(opts.data.take(), Store::Data)?;
    let db = open(opts.db.take(), Store::Db)?;
    let files = open(opts.files.take(), Store::Files)?;
    for n in fits(&manifest, data.as_ref(), db.as_ref(), files.as_ref())? {
        note!("{n}");
    }
    let copies: Vec<&Copy> = data.iter().chain(&db).chain(&files).collect();
    opts.dev.disk = disk_size(&copies);
    if opts.dev.isolated {
        note!("the machine has no way out to the network: the application cannot send anything (--online)");
    }

    let dev = dev::prepare(opts.dev)?;
    let (disks, run, log) = (dev.data_disks(), dev.run.clone(), dev.log_path());
    let asked = opts.check.is_some() || opts.verify.is_some();
    let result = target(&dev, opts.check.as_deref()).and_then(|(url, resolve)| {
        let machine = Machine::for_drill(dev, url.clone(), resolve, opts.verify)?;
        let mut drill = Drill { machine, data, db, files };
        let result = drill.run();
        drill.machine.stop();
        Ok((url, result?))
    });
    let wiped = wipe(&disks, &run);
    let (url, notes) = result.map_err(|e| {
        format!("the copy does NOT work: {e}\nlog of the machine: {}", log.display())
    })?;
    println!(
        "the copy works: {url} {} ({} s in all)",
        notes.join("; "),
        start.elapsed().as_secs()
    );
    if !asked {
        println!("only this page was asked: name one that reads the data with --check, or test it with --verify");
    }
    wiped.map_err(|e| format!("the data of the copy is still on this computer: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsos_tar::{Entry, Kind};

    fn archive(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, data) in entries {
            let kind = data.map_or(Kind::Dir, |d| Kind::File(d.len() as u64));
            wsos_tar::header(&mut out, &Entry { path: (*path).into(), mode: 0o640, mtime: 7, kind });
            if let Some(d) = data {
                out.extend_from_slice(d);
                out.resize(out.len() + wsos_tar::padding(d.len() as u64), 0);
            }
        }
        out.extend_from_slice(&wsos_tar::END);
        out
    }

    fn copy(entries: &[(&str, Option<&[u8]>)], store: Store) -> Copy {
        let bytes = archive(entries);
        let contents = contents(&bytes[..], store).unwrap();
        Copy { path: "copy.tar".into(), size: bytes.len() as u64, contents }
    }

    fn manifest(text: &str) -> Manifest {
        Manifest::parse(text).unwrap()
    }

    const APP: &str = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n";

    /// Чтение любыми кусками даёт архив без служебных файлов.
    #[test]
    fn system_files_are_left_out() {
        let long = "d".repeat(130);
        let nested = format!(".apps/app/{long}");
        let big = vec![b'x'; 200_000];
        let from = archive(&[
            (".wsos", None),
            (".wsos/ssh_keys", Some(b"key")),
            (".apps/app", None),
            (".apps/app/a", Some(b"one")),
            (".wsos/rules", Some(b"")),
            (&nested, Some(&big)),
            (".apps/app/empty", Some(b"")),
        ]);
        let want = archive(&[
            (".apps/app", None),
            (".apps/app/a", Some(b"one")),
            (&nested, Some(&big)),
            (".apps/app/empty", Some(b"")),
        ]);
        for size in [1, 511, 512, 1 << 20] {
            struct Slow<'a>(&'a [u8], usize);
            impl Read for Slow<'_> {
                fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
                    let n = self.1.min(to.len());
                    self.0.read(&mut to[..n])
                }
            }
            let mut got = Vec::new();
            Programs::new(Slow(&from, size)).read_to_end(&mut got).unwrap();
            assert!(got == want, "{size}");
        }
        let cut = &from[..from.len() - 2000];
        assert!(Programs::new(cut).read_to_end(&mut Vec::new()).is_err());
        assert!(contents(cut, Store::Data).unwrap_err().contains("cut short"));
    }

    #[test]
    fn contents_by_program() {
        let c = copy(
            &[
                (".wsos/ssh_keys", Some(b"key")),
                (".apps/app/a", Some(b"one")),
                (".apps/app/b/c", Some(b"four")),
                (".apps/side", None),
            ],
            Store::Data,
        );
        assert_eq!(c.contents.system, 1);
        assert_eq!(c.contents.areas["app"], (2, 7));
        assert_eq!(c.contents.areas["side"], (0, 0));
        let text = c.describe(Store::Data);
        assert!(text.contains("app 2 files, 1 KiB; side 0 files"), "{text}");
        assert!(text.contains("1 system files"), "{text}");
        let db = copy(&[("app", None), ("app/x.db", Some(b"data"))], Store::Db);
        assert!(db.has_files("app") && !db.has_files("other"));
    }

    #[test]
    fn copies_must_match_the_manifest() {
        let err = |r: Result<Vec<String>, String>| r.unwrap_err();
        let volume = manifest(&format!("volume = true\n{APP}"));
        let full = copy(&[(".apps/app/a", Some(b"one"))], Store::Data);
        assert_eq!(fits(&volume, Some(&full), None, None), Ok(vec![]));
        assert!(err(fits(&volume, None, None, None)).contains("name its copy"));
        assert!(err(fits(&manifest(APP), Some(&full), None, None)).contains("no volume = true"));
        let empty = copy(&[(".apps/app", None)], Store::Data);
        assert!(err(fits(&volume, Some(&empty), None, None)).contains("no files of programs"));
        let other = copy(&[(".apps/old/a", Some(b"one"))], Store::Data);
        assert!(fits(&volume, Some(&other), None, None).unwrap()[0].contains("app has no files"));

        let both = manifest(&format!("volume = true\n{APP}db = true\n"));
        assert!(err(fits(&both, Some(&full), None, None)).contains("--db"));
        let db = copy(&[("app/x.db", Some(b"data"))], Store::Db);
        assert_eq!(fits(&both, Some(&full), Some(&db), None), Ok(vec![]));
        assert!(err(fits(&volume, Some(&full), Some(&db), None)).contains("db = true"));
        let missing = copy(&[("side/x.db", Some(b"data"))], Store::Db);
        assert!(err(fits(&both, Some(&full), Some(&missing), None)).contains("no files of app"));
    }

    #[test]
    fn files_are_optional_but_not_foreign() {
        let err = |r: Result<Vec<String>, String>| r.unwrap_err();
        let m = manifest(&format!("{APP}files = true\n"));
        assert!(fits(&m, None, None, None).unwrap()[0].contains("--files"));
        let good = copy(&[("app", None), ("app/up/a", Some(b"one"))], Store::Files);
        assert!(good.describe(Store::Files).starts_with("/files from copy.tar: app 1 files"));
        assert_eq!(fits(&m, None, None, Some(&good)), Ok(vec![]));
        assert!(err(fits(&manifest(APP), None, None, Some(&good))).contains("files = true"));
        let empty = copy(&[("app", None)], Store::Files);
        assert!(err(fits(&m, None, None, Some(&empty))).contains("no files of programs"));
        let foreign = copy(&[("app/a", Some(b"1")), ("old/a", Some(b"1"))], Store::Files);
        assert!(err(fits(&m, None, None, Some(&foreign))).contains("files of old"));
        let dir = Copy::open(&std::env::temp_dir(), Store::Files).err().unwrap();
        assert!(dir.contains("files-backup.py tar"), "{dir}");
    }

    #[test]
    fn newest_copy_must_be_good() {
        let d = std::env::temp_dir().join(format!("wsos-cli-drill-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        assert!(newest(&d).unwrap_err().contains("no copies"));
        for (name, about) in [
            ("20261223T010203Z", "{\"ok\": true}"),
            ("20261224T010203Z", "{\"ok\": false, \"why\": [\"x\"]}"),
        ] {
            fs::write(d.join(format!("{name}.tar")), "").unwrap();
            fs::write(d.join(format!("{name}.json")), about).unwrap();
        }
        fs::write(d.join("zzz.tar"), "").unwrap();
        assert!(newest(&d).unwrap_err().contains("20261224T010203Z.tar: the newest copy did not pass"));
        let old = d.join("20261223T010203Z.tar");
        assert_eq!(newest(&old).unwrap(), old);
        fs::write(d.join("20261224T010203Z.json"), "{\"ok\": true}").unwrap();
        assert_eq!(newest(&d).unwrap(), d.join("20261224T010203Z.tar"));
        // Без описания проверка не закончена.
        fs::remove_file(d.join("20261224T010203Z.json")).unwrap();
        assert!(newest(&d).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn areas_and_disks() {
        let status = "/db: 4096 MiB\n  app: 1 names, 0 of 5 MiB\n  cache: 1 MiB\n";
        assert!(areas_open(status, &["app"]));
        assert!(!areas_open(status, &["app", "side"]));
        assert!(!areas_open("the database store is not mounted\n", &["app"]));
        let mut c = copy(&[("app/x", Some(b"1"))], Store::Db);
        assert_eq!(disk_size(&[&c]), dev::DISK);
        c.size = 5 * GIB + 1;
        assert_eq!(disk_size(&[&c]), 12 * GIB);
    }

    #[cfg(unix)]
    #[test]
    fn sites_are_asked_by_name() {
        let d = std::env::temp_dir().join(format!("wsos-cli-drill-site-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let site = "[server.site]\nserver_name = [\"example.com\"]\nssl_certificate = \"off\"\nroot = \"/app/public\"\n";
        let dev = dev::test_dev(&d.join("site"), site);
        let (url, resolve) = target(&dev, Some("/health")).unwrap();
        assert_eq!(url, "http://example.com:8080/health");
        assert_eq!(resolve.as_deref(), Some("example.com:8080:127.0.0.1"));
        assert_eq!(target(&dev, Some("http://x/y")).unwrap(), ("http://x/y".into(), None));
        let app = dev::test_dev(&d.join("app"), APP);
        assert_eq!(target(&app, None).unwrap(), ("http://127.0.0.1:11000/".into(), None));
        fs::remove_dir_all(&d).unwrap();
    }
}
