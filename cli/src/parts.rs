//! Части WS-OS, собранные в Windows без WSL и Docker: ядро и `wsos-image` —
//! cargo из репозитория, база — из тех же закреплённых пакетов, что берут
//! `tools/fetch-*.sh`. В Linux это делают `tools/wsos` и `tools/build.sh`.
//!
//! Скачивают и распаковывают `curl.exe` и `tar.exe` из самой Windows. Пакеты на
//! диск не распаковываются: в них символьные ссылки, а Windows создаёт их
//! только с особым правом. База сразу складывается в архив.

use crate::bundle::{self, Leaf, Tree};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use wsos_manifest::{components, contracts};
use wsos_tar::{Event, Kind, Reader};

/// Меняется вместе с составом базы: готовый архив с другим номером не берётся.
const RECIPE: u32 = 1;
const LINUX: &str = "x86_64-unknown-linux-gnu";
const KERNEL: &str = "x86_64-unknown-none";
/// Программы WS-OS в базе.
const OURS: [&str; 3] = ["wsos-tls", "wsos-acme", "wsos-out"];
/// Пакеты Node.js в `image.lock` (`tools/fetch-node.sh`).
const NODE: [&str; 14] = [
    "nodejs",
    "ada-libs",
    "brotli-libs",
    "c-ares",
    "icu-data-full",
    "icu-libs",
    "libcrypto3",
    "libssl3",
    "nghttp2-libs",
    "simdjson",
    "simdutf",
    "sqlite-libs",
    "zlib",
    "zstd-libs",
];

fn shown(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}

/// Скачанное и собранное — вне репозитория, как в Linux (`tools/env.sh`).
fn cache() -> Result<PathBuf, String> {
    let of = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    of("XDG_CACHE_HOME")
        .or_else(|| of("LOCALAPPDATA"))
        .map(|dir| dir.join("wsos"))
        .ok_or_else(|| "LOCALAPPDATA is not set".into())
}

fn target() -> Result<PathBuf, String> {
    match std::env::var_os("WSOS_TARGET_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => std::path::absolute(&dir).map_err(|e| shown(Path::new(&dir), e)),
        None => Ok(cache()?.join("target")),
    }
}

/// Программа самой Windows, а не та, что раньше в PATH (Git приносит свой tar).
fn system(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&root).join("System32").join(name)
}

/// QEMU: `WSOS_QEMU`, затем PATH, затем место, куда его ставит установщик.
pub fn qemu() -> OsString {
    const NAME: &str = "qemu-system-x86_64.exe";
    if let Some(set) = std::env::var_os("WSOS_QEMU").filter(|v| !v.is_empty()) {
        return set;
    }
    in_path(NAME)
        .or_else(|| installed(&[&format!(r"qemu\{NAME}")]))
        .map_or_else(|| NAME.into(), PathBuf::into_os_string)
}

fn in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    // Пустая и относительная запись PATH — текущий каталог: проект подставил бы свою программу.
    std::env::split_paths(&path).filter(|d| d.is_absolute()).map(|d| d.join(name)).find(|p| p.is_file())
}

fn installed(under: &[&str]) -> Option<PathBuf> {
    let roots = ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(std::env::var_os);
    roots.flat_map(|r| under.iter().map(move |u| Path::new(&r).join(u))).find(|p| p.is_file())
}

/// `cargo` из репозитория: так rustup берёт закреплённый в нём компилятор.
fn cargo(repo: &Path) -> Command {
    let mut c = Command::new("cargo");
    c.current_dir(repo).stdin(Stdio::null()).stdout(Stdio::from(std::io::stderr()));
    // Настройки другой сборки к этой не относятся.
    for name in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET"] {
        c.env_remove(name);
    }
    c
}

fn done(c: &mut Command, what: &str) -> Result<(), String> {
    let status = c.status().map_err(|e| {
        let name = c.get_program().display();
        match e.kind() {
            std::io::ErrorKind::NotFound => format!("{what}: no {name}; install Rust from https://rustup.rs"),
            _ => format!("{what}: {name}: {e}"),
        }
    })?;
    if status.success() { Ok(()) } else { Err(format!("{what}: {status}")) }
}

fn said(c: &mut Command) -> Result<String, String> {
    let name = c.get_program().display().to_string();
    let out = c.stdin(Stdio::null()).stderr(Stdio::null()).output().map_err(|e| format!("{name}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{name}: {}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Коммит и его день для ядра (`tools/build-id.sh`); без Git — `unknown`.
fn build_id(repo: &Path) -> (String, String) {
    let set = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    if let Some(commit) = set("WSOS_COMMIT") {
        return (commit, set("WSOS_COMMIT_DATE").unwrap_or_default());
    }
    let git = |args: &[&str]| {
        said(Command::new("git").current_dir(repo).env("GIT_OPTIONAL_LOCKS", "0").env("TZ", "UTC").args(args))
    };
    let Ok(mut commit) = git(&["rev-parse", "HEAD"]) else {
        return Default::default();
    };
    let date = git(&["show", "-s", "--format=%cd", "--date=format-local:%Y-%m-%d", "HEAD"]).unwrap_or_default();
    let ours = ["status", "--porcelain", "-uno", "--", ".", ":!docs", ":!userland", ":!site", ":!*.md"];
    if git(&ours).is_ok_and(|s| !s.is_empty()) {
        commit.push_str("+dirty");
    }
    (commit, date)
}

/// Ядро и `wsos-image` из исходников: как в `tools/docker-image.sh stage`, без
/// вшитых ключей — ключ консоли приходит в секретах ramdisk. Ядро ложится в `run`:
/// каталог сборки у сеансов общий.
pub fn kernel(repo: &Path, run: &Path) -> Result<(PathBuf, PathBuf), String> {
    let target = target()?;
    eprintln!("wsos: kernel: building from {} (the first build takes about 10 minutes)", repo.display());
    let (commit, date) = build_id(repo);
    let mut c = cargo(repo);
    c.args(["--config", "kernel/mitigations.toml", "build", "--locked", "--release"])
        .args(["-p", "wsos-kernel", "--target", KERNEL, "--target-dir"])
        .arg(&target)
        .env("WSOS_COMMIT", commit)
        .env("WSOS_COMMIT_DATE", date)
        // За NAT QEMU все клиенты приходят с адреса шлюза.
        .env("WSOS_TRUST_GATEWAY", "1")
        .env("WSOS_TEST_ROUTES", "0")
        .env("WSOS_MANIFEST_NORESTART", "0")
        .env_remove("WSOS_SSH_HOST_KEY")
        .env_remove("WSOS_SSH_AUTHORIZED_KEYS");
    done(&mut c, "kernel")?;

    let mut c = cargo(repo);
    c.args(["build", "--locked", "--release", "-p", "wsos-image", "--target-dir"]).arg(&target);
    done(&mut c, "wsos-image")?;

    // Без отладочных данных: загрузчик читает файл целиком.
    let ready = run.join("wsos-kernel");
    let objcopy = toolchain(repo, "rust-objcopy.exe")?;
    let built = target.join(KERNEL).join("release").join("wsos-kernel");
    done(Command::new(objcopy).arg("--strip-all").arg(built).arg(&ready), "rust-objcopy")?;
    Ok((ready, target.join("release").join("wsos-image.exe")))
}

/// Программа из закреплённого компилятора.
fn toolchain(repo: &Path, name: &str) -> Result<PathBuf, String> {
    let root = said(Command::new("rustc").current_dir(repo).args(["--print", "sysroot"]))?;
    let libs = Path::new(&root).join("lib").join("rustlib");
    fs::read_dir(&libs)
        .map_err(|e| shown(&libs, e))?
        .flatten()
        .map(|d| d.path().join("bin").join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("no {name}: rustup component add llvm-tools-preview"))
}

/// Закреплённый пакет Alpine из `image.lock`.
#[derive(Debug, PartialEq)]
struct Pin {
    branch: String,
    section: String,
    name: String,
    version: String,
    sum: String,
}

struct Pins {
    alpine: Vec<Pin>,
    /// Пакеты Debian с libc для сборки: адрес и сумма.
    debian: Vec<(String, String)>,
    /// Версия и сумма архива Bun под musl.
    bun: (String, String),
}

fn pins(lock: &str) -> Result<Pins, String> {
    let (mut alpine, mut debian, mut bun) = (Vec::new(), Vec::new(), None);
    for line in lock.lines() {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["bun", version, sum] => bun = Some((version.to_string(), sum.to_string())),
            ["windows-libc", url, sum] => debian.push((url.to_string(), sum.to_string())),
            [repo, name, version, sum] if let Some(repo) = repo.strip_prefix("alpine-") => {
                let (branch, section) = repo.split_once('-').unwrap_or((repo, "main"));
                alpine.push(Pin {
                    branch: branch.into(),
                    section: section.into(),
                    name: name.into(),
                    version: version.into(),
                    sum: sum.into(),
                });
            }
            _ => {}
        }
    }
    Ok(Pins { alpine, debian, bun: bun.ok_or("image.lock: no line of bun")? })
}

impl Pins {
    fn package(&self, name: &str) -> Result<&Pin, String> {
        self.alpine.iter().find(|p| p.name == name).ok_or_else(|| format!("image.lock: no package {name}"))
    }
}

fn sum(path: &Path) -> Result<String, String> {
    fs::read(path).map(|d| bundle::hex(&Sha256::digest(d))).map_err(|e| shown(path, e))
}

/// Файл с этой суммой: из кэша или из сети.
fn fetch(url: &str, name: &str, expected: &str) -> Result<PathBuf, String> {
    let dir = cache()?.join("download");
    let file = dir.join(name);
    if file.is_file() && sum(&file)? == expected {
        return Ok(file);
    }
    fs::create_dir_all(&dir).map_err(|e| shown(&dir, e))?;
    eprintln!("wsos: downloading {url}");
    let part = dir.join(format!("{name}.{}.part", std::process::id()));
    let mut c = Command::new(system("curl.exe"));
    // -q — первым: настройки пользователя к закачке не относятся.
    c.args(["-q", "--proto", "=https", "--proto-redir", "=https", "-sSfL", "--retry", "2", "-o"]).arg(&part).arg(url);
    let got = done(c.stdin(Stdio::null()), &format!("download of {url}")).and_then(|()| sum(&part));
    let result = match got {
        Ok(got) if got == expected => fs::rename(&part, &file).map_err(|e| shown(&file, e)),
        Ok(got) => Err(format!("{url}: SHA-256 is {got}, image.lock has {expected}")),
        Err(e) => Err(e),
    };
    if result.is_err() {
        let _ = fs::remove_file(&part);
    }
    result.map(|()| file)
}

fn package(pins: &Pins, name: &str) -> Result<PathBuf, String> {
    let Pin { branch, section, name, version, sum } = pins.package(name)?;
    let file = format!("{name}-{version}.apk");
    fetch(&format!("https://dl-cdn.alpinelinux.org/alpine/{branch}/{section}/x86_64/{file}"), &file, sum)
        .map_err(|e| format!("{e}\nAlpine keeps only the newest version of a package: a newer WS-OS may name it"))
}

/// Архив любого вида — потоком tar.
fn tar(args: &[&std::ffi::OsStr]) -> Result<Vec<u8>, String> {
    let program = system("tar.exe");
    let out = Command::new(&program).args(args).stdin(Stdio::null()).output().map_err(|e| shown(&program, e))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let last = args.last().map(|a| a.display().to_string()).unwrap_or_default();
    Err(format!("tar {last}: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

/// Файлы пакета и его `.PKGINFO`.
fn unpack(data: &[u8]) -> Result<(Tree, String), String> {
    let bad = |e: wsos_tar::Error| format!("package: {}", e.0);
    let (mut tree, mut info) = (Tree::default(), Vec::new());
    let (mut reader, mut input) = (Reader::new(), data);
    let mut open: Option<(String, bool, Vec<u8>)> = None;
    loop {
        let event = reader.next(&mut input).map_err(bad)?;
        if let Event::Data(part) = event {
            if let Some((.., data)) = &mut open {
                data.extend_from_slice(part);
            }
            continue;
        }
        if let Some((path, exec, data)) = open.take() {
            match path.as_str() {
                ".PKGINFO" => info = data,
                // Подпись и сценарии установки: сумма пакета уже сверена.
                p if p.starts_with('.') => {}
                p => tree.put(p, Leaf::File { exec, data })?,
            }
        }
        match event {
            Event::Entry(e) => match e.kind {
                Kind::File(_) => open = Some((e.path, e.mode & 0o111 != 0, Vec::new())),
                Kind::Symlink(to) => tree.put(&e.path, Leaf::Link(to))?,
                Kind::Link(to) => {
                    let leaf = tree.get(&to).cloned().ok_or_else(|| format!("package: {}: no {to}", e.path))?;
                    tree.put(&e.path, leaf)?;
                }
                Kind::Dir => {}
            },
            Event::End => break,
            Event::More => return Err("package: cut off".into()),
            Event::Data(_) => unreachable!(),
        }
    }
    Ok((tree, String::from_utf8_lossy(&info).into_owned()))
}

/// Строка состава (`tools/components.py`): исходный пакет, а не имя файла.
fn origin(branch: &str, info: &str) -> Option<String> {
    let of = |key: &str| info.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(" = "));
    Some(format!("base Alpine:{branch} {} {}", of("origin").or_else(|| of("pkgname"))?, of("pkgver")?))
}

/// Что из запускаемого манифестом лежит в базе.
#[derive(Debug, Default, PartialEq)]
struct Needs {
    bun: bool,
    node: bool,
    ours: bool,
}

fn needs(manifest: &str) -> Result<Needs, String> {
    let runs = |path: &str| manifest.contains(&format!("\"{path}\""));
    for path in ["/bin/php", "/bin/frankenphp", "/bin/mariadbd", "/usr/bin/ruby"] {
        if runs(path) {
            return Err(linux_only(path));
        }
    }
    if manifest.contains("\"/usr/bin/python3") {
        return Err(linux_only("/usr/bin/python3"));
    }
    Ok(Needs {
        bun: runs("/bin/bun"),
        node: runs("/bin/node"),
        ours: OURS.iter().any(|name| runs(&format!("/bin/{name}"))),
    })
}

fn linux_only(path: &str) -> String {
    format!(
        "a base with {path} is not built on Windows yet: only Bun, Node.js, static programs and sites. \
         Run tools/wsos in WSL2, or give a ready base with --base"
    )
}

/// clang для кода на C и ассемблере внутри криптографии (`ring`).
fn clang() -> Result<PathBuf, String> {
    let studio = |root: OsString| {
        let years = fs::read_dir(Path::new(&root).join("Microsoft Visual Studio")).into_iter().flatten().flatten();
        years
            .flat_map(|y| fs::read_dir(y.path()).into_iter().flatten().flatten())
            .map(|edition| edition.path().join(r"VC\Tools\Llvm\x64\bin\clang.exe"))
            .find(|p| p.is_file())
    };
    if let Some(set) = std::env::var_os("WSOS_CLANG").filter(|v| !v.is_empty()) {
        return Ok(set.into());
    }
    in_path("clang.exe")
        .or_else(|| installed(&[r"LLVM\bin\clang.exe"]))
        .or_else(|| ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(std::env::var_os).find_map(studio))
        .ok_or_else(|| {
            "HTTPS and outbound requests need clang to build: winget install LLVM.LLVM, or set WSOS_CLANG".into()
        })
}

/// Заголовки и статическая glibc: с ней программы те же, что собирает Linux. С
/// musl они зовут ядро иначе (`open` вместо `openat`), и профиль `tls` их не пускает.
fn libc(pins: &Pins) -> Result<PathBuf, String> {
    let mut key = Sha256::new();
    pins.debian.iter().for_each(|(_, sum)| key.update(sum));
    let root = cache()?.join("libc").join(&bundle::hex(&key.finalize())[..32]);
    if root.is_dir() {
        return Ok(root);
    }
    let part = root.with_extension(format!("{}.part", std::process::id()));
    let result = pins.debian.iter().try_for_each(|(url, sum)| {
        let name = url.rsplit('/').next().unwrap_or(url).replace("%2B", "+");
        let deb = fetch(url, &name, sum)?;
        // Пакет — архив ar, файлы — в tar внутри него.
        let inner = part.with_extension("data");
        let data = tar(&["-xOf".as_ref(), deb.as_os_str(), "data.tar.xz".as_ref()])?;
        fs::create_dir_all(&part).and_then(|()| fs::write(&inner, data)).map_err(|e| shown(&inner, e))?;
        let files = convert(&inner).and_then(|d| unpack(&d));
        let _ = fs::remove_file(&inner);
        files?.0.write(&part)
    });
    // Проиграть здесь может только такой же каталог соседней сборки.
    let result = result.and_then(|()| match fs::rename(&part, &root) {
        Err(e) if !root.is_dir() => Err(shown(&root, e)),
        _ => Ok(()),
    });
    let _ = fs::remove_dir_all(&part);
    result.map(|()| root)
}

/// `wsos-tls`, `wsos-acme`, `wsos-out`: статические программы под Linux, как у
/// `tools/tls-rs.sh`.
fn ours(repo: &Path, pins: &Pins) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let clang = clang()?;
    let root = libc(pins)?.display().to_string().replace('\\', "/");
    let mut c = Command::new("rustup");
    c.current_dir(repo).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).args(["target", "add", LINUX]);
    done(&mut c, &format!("rustup target add {LINUX}"))?;
    let linker = toolchain(repo, "gcc-ld/ld.lld.exe")?;

    eprintln!("wsos: wsos-tls, wsos-acme, wsos-out: building (the first build takes a minute or two)");
    let target = target()?.join("tls");
    // Флаги — списком: в пути к профилю Windows бывает пробел.
    let flags = [
        "-Ctarget-feature=+crt-static".to_string(),
        "-Clink-arg=--target=x86_64-linux-gnu".into(),
        format!("-Clink-arg=--sysroot={root}"),
        format!("-Clink-arg=--ld-path={}", linker.display()),
    ];
    let mut c = cargo(repo);
    c.args(["build", "--locked", "--release", "--manifest-path", "userland/tls-rs/Cargo.toml", "--target", LINUX])
        .arg("--target-dir")
        .arg(&target)
        .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"))
        .env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", &clang)
        .env("CC_x86_64_unknown_linux_gnu", &clang)
        .env("AR_x86_64_unknown_linux_gnu", toolchain(repo, "llvm-ar.exe")?)
        .env("CC_SHELL_ESCAPED_FLAGS", "1")
        .env("CFLAGS_x86_64_unknown_linux_gnu", format!("\"--sysroot={root}\""));
    done(&mut c, "wsos-tls")?;
    let dir = target.join(LINUX).join("release");
    OURS.iter()
        .map(|&name| fs::read(dir.join(name)).map(|d| (name, d)).map_err(|e| shown(&dir.join(name), e)))
        .collect()
}

fn convert(apk: &Path) -> Result<Vec<u8>, String> {
    let mut from = OsString::from("@");
    from.push(apk);
    tar(&["--format=pax".as_ref(), "-cf".as_ref(), "-".as_ref(), &from])
}

/// Крейты с crates.io из `Cargo.lock`.
fn crates(lock: &str) -> impl Iterator<Item = String> {
    lock.split("[[package]]").skip(1).filter(|b| b.contains("source = \"registry+")).filter_map(|b| {
        let of = |key: &str| b.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(" = \"")?.strip_suffix('"'));
        Some(format!("base crates.io {} {}", of("name")?, of("version")?))
    })
}

/// Ревизия сборки базы — из таблицы `tools/base-id.sh`.
fn revision(script: &str, name: &str) -> Result<u32, String> {
    script
        .split_once(&format!("[{name}]="))
        .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
        .ok_or_else(|| format!("tools/base-id.sh: no revision of {name}"))
}

/// База под манифест: готовый архив в кэше, рядом — её состав.
pub fn base(repo: &Path, manifest: &str) -> Result<PathBuf, String> {
    let read = |name: &str| fs::read_to_string(repo.join(name)).map_err(|e| shown(&repo.join(name), e));
    let needs = needs(manifest)?;
    let lock = read("image.lock")?;
    let pins = pins(&lock)?;
    let ours = if needs.ours { ours(repo, &pins)? } else { Vec::new() };
    let revisions = read("tools/base-id.sh")?;
    let crates_lock = read("userland/tls-rs/Cargo.lock")?;

    let mut key = Sha256::new();
    for part in [format!("{RECIPE} {needs:?} {}", contracts::PROFILES), lock, revisions.clone(), crates_lock.clone()] {
        key.update((part.len() as u64).to_le_bytes());
        key.update(part);
    }
    for (_, program) in &ours {
        key.update(Sha256::digest(program));
    }
    let dir = cache()?.join("bases");
    let out = dir.join(format!("{}.base", &bundle::hex(&key.finalize())[..32]));
    let list = bundle::suffixed(&out, ".components");
    if out.is_file() && list.is_file() {
        return Ok(out);
    }
    eprintln!("wsos: base: building");

    let (mut tree, mut parts) = (Tree::default(), BTreeSet::new());
    let mut add = |tree: &mut Tree, name: &str| -> Result<Tree, String> {
        let (files, info) = unpack(&convert(&package(&pins, name)?)?)?;
        parts.extend(origin(&pins.package(name)?.branch, &info));
        for dir in ["lib", "usr/lib"] {
            if let Some(files) = files.sub(dir) {
                tree.merge(dir, files.clone())?;
            }
        }
        Ok(files)
    };
    let text = |s: &str| Leaf::File { exec: false, data: s.as_bytes().to_vec() };
    for name in ["musl", "libgcc", "libstdc++"] {
        add(&mut tree, name)?;
    }
    let zones = add(&mut tree, "tzdata")?;
    tree.merge("usr/share/zoneinfo", zones.sub("usr/share/zoneinfo").cloned().ok_or("tzdata: no zoneinfo")?)?;
    // Модули npm узнают по этим двум файлам musl (tools/bun-rootfs.sh).
    tree.put("usr/bin/ldd", text("# musl libc: WS-OS has no ldd, native npm modules read this file\n"))?;
    tree.put("etc/alpine-release", text("WS-OS base with Alpine musl\n"))?;
    tree.put("etc/motd", text("Hello from the WS-OS rootfs!\n"))?;
    tree.dir("tmp")?;
    let mut id = String::new();
    if needs.bun {
        let (version, sum) = &pins.bun;
        let url = format!("https://github.com/oven-sh/bun/releases/download/bun-v{version}/bun-linux-x64-musl.zip");
        let zip = fetch(&url, &format!("bun-{version}-linux-x64-musl.zip"), sum)?;
        let data = tar(&["-xOf".as_ref(), zip.as_os_str(), "bun-linux-x64-musl/bun".as_ref()])?;
        tree.put("bin/bun", Leaf::File { exec: true, data })?;
        id += &format!("bun {version} r{}\n", revision(&revisions, "bun")?);
    }
    if needs.node {
        for name in NODE {
            let mut files = add(&mut tree, name)?;
            if let Some(icu) = files.sub("usr/share/icu") {
                tree.merge("usr/share/icu", icu.clone())?;
            }
            for (from, to) in [("usr/bin/node", "bin/node"), ("etc/ssl/openssl.cnf", "etc/ssl/openssl.cnf")] {
                if let Some(leaf) = files.take(from) {
                    tree.put(to, leaf)?;
                }
            }
        }
        let version = pins.package("nodejs")?.version.split('-').next().unwrap_or_default();
        id += &format!("node {version} r{}\n", revision(&revisions, "node")?);
    }
    if needs.bun {
        parts.insert(format!("base npm bun {}", pins.bun.0));
    }
    if !ours.is_empty() {
        parts.extend(crates(&crates_lock));
    }
    for (name, data) in ours {
        tree.put(&format!("bin/{name}"), Leaf::File { exec: true, data })?;
    }
    id += &format!("profiles {}\n", contracts::PROFILES);
    tree.put(wsos_manifest::base::FILE.trim_start_matches('/'), text(&id))?;

    let mut text = format!("{}\n", components::HEADER);
    for line in parts {
        text += &line;
        text.push('\n');
    }
    components::parse(&text).map_err(|e| format!("components of the base: {e}"))?;
    fs::create_dir_all(&dir).map_err(|e| shown(&dir, e))?;
    // Архив — последним: по нему база считается готовой.
    for (path, data) in [(&list, text.into_bytes()), (&out, tree.cpio())] {
        crate::safefs::place(path, &[&data], false).map_err(|e| shown(path, e))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsos_tar::Entry;

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
    }

    #[test]
    fn the_lock_file_names_every_package_of_a_base() {
        let pins = pins(&fs::read_to_string(repo().join("image.lock")).unwrap()).unwrap();
        for name in ["musl", "libgcc", "libstdc++", "tzdata"].iter().chain(&NODE) {
            let pin = pins.package(name).unwrap();
            assert_eq!((pin.section.as_str(), pin.sum.len()), ("main", 64), "{name}");
        }
        assert_eq!(pins.bun.1.len(), 64);
        assert_eq!(pins.debian.len(), 2);
        // Архив со снимками: пакет по этому адресу не исчезнет.
        assert!(pins.debian.iter().all(|(url, _)| url.starts_with("https://snapshot.debian.org/")));
        assert!(super::pins("bun 1\n").is_err());
    }

    #[test]
    fn a_manifest_names_what_its_base_holds() {
        let of = |command: &str| needs(&format!("command = [\"{command}\", \"/app/x\"]"));
        assert_eq!(of("/bin/bun"), Ok(Needs { bun: true, ..Needs::default() }));
        assert_eq!(of("/bin/node"), Ok(Needs { node: true, ..Needs::default() }));
        assert_eq!(of("/bin/wsos-out"), Ok(Needs { ours: true, ..Needs::default() }));
        assert_eq!(of("/app/server"), Ok(Needs::default()));
        for other in ["/bin/php", "/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/ruby", "/bin/mariadbd"] {
            assert!(of(other).unwrap_err().contains("--base"), "{other}");
        }
    }

    #[test]
    fn a_package_keeps_links_and_loses_its_own_files() {
        let mut data = Vec::new();
        let mut put = |path: &str, mode, kind, body: &[u8]| {
            wsos_tar::header(&mut data, &Entry { path: path.into(), mode, mtime: 0, kind });
            data.extend_from_slice(body);
            data.resize(data.len().next_multiple_of(wsos_tar::BLOCK), 0);
        };
        put(".PKGINFO", 0o644, Kind::File(31), b"pkgname = a\npkgver = 1\norigin=b");
        put("lib/x.so.1", 0o755, Kind::File(3), b"abc");
        put("lib/x.so", 0o777, Kind::Symlink("x.so.1".into()), b"");
        put("lib/y", 0o755, Kind::Link("lib/x.so.1".into()), b"");
        let cut = data.clone();
        data.extend_from_slice(&wsos_tar::END);
        let (tree, info) = unpack(&data).unwrap();
        assert_eq!(origin("v3.24", &info).unwrap(), "base Alpine:v3.24 a 1");
        assert_eq!(tree.get("lib/x.so"), Some(&Leaf::Link("x.so.1".into())));
        assert_eq!(tree.get("lib/y"), Some(&Leaf::File { exec: true, data: b"abc".to_vec() }));
        let archive = tree.cpio();
        let names = bundle::names(&archive).unwrap();
        assert_eq!(names, [b"lib".as_slice(), b"lib/x.so", b"lib/x.so.1", b"lib/y"]);
        assert!(unpack(&cut).is_err());
    }

    #[test]
    fn revisions_and_crates_are_read_from_the_repository() {
        let script = fs::read_to_string(repo().join("tools/base-id.sh")).unwrap();
        assert!(revision(&script, "bun").unwrap() >= 1 && revision(&script, "node").unwrap() >= 1);
        assert!(revision(&script, "nothing").is_err());
        let lock = fs::read_to_string(repo().join("userland/tls-rs/Cargo.lock")).unwrap();
        let lines: Vec<String> = crates(&lock).collect();
        assert!(lines.iter().any(|l| l.starts_with("base crates.io rustls ")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("wsos-")), "{lines:?}");
    }
}
