//! `wsos dev` — приложение в настоящей WS-OS на машине разработчика (этап 19,
//! блок Г, шаг 2).
//!
//! ```text
//! wsos dev --manifest wsos.toml --app . --base DIR
//! ```
//!
//! 1. Манифест разбирается крейтом `manifest`, как у ядра: ошибка — сразу, до
//!    сборки и QEMU.
//! 2. Ключи разработки — `.wsos/keys` (`devkeys.rs`), секреты программ —
//!    `.wsos/secrets` (`program/ИМЯ/СЕКРЕТ`).
//! 3. Образ: ramdisk-контейнер (приложение в `/app`, секреты, манифест, база
//!    за контейнером) и ядро рабочей сборки (`tools/build.sh`,
//!    `PROFILE=release`, BIOS, как у сервера Hetzner). Ключ входа консоли
//!    вшивается в ядро при сборке — образ свой у каждого разработчика.
//! 4. QEMU (`tools/qemu.sh`, `MACHINE=hetzner`): загрузочный диск, том и
//!    выпуски — на virtio-scsi; том — `.wsos/data.img` (переживает
//!    перезапуски, `--fresh` — с нуля), диск выпусков — новый при каждом
//!    запуске. Порты гостя — на 127.0.0.1 хоста со сдвигом `--port-offset`
//!    (8000: 22 → 8022, 3000 → 11000, 443 → 8443). Лог ядра и программ — в
//!    терминал и в `.wsos/run/console.log`.
//! 5. Цикл правки: файлы приложения или манифест изменились — новый выпуск,
//!    подписанный ключом разработки, по консоли SSH. Тот же манифест —
//!    `release set --live` (подмена на ходу, секунды); другой — `release set`
//!    и перезагрузка (QEMU запускается заново с теми же дисками). Выпуск
//!    сразу подтверждается: в разработке нужен последний код.
//!
//! QEMU с `-no-reboot`: перезагрузка гостя завершает QEMU, и `wsos dev`
//! запускает его снова — как сервер после `reboot`. Три выхода подряд
//! быстрее 30 с — остановка с концом лога.

use crate::bundle;
use crate::console::{self, Chain, Console};
use crate::devkeys::{self, DevKeys};
use crate::openssh;
use crate::qmp::Monitor;
use crate::safefs;
use crate::tested;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

macro_rules! note {
    ($($arg:tt)*) => { eprintln!("wsos dev: {}", format!($($arg)*)) };
}

pub struct Options {
    pub manifest: PathBuf,
    pub app: PathBuf,
    pub base: PathBuf,
    /// Каталог `.wsos` проекта.
    pub dir: PathBuf,
    pub fresh: bool,
    pub port_offset: u32,
    /// Адрес хоста для проброшенных портов (127.0.0.1; в Docker — 0.0.0.0).
    pub listen: String,
    pub memory: String,
    pub smp: u32,
    /// Не следить за файлами (запуск для сценариев и CI).
    pub watch: bool,
    /// Рабочий каталог сеанса (`.wsos/run`; у `wsos dev test` — `.wsos/test`).
    pub run: PathBuf,
    /// Том (`.wsos/data.img`; у `wsos dev test` — свой, всегда с нуля). Рядом с
    /// ним — диски `/files` и `/db`, если они есть у программ.
    pub data: PathBuf,
    /// Размер каждого из этих дисков, байт ([`DISK`]).
    pub disk: u64,
    /// Лог машины — и в терминал (у `wsos dev test` — только в файл).
    pub echo: bool,
    /// Монитор QEMU (сценарии машины), если он нужен.
    pub qmp: Option<Arc<Monitor>>,
    /// Сеть — стенд `tools/netlab.py serve` (`--net lab`) вместо user-сети
    /// QEMU: раскладка Hetzner (адрес /32, шлюз вне подсети), клиенты — со
    /// своими адресами 198.51.100.x, исходящих наружу нет.
    pub net_lab: bool,
    /// Наружу машине хода нет, а проброшенные порты работают (`wsos drill`:
    /// у приложения настоящие данные, и писем по ним оно послать не должно).
    pub isolated: bool,
    /// `wsos try`: образ — пустая машина с базой, приложение приходит в неё
    /// первым выпуском, как на сервер.
    pub platform: Option<Platform>,
}

pub struct Platform {
    /// Выйти после ответа приложения, а не держать машину.
    pub once: bool,
}

/// Порт гостя и порт хоста.
#[derive(Debug, PartialEq, Eq)]
struct Forward {
    guest: u16,
    host: u16,
    what: String,
}

fn parse_manifest(path: &Path) -> Result<(String, wsos_manifest::Manifest), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m = wsos_manifest::Manifest::parse(&text)
        .map_err(|e| format!("{}:{}: {}", path.display(), e.line, e.msg))?;
    Ok((text, m))
}

/// Что пробросить: консоль SSH, внешние порты программ, порт TLS (и 80 при
/// TLS — ACME и переадресация). С доменами (секции `server`) порты программ
/// снаружи закрыты: сайты отвечают на 80 и на порту TLS.
fn forwards(m: &wsos_manifest::Manifest, offset: u32) -> Result<Vec<Forward>, String> {
    let mut want: BTreeMap<u16, String> = BTreeMap::new();
    want.insert(m.ssh_port, "SSH console".into());
    let sites = !m.servers.is_empty();
    if sites {
        want.insert(80, "HTTP".into());
    }
    for p in &m.programs {
        if p.tls {
            want.insert(m.tls_port, format!("TLS ({})", p.process.name));
            want.entry(80).or_insert_with(|| "HTTP".into());
        } else if let Some(port) = p.port.filter(|_| !sites) {
            want.insert(port, p.process.name.clone());
        }
    }
    want.into_iter()
        .map(|(guest, what)| {
            let host = u32::from(guest) + offset;
            let host = u16::try_from(host)
                .map_err(|_| format!("port {guest} + --port-offset {offset} is above 65535"))?;
            Ok(Forward { guest, host, what })
        })
        .collect()
}

/// Предупреждения о различиях среды: то, что на сервере верно, а в QEMU — нет.
fn environment_notes(m: &wsos_manifest::Manifest, lab: bool) -> Vec<String> {
    let mut out = Vec::new();
    if !m.ssh_allow.is_empty() {
        out.push(if lab {
            "ssh_allow in the manifest: in the lab the console is reached from 198.51.100.10-13; without them in the list the edit loop cannot reach the console".into()
        } else {
            "ssh_allow in the manifest: in QEMU the console is reached from 10.0.2.2; without it in the list the edit loop cannot reach the console".into()
        });
    }
    if lab {
        out.push(
            "--net lab: no outbound connections or external DNS; the app's outbound calls fail with a network error".into(),
        );
    }
    out
}

/// Места сертификатов, которым в разработке нужен свой: каталог в секретах
/// образа и имена. Сервер с ACME — тоже: с действующим сертификатом клиент
/// никуда не обращается. Иначе каждый запуск просил бы Let's Encrypt выпустить
/// сертификат на настоящее имя, проверка не проходила бы, а лимит неудач на
/// имя закрыл бы выпуск и настоящему серверу. Свой каталог ACME
/// (`acme_directory`) — выбор разработчика: он проверяет сам выпуск.
fn certificate_places(m: &wsos_manifest::Manifest) -> Vec<(String, Vec<String>)> {
    use wsos_manifest::server::Certificate;
    if !m.programs.iter().any(|p| p.tls) {
        return Vec::new();
    }
    if m.servers.is_empty() {
        return vec![("tls".into(), Vec::new())];
    }
    m.servers
        .iter()
        .filter(|s| match s.certificate {
            Certificate::Off => false,
            Certificate::Acme => m.acme_directory.is_none(),
            Certificate::File => true,
        })
        .map(|s| {
            let names = s.names.iter().map(|n| n.to_string()).collect();
            (format!("tls/{}", s.name), names)
        })
        .collect()
}

/// Самоподписанные сертификаты для мест, где разработчик не положил своих
/// (`.wsos/secrets/tls`). Новые при каждом запуске: нигде, кроме машины
/// разработки, их не примут.
fn certificates(m: &wsos_manifest::Manifest, secrets: &Path) -> Result<(), String> {
    for (place, names) in certificate_places(m) {
        let dir = secrets.join(&place);
        if dir.join("cert.pem").exists() || secrets.join("tls/cert.pem").exists() {
            continue;
        }
        mkdir_private(&secrets.join("tls"))?;
        mkdir_private(&dir)?;
        let config = dir.join("openssl.cnf");
        let mut alt = String::from("IP:127.0.0.1,DNS:localhost");
        for n in &names {
            alt.push_str(&format!(",DNS:{n}"));
        }
        let text = format!(
            "[req]\ndistinguished_name = dn\nx509_extensions = ext\nprompt = no\n\
             [dn]\nCN = wsos dev\n[ext]\nsubjectAltName = {alt}\n"
        );
        safefs::place(&config, &[text.as_bytes()], false).map_err(|e| format!("{}: {e}", config.display()))?;
        let out = Command::new("openssl")
            .current_dir(&dir)
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])
            .args(["-nodes", "-days", "365", "-config", "openssl.cnf", "-keyout", "key.pem", "-out", "cert.pem"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                format!("openssl: {e}; install OpenSSL or put cert.pem and key.pem into .wsos/secrets/{place}/")
            })?;
        let _ = fs::remove_file(&config);
        if !out.status.success() {
            return Err(format!("openssl: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        note!("{place}: self-signed development certificate; the browser will warn about it");
    }
    Ok(())
}

/// Команды, которых нет ни в приложении, ни в базе: забытая сборка или
/// база другой среды. На машине такая программа просто не запустится.
fn absent_commands(m: &wsos_manifest::Manifest, archives: &[&[u8]]) -> Result<Vec<String>, String> {
    let mut have = std::collections::HashSet::new();
    for a in archives {
        have.extend(bundle::names(a)?.into_iter().map(|n| n.strip_prefix(b"./").unwrap_or(n)));
    }
    Ok(m.processes()
        .filter_map(|p| {
            let file = p.command.first()?;
            let name = file.strip_prefix('/')?;
            (!have.contains(name.as_bytes())).then(|| {
                let place = if name.starts_with("app/") { "the application directory" } else { "the base" };
                format!("{}: {file} is not in {place}", p.name)
            })
        })
        .collect())
}

/// Стенд сети `--net lab`: процесс `netlab.py serve` и его порты UDP.
struct Lab {
    child: Child,
    lab_port: u16,
    qemu_port: u16,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Дочерний процесс завершается вместе с `wsos` (Linux: `PR_SET_PDEATHSIG`,
/// переживает `exec` из `tools/qemu.sh`): QEMU и стенд сети не остаются
/// сиротами, если `wsos` убит не через Ctrl+C терминала (тест, CI, `kill`).
#[cfg(not(windows))]
fn die_with_parent(cmd: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: между fork и exec — один вызов prctl, он async-signal-safe
        // и не трогает память родителя.
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

fn udp_port() -> Result<u16, String> {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("UDP port: {e}"))?;
    Ok(s.local_addr().map_err(|e| e.to_string())?.port())
}

fn mkdir_private(path: &Path) -> Result<(), String> {
    devkeys::private_dir(path)
}

/// Дерево `from` поверх `to` (файлы заменяются).
fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    if !from.is_dir() {
        return Ok(());
    }
    mkdir_private(to)?;
    for item in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let item = item.map_err(|e| format!("{}: {e}", from.display()))?;
        let (src, dst) = (item.path(), to.join(item.file_name()));
        let meta = fs::symlink_metadata(&src).map_err(|e| format!("{}: {e}", src.display()))?;
        if meta.is_dir() {
            copy_tree(&src, &dst)?;
        } else if meta.is_file() {
            fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", src.display()))?;
        }
    }
    Ok(())
}

/// Корень репозитория WS-OS: скрипты сборки и запуска (`tools/`). Его называет
/// `tools/wsos`. По текущему каталогу не ищется: проект со своими `tools/`
/// запускал бы свои сценарии вместо наших.
pub fn repo() -> Result<PathBuf, String> {
    let Ok(r) = std::env::var("WSOS_REPO") else {
        return Err("the WS-OS repository is needed: run tools/wsos dev or set WSOS_REPO".into());
    };
    let r = PathBuf::from(r);
    // Образ wsos-dev: только скрипты запуска, ядро — готовое (WSOS_KERNEL).
    if r.join("tools/qemu.sh").is_file() {
        Ok(r)
    } else {
        Err(format!("WSOS_REPO={}: no tools/qemu.sh", r.display()))
    }
}

fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Разреженный файл диска `len` байт, если его нет. Ссылка из чужого проекта
/// отдала бы машине на запись любой файл или диск этого компьютера.
fn disk(path: &Path, len: u64, fresh: bool) -> Result<(), String> {
    let err = |e| format!("{}: {e}", path.display());
    if !fresh && fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(format!("{}: expected a file, not a link or a directory", path.display()));
    }
    if fresh {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(err(e)),
        }
    }
    if path.exists() {
        return Ok(());
    }
    let f = fs::File::create_new(path).map_err(err)?;
    #[cfg(windows)]
    let init = crate::windows::sparse(&f).and_then(|()| f.set_len(len));
    #[cfg(not(windows))]
    let init = f.set_len(len);
    if let Err(e) = init {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(err(e));
    }
    Ok(())
}

const GIB: u64 = 1 << 30;
/// Размер тома и дисков `/files` и `/db` (файлы разреженные).
pub const DISK: u64 = 4 * GIB;

/// Диски хранилищ `/files` и `/db`, которые нужны программам: рядом с томом.
fn stores(m: &wsos_manifest::Manifest, data: &Path) -> Vec<PathBuf> {
    [
        ("files.img", !m.files_areas().is_empty()),
        ("db.img", !m.db_areas().is_empty()),
    ]
    .iter()
    .filter(|(_, needed)| *needed)
    .map(|(name, _)| data.with_file_name(name))
    .collect()
}

/// Консоль машины `wsos dev`: ключ консоли и `known_hosts` проекта.
/// Имя хоста консоли в known_hosts: порт 22 OpenSSH записывает без скобок
/// (образ `wsos-dev` публикует порты без сдвига).
fn known_host(port: u16) -> String {
    if port == 22 {
        "127.0.0.1".into()
    } else {
        format!("[127.0.0.1]:{port}")
    }
}

fn dev_console_at(dir: &Path, run: &Path, ssh_port: u16) -> Result<Console, String> {
    let run = absolute(run)?;
    let dir = absolute(dir)?;
    // OpenSSH parses UserKnownHostsFile as a list even inside a single -o argument.
    // Relative filenames also avoid sending the project's Unicode path to MSYS ssh.
    let key = if run.parent() == Some(&dir) {
        PathBuf::from("../keys/console_ed25519")
    } else {
        dir.join("keys/console_ed25519")
    };
    Ok(Console::with_opts(
        "wsos@127.0.0.1",
        [
            "-F",
            "none",
            "-p",
            &ssh_port.to_string(),
            "-i",
            &key.to_string_lossy(),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "UserKnownHostsFile=known_hosts",
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=5",
        ]
        .map(String::from)
        .to_vec(),
        run,
    ))
}

/// `wsos dev report`: сводка сеанса, код возврата — 1 при отказах.
pub fn report(dir: &Path) -> Result<u8, String> {
    let (text, code) = summary(dir, &dir.join("run"))?;
    print!("{text}");
    Ok(code)
}

/// Сводка сеанса в каталоге `run` (ключи консоли — в `dir`).
pub fn summary(dir: &Path, run: &Path) -> Result<(String, u8), String> {
    let log = crate::report::read_log(&run.join("console.log"))?;
    let summary = crate::report::parse(&log);
    let live = fs::read_to_string(run.join("ssh_port"))
        .ok()
        .and_then(|p| p.trim().parse::<u16>().ok())
        .and_then(|port| dev_console_at(dir, run, port).ok())
        .filter(|c| match c.probe() {
            Ok(()) => true,
            Err(e) => {
                note!("live metrics unavailable: {e}");
                false
            }
        })
        .map(|c| crate::report::Live {
            budgets: c
                .output(&["budgets"])
                .map(|t| crate::report::parse_budgets(&t))
                .unwrap_or_default(),
            volume: c
                .ask(&["metrics"])
                .ok()
                .and_then(|v| crate::report::volume_fill(&v.get("metrics").numbers())),
        });
    Ok(crate::report::render(&summary, live.as_ref()))
}

/// Образ из репозитория: ядро рабочей сборки с ключами консоли проекта
/// (`tools/build.sh`, release, BIOS).
#[cfg(not(windows))]
fn build_image(repo: &Path, img: &Path, ramdisk: &Path, keys: &DevKeys) -> Result<(), String> {
    if !repo.join("tools/build.sh").is_file() {
        return Err(format!(
            "{}: no tools/build.sh; set WSOS_KERNEL (a prebuilt kernel) or run from the repository",
            repo.display()
        ));
    }
    note!(
        "image: kernel from the working tree, BIOS (tools/build.sh; the first build takes minutes)"
    );
    let status = Command::new(repo.join("tools/build.sh"))
        .current_dir(repo)
        .env("PROFILE", "release")
        .env("FIRMWARE", "bios")
        .env("OUT", img)
        .env("RAMDISK", ramdisk)
        .env("WSOS_SSH_DIR", absolute(&keys.ssh_dir())?)
        // За NAT QEMU все клиенты приходят с адреса шлюза.
        .env("WSOS_TRUST_GATEWAY", "1")
        .env_remove("MANIFEST")
        .env_remove("ROOTFS")
        .env_remove("SECRETS")
        .env_remove("BASE")
        .env_remove("WSOS_INIT")
        .env_remove("PLATFORM")
        .env_remove("FEATURES")
        .stdout(Stdio::from(std::io::stderr()))
        .status()
        .map_err(|e| format!("tools/build.sh: {e}"))?;
    if !status.success() {
        return Err("image build failed".into());
    }

    Ok(())
}

/// KVM доступен — так же решает `tools/qemu.sh` (`-w /dev/kvm`).
pub fn kvm() -> bool {
    cfg!(target_os = "linux")
        && std::env::var("WSOS_QEMU_ACCEL").as_deref() != Ok("tcg")
        && fs::OpenOptions::new().write(true).open("/dev/kvm").is_ok()
}

/// Первая версия QEMU, которой в эмуляции (TCG) верят с включённым SMAP.
const IRETQ_FIXED: u32 = 10;

/// Модель процессора для QEMU, `version` — ответ `qemu --version`.
///
/// `iretq` в самой программе (так среда .NET восстанавливает регистры после
/// исключения) старый QEMU в эмуляции выполняет с доступом ядра к её стеку.
/// SMAP такой доступ запрещает, и программа повторяет команду вечно, а с ней
/// ждёт сборщик мусора. Настоящий процессор и KVM работают верно.
/// Исправлено в QEMU 0bd385e7e3c3 (июль 2024).
fn cpu_model(kvm: bool, version: &str) -> &'static str {
    let major = version
        .split_whitespace()
        .skip_while(|w| *w != "version")
        .nth(1)
        .and_then(|v| v.split('.').next()?.parse::<u32>().ok());
    if kvm || major.is_some_and(|v| v >= IRETQ_FIXED) {
        "max"
    } else {
        "max,-smap"
    }
}

/// Ответ `qemu --version`; пустой — узнать не удалось.
fn qemu_version(qemu: impl AsRef<std::ffi::OsStr>) -> String {
    Command::new(qemu)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

pub fn timeout(var: &str, default: u64) -> Result<Duration, String> {
    match std::env::var(var) {
        Ok(value) => value
            .parse::<u64>()
            .ok()
            .filter(|&seconds| seconds != 0)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("{var}: expected a positive number of seconds")),
        Err(std::env::VarError::NotPresent) => Ok(Duration::from_secs(default)),
        Err(e) => Err(format!("{var}: {e}")),
    }
}

pub fn python() -> Result<Command, String> {
    let candidates: &[(&str, &[&str])] = if cfg!(windows) {
        &[("py", &["-3"]), ("python3", &[]), ("python", &[])]
    } else {
        &[("python3", &[])]
    };
    for (bin, args) in candidates {
        let probe = Command::new(bin)
            .args(*args)
            .args([
                "-I",
                "-c",
                "import os, sys; sys.stdout.buffer.write(os.fsencode(sys.executable)); sys.exit(sys.version_info.major != 3)",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        if let Ok(probe) = probe
            && probe.status.success()
            && !probe.stdout.is_empty()
        {
            #[cfg(windows)]
            return String::from_utf8(probe.stdout)
                .map(Command::new)
                .map_err(|e| format!("Python executable path is not UTF-8: {e}"));
            #[cfg(not(windows))]
            {
                let mut command = Command::new(bin);
                command.args(*args);
                return Ok(command);
            }
        }
    }
    Err("Python 3 is required on PATH".into())
}

pub struct Dev {
    pub opts: Options,
    #[cfg(not(windows))]
    repo: PathBuf,
    keys: DevKeys,
    pub run: PathBuf,
    /// Ссылка на базу (раздел `base`): база в образе, выпуски ссылаются на неё.
    /// Разделы выпуска о базе образа.
    base: Vec<(&'static str, Vec<u8>)>,
    forwards: Vec<Forward>,
    pub console: Console,
    log: Arc<Mutex<fs::File>>,
    /// Манифест работающего выпуска.
    running_manifest: String,
    /// SHA-256 слоя приложения работающего выпуска ([`tested`]).
    running_app: String,
    /// Манифест образа, разобранный.
    manifest: wsos_manifest::Manifest,
    lab: Option<Lab>,
    console_timeout: Duration,
    #[cfg(windows)]
    job: crate::windows::Job,
    #[cfg(windows)]
    qemu: std::ffi::OsString,
}

pub fn run(opts: Options) -> Result<(), String> {
    prepare(opts)?.supervise(&|_| {})
}

/// Всё до запуска QEMU: манифест, ключи, ramdisk, образ, диски.
pub fn prepare(opts: Options) -> Result<Dev, String> {
    // Ошибка манифеста — сразу, до ключей, сборки и QEMU.
    let (manifest_text, m) = parse_manifest(&opts.manifest)?;
    let console_timeout = timeout("WSOS_DEV_CONSOLE_TIMEOUT", if kvm() { 600 } else { 900 })?;
    let kernel = std::env::var_os("WSOS_KERNEL")
        .filter(|k| !k.is_empty())
        .map(PathBuf::from);
    #[cfg(windows)]
    let (qemu, job) = {
        let mut qemu = crate::parts::qemu();
        if Path::new(&qemu).components().count() > 1 {
            qemu = absolute(Path::new(&qemu))?.into_os_string();
        }
        let status = Command::new(&qemu)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .map_err(|e| {
                format!(
                    "{}: {e}; install QEMU (winget install SoftwareFreedomConservancy.QEMU) or set WSOS_QEMU",
                    Path::new(&qemu).display()
                )
            })?;
        if !status.success() {
            return Err(format!("QEMU --version: {status}"));
        }
        let job = crate::windows::Job::new().map_err(|e| format!("create development job: {e}"))?;
        (qemu, job)
    };
    let lab_python = || python().map_err(|e| format!("--net lab: {e}"));
    let mut python = opts.net_lab.then(lab_python).transpose()?;
    // Файл — готовый слой (`wsos update`): следить в нём не за чем.
    if !(opts.app.is_dir() || opts.app.is_file() && !opts.watch) {
        return Err(format!("--app: no directory {}", opts.app.display()));
    }
    if !opts.base.exists() {
        return Err(format!("--base: no directory or archive {}", opts.base.display()));
    }
    let forwards = forwards(&m, opts.port_offset)?;
    for n in environment_notes(&m, opts.net_lab) {
        note!("{n}");
    }
    let repo = repo()?;
    let keys = devkeys::ensure(&opts.dir)?;
    let run = absolute(&opts.run)?;
    mkdir_private(&run)?;

    note!("base {}: archiving...", opts.base.display());
    let base = bundle::base_archive(&opts.base)?;
    let base_sections = base.sections();

    // Секреты образа: ключи разработки и секреты программ проекта.
    let secrets = run.join("secrets");
    let _ = fs::remove_dir_all(&secrets);
    copy_tree(&keys.image_secrets(), &secrets)?;
    copy_tree(&opts.dir.join("secrets"), &secrets)?;
    certificates(&m, &secrets)?;

    let mut spec = bundle::Spec::default();
    let layer = bundle::app_layer(&opts.app, &m)?;
    for what in absent_commands(&m, &[&layer, &base.archive])? {
        note!("warning: {what}: it will not start");
    }
    let app_hash = tested::app_hash(&layer);
    let image_text = match opts.platform {
        Some(_) => format!("volume = true\nssh_port = {}\n", m.ssh_port),
        None => {
            spec.add("rootfs", layer);
            manifest_text.clone()
        }
    };
    spec.add("secrets", bundle::cpio_secrets(&secrets, false)?);
    spec.add("manifest", image_text.clone().into_bytes());
    spec.set_base(base);
    spec.append_base = true;
    let ramdisk = run.join("ramdisk");
    let w = bundle::write(&ramdisk, spec)?;
    // Секреты в рабочем каталоге больше не нужны: они в ramdisk.
    let _ = fs::remove_dir_all(&secrets);
    note!("{}", w.summary);

    let img = run.join("wsos.img");
    #[cfg(windows)]
    let (kernel, built_tool) = match kernel {
        Some(kernel) => (Some(kernel), None),
        None => {
            let (kernel, tool) = crate::parts::kernel(&repo, &run)?;
            (Some(kernel), Some(tool.into_os_string()))
        }
    };
    #[cfg(not(windows))]
    let built_tool = None;
    if let Some(kernel) = kernel {
        // Готовое ядро (образ wsos-dev): ключ консоли — в секретах ramdisk.
        let tool = built_tool
            .or_else(|| std::env::var_os("WSOS_IMAGE_TOOL"))
            .unwrap_or_else(|| "wsos-image".into());
        note!("image: kernel {}, BIOS", kernel.display());
        // Ссылка на этом месте отдала бы чужой файл на перезапись.
        match fs::remove_file(&img) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", img.display()));
            }
            _ => {}
        }
        let status = Command::new(&tool)
            .arg("--bios")
            .arg(&kernel)
            .arg(&img)
            .arg(&ramdisk)
            .stdout(Stdio::from(std::io::stderr()))
            .status()
            .map_err(|e| format!("{}: {e}", Path::new(&tool).display()))?;
        if !status.success() {
            return Err("image build failed".into());
        }
    } else {
        #[cfg(not(windows))]
        build_image(&repo, &img, &ramdisk, &keys)?;
    }

    disk(&opts.data, opts.disk, opts.fresh)?;
    // Без своих дисков /db и /files заняли бы диск выпусков.
    for path in stores(&m, &opts.data) {
        disk(&path, opts.disk, opts.fresh)?;
    }
    // Выпуски прошлых запусков не нужны: образ — уже текущий код.
    disk(&run.join("releases.img"), 2 * GIB, true)?;

    let ssh_port = forwards
        .iter()
        .find(|f| f.guest == m.ssh_port)
        .expect("SSH")
        .host;
    let known = run.join("known_hosts");
    let line = format!(
        "{} {}\n",
        known_host(ssh_port),
        openssh::public_line(&keys.host.public(), "wsos-dev")
    );
    safefs::place(&known, &[line.as_bytes()], false).map_err(|e| format!("{}: {e}", known.display()))?;
    // Порт консоли — для `wsos dev report` из другого терминала.
    let port_file = run.join("ssh_port");
    safefs::place(&port_file, &[format!("{ssh_port}\n").as_bytes()], false)
        .map_err(|e| format!("{}: {e}", port_file.display()))?;
    let console = dev_console_at(&opts.dir, &run, ssh_port)?;
    let log_path = run.join("console.log");
    let log = safefs::fresh(&log_path, false).map_err(|e| format!("{}: {e}", log_path.display()))?;
    tested::start(&run);
    tested::mark(&run, &app_hash, &manifest_text)?;
    if !kvm() {
        note!("QEMU runs on TCG; boot may take several minutes");
    }
    let lab = if let Some(mut cmd) = python.take() {
        let (lab_port, qemu_port) = (udp_port()?, udp_port()?);
        let fwd: Vec<String> = forwards
            .iter()
            .map(|f| format!("{}:{}={}", opts.listen, f.host, f.guest))
            .collect();
        #[cfg(not(windows))]
        die_with_parent(&mut cmd);
        // Redirected Windows streams otherwise use the local legacy code page.
        cmd.args(["-I", "-X", "utf8"])
            .arg(repo.join("tools/netlab.py"))
            .args([
                "serve",
                "hetzner",
                &lab_port.to_string(),
                &qemu_port.to_string(),
            ])
            .env("NETLAB_FORWARD", fwd.join(","))
            .stdin(Stdio::null())
            .stdout(Stdio::from(std::io::stderr()));
        #[cfg(not(windows))]
        let child = cmd.spawn();
        #[cfg(windows)]
        let child = job.spawn(&mut cmd);
        let child = child.map_err(|e| format!("tools/netlab.py: {e}"))?;
        Some(Lab {
            child,
            lab_port,
            qemu_port,
        })
    } else {
        None
    };
    Ok(Dev {
        lab,
        opts,
        #[cfg(not(windows))]
        repo,
        keys,
        run,
        base: base_sections,
        forwards,
        console,
        log: Arc::new(Mutex::new(log)),
        running_manifest: image_text,
        running_app: app_hash,
        manifest: m,
        console_timeout,
        #[cfg(windows)]
        job,
        #[cfg(windows)]
        qemu,
    })
}

impl Dev {
    fn netdev(&self) -> String {
        if let Some(lab) = &self.lab {
            return format!(
                "dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port={},remote.type=inet,remote.host=127.0.0.1,remote.port={}",
                lab.qemu_port, lab.lab_port
            );
        }
        let mut s = String::from("user,id=n0");
        if self.opts.isolated {
            s.push_str(",restrict=on");
        }
        for f in &self.forwards {
            s.push_str(&format!(
                ",hostfwd=tcp:{}:{}-10.0.2.15:{}",
                self.opts.listen, f.host, f.guest
            ));
        }
        s
    }

    /// Порты гостя на хосте: (порт гостя, порт хоста, что это).
    pub fn ports(&self) -> impl Iterator<Item = (u16, u16, &str)> {
        self.forwards
            .iter()
            .map(|f| (f.guest, f.host, f.what.as_str()))
    }

    /// Порт хоста для порта гостя.
    pub fn host_port(&self, guest: u16) -> Option<u16> {
        self.forwards
            .iter()
            .find(|f| f.guest == guest)
            .map(|f| f.host)
    }

    pub fn manifest(&self) -> &wsos_manifest::Manifest {
        &self.manifest
    }

    pub fn log_path(&self) -> PathBuf {
        self.run.join("console.log")
    }

    /// Диски машины с данными: том, `/files` и `/db`.
    pub fn data_disks(&self) -> Vec<PathBuf> {
        let mut disks = vec![self.opts.data.clone()];
        disks.extend(stores(&self.manifest, &self.opts.data));
        disks
    }

    #[cfg(not(windows))]
    fn qemu_command(&self) -> Result<Command, String> {
        let mut stores = std::ffi::OsString::new();
        for path in self.data_disks().iter().skip(1) {
            stores.push(absolute(path)?);
            stores.push("\n");
        }
        let mut cmd = Command::new(self.repo.join("tools/qemu.sh"));
        die_with_parent(&mut cmd);
        cmd.env_remove("QMP_PORT");
        match &self.opts.qmp {
            Some(monitor) => cmd.env("QMP_ADDRESS", monitor.address()),
            None => cmd.env_remove("QMP_ADDRESS"),
        };
        cmd.current_dir(&self.repo)
            .env("IMG", self.run.join("wsos.img"))
            .env("FIRMWARE", "bios")
            .env("MACHINE", "hetzner")
            .env("DISK", "")
            .env("DATA_DISK", absolute(&self.opts.data)?)
            .env("DATA_BUS", "scsi")
            .env("STORE_DISKS", stores)
            .env("RELEASE_DISK", self.run.join("releases.img"))
            .env("MEMORY", &self.opts.memory)
            .env("SMP", self.opts.smp.to_string())
            .env("CPU", cpu_model(kvm(), &qemu_version("qemu-system-x86_64")))
            .env("NETDEV", self.netdev())
            .env_remove("NIC");
        Ok(cmd)
    }

    #[cfg(windows)]
    fn qemu_command(&self) -> Result<Command, String> {
        let relative = |path: &Path| -> Result<String, String> {
            let path = absolute(path)?;
            let path = if let Ok(path) = path.strip_prefix(&self.run) {
                path.to_path_buf()
            } else if let Some(path) = self
                .run
                .parent()
                .and_then(|parent| path.strip_prefix(parent).ok())
            {
                Path::new("..").join(path)
            } else {
                path
            };
            Ok(path.to_string_lossy().replace(',', ",,"))
        };
        let data = relative(&self.opts.data)?;
        let mut cmd = Command::new(&self.qemu);
        // Windows builds of QEMU can open relative names in a Unicode cwd
        // even when they cannot open the same Unicode path via -drive.
        cmd.current_dir(&self.run);
        // Same BIOS q35 devices as MACHINE=hetzner in tools/qemu.sh.
        cmd.args([
            "-machine",
            "q35",
            "-accel",
            "tcg",
            "-cpu",
            cpu_model(false, &qemu_version(&self.qemu)),
            "-display",
            "none",
            "-no-reboot",
        ])
        .arg("-m")
        .arg(&self.opts.memory)
        .arg("-smp")
        .arg(self.opts.smp.to_string())
        .args([
            "-device",
            "pcie-root-port,id=rp1,chassis=1,slot=1",
            "-device",
            "pcie-root-port,id=rp2,chassis=2,slot=2",
            "-device",
            "virtio-scsi-pci,id=scsi0,bus=rp2,disable-legacy=on",
        ])
        .args(["-drive", "if=none,id=boot,format=raw,file=wsos.img"])
        .args([
            "-device",
            "scsi-hd,drive=boot,bus=scsi0.0,bootindex=0",
            "-drive",
            "if=none,id=cd,media=cdrom",
            "-device",
            "ide-cd,drive=cd,bus=ide.1",
            "-device",
            "pcie-root-port,id=rp5,chassis=5,slot=5",
            "-device",
            "virtio-scsi-pci,id=scsi9,disable-legacy=on",
        ])
        .arg("-drive")
        .arg(format!(
            "if=none,id=data,format=raw,cache=writeback,file={}",
            data
        ))
        .args(["-device", "scsi-hd,drive=data,bus=scsi9.0,scsi-id=0,lun=0"]);
        // Диск выпусков — последним: ядро берёт под них последний пустой.
        let mut lun = 1;
        for path in stores(&self.manifest, &self.opts.data) {
            cmd.arg("-drive")
                .arg(format!(
                    "if=none,id=store{lun},format=raw,cache=writeback,file={}",
                    relative(&path)?
                ))
                .arg("-device")
                .arg(format!("scsi-hd,drive=store{lun},bus=scsi9.0,scsi-id=0,lun={lun}"));
            lun += 1;
        }
        cmd.args([
            "-drive",
            "if=none,id=releases,format=raw,cache=writeback,file=releases.img",
        ])
        .arg("-device")
        .arg(format!("scsi-hd,drive=releases,bus=scsi9.0,scsi-id=0,lun={lun}"))
        .arg("-netdev")
        .arg(self.netdev())
        .args([
            "-device",
            "virtio-rng-pci,bus=rp5,disable-legacy=on",
            "-device",
            "virtio-net-pci,netdev=n0,bus=rp1,disable-legacy=on",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-serial",
            "stdio",
        ]);
        if let Some(monitor) = &self.opts.qmp {
            cmd.arg("-qmp")
                .arg(format!("{},server=on,wait=off", monitor.address()));
        }
        Ok(cmd)
    }

    pub fn start_qemu(&self) -> Result<Child, String> {
        let mut cmd = self.qemu_command()?;
        cmd.stdin(Stdio::null()).stdout(Stdio::piped());
        #[cfg(not(windows))]
        let child = cmd.spawn();
        #[cfg(windows)]
        let child = self.job.spawn(&mut cmd);
        let mut child =
            child.map_err(|e| format!("{}: {e}", cmd.get_program().to_string_lossy()))?;
        let out = child.stdout.take().expect("stdout piped");
        let log = Arc::clone(&self.log);
        let echo = self.opts.echo;
        std::thread::spawn(move || {
            for line in BufReader::new(out).split(b'\n') {
                let Ok(line) = line else { break };
                let text = String::from_utf8_lossy(&line);
                let text = text.trim_end_matches('\r');
                if echo {
                    println!("{text}");
                }
                if let Ok(mut f) = log.lock() {
                    let _ = writeln!(f, "{text}");
                }
            }
        });
        Ok(child)
    }

    /// Консоль ответила — машина загрузилась. `None` — QEMU вышел раньше.
    pub fn wait_console(&mut self, qemu: &mut Child) -> Result<bool, String> {
        let started = Instant::now();
        loop {
            self.check_lab()?;
            if qemu.try_wait().map_err(|e| e.to_string())?.is_some() {
                return Ok(false);
            }
            let Err(err) = self.console.probe() else {
                return Ok(true);
            };
            if started.elapsed() >= self.console_timeout {
                return Err(format!(
                    "the console did not answer within {} s: {err} (log: {})",
                    self.console_timeout.as_secs(),
                    self.log_path().display()
                ));
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    fn check_lab(&mut self) -> Result<(), String> {
        if let Some(lab) = &mut self.lab
            && let Some(status) = lab.child.try_wait().map_err(|e| format!("netlab: {e}"))?
        {
            return Err(format!("netlab exited ({status})"));
        }
        Ok(())
    }

    fn release_text(&self) -> Result<String, String> {
        parse_manifest(&self.opts.manifest).map(|(text, _)| text)
    }

    /// Приложение ответило успехом (`wsos try`).
    fn wait_answer(&mut self, qemu: &mut Child) -> Result<String, String> {
        let (url, resolve) = crate::devtest::target(self, None)?;
        let started = Instant::now();
        let mut code = 0;
        while started.elapsed() < self.console_timeout {
            if qemu.try_wait().map_err(|e| e.to_string())?.is_some() {
                return Err(format!("the machine stopped: log {}", self.log_path().display()));
            }
            code = crate::devtest::status_at(&url, resolve.as_deref());
            if (200..400).contains(&code) {
                return Ok(url);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Err(format!("{url}: no answer (last status {code}); log {}", self.log_path().display()))
    }

    fn banner(&self) {
        note!("machine is up. Ports:");
        for f in &self.forwards {
            note!(
                "  {}:{} → {} ({})",
                self.opts.listen,
                f.host,
                f.guest,
                f.what
            );
        }
        let port = self.manifest.ssh_port;
        let ssh = self.forwards.iter().find(|f| f.guest == port).expect("SSH");
        note!(
            "console: ssh -p {} -i {} -o UserKnownHostsFile={} wsos@127.0.0.1",
            ssh.host,
            self.keys.console_key().display(),
            self.run.join("known_hosts").display()
        );
        match crate::devtest::target(self, None) {
            Ok((url, None)) => note!("open {url}"),
            // Имя сайта ведёт на рабочий сервер, а не сюда.
            Ok((url, Some(resolve))) => note!("ask the site by its name: curl -k --resolve {resolve} {url}"),
            Err(_) => note!("no program or site answers from outside"),
        }
        if self.opts.watch {
            note!(
                "watching {} and {}: an edit redeploys; Ctrl+C quits",
                self.opts.app.display(),
                self.opts.manifest.display()
            );
        }
    }

    /// `wsos try`: `answered` — когда приложение ответило, с его адресом.
    pub fn serve(&mut self, answered: impl Fn(&str)) -> Result<(), String> {
        self.supervise(&answered)
    }

    fn supervise(&mut self, answered: &dyn Fn(&str)) -> Result<(), String> {
        let mut quick_exits = 0;
        let mut first = true;
        let mut snap = snapshot(&self.opts.app, &self.opts.manifest);
        loop {
            let started = Instant::now();
            let mut qemu = self.start_qemu()?;
            let up = self.wait_console(&mut qemu).inspect_err(|_| {
                let _ = qemu.kill();
                let _ = qemu.wait();
            })?;
            if up {
                if first && self.opts.platform.is_some() && self.running_manifest != self.release_text()? {
                    note!("the empty machine is up; sending the release");
                    if self.edit()? {
                        let _ = qemu.wait();
                        continue;
                    }
                    if self.running_manifest != self.release_text()? {
                        let _ = qemu.kill();
                        let _ = qemu.wait();
                        return Err(format!("the release did not start: log {}", self.log_path().display()));
                    }
                }
                if first {
                    self.banner();
                    first = false;
                    if let Some(p) = &self.opts.platform {
                        let once = p.once;
                        let answer = self.wait_answer(&mut qemu).map(|url| answered(&url));
                        if once || answer.is_err() {
                            let _ = qemu.kill();
                            let _ = qemu.wait();
                            return answer;
                        }
                        note!("the machine stays up; Ctrl+C stops it");
                    }
                } else {
                    // После перезагрузки в новый выпуск — подтвердить его.
                    match self.console.output(&["release", "confirm"]) {
                        Ok(out) => note!("{}", out.lines().next().unwrap_or("confirmed")),
                        Err(e) => note!("release confirm: {e}"),
                    }
                }
                // Правки, сделанные пока машина грузилась.
                let now = snapshot(&self.opts.app, &self.opts.manifest);
                if self.opts.watch && now != snap {
                    snap = now;
                    if self.edit()? {
                        let _ = qemu.wait();
                        continue;
                    }
                }
                // Цикл правки, пока QEMU работает.
                while qemu.try_wait().map_err(|e| e.to_string())?.is_none() {
                    self.check_lab()?;
                    std::thread::sleep(Duration::from_millis(400));
                    if !self.opts.watch {
                        continue;
                    }
                    let now = snapshot(&self.opts.app, &self.opts.manifest);
                    if now == snap {
                        continue;
                    }
                    // Подождать, пока редактор допишет файлы.
                    snap = settle(now, &self.opts.app, &self.opts.manifest);
                    if self.edit()? {
                        break;
                    }
                }
            }
            let status = qemu.wait().map_err(|e| e.to_string())?;
            if started.elapsed() < Duration::from_secs(30) {
                quick_exits += 1;
            } else {
                quick_exits = 0;
            }
            if quick_exits >= 3 {
                return Err(format!(
                    "QEMU exits at once ({status}) three times in a row: log {}",
                    self.run.join("console.log").display()
                ));
            }
            note!("machine is rebooting (QEMU: {status})");
        }
    }

    /// Выкатить правку. `true` — машина уходит в перезагрузку.
    fn edit(&mut self) -> Result<bool, String> {
        let text = match parse_manifest(&self.opts.manifest) {
            // Порты проброшены при запуске: консоль стала бы недоступна.
            Ok((_, m)) if m.ssh_port != self.manifest.ssh_port => {
                note!("ssh_port changed, not deploying: restart wsos dev");
                return Ok(false);
            }
            // Сертификат разработки кладёт в образ запуск: без него клиент
            // ACME пошёл бы в настоящий Let's Encrypt.
            Ok((_, m)) if self.wants_certificate(&m) => {
                note!("a new HTTPS site, not deploying: restart wsos dev to give it a certificate");
                return Ok(false);
            }
            Ok((text, _)) => text,
            Err(e) => {
                note!("manifest has an error, not deploying: {e}");
                return Ok(false);
            }
        };
        let changed = text != self.running_manifest;
        let start = Instant::now();
        let (files, app) = match self.build(&text) {
            Ok(f) => f,
            Err(e) => {
                note!("release not built: {e}");
                return Ok(false);
            }
        };
        let mut input = Chain::open(&files)?;
        // До включения: отказы новых экземпляров — уже этого выпуска.
        tested::mark(&self.run, &app, &text)?;
        match self
            .console
            .ask_with(&["release", "set", "--live"], &mut input)
        {
            Ok(out) => {
                for line in out.get("text").str().unwrap_or("").lines() {
                    note!("{line}");
                }
                let with = if changed { " with the new manifest" } else { "" };
                match self.console.output(&["release", "confirm"]) {
                    Ok(_) => note!(
                        "redeployed live{with} in {} ms",
                        start.elapsed().as_millis()
                    ),
                    Err(e) => note!("release confirm: {e}"),
                }
                self.running_manifest = text;
                self.running_app = app;
                Ok(false)
            }
            // Часть манифеста ядро читает только при загрузке.
            Err(e) if e.is("needs-reboot") => {
                note!("{e}");
                note!("rebooting into the release");
                self.running_manifest = text;
                self.running_app = app;
                self.reboot()
            }
            Err(e) => {
                note!("release rejected: {e}");
                tested::mark(&self.run, &self.running_app, &self.running_manifest)?;
                Ok(false)
            }
        }
    }

    fn wants_certificate(&self, m: &wsos_manifest::Manifest) -> bool {
        let had = certificate_places(&self.manifest);
        m.programs.iter().any(|p| p.acme)
            && certificate_places(m).iter().any(|(place, _)| !had.iter().any(|(h, _)| h == place))
    }

    fn reboot(&self) -> Result<bool, String> {
        match self.console.output(&["reboot"]) {
            Ok(_) => Ok(true),
            Err(e) => {
                note!("reboot: {e}");
                Ok(false)
            }
        }
    }

    /// Выпуск: слой приложения, манифест, ссылка на базу образа; подпись
    /// ключом разработки. Файлы для `release set` по порядку.
    /// И SHA-256 слоя приложения.
    fn build(&self, manifest: &str) -> Result<(Vec<PathBuf>, String), String> {
        let mut spec = bundle::Spec::default();
        let m = wsos_manifest::Manifest::parse(manifest).map_err(|e| format!("manifest:{}: {}", e.line, e.msg))?;
        let layer = bundle::app_layer(&self.opts.app, &m)?;
        let app = tested::app_hash(&layer);
        spec.add("rootfs", layer);
        spec.add("manifest", manifest.as_bytes().to_vec());
        spec.sections.extend(self.base.iter().cloned());
        let img = self.run.join("release.img");
        bundle::write(&img, spec)?;
        console::sign_file(&self.keys.release_key(), &img)?;
        Ok((vec![bundle::suffixed(&img, ".sig"), img], app))
    }
}

/// Состояние файлов: путь, длина, время изменения.
type Snapshot = Vec<(PathBuf, u64, Option<SystemTime>)>;

fn snapshot(app: &Path, manifest: &Path) -> Snapshot {
    let mut out = Vec::new();
    let stat = |p: &Path, out: &mut Snapshot| {
        if let Ok(m) = fs::symlink_metadata(p) {
            out.push((p.to_path_buf(), m.len(), m.modified().ok()));
        }
    };
    stat(manifest, &mut out);
    walk(app, true, &mut out, &stat);
    out
}

fn walk(dir: &Path, top: bool, out: &mut Snapshot, stat: &dyn Fn(&Path, &mut Snapshot)) {
    let Ok(read) = fs::read_dir(dir) else { return };
    let mut items: Vec<_> = read.flatten().collect();
    items.sort_by_key(|i| i.file_name());
    for item in items {
        let name = item.file_name();
        if top
            && bundle::APP_SKIP
                .iter()
                .any(|s| name.as_encoded_bytes() == *s)
        {
            continue;
        }
        let path = item.path();
        // Свои логи и диск менялись бы без конца.
        if bundle::is_session(&path) {
            continue;
        }
        stat(&path, out);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            walk(&path, false, out, stat);
        }
    }
}

/// Ждать, пока файлы перестанут меняться (редактор пишет несколько файлов,
/// сборщик — каталог): 300 мс без изменений, но не дольше 5 с.
fn settle(mut now: Snapshot, app: &Path, manifest: &Path) -> Snapshot {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let next = snapshot(app, manifest);
        if next == now || Instant::now() >= deadline {
            return next;
        }
        now = next;
    }
}

#[cfg(all(test, unix))]
pub(crate) fn test_dev(root: &Path, manifest_text: &str) -> Dev {
    let dir = root.join(".wsos");
    let keys = devkeys::ensure(&dir).unwrap();
    let app = root.join("app");
    let base = root.join("base");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&base).unwrap();
    fs::write(app.join("app.js"), "console.log('app')").unwrap();
    fs::write(base.join("base.txt"), "base").unwrap();
    let manifest_path = root.join("wsos.toml");
    fs::write(&manifest_path, manifest_text).unwrap();
    let manifest = wsos_manifest::Manifest::parse(manifest_text).unwrap();
    let run = dir.join("run");
    fs::create_dir_all(&run).unwrap();
    let log = fs::File::create(run.join("console.log")).unwrap();
    let base_sections = bundle::base_archive(&base).unwrap().sections();
    let forwards = forwards(&manifest, 8000).unwrap();
    let console = dev_console_at(&dir, &run, 8022).unwrap();
    Dev {
        opts: Options {
            manifest: manifest_path,
            app,
            base,
            dir,
            fresh: false,
            port_offset: 8000,
            listen: "127.0.0.1".into(),
            memory: "2G".into(),
            smp: 2,
            watch: false,
            run: run.clone(),
            data: root.join(".wsos/data.img"),
            disk: DISK,
            echo: false,
            qmp: None,
            net_lab: false,
            isolated: false,
            platform: None,
        },
        repo: root.to_path_buf(),
        keys,
        run,
        base: base_sections,
        forwards,
        console,
        log: Arc::new(Mutex::new(log)),
        running_manifest: manifest_text.to_string(),
        running_app: String::new(),
        manifest,
        lab: None,
        console_timeout: Duration::from_secs(1),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn known_host_port_22_has_no_brackets() {
        assert_eq!(super::known_host(22), "127.0.0.1");
        assert_eq!(super::known_host(2222), "[127.0.0.1]:2222");
    }

    use super::*;

    #[test]
    fn forwards_cover_console_programs_and_tls() {
        let m = wsos_manifest::Manifest::parse(
            "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n",
        )
        .unwrap();
        let f = forwards(&m, 8000).unwrap();
        let pairs: Vec<_> = f.iter().map(|f| (f.guest, f.host)).collect();
        assert_eq!(pairs, [(22, 8022), (3000, 11000)]);
        assert!(forwards(&m, 63000).is_err());
    }

    #[test]
    fn snapshot_sees_edits_but_not_keys() {
        let d = std::env::temp_dir().join(format!("wsos-dev-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("app/lib")).unwrap();
        fs::create_dir_all(d.join("app/.wsos")).unwrap();
        fs::write(d.join("m.toml"), "x").unwrap();
        fs::write(d.join("app/lib/a.js"), "1").unwrap();
        let a = snapshot(&d.join("app"), &d.join("m.toml"));
        fs::write(d.join("app/.wsos/data.img"), "volume writes").unwrap();
        assert_eq!(a, snapshot(&d.join("app"), &d.join("m.toml")));
        fs::write(d.join("app/lib/a.js"), "12").unwrap();
        assert_ne!(a, snapshot(&d.join("app"), &d.join("m.toml")));
        let _ = fs::remove_dir_all(&d);
    }

    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("wsos-dev-{name}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const APP_MANIFEST: &str = "\
[program.app]
command = [\"/bin/app\"]
profile = \"bun\"
port = 3000
";

    #[test]
    fn parse_manifest_reads_text_and_reports_errors() {
        let s = Scratch::new("manifest");
        let good = s.0.join("good.toml");
        fs::write(&good, APP_MANIFEST).unwrap();
        let (text, m) = parse_manifest(&good).unwrap();
        assert_eq!(text, APP_MANIFEST);
        assert_eq!(m.programs.len(), 1);

        let missing = s.0.join("missing.toml");
        let err = parse_manifest(&missing).unwrap_err();
        assert!(err.contains("missing.toml"), "{err}");

        let bad = s.0.join("bad.toml");
        fs::write(
            &bad,
            "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = \"x\"\n",
        )
        .unwrap();
        let err = parse_manifest(&bad).unwrap_err();
        assert!(err.contains("bad.toml"), "{err}");
        assert!(parse_manifest(&good).is_ok());
    }

    #[test]
    fn forwards_tls_dedups_and_overflow_boundary() {
        let m = wsos_manifest::Manifest::parse(
            "tls_port = 8443\n\n\
             [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n\n\
             [program.tls]\ncommand = [\"/bin/tls\"]\nprofile = \"bun\"\ntls = true\n",
        )
        .unwrap();
        let f = forwards(&m, 100).unwrap();
        let rows: Vec<_> = f
            .iter()
            .map(|f| (f.guest, f.host, f.what.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                (22, 122, "SSH console"),
                (80, 180, "HTTP"),
                (3000, 3100, "app"),
                (8443, 8543, "TLS (tls)"),
            ]
        );
        let err = forwards(&m, 65500).unwrap_err();
        assert!(err.contains("above 65535"), "{err}");

        let empty = wsos_manifest::Manifest::parse("").unwrap();
        assert_eq!(forwards(&empty, 65513).unwrap()[0].host, 65535);
        assert!(forwards(&empty, 65514).is_err());
    }

    const SITE: &str = "\
volume = true

[program.tls]
command = [\"/bin/wsos-tls\"]
profile = \"tls\"
tls = true

[program.acme]
command = [\"/bin/wsos-acme\"]
profile = \"wsos\"
port = 3900
acme = true

[server.site]
server_name = [\"example.com\"]
ssl_certificate = \"acme\"
root = \"/app/public\"

[server.plain]
server_name = [\"plain.example.com\"]
ssl_certificate = \"off\"
root = \"/app/public\"
";

    /// С секциями `server` ядро держит снаружи 80, а не порты программ.
    #[test]
    fn forwards_of_sites() {
        let ports = |text: &str| -> Vec<u16> {
            let m = wsos_manifest::Manifest::parse(text).unwrap();
            forwards(&m, 8000).unwrap().iter().map(|f| f.guest).collect()
        };
        let files = "[server.site]\ndefault_server = true\nroot = \"/app/public\"\n";
        assert_eq!(ports(files), [22, 80]);
        assert_eq!(ports(&format!("{APP_MANIFEST}\n{files}")), [22, 80]);
        assert_eq!(ports(SITE), [22, 80, 443]);
    }

    #[test]
    fn development_certificates_keep_acme_quiet() {
        let m = wsos_manifest::Manifest::parse(SITE).unwrap();
        let places = certificate_places(&m);
        assert_eq!(places, [("tls/site".to_string(), vec!["example.com".to_string()])]);
        let own = wsos_manifest::Manifest::parse(&format!(
            "acme_directory = \"https://10.0.2.2/dir\"\n{SITE}"
        ))
        .unwrap();
        assert!(certificate_places(&own).is_empty());

        // Свой сертификат разработчика остаётся.
        let s = Scratch::new("cert");
        fs::create_dir_all(s.0.join("tls/site")).unwrap();
        fs::write(s.0.join("tls/site/cert.pem"), "mine").unwrap();
        certificates(&m, &s.0).unwrap();
        assert_eq!(fs::read_to_string(s.0.join("tls/site/cert.pem")).unwrap(), "mine");
        assert!(!s.0.join("tls/site/key.pem").exists());

        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        fs::remove_file(s.0.join("tls/site/cert.pem")).unwrap();
        certificates(&m, &s.0).unwrap();
        let read = |n: &str| fs::read_to_string(s.0.join("tls/site").join(n)).unwrap();
        assert!(read("cert.pem").contains("BEGIN CERTIFICATE"));
        assert!(read("key.pem").contains("PRIVATE KEY"));
        assert!(!s.0.join("tls/site/openssl.cnf").exists());
    }

    /// Новый сайт с ACME на ходу остался бы без сертификата разработки.
    #[cfg(not(windows))]
    #[test]
    fn a_new_acme_site_needs_a_restart() {
        let s = Scratch::new("acme");
        let dev = test_dev(&s.0, SITE);
        assert!(!dev.wants_certificate(&dev.manifest));
        let more = SITE.replace("ssl_certificate = \"off\"", "ssl_certificate = \"acme\"");
        assert!(dev.wants_certificate(&wsos_manifest::Manifest::parse(&more).unwrap()));
    }

    #[test]
    fn absent_commands_are_named() {
        let s = Scratch::new("absent");
        fs::create_dir_all(s.0.join("base/bin")).unwrap();
        fs::create_dir_all(s.0.join("app")).unwrap();
        fs::write(s.0.join("base/bin/app"), "x").unwrap();
        let archives = (bundle::cpio(&s.0.join("base")).unwrap(), bundle::app_layer(&s.0.join("app"), &wsos_manifest::Manifest::parse("").unwrap()).unwrap());
        let absent = |text: &str| {
            let m = wsos_manifest::Manifest::parse(text).unwrap();
            absent_commands(&m, &[&archives.0, &archives.1]).unwrap()
        };
        assert!(absent(APP_MANIFEST).is_empty());
        assert_eq!(
            absent(&APP_MANIFEST.replace("/bin/app", "/bin/node")),
            ["app: /bin/node is not in the base"]
        );
        assert_eq!(
            absent(&APP_MANIFEST.replace("/bin/app", "/app/server")),
            ["app: /app/server is not in the application directory"]
        );
    }

    #[test]
    fn environment_notes_cover_user_lab_and_ssh_allow() {
        let empty = wsos_manifest::Manifest::parse("").unwrap();
        assert!(environment_notes(&empty, false).is_empty());
        let lab = environment_notes(&empty, true);
        assert_eq!(lab.len(), 1);
        assert!(lab[0].contains("--net lab"), "{lab:?}");

        let m = wsos_manifest::Manifest::parse(&format!(
            "ssh_allow = [\"10.0.2.0/24\"]\n{APP_MANIFEST}"
        ))
        .unwrap();
        let user = environment_notes(&m, false);
        assert_eq!(user.len(), 1);
        assert!(user[0].contains("10.0.2.2"), "{user:?}");
        let lab = environment_notes(&m, true);
        assert_eq!(lab.len(), 2);
        assert!(lab[0].contains("198.51.100.10-13"), "{lab:?}");
        assert!(lab[1].contains("--net lab"), "{lab:?}");
    }

    #[test]
    fn copy_tree_copies_nested_files_and_errors() {
        let s = Scratch::new("copy");
        let src = s.0.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), "one").unwrap();
        fs::write(src.join("sub/b.txt"), "two").unwrap();
        let dst = s.0.join("dst");
        copy_tree(&src, &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("a.txt")).unwrap(), "one");
        assert_eq!(fs::read_to_string(dst.join("sub/b.txt")).unwrap(), "two");
        fs::write(src.join("a.txt"), "changed").unwrap();
        copy_tree(&src, &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("a.txt")).unwrap(), "changed");
        copy_tree(&src.join("missing"), &dst).unwrap();
        copy_tree(&src.join("a.txt"), &s.0.join("ignored")).unwrap();
        assert!(!s.0.join("ignored").exists());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(src.join("a.txt"), src.join("link.txt")).unwrap();
            copy_tree(&src, &dst).unwrap();
            assert!(!dst.join("link.txt").exists());
        }
        let file_dst = s.0.join("file-dst");
        fs::write(&file_dst, "x").unwrap();
        assert!(copy_tree(&src, &file_dst).is_err());
    }

    #[test]
    fn disk_creates_sparse_and_respects_fresh() {
        let s = Scratch::new("disk");
        let p = s.0.join("data.img");
        disk(&p, 4096, false).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().len(), 4096);
        fs::write(&p, b"keep").unwrap();
        disk(&p, 8192, false).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"keep");
        disk(&p, 8192, true).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().len(), 8192);
        let fresh = s.0.join("fresh.img");
        disk(&fresh, 128, true).unwrap();
        assert_eq!(fs::metadata(&fresh).unwrap().len(), 128);
        assert!(disk(&s.0.join("no/parent.img"), 16, false).is_err());
        let dir = s.0.join("dir");
        fs::create_dir(&dir).unwrap();
        assert!(disk(&dir, 16, true).is_err());
        assert!(disk(&dir, 16, false).is_err());
        // Ссылка на чужой файл: не диск; с `fresh` она удаляется, а файл цел.
        #[cfg(unix)]
        {
            let link = s.0.join("link.img");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(disk(&link, 16, false).unwrap_err().contains("not a link"));
            disk(&link, 16, true).unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().is_file());
            assert_eq!(fs::metadata(&p).unwrap().len(), 8192);
        }
    }

    #[test]
    fn dev_console_at_uses_project_key_and_relative_known_hosts() {
        let s = Scratch::new("console");
        let dir = s.0.join(".wsos");
        let run = dir.join("run");
        fs::create_dir_all(&run).unwrap();
        let c = dev_console_at(&dir, &run, 8022).unwrap();
        let (host, opts, cwd) = c.test_parts();
        assert_eq!(host, "wsos@127.0.0.1");
        assert_eq!(cwd, Some(run.as_path()));
        assert!(opts.windows(2).any(|w| w[0] == "-p" && w[1] == "8022"));
        assert!(opts.iter().any(|o| o == "../keys/console_ed25519"));
        assert!(opts.iter().any(|o| o == "UserKnownHostsFile=known_hosts"));

        let elsewhere = s.0.join("elsewhere/run");
        fs::create_dir_all(&elsewhere).unwrap();
        let c = dev_console_at(&dir, &elsewhere, 2222).unwrap();
        let (_, opts, cwd) = c.test_parts();
        assert_eq!(cwd, Some(elsewhere.as_path()));
        let key = dir.join("keys/console_ed25519");
        let key = key.to_string_lossy();
        assert!(opts.iter().any(|o| o == key.as_ref()), "{opts:?}");
    }

    #[test]
    fn old_qemu_emulates_without_smap() {
        let v = |s: &str| format!("QEMU emulator version {s}\nCopyright (c) Fabrice Bellard\n");
        assert_eq!(cpu_model(false, &v("8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)")), "max,-smap");
        assert_eq!(cpu_model(false, &v("10.0.2")), "max");
        assert_eq!(cpu_model(false, &v("11.1.0 (v11.1.0-12345)")), "max");
        assert_eq!(cpu_model(false, ""), "max,-smap");
        assert_eq!(cpu_model(true, &v("8.2.2")), "max");
    }

    #[test]
    fn timeout_defaults_python_probe_and_absolute() {
        assert_eq!(
            timeout("WSOS_TEST_UNSET_TIMEOUT_9F3A", 7).unwrap(),
            Duration::from_secs(7)
        );
        if let Err(e) = python() {
            assert!(e.contains("Python 3"), "{e}");
        }
        assert!(absolute(Path::new(".")).unwrap().is_absolute());
        let _ = kvm();
    }

    #[test]
    fn summary_renders_saved_log_and_missing_log_errors() {
        let s = Scratch::new("summary");
        let dir = s.0.join(".wsos");
        let run = dir.join("run");
        fs::create_dir_all(&run).unwrap();
        fs::write(
            run.join("console.log"),
            "[1] user: app[1]: after start: 202 (futex)\n",
        )
        .unwrap();
        let (text, code) = summary(&dir, &run).unwrap();
        assert_eq!(code, 0);
        assert!(
            text.contains("total: profile denials 0, outbound 0"),
            "{text}"
        );
        assert_eq!(report(&dir).unwrap(), 0);
        fs::write(run.join("ssh_port"), "not-a-port\n").unwrap();
        let (_, code) = summary(&dir, &run).unwrap();
        assert_eq!(code, 0);

        let s = Scratch::new("summary-missing");
        let err = summary(&s.0, &s.0.join("run")).unwrap_err();
        assert!(err.contains("summary reads a wsos dev session"), "{err}");
    }

    #[test]
    fn settle_waits_for_edits_to_stop() {
        let s = Scratch::new("settle");
        let app = s.0.join("app");
        let manifest = s.0.join("wsos.toml");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("a.js"), "1").unwrap();
        fs::write(&manifest, APP_MANIFEST).unwrap();
        let before = snapshot(&app, &manifest);
        assert_eq!(settle(before.clone(), &app, &manifest), before);
        fs::write(app.join("a.js"), "changed").unwrap();
        let after = settle(before.clone(), &app, &manifest);
        assert_ne!(after, before);
        assert_eq!(
            after
                .iter()
                .find(|(p, _, _)| p.ends_with("a.js"))
                .unwrap()
                .1,
            "changed".len() as u64
        );
    }

    #[cfg(unix)]
    #[test]
    fn dev_build_and_accessors() {
        let s = Scratch::new("build");
        let dev = test_dev(&s.0, APP_MANIFEST);
        let ports: Vec<_> = dev.ports().collect();
        assert_eq!(ports, [(22, 8022, "SSH console"), (3000, 11000, "app")]);
        assert_eq!(dev.host_port(22), Some(8022));
        assert_eq!(dev.host_port(3001), None);
        assert_eq!(dev.log_path(), dev.run.join("console.log"));
        assert_eq!(dev.manifest().programs.len(), 1);
        let net = dev.netdev();
        assert!(net.starts_with("user,id=n0"), "{net}");
        assert!(net.contains("hostfwd=tcp:127.0.0.1:8022-10.0.2.15:22"));
        assert!(net.contains("hostfwd=tcp:127.0.0.1:11000-10.0.2.15:3000"));
        dev.banner();

        let (files, _) = dev.build(APP_MANIFEST).unwrap();
        assert_eq!(files.len(), 2);
        for f in &files {
            assert!(f.is_file(), "{}", f.display());
        }
        let sig = fs::read_to_string(&files[0]).unwrap();
        let pubkey = openssh::parse_public(
            &fs::read_to_string(dev.keys.release_key().with_extension("pub")).unwrap(),
        )
        .unwrap();
        openssh::verify(
            &sig,
            &pubkey,
            wsos_manifest::release::NAMESPACE,
            fs::File::open(&files[1]).unwrap(),
        )
        .unwrap();

        fs::remove_dir_all(&dev.opts.app).unwrap();
        assert!(dev.build(APP_MANIFEST).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dev_wait_console_and_lab_failures() {
        let s = Scratch::new("wait");
        let mut dev = test_dev(&s.0, APP_MANIFEST);
        dev.console_timeout = Duration::ZERO;
        let mut running = Command::new("sh").args(["-c", "sleep 5"]).spawn().unwrap();
        let err = dev.wait_console(&mut running).unwrap_err();
        assert!(err.contains("did not answer within 0 s"), "{err}");
        let _ = running.kill();
        let _ = running.wait();

        let mut exited = Command::new("sh").args(["-c", "exit 2"]).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!dev.wait_console(&mut exited).unwrap());
        let _ = exited.wait();

        let child = Command::new("sh").args(["-c", "exit 7"]).spawn().unwrap();
        dev.lab = Some(Lab {
            child,
            lab_port: 1234,
            qemu_port: 2345,
        });
        let net = dev.netdev();
        assert!(net.starts_with("dgram,id=n0"), "{net}");
        assert!(net.contains("local.port=2345"), "{net}");
        assert!(net.contains("remote.port=1234"), "{net}");
        let mut err = None;
        for _ in 0..100 {
            match dev.check_lab() {
                Ok(()) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        assert!(err.unwrap().contains("netlab exited"));
        dev.lab = None;
    }
}
