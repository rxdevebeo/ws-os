//! Выкатка и эксплуатация через консоль SSH ядра (этап 15; перенос
//! `tools/wsos` на shell, этап 19, блок Г).
//!
//! Консоль — системный `ssh` (OpenSSH есть в Linux, macOS и Windows 10+):
//! ключи, агент, `known_hosts` и `~/.ssh/config` — как у владельца в
//! терминале. Проверка `--check` — системный `curl`. Подпись — своя
//! (`openssh.rs`), для ключа с парольной фразой — `ssh-keygen -Y sign`.
//!
//! Безопасность та же, что у скрипта: ядро принимает только выпуск,
//! подписанный ключом из образа, и проверяет базу по SHA-256 из подписанной
//! ссылки; ключ консоли без ключа подписи код не поменяет.

use crate::json::Value;
use crate::bundle;
use crate::openssh;
use std::fs;
use std::io::{BufRead as _, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use wsos_manifest::When;

macro_rules! note {
    ($($arg:tt)*) => { eprintln!("wsos: {}", format!($($arg)*)) };
}

/// Консоль сервера: `ssh` с параметрами из окружения, как у `tools/wsos`.
pub struct Console {
    host: String,
    opts: Vec<String>,
    cwd: Option<PathBuf>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

pub fn config_file(relative: &str) -> Option<PathBuf> {
    if let Some(dir) = env("XDG_CONFIG_HOME") {
        return Some(Path::new(&dir).join(relative));
    }
    let home = env("HOME").map(|h| Path::new(&h).join(".config").join(relative));
    let appdata = env("APPDATA").map(|h| Path::new(&h).join(relative));
    if cfg!(windows) {
        return appdata
            .as_ref()
            .filter(|p| p.is_file())
            .cloned()
            .or_else(|| home.as_ref().filter(|p| p.is_file()).cloned())
            .or(appdata)
            .or(home);
    }
    home.or(appdata)
}

pub const NULL_FILE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

impl Console {
    pub fn new(host: &str) -> Console {
        let mut opts: Vec<String> = [
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
        ]
        .map(String::from)
        .to_vec();
        if let Some(key) = env("WSOS_SSH_KEY") {
            opts.extend(["-i".into(), key, "-o".into(), "IdentitiesOnly=yes".into()]);
        }
        if let Some(port) = env("WSOS_SSH_PORT") {
            opts.extend(["-p".into(), port]);
        }
        // Свои ключи хоста — для тестов в QEMU (каждый запуск — новый ключ).
        if env("WSOS_SSH_INSECURE").is_some() {
            opts.extend(
                [
                    "-F",
                    "none",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    // Не `none`: с ним OpenSSH отвергает новый ключ и при
                    // StrictHostKeyChecking=no (проверено на 9.6).
                    &format!("UserKnownHostsFile={NULL_FILE}"),
                    "-o",
                    "GlobalKnownHostsFile=none",
                ]
                .map(String::from),
            );
        } else if let Some(k) = env("WSOS_KNOWN_HOSTS")
            .map(PathBuf::from)
            .or_else(|| config_file("wsos/ssh/known_hosts"))
            .filter(|k| k.is_file())
        {
            opts.extend(["-o".into(), format!("UserKnownHostsFile={}", k.display())]);
        }
        Console {
            host: host.to_string(),
            opts,
            cwd: None,
        }
    }

    /// Для запуска без человека у терминала: неизвестный ключ хоста — отказ, а
    /// не вопрос, оборванная связь заметна за минуту. Порт — из окружения,
    /// если не назван.
    pub fn unattended(host: &str, port: Option<u16>) -> Console {
        let mut console = Console::new(host);
        // Из повторов параметра ssh берёт первый.
        let mut opts = Vec::new();
        if let Some(port) = port {
            opts.extend(["-p".to_string(), port.to_string()]);
        }
        for o in ["ServerAliveInterval=15", "ServerAliveCountMax=4"] {
            opts.extend(["-o".into(), o.into()]);
        }
        if env("WSOS_SSH_INSECURE").is_none() {
            opts.extend(["-o".into(), "StrictHostKeyChecking=yes".into()]);
        }
        opts.append(&mut console.opts);
        console.opts = opts;
        console
    }

    /// Та же машина после выпуска, который меняет порт SSH с `old` на `new`.
    /// `None` — порт прежний. Соединение шло не на `old` (проброс, туннель) —
    /// куда проброшен новый, знает только человек: `WSOS_SSH_PORT_NEW`.
    fn after_port_change(&self, old: u16, new: u16) -> Result<Option<Console>, String> {
        if old == new {
            return Ok(None);
        }
        let mut c = Command::new("ssh");
        if let Some(cwd) = &self.cwd {
            c.current_dir(cwd);
        }
        let out = c
            .arg("-G")
            .args(&self.opts)
            .arg("--")
            .arg(&self.host)
            .stdin(Stdio::null())
            .output()
            .map_err(spawn_error)?;
        let target = SshTarget::parse(&String::from_utf8_lossy(&out.stdout))
            .ok_or("ssh -G does not name the port of the host")?;
        let port = match env("WSOS_SSH_PORT_NEW") {
            Some(p) => p.parse().map_err(|_| "WSOS_SSH_PORT_NEW is not a port")?,
            None if target.port == old => new,
            None => {
                return Err(format!(
                    "the release moves SSH from port {old} to {new}, and you connect through port {}: say in WSOS_SSH_PORT_NEW which port leads to {new}",
                    target.port
                ));
            }
        };
        // Из повторов параметра ssh берёт первый.
        let mut opts = vec!["-p".to_string(), port.to_string()];
        // Ключ машины прежний, но known_hosts знает его под старым портом.
        if target.alias.is_none() {
            let name = match target.port {
                22 => target.host,
                p => format!("[{}]:{p}", target.host),
            };
            opts.extend(["-o".into(), format!("HostKeyAlias={name}")]);
        }
        opts.extend(self.opts.iter().cloned());
        Ok(Some(Console {
            host: self.host.clone(),
            opts,
            cwd: self.cwd.clone(),
        }))
    }

    /// Консоль со своими параметрами ssh (`wsos dev`: ключ и `known_hosts`
    /// проекта), без окружения.
    pub fn with_opts(host: &str, opts: Vec<String>, cwd: PathBuf) -> Console {
        Console {
            host: host.to_string(),
            opts,
            cwd: Some(cwd),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_parts(&self) -> (&str, &[String], Option<&Path>) {
        (&self.host, &self.opts, self.cwd.as_deref())
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new("ssh");
        if let Some(cwd) = &self.cwd {
            c.current_dir(cwd);
        }
        // `--`: адрес, начатый с `-` (`-oProxyCommand=...`), — не опция ssh,
        // которая выполнила бы команду на этой машине (аудит 2026-12-16, H15).
        c.args(&self.opts).arg("--").arg(&self.host).args(args);
        c
    }

    /// Команда без ввода; вывод — в терминал. Ошибка — код ssh.
    pub fn run(&self, args: &[&str]) -> Result<(), String> {
        let status = self
            .command(args)
            .stdin(Stdio::null())
            .status()
            .map_err(spawn_error)?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| format!("{}: {status}", args.join(" ")))
    }

    /// Команда, вывод которой читает вызвавший по мере появления. Ввод открыт,
    /// пока жив `Child`: по его концу `watch` на сервере заканчивается, даже
    /// если этот процесс убит.
    pub fn stream(&self, args: &[&str]) -> Result<std::process::Child, String> {
        self.command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_error)
    }

    /// Команда с вводом из терминала (`log -f`: прервать — Ctrl+C).
    pub fn interactive(&self, args: &[&str]) -> Result<(), String> {
        let status = self.command(args).status().map_err(spawn_error)?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| format!("{}: {status}", args.join(" ")))
    }

    /// Вывод команды байт в байт (файл с сервера).
    pub fn bytes(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        let out = self
            .command(args)
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .map_err(spawn_error)?;
        if out.status.success() {
            return Ok(out.stdout);
        }
        let text = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
        Err(if text.is_empty() { format!("{}: {}", args.join(" "), out.status) } else { text })
    }

    /// То же с коротким вводом `input`.
    pub fn bytes_from(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(spawn_error)?;
        // Отказ ядро шлёт, не дочитав ввод: причина — в его ответе, а не здесь.
        let sent = child.stdin.take().expect("stdin piped").write_all(input);
        let out = child.wait_with_output().map_err(|e| format!("ssh: {e}"))?;
        if out.status.success() {
            sent.map_err(|e| format!("upload interrupted: {e}"))?;
            return Ok(out.stdout);
        }
        let text = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
        Err(if text.is_empty() { format!("{}: {}", args.join(" "), out.status) } else { text })
    }

    /// Вывод команды. `Err` — вывод при неуспехе (в нём причина от ядра).
    pub fn output(&self, args: &[&str]) -> Result<String, String> {
        self.feed(args, &mut std::io::empty())
    }

    /// Команда с вводом из `input`; вывод — строкой, как `out=$(… | ssh …)`.
    pub fn feed(&self, args: &[&str], input: &mut dyn Read) -> Result<String, String> {
        self.feed_showing(args, input, |_| false)
    }

    /// [`feed`](Self::feed), а строки `show` — сразу на экран, не в ответ:
    /// миграция при выкатке идёт минуты.
    fn feed_showing(
        &self,
        args: &[&str],
        input: &mut dyn Read,
        show: fn(&str) -> bool,
    ) -> Result<String, String> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(spawn_error)?;
        let mut stdin = child.stdin.take().expect("stdin piped");
        let stdout = child.stdout.take().expect("stdout piped");
        // Вывод читается в своём потоке: ядро может отвечать, не дочитав ввод.
        let reader = std::thread::spawn(move || {
            let mut stdout = std::io::BufReader::new(stdout);
            let (mut out, mut line) = (Vec::new(), Vec::new());
            while stdout.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                let text = String::from_utf8_lossy(&line);
                if show(&text) {
                    println!("{}", text.trim_end());
                } else {
                    out.extend_from_slice(&line);
                }
                line.clear();
            }
            out
        });
        let copied = std::io::copy(input, &mut stdin);
        drop(stdin);
        let out = reader.join().unwrap_or_default();
        let status = child.wait().map_err(|e| format!("ssh: {e}"))?;
        let text = String::from_utf8_lossy(&out).trim_end().to_string();
        if !status.success() {
            return Err(if text.is_empty() {
                format!("{}: {status}", args.join(" "))
            } else {
                text
            });
        }
        // Ввод оборвался, а консоль ответила успехом — так не бывает, но
        // молча принимать неполную заливку нельзя.
        copied.map_err(|e| format!("upload interrupted: {e}"))?;
        Ok(text)
    }

    /// Ответ команды в JSON (`--json` добавляется).
    pub fn ask(&self, args: &[&str]) -> Result<Value, Refusal> {
        self.ask_with(args, &mut std::io::empty())
    }

    /// [`ask`](Self::ask) с вводом из `input`. Отказ ядра — с его кодом; ssh
    /// не соединился или ядро ответило не JSON — без кода.
    pub fn ask_with(&self, args: &[&str], input: &mut dyn Read) -> Result<Value, Refusal> {
        let args = [args, &["--json"]].concat();
        match self.feed(&args, input) {
            Ok(text) => Value::parse(&text).map_err(Refusal::from),
            Err(text) => Err(match Value::parse(&text) {
                Ok(v) => Refusal::answer(&v, &text),
                Err(_) => Refusal::from(text),
            }),
        }
    }

    /// Вывод команды в файл (`volume export`). `Ok(false)` — ssh неуспешен.
    fn to_file(&self, args: &[&str], file: fs::File) -> Result<bool, String> {
        let status = self
            .command(args)
            .stdin(Stdio::null())
            .stdout(file)
            .status()
            .map_err(spawn_error)?;
        Ok(status.success())
    }

    /// Консоль отвечает (`uptime` успешен); ошибки ssh не показываются —
    /// для ожидания загрузки.
    pub fn probe(&self) -> Result<(), String> {
        let probe = self
            .command(&["uptime"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .output()
            .map_err(spawn_error)?;
        if probe.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&probe.stderr);
        if err.trim().is_empty() {
            Err(format!("ssh: {}", probe.status))
        } else {
            Err(err.trim().into())
        }
    }

    /// Ждать консоль после перезагрузки и показать, что загрузилось.
    pub fn wait_up(&self) -> Result<(), String> {
        self.wait_up_or(None, None).map(|_| ())
    }

    /// То же, а отвечать машина может и как `other`: порт SSH у прежнего и
    /// нового выпуска разный. Возвращает ответившую.
    /// `before` — загрузка, которая должна кончиться: пока программы
    /// останавливаются, отвечает ещё она.
    fn wait_up_or<'a>(&'a self, other: Option<&'a Console>, before: Option<&str>) -> Result<&'a Console, String> {
        let limit = env("WSOS_BOOT_TIMEOUT")
            .and_then(|v| v.parse().ok())
            .unwrap_or(300u64);
        let deadline = Instant::now() + Duration::from_secs(limit);
        std::thread::sleep(Duration::from_secs(5));
        let up = loop {
            let mut all = [Some(self), other].into_iter().flatten();
            if let Some(c) = all.find(|c| c.probe().is_ok() && c.rebooted(before)) {
                break c;
            }
            if Instant::now() >= deadline {
                if before.is_some() && self.probe().is_ok() {
                    return Err(format!("the server did not reboot within {limit} s"));
                }
                return Err(format!(
                    "the console did not answer within {limit} s (does this release have another ssh_port? then set WSOS_SSH_PORT)"
                ));
            }
            std::thread::sleep(Duration::from_secs(3));
        };
        // Ядро без `--json` (до 19 декабря 2026) просто промолчит.
        if let Ok(v) = up.ask(&["release"]) {
            note!("running: {}", running(&v));
        }
        Ok(up)
    }

    /// Номер нынешней загрузки; `None` — его не говорят (ключ без права на
    /// `status`, старое ядро).
    fn boot_id(&self) -> Result<Option<String>, Refusal> {
        Ok(self.ask(&["status"])?.get("boot_id").str().map(String::from))
    }

    /// Отвечает уже не загрузка `before`.
    fn rebooted(&self, before: Option<&str>) -> bool {
        match before {
            None => true,
            Some(old) => self.boot_id().is_ok_and(|now| now.as_deref() != Some(old)),
        }
    }

    fn reboot_into_or<'a>(&'a self, other: Option<&'a Console>) -> Result<&'a Console, String> {
        let before = self.boot_id().unwrap_or_default();
        self.output(&["reboot"])
            .map_err(|e| format!("reboot failed: {e}"))?;
        note!("rebooting...");
        self.wait_up_or(other, before.as_deref())
    }

    /// Перезагрузка в прежний выпуск после отмены пробы — если он ещё не
    /// работает: подменённый на ходу ядро возвращает само.
    fn reboot_into_previous(&self, other: Option<&Console>) -> Result<(), String> {
        // Не ответило или ядро без `--json` — перезагрузка, как раньше.
        let v = self.ask(&["release"]).unwrap_or(Value::Null);
        if next_boot_runs(&v) {
            note!("running: {}", running(&v));
            return Ok(());
        }
        self.reboot_into_or(other).map(|_| ())
    }
}

/// Отказ команды с `--json`.
#[derive(Debug)]
pub struct Refusal {
    /// Код причины (docs/technical/CONSOLE.md).
    pub code: Option<String>,
    pub text: String,
}

impl Refusal {
    pub fn is(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }

    /// Отказ из ответа `v`; `text` — ответ целиком, если слов в нём нет.
    pub fn answer(v: &Value, text: &str) -> Refusal {
        let error = v.get("error");
        Refusal {
            code: error.get("code").str().map(String::from),
            text: error.get("text").str().unwrap_or(text).into(),
        }
    }
}

impl From<String> for Refusal {
    fn from(text: String) -> Refusal {
        Refusal { code: None, text }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// По ответу `release --json`: следующая загрузка дала бы то, что уже работает.
fn next_boot_runs(v: &Value) -> bool {
    v.get("enabled").is_true() && v.get("running") == v.get("next_boot")
}

/// Что работает, по ответу `release --json`.
fn running(v: &Value) -> String {
    let Some(slot) = v.get("running").str() else {
        return "image bundle".into();
    };
    let trial = if v.get("trial").is_true() {
        " (trial: wsos confirm or wsos rollback)"
    } else {
        ""
    };
    format!("slot {slot}{trial}")
}

fn spawn_error(e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "no ssh command (the OpenSSH client is required)".into()
    } else {
        format!("ssh: {e}")
    }
}

/// Ключ подписи выкатки: `--key`, иначе WSOS_RELEASE_KEY, иначе
/// `~/.config/wsos/release/ed25519`. Ключ разработки `.wsos/keys` сюда не
/// подставляется: выкатка идёт на сервер, и чужой ключ дал бы лишь отказ.
pub fn deploy_key(flag: Option<&str>) -> Result<PathBuf, String> {
    let key = flag
        .map(PathBuf::from)
        .or_else(|| env("WSOS_RELEASE_KEY").map(PathBuf::from))
        .or_else(|| config_file("wsos/release/ed25519"))
        .ok_or("no signing key: pass --key or set WSOS_RELEASE_KEY")?;
    if !key.is_file() {
        return Err(format!(
            "no signing key {} (--key, WSOS_RELEASE_KEY)",
            key.display()
        ));
    }
    Ok(key)
}

/// Путь, который программа не примет за опцию: `-x` — `./-x` (аудит
/// 2026-12-16, H15).
fn not_an_option(p: &Path) -> std::path::PathBuf {
    if p.as_os_str().to_string_lossy().starts_with('-') {
        Path::new(".").join(p)
    } else {
        p.to_path_buf()
    }
}

/// Слово команды консоли от пользователя: без пробелов и управляющих
/// символов — ssh склеивает слова в одну строку, и `daily --system` стало
/// бы двумя (аудит 2026-12-16, H15).
pub fn console_word<'a>(what: &str, w: &'a str) -> Result<&'a str, String> {
    if w.is_empty() || w.len() > 128 || w.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{what}: one word without spaces: {w:?}"));
    }
    Ok(w)
}

/// Подписать может только `ssh-keygen`: ключ с парольной фразой (спросит её),
/// в устройстве FIDO2 (попросит коснуться) или открытая часть ключа, который
/// держит агент.
pub fn needs_ssh_keygen(key_path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(key_path) else {
        return false;
    };
    openssh::parse_public(&text).is_ok()
        || openssh::PrivateKey::from_openssh(&text)
            .is_err_and(|e| e.contains("passphrase") || e.contains("hardware"))
}

/// `ssh-keygen -Y sign`: подпись в `file.sig`.
pub fn ssh_keygen_sign(key_path: &Path, namespace: &str, file: &Path) -> Result<(), String> {
    let _ = fs::remove_file(bundle::suffixed(file, ".sig"));
    let status = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
        .arg(not_an_option(key_path))
        .arg(not_an_option(file))
        .status()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| "signing failed".to_string())
}

/// Подпись `file` в `file.sig`.
pub fn sign_file(key_path: &Path, file: &Path) -> Result<(), String> {
    if needs_ssh_keygen(key_path) {
        return ssh_keygen_sign(key_path, wsos_manifest::release::NAMESPACE, file);
    }
    let text = fs::read_to_string(key_path).map_err(|e| format!("{}: {e}", key_path.display()))?;
    let sig_path = bundle::suffixed(file, ".sig");
    match openssh::PrivateKey::from_openssh(&text) {
        Ok(key) => {
            let data = fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let sig = key.sign(wsos_manifest::release::NAMESPACE, data)?;
            crate::safefs::place(&sig_path, &[sig.as_bytes()], false)
                .map_err(|e| format!("{}: {e}", sig_path.display()))
        }
        Err(e) => Err(format!("{}: {e}", key_path.display())),
    }
}

pub struct Deploy<'a> {
    pub manifest: &'a Path,
    /// Каталог приложения: в выпуске — `/app`.
    pub app: &'a Path,
    pub base: &'a Path,
    pub site: Option<&'a Path>,
    /// Ядро выпуска (`--kernel`) или возврат к ядру образа.
    pub kernel: Option<&'a Path>,
    pub image_kernel: bool,
    pub check: Option<&'a str>,
    pub key: PathBuf,
    pub reboot: bool,
    pub live: bool,
    /// С `live`: монопольная миграция (`release set --live --exclusive`).
    pub exclusive: bool,
    /// Падения и ошибки программ пробу не отменяют (`release set --hold`).
    pub hold: bool,
    /// Правленный с консоли конфиг разошёлся с выпуском: `release` или `keep`.
    pub config: Option<&'a str>,
    /// Отказаться, если выпуск меняет права программ (`--same-rights`).
    pub same_rights: bool,
    /// Согласие потерять настройки машины, которых в новом манифесте нет.
    pub drop_settings: bool,
    /// Каталог сеансов `wsos dev`, которые должны были проверить этот код
    /// (`tested`); `None` — `--untested`.
    pub tested: Option<PathBuf>,
    /// Куда класть выпуск (по умолчанию `.wsos/deploy`).
    pub work: PathBuf,
}

fn kib(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len() / 1024).unwrap_or(0)
}

/// Работающий на сервере манифест; `None` — сервер его не показал.
pub fn running_manifest(console: &Console) -> Option<wsos_manifest::Manifest> {
    wsos_manifest::Manifest::parse(&running_text(console)?).ok()
}

/// Текст работающего манифеста: в нём бывают ключи, которых этот `wsos` не знает.
fn running_text(console: &Console) -> Option<String> {
    console.output(&["release", "manifest"]).ok()
}

/// Отказ, если новый манифест молча теряет настройки машины `host`.
fn keep_settings(host: &str, d: &Deploy, running: Option<&str>, new: &str) -> Result<(), String> {
    if d.drop_settings {
        return Ok(());
    }
    let Some(lost) = running.and_then(|r| wsos_manifest::rights::lost_settings(r, new)) else {
        note!(
            "{host} does not show its manifest: not checked whether {} loses settings of the machine (ssh_allow, ssh_port, the network)",
            d.manifest.display()
        );
        return Ok(());
    };
    if lost.is_empty() {
        return Ok(());
    }
    // Управляющие знаки чужого файла терминалу не показываются.
    let plain = |l: &String| l.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>();
    let lines: Vec<String> = lost.iter().map(plain).collect();
    Err(format!(
        "{} does not have settings that {host} runs with, and a release replaces them all:\n\n{}\n\n\
         not signed: copy the lines (keys go above the first section, keys of a network under its [network.NAME]), \
         or lose them with --drop-settings",
        d.manifest.display(),
        lines.join("\n")
    ))
}

/// Что манифест `new` меняет в правах против работающего на сервере; `None`
/// — сервер своего манифеста не показал.
pub fn rights(console: &Console, new: &wsos_manifest::Manifest) -> Option<Vec<String>> {
    Some(running_manifest(console)?.rights_diff(new))
}

/// Наибольшая таблица сравнения правил ([`wsos_manifest::configs::diff`]).
const DIFF_CELLS: usize = 4 << 20;

/// Что выпуск меняет в файлах программ WS-OS против работающего на сервере:
/// строки в духе [`rights`], у правил — с самой разницей. `read` — файл шлюза
/// на сервере. Смена самой программы — не права: только в `notes`.
fn gateway_changes(
    m: &wsos_manifest::Manifest,
    old: &[(String, [u8; 32])],
    new: &[(String, Option<&[u8]>)],
    read: impl Fn(&str) -> Option<String>,
) -> (Vec<String>, Vec<String>) {
    use wsos_manifest::{configs, gateway};
    let sums = bundle::gateway_sums(new);
    let rules = gateway::rules(m);
    let (mut lines, mut notes) = (Vec::new(), Vec::new());
    for path in gateway::changed(old, &sums) {
        let now = new.iter().find(|(p, _)| p == path).and_then(|(_, d)| *d);
        // Прежнее ядро называет только файлы `wsos-out`.
        if gateway::is_program(path) && !old.iter().any(|(p, _)| p == path) {
            continue;
        }
        if !rules.contains(&path) {
            let line = format!("~ {path}: a file of the WS-OS programs changes");
            if gateway::is_program(path) { notes.push(line) } else { lines.push(line) }
            continue;
        }
        let mut line = format!("~ {path}: the rules of {} change", gateway::BINARY);
        let was = old.iter().any(|(p, s)| p == path && *s != configs::GONE).then(|| read(path));
        match (was, now.map(String::from_utf8_lossy)) {
            (None, _) => line.push_str(" (new)"),
            (_, None) => line.push_str(" (removed)"),
            (Some(None), _) => line.push_str(" (the server does not show the old ones)"),
            (Some(Some(was)), Some(now)) => {
                for l in configs::diff(&was, &now, DIFF_CELLS).lines() {
                    line.push_str("\n      ");
                    // Управляющие знаки файла терминалу не показываются.
                    line.extend(l.chars().map(|c| if c.is_control() && c != '\t' { '?' } else { c }));
                }
            }
        }
        lines.push(line);
    }
    (lines, notes)
}

/// [`gateway_changes`] против сервера. Пусто и без слов, если шлюза в выпуске
/// нет; сервер с прежним ядром правил не показывает — об этом строка.
/// `whole` — слои выпуска все; иначе сверяются только найденные в них файлы.
pub fn gateway_diff(
    console: &Console,
    m: &wsos_manifest::Manifest,
    layers: &[&[u8]],
    whole: bool,
) -> Vec<String> {
    let mut files = bundle::gateway_files(m, layers);
    files.retain(|(_, d)| whole || d.is_some());
    if files.is_empty() {
        return Vec::new();
    }
    let old = console.output(&["release", "gateway"]).ok();
    let Some(mut old) = old.and_then(|t| wsos_manifest::configs::parse_section(t.as_bytes())) else {
        note!("the server does not show the files of its WS-OS programs (an older kernel or no answer): not compared");
        return Vec::new();
    };
    old.retain(|(p, _)| whole || files.iter().any(|(f, _)| f == p));
    let read = |path: &str| console.output(&["release", "gateway", path]).ok();
    let (lines, notes) = gateway_changes(m, &old, &files, read);
    for n in notes {
        note!("{n}");
    }
    lines
}

/// Куда ssh пойдёт с этими параметрами (`ssh -G`).
#[derive(Debug, PartialEq)]
struct SshTarget {
    host: String,
    port: u16,
    alias: Option<String>,
}

impl SshTarget {
    fn parse(text: &str) -> Option<SshTarget> {
        let value = |key: &str| {
            text.lines()
                .filter_map(|l| l.trim_end().split_once(' '))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        };
        Some(SshTarget {
            host: value("hostname")?,
            port: value("port")?.parse().ok()?,
            alias: value("hostkeyalias").filter(|a| a != "none"),
        })
    }
}

/// Показывает разницу прав до подписи. Расширение в терминале — с вопросом:
/// подпись и есть согласие с ней.
fn show_rights(host: &str, d: &Deploy, diff: Option<&[String]>) -> Result<(), String> {
    use std::io::{BufRead, IsTerminal};
    let Some(diff) = diff else {
        if d.same_rights {
            return Err(format!(
                "--same-rights: {host} does not show its manifest (an older kernel or no answer)"
            ));
        }
        note!("{host} does not show its manifest: rights are compared when it stores the release");
        return Ok(());
    };
    if diff.is_empty() {
        note!("rights: the same as in the running release");
        return Ok(());
    }
    note!("rights change against the running release (+ wider, - narrower, ~ other):");
    for line in diff {
        eprintln!("  {line}");
    }
    if d.same_rights {
        return Err("--same-rights: not signed: show these changes to a person".into());
    }
    let wider = diff.iter().any(|l| !l.starts_with('-'));
    if wider && std::io::stdin().is_terminal() {
        eprint!("sign and deploy it? [y/N] ");
        let mut answer = String::new();
        let _ = std::io::stdin().lock().read_line(&mut answer);
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err("not signed".into());
        }
    }
    Ok(())
}

/// Собрать выпуск, подписать, залить в недействующий слот и перезагрузить в
/// него; с `check` — дождаться 2xx и подтвердить, иначе отменить пробу.
pub fn deploy(host: &str, d: &Deploy) -> Result<(), String> {
    let text =
        fs::read_to_string(d.manifest).map_err(|e| format!("{}: {e}", d.manifest.display()))?;
    let new = wsos_manifest::Manifest::parse(&text).map_err(|e| {
        format!(
            "manifest {} has an error: line {}: {}",
            d.manifest.display(),
            e.line,
            e.msg
        )
    })?;
    if !d.base.exists() {
        return Err(format!("--base: no directory or archive {}", d.base.display()));
    }
    if let Some(url) = d.check {
        can_check(url)?;
    }
    let layer = bundle::app_layer(d.app, &new)?;
    let components = crate::components::app(&layer)?;
    if let Some(dir) = &d.tested {
        let app = crate::tested::app_hash(&layer);
        crate::tested::check(&crate::tested::sessions(dir), &app, &new).map_err(|e| {
            format!(
                "{e}\nrun wsos dev test --manifest {} (or wsos dev and the tests of the app), or deploy as is with --untested",
                d.manifest.display()
            )
        })?;
    }
    let console = Console::new(host);
    let running = running_text(&console);
    keep_settings(host, d, running.as_deref(), &text)?;
    let old = running.and_then(|r| wsos_manifest::Manifest::parse(&r).ok());
    // До подписи и заливки: после них о порте было бы поздно спрашивать.
    let moved = match &old {
        Some(old) => console.after_port_change(old.ssh_port, new.ssh_port)?,
        None => None,
    };
    // Другое ядро на ходу не сменить: отказ до подписи и заливки.
    if let (true, Some(kernel)) = (d.live, d.kernel) {
        let ours = bundle::kernel_short(kernel)?;
        let state = console.ask(&["release"]).unwrap_or(Value::Null);
        if let Some(running) = state.get("kernel").str()
            && running != ours
        {
            return Err(format!(
                "--live: {} is {ours}, {host} runs the kernel {running}: deploy it without --live (needs a reboot)",
                kernel.display()
            ));
        }
    }
    let base = bundle::base_archive(d.base)?;
    let mut diff = old.map(|old| old.rights_diff(&new));
    if let Some(diff) = &mut diff {
        diff.extend(gateway_diff(&console, &new, &[&base.archive, &layer], true));
    }
    show_rights(host, d, diff.as_deref())?;
    fs::create_dir_all(&d.work).map_err(|e| format!("{}: {e}", d.work.display()))?;
    let img = d.work.join("release.img");
    for p in [
        &img,
        &bundle::suffixed(&img, ".sig"),
        &bundle::suffixed(&img, ".base"),
    ] {
        let _ = fs::remove_file(p);
    }
    let mut spec = bundle::Spec::default();
    if let Some(site) = d.site {
        spec.add(
            "site",
            fs::read(site).map_err(|e| format!("{}: {e}", site.display()))?,
        );
    }
    spec.add("rootfs", layer);
    if let Some(kernel) = d.kernel {
        spec.set_kernel(kernel)?;
    }
    spec.add("manifest", text.clone().into_bytes());
    spec.set_base(base);
    spec.add_components(&components);
    spec.add_needs(&text)?;
    let w = bundle::write(&img, spec)?;
    eprintln!("{}", w.summary);
    sign_file(&d.key, &img)?;
    let ours = w.base_short.expect("base is set");
    let base_path = w.base_path.expect("base is in its own file");

    console
        .output(&["uptime"])
        .map_err(|e| format!("console {host} does not answer: {e}"))?;
    // Базу в памяти сервера не узнать — она заливается.
    let state = console.ask(&["release"]).unwrap_or(Value::Null);
    // Базу на ходу не сменить: отказ до заливки. Иначе выпуск остался бы в
    // слоте и сам попробовался при следующей загрузке.
    if let (true, Some(base)) = (d.live, state.get("base").str())
        && base != ours
    {
        return Err(format!(
            "--live: the base is {ours}, {host} runs the base {base}: deploy it without --live (needs a reboot)"
        ));
    }
    let mut files = vec![bundle::suffixed(&img, ".sig"), img.clone()];
    if state.get("base").str() == Some(&ours) {
        note!(
            "base {ours} is already on the server: uploading {} KiB",
            kib(&img)
        );
    } else {
        note!(
            "base {ours} is new: uploading {} KiB",
            kib(&img) + kib(&base_path)
        );
        files.push(base_path);
    }
    let start = Instant::now();
    let mut input = Chain::open(&files)?;
    let mut args = vec!["release", "set"];
    for (on, flag) in [
        (d.live, "--live"),
        (d.live && d.exclusive, "--exclusive"),
        (d.hold, "--hold"),
        (d.image_kernel, "--image-kernel"),
    ] {
        if on {
            args.push(flag);
        }
    }
    if let Some(choice) = d.config {
        args.extend(["--config", choice]);
    }
    let out = console.feed_showing(&args, &mut input, |l| l.starts_with("job "))?;
    println!("{out}");
    note!("uploaded in {} s", start.elapsed().as_secs());
    if !d.live {
        if !d.reboot {
            note!("no reboot: the release is tried on the next one (wsos rollback {host} cancels)");
            if moved.is_some() {
                note!(
                    "SSH moves to port {} then: log in there within 5 minutes, or the release is cancelled",
                    new.ssh_port
                );
            }
            return Ok(());
        }
        console.reboot_into_or(moved.as_ref())?;
    }
    // Новый порт отвечает — дальше через него.
    let back = Some(&console);
    let console = match &moved {
        Some(c) => {
            c.output(&["uptime"]).map_err(|e| {
                format!(
                    "SSH does not answer on the new port {} ({e}): open it in the firewall of the provider; without a login there the release is cancelled in 5 minutes",
                    new.ssh_port
                )
            })?;
            note!(
                "SSH is on port {} now: set Port in ~/.ssh/config or WSOS_SSH_PORT",
                new.ssh_port
            );
            c
        }
        None => &console,
    };
    let Some(url) = d.check else {
        if d.hold {
            note!("the trial is held: with errors of the programs it waits for you, without them it confirms itself after 5 minutes; now: wsos confirm {host}, cancel: wsos rollback {host}");
            return Ok(());
        }
        note!(
            "the release confirms itself 5 minutes after its before jobs if programs listen on their ports and do not crash (otherwise it rolls back); now: wsos confirm {host}, cancel: wsos rollback {host}"
        );
        return Ok(());
    };
    // Пока идёт миграция, приложение и не должно отвечать: срок проверки — с
    // её конца. Дольше суммы `timeout_s` сервер заданиям не даёт и сам.
    let jobs = new.jobs.iter().filter(|j| matches!(j.when, When::Before(_)));
    let jobs_most = Duration::from_secs(jobs.map(|j| u64::from(j.timeout_s)).sum());
    let mut deadline = Instant::now() + CHECK_WAIT;
    let last = deadline + jobs_most;
    let mut asked = Instant::now();
    while !http_ok(url)? {
        if !jobs_most.is_zero() && asked.elapsed() >= CHECK_JOBS_EVERY {
            asked = Instant::now();
            let state = console.ask(&["release"]).unwrap_or(Value::Null);
            if !state.get("before_jobs").items().is_empty() {
                deadline = last.min(Instant::now() + CHECK_WAIT);
            }
        }
        if Instant::now() >= deadline {
            // Не ждать подтверждения по здоровью ядра: проверка приложения не
            // прошла — прежний выпуск сейчас же (FAILURES О2).
            note!(
                "{url} gave no 2xx within {} s: cancelling the trial, back to the previous release",
                CHECK_WAIT.as_secs()
            );
            let out = console.output(&["release", "cancel"]).map_err(|e| {
                format!("release cancel failed: {e}; roll back with wsos rollback {host}")
            })?;
            println!("{out}");
            console.reboot_into_previous(back)?;
            return Err(format!(
                "the release failed the {url} check: the previous one is running"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    console.run(&["release", "confirm"])
}

/// Сколько `--check` ждёт 2xx после заданий `before`.
const CHECK_WAIT: Duration = Duration::from_secs(120);
/// Как часто узнавать, идут ли они ещё.
const CHECK_JOBS_EVERY: Duration = Duration::from_secs(10);

/// 2xx по `url` за 5 секунд, следуя перенаправлениям: сам ответ 3xx даёт и
/// выпуск, у которого не работает ничего, кроме входной точки.
fn http_ok(url: &str) -> Result<bool, String> {
    let status = Command::new("curl")
        .args(["-sfL", "--max-redirs", "5", "--max-time", "5", "-o", NULL_FILE, "--", url])
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("curl for --check: {e}"))?;
    Ok(status.success())
}

/// Можно ли вообще спросить `url` отсюда. Узнавать это после выкатки поздно:
/// опечатка в адресе отменила бы исправный выпуск, а без `curl` проба
/// подтвердила бы себя сама, без проверки.
fn can_check(url: &str) -> Result<(), String> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(format!("--check: {url:?} is not an http:// or https:// address"));
    }
    let asked = Command::new("curl")
        .args(["-s", "--max-time", "5", "-o", NULL_FILE, "--", url])
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("curl for --check: {e}"))?;
    match asked.code() {
        Some(3) => Err(format!("--check: {url:?} is not an address")),
        Some(6) => Err(format!("--check: the name in {url} does not resolve on this computer")),
        // Прежний выпуск может и не отвечать.
        _ => Ok(()),
    }
}

/// Файлы подряд одним потоком: `cat SIG IMG [BASE] | ssh … release set`.
pub struct Chain {
    files: std::vec::IntoIter<fs::File>,
    current: Option<fs::File>,
}

impl Chain {
    pub fn open(paths: &[PathBuf]) -> Result<Chain, String> {
        let files = paths
            .iter()
            .map(|p| fs::File::open(p).map_err(|e| format!("{}: {e}", p.display())))
            .collect::<Result<Vec<_>, _>>()?;
        let mut files = files.into_iter();
        let current = files.next();
        Ok(Chain { files, current })
    }
}

impl Read for Chain {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while let Some(f) = &mut self.current {
            let n = f.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.current = self.files.next();
        }
        Ok(0)
    }
}

pub fn status(host: &str, json: bool) -> Result<(), String> {
    let c = Console::new(host);
    if json {
        return c.run(&["status", "--json"]);
    }
    c.run(&["release"])?;
    c.run(&["ps"])
}

/// Отбор строк лога.
#[derive(Default)]
pub struct Pick<'a> {
    pub program: Option<&'a str>,
    pub since: Option<&'a str>,
    pub grep: Option<&'a str>,
    pub json: bool,
    /// Журнал запросов вместо лога.
    pub requests: bool,
}

/// Команда консоли для `wsos logs`: `words` — число строк и `-f`. Сервер
/// ответил бы на ошибку общей подсказкой, поэтому слова проверяются здесь.
pub fn log_command(words: &[&str], pick: &Pick) -> Result<String, String> {
    let (mut count, mut follow) = (None, false);
    for w in words {
        match *w {
            "-f" if !follow => follow = true,
            n if count.is_none() && n.parse::<u32>().is_ok_and(|n| n > 0) => count = Some(n),
            _ => return Err(format!("logs HOST [N] [-f]: {w:?} is neither a number of lines nor -f")),
        }
    }
    let mut line = String::from(if pick.requests { "log requests" } else { "log" });
    if follow || count.is_none() && pick.since.is_none() {
        line.push_str(" -f");
    }
    if let Some(n) = count {
        line.push_str(&format!(" {n}"));
    }
    if let Some(program) = pick.program {
        line.push_str(&format!(" --program {}", console_word("--program", program)?));
    }
    if let Some(since) = pick.since {
        if wsos_manifest::keys::duration_s(since).is_none_or(|s| s == 0) {
            return Err("--since: expected a time such as 30m, 6h or 2d".into());
        }
        line.push_str(&format!(" --since {since}"));
    }
    if pick.json {
        line.push_str(" --json");
    }
    // Последним: до конца строки, с пробелами.
    if let Some(text) = pick.grep {
        let text = text.trim();
        if text.is_empty() || text.len() > 256 || text.chars().any(char::is_control) {
            return Err("--grep: 1 to 256 bytes of text in one line".into());
        }
        line.push_str(&format!(" --grep {text}"));
    }
    Ok(line)
}

pub fn logs(host: &str, line: &str) -> Result<(), String> {
    Console::new(host).interactive(&[line])
}

pub fn rollback(host: &str, reboot: bool) -> Result<(), String> {
    let c = Console::new(host);
    let out = c.output(&["release", "rollback"])?;
    println!("{out}");
    if reboot {
        c.reboot_into_previous(None)?;
    }
    Ok(())
}

pub fn confirm(host: &str) -> Result<(), String> {
    Console::new(host).run(&["release", "confirm"])
}

/// Число имён в архиве tar тем же разбором, что у ядра при `volume import`
/// (крейт `wsos-tar`). Ошибка — архив не читается или оборван.
pub fn tar_names(path: &Path) -> Result<u64, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut reader = wsos_tar::Reader::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut names = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 && reader.finished() {
            return Ok(names);
        }
        if n == 0 {
            return Err(format!("{}: tar archive is truncated", path.display()));
        }
        let mut input = &buf[..n];
        loop {
            match reader.next(&mut input) {
                Ok(wsos_tar::Event::Entry(_)) => names += 1,
                Ok(wsos_tar::Event::Data(_)) => {}
                Ok(wsos_tar::Event::More | wsos_tar::Event::End) => break,
                Err(e) => return Err(format!("{} is not a tar archive: {}", path.display(), e.0)),
            }
        }
    }
}

/// Чем кончилась неудачная выгрузка, по её началу: отказ консоль пишет словами
/// вместо архива. `None` — это начало архива.
pub fn refusal(head: &[u8]) -> Option<String> {
    // Имя в заголовке tar дополнено нулями, в словах их нет.
    (!head.contains(&0)).then(|| String::from_utf8_lossy(head).trim().to_string())
}

/// Выгрузка тома в `file`: с файлами ядра (`--system`), если не `data_only`.
pub fn backup(
    host: &str,
    file: &Path,
    data_only: bool,
    snapshot: Option<&str>,
) -> Result<(), String> {
    let mut args = vec!["volume", "export"];
    if let Some(name) = snapshot {
        // Имя снимка — одно слово, не опция: иначе `--data-only` обходился
        // бы именем вида `daily --system`.
        if name.starts_with('-') {
            return Err(format!("snapshot: not a name: {name:?}"));
        }
        args.push(console_word("snapshot", name)?);
    }
    if !data_only {
        args.push("--system");
    }
    let part = crate::safefs::beside(file, "part");
    // В архиве секреты: читать может только владелец.
    let out = crate::safefs::fresh(&part, true).map_err(|e| format!("{}: {e}", part.display()))?;
    let written = out.try_clone().map_err(|e| format!("{}: {e}", part.display()))?;
    let drop_part = |e: String| {
        let _ = fs::remove_file(&part);
        e
    };
    if !Console::new(host).to_file(&args, out).map_err(drop_part)? {
        // Отказ до начала выдачи — текстом; оборванный архив — причина в логе.
        let mut head = Vec::new();
        if let Ok(f) = fs::File::open(&part) {
            let _ = f.take(300).read_to_end(&mut head);
        }
        let _ = fs::remove_file(&part);
        let why = refusal(&head).unwrap_or_else(|| "the archive is not whole".into());
        let why: String = why.chars().filter(|c| !c.is_control()).collect();
        let why = if why.is_empty() { "connection dropped".to_string() } else { why };
        return Err(format!("export failed: {why} (wsos logs {host} 20)"));
    }
    let names = tar_names(&part).map_err(drop_part)?;
    // Прежняя копия заменяется, только когда новая на диске: об ошибке записи
    // система может сказать лишь при сбросе.
    written.sync_all().map_err(|e| drop_part(format!("{}: {e}", file.display())))?;
    drop(written);
    fs::rename(&part, file).map_err(|e| format!("{}: {e}", file.display()))?;
    #[cfg(unix)]
    {
        let dir = file.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let synced = fs::File::open(dir).and_then(|d| d.sync_all());
        synced.map_err(|e| format!("{}: the copy is written, but its name may not survive a crash: {e}", file.display()))?;
    }
    note!("{}: {names} names, {} KiB", file.display(), kib(file));
    Ok(())
}

/// Том из выгрузки и перезагрузка (`volume import [--replace] [--system [--keys]]`).
pub fn restore(host: &str, file: &Path, flags: &[&str]) -> Result<(), String> {
    tar_names(file)?;
    let c = Console::new(host);
    let mut args = vec!["volume", "import"];
    args.extend_from_slice(flags);
    let mut f = fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let out = c.feed(&args, &mut f)?;
    println!("{out}");
    std::io::stdout().flush().ok();
    c.wait_up()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Имён столько же, сколько показывает `tar -tf` (длинные имена GNU и pax
    /// — одно имя); оборванный архив — ошибка, как у `tar`.
    #[test]
    fn changes_of_the_gateway_rules_are_shown() {
        let m = wsos_manifest::Manifest::parse(
            "[program.out]\ncommand = [\"/bin/wsos-out\", \"/app/out.toml\"]\nprofile = \"wsos\"\nlisten = [\"7001\"]\nenv = [\"OUT_CA_FILE=/app/ca.pem\"]\n",
        )
        .unwrap();
        let files = |elf: &'static str, rules: Option<&'static str>, ca: &'static str| {
            vec![
                ("/bin/wsos-out".to_string(), Some(elf.as_bytes())),
                ("/app/out.toml".to_string(), rules.map(str::as_bytes)),
                ("/app/ca.pem".to_string(), Some(ca.as_bytes())),
            ]
        };
        let old = bundle::gateway_sums(&files("elf", Some("a = 1\nb = 2\n"), "ca"));
        let was = |_: &str| Some("a = 1\nb = 2\n".to_string());
        let of = |new: &[(String, Option<&[u8]>)]| gateway_changes(&m, &old, new, was);
        assert_eq!(of(&files("elf", Some("a = 1\nb = 2\n"), "ca")), (vec![], vec![]));
        let (lines, notes) = of(&files("elf", Some("a = 1\nb = 3\x1b[2J\n"), "ca"));
        assert!(notes.is_empty() && lines.len() == 1, "{lines:?}");
        assert!(lines[0].starts_with("~ /app/out.toml: the rules of wsos-out change\n"), "{lines:?}");
        assert!(lines[0].contains("-b = 2") && lines[0].contains("+b = 3?[2J"), "{lines:?}");
        assert!(of(&files("elf", None, "ca")).0[0].ends_with("(removed)"));
        // Корни доверия — тоже права, новая сборка шлюза — нет.
        assert_eq!(of(&files("elf", Some("a = 1\nb = 2\n"), "x")).0, ["~ /app/ca.pem: a file of the WS-OS programs changes"]);
        let (lines, notes) = of(&files("new", Some("a = 1\nb = 2\n"), "ca"));
        assert!(lines.is_empty() && notes.len() == 1);
    }

    #[test]
    fn tar_names_like_tar_tf() {
        let d = std::env::temp_dir().join(format!("wsos-cli-tar-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let long = "n".repeat(150);
        fs::create_dir_all(d.join("src/sub")).unwrap();
        fs::write(d.join("src/a"), "1").unwrap();
        fs::write(d.join("src/sub").join(&long), vec![7u8; 3000]).unwrap();
        let tar = d.join("x.tar");
        for format in ["gnu", "pax"] {
            let ok = Command::new("tar")
                .arg(format!("--format={format}"))
                .arg("-cf")
                .arg(&tar)
                .arg("-C")
                .arg(d.join("src"))
                .arg(".")
                .status();
            let Ok(ok) = ok else { return };
            assert!(ok.success());
            let listed = Command::new("tar").arg("-tf").arg(&tar).output().unwrap();
            let want = String::from_utf8_lossy(&listed.stdout).lines().count() as u64;
            assert_eq!(tar_names(&tar).unwrap(), want, "{format}");
        }
        let whole = fs::read(&tar).unwrap();
        fs::write(&tar, &whole[..1024]).unwrap();
        assert!(tar_names(&tar).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn the_target_of_ssh_is_read_from_its_own_settings() {
        let parse = |t: &str| super::SshTarget::parse(t);
        let t = parse("user wsos\r\nhostname 192.0.2.1\r\nport 2222\r\nhostkeyalias shop\r\n");
        let t = t.unwrap();
        assert_eq!((t.host.as_str(), t.port), ("192.0.2.1", 2222));
        assert_eq!(t.alias.as_deref(), Some("shop"));
        let t = parse("hostname h\nport 22\n").unwrap();
        assert_eq!((t.port, t.alias), (22, None));
        assert_eq!(parse("hostname h\n"), None);
    }

    #[test]
    fn reboots_only_into_another_release() {
        let runs = |s: &str| next_boot_runs(&Value::parse(s).unwrap());
        // Возврат на ходу: прежний слот уже в работе.
        assert!(runs(r#"{"enabled":true,"running":"A","next_boot":"A"}"#));
        assert!(runs(r#"{"enabled":true,"running":null,"next_boot":null}"#));
        // Проба с перезагрузкой, откат подтверждённого выпуска.
        assert!(!runs(r#"{"enabled":true,"running":"B","next_boot":"A"}"#));
        assert!(!runs(r#"{"enabled":true,"running":"B","next_boot":null}"#));
        assert!(!next_boot_runs(&Value::Null));
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "wsos-console-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn chain_reads_files_in_order_and_reports_missing() {
        let d = scratch("chain");
        fs::write(d.join("a"), "ab").unwrap();
        fs::write(d.join("b"), "cd").unwrap();
        let mut c = Chain::open(&[d.join("a"), d.join("b")]).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "abcd");
        let mut empty = Chain::open(&[]).unwrap();
        out.clear();
        empty.read_to_string(&mut out).unwrap();
        assert!(out.is_empty());
        let err = match Chain::open(&[d.join("missing")]) {
            Ok(_) => panic!("missing file must fail"),
            Err(e) => e,
        };
        assert!(err.contains("missing"), "{err}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn spawn_error_and_null_file() {
        let not_found = spawn_error(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(not_found.contains("no ssh"), "{not_found}");
        let other = spawn_error(std::io::Error::other("x"));
        assert!(other.contains("ssh: x"), "{other}");
        assert_eq!(NULL_FILE, if cfg!(windows) { "NUL" } else { "/dev/null" });
    }

    #[test]
    fn deploy_key_flag_checks_file() {
        let d = scratch("deploy-key");
        let key = d.join("key");
        fs::write(&key, "k").unwrap();
        assert_eq!(deploy_key(Some(key.to_str().unwrap())).unwrap(), key);
        let missing = d.join("no-key");
        let err = deploy_key(Some(missing.to_str().unwrap())).unwrap_err();
        assert!(err.contains("no signing key"), "{err}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn sign_file_signs_and_rejects_bad_keys() {
        let d = scratch("sign");
        let keys = crate::devkeys::ensure(&d.join(".wsos")).unwrap();
        let file = d.join("release.img");
        fs::write(&file, b"payload").unwrap();
        sign_file(&keys.release_key(), &file).unwrap();
        let sig_path = bundle::suffixed(&file, ".sig");
        assert!(sig_path.is_file());
        let pubkey = openssh::parse_public(
            &fs::read_to_string(keys.release_key().with_extension("pub")).unwrap(),
        )
        .unwrap();
        let sig = fs::read_to_string(&sig_path).unwrap();
        openssh::verify(
            &sig,
            &pubkey,
            wsos_manifest::release::NAMESPACE,
            fs::File::open(&file).unwrap(),
        )
        .unwrap();

        let bad = d.join("bad-key");
        fs::write(&bad, "not a key").unwrap();
        let target = d.join("x.img");
        fs::write(&target, b"x").unwrap();
        let err = sign_file(&bad, &target).unwrap_err();
        assert!(err.contains("bad-key"), "{err}");
        assert!(!bundle::suffixed(&target, ".sig").exists());
        let missing = sign_file(&d.join("missing-key"), &target).unwrap_err();
        assert!(missing.contains("missing-key"), "{missing}");
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn sign_file_passphrase_key_removes_stale_sig() {
        let d = scratch("sign-pass");
        let mut data = b"openssh-key-v1\0".to_vec();
        for s in [&b"aes256-ctr"[..], b"none", b""] {
            data.extend_from_slice(&(s.len() as u32).to_be_bytes());
            data.extend_from_slice(s);
        }
        let b64 = wsos_manifest::keys::base64_encode(&data, true);
        let key = d.join("encrypted");
        fs::write(
            &key,
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        let file = d.join("release.img");
        fs::write(&file, b"payload").unwrap();
        let sig = bundle::suffixed(&file, ".sig");
        fs::write(&sig, b"stale").unwrap();
        let err = sign_file(&key, &file).unwrap_err();
        assert!(
            err.contains("ssh-keygen") || err.contains("signing failed"),
            "{err}"
        );
        assert!(!sig.exists());
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn log_commands() {
        let pick = Pick::default;
        let of = |words: &[&str], p: Pick| log_command(words, &p);
        assert_eq!(of(&[], pick()).unwrap(), "log -f");
        assert_eq!(of(&["20"], pick()).unwrap(), "log 20");
        assert_eq!(of(&["-f", "20"], pick()).unwrap(), "log -f 20");
        assert_eq!(of(&[], Pick { since: Some("1h"), ..pick() }).unwrap(), "log --since 1h");
        assert_eq!(of(&["-f"], Pick { since: Some("1h"), ..pick() }).unwrap(), "log -f --since 1h");
        let all = Pick { program: Some("app"), since: Some("2d"), grep: Some(" no such user "), json: true, requests: false };
        assert_eq!(of(&["5"], all).unwrap(), "log 5 --program app --since 2d --json --grep no such user");
        assert_eq!(of(&[], Pick { requests: true, grep: Some("404"), ..pick() }).unwrap(), "log requests -f --grep 404");
        for words in [&["x"][..], &["1", "2"], &["-f", "-f"], &["0"], &["-1"]] {
            assert!(of(words, pick()).is_err(), "{words:?}");
        }
        for bad in [
            Pick { program: Some("a b"), ..pick() },
            Pick { since: Some("0"), ..pick() },
            Pick { grep: Some(" "), ..pick() },
            Pick { grep: Some("a\nreboot"), ..pick() },
        ] {
            assert!(log_command(&[], &bad).is_err());
        }
    }
}
