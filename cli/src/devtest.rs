//! `wsos dev test` — стенд отказов (этап 19, блок Г, шаг 4).
//!
//! Два вида сценариев, один формат: предусловие, сбой, ожидание.
//!
//! 1. Сценарии машины против приложения разработчика (`--manifest`): та же
//!    машина, что у `wsos dev` (образ, раскладка дисков Hetzner), но со своим
//!    томом с нуля (`.wsos/test`) и монитором QMP. Сбои вносятся снаружи, в
//!    немодифицированное ядро: сброс, `kill -9` QEMU, `reboot` с консоли,
//!    кнопка питания, обрыв сети, пауза ВМ, цикл аварий. Ожидание у всех:
//!    приложение снова отвечает (`--check`) без 5xx, том подключён и без
//!    ошибок, причина видна в логе и метриках ядра, скрипт приложения
//!    (`--verify`) доволен данными. В конце — сводка `wsos dev report`:
//!    отказы профиля и `outbound` — тоже провал.
//! 2. Сценарии самой WS-OS (`--wsos`): готовые тесты в QEMU из каталога
//!    `tools/scenarios.txt` (блоки А, Б, В плана, номера FAILURES) — по одному,
//!    лог каждого — в `out/dev-test/ВРЕМЯ/ИМЯ.log`.
//!
//! Наборы: `--quick` — для каждого изменения (минуты), без него — полный.

use crate::dev::{self, Dev};
use crate::qmp::{self, Monitor};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wsos_manifest::server::{Certificate, Name};

macro_rules! note {
    ($($arg:tt)*) => { eprintln!("wsos dev test: {}", format!($($arg)*)) };
}

/// Сбой, который вносит сценарий машины.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// Аппаратный сброс (QMP `system_reset`): как сброс гипервизором.
    Reset,
    /// `kill -9` QEMU: обрыв питания посреди работы.
    Kill,
    /// `reboot` с консоли: штатная перезагрузка, не считается аварийной.
    Reboot,
    /// Кнопка питания ACPI (`system_powerdown`): так выключает провайдер.
    Powerdown,
    /// Сеть пропала на 20 с (`set_link`).
    Link,
    /// ВМ стоит 30 с (`stop`/`cont`): часы гостя стоят, хост — нет.
    Pause,
    /// Аварийные загрузки подряд — режим восстановления, затем программы
    /// запускаются сами.
    CrashLoop,
}

struct MachineScenario {
    name: &'static str,
    fault: Fault,
    quick: bool,
    failures: &'static str,
    what: &'static str,
}

/// Порядок важен: цикл аварий — последним (режим восстановления).
const MACHINE: &[MachineScenario] = &[
    MachineScenario {
        name: "reset",
        fault: Fault::Reset,
        quick: true,
        failures: "R4",
        what: "hardware reset: the app answers again, the boot counts as a crash",
    },
    MachineScenario {
        name: "kill",
        fault: Fault::Kill,
        quick: true,
        failures: "S1",
        what: "kill -9 QEMU (power loss): the volume mounts without errors, data intact",
    },
    MachineScenario {
        name: "reboot",
        fault: Fault::Reboot,
        quick: true,
        failures: "R5",
        what: "reboot from the console: clean, not counted as a crash",
    },
    MachineScenario {
        name: "link",
        fault: Fault::Link,
        quick: true,
        failures: "N10",
        what: "network gone for 20 s: the app answers again without a reboot",
    },
    MachineScenario {
        name: "powerdown",
        fault: Fault::Powerdown,
        quick: false,
        failures: "R5",
        what: "ACPI power button: graceful stop, not a crash",
    },
    MachineScenario {
        name: "pause",
        fault: Fault::Pause,
        quick: false,
        failures: "O1",
        what: "VM paused for 30 s: no reboot, the app answers",
    },
    MachineScenario {
        name: "crash-loop",
        fault: Fault::CrashLoop,
        quick: false,
        failures: "R5",
        what: "crashed boots in a row: recovery mode, programs start by themselves after the pause",
    },
];

pub struct Options {
    pub dev: dev::Options,
    pub quick: bool,
    pub only: Vec<String>,
    /// URL или путь проверки приложения (`/healthz`); по умолчанию — `/`
    /// первого порта приложения (TLS — https с самоподписанным).
    pub check: Option<String>,
    /// Команда проверки данных приложения после каждого сценария.
    pub verify: Option<String>,
}

/// Итог сценария.
struct Outcome {
    name: String,
    failures: String,
    result: Result<Vec<String>, String>,
    secs: u64,
    /// Ожидаемо красный (`red` в каталоге).
    red: bool,
}

fn selected(only: &[String], fields: &[&str]) -> bool {
    only.is_empty()
        || only.iter().any(|o| {
            fields
                .iter()
                .any(|f| f.split(',').any(|x| x.to_lowercase() == o.to_lowercase()))
        })
}

// ---------------------------------------------------------------- машина --

fn machine_set(quick: bool, only: &[String]) -> Vec<&'static MachineScenario> {
    MACHINE
        .iter()
        .filter(|s| (s.quick || !quick) && selected(only, &[s.name, s.failures]))
        .collect()
}

/// `--list`: сценарии машины набора.
/// `--only` без совпадений. Номера и блоки — латиницей (у разработчика может
/// не быть русской раскладки): кириллица в значении — подсказка.
fn no_match(only: &[String]) -> String {
    let mut msg = String::from("--only: no scenario matched (see --list)");
    if only.iter().any(|o| !o.is_ascii()) {
        msg.push_str(
            "; names are Latin: blocks data, cause, partial; findings like R4, P7, N10",
        );
    }
    msg
}

pub fn list(quick: bool, only: &[String]) -> Result<u8, String> {
    let chosen = machine_set(quick, only);
    if chosen.is_empty() {
        return Err(no_match(only));
    }
    for s in chosen {
        println!(
            "{:<11} {:<5} {:<4} {}",
            s.name,
            if s.quick { "quick" } else { "full" },
            s.failures,
            s.what
        );
    }
    Ok(0)
}

pub fn run(opts: Options) -> Result<u8, String> {
    let chosen = machine_set(opts.quick, &opts.only);
    if chosen.is_empty() {
        return Err(no_match(&opts.only));
    }
    let started = Instant::now();
    let dev = dev::prepare(opts.dev)?;
    let (url, resolve) = target(&dev, opts.check.as_deref())?;
    let mut m = Machine {
        qmp: dev.opts.qmp.clone().expect("qmp"),
        boot_deadline: app_timeout()?,
        dev,
        qemu: None,
        url,
        resolve,
        success: false,
        verify: opts.verify,
    };
    note!("machine: log {}, app {}", m.dev.log_path().display(), m.url);
    let mut outcomes = Vec::new();
    let pre = Instant::now();
    let result = m.boot().and_then(|()| m.settled(0, true, &[]));
    let ready = result.is_ok();
    outcomes.push(Outcome {
        name: "start".into(),
        failures: "-".into(),
        result,
        secs: pre.elapsed().as_secs(),
        red: false,
    });
    print_outcome(outcomes.last().expect("start"));
    if ready {
        for s in chosen {
            note!("{}: {}", s.name, s.what);
            let t = Instant::now();
            let result = m.scenario(s.fault);
            outcomes.push(Outcome {
                name: s.name.into(),
                failures: s.failures.into(),
                result,
                secs: t.elapsed().as_secs(),
                red: false,
            });
            print_outcome(outcomes.last().expect("pushed"));
            if m.qemu.is_none() {
                note!("the machine did not come up: remaining scenarios skipped");
                break;
            }
        }
    }
    // Сводка сеанса: отказы профиля и outbound за все загрузки.
    let (text, code) = dev::summary(&m.dev.opts.dir, &m.dev.run)?;
    m.stop();
    println!("\nsession summary (wsos dev report):");
    print!("{text}");
    let bad = outcomes.iter().filter(|o| o.result.is_err()).count();
    println!(
        "\nmachine scenarios: {} passed, {} failed, {} min",
        outcomes.len() - bad,
        bad,
        started.elapsed().as_secs() / 60
    );
    Ok(if bad > 0 || code != 0 { 1 } else { 0 })
}

/// Загрузка с приложением: на KVM — секунды, на TCG — минуты; плюс пауза
/// режима восстановления (1 минута).
fn app_timeout() -> Result<Duration, String> {
    dev::timeout("WSOS_DEV_APP_TIMEOUT", if dev::kvm() { 240 } else { 900 })
}

fn print_outcome(o: &Outcome) {
    println!("{}", outcome_text(o));
}

fn outcome_text(o: &Outcome) -> String {
    let (mark, note) = match (&o.result, o.red) {
        (Ok(notes), false) => ("ok", notes.join("; ")),
        (Ok(_), true) => ("ok", "was red: drop the mark in tools/scenarios.txt".into()),
        (Err(e), false) => ("FAIL", e.clone()),
        (Err(_), true) => ("red", "expected to fail".into()),
    };
    let mut text = format!("{mark:<5} {:<11} {:>4} s  {note}", o.name, o.secs);
    if o.failures != "-" && !o.failures.is_empty() {
        text += &format!("\n      findings {}", o.failures);
    }
    text
}

/// Куда спрашивать и адрес имени сайта ([`status_at`]). Сайт отвечает на своё
/// имя, а терминатор TLS чужое, 127.0.0.1, отвергает.
pub fn target(dev: &Dev, check: Option<&str>) -> Result<(String, Option<String>), String> {
    let site = dev.manifest().servers.iter().find_map(|s| {
        let name = s.names.iter().find_map(|n| match n {
            Name::Exact(name) => Some(name),
            Name::Wildcard(_) => None,
        })?;
        Some((name, s.certificate != Certificate::Off))
    });
    let (Some((name, tls)), false) = (site, check.is_some_and(|c| c.contains("://"))) else {
        return Ok((check_url(dev, check)?, None));
    };
    let (scheme, guest) = if tls { ("https", dev.manifest().tls_port) } else { ("http", 80) };
    let port = dev.host_port(guest).ok_or_else(|| format!("{name}: port {guest} is not forwarded"))?;
    let path = check.unwrap_or("/").trim_start_matches('/');
    Ok((
        format!("{scheme}://{name}:{port}/{path}"),
        Some(format!("{name}:{port}:127.0.0.1")),
    ))
}

/// URL проверки без имени сайта: полный — как есть; путь — на порту TLS, иначе на первом порту
/// приложения или сайта.
fn check_url(dev: &Dev, check: Option<&str>) -> Result<String, String> {
    if let Some(c) = check.filter(|c| c.contains("://")) {
        return Ok(c.to_string());
    }
    let path = check.unwrap_or("/");
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let tls = dev.ports().find(|(_, _, what)| what.starts_with("TLS"));
    if let Some((_, host, _)) = tls {
        return Ok(format!("https://127.0.0.1:{host}{path}"));
    }
    let console = dev.manifest().ssh_port;
    dev.ports()
        .find(|(guest, _, _)| *guest != console)
        .map(|(_, host, _)| format!("http://127.0.0.1:{host}{path}"))
        .ok_or_else(|| "the manifest has no app port: pass --check URL".into())
}

/// Код ответа HTTP, 0 — нет ответа; `resolve` — адрес имени из `url`, как у
/// `curl --resolve`.
pub fn status_at(url: &str, resolve: Option<&str>) -> u16 {
    Command::new("curl")
        .args(resolve.iter().flat_map(|r| ["--resolve", *r]))
        .args([
            "-sk",
            "-o",
            crate::console::NULL_FILE,
            "-w",
            "%{http_code}",
            "--max-time",
            "5",
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

fn metric(m: &BTreeMap<String, String>, key: &str) -> u64 {
    m.get(key).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// Дольше приложение не отвечает «не тем» кодом, если ждут только успеха.
const WRONG_ANSWER: Duration = Duration::from_secs(60);

pub struct Machine {
    pub dev: Dev,
    qemu: Option<Child>,
    qmp: Arc<Monitor>,
    url: String,
    /// Адрес имени сайта из `url` (`curl --resolve`).
    resolve: Option<String>,
    /// Годится только 2xx (`wsos drill`), а не всё, кроме 5xx.
    success: bool,
    verify: Option<String>,
    pub boot_deadline: Duration,
}

impl Machine {
    /// Машина `wsos drill`: ещё не запущена, от приложения ждут 2xx.
    pub fn for_drill(
        dev: Dev,
        url: String,
        resolve: Option<String>,
        verify: Option<String>,
    ) -> Result<Machine, String> {
        Ok(Machine {
            qmp: dev.opts.qmp.clone().ok_or("no QMP address")?,
            boot_deadline: app_timeout()?,
            dev,
            qemu: None,
            url,
            resolve,
            success: true,
            verify,
        })
    }

    fn good(&self, code: u16) -> bool {
        if self.success { (200..300).contains(&code) } else { (1..500).contains(&code) }
    }

    fn status(&self) -> u16 {
        status_at(&self.url, self.resolve.as_deref())
    }

    /// Запустить QEMU и дождаться консоли. QEMU, вышедший до консоли
    /// (перезагрузка гостя при -no-reboot), запускается снова — до трёх раз.
    pub fn boot(&mut self) -> Result<(), String> {
        for _ in 0..3 {
            let mut q = self.dev.start_qemu()?;
            let up = self.dev.wait_console(&mut q);
            match up {
                Ok(true) => {
                    self.qemu = Some(q);
                    return Ok(());
                }
                Ok(false) => note!("QEMU exited before the console came up: starting it again"),
                Err(e) => {
                    let _ = q.kill();
                    let _ = q.wait();
                    return Err(e);
                }
            }
        }
        Err("QEMU exited before the console three times".into())
    }

    /// Дождаться выхода QEMU (перезагрузка, выключение).
    pub fn wait_exit(&mut self, secs: u64) -> Result<(), String> {
        let Some(q) = self.qemu.as_mut() else {
            return Ok(());
        };
        let deadline = Instant::now() + Duration::from_secs(secs);
        while q.try_wait().map_err(|e| e.to_string())?.is_none() {
            if Instant::now() >= deadline {
                let _ = q.kill();
                let _ = q.wait();
                self.qemu = None;
                return Err(format!("the machine did not stop within {secs} s"));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        self.qemu = None;
        Ok(())
    }

    fn running(&mut self) -> bool {
        self.qemu
            .as_mut()
            .is_some_and(|q| matches!(q.try_wait(), Ok(None)))
    }

    pub fn stop(&mut self) {
        if self.running() {
            let _ = qmp::command(&self.qmp, "quit", None);
            let _ = self.wait_exit(10);
        }
        if let Some(mut q) = self.qemu.take() {
            let _ = q.kill();
            let _ = q.wait();
        }
    }

    fn metrics(&self) -> Result<BTreeMap<String, String>, String> {
        let answer = self.dev.console.ask(&["metrics"]);
        Ok(answer.map_err(|e| e.text)?.get("metrics").numbers())
    }

    /// Длина лога сейчас: строки сценария — после неё.
    pub fn mark(&self) -> u64 {
        fs::metadata(self.dev.log_path()).map_or(0, |m| m.len())
    }

    pub fn log_since(&self, mark: u64) -> String {
        let mut out = Vec::new();
        if let Ok(mut f) = fs::File::open(self.dev.log_path())
            && f.seek(SeekFrom::Start(mark)).is_ok()
        {
            let _ = f.read_to_end(&mut out);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Приложение ответило годным кодом ([`Machine::good`]). Время ожидания.
    fn wait_app(&mut self) -> Result<Duration, String> {
        let start = Instant::now();
        let mut wrong: Option<Instant> = None;
        loop {
            let code = self.status();
            if self.good(code) {
                return Ok(start.elapsed());
            }
            // 502–504 — от входной точки: программа ещё запускается.
            if matches!(code, 0 | 502..=504) {
                wrong = None;
            } else if self.success && wrong.get_or_insert_with(Instant::now).elapsed() >= WRONG_ANSWER {
                return Err(format!("{} answers {code}, and only 2xx is a success", self.url));
            }
            if !self.running() {
                return Err("QEMU exited while waiting for the app".into());
            }
            if start.elapsed() >= self.boot_deadline {
                return Err(format!(
                    "the app did not answer within {} s ({})",
                    self.boot_deadline.as_secs(),
                    if code == 0 {
                        "no answer".to_string()
                    } else {
                        format!("last status {code}")
                    }
                ));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Общее ожидание после сбоя: приложение отвечает, десять запросов без
    /// 5xx, том подключён (после загрузки) и без ошибок, проверка данных
    /// приложения. `extra` — заметки сценария.
    pub fn settled(
        &mut self,
        mark: u64,
        booted: bool,
        extra: &[String],
    ) -> Result<Vec<String>, String> {
        let waited = self.wait_app()?;
        let mut notes = vec![format!("answered after {} s", waited.as_secs())];
        notes.extend_from_slice(extra);
        let bad: Vec<u16> = (0..10).map(|_| self.status()).filter(|c| !self.good(*c)).collect();
        if !bad.is_empty() {
            return Err(format!("after recovery: responses {bad:?} out of 10"));
        }
        let log = self.log_since(mark);
        let volume = self.dev.manifest().volume;
        if volume && booted && !log.contains("mounted on /data") {
            return Err(
                "volume not mounted after boot (no \"mounted on /data\" in the log)".into(),
            );
        }
        let m = self.metrics()?;
        if metric(&m, "vol_errors") > 0 {
            return Err(format!(
                "volume errors: vol_errors={}",
                metric(&m, "vol_errors")
            ));
        }
        if let Some(cmd) = &self.verify {
            let status = shell(cmd)
                .env("WSOS_URL", &self.url)
                .env("WSOS_RESOLVE", self.resolve.as_deref().unwrap_or_default())
                .env(
                    "WSOS_SSH_PORT",
                    self.dev.host_port(self.dev.manifest().ssh_port).unwrap_or(0).to_string(),
                )
                .status()
                .map_err(|e| format!("--verify: {e}"))?;
            if !status.success() {
                return Err(format!("--verify: {status}"));
            }
            notes.push("--verify ok".into());
        }
        Ok(notes)
    }

    fn scenario(&mut self, fault: Fault) -> Result<Vec<String>, String> {
        let before = self.metrics()?;
        let crashes = metric(&before, "boot_crashes_hour");
        let mark = self.mark();
        match fault {
            Fault::Reset | Fault::Kill => {
                if fault == Fault::Reset {
                    qmp::command(&self.qmp, "system_reset", None)?;
                    self.wait_exit(60)?;
                } else if let Some(mut q) = self.qemu.take() {
                    // qemu.sh делает exec: это сам QEMU.
                    q.kill().map_err(|e| format!("kill: {e}"))?;
                    let _ = q.wait();
                }
                self.boot()?;
                let after = self.metrics()?;
                let log = self.log_since(mark);
                let counted = metric(&after, "boot_crashes_hour") > crashes
                    || metric(&after, "boot_attempts") > 1
                    || metric(&after, "boot_recovery") > 0;
                let line = log.lines().find(|l| {
                    l.contains("boot: ")
                        && (l.contains("crashed boots")
                            || l.contains("attempt ")
                            || l.contains("recovery mode"))
                });
                let Some(line) = line.filter(|_| counted) else {
                    return Err(format!(
                        "cause not visible: the boot was not counted as a crash (boot_crashes_hour {} -> {}, boot_attempts={})",
                        crashes,
                        metric(&after, "boot_crashes_hour"),
                        metric(&after, "boot_attempts")
                    ));
                };
                let cause = line.split_once("boot: ").map_or(line, |(_, c)| c).trim();
                self.settled(mark, true, &[format!("log: {cause}")])
            }
            Fault::Reboot | Fault::Powerdown => {
                let expect = if fault == Fault::Reboot {
                    // Ответ консоли может не дойти: машина уже уходит.
                    let _ = self.dev.console.output(&["reboot"]);
                    "reboot from the console"
                } else {
                    qmp::command(&self.qmp, "system_powerdown", None)?;
                    "clean stop done"
                };
                self.wait_exit(180)?;
                if !self.log_since(mark).contains(expect) {
                    return Err(format!("no \"{expect}\" in the log"));
                }
                self.boot()?;
                let after = metric(&self.metrics()?, "boot_crashes_hour");
                if after > crashes {
                    return Err(format!(
                        "a clean stop was counted as a crash: boot_crashes_hour {crashes} -> {after}"
                    ));
                }
                self.settled(
                    mark,
                    true,
                    &[format!("clean: \"{expect}\", no new crashes")],
                )
            }
            Fault::Link | Fault::Pause => {
                let (off, on, hold) = if fault == Fault::Link {
                    (
                        ("set_link", Some(r#"{"name": "n0", "up": false}"#)),
                        ("set_link", Some(r#"{"name": "n0", "up": true}"#)),
                        20,
                    )
                } else {
                    (("stop", None), ("cont", None), 30)
                };
                qmp::command(&self.qmp, off.0, off.1)?;
                std::thread::sleep(Duration::from_secs(hold));
                qmp::command(&self.qmp, on.0, on.1)?;
                let r = self.settled(mark, false, &[])?;
                if self.log_since(mark).contains("boot: kernel_main") || !self.running() {
                    return Err("the machine rebooted".into());
                }
                Ok(r)
            }
            Fault::CrashLoop => {
                let mut resets = 0;
                loop {
                    qmp::command(&self.qmp, "system_reset", None)?;
                    self.wait_exit(60)?;
                    resets += 1;
                    self.boot()?;
                    if metric(&self.metrics()?, "boot_recovery") > 0
                        || self.log_since(mark).contains("recovery mode")
                    {
                        break;
                    }
                    if resets >= 6 {
                        return Err("6 resets in a row and no recovery mode".into());
                    }
                }
                let log = self.log_since(mark);
                let Some(line) = log.lines().find(|l| l.contains("recovery mode")) else {
                    return Err("recovery mode without a log line".into());
                };
                let cause = line
                    .split_once("boot: ")
                    .map_or(line, |(_, c)| c)
                    .trim()
                    .to_string();
                let r = self.settled(mark, true, &[format!("{resets} reset(s), log: {cause}")])?;
                if !self.log_since(mark).contains("recovery pause over") {
                    return Err("programs started without \"recovery pause over\"".into());
                }
                Ok(r)
            }
        }
    }
}

fn shell(cmd: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        // cmd parses its own syntax. /S strips only the outer pair of quotes.
        // Программу cmd ищет сначала в текущем каталоге: чужой проект подложил
        // бы свой `curl.exe`. Своя команда оттуда — с `.\\`.
        c.env("NoDefaultCurrentDirectoryInExePath", "1");
        c.args(["/D", "/S", "/C"]).raw_arg(format!("\"{cmd}\""));
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    }
}

// ------------------------------------------------------- сценарии WS-OS --

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    quick: bool,
    red: bool,
    block: String,
    failures: String,
    command: Vec<String>,
}

fn parse_catalog(text: &str) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let [name, sets, block, failures, command @ ..] = f.as_slice() else {
            return Err(format!(
                "line {}: expected NAME SETS BLOCK FINDINGS COMMAND",
                n + 1
            ));
        };
        if command.is_empty() {
            return Err(format!("line {}: no command", n + 1));
        }
        let (mut quick, mut red) = (false, false);
        for s in sets.split(',') {
            match s {
                "quick" => quick = true,
                "full" => {}
                "red" => red = true,
                other => return Err(format!("line {}: unknown set {other}", n + 1)),
            }
        }
        if out.iter().any(|e: &Entry| e.name == *name) {
            return Err(format!("line {}: {name} is already listed", n + 1));
        }
        out.push(Entry {
            name: name.to_string(),
            quick,
            red,
            block: block.to_string(),
            failures: failures.to_string(),
            command: command.iter().map(|s| s.to_string()).collect(),
        });
    }
    Ok(out)
}

pub struct WsosOptions {
    pub quick: bool,
    pub only: Vec<String>,
    pub list: bool,
    pub strict: bool,
}

pub fn run_wsos(opts: WsosOptions) -> Result<u8, String> {
    let repo = dev::repo()?;
    let path = repo.join("tools/scenarios.txt");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let chosen: Vec<Entry> = parse_catalog(&text)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .into_iter()
        .filter(|e| {
            (e.quick || !opts.quick) && selected(&opts.only, &[&e.name, &e.block, &e.failures])
        })
        .collect();
    if chosen.is_empty() {
        return Err(no_match(&opts.only));
    }
    if opts.list {
        for e in &chosen {
            println!(
                "{:<12} {:<5}{} {} {:<8} {}",
                e.name,
                if e.quick { "quick" } else { "full" },
                if e.red { " red" } else { "" },
                e.block,
                e.failures,
                e.command.join(" ")
            );
        }
        return Ok(0);
    }
    if cfg!(windows) {
        return Err(
            "WS-OS shell scenarios require Linux; run tools/wsos dev test --wsos inside WSL2".into(),
        );
    }
    let out = repo
        .join("out/dev-test")
        .join(format!("{}-{}", stamp(), std::process::id()));
    fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    note!(
        "{} WS-OS scenarios one by one; logs in {}",
        chosen.len(),
        out.display()
    );
    let started = Instant::now();
    let mut outcomes = Vec::new();
    let mut skips = 0;
    for e in &chosen {
        note!("{}: {}", e.name, e.command.join(" "));
        let log_path = out.join(format!("{}.log", e.name));
        let log =
            fs::File::create(&log_path).map_err(|err| format!("{}: {err}", log_path.display()))?;
        let err = log.try_clone().map_err(|err| err.to_string())?;
        let t = Instant::now();
        let script = repo.join(&e.command[0]);
        let mut command = if script.extension().is_some_and(|ext| ext == "sh") {
            let mut bash = Command::new("bash");
            bash.arg(&script);
            bash
        } else {
            Command::new(&script)
        };
        let status = command
            .args(&e.command[1..])
            .current_dir(&repo)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(err)
            .status();
        let elapsed = t.elapsed();
        let secs = elapsed.as_secs();
        if elapsed > Duration::from_secs(60) {
            println!("slow  {:<11} {:>4} s", e.name, secs);
        }
        let result = match status {
            Ok(s) if s.success() => match scenario_skip(&log_path) {
                Ok(Some(reason)) => {
                    skips += 1;
                    println!("SKIP  {:<11} {:>4} s  {reason}", e.name, secs);
                    continue;
                }
                Ok(None) => Ok(vec![]),
                Err(err) => Err(format!("{}: {err}", log_path.display())),
            },
            Ok(s) => Err(format!("{s}; end of the log:\n{}", tail(&log_path, 8))),
            Err(err) => Err(format!("{}: {err}", e.command[0])),
        };
        outcomes.push(Outcome {
            name: e.name.clone(),
            failures: e.failures.clone(),
            result,
            secs,
            red: e.red,
        });
        print_outcome(outcomes.last().expect("pushed"));
    }
    let bad = outcomes
        .iter()
        .filter(|o| o.result.is_err() && !o.red)
        .count();
    let red = outcomes
        .iter()
        .filter(|o| o.result.is_err() && o.red)
        .count();
    println!(
        "\nWS-OS scenarios: {} passed, {} failed, {} expected red, {skips} skipped; {} s; logs in {}",
        outcomes.len() - bad - red,
        bad,
        red,
        started.elapsed().as_secs(),
        out.display()
    );
    Ok(u8::from(bad > 0 || (opts.strict && skips > 0)))
}

fn scenario_skip(path: &Path) -> std::io::Result<Option<String>> {
    read_scenario_skip(std::io::BufReader::new(fs::File::open(path)?))
}

fn read_scenario_skip(reader: impl std::io::BufRead) -> std::io::Result<Option<String>> {
    for line in reader.split(b'\n') {
        let bytes = line?;
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim();
        if line
            .split([' ', '\t', ':'])
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("skip"))
        {
            return Ok(Some(line.to_string()));
        }
    }
    Ok(None)
}

fn tail(path: &Path, n: usize) -> String {
    last_lines(&fs::read_to_string(path).unwrap_or_default(), n)
}

pub fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| format!("      | {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Время UTC для каталога логов: `20261214-1530`.
fn stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Дни с 1970-01-01 — в дату (алгоритм Хиннанта).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}", rem / 3600, rem % 3600 / 60)
}

/// Каталог `.wsos/test` для машины сценариев.
pub fn test_dir(dir: &Path) -> PathBuf {
    dir.join("test")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_skip_checks_whole_log() {
        let log = b"warning: skip is discussed\n \xff\nSKIP: OVMF missing\nother output\n";
        assert_eq!(
            read_scenario_skip(&log[..]).unwrap().as_deref(),
            Some("SKIP: OVMF missing")
        );
        assert_eq!(
            read_scenario_skip(&b"ok: skipped optional probe\n"[..]).unwrap(),
            None
        );
    }

    #[test]
    fn catalog_parses_sets_and_rejects_junk() {
        let c = parse_catalog(
            "# comment\n\nseal quick,red partial P7,P6 tools/test-seal.sh --x\npower full data - tools/test-power.sh\n",
        )
        .unwrap();
        assert_eq!(c.len(), 2);
        assert!(c[0].quick && c[0].red);
        assert_eq!(c[0].command, ["tools/test-seal.sh", "--x"]);
        assert!(!c[1].quick && !c[1].red);
        assert!(parse_catalog("x quick data -\n").is_err());
        assert!(parse_catalog("x often data - t.sh\n").is_err());
        assert!(parse_catalog("x full data - a.sh\nx full data - b.sh\n").is_err());
    }

    #[test]
    fn only_matches_name_block_or_finding() {
        let only = |s: &str| vec![s.to_string()];
        assert!(selected(&[], &["seal", "partial", "P7"]));
        assert!(selected(&only("p7"), &["seal", "partial", "P6,P7"]));
        assert!(selected(&only("Partial"), &["seal", "partial", "-"]));
        assert!(!selected(&only("P1"), &["seal", "partial", "P10"]));
        assert!(no_match(&only("Б")).contains("Latin"));
        assert!(!no_match(&only("X9")).contains("Latin"));
    }

    #[test]
    fn repo_catalog_is_valid() {
        let text = include_str!("../../tools/scenarios.txt");
        let c = parse_catalog(text).unwrap();
        assert!(c.iter().any(|e| e.quick));
        for e in &c {
            let script = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join(&e.command[0]);
            assert!(script.is_file(), "{}: missing {}", e.name, script.display());
        }
    }

    /// `--only` молча пропускает неизвестное имя, если рядом есть верное:
    /// опечатка в ночном наборе убрала бы сценарий незаметно.
    #[test]
    fn nightly_scenarios_are_in_the_catalog() {
        let c = parse_catalog(include_str!("../../tools/scenarios.txt")).unwrap();
        let workflow = include_str!("../../.github/workflows/regressions.yml");
        let names: Vec<_> = workflow
            .lines()
            .filter_map(|l| l.trim().strip_prefix("scenarios: "))
            .flat_map(|l| l.split(',').map(str::trim))
            .collect();
        assert!(names.len() > 40, "{names:?}");
        for (i, n) in names.iter().enumerate() {
            assert!(c.iter().any(|e| e.name == *n), "{n} is not in tools/scenarios.txt");
            assert!(!names[..i].contains(n), "{n} runs twice a night");
        }
    }

    #[test]
    fn stamp_has_date_shape() {
        let s = stamp();
        assert_eq!(s.len(), 13);
        assert_eq!(&s[8..9], "-");
    }

    #[test]
    fn metrics_parse() {
        let text = "{\"a\":1,\"boot_crashes_hour\":2,\"rps\":0.0}";
        let m = crate::json::Value::parse(text).unwrap().numbers();
        assert_eq!(metric(&m, "boot_crashes_hour"), 2);
        assert_eq!(metric(&m, "nope"), 0);
    }

    #[cfg(unix)]
    const APP_MANIFEST: &str = "\
[program.app]
command = [\"/bin/app\"]
profile = \"bun\"
port = 3000
";

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!(
                "wsos-devtest-{name}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn machine_set_filters_quick_and_findings() {
        let quick: Vec<_> = machine_set(true, &[]).iter().map(|s| s.name).collect();
        assert_eq!(quick, ["reset", "kill", "reboot", "link"]);
        let full: Vec<_> = machine_set(false, &[]).iter().map(|s| s.name).collect();
        assert_eq!(
            full,
            [
                "reset",
                "kill",
                "reboot",
                "link",
                "powerdown",
                "pause",
                "crash-loop"
            ]
        );
        let only = ["R5".to_string()];
        let r5: Vec<_> = machine_set(false, &only).iter().map(|s| s.name).collect();
        assert_eq!(r5, ["reboot", "powerdown", "crash-loop"]);
        let r5_quick: Vec<_> = machine_set(true, &only).iter().map(|s| s.name).collect();
        assert_eq!(r5_quick, ["reboot"]);
        let both = ["Pause".to_string(), "KILL".to_string()];
        let names: Vec<_> = machine_set(false, &both).iter().map(|s| s.name).collect();
        assert_eq!(names, ["kill", "pause"]);
        assert!(machine_set(true, &only).len() == 1);
    }

    #[test]
    fn list_returns_rows_and_errors_without_match() {
        assert_eq!(list(true, &[]).unwrap(), 0);
        assert_eq!(list(false, &["link".to_string()]).unwrap(), 0);
        let err = list(true, &["pause".to_string()]).unwrap_err();
        assert!(err.contains("no scenario matched"), "{err}");
    }

    #[test]
    fn outcomes_are_told_apart() {
        let outcome = |result, red, failures: &str| Outcome {
            name: "s".into(),
            failures: failures.into(),
            result,
            secs: 3,
            red,
        };
        let is = |result, red, failures: &str, want: &str| {
            assert_eq!(outcome_text(&outcome(result, red, failures)), want);
        };
        let notes = Ok(vec!["note".into(), "two".into()]);
        is(notes, false, "R4", "ok    s              3 s  note; two\n      findings R4");
        is(Ok(vec![]), true, "", "ok    s              3 s  was red: drop the mark in tools/scenarios.txt");
        is(Err("broken".into()), false, "R4", "FAIL  s              3 s  broken\n      findings R4");
        is(Err("known".into()), true, "-", "red   s              3 s  expected to fail");
    }

    #[test]
    fn parse_catalog_reports_bad_lines() {
        assert!(parse_catalog("").unwrap().is_empty());
        let err = parse_catalog("x quick data\n").unwrap_err();
        assert!(
            err.contains("expected NAME SETS BLOCK FINDINGS COMMAND"),
            "{err}"
        );
        let err = parse_catalog("x quick data -\n").unwrap_err();
        assert!(err.contains("no command"), "{err}");
        let err = parse_catalog("x sometimes data - t.sh\n").unwrap_err();
        assert!(err.contains("unknown set sometimes"), "{err}");
        let err = parse_catalog("x full data - a.sh\nx full data - b.sh\n").unwrap_err();
        assert!(err.contains("already listed"), "{err}");
        let c =
            parse_catalog("  # spaced comment\nx quick,full data P1,P2\tt.sh --flag\n").unwrap();
        assert_eq!(c.len(), 1);
        assert!(c[0].quick && !c[0].red);
        assert_eq!(c[0].command, ["t.sh", "--flag"]);
    }

    #[test]
    fn tail_scenario_skip_and_dirs() {
        let s = Scratch::new("tail");
        let p = s.0.join("log");
        fs::write(&p, "1\n2\n3\n4\n5\n").unwrap();
        assert_eq!(tail(&p, 2), "      | 4\n      | 5");
        assert_eq!(tail(&p, 10).lines().count(), 5);
        assert_eq!(tail(&s.0.join("missing"), 3), "");
        assert!(scenario_skip(&s.0.join("missing")).is_err());
        fs::write(&p, "out\nSKIP: no tool\n").unwrap();
        assert_eq!(scenario_skip(&p).unwrap().as_deref(), Some("SKIP: no tool"));
        fs::write(&p, "output only\n").unwrap();
        assert_eq!(scenario_skip(&p).unwrap(), None);
        assert_eq!(test_dir(Path::new("base")), Path::new("base").join("test"));
    }

    #[cfg(unix)]
    #[test]
    fn check_url_uses_full_url_path_and_tls() {
        let s = Scratch::new("url");
        let dev = crate::dev::test_dev(&s.0, APP_MANIFEST);
        assert_eq!(check_url(&dev, None).unwrap(), "http://127.0.0.1:11000/");
        assert_eq!(
            check_url(&dev, Some("healthz")).unwrap(),
            "http://127.0.0.1:11000/healthz"
        );
        assert_eq!(
            check_url(&dev, Some("/ready")).unwrap(),
            "http://127.0.0.1:11000/ready"
        );
        assert_eq!(
            check_url(&dev, Some("http://127.0.0.1:9/check")).unwrap(),
            "http://127.0.0.1:9/check"
        );
        let tls_manifest = "\
tls_port = 8443

[program.app]
command = [\"/bin/app\"]
profile = \"bun\"
tls = true
";
        let tls = crate::dev::test_dev(&s.0.join("tls"), tls_manifest);
        assert_eq!(check_url(&tls, None).unwrap(), "https://127.0.0.1:16443/");
        let portless = "\
[program.app]
command = [\"/bin/app\"]
profile = \"bun\"
";
        let no_app = crate::dev::test_dev(&s.0.join("portless"), portless);
        let err = check_url(&no_app, None).unwrap_err();
        assert!(err.contains("no app port"), "{err}");
        assert_eq!(
            check_url(&no_app, Some("http://example/")).unwrap(),
            "http://example/"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sites_are_asked_by_name() {
        let s = Scratch::new("site");
        let site = "[server.site]\nserver_name = [\"example.com\"]\nssl_certificate = \"off\"\nroot = \"/app/public\"\n";
        let dev = crate::dev::test_dev(&s.0.join("site"), site);
        let (url, resolve) = target(&dev, Some("/health")).unwrap();
        assert_eq!(url, "http://example.com:8080/health");
        assert_eq!(resolve.as_deref(), Some("example.com:8080:127.0.0.1"));
        assert_eq!(target(&dev, Some("http://x/y")).unwrap(), ("http://x/y".into(), None));
        // Терминатор TLS с сертификатом сайта другого имени не принимает.
        let secure = "\
[program.app]
command = [\"/bin/app\"]
profile = \"bun\"
port = 3000

[program.tls]
command = [\"/bin/wsos-tls\"]
profile = \"tls\"
tls = true

[server.site]
server_name = [\"example.com\"]
proxy_pass = \"app\"
";
        let dev = crate::dev::test_dev(&s.0.join("secure"), secure);
        let (url, resolve) = target(&dev, None).unwrap();
        assert_eq!(url, "https://example.com:8443/");
        assert_eq!(resolve.as_deref(), Some("example.com:8443:127.0.0.1"));
        let app = crate::dev::test_dev(&s.0.join("app"), APP_MANIFEST);
        assert_eq!(target(&app, None).unwrap(), ("http://127.0.0.1:11000/".into(), None));
    }

    #[cfg(unix)]
    #[test]
    fn machine_log_mark_and_process_state() {
        let s = Scratch::new("machine");
        let dev = crate::dev::test_dev(&s.0, APP_MANIFEST);
        let log_path = dev.log_path();
        fs::write(&log_path, "one\ntwo\n").unwrap();
        let mut m = Machine {
            dev,
            qemu: None,
            resolve: None,
            success: false,
            qmp: Arc::new(Monitor::new().unwrap()),
            url: "http://127.0.0.1:1/".into(),
            verify: None,
            boot_deadline: Duration::from_secs(1),
        };
        let mark = m.mark();
        assert_eq!(mark, 8);
        assert_eq!(m.log_since(mark), "");
        fs::write(&log_path, "one\ntwo\nthree\n").unwrap();
        assert_eq!(m.log_since(mark), "three\n");
        assert_eq!(m.log_since(1000), "");
        let _ = fs::remove_file(&log_path);
        assert_eq!(m.mark(), 0);
        assert_eq!(m.log_since(0), "");
        assert!(!m.running());
        m.stop();
        assert!(m.qemu.is_none());
        assert!(m.wait_exit(0).is_ok());

        let child = Command::new("sh").args(["-c", "sleep 5"]).spawn().unwrap();
        m.qemu = Some(child);
        assert!(m.running());
        let err = m.wait_exit(0).unwrap_err();
        assert!(err.contains("did not stop within 0 s"), "{err}");
        assert!(m.qemu.is_none());
        assert!(!m.running());

        let exited = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        m.qemu = Some(exited);
        m.wait_exit(1).unwrap();
        assert!(m.qemu.is_none());

        let exited = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        m.qemu = Some(exited);
        m.stop();
        assert!(m.qemu.is_none());
    }
}
