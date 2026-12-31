//! `wsos ui` — мастер манифеста и выкатки в браузере на этом компьютере.
//!
//! Поверх готовых команд: вопросы — `wsos init`, форма — таблица полей
//! ([`crate::schema::json`]), проверка — разбор ядра ([`Manifest::parse`]), запуск
//! и выкатка — та же `wsos` отдельным процессом. Своих правил у страницы нет:
//! новое поле таблицы появляется в форме само.
//!
//! Источник истины — `wsos.toml`. Черновик живёт в браузере, правка меняет в
//! нём один ключ ([`crate::edit`]), файл пишется только кнопкой «Save» и
//! только если с открытия его никто не менял.
//!
//! Доступ. Слушает 127.0.0.1; [`http::Request::guard`] отсекает чужие страницы.
//! Ссылка из терминала действует один раз: её токен (после `#`, в запросы и
//! журналы не попадает) меняется на ключ сеанса, и тот идёт заголовком, а не
//! cookie — cookie 127.0.0.1 получили бы все программы на других портах.
//! Новая ссылка закрывает прежний сеанс. Запросом можно запустить только
//! команды из [`plan`] и чтение серверов ([`panel`]); содержимое `.wsos` и ключей страница не читает.

pub mod http;
mod panel;
mod task;
mod words;

use crate::json::Value;
use crate::{devkeys, edit, init, openssh, schema};
use http::Request;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use task::Task;
use wsos_manifest::json::Json;
use wsos_manifest::{Manifest, needs, toml};

const PORT: u16 = 7700;
const MAX_CONNECTIONS: usize = 32;
/// Машина на этом компьютере (`dev`, `dev test`) и сервер (`rights`, `deploy`).
const SLOTS: usize = 2;

/// Столько действует ссылка: она остаётся в окне терминала и его истории.
const LINK_TTL: Duration = Duration::from_secs(600);

struct State {
    /// Токен следующей ссылки.
    link: String,
    /// Когда она напечатана ([`LINK_TTL`]).
    printed: Instant,
    session: Option<String>,
    tasks: [Option<Task>; SLOTS],
}

struct Ui {
    dir: PathBuf,
    /// Чем запускать команды и как они называются в подсказках.
    program: PathBuf,
    name: String,
    port: u16,
    panel: panel::Panel,
    state: Mutex<State>,
}

/// Ответ страницы: JSON или отказ с кодом.
type Answer = Result<String, (u16, String)>;

fn word() -> Result<String, String> {
    Ok(openssh::random::<16>()?.iter().map(|b| format!("{b:02x}")).collect())
}

/// Сравнение без подсказки временем, сколько знаков совпало.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (a, b)| d | (a ^ b)) == 0
}

/// Внутри контейнера 127.0.0.1 снаружи не виден: порт наружу открывает
/// `docker run -p 127.0.0.1:7700:7700`.
fn container() -> bool {
    ["/.dockerenv", "/run/.containerenv"].iter().any(|p| Path::new(p).exists())
}

pub fn run(dir: &Path, port: Option<u16>) -> Result<(), String> {
    if dir.exists() && !dir.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    let on = if container() { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
    let listener = TcpListener::bind((on, port.unwrap_or(PORT)))
        // Занят порт по умолчанию — любой свободный.
        .or_else(|e| if port.is_none() && !container() { TcpListener::bind((on, 0)) } else { Err(e) })
        .map_err(|e| format!("port {}: {e}", port.unwrap_or(PORT)))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let name = init::command();
    let script = PathBuf::from(&name);
    let ui = Arc::new(Ui {
        dir: std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?,
        // tools/wsos собирает ядро и базу, сам бинарь — нет.
        program: if script.is_absolute() && script.is_file() {
            script
        } else {
            std::env::current_exe().map_err(|e| e.to_string())?
        },
        name,
        port,
        panel: panel::Panel::new(crate::console::config_file("wsos/servers")),
        state: Mutex::new(State { link: word()?, printed: Instant::now(), session: None, tasks: [const { None }; SLOTS] }),
    });
    task::stop_with_me();
    say!("wsos ui: {}", ui.dir.display());
    say!("open {}", ui.link(&ui.state().link));
    say!("The link works once, for 10 minutes. Ctrl+C stops the page and what it started.");
    let _ = std::io::stdout().flush();
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (ui, open) = (ui.clone(), open.clone());
        std::thread::spawn(move || {
            struct Leave(Arc<AtomicUsize>);
            impl Drop for Leave {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _leave = Leave(open);
            let _ = ui.serve(stream);
        });
    }
    Ok(())
}

fn error(text: &str) -> String {
    let mut j = Json::object();
    j.key("error").str(text);
    j.end()
}

fn bad(text: impl Into<String>) -> (u16, String) {
    (400, text.into())
}

/// Строка из запроса; нет или пустая — `None`.
fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).str().filter(|s| !s.is_empty())
}

fn revision(data: &[u8]) -> String {
    Sha256::digest(data).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Команда страницы: где идёт и её слова после `wsos`.
#[derive(Debug, PartialEq)]
struct Plan {
    slot: usize,
    args: Vec<String>,
}

/// Единственное место, где запрос становится командой: набор закрыт, слова
/// проверены.
fn plan(v: &Value) -> Result<Plan, String> {
    let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    let host = || {
        let host = text(v, "host").ok_or("which server? HOST or user@HOST")?;
        if host.starts_with('-') {
            return Err(format!("{host}: not a server name"));
        }
        crate::console::console_word("server", host).map(String::from)
    };
    let what = text(v, "what").unwrap_or_default();
    Ok(match what {
        "dev" => Plan { slot: 0, args: args(&["dev", "--manifest", "wsos.toml"]) },
        "test" => Plan { slot: 0, args: args(&["dev", "test", "--manifest", "wsos.toml", "--quick"]) },
        "status" => Plan { slot: 1, args: args(&["status", &host()?]) },
        "rights" => Plan { slot: 1, args: args(&["rights", &host()?, "--manifest", "wsos.toml"]) },
        "deploy" => {
            let mut a = args(&["deploy", &host()?, "--manifest", "wsos.toml", "--app", "."]);
            if v.get("live").is_true() {
                a.push("--live".into());
            }
            if let Some(url) = text(v, "check") {
                if !url.starts_with("https://") && !url.starts_with("http://") {
                    return Err(format!("{url}: the address to check starts with https:// or http://"));
                }
                a.extend(["--check".into(), crate::console::console_word("address", url)?.into()]);
            }
            if let Some(key) = text(v, "key") {
                a.extend(["--key".into(), key.into()]);
            }
            // Спросить команде некого: новые права — только с согласия.
            if !v.get("accept_rights").is_true() {
                a.push("--same-rights".into());
            }
            Plan { slot: 1, args: a }
        }
        _ => return Err(format!("{what:?}: no such command")),
    })
}

/// Команда с каталогом выпуска: у `deploy` он назван, у `dev` — текущий.
fn with_app(mut p: Plan, app: &str) -> Plan {
    if app != "." {
        match p.args.iter().position(|a| a == "--app") {
            Some(i) => p.args[i + 1] = app.into(),
            None if p.args[0] == "dev" => p.args.extend(["--app".into(), app.into()]),
            None => {}
        }
    }
    p
}

/// Слово команды для терминала.
fn shell(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-:@=,+\\".contains(c);
    if !word.is_empty() && word.chars().all(plain) { word.into() } else { format!("\"{word}\"") }
}

fn value(v: &Value) -> Result<toml::Value, String> {
    Ok(match v {
        Value::Bool(b) => toml::Value::Bool(*b),
        Value::Num(n) => toml::Value::Int(n.parse().map_err(|_| format!("{n}: expected a whole number"))?),
        Value::Str(s) => toml::Value::Str(s.clone()),
        Value::Arr(items) => toml::Value::List(
            items.iter().map(|i| i.str().map(String::from).ok_or("a list of strings")).collect::<Result<_, _>>()?,
        ),
        _ => return Err("no value".into()),
    })
}

/// Правка черновика.
fn change(draft: &str, op: &Value) -> Result<String, String> {
    let of = |key: &str| op.get(key).str().unwrap_or_default();
    let section = of("section");
    match of("op") {
        "set" => edit::set(draft, section, of("key"), &value(op.get("value"))?),
        "unset" => edit::unset(draft, section, of("key")),
        "add" => edit::add(draft, of("kind"), of("name")),
        "remove" => edit::remove(draft, section),
        other => Err(format!("{other:?}: no such change")),
    }
}

/// Черновик, как его видит разбор: секции, ошибка у строки, права, разница с
/// сохранённым файлом.
fn view(j: &mut Json, draft: &str, saved: Option<&str>) {
    j.key("text").str(draft);
    j.key("sections");
    match toml::parse(draft) {
        Err(_) => j.null(),
        Ok(sections) => j.arr(|j| {
            for s in &sections {
                j.obj(|j| {
                    j.key("id").str(&edit::name(s)).key("kind").str(&s.kind).key("name").str(&s.name);
                    j.key("line").num(s.line);
                    j.key("keys").arr(|j| {
                        for e in &s.entries {
                            j.obj(|j| {
                                j.key("key").str(&e.key).key("line").num(e.line).key("value");
                                match &e.value {
                                    toml::Value::Str(s) => j.str(s),
                                    toml::Value::Int(n) => j.num(n),
                                    toml::Value::Bool(b) => j.bool(*b),
                                    toml::Value::List(l) => j.strs(l),
                                };
                            });
                        }
                    });
                });
            }
        }),
    };
    j.key("error");
    let m = match Manifest::parse(draft) {
        Err(e) => {
            j.obj(|j| {
                j.key("line").num(e.line).key("text").str(e.msg);
            });
            return;
        }
        Ok(m) => m,
    };
    j.null();
    j.key("rights").arr(|j| {
        for (who, what) in words::rights(&m) {
            j.obj(|j| {
                j.key("who").str(&who).key("what").strs(what);
            });
        }
    });
    if let Some(old) = saved.and_then(|t| Manifest::parse(t).ok()) {
        j.key("changes").strs(old.rights_diff(&m));
    }
    if let Ok(n) = needs::of(draft) {
        j.key("needs").str(&n.os.to_string());
    }
}

/// Новый текст на место файла целиком: обрыв записи не оставит половину
/// манифеста. Ссылка остаётся ссылкой, права файла — прежними.
fn replace(path: &Path, text: &str) -> Result<(), String> {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let next = path.with_file_name(".wsos.toml.new");
    let mut file = crate::safefs::fresh(&next, false).map_err(err)?;
    let moved = std::io::Write::write_all(&mut file, text.as_bytes())
        .and_then(|()| match fs::metadata(&path) {
            Ok(m) => file.set_permissions(m.permissions()),
            Err(_) => Ok(()),
        });
    drop(file);
    let moved = moved.and_then(|()| fs::rename(&next, &path));
    moved.map_err(|e| {
        let _ = fs::remove_file(&next);
        err(e)
    })
}

impl Ui {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn link(&self, token: &str) -> String {
        format!("http://127.0.0.1:{}/#{token}", self.port)
    }

    fn manifest(&self) -> PathBuf {
        self.dir.join("wsos.toml")
    }

    /// Файл с диска: текст и отметка версии. Нет файла — `None`.
    fn saved(&self) -> Result<Option<(String, String)>, String> {
        let path = self.manifest();
        match fs::read(&path) {
            Ok(data) => {
                let mark = revision(&data);
                let text = String::from_utf8(data).map_err(|_| format!("{}: not UTF-8 text", path.display()))?;
                Ok(Some((text, mark)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
        let limit = Some(Duration::from_secs(10));
        stream.set_read_timeout(limit)?;
        stream.set_write_timeout(limit)?;
        let request = Request::read(&stream).and_then(|r| r.guard().map(|()| r));
        let (code, kind, body) = match request {
            Err((code, why)) => (code, "text/plain", format!("{why}\n").into_bytes()),
            Ok(r) => match (r.method.as_str(), r.path.as_str()) {
                ("GET", "/") => (200, "text/html", include_str!("ui/page.html").into()),
                ("GET", "/page.js") => (200, "text/javascript", include_str!("ui/page.js").into()),
                ("GET", "/panel.js") => (200, "text/javascript", include_str!("ui/panel.js").into()),
                ("GET", "/page.css") => (200, "text/css", include_str!("ui/page.css").into()),
                ("POST", "/api/servers/file") => {
                    match self.body(&r).and_then(|v| self.session(&r).and_then(|()| self.panel.file_bytes(&v))) {
                        Ok(file) => (200, "application/octet-stream", file),
                        Err((code, why)) => (code, "application/json", error(&why).into_bytes()),
                    }
                }
                _ => match self.api(&r) {
                    Ok(body) => (200, "application/json", body.into_bytes()),
                    Err((code, why)) => (code, "application/json", error(&why).into_bytes()),
                },
            },
        };
        http::answer(&mut stream, code, kind, &body)
    }

    fn body(&self, r: &Request) -> Result<Value, (u16, String)> {
        match r.method.as_str() {
            "POST" if r.header("content-type") != Some("application/json") => Err(bad("JSON expected")),
            "POST" => Value::parse(&r.body).map_err(|_| bad("not valid JSON")),
            _ => Ok(Value::Null),
        }
    }

    /// Запрос из открытого сеанса.
    fn session(&self, r: &Request) -> Result<(), (u16, String)> {
        let given = r.header("x-wsos-session").unwrap_or_default();
        if self.state().session.as_deref().is_some_and(|s| same(s, given)) {
            return Ok(());
        }
        Err((401, "this page is closed: open the last link that wsos ui printed".into()))
    }

    fn api(&self, r: &Request) -> Answer {
        let v = self.body(r)?;
        let call = (r.method.as_str(), r.path.as_str());
        if call == ("POST", "/api/login") {
            return self.login(&v);
        }
        self.session(r)?;
        let fail = |e: String| (400, e);
        match call {
            ("GET", "/api/schema") => Ok(schema::json()),
            ("GET", "/api/project") => self.project().map_err(fail),
            ("GET", "/api/servers") => self.panel.state(),
            ("POST", "/api/servers/change") => self.panel.change(&v),
            ("POST", "/api/servers/history") => self.panel.history(&v),
            ("POST", "/api/servers/live") => self.panel.live(&v),
            ("POST", "/api/servers/ask") => self.panel.ask(&v),
            ("GET", "/api/state") => Ok(self.progress(r)),
            ("POST", "/api/view" | "/api/edit") => {
                let mut draft = v.get("text").str().unwrap_or_default().to_string();
                if !matches!(v.get("change"), Value::Null) {
                    draft = change(&draft, v.get("change")).map_err(fail)?;
                }
                let saved = self.saved().map_err(fail)?.map(|(t, _)| t.replace("\r\n", "\n"));
                let mut j = Json::object();
                view(&mut j, &draft, saved.as_deref());
                Ok(j.end())
            }
            ("POST", "/api/save") => self.save(&v),
            ("POST", "/api/init") => {
                let said = init::run(
                    &init::Options {
                        dir: self.dir.clone(),
                        scenario: text(&v, "scenario"),
                        domain: text(&v, "domain"),
                        database: text(&v, "database"),
                        outbound: text(&v, "outbound"),
                        memory: text(&v, "memory"),
                    },
                    None,
                )
                .map_err(fail)?;
                let mut j = Json::object();
                j.key("said").strs(said.lines().filter(|l| l.starts_with("created ") || l.starts_with("kept ")));
                Ok(j.end())
            }
            ("POST", "/api/command") => {
                let mut j = Json::object();
                j.key("command").str(&self.command(&self.plan(&v).map_err(fail)?));
                Ok(j.end())
            }
            ("POST", "/api/run") => self.start(&v).map_err(fail),
            ("POST", "/api/stop") => {
                let slot = if v.get("slot") == &Value::Num("1".into()) { 1 } else { 0 };
                if let Some(t) = &self.state().tasks[slot] {
                    t.stop();
                }
                Ok("{}\n".into())
            }
            _ => Err((404, "no such address".into())),
        }
    }

    fn login(&self, v: &Value) -> Answer {
        let (link, session) = word().and_then(|l| Ok((l, word()?))).map_err(|e| (500, e))?;
        let mut s = self.state();
        if !same(&s.link, v.get("token").str().unwrap_or_default()) {
            return Err((401, "this link was used already: open the last link that wsos ui printed".into()));
        }
        if s.printed.elapsed() >= LINK_TTL {
            say!("wsos ui: the link expired. Open {}", self.link(&link));
            let _ = std::io::stdout().flush();
            s.link = link;
            s.printed = Instant::now();
            return Err((401, "this link expired: open the last link that wsos ui printed".into()));
        }
        say!("wsos ui: opened. For another tab or browser (closes this one): {}", self.link(&link));
        let _ = std::io::stdout().flush();
        s.link = link;
        s.printed = Instant::now();
        s.session = Some(session.clone());
        let mut j = Json::object();
        j.key("session").str(&session);
        Ok(j.end())
    }

    fn project(&self) -> Result<String, String> {
        let saved = self.saved()?;
        let mut j = Json::object();
        j.key("dir").str(&self.dir.display().to_string());
        j.key("keys").str(&self.dir.join(devkeys::DEFAULT_DIR).display().to_string());
        j.key("revision").opt(saved.as_ref().map(|(_, r)| r.as_str()));
        match &saved {
            Some((text, _)) => {
                // Концы строк Windows вернёт запись.
                let text = text.replace("\r\n", "\n");
                view(&mut j, &text, Some(&text));
            }
            None => init::choices(&self.dir, &mut j),
        }
        Ok(j.end())
    }

    fn save(&self, v: &Value) -> Answer {
        let draft = v.get("text").str().unwrap_or_default();
        Manifest::parse(draft).map_err(|e| bad(format!("not saved: line {}: {}", e.line, e.msg)))?;
        // Под замком: две записи разом не разминутся с проверкой версии.
        let _one = self.state();
        let old = self.saved().map_err(bad)?;
        if old.as_ref().map(|(_, r)| r.as_str()) != text(v, "revision") {
            return Err((409, "wsos.toml was changed outside of this page".into()));
        }
        let windows = old.is_some_and(|(t, _)| t.contains("\r\n"));
        let new = if windows { draft.replace('\n', "\r\n") } else { draft.to_string() };
        replace(&self.manifest(), &new).map_err(|e| (500, e))?;
        let mut j = Json::object();
        j.key("revision").str(&revision(new.as_bytes()));
        Ok(j.end())
    }

    fn plan(&self, v: &Value) -> Result<Plan, String> {
        plan(v).map(|p| with_app(p, init::app_dir(&self.dir)))
    }

    /// Команда, как её набрать в терминале.
    fn command(&self, p: &Plan) -> String {
        let words: Vec<String> = p.args.iter().map(|w| shell(w)).collect();
        format!("cd {}\n{} {}", shell(&self.dir.display().to_string()), shell(&self.name), words.join(" "))
    }

    fn start(&self, v: &Value) -> Result<String, String> {
        let p = self.plan(v)?;
        let mut s = self.state();
        if let Some(t) = s.tasks[p.slot].as_ref().filter(|t| t.running()) {
            return Err(format!("{} is still running", t.what));
        }
        let mut args = p.args.clone();
        // tools/wsos собирает базу сама; бинарю её называют.
        if p.args[0] == "deploy"
            && let Some(base) = std::env::var("WSOS_BASE").ok().filter(|b| !b.is_empty())
        {
            let base = std::path::absolute(base).map_err(|e| e.to_string())?;
            args.extend(["--base".into(), base.display().to_string()]);
        }
        let what = text(v, "what").unwrap_or_default();
        let command = self.command(&Plan { slot: p.slot, args: args.clone() });
        let mut t = Task::start(p.slot, what, &self.program, &args, &self.dir)?;
        t.command = command;
        s.tasks[p.slot] = Some(t);
        Ok("{}\n".into())
    }

    /// Что нового: вывод команд и не изменился ли файл.
    fn progress(&self, r: &Request) -> String {
        let mut j = Json::object();
        j.key("revision").opt(self.saved().ok().flatten().as_ref().map(|(_, r)| r.as_str()));
        let s = self.state();
        j.key("tasks").arr(|j| {
            for (slot, t) in s.tasks.iter().enumerate() {
                let Some(t) = t else {
                    j.null();
                    continue;
                };
                let (code, from, log) = t.since(r.number(&format!("log{slot}")).unwrap_or(0));
                j.obj(|j| {
                    j.key("what").str(&t.what).key("command").str(&t.command);
                    j.key("running").bool(code.is_none()).key("code");
                    match code {
                        Some(c) => j.num(c),
                        None => j.null(),
                    };
                    j.key("from").num(from).key("next").num(from + log.len() as u64).key("log").str(&log);
                });
            }
        });
        j.end()
    }
}

#[cfg(test)]
#[path = "ui/tests.rs"]
mod tests;
